//! Stateless authenticated Streamable HTTP MCP gateway (`/mcp`).
//! Owned by the MCP hub, gateway and web search workstream.
//!
//! IDE agents reach every tool their API key may use through one MCP
//! endpoint. `require_api_key` (mounted by `api::router`) authenticates the
//! request; this module requires the `mcp` scope and serves rmcp in stateless
//! JSON mode, delegating to `state.tools` with quota admission.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use axum::Router;
use axum::extract::Request;
use axum::middleware::{Next, from_fn};
use axum::response::Response;
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, EmbeddedResource,
    ErrorCode, Implementation, ListToolsResult, PaginatedRequestParams, ResourceContents,
    ServerCapabilities, ServerConfig, Tool,
};
use rmcp::service::RequestContext;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use rmcp::{ErrorData, RoleServer, ServerHandler};
use serde_json::{Map, Value, json};

use crate::api::extract::{ClientIp, RequireMcpScope};
use crate::auth::principal::{KeyScope, Principal};
use crate::config::Config;
use crate::error::AppError;
use crate::ids::RequestId;
use crate::state::{
    AppState, QuotaGate, ToolContent, ToolDescriptor, ToolHub, ToolInvocation, ToolOutput,
};

/// Largest JSON-RPC request body accepted on `/mcp`.
pub const MAX_REQUEST_BYTES: usize = 1024 * 1024;

#[derive(Clone)]
struct GatewayHandler {
    tools: Arc<dyn ToolHub>,
    quota: Arc<dyn QuotaGate>,
}

/// Maps an application error to a JSON-RPC error with a stable `data.code`.
fn mcp_error(err: AppError) -> ErrorData {
    let data = Some(json!({ "code": err.code() }));
    let message = err.public_message();
    match err {
        AppError::BadRequest(_) | AppError::NotFound(_) => ErrorData::invalid_params(message, data),
        AppError::Unauthorized | AppError::Forbidden(_) => {
            ErrorData::new(ErrorCode::INVALID_REQUEST, message, data)
        }
        _ => ErrorData::internal_error(message, data),
    }
}

/// The authenticated caller and request metadata from the HTTP parts.
fn caller(
    context: &RequestContext<RoleServer>,
) -> Result<(Arc<Principal>, RequestId, Option<IpAddr>), ErrorData> {
    let parts = context
        .extensions
        .get::<http::request::Parts>()
        .ok_or_else(|| mcp_error(AppError::Unauthorized))?;
    let principal = parts
        .extensions
        .get::<Arc<Principal>>()
        .cloned()
        .ok_or_else(|| mcp_error(AppError::Unauthorized))?;
    if !principal.has_scope(KeyScope::Mcp) {
        return Err(mcp_error(AppError::forbidden(
            "the API key lacks the mcp scope",
        )));
    }
    let request_id = parts
        .extensions
        .get::<RequestId>()
        .cloned()
        .unwrap_or_else(RequestId::new_v7);
    let ip = parts.extensions.get::<ClientIp>().map(|ip| ip.0);
    Ok((principal, request_id, ip))
}

fn to_tool(descriptor: &ToolDescriptor) -> Tool {
    let schema = match &descriptor.input_schema {
        Value::Object(map) => map.clone(),
        _ => Map::from_iter([("type".to_owned(), json!("object"))]),
    };
    let mut tool = Tool::new(
        descriptor.qualified_name.clone(),
        descriptor.description.clone(),
        Arc::new(schema),
    );
    tool.title = descriptor.title.clone();
    tool
}

fn to_result(output: ToolOutput) -> CallToolResult {
    let content = output
        .content
        .into_iter()
        .map(|item| match item {
            ToolContent::Text { text } => ContentBlock::text(text),
            ToolContent::Image { media_type, data } => ContentBlock::image(data, media_type),
            ToolContent::Resource {
                uri,
                text: Some(text),
                ..
            } => ContentBlock::Resource(EmbeddedResource::new(ResourceContents::text(text, uri))),
            ToolContent::Resource {
                uri, text: None, ..
            } => ContentBlock::text(format!("[resource {uri}]")),
        })
        .collect();
    let mut result = if output.is_error {
        CallToolResult::error(content)
    } else {
        CallToolResult::success(content)
    };
    result.structured_content = output.structured;
    result
}

impl ServerHandler for GatewayHandler {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("kigi", env!("CARGO_PKG_VERSION")))
            .with_instructions("Tools approved for this API key by the Kigi administrators.")
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        let (principal, _, ip) = caller(&context)?;
        let _permit = self.quota.admit(&principal, ip).await.map_err(mcp_error)?;
        let tools = self.tools.list_tools(&principal).await.map_err(mcp_error)?;
        Ok(ListToolsResult::with_all_items(
            tools.iter().map(to_tool).collect(),
        ))
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let (principal, request_id, ip) = caller(&context)?;
        let _permit = self.quota.admit(&principal, ip).await.map_err(mcp_error)?;
        let invocation = ToolInvocation {
            qualified_name: request.name.to_string(),
            arguments: Value::Object(request.arguments.unwrap_or_default()),
            request_id,
            call_id: None,
            // The API key holder calls the tool directly; no chat approval applies.
            expected_definition_hash: None,
            require_auto_run: false,
        };
        let output = self
            .tools
            .call_tool(&principal, invocation)
            .await
            .map_err(mcp_error)?;
        Ok(to_result(output).into())
    }
}

/// Hosts the listener answers for: loopback names on a loopback or wildcard
/// bind, otherwise the bound address. A wildcard bind adds no other names.
fn listen_hosts(config: &Config) -> Vec<String> {
    let ip = config.server.listen.ip();
    if ip.is_loopback() || ip.is_unspecified() {
        let loopback = [
            "localhost".to_owned(),
            Ipv4Addr::LOCALHOST.to_string(),
            Ipv6Addr::LOCALHOST.to_string(),
        ];
        return loopback.into();
    }
    vec![ip.to_string()]
}

/// `Host` values the gateway accepts: the public URL's host and the listener
/// hosts. Never empty, since rmcp skips the check for an empty list.
fn allowed_hosts(config: &Config) -> Vec<String> {
    let public = config
        .server
        .public_url
        .as_ref()
        .and_then(|url| url.host_str());
    let mut hosts = listen_hosts(config);
    hosts.extend(public.map(str::to_owned));
    hosts
}

/// Browser origins allowed to call the gateway: Kigi's own. Requests without
/// an `Origin` header (API clients) are not affected.
fn allowed_origins(config: &Config) -> Vec<String> {
    let scheme = if config.tls.inbound_enabled() {
        "https"
    } else {
        "http"
    };
    let port = config.server.listen.port();
    let mut origins: Vec<String> = listen_hosts(config)
        .iter()
        .map(|host| match host.parse::<Ipv6Addr>() {
            Ok(ip) => format!("{scheme}://[{ip}]:{port}"),
            Err(_) => format!("{scheme}://{host}:{port}"),
        })
        .collect();
    if let Some(url) = &config.server.public_url
        && let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default())
    {
        origins.push(format!("{}://{host}:{port}", url.scheme()));
    }
    origins
}

/// Rejects keys without the `mcp` scope with a plain 403 before rmcp runs.
async fn require_mcp_scope(_: RequireMcpScope, request: Request, next: Next) -> Response {
    next.run(request).await
}

/// Routes for `/mcp`. Receives the state so the rmcp service can be built once.
pub fn routes(state: &AppState) -> Router<AppState> {
    let handler = GatewayHandler {
        tools: state.tools.clone(),
        quota: state.quota.clone(),
    };
    // Host and Origin checks add DNS rebinding and cross-origin protection on
    // top of the API key every request needs.
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(MAX_REQUEST_BYTES)
        .with_allowed_hosts(allowed_hosts(&state.config))
        .with_allowed_origins(allowed_origins(&state.config))
        .enforce_origin_validation();
    let service = StreamableHttpService::new(
        move || Ok(handler.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );
    Router::new()
        .route_service("/mcp", service)
        .route_layer(from_fn(require_mcp_scope))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use axum::{Extension, Router};
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use super::{allowed_hosts, routes};
    use crate::auth::principal::{KeyScope, Principal};
    use crate::config::Config;
    use crate::mcp::hub::testing::{Harness, add_upstream, add_user, api_key, harness, upstream};

    /// The gateway of a deployment at `https://kigi.example:8443`.
    async fn app(h: &Harness, principal: std::sync::Arc<Principal>) -> Router {
        add_user(h).await;
        let mut state = h.state.clone();
        let mut config = Config::clone(&state.config);
        config.server.public_url = Some("https://kigi.example:8443".parse().expect("url"));
        state.config = std::sync::Arc::new(config);
        Router::new()
            .merge(routes(&state))
            .layer(Extension(principal))
            .with_state(state)
    }

    async fn post(app: &Router, body: Value) -> (StatusCode, Value) {
        send(app, "kigi.example:8443", None, body).await
    }

    async fn send(
        app: &Router,
        host: &str,
        origin: Option<&str>,
        body: Value,
    ) -> (StatusCode, Value) {
        let mut request = Request::post("/mcp")
            .header("host", host)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream");
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        let request = request.body(Body::from(body.to_string())).expect("request");
        let response = app.clone().oneshot(request).await.expect("response");
        let status = response.status();
        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes();
        let value = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()));
        (status, value)
    }

    #[tokio::test]
    async fn stateless_initialize_list_and_call() {
        let h = harness().await;
        let up = upstream().await;
        let server = add_upstream(&h, &up).await;
        let app = app(&h, api_key(&[KeyScope::Mcp], &[&server.id])).await;

        let (status, init) = post(
            &app,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {},
                "clientInfo": {"name": "ide", "version": "1"}}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{init}");
        assert_eq!(init["result"]["serverInfo"]["name"], "kigi");
        assert!(init["result"]["capabilities"]["tools"].is_object());

        let (status, list) = post(
            &app,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{list}");
        let tools = list["result"]["tools"].as_array().expect("tools");
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0]["name"], "up__echo");
        assert_eq!(
            h.quota.admitted.load(Ordering::SeqCst),
            1,
            "listing is admitted"
        );

        let (status, call) = post(
            &app,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "up__echo", "arguments": {"text": "via gateway"}}}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{call}");
        assert_eq!(call["result"]["content"][0]["text"], "echo: via gateway");
        assert_eq!(call["result"]["isError"], false);
        assert_eq!(h.quota.admitted.load(Ordering::SeqCst), 2);

        let (_, denied) = post(
            &app,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "up__missing", "arguments": {}}}),
        )
        .await;
        assert_eq!(denied["error"]["data"]["code"], "not_found");
        h.hub.shutdown().await;
    }

    #[tokio::test]
    async fn keys_without_mcp_scope_get_403() {
        let h = harness().await;
        let app = app(&h, api_key(&[KeyScope::Inference], &[])).await;
        let (status, body) = post(
            &app,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "forbidden");
    }

    #[tokio::test]
    async fn foreign_origins_and_hosts_are_rejected() {
        let h = harness().await;
        let app = app(&h, api_key(&[KeyScope::Mcp], &[])).await;
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let host = "kigi.example:8443";
        let (status, body) = send(&app, host, Some("https://evil.example"), list.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) = send(&app, "evil.example", None, list.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) =
            send(&app, host, Some("https://kigi.example:8443"), list.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = send(&app, host, None, list.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = send(&app, "127.0.0.1:8080", None, list).await;
        assert_eq!(status, StatusCode::OK, "loopback listener: {body}");

        let loopback = allowed_hosts(&Config::default());
        assert_eq!(loopback, ["localhost", "127.0.0.1", "::1"]);
    }

    #[tokio::test]
    async fn wildcard_binds_keep_the_host_check() {
        let h = harness().await;
        add_user(&h).await;
        let mut state = h.state.clone();
        let mut config = Config::clone(&state.config);
        config.server.listen = "0.0.0.0:8080".parse().expect("addr");
        config.server.public_url = None;
        assert_eq!(allowed_hosts(&config), ["localhost", "127.0.0.1", "::1"]);
        state.config = std::sync::Arc::new(config);
        let app = Router::new()
            .merge(routes(&state))
            .layer(Extension(api_key(&[KeyScope::Mcp], &[])))
            .with_state(state);
        let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
        let (status, body) = send(&app, "evil.example", None, list.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) = send(&app, "evil.example:8080", None, list.clone()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
        let (status, body) = send(&app, "127.0.0.1:8080", None, list).await;
        assert_eq!(status, StatusCode::OK, "{body}");
    }
}
