//! Stateless authenticated Streamable HTTP MCP gateway (`/mcp`).
//! Owned by the MCP hub, gateway and web search workstream.
//!
//! IDE agents reach every tool their API key may use through one MCP
//! endpoint. `require_api_key` (mounted by `api::router`) authenticates the
//! request; this module requires the `mcp` scope and serves rmcp in stateless
//! JSON mode, delegating to `state.tools` with quota admission.

use std::net::IpAddr;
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
    // Host checks guard unauthenticated local servers against DNS rebinding.
    // Every request here carries an API key header, which a rebinding page lacks.
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .with_max_request_body_bytes(MAX_REQUEST_BYTES)
        .disable_allowed_hosts();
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

    use super::routes;
    use crate::auth::principal::{KeyScope, Principal};
    use crate::mcp::hub::testing::{Harness, add_upstream, api_key, harness, upstream};

    fn app(h: &Harness, principal: std::sync::Arc<Principal>) -> Router {
        Router::new()
            .merge(routes(&h.state))
            .layer(Extension(principal))
            .with_state(h.state.clone())
    }

    async fn post(app: &Router, body: Value) -> (StatusCode, Value) {
        let request = Request::post("/mcp")
            .header("host", "kigi.example:8443")
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(Body::from(body.to_string()))
            .expect("request");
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
        let app = app(&h, api_key(&[KeyScope::Mcp], &[&server.id]));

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
        let app = app(&h, api_key(&[KeyScope::Inference], &[]));
        let (status, body) = post(
            &app,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body["error"]["code"], "forbidden");
    }
}
