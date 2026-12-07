//! A fully wired Kigi (real services, real auth, temp-file SQLite) served on
//! a random loopback port, plus helpers for sessions, keys and mock upstreams.

#![allow(dead_code)]

use std::net::SocketAddr;

use kigi::bootstrap::{Runtime, build_runtime};
use kigi::config::Config;
use kigi::crypto::PasswordHasher;
use reqwest::header::HeaderMap;
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

pub const PASSWORD: &str = "correct horse battery staple";

/// One HTTP response with its body read to the end.
pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub text: String,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.text).unwrap_or(Value::Null)
    }

    pub fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
    }

    /// SSE frames as `(event name, data)`; the name is empty when absent.
    pub fn sse(&self) -> Vec<(String, String)> {
        let mut frames = Vec::new();
        let (mut event, mut data) = (String::new(), Vec::new());
        for line in self.text.lines().chain(std::iter::once("")) {
            if line.is_empty() {
                if !data.is_empty() {
                    frames.push((std::mem::take(&mut event), data.join("\n")));
                    data.clear();
                }
                event.clear();
            } else if let Some(value) = line.strip_prefix("event:") {
                event = value.trim().to_owned();
            } else if let Some(value) = line.strip_prefix("data:") {
                data.push(value.strip_prefix(' ').unwrap_or(value).to_owned());
            }
        }
        frames
    }

    pub fn sse_data(&self) -> Vec<String> {
        self.sse().into_iter().map(|(_, data)| data).collect()
    }
}

/// A browser session: cookie pair and CSRF token.
#[derive(Debug, Clone)]
pub struct Session {
    pub cookie: String,
    pub csrf: String,
    pub user_id: String,
}

/// How a request authenticates.
#[derive(Clone, Copy)]
pub enum Auth<'a> {
    None,
    /// Cookie, CSRF token and same-origin `Origin`.
    Session(&'a Session),
    /// Cookie and `Origin`, but no CSRF token.
    NoCsrf(&'a Session),
    /// `Authorization: Bearer <key>`.
    Key(&'a str),
}

pub struct Kigi {
    pub runtime: Runtime,
    pub base: String,
    client: reqwest::Client,
    server: JoinHandle<()>,
    _dir: TempDir,
}

impl Drop for Kigi {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Kigi {
    pub async fn start() -> Self {
        Self::start_with(|_| {}).await
    }

    /// Starts with the default config plus `edit`, on a temp directory.
    pub async fn start_with(edit: impl FnOnce(&mut Config)) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut config = Config::default();
        config.database.path = dir.path().join("kigi.db");
        config.crypto.master_key_file = dir.path().join("master.key");
        edit(&mut config);
        let mut runtime = build_runtime(config).await.expect("runtime");
        runtime.state.passwords = PasswordHasher::with_params(1024, 1, 1).expect("hasher");
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let app = runtime
            .app()
            .into_make_service_with_connect_info::<SocketAddr>();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("client");
        Self {
            runtime,
            base: format!("http://{addr}"),
            client,
            server,
            _dir: dir,
        }
    }

    pub async fn send(
        &self,
        method: Method,
        path: &str,
        auth: Auth<'_>,
        body: Option<Value>,
    ) -> Reply {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        match auth {
            Auth::None => {}
            Auth::Session(session) => {
                request = request
                    .header("cookie", &session.cookie)
                    .header("origin", &self.base)
                    .header("x-csrf-token", &session.csrf);
            }
            Auth::NoCsrf(session) => {
                request = request
                    .header("cookie", &session.cookie)
                    .header("origin", &self.base);
            }
            Auth::Key(key) => request = request.bearer_auth(key),
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        read(request.send().await.expect("send")).await
    }

    /// One JSON-RPC request to the `/mcp` gateway.
    pub async fn mcp(&self, key: &str, body: Value) -> Reply {
        let request = self
            .client
            .post(format!("{}/mcp", self.base))
            .bearer_auth(key)
            .header("accept", "application/json, text/event-stream")
            .json(&body);
        read(request.send().await.expect("send")).await
    }

    pub async fn get(&self, path: &str, auth: Auth<'_>) -> Reply {
        self.send(Method::GET, path, auth, None).await
    }

    pub async fn post(&self, path: &str, auth: Auth<'_>, body: Value) -> Reply {
        self.send(Method::POST, path, auth, Some(body)).await
    }

    pub async fn put(&self, path: &str, auth: Auth<'_>, body: Value) -> Reply {
        self.send(Method::PUT, path, auth, Some(body)).await
    }

    pub async fn patch(&self, path: &str, auth: Auth<'_>, body: Value) -> Reply {
        self.send(Method::PATCH, path, auth, Some(body)).await
    }

    pub async fn delete(&self, path: &str, auth: Auth<'_>) -> Reply {
        self.send(Method::DELETE, path, auth, None).await
    }

    fn session_from(reply: &Reply) -> Session {
        let cookie = reply
            .headers
            .get_all("set-cookie")
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find(|value| value.contains("kigi_session="))
            .and_then(|value| value.split(';').next())
            .expect("session cookie")
            .to_owned();
        let json = reply.json();
        Session {
            cookie,
            csrf: json["csrf_token"].as_str().expect("csrf").to_owned(),
            user_id: json["user"]["id"].as_str().expect("user id").to_owned(),
        }
    }

    /// Completes first-run setup and returns the admin session.
    pub async fn setup_admin(&self) -> Session {
        let token = self.runtime.setup_token.clone().expect("setup token");
        let body = json!({
            "setup_token": token, "login": "admin", "display_name": "Admin", "password": PASSWORD,
        });
        let reply = self.post("/auth/setup", Auth::None, body).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        Self::session_from(&reply)
    }

    pub async fn login(&self, login: &str) -> Session {
        let body = json!({"login": login, "password": PASSWORD});
        let reply = self.post("/auth/login", Auth::None, body).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
        Self::session_from(&reply)
    }

    /// Creates a local user and returns its ID.
    pub async fn create_user(&self, admin: &Session, login: &str, policy: Option<&str>) -> String {
        let body = json!({
            "login": login, "display_name": login, "password": PASSWORD, "role": "user",
            "policy_id": policy,
        });
        let reply = self
            .post("/api/admin/users", Auth::Session(admin), body)
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        reply.json()["user"]["id"].as_str().expect("id").to_owned()
    }

    /// Creates an API key and returns the plaintext.
    pub async fn create_key(&self, session: &Session, body: Value) -> String {
        let reply = self
            .post("/api/portal/keys", Auth::Session(session), body)
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        reply.json()["plaintext_key"]
            .as_str()
            .expect("key")
            .to_owned()
    }

    pub async fn add_backend(&self, admin: &Session, body: Value) -> String {
        let reply = self
            .post("/api/admin/backends", Auth::Session(admin), body)
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        reply.json()["backend"]["id"]
            .as_str()
            .expect("id")
            .to_owned()
    }

    /// Creates a model with one route and returns the model ID.
    pub async fn add_model(
        &self,
        admin: &Session,
        name: &str,
        kind: &str,
        backend_id: &str,
        upstream: &str,
    ) -> String {
        let body = json!({"name": name, "kind": kind});
        let reply = self
            .post("/api/admin/models", Auth::Session(admin), body)
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        let id = reply.json()["model"]["id"].as_str().expect("id").to_owned();
        let route = json!({"backend_id": backend_id, "upstream_model": upstream});
        let path = format!("/api/admin/models/{id}/routes");
        let reply = self.post(&path, Auth::Session(admin), route).await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
        id
    }

    /// One flat price tier in micro-USD per million tokens.
    pub async fn set_price(&self, admin: &Session, model_id: &str, input: i64, output: i64) {
        let tiers = json!({"tiers": [{
            "min_input_tokens": 0,
            "input_micro_usd_per_mtok": input,
            "output_micro_usd_per_mtok": output,
            "cache_read_micro_usd_per_mtok": input,
            "cache_write_micro_usd_per_mtok": input,
        }]});
        let path = format!("/api/admin/models/{model_id}/prices");
        let reply = self.put(&path, Auth::Session(admin), tiers).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    }
}

async fn read(response: reqwest::Response) -> Reply {
    let status = response.status();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    Reply {
        status,
        headers,
        text,
    }
}

/// A user chat message body for `/v1/chat/completions`.
pub fn chat_body(model: &str, stream: bool) -> Value {
    json!({
        "model": model,
        "stream": stream,
        "max_tokens": 16,
        "messages": [{"role": "user", "content": "hi"}],
    })
}

/// An OpenAI Chat Completions SSE body with text and usage.
pub fn openai_sse(text: &str, prompt: u64, completion: u64) -> String {
    let chunk = |delta: Value, finish: Value| {
        json!({"id": "chatcmpl-up", "object": "chat.completion.chunk", "created": 1,
            "model": "up", "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]})
    };
    let usage = json!({"id": "chatcmpl-up", "object": "chat.completion.chunk", "created": 1,
        "model": "up", "choices": [],
        "usage": {"prompt_tokens": prompt, "completion_tokens": completion,
            "total_tokens": prompt + completion}});
    let frames = [
        chunk(json!({"role": "assistant", "content": ""}), Value::Null),
        chunk(json!({"content": text}), Value::Null),
        chunk(json!({}), json!("stop")),
        usage,
    ];
    let mut body: String = frames.iter().map(|f| format!("data: {f}\n\n")).collect();
    body.push_str("data: [DONE]\n\n");
    body
}

/// An OpenAI SSE body that calls one tool.
pub fn openai_tool_sse(call_id: &str, name: &str, arguments: &str) -> String {
    let start = json!({"id": "chatcmpl-tool", "object": "chat.completion.chunk", "created": 1,
        "model": "up", "choices": [{"index": 0, "delta": {"role": "assistant", "tool_calls": [
            {"index": 0, "id": call_id, "type": "function",
             "function": {"name": name, "arguments": arguments}}]}, "finish_reason": null}]});
    let finish = json!({"id": "chatcmpl-tool", "object": "chat.completion.chunk", "created": 1,
        "model": "up", "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
        "usage": {"prompt_tokens": 30, "completion_tokens": 8, "total_tokens": 38}});
    format!("data: {start}\n\ndata: {finish}\n\ndata: [DONE]\n\n")
}

/// An Anthropic Messages SSE body with one text block.
pub fn anthropic_sse(text: &str) -> String {
    let frames = [
        (
            "message_start",
            json!({"type": "message_start", "message": {"id": "msg_up", "type": "message",
                "role": "assistant", "model": "claude-up", "content": [], "stop_reason": null,
                "stop_sequence": null, "usage": {"input_tokens": 12, "output_tokens": 1}}}),
        ),
        (
            "content_block_start",
            json!({"type": "content_block_start", "index": 0,
                "content_block": {"type": "text", "text": ""}}),
        ),
        (
            "content_block_delta",
            json!({"type": "content_block_delta", "index": 0,
                "delta": {"type": "text_delta", "text": text}}),
        ),
        (
            "content_block_stop",
            json!({"type": "content_block_stop", "index": 0}),
        ),
        (
            "message_delta",
            json!({"type": "message_delta",
                "delta": {"stop_reason": "end_turn", "stop_sequence": null},
                "usage": {"output_tokens": 3}}),
        ),
        ("message_stop", json!({"type": "message_stop"})),
    ];
    frames
        .iter()
        .map(|(event, data)| format!("event: {event}\ndata: {data}\n\n"))
        .collect()
}

pub fn sse_response(body: String) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body, "text/event-stream")
}

/// An OpenAI-compatible upstream answering chat with `text` (usage 100/20),
/// embeddings and the model list.
pub async fn openai_upstream(text: &str) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(sse_response(openai_sse(text, 100, 20)))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/v1/embeddings"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(fixture("openai/embeddings.json"), "application/json"),
        )
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "object": "list", "data": [{"id": "gpt-up", "object": "model", "owned_by": "up"}],
        })))
        .mount(&server)
        .await;
    server
}

pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).expect("fixture")
}
