//! End-to-end flows through the fully wired server: real auth, router,
//! quota, MCP hub, inference pipeline and mock upstreams.

mod harness;

use harness::{Auth, Kigi, anthropic_sse, chat_body, fixture, openai_upstream, sse_response};
use reqwest::StatusCode;
use serde_json::{Value, json};
use wiremock::matchers::{body_string_contains, header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// `gpt-cloud` price: $2 input and $8 output per million tokens.
const GPT_INPUT: i64 = 2_000_000;
const GPT_OUTPUT: i64 = 8_000_000;
/// One `gpt-cloud` call (100 input, 20 output tokens) in nano-USD.
const GPT_CALL_NUSD: i64 = 100 * GPT_INPUT / 1000 + 20 * GPT_OUTPUT / 1000;

async fn ollama_upstream() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/chat"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_raw(fixture("ollama/chat_stream.ndjson"), "application/x-ndjson"),
        )
        .mount(&server)
        .await;
    server
}

async fn anthropic_upstream() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(sse_response(anthropic_sse("Bonjour")))
        .mount(&server)
        .await;
    server
}

fn done_count(data: &[String]) -> usize {
    data.iter().filter(|d| d.as_str() == "[DONE]").count()
}

/// Concatenated `delta.content` of OpenAI chunks.
fn chunk_text(data: &[String]) -> String {
    data.iter()
        .filter_map(|d| serde_json::from_str::<Value>(d).ok())
        .filter_map(|chunk| {
            chunk["choices"][0]["delta"]["content"]
                .as_str()
                .map(str::to_owned)
        })
        .collect()
}

#[tokio::test]
async fn setup_inference_across_dialects_and_usage() {
    let kigi = Kigi::start().await;
    let status = kigi.get("/auth/status", Auth::None).await;
    assert_eq!(status.status, StatusCode::OK);
    assert_eq!(status.json()["setup_required"], true);
    let admin = kigi.setup_admin().await;
    assert_eq!(
        kigi.get("/auth/status", Auth::None).await.json()["setup_required"],
        false
    );
    let again = json!({"setup_token": "x", "login": "evil", "display_name": "e",
        "password": harness::PASSWORD});
    assert!(
        !kigi
            .post("/auth/setup", Auth::None, again)
            .await
            .status
            .is_success()
    );
    let policy = json!({"name": "csrf-probe"});
    let denied = kigi
        .post("/api/admin/policies", Auth::NoCsrf(&admin), policy)
        .await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN, "{}", denied.text);

    let openai = openai_upstream("Hello there!").await;
    let ollama = ollama_upstream().await;
    let anthropic = anthropic_upstream().await;
    let cloud = kigi
        .add_backend(
            &admin,
            json!({"name": "cloud-openai", "kind": "openai_compat",
            "base_url": format!("{}/v1", openai.uri()), "network_scope": "loopback",
            "is_local": false, "api_key": "sk-cloud"}),
        )
        .await;
    let local = kigi
        .add_backend(
            &admin,
            json!({"name": "local-ollama", "kind": "ollama",
            "base_url": ollama.uri(), "network_scope": "loopback"}),
        )
        .await;
    let claude = kigi
        .add_backend(
            &admin,
            json!({"name": "anthropic", "kind": "anthropic",
            "base_url": anthropic.uri(), "network_scope": "loopback", "is_local": false,
            "api_key": "sk-ant"}),
        )
        .await;
    let gpt = kigi
        .add_model(&admin, "gpt-cloud", "chat", &cloud, "gpt-4o")
        .await;
    kigi.set_price(&admin, &gpt, GPT_INPUT, GPT_OUTPUT).await;
    kigi.add_model(&admin, "qwen-local", "chat", &local, "qwen3:8b")
        .await;
    kigi.add_model(&admin, "claude-cloud", "chat", &claude, "claude-up")
        .await;
    kigi.add_model(&admin, "embed-cloud", "embedding", &cloud, "text-embed")
        .await;
    let key = kigi.create_key(&admin, json!({"name": "ci"})).await;
    let auth = Auth::Key(&key);

    let models = kigi.get("/v1/models", auth).await.json();
    let mut names: Vec<&str> = models["data"]
        .as_array()
        .expect("data")
        .iter()
        .filter_map(|m| m["id"].as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["claude-cloud", "embed-cloud", "gpt-cloud", "qwen-local"]
    );

    // OpenAI passthrough, streaming: the upstream [DONE] is not doubled.
    let reply = kigi
        .post("/v1/chat/completions", auth, chat_body("gpt-cloud", true))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert!(
        reply
            .header("content-type")
            .starts_with("text/event-stream")
    );
    let data = reply.sse_data();
    assert_eq!(done_count(&data), 1, "{}", reply.text);
    assert_eq!(data.last().map(String::as_str), Some("[DONE]"));
    assert_eq!(chunk_text(&data), "Hello there!");

    let reply = kigi
        .post("/v1/chat/completions", auth, chat_body("gpt-cloud", false))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let json = reply.json();
    assert_eq!(json["choices"][0]["message"]["content"], "Hello there!");
    assert_eq!(json["usage"]["prompt_tokens"], 100);
    let upstream = &openai.received_requests().await.expect("requests")[0];
    assert_eq!(upstream.headers["authorization"], "Bearer sk-cloud");

    // OpenAI clients reaching Ollama and Anthropic backends.
    let reply = kigi
        .post("/v1/chat/completions", auth, chat_body("qwen-local", true))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let data = reply.sse_data();
    assert_eq!(done_count(&data), 1);
    assert_eq!(chunk_text(&data), "Hello there!");
    let reply = kigi
        .post("/v1/chat/completions", auth, chat_body("qwen-local", false))
        .await;
    assert_eq!(
        reply.json()["choices"][0]["message"]["content"],
        "Hello there!"
    );
    assert_eq!(reply.json()["usage"]["prompt_tokens"], 26);
    let reply = kigi
        .post(
            "/v1/chat/completions",
            auth,
            chat_body("claude-cloud", false),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json()["choices"][0]["message"]["content"], "Bonjour");
    let upstream = &anthropic.received_requests().await.expect("requests")[0];
    assert_eq!(upstream.headers["x-api-key"], "sk-ant");

    // Anthropic clients: passthrough to Anthropic, translation to OpenAI.
    let message = |model: &str, stream: bool| {
        json!({"model": model, "max_tokens": 16, "stream": stream,
            "messages": [{"role": "user", "content": "hi"}]})
    };
    let reply = kigi
        .post("/v1/messages", auth, message("claude-cloud", true))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let events: Vec<String> = reply.sse().into_iter().map(|(event, _)| event).collect();
    assert_eq!(events.first().map(String::as_str), Some("message_start"));
    assert_eq!(events.last().map(String::as_str), Some("message_stop"));
    assert!(reply.text.contains("Bonjour"));
    let reply = kigi
        .post("/v1/messages", auth, message("gpt-cloud", false))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let json = reply.json();
    assert_eq!(json["type"], "message");
    assert_eq!(json["content"][0]["text"], "Hello there!");
    assert_eq!(json["usage"]["input_tokens"], 100);

    let body = json!({"model": "embed-cloud", "input": ["a", "b"]});
    let reply = kigi.post("/v1/embeddings", auth, body).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json()["data"].as_array().map(Vec::len), Some(2));

    // Three gpt-cloud calls at 100/20 tokens; everything else is free.
    let usage = kigi
        .get("/api/portal/usage", Auth::Session(&admin))
        .await
        .json();
    let gpt_row = usage["by_model"]
        .as_array()
        .expect("by_model")
        .iter()
        .find(|row| row["model_name"] == "gpt-cloud")
        .cloned()
        .expect("gpt-cloud usage");
    assert_eq!(gpt_row["requests"], 3);
    assert_eq!(gpt_row["cost_nusd"], 3 * GPT_CALL_NUSD);
    assert_eq!(usage["totals"]["cost_nusd"], 3 * GPT_CALL_NUSD);
    assert_eq!(usage["totals"]["requests"], 8);
    let summary = kigi
        .get("/api/admin/usage/summary", Auth::Session(&admin))
        .await
        .json();
    assert_eq!(summary["totals"]["cost_nusd"], 3 * GPT_CALL_NUSD);
    assert_eq!(summary["by_user"][0]["login"], "admin");
    let events = kigi
        .get("/api/portal/usage/events", Auth::Session(&admin))
        .await
        .json();
    let items = events["items"].as_array().expect("items");
    assert_eq!(items.len(), 8);
    assert!(items.iter().all(|item| item["status"] == "completed"));
}

fn model_ids(reply: &harness::Reply) -> Vec<String> {
    let mut ids: Vec<String> = reply.json()["data"]
        .as_array()
        .map(|data| {
            data.iter()
                .filter_map(|m| m["id"].as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    ids.sort_unstable();
    ids
}

#[tokio::test]
async fn policy_edits_apply_to_cached_keys_at_once() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let openai = openai_upstream("ok").await;
    let backend = kigi
        .add_backend(
            &admin,
            json!({"name": "local", "kind": "openai_compat",
            "base_url": format!("{}/v1", openai.uri()), "network_scope": "loopback"}),
        )
        .await;
    kigi.add_model(&admin, "alpha", "chat", &backend, "a").await;
    kigi.add_model(&admin, "beta", "chat", &backend, "b").await;
    let key = kigi.create_key(&admin, json!({"name": "k"})).await;
    let reply = kigi.get("/v1/models", Auth::Key(&key)).await;
    assert_eq!(model_ids(&reply), ["alpha", "beta"]);

    let patch = json!({"model_patterns": ["alpha"]});
    let path = "/api/admin/policies/policy_default";
    let reply = kigi.patch(path, Auth::Session(&admin), patch).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let reply = kigi.get("/v1/models", Auth::Key(&key)).await;
    assert_eq!(model_ids(&reply), ["alpha"]);
    let reply = kigi
        .post(
            "/v1/chat/completions",
            Auth::Key(&key),
            chat_body("beta", false),
        )
        .await;
    assert!(reply.status.is_client_error(), "{}", reply.text);
}

/// A SearXNG upstream with one result.
async fn searx_upstream() -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/search"))
        .and(query_param("format", "json"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"results": [
            {"title": "Kigi docs", "url": "https://example.org/kigi", "content": "PQ proxy"},
        ]})))
        .mount(&server)
        .await;
    server
}

/// Enables built-in search and grants it to the default policy.
async fn enable_search(kigi: &Kigi, admin: &harness::Session, base: &str, auto_run: bool) {
    let settings = json!({"enabled": true, "provider": "searxng", "base_url": base,
        "network_scope": "loopback", "max_results": 5, "timeout_ms": 5000, "auto_run": auto_run});
    let reply = kigi
        .put("/api/admin/search", Auth::Session(admin), settings)
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let servers = kigi
        .get("/api/admin/mcp/servers", Auth::Session(admin))
        .await
        .json();
    let id = servers["servers"]
        .as_array()
        .expect("servers")
        .iter()
        .find(|s| s["slug"] == "search")
        .and_then(|s| s["id"].as_str())
        .expect("search server")
        .to_owned();
    let grants = json!({"grants": [{"policy_id": "policy_default", "allowed_tools": ["*"]}]});
    let path = format!("/api/admin/mcp/servers/{id}/access");
    let reply = kigi.put(&path, Auth::Session(admin), grants).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
}

#[tokio::test]
async fn mcp_gateway_serves_proxied_web_search() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let searx = searx_upstream().await;
    enable_search(&kigi, &admin, &searx.uri(), true).await;
    let inference = kigi.create_key(&admin, json!({"name": "inf"})).await;
    let mcp = kigi
        .create_key(&admin, json!({"name": "ide", "scopes": ["mcp"]}))
        .await;

    let list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let reply = kigi.mcp(&inference, list.clone()).await;
    assert_eq!(reply.status, StatusCode::FORBIDDEN, "{}", reply.text);
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {},
        "clientInfo": {"name": "ide", "version": "1"}}});
    let reply = kigi.mcp(&mcp, init).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    assert_eq!(reply.json()["result"]["serverInfo"]["name"], "kigi");
    let reply = kigi.mcp(&mcp, list).await;
    let tools = reply.json()["result"]["tools"].clone();
    assert_eq!(tools[0]["name"], "search__web_search", "{}", reply.text);
    let call = json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "search__web_search", "arguments": {"query": "kigi"}}});
    let reply = kigi.mcp(&mcp, call).await;
    let result = reply.json()["result"].clone();
    assert_eq!(result["isError"], false, "{}", reply.text);
    assert!(
        result["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("Kigi docs")
    );
    assert_eq!(searx.received_requests().await.expect("requests").len(), 1);

    let audit = kigi
        .get(
            "/api/admin/audit?action_prefix=mcp.tool",
            Auth::Session(&admin),
        )
        .await
        .json();
    let items = audit["items"].as_array().expect("items");
    assert!(
        items
            .iter()
            .any(|item| item["action"] == "mcp.tool.call" && item["outcome"] == "success"),
        "{audit}"
    );
}

#[tokio::test]
async fn lite_chat_pauses_for_approval_and_isolates_users() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let searx = searx_upstream().await;
    enable_search(&kigi, &admin, &searx.uri(), false).await;
    let openai = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(body_string_contains("tool_call_id"))
        .respond_with(sse_response(harness::openai_sse("Found it.", 50, 5)))
        .with_priority(1)
        .mount(&openai)
        .await;
    let arguments = r#"{"query":"kigi"}"#;
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .respond_with(sse_response(harness::openai_tool_sse(
            "call_1",
            "search__web_search",
            arguments,
        )))
        .mount(&openai)
        .await;
    let backend = kigi
        .add_backend(
            &admin,
            json!({"name": "local", "kind": "openai_compat",
            "base_url": format!("{}/v1", openai.uri()), "network_scope": "loopback"}),
        )
        .await;
    kigi.add_model(&admin, "chat-model", "chat", &backend, "up")
        .await;
    kigi.create_user(&admin, "bob", None).await;
    let bob = kigi.login("bob").await;

    let create = json!({"model_name": "chat-model", "mcp_enabled": true});
    let reply = kigi
        .post("/api/portal/conversations", Auth::Session(&bob), create)
        .await;
    assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.text);
    let id = reply.json()["conversation"]["id"]
        .as_str()
        .expect("id")
        .to_owned();
    let path = format!("/api/portal/conversations/{id}/messages");
    let reply = kigi
        .post(
            &path,
            Auth::Session(&bob),
            json!({"content": "search kigi"}),
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let events = reply.sse();
    let find = |events: &[(String, String)], name: &str| -> Value {
        events
            .iter()
            .find(|(event, _)| event == name)
            .and_then(|(_, data)| serde_json::from_str(data).ok())
            .unwrap_or(Value::Null)
    };
    let pending = find(&events, "tool_approval_required");
    assert_eq!(pending["tool_calls"][0]["name"], "search__web_search");
    assert_eq!(find(&events, "done")["status"], "pending_approval");
    assert!(
        searx
            .received_requests()
            .await
            .expect("requests")
            .is_empty()
    );

    let message_id = pending["message_id"].as_str().expect("message id");
    let path = format!("/api/portal/conversations/{id}/approvals/{message_id}");
    let reply = kigi
        .post(&path, Auth::Session(&bob), json!({"approved": true}))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let events = reply.sse();
    let result = find(&events, "tool_result");
    assert_eq!(result["is_error"], false, "{}", reply.text);
    assert!(
        result["content"]
            .as_str()
            .unwrap_or("")
            .contains("Kigi docs")
    );
    assert_eq!(find(&events, "text_delta")["text"], "Found it.");
    assert_eq!(find(&events, "done")["status"], "complete");

    let path = format!("/api/portal/conversations/{id}");
    let detail = kigi.get(&path, Auth::Session(&bob)).await.json();
    let roles: Vec<&str> = detail["messages"]
        .as_array()
        .expect("messages")
        .iter()
        .filter_map(|m| m["role"].as_str())
        .collect();
    assert_eq!(roles, ["user", "assistant", "tool", "assistant"]);
    let reply = kigi.get(&path, Auth::Session(&admin)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = kigi.delete(&path, Auth::Session(&admin)).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert_eq!(
        kigi.get(&path, Auth::Session(&bob)).await.status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn post_quantum_posture_dek_rotation_and_audit_chain() {
    let kigi = Kigi::start().await;
    let admin = kigi.setup_admin().await;
    let openai = MockServer::start().await;
    let bearer = "Bearer sk-rotate-me";
    Mock::given(method("POST"))
        .and(path("/v1/chat/completions"))
        .and(header("authorization", bearer))
        .respond_with(sse_response(harness::openai_sse("rotated", 10, 2)))
        .mount(&openai)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/models"))
        .and(header("authorization", bearer))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": []})))
        .mount(&openai)
        .await;
    let backend = kigi
        .add_backend(
            &admin,
            json!({"name": "cloud", "kind": "openai_compat",
            "base_url": format!("{}/v1", openai.uri()), "network_scope": "loopback",
            "api_key": "sk-rotate-me"}),
        )
        .await;
    kigi.add_model(&admin, "rot", "chat", &backend, "up").await;
    let key = kigi.create_key(&admin, json!({"name": "k"})).await;

    let pq = kigi
        .get("/api/admin/security/pq", Auth::Session(&admin))
        .await
        .json();
    assert_eq!(pq["tls"]["preferred_group"], "X25519MLKEM768", "{pq}");
    assert_eq!(pq["tls"]["hybrid_pq_preferred"], true);
    assert_eq!(pq["envelope"]["enabled"], true);
    assert_eq!(pq["envelope"]["kem_level"], "ml-kem-768");
    assert_eq!(pq["audit"]["enabled"], true);
    assert_eq!(pq["audit"]["algorithm"], "ML-DSA-65");

    let path = "/api/admin/security/pq/rotate-dek";
    let rotation = kigi.post(path, Auth::Session(&admin), json!({})).await;
    assert_eq!(rotation.status, StatusCode::OK, "{}", rotation.text);
    let rotation = rotation.json();
    assert_eq!(
        rotation["new_version"].as_u64(),
        rotation["previous_version"].as_u64().map(|v| v + 1)
    );
    assert!(
        rotation["secrets_rewrapped"].as_u64() >= Some(1),
        "{rotation}"
    );

    // Reloading decrypts the re-encrypted backend key from the database.
    let path = format!("/api/admin/backends/{backend}");
    let reply = kigi
        .patch(&path, Auth::Session(&admin), json!({"weight": 2}))
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.text);
    let test = kigi
        .post(&format!("{path}/test"), Auth::Session(&admin), json!({}))
        .await;
    assert_eq!(test.json()["ok"], true, "{}", test.text);
    let reply = kigi
        .post(
            "/v1/chat/completions",
            Auth::Key(&key),
            chat_body("rot", false),
        )
        .await;
    assert_eq!(reply.json()["choices"][0]["message"]["content"], "rotated");
    let pq = kigi
        .get("/api/admin/security/pq", Auth::Session(&admin))
        .await
        .json();
    assert_eq!(pq["envelope"]["dek_version"], rotation["new_version"]);
    assert_eq!(pq["envelope"]["secrets_on_old_keys"], 0);

    let path = "/api/admin/security/audit/verify";
    let report = kigi
        .post(path, Auth::Session(&admin), json!({}))
        .await
        .json();
    assert_eq!(report["valid"], true, "{report}");
    assert!(report["signatures_verified"].as_u64() > Some(0), "{report}");
    assert!(!report["head_hash"].as_str().unwrap_or("").is_empty());
}

#[tokio::test]
async fn web_ui_is_the_built_spa_with_security_headers() {
    let kigi = Kigi::start().await;
    let reply = kigi.get("/", Auth::None).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(
        reply.text.contains(r#"<div id="app"></div>"#),
        "{}",
        reply.text
    );
    assert!(
        reply.text.contains(r#"src="/assets/index-"#),
        "{}",
        reply.text
    );
    assert!(!reply.text.contains("has not been built"));
    assert_eq!(
        reply.header("content-security-policy"),
        kigi::web::headers::CONTENT_SECURITY_POLICY
    );
    assert_eq!(reply.header("x-frame-options"), "DENY");
    assert_eq!(reply.header("x-content-type-options"), "nosniff");
    assert_eq!(reply.header("referrer-policy"), "no-referrer");

    let reply = kigi.get("/api/unknown", Auth::None).await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    assert!(reply.header("content-type").starts_with("application/json"));
    assert_eq!(reply.json()["error"]["code"], "not_found");
    let reply = kigi.get("/healthz", Auth::None).await;
    assert_eq!(reply.json()["status"], "ok");
    assert_eq!(reply.header("x-frame-options"), "DENY");
}
