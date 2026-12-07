//! End-to-end flows through the fully wired server: real auth, router,
//! quota, MCP hub, inference pipeline and mock upstreams.

mod harness;

use harness::{Auth, Kigi, anthropic_sse, chat_body, fixture, openai_upstream, sse_response};
use reqwest::StatusCode;
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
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
