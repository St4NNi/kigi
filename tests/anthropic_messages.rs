//! `/v1/messages` and `/v1/messages/count_tokens` against the shared harness.

mod common;

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use axum::{Extension, Router};
use http_body_util::BodyExt;
use kigi::auth::principal::{KeyScope, Principal};
use kigi::llm::{ChatEvent, FinishReason, StreamFrame, Usage};
use serde_json::{Value, json};
use tower::ServiceExt;

use common::TestContext;

fn router(ctx: &TestContext, principal: Option<Arc<Principal>>) -> Router {
    let routes = kigi::api::v1::messages::routes();
    let routes = match principal {
        Some(principal) => routes.layer(Extension(principal)),
        None => routes,
    };
    routes.with_state(ctx.state.clone())
}

fn inference_key() -> Option<Arc<Principal>> {
    Some(common::api_key_principal(&[KeyScope::Inference]))
}

async fn post(router: Router, uri: &str, body: &str) -> (StatusCode, Option<String>, Vec<u8>) {
    let request = Request::post(uri)
        .header(header::CONTENT_TYPE, "application/json")
        .header("anthropic-beta", "interleaved-thinking-2025-05-14")
        .body(Body::from(body.to_owned()))
        .expect("request");
    let response = router.oneshot(request).await.expect("response");
    let status = response.status();
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes()
        .to_vec();
    (status, content_type, bytes)
}

fn message_body(stream: bool) -> String {
    json!({
        "model": "test-model",
        "max_tokens": 64,
        "stream": stream,
        "messages": [{"role": "user", "content": "hello world!"}]
    })
    .to_string()
}

fn json_body(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("json body")
}

#[tokio::test]
async fn returns_an_anthropic_message() {
    let ctx = TestContext::new().await;
    let (status, content_type, body) = post(
        router(&ctx, inference_key()),
        "/v1/messages",
        &message_body(false),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("application/json"));
    let message = json_body(&body);
    assert_eq!(message["type"], "message");
    assert_eq!(message["role"], "assistant");
    assert_eq!(message["model"], "test-model");
    assert_eq!(
        message["content"],
        json!([{"type": "text", "text": "hello"}])
    );
    assert_eq!(message["stop_reason"], "end_turn");
    assert_eq!(message["usage"]["input_tokens"], 10);
    assert_eq!(message["usage"]["output_tokens"], 5);
}

#[tokio::test]
async fn streams_anthropic_events() {
    let ctx = TestContext::new().await;
    let (status, content_type, body) = post(
        router(&ctx, inference_key()),
        "/v1/messages",
        &message_body(true),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(content_type.as_deref(), Some("text/event-stream"));
    let text = String::from_utf8(body).expect("utf8");
    let names: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("event: "))
        .collect();
    assert_eq!(
        names,
        [
            "message_start",
            "content_block_start",
            "content_block_delta",
            "content_block_stop",
            "message_delta",
            "message_stop"
        ]
    );
    assert!(text.contains(r#""text":"hello""#));
    assert!(text.contains(r#""stop_reason":"end_turn""#));
}

#[tokio::test]
async fn aggregates_reasoning_before_tool_calls() {
    let ctx = TestContext::new().await;
    *ctx.catalog.frames.lock().expect("frames") = vec![
        StreamFrame::event(ChatEvent::Start {
            id: "msg_test".into(),
            model: "upstream".into(),
            created: None,
        }),
        StreamFrame::events(vec![
            ChatEvent::ReasoningDelta {
                text: "think".into(),
            },
            ChatEvent::ReasoningSignature {
                signature: "sig".into(),
            },
            ChatEvent::ToolCallStart {
                index: 0,
                id: "toolu_1".into(),
                name: "lookup".into(),
            },
            ChatEvent::ToolCallDelta {
                index: 0,
                arguments: r#"{"q":"x"}"#.into(),
            },
        ]),
        StreamFrame::events(vec![
            ChatEvent::Usage(Usage {
                input_tokens: 3,
                output_tokens: 9,
                cache_read_input_tokens: 40,
                ..Usage::default()
            }),
            ChatEvent::Finish {
                reason: FinishReason::ToolCalls,
            },
        ]),
    ];
    let (status, _, body) = post(
        router(&ctx, inference_key()),
        "/v1/messages",
        &message_body(false),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let message = json_body(&body);
    assert_eq!(message["id"], "msg_test");
    assert_eq!(
        message["content"],
        json!([
            {"type": "thinking", "thinking": "think", "signature": "sig"},
            {"type": "tool_use", "id": "toolu_1", "name": "lookup", "input": {"q": "x"}}
        ])
    );
    assert_eq!(message["stop_reason"], "tool_use");
    assert_eq!(message["usage"]["cache_read_input_tokens"], 40);
}

#[tokio::test]
async fn counts_tokens() {
    let ctx = TestContext::new().await;
    let body = json!({
        "model": "test-model",
        "messages": [{"role": "user", "content": "hello world!"}]
    })
    .to_string();
    let (status, _, body) = post(
        router(&ctx, inference_key()),
        "/v1/messages/count_tokens",
        &body,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(json_body(&body), json!({"input_tokens": 3}));
}

#[tokio::test]
async fn errors_use_the_anthropic_format() {
    let ctx = TestContext::new().await;
    let cases = [
        (
            inference_key(),
            "{not json".to_owned(),
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
        ),
        (
            inference_key(),
            json!({"model": "test-model", "messages": [{"role": "robot", "content": "x"}]})
                .to_string(),
            StatusCode::BAD_REQUEST,
            "invalid_request_error",
        ),
        (
            inference_key(),
            json!({"model": "missing", "messages": []}).to_string(),
            StatusCode::NOT_FOUND,
            "not_found_error",
        ),
        (
            None,
            message_body(false),
            StatusCode::UNAUTHORIZED,
            "authentication_error",
        ),
        (
            Some(common::api_key_principal(&[KeyScope::Mcp])),
            message_body(false),
            StatusCode::FORBIDDEN,
            "permission_error",
        ),
    ];
    for (principal, body, expected_status, expected_type) in cases {
        let (status, _, bytes) = post(router(&ctx, principal), "/v1/messages", &body).await;
        assert_eq!(status, expected_status, "{body}");
        let error = json_body(&bytes);
        assert_eq!(error["type"], "error");
        assert_eq!(error["error"]["type"], expected_type, "{body}");
    }
}
