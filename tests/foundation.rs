//! Cross-module checks of the foundation wiring.

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use futures::StreamExt;
use http_body_util::BodyExt;
use kigi::auth::principal::KeyScope;
use kigi::ids::RequestId;
use kigi::llm::{ChatRequest, Dialect, Message, Role};
use kigi::state::{
    AuditActor, AuditEvent, AuditOutcome, InferenceContext, McpMode, SecretPurpose, UsageEndpoint,
};
use secrecy::{ExposeSecret, SecretString};
use tower::ServiceExt;

use common::TestContext;

#[tokio::test]
async fn harness_wires_real_crypto_services() {
    let ctx = TestContext::new().await;
    let id = ctx
        .state
        .secrets
        .put(
            SecretPurpose::BackendApiKey,
            SecretString::from("sk-harness"),
        )
        .await
        .expect("put");
    assert_eq!(
        ctx.state
            .secrets
            .get(&id)
            .await
            .expect("get")
            .expose_secret(),
        "sk-harness"
    );

    ctx.state
        .audit
        .record(AuditEvent::new(
            AuditActor::system(),
            "test.event",
            AuditOutcome::Success,
        ))
        .await
        .expect("audit");
    let status = ctx.state.pq.status().await.expect("pq status");
    assert!(status.envelope.enabled && status.audit.enabled);
    assert_eq!(status.audit.entries_signed, 1);
    assert!(ctx.state.pq.verify_audit().await.expect("verify").valid);
}

#[tokio::test]
async fn fake_inference_streams_scripted_frames() {
    let ctx = TestContext::new().await;
    let request = ChatRequest {
        model: "test-model".into(),
        messages: vec![Message::text(Role::User, "hi")],
        ..ChatRequest::default()
    };
    let inference_ctx = InferenceContext {
        principal: common::api_key_principal(&[KeyScope::Inference]),
        request_id: RequestId::new_v7(),
        client_dialect: Dialect::OpenAi,
        endpoint: UsageEndpoint::Chat,
        client_ip: None,
        mcp: McpMode::Off,
    };
    let response = ctx
        .state
        .inference
        .chat(inference_ctx, request)
        .await
        .expect("chat");
    let frames: Vec<_> = response.stream.collect().await;
    assert_eq!(frames.len(), 3);
    assert!(frames.iter().all(Result::is_ok));
}

#[tokio::test]
async fn auth_middleware_stubs_fail_closed() {
    use axum::Router;
    use axum::middleware::from_fn_with_state;
    use axum::routing::post;

    let ctx = TestContext::new().await;
    let app = Router::new()
        .route("/v1/chat/completions", post(|| async { "reached handler" }))
        .route_layer(from_fn_with_state(
            ctx.state.clone(),
            kigi::auth::middleware::require_api_key,
        ))
        .layer(from_fn_with_state(
            ctx.state.clone(),
            kigi::api::extract::client_context,
        ))
        .with_state(ctx.state.clone());
    let response = app
        .oneshot(
            Request::post("/v1/chat/completions")
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().contains_key("x-request-id"));
    let body = response
        .into_body()
        .collect()
        .await
        .expect("body")
        .to_bytes();
    let json: serde_json::Value = serde_json::from_slice(&body).expect("json");
    assert_eq!(json["error"]["type"], "authentication_error");
}

#[tokio::test]
async fn full_router_builds() {
    let ctx = TestContext::new().await;
    let app = kigi::api::router(ctx.state.clone());
    let response = app
        .oneshot(
            Request::get("/api/nothing-here")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}
