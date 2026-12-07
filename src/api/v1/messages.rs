//! `POST /v1/messages`, `POST /v1/messages/count_tokens` (Anthropic Messages).

use std::convert::Infallible;
use std::sync::Arc;

use axum::body::{Body, Bytes};
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use futures::StreamExt;
use serde_json::{Value, json};

use crate::api::errors::{ApiError, anthropic_error_body};
use crate::api::extract::{RequestContext, RequireInferenceScope};
use crate::auth::principal::Principal;
use crate::dialect::anthropic::{self, StreamEncoder};
use crate::dialect::sse;
use crate::error::AppError;
use crate::llm::{ChatRequest, Dialect, ProviderError};
use crate::state::{AppState, InferenceContext, InferenceStream, McpMode, UsageEndpoint};

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/messages", post(create_message))
        .route("/v1/messages/count_tokens", post(count_tokens))
}

async fn create_message(
    State(state): State<AppState>,
    RequireInferenceScope(principal): RequireInferenceScope,
    context: RequestContext,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let request = decode(&headers, body)?;
    let stream = request.stream;
    let ctx = inference_context(principal, context, UsageEndpoint::Messages);
    let response = state
        .inference
        .chat(ctx, request)
        .await
        .map_err(ApiError::anthropic)?;
    if stream {
        return Ok(event_stream(response));
    }
    let message = anthropic::aggregate_anthropic_message(response.stream, &response.model)
        .await
        .map_err(|err| ApiError::anthropic(AppError::Upstream(err)))?;
    Ok(Json(message).into_response())
}

async fn count_tokens(
    State(state): State<AppState>,
    RequireInferenceScope(principal): RequireInferenceScope,
    context: RequestContext,
    headers: HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    let request = decode(&headers, body)?;
    let ctx = inference_context(principal, context, UsageEndpoint::CountTokens);
    let count = state
        .inference
        .count_tokens(ctx, request)
        .await
        .map_err(ApiError::anthropic)?;
    Ok(Json(json!({"input_tokens": count.input_tokens})))
}

fn decode(
    headers: &HeaderMap,
    body: Result<Bytes, BytesRejection>,
) -> Result<ChatRequest, ApiError> {
    let body = body
        .map_err(|rejection| ApiError::anthropic(AppError::bad_request(rejection.body_text())))?;
    let mut value: Value = serde_json::from_slice(&body).map_err(|_| {
        ApiError::anthropic(AppError::bad_request("request body is not valid JSON"))
    })?;
    let betas = headers
        .get_all("anthropic-beta")
        .iter()
        .filter_map(|value| value.to_str().ok());
    anthropic::set_client_betas(&mut value, betas);
    anthropic::decode_request(value).map_err(|err| {
        ApiError::anthropic(match err {
            ProviderError::InvalidRequest(message) => AppError::BadRequest(message),
            other => AppError::Upstream(other),
        })
    })
}

fn inference_context(
    principal: Arc<Principal>,
    context: RequestContext,
    endpoint: UsageEndpoint,
) -> InferenceContext {
    InferenceContext {
        principal,
        request_id: context.request_id,
        client_dialect: Dialect::Anthropic,
        endpoint,
        client_ip: context.client_ip,
        mcp: McpMode::Off,
    }
}

/// Anthropic SSE for the client; a mid-stream failure ends with `event: error`.
fn event_stream(response: InferenceStream) -> Response {
    let mut upstream = response.stream;
    let mut encoder = StreamEncoder::new(response.model);
    let body = async_stream::stream! {
        let mut failed = false;
        while let Some(item) = upstream.next().await {
            match item {
                Ok(frame) => {
                    for bytes in encoder.encode(&frame) {
                        yield Ok::<Bytes, Infallible>(bytes);
                    }
                }
                Err(err) => {
                    let body = anthropic_error_body(&AppError::Upstream(err));
                    yield Ok(sse::encode_json(Some("error"), &body));
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            for bytes in encoder.finish() {
                yield Ok(bytes);
            }
        }
    };
    let mut response = Body::from_stream(body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}
