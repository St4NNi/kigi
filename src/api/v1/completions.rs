//! `POST /v1/completions` (legacy OpenAI text completions).
//! Owned by the inference pipeline and Lite Chat workstream.

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use serde_json::{Map, Value, json};

use super::chat::{
    EventEncoder, bad, finish_reason, include_usage, max_tokens, openai_sse, opt_bool, opt_f64,
    opt_i64, opt_str, read_object, required_str, single_choice, split_fields, stop_sequences,
    usage_json,
};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireInferenceScope};
use crate::dialect::sse::{done_frame, encode_json};
use crate::error::AppError;
use crate::inference::aggregate::aggregate_chat_stream;
use crate::llm::{ChatEvent, CompleteRequest, Dialect, Usage};
use crate::state::{AppState, InferenceContext, InferenceStream, McpMode, UsageEndpoint};

/// Completion fields forwarded in a same-dialect passthrough body.
const COMPLETION_ORIGIN_FIELDS: &[&str] = &[
    "model",
    "prompt",
    "suffix",
    "max_tokens",
    "temperature",
    "top_p",
    "n",
    "best_of",
    "stop",
    "seed",
    "presence_penalty",
    "frequency_penalty",
    "logit_bias",
    "logprobs",
    "echo",
    "stream",
    "stream_options",
    "user",
];

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/completions", post(completions))
}

/// One prompt string (or a one-element array of strings).
fn prompt(object: &Map<String, Value>) -> Result<String, AppError> {
    match object.get("prompt") {
        Some(Value::String(prompt)) => Ok(prompt.clone()),
        Some(Value::Array(items)) if items.len() == 1 => items[0]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| bad("token prompts are not supported")),
        Some(Value::Array(_)) => Err(bad("only one prompt per request is supported")),
        _ => Err(bad("`prompt` must be a string")),
    }
}

pub fn decode_completion_request(object: &Map<String, Value>) -> Result<CompleteRequest, AppError> {
    single_choice(object, "n")?;
    single_choice(object, "best_of")?;
    let (origin, extra) = split_fields(object, Dialect::OpenAi, COMPLETION_ORIGIN_FIELDS, &[]);
    Ok(CompleteRequest {
        model: required_str(object, "model")?,
        prompt: prompt(object)?,
        suffix: opt_str(object, "suffix")?,
        max_tokens: max_tokens(object)?,
        temperature: opt_f64(object, "temperature")?,
        top_p: opt_f64(object, "top_p")?,
        stop: stop_sequences(object)?,
        seed: opt_i64(object, "seed")?,
        presence_penalty: opt_f64(object, "presence_penalty")?,
        frequency_penalty: opt_f64(object, "frequency_penalty")?,
        echo: opt_bool(object, "echo")?,
        stream: opt_bool(object, "stream")?,
        include_usage: include_usage(object)?,
        user: opt_str(object, "user")?,
        extra,
        origin: Some(origin),
    })
}

/// Encodes events as `text_completion` chunks.
struct TextEncoder {
    id: String,
    created: i64,
    model: String,
    include_usage: bool,
    usage: Usage,
    started: bool,
}

impl TextEncoder {
    fn chunk(&self, text: &str, finish: Option<String>) -> Bytes {
        encode_json(
            None,
            &json!({
                "id": self.id,
                "object": "text_completion",
                "created": self.created,
                "model": self.model,
                "choices": [{"text": text, "index": 0, "logprobs": null, "finish_reason": finish}],
            }),
        )
    }
}

impl EventEncoder for TextEncoder {
    fn encode(&mut self, event: ChatEvent, out: &mut Vec<Bytes>) {
        match event {
            ChatEvent::Start { id, created, .. } if !self.started => {
                if !id.is_empty() {
                    self.id = id;
                }
                if let Some(created) = created {
                    self.created = created;
                }
            }
            ChatEvent::TextDelta { text } => {
                self.started = true;
                out.push(self.chunk(&text, None));
            }
            ChatEvent::Usage(usage) => self.usage.merge_cumulative(&usage),
            ChatEvent::Finish { reason } => {
                self.started = true;
                out.push(self.chunk("", Some(finish_reason(&reason))));
            }
            _ => {}
        }
    }

    fn finish(&self, out: &mut Vec<Bytes>) {
        if self.include_usage {
            out.push(encode_json(
                None,
                &json!({
                    "id": self.id,
                    "object": "text_completion",
                    "created": self.created,
                    "model": self.model,
                    "choices": [],
                    "usage": usage_json(&self.usage),
                }),
            ));
        }
        out.push(done_frame());
    }
}

async fn complete_text(response: InferenceStream, id: String, now: i64) -> Result<Value, AppError> {
    let text = aggregate_chat_stream(response.stream, &response.model).await?;
    Ok(json!({
        "id": if text.id.is_empty() { id } else { text.id.clone() },
        "object": "text_completion",
        "created": text.created.unwrap_or(now),
        "model": text.model,
        "choices": [{
            "text": text.text,
            "index": 0,
            "logprobs": null,
            "finish_reason": finish_reason(&text.finish_reason),
        }],
        "usage": usage_json(&text.usage),
    }))
}

async fn completions(
    State(state): State<AppState>,
    RequireInferenceScope(principal): RequireInferenceScope,
    context: RequestContext,
    body: Result<Bytes, BytesRejection>,
) -> Result<Response, ApiError> {
    let request = read_object(body)
        .and_then(|object| decode_completion_request(&object))
        .map_err(ApiError::openai)?;
    let (stream, include_usage) = (request.stream, request.include_usage);
    let ctx = InferenceContext {
        principal,
        request_id: context.request_id.clone(),
        client_dialect: Dialect::OpenAi,
        endpoint: UsageEndpoint::Completions,
        client_ip: context.client_ip,
        mcp: McpMode::Off,
    };
    let response = state
        .inference
        .complete(ctx, request)
        .await
        .map_err(ApiError::openai)?;
    let id = format!("cmpl-{}", context.request_id);
    let now = state.clock.now_unix();
    if stream {
        let encoder = TextEncoder {
            id,
            created: now,
            model: response.model.clone(),
            include_usage,
            usage: Usage::default(),
            started: false,
        };
        return Ok(openai_sse(response, encoder));
    }
    let body = complete_text(response, id, now)
        .await
        .map_err(ApiError::openai)?;
    Ok(Json(body).into_response())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::super::chat::test_support::*;
    use super::*;
    use crate::auth::principal::KeyScope;
    use crate::inference::service::testkit::*;

    async fn app_for(harness: &Harness) -> axum::Router {
        app(
            harness.state().await,
            routes(),
            key_principal(&[KeyScope::Inference]),
        )
    }

    #[tokio::test]
    async fn non_streaming_returns_a_text_completion() {
        let harness = Harness::chat(vec![text_reply("ever after")], Vec::new());
        let app = app_for(&harness).await;
        let body = json!({"model": "test-model", "prompt": ["once upon"], "max_tokens": 9});
        let (status, _, bytes) = post_body(&app, "/v1/completions", body).await;
        assert_eq!(status, StatusCode::OK);
        let json = json(&bytes);
        assert_eq!(json["object"], "text_completion");
        assert_eq!(json["choices"][0]["text"], "ever after");
        assert_eq!(json["choices"][0]["finish_reason"], "stop");
        assert_eq!(json["usage"]["completion_tokens"], 5);
        assert_eq!(harness.catalog.requests()[0].0.max_tokens, Some(9));
    }

    #[tokio::test]
    async fn streaming_emits_text_chunks_then_done() {
        let harness = Harness::chat(vec![text_reply("ever after")], Vec::new());
        let app = app_for(&harness).await;
        let body = json!({
            "model": "test-model",
            "prompt": "once upon",
            "stream": true,
            "stream_options": {"include_usage": true},
        });
        let (status, _, bytes) = post_body(&app, "/v1/completions", body).await;
        assert_eq!(status, StatusCode::OK);
        let data = sse_data(&bytes);
        assert_eq!(data.len(), 4);
        let first: Value = serde_json::from_str(&data[0]).expect("chunk");
        assert_eq!(first["choices"][0]["text"], "ever after");
        assert_eq!(first["id"], "chatcmpl-1");
        let last: Value = serde_json::from_str(&data[1]).expect("chunk");
        assert_eq!(last["choices"][0]["finish_reason"], "stop");
        let usage: Value = serde_json::from_str(&data[2]).expect("usage");
        assert_eq!(usage["usage"]["prompt_tokens"], 10);
        assert_eq!(data[3], "[DONE]");
    }

    #[tokio::test]
    async fn rejects_several_prompts_and_choices() {
        let harness = Harness::chat(vec![text_reply("x")], Vec::new());
        let app = app_for(&harness).await;
        for body in [
            json!({"model": "test-model", "prompt": ["a", "b"]}),
            json!({"model": "test-model", "prompt": "a", "n": 3}),
            json!({"model": "test-model", "prompt": [1, 2]}),
        ] {
            let (status, _, bytes) = post_body(&app, "/v1/completions", body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            assert_eq!(json(&bytes)["error"]["type"], "invalid_request_error");
        }
        assert!(harness.catalog.requests().is_empty());
    }
}
