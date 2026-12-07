//! `POST /v1/embeddings`.
//! Owned by the inference pipeline and Lite Chat workstream.

use axum::Json;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::extract::rejection::BytesRejection;
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};

use super::chat::{bad, opt_str, opt_u32, read_object, required_str, split_fields};
use crate::api::errors::ApiError;
use crate::api::extract::{RequestContext, RequireInferenceScope};
use crate::error::AppError;
use crate::llm::{Dialect, EmbedInput, EmbedRequest, EncodingFormat};
use crate::state::{AppState, InferenceContext, McpMode, UsageEndpoint};

const EMBED_ORIGIN_FIELDS: &[&str] = &["model", "input", "encoding_format", "dimensions", "user"];

pub fn routes() -> Router<AppState> {
    Router::new().route("/v1/embeddings", post(embeddings))
}

fn token_ids(items: &[Value]) -> Option<Vec<u32>> {
    items
        .iter()
        .map(|item| item.as_u64().and_then(|id| u32::try_from(id).ok()))
        .collect()
}

/// A string, an array of strings, an array of token IDs or an array of
/// token ID arrays.
fn decode_input(value: Option<&Value>) -> Result<Vec<EmbedInput>, AppError> {
    let items = match value {
        Some(Value::String(text)) => return Ok(vec![EmbedInput::Text(text.clone())]),
        Some(Value::Array(items)) if !items.is_empty() => items,
        _ => return Err(bad("`input` must be a string or a non-empty array")),
    };
    if items.iter().all(Value::is_number) {
        let tokens = token_ids(items).ok_or_else(|| bad("token IDs must be unsigned integers"))?;
        return Ok(vec![EmbedInput::Tokens(tokens)]);
    }
    items
        .iter()
        .map(|item| match item {
            Value::String(text) => Ok(EmbedInput::Text(text.clone())),
            Value::Array(tokens) => token_ids(tokens)
                .map(EmbedInput::Tokens)
                .ok_or_else(|| bad("token IDs must be unsigned integers")),
            _ => Err(bad("`input` items must be strings or token arrays")),
        })
        .collect()
}

pub fn decode_embed_request(object: &Map<String, Value>) -> Result<EmbedRequest, AppError> {
    let encoding_format = match opt_str(object, "encoding_format")?.as_deref() {
        None | Some("float") => EncodingFormat::Float,
        Some("base64") => EncodingFormat::Base64,
        Some(other) => return Err(bad(format!("unsupported `encoding_format` `{other}`"))),
    };
    let (origin, _) = split_fields(object, Dialect::OpenAi, EMBED_ORIGIN_FIELDS, &[]);
    Ok(EmbedRequest {
        model: required_str(object, "model")?,
        input: decode_input(object.get("input"))?,
        dimensions: opt_u32(object, "dimensions")?,
        encoding_format,
        user: opt_str(object, "user")?,
        origin: Some(origin),
    })
}

/// Floats as a JSON array, or base64 of little-endian `f32` bytes.
fn vector_json(vector: &[f32], format: EncodingFormat) -> Value {
    match format {
        EncodingFormat::Float => json!(vector),
        EncodingFormat::Base64 => {
            let bytes: Vec<u8> = vector.iter().flat_map(|v| v.to_le_bytes()).collect();
            json!(STANDARD.encode(bytes))
        }
    }
}

async fn embeddings(
    State(state): State<AppState>,
    RequireInferenceScope(principal): RequireInferenceScope,
    context: RequestContext,
    body: Result<Bytes, BytesRejection>,
) -> Result<Json<Value>, ApiError> {
    let request = read_object(body)
        .and_then(|object| decode_embed_request(&object))
        .map_err(ApiError::openai)?;
    let (model, format) = (request.model.clone(), request.encoding_format);
    let ctx = InferenceContext {
        principal,
        request_id: context.request_id,
        client_dialect: Dialect::OpenAi,
        endpoint: UsageEndpoint::Embeddings,
        client_ip: context.client_ip,
        mcp: McpMode::Off,
    };
    let response = state
        .inference
        .embed(ctx, request)
        .await
        .map_err(ApiError::openai)?;
    let data: Vec<Value> = response
        .data
        .iter()
        .map(|embedding| {
            json!({
                "object": "embedding",
                "index": embedding.index,
                "embedding": vector_json(&embedding.vector, format),
            })
        })
        .collect();
    let prompt_tokens = response.usage.total_input_tokens();
    Ok(Json(json!({
        "object": "list",
        "data": data,
        "model": model,
        "usage": {"prompt_tokens": prompt_tokens, "total_tokens": prompt_tokens},
    })))
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;

    use super::super::chat::test_support::*;
    use super::*;
    use crate::auth::principal::KeyScope;
    use crate::inference::service::testkit::*;

    #[tokio::test]
    async fn returns_float_and_base64_embeddings() {
        let harness = Harness::chat(Vec::new(), Vec::new());
        let app = app(
            harness.state().await,
            routes(),
            key_principal(&[KeyScope::Inference]),
        );
        let body = json!({"model": "embed-model", "input": ["a", "b"]});
        let (status, _, bytes) = post_body(&app, "/v1/embeddings", body).await;
        assert_eq!(status, StatusCode::OK);
        let list = json(&bytes);
        assert_eq!(list["object"], "list");
        assert_eq!(list["model"], "embed-model");
        assert_eq!(list["data"][1]["index"], 1);
        assert_eq!(list["data"][0]["embedding"], json!([0.5, -1.0]));
        assert_eq!(list["usage"]["prompt_tokens"], 3);

        let body = json!({"model": "embed-model", "input": "a", "encoding_format": "base64"});
        let (_, _, bytes) = post_body(&app, "/v1/embeddings", body).await;
        let encoded = json(&bytes)["data"][0]["embedding"]
            .as_str()
            .map(str::to_owned)
            .expect("base64");
        let raw = STANDARD.decode(encoded).expect("decode");
        assert_eq!(&raw[..4], &0.5f32.to_le_bytes());
    }

    #[test]
    fn decodes_every_input_shape() {
        let decode = |input: Value| decode_input(Some(&input));
        assert_eq!(decode(json!("x")).expect("text").len(), 1);
        assert_eq!(
            decode(json!([1, 2])).expect("tokens"),
            vec![EmbedInput::Tokens(vec![1, 2])]
        );
        assert_eq!(decode(json!([[1], [2]])).expect("token lists").len(), 2);
        assert!(decode(json!([])).is_err());
        assert!(decode(json!([{"a": 1}])).is_err());
        assert!(decode(json!([-1])).is_err());
    }
}
