//! Anthropic Messages codec: request decoding and encoding, SSE stream
//! decoding and encoding, and non-streaming message aggregation.

pub mod decode;
pub mod encode;
pub mod stream;

pub use decode::{client_betas, decode_request, set_client_betas};
pub use encode::{EncodeOptions, count_tokens_body, encode_passthrough, encode_request};
pub use stream::{MessageBuilder, StreamDecoder, StreamEncoder, aggregate_anthropic_message};

use crate::llm::{FinishReason, ProviderError};

/// `anthropic-version` sent when the backend configures none.
pub const DEFAULT_API_VERSION: &str = "2023-06-01";

/// First API version that rejects `temperature`, `top_p` and `top_k`.
pub const SAMPLING_REMOVED_VERSION: &str = "2026-10-21";

/// `max_tokens` sent when the client sets none (Anthropic requires it).
pub const DEFAULT_MAX_TOKENS: u32 = 4096;

/// Origin body key that carries the client's `anthropic-beta` header values
/// to the provider. It is never forwarded upstream as a body field.
pub const CLIENT_BETAS_KEY: &str = "kigi_client_betas";

/// Longest upstream error message kept in a [`ProviderError`].
const MAX_ERROR_MESSAGE_CHARS: usize = 300;

/// True when `api_version` no longer accepts sampling parameters.
pub fn sampling_removed(api_version: &str) -> bool {
    api_version.trim() >= SAMPLING_REMOVED_VERSION
}

/// Anthropic `stop_reason` -> IR.
pub fn finish_reason(stop_reason: &str) -> FinishReason {
    match stop_reason {
        "max_tokens" => FinishReason::Length,
        "tool_use" => FinishReason::ToolCalls,
        "stop_sequence" => FinishReason::StopSequence,
        "refusal" => FinishReason::Refusal,
        "pause_turn" => FinishReason::PauseTurn,
        _ => FinishReason::Stop,
    }
}

/// IR -> Anthropic `stop_reason`.
pub fn stop_reason(reason: &FinishReason) -> &'static str {
    match reason {
        FinishReason::Length => "max_tokens",
        FinishReason::ToolCalls => "tool_use",
        FinishReason::StopSequence => "stop_sequence",
        FinishReason::ContentFilter | FinishReason::Refusal => "refusal",
        FinishReason::PauseTurn => "pause_turn",
        FinishReason::Stop | FinishReason::Other(_) => "end_turn",
    }
}

/// Maps an Anthropic error `type` and message to a provider error.
pub fn upstream_error(error_type: &str, message: &str) -> ProviderError {
    let message = short_message(message);
    match error_type {
        "overloaded_error" => ProviderError::Overloaded(message),
        "rate_limit_error" => ProviderError::RateLimited {
            retry_after_secs: None,
            message,
        },
        "authentication_error" | "permission_error" => ProviderError::Auth(message),
        "invalid_request_error" if message.contains("prompt is too long") => {
            ProviderError::ContextLength(message)
        }
        "invalid_request_error" => ProviderError::InvalidRequest(message),
        "not_found_error" => ProviderError::ModelNotFound(message),
        "request_too_large" => ProviderError::TooLarge(message),
        "timeout_error" => ProviderError::Timeout(message),
        _ => ProviderError::Http {
            status: 500,
            message,
        },
    }
}

/// Cuts an upstream message to a short single-line summary.
pub fn short_message(message: &str) -> String {
    let line = message.replace(['\r', '\n'], " ");
    match line.char_indices().nth(MAX_ERROR_MESSAGE_CHARS) {
        Some((end, _)) => format!("{}...", &line[..end]),
        None => line,
    }
}

fn invalid(message: impl Into<String>) -> ProviderError {
    ProviderError::InvalidRequest(message.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_gate_compares_dates() {
        assert!(!sampling_removed(DEFAULT_API_VERSION));
        assert!(sampling_removed("2026-10-21"));
        assert!(sampling_removed("2027-01-01"));
    }

    #[test]
    fn stop_reasons_map_both_ways() {
        for (wire, ir) in [
            ("end_turn", FinishReason::Stop),
            ("max_tokens", FinishReason::Length),
            ("tool_use", FinishReason::ToolCalls),
            ("stop_sequence", FinishReason::StopSequence),
            ("refusal", FinishReason::Refusal),
            ("pause_turn", FinishReason::PauseTurn),
        ] {
            assert_eq!(finish_reason(wire), ir);
            assert_eq!(stop_reason(&ir), wire);
        }
        assert_eq!(finish_reason("something_new"), FinishReason::Stop);
        assert_eq!(stop_reason(&FinishReason::ContentFilter), "refusal");
    }

    #[test]
    fn error_types_map_to_provider_errors() {
        assert!(matches!(
            upstream_error("overloaded_error", "busy"),
            ProviderError::Overloaded(_)
        ));
        assert!(matches!(
            upstream_error("invalid_request_error", "prompt is too long: 300000 tokens"),
            ProviderError::ContextLength(_)
        ));
        let long = "x".repeat(1000);
        let ProviderError::Http { message, .. } = upstream_error("api_error", &long) else {
            panic!("expected http error");
        };
        assert!(message.len() < 320);
    }
}
