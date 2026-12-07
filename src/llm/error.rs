//! Provider (upstream) errors with retry and circuit breaker semantics.

use serde::{Deserialize, Serialize};

/// Errors from a backend call. Messages are short summaries; they must never
/// contain request bodies, API keys or full upstream responses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum ProviderError {
    /// TCP/TLS connect failure or connection reset before a response.
    #[error("connection failed: {0}")]
    Connect(String),
    /// Connect, first byte, idle or total timeout.
    #[error("timed out: {0}")]
    Timeout(String),
    /// The network guard refused the destination.
    #[error("destination blocked: {0}")]
    Blocked(String),
    /// Upstream HTTP error status not covered by a more specific variant.
    #[error("upstream returned HTTP {status}: {message}")]
    Http { status: u16, message: String },
    /// Upstream 429.
    #[error("upstream rate limited: {message}")]
    RateLimited {
        retry_after_secs: Option<u64>,
        message: String,
    },
    /// Upstream overloaded (Anthropic 529, or 503 with an overload body).
    #[error("upstream overloaded: {0}")]
    Overloaded(String),
    /// Upstream rejected the backend's credentials (401/403).
    #[error("upstream authentication failed")]
    Auth(String),
    /// Upstream 400-class rejection of the request itself.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    #[error("context length exceeded: {0}")]
    ContextLength(String),
    #[error("model not found upstream: {0}")]
    ModelNotFound(String),
    #[error("blocked by upstream content filter: {0}")]
    ContentFilter(String),
    /// The request uses a feature this backend or dialect cannot express.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// Malformed upstream response or stream.
    #[error("invalid upstream response: {0}")]
    Decode(String),
    /// An SSE event, NDJSON line or whole response exceeded its size limit.
    #[error("upstream response too large: {0}")]
    TooLarge(String),
    /// No enabled, healthy route could serve the model.
    #[error("no available backend: {0}")]
    NoRoute(String),
    #[error("request cancelled")]
    Cancelled,
    #[error("internal provider error: {0}")]
    Internal(String),
}

impl ProviderError {
    /// Safe to retry on another attempt or route, provided no output has been
    /// sent to the client yet.
    pub fn retryable(&self) -> bool {
        match self {
            Self::Connect(_)
            | Self::Timeout(_)
            | Self::RateLimited { .. }
            | Self::Overloaded(_) => true,
            Self::Http { status, .. } => matches!(status, 500 | 502 | 503 | 504),
            _ => false,
        }
    }

    /// Counts as a backend failure for the circuit breaker.
    pub fn trips_breaker(&self) -> bool {
        match self {
            Self::Connect(_) | Self::Timeout(_) | Self::Overloaded(_) | Self::Auth(_) => true,
            Self::Decode(_) => true,
            Self::Http { status, .. } => *status >= 500,
            _ => false,
        }
    }

    /// Status code to return to the client.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::Connect(_) | Self::Decode(_) | Self::Auth(_) | Self::Blocked(_) => 502,
            Self::Timeout(_) => 504,
            Self::Http { status, .. } if (400..500).contains(status) => *status,
            Self::Http { .. } => 502,
            Self::RateLimited { .. } => 429,
            Self::Overloaded(_) | Self::NoRoute(_) => 503,
            Self::InvalidRequest(_) | Self::ContextLength(_) | Self::Unsupported(_) => 400,
            Self::ContentFilter(_) => 400,
            Self::ModelNotFound(_) => 404,
            Self::TooLarge(_) => 502,
            Self::Cancelled => 499,
            Self::Internal(_) => 500,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::Connect(_) => "upstream_connect_error",
            Self::Timeout(_) => "upstream_timeout",
            Self::Blocked(_) => "network_blocked",
            Self::Http { .. } => "upstream_error",
            Self::RateLimited { .. } => "upstream_rate_limited",
            Self::Overloaded(_) => "upstream_overloaded",
            Self::Auth(_) => "upstream_auth_error",
            Self::InvalidRequest(_) => "invalid_request",
            Self::ContextLength(_) => "context_length_exceeded",
            Self::ModelNotFound(_) => "model_not_found",
            Self::ContentFilter(_) => "content_filter",
            Self::Unsupported(_) => "unsupported",
            Self::Decode(_) => "upstream_decode_error",
            Self::TooLarge(_) => "upstream_too_large",
            Self::NoRoute(_) => "no_available_backend",
            Self::Cancelled => "cancelled",
            Self::Internal(_) => "internal_error",
        }
    }

    /// Client-facing message. Backend credential and internal details stay out.
    pub fn public_message(&self) -> String {
        match self {
            Self::Auth(_) => "upstream authentication failed".to_owned(),
            Self::Internal(_) => "internal provider error".to_owned(),
            Self::Blocked(_) => "upstream destination blocked by network policy".to_owned(),
            other => other.to_string(),
        }
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited {
                retry_after_secs, ..
            } => *retry_after_secs,
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_and_breaker_semantics() {
        assert!(ProviderError::Connect("x".into()).retryable());
        assert!(ProviderError::Connect("x".into()).trips_breaker());
        let rate = ProviderError::RateLimited {
            retry_after_secs: Some(3),
            message: "slow down".into(),
        };
        assert!(rate.retryable() && !rate.trips_breaker());
        assert_eq!(rate.retry_after_secs(), Some(3));
        let bad = ProviderError::InvalidRequest("bad".into());
        assert!(!bad.retryable() && !bad.trips_breaker());
        assert_eq!(bad.status_code(), 400);
        let http503 = ProviderError::Http {
            status: 503,
            message: "unavailable".into(),
        };
        assert!(http503.retryable() && http503.trips_breaker());
        let http404 = ProviderError::Http {
            status: 404,
            message: "nope".into(),
        };
        assert!(!http404.retryable() && !http404.trips_breaker());
        assert_eq!(http404.status_code(), 404);
    }

    #[test]
    fn serializes_every_variant_shape() {
        for err in [
            ProviderError::Connect("refused".into()),
            ProviderError::Http {
                status: 502,
                message: "bad gateway".into(),
            },
            ProviderError::RateLimited {
                retry_after_secs: None,
                message: "slow".into(),
            },
            ProviderError::Cancelled,
        ] {
            let json = serde_json::to_value(&err).expect("serialize");
            assert!(json["kind"].is_string());
            let back: ProviderError = serde_json::from_value(json).expect("deserialize");
            assert_eq!(back, err);
        }
    }

    #[test]
    fn auth_details_stay_private() {
        let err = ProviderError::Auth("key sk-123 rejected".into());
        assert!(!err.public_message().contains("sk-123"));
        assert!(!err.to_string().contains("sk-123"));
    }
}
