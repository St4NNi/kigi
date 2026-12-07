//! Provider (upstream) errors with retry and circuit breaker semantics.

use serde::{Deserialize, Serialize};

/// Replaces removed credentials in upstream messages.
const REDACTED: &str = "[redacted]";

/// Names whose `:` or `=` value is a credential, longest first.
const KEY_NAMES: [&str; 4] = ["x-api-key", "api-key", "api_key", "apikey"];

/// Removes `secret` (the backend's API key) and common credential shapes
/// (`Bearer` tokens, `sk-` keys, `api-key` values) from an upstream message.
pub fn redact_secret(message: &str, secret: Option<&str>) -> String {
    match secret.filter(|secret| !secret.is_empty()) {
        Some(secret) => scrub_credentials(&message.replace(secret, REDACTED)),
        None => scrub_credentials(message),
    }
}

fn token_len(bytes: &[u8], start: usize) -> usize {
    let token = |b: &&u8| b.is_ascii_alphanumeric() || b"-_.~+/=".contains(*b);
    bytes
        .get(start..)
        .map_or(0, |rest| rest.iter().take_while(token).count())
}

fn starts_with_word(bytes: &[u8], at: usize, word: &str) -> bool {
    bytes
        .get(at..at + word.len())
        .is_some_and(|found| found.eq_ignore_ascii_case(word.as_bytes()))
}

/// A credential starting at `at`: bytes kept before the placeholder and the
/// bytes it covers in total.
fn credential_at(bytes: &[u8], at: usize) -> Option<(usize, usize)> {
    if starts_with_word(bytes, at, "bearer") {
        let rest = bytes.get(at + 6..)?;
        let gap = rest
            .iter()
            .take_while(|b| matches!(b, b' ' | b'\t'))
            .count();
        let token = token_len(bytes, at + 6 + gap);
        return (gap > 0 && token > 0).then_some((6 + gap, 6 + gap + token));
    }
    if starts_with_word(bytes, at, "sk-") {
        let token = token_len(bytes, at + 3);
        return (token > 0).then_some((0, 3 + token));
    }
    let name = KEY_NAMES
        .iter()
        .find(|name| starts_with_word(bytes, at, name))?;
    let mut end = at + name.len();
    let mut separated = false;
    while let Some(&byte) = bytes.get(end) {
        match byte {
            b'"' | b'\'' | b' ' | b'\t' => {}
            b':' | b'=' if !separated => separated = true,
            _ => break,
        }
        end += 1;
    }
    let token = token_len(bytes, end);
    (separated && token > 0).then_some((end - at, end - at + token))
}

fn scrub_credentials(message: &str) -> String {
    let bytes = message.as_bytes();
    let mut out = String::with_capacity(message.len());
    let (mut at, mut copied) = (0, 0);
    while at < bytes.len() {
        let boundary = at == 0 || !bytes[at - 1].is_ascii_alphanumeric();
        match credential_at(bytes, at).filter(|_| boundary) {
            Some((keep, covered)) => {
                // Credentials start and end on ASCII bytes, so these are
                // character boundaries.
                out.push_str(&message[copied..at + keep]);
                out.push_str(REDACTED);
                at += covered;
                copied = at;
            }
            None => at += 1,
        }
    }
    out.push_str(&message[copied..]);
    out
}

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

    /// Client-facing message. Backend credentials, internal details and
    /// upstream server error bodies stay out.
    pub fn public_message(&self) -> String {
        match self {
            Self::Auth(_) => "upstream authentication failed".to_owned(),
            Self::Internal(_) => "internal provider error".to_owned(),
            Self::Blocked(_) => "upstream destination blocked by network policy".to_owned(),
            Self::Overloaded(_) => "upstream overloaded".to_owned(),
            Self::Http { status, .. } if *status >= 500 => {
                format!("upstream returned HTTP {status}")
            }
            other => redact_secret(&other.to_string(), None),
        }
    }

    /// The same error with `secret` and credential shapes removed from its
    /// message. Applied to every error an upstream call returns.
    pub fn redacted(self, secret: Option<&str>) -> Self {
        let clean = |message: String| redact_secret(&message, secret);
        match self {
            Self::Connect(message) => Self::Connect(clean(message)),
            Self::Timeout(message) => Self::Timeout(clean(message)),
            Self::Blocked(message) => Self::Blocked(clean(message)),
            Self::Http { status, message } => Self::Http {
                status,
                message: clean(message),
            },
            Self::RateLimited {
                retry_after_secs,
                message,
            } => Self::RateLimited {
                retry_after_secs,
                message: clean(message),
            },
            Self::Overloaded(message) => Self::Overloaded(clean(message)),
            Self::Auth(message) => Self::Auth(clean(message)),
            Self::InvalidRequest(message) => Self::InvalidRequest(clean(message)),
            Self::ContextLength(message) => Self::ContextLength(clean(message)),
            Self::ModelNotFound(message) => Self::ModelNotFound(clean(message)),
            Self::ContentFilter(message) => Self::ContentFilter(clean(message)),
            Self::Unsupported(message) => Self::Unsupported(clean(message)),
            Self::Decode(message) => Self::Decode(clean(message)),
            Self::TooLarge(message) => Self::TooLarge(clean(message)),
            Self::NoRoute(message) => Self::NoRoute(clean(message)),
            Self::Cancelled => Self::Cancelled,
            Self::Internal(message) => Self::Internal(clean(message)),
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
    fn credentials_are_redacted_from_messages() {
        let key = "local-key-0123456789";
        let message = format!(
            "key {key} rejected; Authorization: Bearer eyJhbGciOi.payload; sk-ant-abc_123; \
             x-api-key: \"k-999\"; api_key=zzz; task-force desk-lamp; Bearer"
        );
        let clean = redact_secret(&message, Some(key));
        for secret in [key, "eyJhbGciOi", "sk-ant", "k-999", "zzz"] {
            assert!(!clean.contains(secret), "{clean}");
        }
        assert!(clean.contains("Bearer [redacted]"), "{clean}");
        assert!(clean.contains("x-api-key: \"[redacted]\""), "{clean}");
        assert!(clean.contains("task-force desk-lamp; Bearer"), "{clean}");
        assert_eq!(redact_secret("Grüße, sk-é", None), "Grüße, sk-é");

        let err = ProviderError::RateLimited {
            retry_after_secs: Some(1),
            message: format!("slow down {key}"),
        }
        .redacted(Some(key));
        assert!(!format!("{err:?}").contains(key));
        assert_eq!(err.retry_after_secs(), Some(1));
    }

    #[test]
    fn server_errors_have_stable_public_messages() {
        let err = ProviderError::Http {
            status: 502,
            message: "upstream body with internal details".into(),
        };
        assert_eq!(err.public_message(), "upstream returned HTTP 502");
        let busy = ProviderError::Overloaded("node 7 overloaded".into());
        assert_eq!(busy.public_message(), "upstream overloaded");
        let bad = ProviderError::InvalidRequest("api-key: abc123 is malformed".into());
        assert_eq!(
            bad.public_message(),
            "invalid request: api-key: [redacted] is malformed"
        );
    }

    #[test]
    fn auth_details_stay_private() {
        let err = ProviderError::Auth("key sk-123 rejected".into());
        assert!(!err.public_message().contains("sk-123"));
        assert!(!err.to_string().contains("sk-123"));
    }
}
