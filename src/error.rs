//! Unified application error.
//!
//! `Display` output is safe to show to clients: it never includes database
//! details, key material, upstream bodies or credentials. The `Debug` output
//! and `source()` chain carry the details for server-side logs only.

use serde::{Deserialize, Serialize};

use crate::crypto::CryptoError;
use crate::llm::ProviderError;

/// Who a quota limit applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaScope {
    User,
    ApiKey,
    Ip,
}

impl QuotaScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::ApiKey => "api_key",
            Self::Ip => "ip",
        }
    }
}

/// The time window (or resource) a quota limit applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaPeriod {
    Minute,
    Day,
    Month,
    Concurrent,
}

impl QuotaPeriod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Minute => "minute",
            Self::Day => "day",
            Self::Month => "month",
            Self::Concurrent => "concurrent",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("authentication required")]
    Unauthorized,
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("bad request: {0}")]
    BadRequest(String),
    #[error("{message}")]
    QuotaExceeded {
        scope: QuotaScope,
        period: QuotaPeriod,
        message: String,
    },
    #[error("rate limited, retry after {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },
    #[error("upstream error: {0}")]
    Upstream(#[from] ProviderError),
    #[error("cryptographic operation failed")]
    Crypto(#[source] CryptoError),
    #[error("database error")]
    Database(#[source] sqlx::Error),
    #[error("network destination blocked: {0}")]
    NetworkBlocked(String),
    #[error("service unavailable: {0}")]
    Unavailable(String),
    /// The message is for server logs; clients only ever see "internal error".
    #[error("internal error")]
    Internal(String),
}

impl AppError {
    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn not_found(what: impl Into<String>) -> Self {
        Self::NotFound(what.into())
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    /// Stable machine-readable code used in API error bodies.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NotFound(_) => "not_found",
            Self::Conflict(_) => "conflict",
            Self::Unauthorized => "unauthorized",
            Self::Forbidden(_) => "forbidden",
            Self::BadRequest(_) => "bad_request",
            Self::QuotaExceeded { .. } => "quota_exceeded",
            Self::RateLimited { .. } => "rate_limited",
            Self::Upstream(err) => err.code(),
            Self::Crypto(_) => "internal_error",
            Self::Database(_) => "internal_error",
            Self::NetworkBlocked(_) => "network_blocked",
            Self::Unavailable(_) => "unavailable",
            Self::Internal(_) => "internal_error",
        }
    }

    /// HTTP status code for this error.
    pub fn status_code(&self) -> u16 {
        match self {
            Self::NotFound(_) => 404,
            Self::Conflict(_) => 409,
            Self::Unauthorized => 401,
            Self::Forbidden(_) => 403,
            Self::BadRequest(_) => 400,
            Self::QuotaExceeded { .. } => 429,
            Self::RateLimited { .. } => 429,
            Self::Upstream(err) => err.status_code(),
            Self::NetworkBlocked(_) => 502,
            Self::Unavailable(_) => 503,
            Self::Crypto(_) | Self::Database(_) | Self::Internal(_) => 500,
        }
    }

    /// Message that is safe to return to API clients.
    pub fn public_message(&self) -> String {
        match self {
            Self::Crypto(_) | Self::Database(_) | Self::Internal(_) => "internal error".to_owned(),
            Self::Upstream(err) => err.public_message(),
            other => other.to_string(),
        }
    }

    /// Seconds a client should wait before retrying, when known.
    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::RateLimited { retry_after_secs } => Some(*retry_after_secs),
            Self::Upstream(err) => err.retry_after_secs(),
            _ => None,
        }
    }
}

impl From<sqlx::Error> for AppError {
    fn from(err: sqlx::Error) -> Self {
        match err {
            sqlx::Error::RowNotFound => Self::NotFound("record".to_owned()),
            other => Self::Database(other),
        }
    }
}

impl From<CryptoError> for AppError {
    fn from(err: CryptoError) -> Self {
        Self::Crypto(err)
    }
}

impl From<crate::net::NetError> for AppError {
    fn from(err: crate::net::NetError) -> Self {
        match err {
            crate::net::NetError::Blocked(reason) => Self::NetworkBlocked(reason),
            crate::net::NetError::InvalidUrl(reason) => Self::BadRequest(reason),
            other => Self::Upstream(ProviderError::Connect(other.to_string())),
        }
    }
}

impl From<serde_json::Error> for AppError {
    fn from(err: serde_json::Error) -> Self {
        Self::Internal(format!("json: {err}"))
    }
}

impl From<anyhow::Error> for AppError {
    fn from(err: anyhow::Error) -> Self {
        Self::Internal(format!("{err:#}"))
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internal_details_never_reach_public_message() {
        let err = AppError::Internal("db password=hunter2".to_owned());
        assert_eq!(err.public_message(), "internal error");
        assert_eq!(err.to_string(), "internal error");
        assert_eq!(err.status_code(), 500);

        let err = AppError::Database(sqlx::Error::Protocol("secret dsn".to_owned()));
        assert!(!err.to_string().contains("secret"));
        assert!(!err.public_message().contains("secret"));
    }

    #[test]
    fn quota_and_rate_limit_map_to_429() {
        let err = AppError::QuotaExceeded {
            scope: QuotaScope::ApiKey,
            period: QuotaPeriod::Day,
            message: "daily budget exhausted".to_owned(),
        };
        assert_eq!(err.status_code(), 429);
        assert_eq!(err.code(), "quota_exceeded");
        let err = AppError::RateLimited {
            retry_after_secs: 7,
        };
        assert_eq!(err.retry_after_secs(), Some(7));
    }

    #[test]
    fn row_not_found_becomes_not_found() {
        let err = AppError::from(sqlx::Error::RowNotFound);
        assert_eq!(err.status_code(), 404);
    }
}
