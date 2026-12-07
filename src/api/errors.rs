//! API error responses in the three wire formats Kigi speaks.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use crate::error::AppError;

/// Which error body shape a route uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorFormat {
    /// `{"error": {"message", "type", "param", "code"}}` for `/v1/*`.
    OpenAi,
    /// `{"type": "error", "error": {"type", "message"}}` for `/v1/messages*`.
    Anthropic,
    /// `{"error": {"code", "message"}}` for `/api/*`, `/auth/*`, `/mcp`.
    Portal,
}

impl ErrorFormat {
    /// Format by request path (`/v1/messages*` is Anthropic, other `/v1/*` OpenAI).
    pub fn for_path(path: &str) -> Self {
        if path.starts_with("/v1/messages") {
            Self::Anthropic
        } else if path.starts_with("/v1/") || path == "/v1" {
            Self::OpenAi
        } else {
            Self::Portal
        }
    }
}

/// OpenAI `error.type` for an error.
fn openai_type(err: &AppError) -> &'static str {
    match err {
        AppError::Unauthorized => "authentication_error",
        AppError::Forbidden(_) => "permission_error",
        AppError::NotFound(_) => "not_found_error",
        AppError::BadRequest(_) | AppError::Conflict(_) => "invalid_request_error",
        AppError::QuotaExceeded { .. } => "insufficient_quota",
        AppError::RateLimited { .. } => "rate_limit_error",
        AppError::Upstream(e) if e.status_code() == 400 => "invalid_request_error",
        AppError::Upstream(e) if e.status_code() == 429 => "rate_limit_error",
        _ => "server_error",
    }
}

/// Anthropic `error.type` for an error.
fn anthropic_type(err: &AppError) -> &'static str {
    match err {
        AppError::Unauthorized => "authentication_error",
        AppError::Forbidden(_) => "permission_error",
        AppError::NotFound(_) => "not_found_error",
        AppError::BadRequest(_) | AppError::Conflict(_) => "invalid_request_error",
        AppError::QuotaExceeded { .. } | AppError::RateLimited { .. } => "rate_limit_error",
        AppError::Upstream(e) => match e.status_code() {
            400 => "invalid_request_error",
            404 => "not_found_error",
            413 => "request_too_large",
            429 => "rate_limit_error",
            503 => "overloaded_error",
            _ => "api_error",
        },
        AppError::Unavailable(_) => "overloaded_error",
        _ => "api_error",
    }
}

/// The OpenAI error object (also used inside SSE error frames).
pub fn openai_error_body(err: &AppError) -> Value {
    json!({
        "error": {
            "message": err.public_message(),
            "type": openai_type(err),
            "param": Value::Null,
            "code": err.code(),
        }
    })
}

/// The Anthropic error object (also used for SSE `event: error`).
pub fn anthropic_error_body(err: &AppError) -> Value {
    json!({
        "type": "error",
        "error": {
            "type": anthropic_type(err),
            "message": err.public_message(),
        }
    })
}

pub fn portal_error_body(err: &AppError) -> Value {
    let mut body = json!({
        "error": {
            "code": err.code(),
            "message": err.public_message(),
        }
    });
    if let AppError::QuotaExceeded { scope, period, .. } = err {
        body["error"]["scope"] = json!(scope.as_str());
        body["error"]["period"] = json!(period.as_str());
    }
    body
}

/// An error ready to become an HTTP response.
#[derive(Debug)]
pub struct ApiError {
    pub error: AppError,
    pub format: ErrorFormat,
}

impl ApiError {
    pub fn new(error: AppError, format: ErrorFormat) -> Self {
        Self { error, format }
    }

    pub fn openai(error: impl Into<AppError>) -> Self {
        Self::new(error.into(), ErrorFormat::OpenAi)
    }

    pub fn anthropic(error: impl Into<AppError>) -> Self {
        Self::new(error.into(), ErrorFormat::Anthropic)
    }

    pub fn portal(error: impl Into<AppError>) -> Self {
        Self::new(error.into(), ErrorFormat::Portal)
    }

    pub fn status(&self) -> StatusCode {
        StatusCode::from_u16(self.error.status_code()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    pub fn body(&self) -> Value {
        match self.format {
            ErrorFormat::OpenAi => openai_error_body(&self.error),
            ErrorFormat::Anthropic => anthropic_error_body(&self.error),
            ErrorFormat::Portal => portal_error_body(&self.error),
        }
    }
}

/// Handlers returning `Result<_, AppError>` get the Portal format.
impl From<AppError> for ApiError {
    fn from(error: AppError) -> Self {
        Self::portal(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = self.status();
        if status.is_server_error() {
            tracing::error!(error = ?self.error, "request failed");
        } else {
            tracing::debug!(error = %self.error, "request rejected");
        }
        let mut response = (status, Json(self.body())).into_response();
        if let Some(secs) = self.error.retry_after_secs()
            && let Ok(value) = HeaderValue::from_str(&secs.to_string())
        {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
        if matches!(self.error, AppError::Unauthorized) && self.format == ErrorFormat::OpenAi {
            response
                .headers_mut()
                .insert(header::WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::{QuotaPeriod, QuotaScope};
    use crate::llm::ProviderError;

    #[test]
    fn formats_by_path() {
        assert_eq!(
            ErrorFormat::for_path("/v1/messages"),
            ErrorFormat::Anthropic
        );
        assert_eq!(
            ErrorFormat::for_path("/v1/messages/count_tokens"),
            ErrorFormat::Anthropic
        );
        assert_eq!(
            ErrorFormat::for_path("/v1/chat/completions"),
            ErrorFormat::OpenAi
        );
        assert_eq!(ErrorFormat::for_path("/api/portal/me"), ErrorFormat::Portal);
    }

    #[test]
    fn openai_shape() {
        let err = ApiError::openai(AppError::RateLimited {
            retry_after_secs: 9,
        });
        assert_eq!(err.status(), StatusCode::TOO_MANY_REQUESTS);
        let body = err.body();
        assert_eq!(body["error"]["type"], "rate_limit_error");
        assert_eq!(body["error"]["code"], "rate_limited");
        let response = err.into_response();
        assert_eq!(response.headers()[header::RETRY_AFTER], "9");
    }

    #[test]
    fn anthropic_shape() {
        let err = ApiError::anthropic(AppError::Upstream(ProviderError::Overloaded("busy".into())));
        assert_eq!(err.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = err.body();
        assert_eq!(body["type"], "error");
        assert_eq!(body["error"]["type"], "overloaded_error");
    }

    #[test]
    fn portal_shape_includes_quota_details_and_hides_internals() {
        let err = ApiError::portal(AppError::QuotaExceeded {
            scope: QuotaScope::User,
            period: QuotaPeriod::Month,
            message: "monthly budget exhausted".into(),
        });
        let body = err.body();
        assert_eq!(body["error"]["scope"], "user");
        assert_eq!(body["error"]["period"], "month");
        let err = ApiError::portal(AppError::Internal("db at /var/secret".into()));
        assert_eq!(err.body()["error"]["message"], "internal error");
    }
}
