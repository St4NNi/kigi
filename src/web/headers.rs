//! Security headers (CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy).
//! Owned by the web UI and static serving workstream.

use axum::extract::State;
use axum::http::{HeaderMap, HeaderName, HeaderValue, header};
use axum::response::Response;

use crate::config::Config;

pub const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; script-src 'self'; \
     style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; \
     connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; \
     form-action 'self'";
pub const PERMISSIONS_POLICY: &str = "camera=(), microphone=(), geolocation=(), payment=()";
pub const STRICT_TRANSPORT_SECURITY: &str = "max-age=63072000; includeSubDomains";

/// The security header policy of one deployment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityHeaders {
    /// Send `Strict-Transport-Security` (the public URL is `https://`).
    pub hsts: bool,
}

impl SecurityHeaders {
    pub fn from_config(config: &Config) -> Self {
        let hsts = config
            .server
            .public_url
            .as_ref()
            .is_some_and(|url| url.scheme() == "https");
        Self { hsts }
    }

    /// Sets every policy header the response does not carry yet.
    pub fn apply(self, headers: &mut HeaderMap) {
        let mut set = |name: HeaderName, value: &'static str| {
            headers
                .entry(name)
                .or_insert(HeaderValue::from_static(value));
        };
        set(header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY);
        set(header::X_CONTENT_TYPE_OPTIONS, "nosniff");
        set(header::X_FRAME_OPTIONS, "DENY");
        set(header::REFERRER_POLICY, "no-referrer");
        set(
            HeaderName::from_static("permissions-policy"),
            PERMISSIONS_POLICY,
        );
        if self.hsts {
            set(header::STRICT_TRANSPORT_SECURITY, STRICT_TRANSPORT_SECURITY);
        }
    }
}

/// Response middleware for any router:
/// `map_response_with_state(SecurityHeaders::from_config(&config), security_headers)`.
pub async fn security_headers(
    State(policy): State<SecurityHeaders>,
    mut response: Response,
) -> Response {
    policy.apply(response.headers_mut());
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hsts_only_for_https_public_url() {
        let mut config = Config::default();
        assert!(!SecurityHeaders::from_config(&config).hsts);
        config.server.public_url = Some("http://kigi.example.com".parse().unwrap());
        assert!(!SecurityHeaders::from_config(&config).hsts);
        config.server.public_url = Some("https://kigi.example.com".parse().unwrap());
        assert!(SecurityHeaders::from_config(&config).hsts);
    }

    #[test]
    fn keeps_headers_a_handler_already_set() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::REFERRER_POLICY,
            HeaderValue::from_static("same-origin"),
        );
        SecurityHeaders { hsts: false }.apply(&mut headers);
        assert_eq!(headers[header::REFERRER_POLICY], "same-origin");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert!(!headers.contains_key(header::STRICT_TRANSPORT_SECURITY));
    }
}
