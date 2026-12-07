//! CSRF checks for session mutations: a constant-time `X-CSRF-Token`
//! comparison plus a strict `Origin` (or `Referer`) check against the
//! public URL, or against the `Host` header when no public URL is set.

use http::{HeaderMap, Method, header};
use url::Url;

use crate::config::Config;
use crate::crypto::token::verify_csrf;
use crate::error::AppError;

pub const CSRF_HEADER: &str = "x-csrf-token";

/// Methods that never change state and need no CSRF proof.
pub fn is_safe_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

/// Origins this deployment accepts (ASCII serialization).
fn expected_origins(headers: &HeaderMap, config: &Config) -> Vec<String> {
    if let Some(public) = &config.server.public_url {
        return vec![public.origin().ascii_serialization()];
    }
    let Some(host) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return Vec::new();
    };
    ["http", "https"]
        .iter()
        .filter_map(|scheme| Url::parse(&format!("{scheme}://{host}")).ok())
        .filter(|url| url.path() == "/" && url.query().is_none())
        .map(|url| url.origin().ascii_serialization())
        .collect()
}

/// The request's origin from `Origin`, falling back to `Referer`.
fn request_origin(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::ORIGIN)
        .or_else(|| headers.get(header::REFERER))?
        .to_str()
        .ok()?;
    let url = Url::parse(raw).ok()?;
    let origin = url.origin();
    origin.is_tuple().then(|| origin.ascii_serialization())
}

/// Requires `Origin` (or `Referer`) to name this deployment.
pub fn check_origin(headers: &HeaderMap, config: &Config) -> Result<(), AppError> {
    let origin = request_origin(headers)
        .ok_or_else(|| AppError::forbidden("missing or invalid Origin header"))?;
    if expected_origins(headers, config).contains(&origin) {
        Ok(())
    } else {
        Err(AppError::forbidden("cross-origin request rejected"))
    }
}

/// Like [`check_origin`], but passes requests without `Origin` and
/// `Referer` (non-browser clients). Used on login and setup.
pub fn check_origin_if_present(headers: &HeaderMap, config: &Config) -> Result<(), AppError> {
    if headers.contains_key(header::ORIGIN) || headers.contains_key(header::REFERER) {
        check_origin(headers, config)
    } else {
        Ok(())
    }
}

/// Constant-time comparison of `X-CSRF-Token` with the session's token.
pub fn check_token(headers: &HeaderMap, expected: Option<&str>) -> Result<(), AppError> {
    let provided = headers
        .get(CSRF_HEADER)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    match expected {
        Some(expected) if verify_csrf(expected, provided) => Ok(()),
        _ => Err(AppError::forbidden("missing or invalid CSRF token")),
    }
}

/// Full check for a session-authenticated request: nothing for safe
/// methods, otherwise Origin and CSRF token.
pub fn verify(
    method: &Method,
    headers: &HeaderMap,
    config: &Config,
    csrf_token: Option<&str>,
) -> Result<(), AppError> {
    if is_safe_method(method) {
        return Ok(());
    }
    check_origin(headers, config)?;
    check_token(headers, csrf_token)
}

#[cfg(test)]
mod tests {
    use http::HeaderValue;

    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_static(value));
        }
        map
    }

    fn public(url: &str) -> Config {
        let mut config = Config::default();
        config.server.public_url = Some(Url::parse(url).expect("url"));
        config
    }

    #[test]
    fn safe_methods_need_nothing() {
        let config = Config::default();
        for method in [Method::GET, Method::HEAD, Method::OPTIONS] {
            assert!(verify(&method, &HeaderMap::new(), &config, Some("t")).is_ok());
        }
        assert!(verify(&Method::POST, &HeaderMap::new(), &config, Some("t")).is_err());
    }

    #[test]
    fn token_and_origin_must_both_match() {
        let config = public("https://kigi.example.org/");
        let ok = headers(&[
            ("origin", "https://kigi.example.org"),
            ("x-csrf-token", "tok"),
        ]);
        assert!(verify(&Method::POST, &ok, &config, Some("tok")).is_ok());
        assert!(verify(&Method::DELETE, &ok, &config, Some("other")).is_err());
        assert!(verify(&Method::PATCH, &ok, &config, None).is_err());
        let wrong_origin = headers(&[
            ("origin", "https://evil.example.org"),
            ("x-csrf-token", "tok"),
        ]);
        assert!(verify(&Method::POST, &wrong_origin, &config, Some("tok")).is_err());
        let wrong_scheme = headers(&[
            ("origin", "http://kigi.example.org"),
            ("x-csrf-token", "tok"),
        ]);
        assert!(verify(&Method::POST, &wrong_scheme, &config, Some("tok")).is_err());
        let null_origin = headers(&[("origin", "null"), ("x-csrf-token", "tok")]);
        assert!(verify(&Method::POST, &null_origin, &config, Some("tok")).is_err());
        let no_origin = headers(&[("x-csrf-token", "tok")]);
        assert!(verify(&Method::POST, &no_origin, &config, Some("tok")).is_err());
    }

    #[test]
    fn referer_is_the_fallback() {
        let config = public("https://kigi.example.org");
        let referer = headers(&[
            ("referer", "https://kigi.example.org/admin/users?x=1"),
            ("x-csrf-token", "tok"),
        ]);
        assert!(verify(&Method::POST, &referer, &config, Some("tok")).is_ok());
        let foreign = headers(&[
            ("referer", "https://kigi.example.org.evil.net/"),
            ("x-csrf-token", "tok"),
        ]);
        assert!(verify(&Method::POST, &foreign, &config, Some("tok")).is_err());
    }

    #[test]
    fn without_public_url_origin_must_match_host() {
        let config = Config::default();
        let ok = headers(&[
            ("host", "127.0.0.1:8080"),
            ("origin", "http://127.0.0.1:8080"),
        ]);
        assert!(check_origin(&ok, &config).is_ok());
        let other_port = headers(&[
            ("host", "127.0.0.1:8080"),
            ("origin", "http://127.0.0.1:9999"),
        ]);
        assert!(check_origin(&other_port, &config).is_err());
        let injected = headers(&[("host", "a.test/x"), ("origin", "http://a.test")]);
        assert!(check_origin(&injected, &config).is_err());
    }

    #[test]
    fn login_origin_check_skips_non_browser_clients() {
        let config = public("https://kigi.example.org");
        assert!(check_origin_if_present(&HeaderMap::new(), &config).is_ok());
        let cross = headers(&[("origin", "https://evil.example.org")]);
        assert!(check_origin_if_present(&cross, &config).is_err());
    }
}
