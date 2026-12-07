//! Embedded web UI and security headers.
//! Owned by the web UI and static serving workstream.

pub mod assets;
pub mod headers;

use std::sync::Arc;

use axum::Router;
use axum::http::{Method, Uri};
use axum::middleware::map_response_with_state;

pub use assets::AssetSource;
pub use headers::{SecurityHeaders, security_headers};

use crate::state::AppState;

/// SPA routes and fallback. Merged last into the application router.
pub fn routes(state: &AppState) -> Router<AppState> {
    let config = &state.config;
    router(
        AssetSource::from_config(config.server.web_dir.as_deref()),
        SecurityHeaders::from_config(config),
    )
}

/// The UI fallback with security headers, for any router state.
pub fn router<S>(source: AssetSource, policy: SecurityHeaders) -> Router<S>
where
    S: Clone + Send + Sync + 'static,
{
    let source = Arc::new(source);
    Router::new()
        .fallback(move |method: Method, uri: Uri| {
            let source = Arc::clone(&source);
            async move { assets::serve(&source, &method, &uri).await }
        })
        .layer(map_response_with_state(policy, security_headers))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use axum::response::Response;
    use axum::routing::get;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use super::*;
    use crate::web::assets::Assets;
    use crate::web::headers::CONTENT_SECURITY_POLICY;

    const SECRET: &str = "root:x:0:0:secret";

    /// The UI merged behind an API route, as `api::router` does it.
    fn app(source: AssetSource, hsts: bool) -> Router {
        Router::new()
            .route("/api/ping", get(|| async { "pong" }))
            .merge(router(source, SecurityHeaders { hsts }))
    }

    async fn send(app: Router, method: Method, uri: &str) -> (Response, String) {
        let request = Request::builder()
            .method(method)
            .uri(uri)
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let (parts, body) = response.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        (Response::from_parts(parts, Body::empty()), text)
    }

    /// `<tmp>/web` with an index, a hashed asset and an escaping symlink,
    /// next to `<tmp>/secret.txt`.
    fn web_dir() -> (tempfile::TempDir, AssetSource) {
        let tmp = tempfile::tempdir().unwrap();
        let web = tmp.path().join("web");
        fs::create_dir_all(web.join("assets")).unwrap();
        fs::write(web.join("index.html"), "<p>dev index</p>").unwrap();
        fs::write(web.join("assets/app-3f2a.js"), "console.log(1)").unwrap();
        fs::write(tmp.path().join("secret.txt"), SECRET).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(tmp.path().join("secret.txt"), web.join("leak.txt")).unwrap();
        let source = AssetSource::from_config(Some(&web));
        (tmp, source)
    }

    #[tokio::test]
    async fn unknown_ui_path_serves_embedded_index() {
        let index = Assets::get("index.html").unwrap();
        let (response, body) =
            send(app(AssetSource::Embedded, false), Method::GET, "/chat/42").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "text/html; charset=utf-8"
        );
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(body.as_bytes(), index.data.as_ref());
    }

    #[tokio::test]
    async fn unknown_api_paths_return_json_404() {
        for uri in ["/api/nonexistent", "/auth/nope", "/mcp/x", "/v1/nope"] {
            let (response, body) = send(app(AssetSource::Embedded, false), Method::GET, uri).await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{uri}");
            assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
            let json: serde_json::Value = serde_json::from_str(&body).unwrap();
            assert_eq!(json["error"]["code"], "not_found", "{uri}");
        }
        let (response, body) =
            send(app(AssetSource::Embedded, false), Method::GET, "/api/ping").await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body, "pong");
    }

    #[tokio::test]
    async fn non_get_ui_requests_are_not_found() {
        let (response, _) = send(app(AssetSource::Embedded, false), Method::POST, "/keys").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(response.headers()[header::CONTENT_TYPE], "application/json");
    }

    #[tokio::test]
    async fn ui_responses_carry_security_headers() {
        let (response, _) = send(app(AssetSource::Embedded, false), Method::GET, "/").await;
        let headers = response.headers();
        assert_eq!(
            headers[header::CONTENT_SECURITY_POLICY],
            CONTENT_SECURITY_POLICY
        );
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(
            headers["permissions-policy"],
            "camera=(), microphone=(), geolocation=(), payment=()"
        );
        assert!(!headers.contains_key(header::STRICT_TRANSPORT_SECURITY));

        let (response, _) = send(
            app(AssetSource::Embedded, true),
            Method::GET,
            "/api/missing",
        )
        .await;
        assert_eq!(
            response.headers()[header::STRICT_TRANSPORT_SECURITY],
            "max-age=63072000; includeSubDomains"
        );
    }

    #[tokio::test]
    async fn web_dir_serves_files_with_cache_policy() {
        let (_tmp, source) = web_dir();
        let (response, body) = send(
            app(source.clone(), false),
            Method::GET,
            "/assets/app-3f2a.js",
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body, "console.log(1)");
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=31536000, immutable"
        );
        assert!(
            response.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .contains("javascript")
        );
        let (response, _) =
            send(app(source.clone(), false), Method::GET, "/assets/gone-1.js").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let (response, body) = send(app(source, false), Method::GET, "/index.html").await;
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-cache");
        assert_eq!(body, "<p>dev index</p>");
    }

    #[tokio::test]
    async fn web_dir_rejects_path_traversal() {
        let (_tmp, source) = web_dir();
        for uri in [
            "/../secret.txt",
            "/../../etc/passwd",
            "/assets/../../secret.txt",
            "/..%2Fsecret.txt",
            "/leak.txt",
        ] {
            let (_, body) = send(app(source.clone(), false), Method::GET, uri).await;
            assert!(!body.contains(SECRET), "{uri} leaked the file");
        }
        let (response, _) = send(app(source, false), Method::GET, "/../../etc/passwd").await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
}
