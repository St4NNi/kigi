//! Embedded SPA assets with optional `--web-dir` override.
//! Owned by the web UI and static serving workstream.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};

use crate::api::{ApiError, ErrorFormat};
use crate::error::AppError;

/// `frontend/dist`, embedded at build time (`build.rs` guarantees a
/// placeholder `index.html` when the UI has not been built).
#[derive(rust_embed::Embed)]
#[folder = "$CARGO_MANIFEST_DIR/frontend/dist/"]
pub struct Assets;

const INDEX: &str = "index.html";
const IMMUTABLE: &str = "public, max-age=31536000, immutable";
const NO_CACHE: &str = "no-cache";
/// Path prefixes owned by the API; unknown paths below them get JSON 404s.
const API_PREFIXES: [&str; 5] = ["/api", "/v1", "/auth", "/mcp", "/healthz"];

/// Where the UI files come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetSource {
    Embedded,
    /// Canonical `server.web_dir` override (development builds).
    Directory(PathBuf),
}

impl AssetSource {
    /// Uses the override directory when it resolves to a directory.
    pub fn from_config(web_dir: Option<&Path>) -> Self {
        let Some(dir) = web_dir else {
            return Self::Embedded;
        };
        match std::fs::canonicalize(dir) {
            Ok(root) if root.is_dir() => Self::Directory(root),
            _ => {
                tracing::warn!(web_dir = %dir.display(), "web_dir is not a directory, using the embedded UI");
                Self::Embedded
            }
        }
    }

    /// Reads one file; `relative` comes from [`relative_path`].
    async fn read(&self, relative: &str) -> Option<Cow<'static, [u8]>> {
        match self {
            Self::Embedded => Assets::get(relative).map(|file| file.data),
            Self::Directory(root) => {
                // Canonicalizing resolves symlinks, so the prefix check also
                // catches links that point outside the root.
                let path = tokio::fs::canonicalize(root.join(relative)).await.ok()?;
                if !path.starts_with(root) || !tokio::fs::metadata(&path).await.ok()?.is_file() {
                    return None;
                }
                tokio::fs::read(&path).await.ok().map(Cow::Owned)
            }
        }
    }
}

/// True for paths the API owns (`/api`, `/api/...`, but not `/apis`).
pub fn is_api_path(path: &str) -> bool {
    API_PREFIXES.iter().any(|prefix| {
        path.strip_prefix(prefix)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

/// The file path below the asset root, or `None` for `..`, backslashes and
/// NUL bytes. Percent escapes stay literal, so encoded separators never split.
pub fn relative_path(path: &str) -> Option<String> {
    let mut parts = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => return None,
            other if other.contains(['\\', '\0']) => return None,
            other => parts.push(other),
        }
    }
    Some(parts.join("/"))
}

/// Serves a file, the SPA `index.html` for unknown UI paths, or a 404.
pub async fn serve(source: &AssetSource, method: &Method, uri: &Uri) -> Response {
    let path = uri.path();
    if is_api_path(path) || (method != Method::GET && method != Method::HEAD) {
        let error = AppError::not_found(format!("route {path}"));
        return ApiError::new(error, ErrorFormat::for_path(path)).into_response();
    }
    let Some(relative) = relative_path(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !relative.is_empty()
        && relative != INDEX
        && let Some(data) = source.read(&relative).await
    {
        let cache = if relative.starts_with("assets/") {
            IMMUTABLE
        } else {
            NO_CACHE
        };
        return file_response(data, &content_type(&relative), cache);
    }
    // Missing hashed assets must not turn into HTML the browser then rejects.
    if relative.starts_with("assets/") {
        return StatusCode::NOT_FOUND.into_response();
    }
    match source.read(INDEX).await {
        Some(data) => file_response(data, "text/html; charset=utf-8", NO_CACHE),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn content_type(relative: &str) -> String {
    let mime = mime_guess::from_path(relative).first_or_octet_stream();
    let essence = mime.essence_str();
    if essence.starts_with("text/") || essence == "application/javascript" {
        format!("{essence}; charset=utf-8")
    } else {
        essence.to_owned()
    }
}

fn file_response(data: Cow<'static, [u8]>, content_type: &str, cache: &str) -> Response {
    let headers = [
        (header::CONTENT_TYPE, content_type.to_owned()),
        (header::CACHE_CONTROL, cache.to_owned()),
    ];
    (headers, data).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_html_is_always_embedded() {
        assert!(Assets::get("index.html").is_some());
    }

    #[test]
    fn relative_path_rejects_traversal() {
        assert_eq!(relative_path("/../../etc/passwd"), None);
        assert_eq!(relative_path("/assets/../../etc/passwd"), None);
        assert_eq!(relative_path("/assets\\..\\secret"), None);
        assert_eq!(relative_path("/a\0b"), None);
        assert_eq!(relative_path("/").as_deref(), Some(""));
        assert_eq!(
            relative_path("//assets/./app.js").as_deref(),
            Some("assets/app.js")
        );
        assert_eq!(
            relative_path("/..%2F..%2Fetc").as_deref(),
            Some("..%2F..%2Fetc")
        );
    }

    #[test]
    fn api_paths_match_whole_segments() {
        for path in [
            "/api",
            "/api/x",
            "/v1/models",
            "/auth/status",
            "/mcp",
            "/healthz",
        ] {
            assert!(is_api_path(path), "{path}");
        }
        for path in ["/", "/apis", "/chat/1", "/mcpx", "/admin/mcp", "/keys"] {
            assert!(!is_api_path(path), "{path}");
        }
    }

    #[test]
    fn missing_web_dir_falls_back_to_embedded() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert_eq!(
            AssetSource::from_config(Some(&missing)),
            AssetSource::Embedded
        );
        assert_eq!(
            AssetSource::from_config(Some(dir.path())),
            AssetSource::Directory(std::fs::canonicalize(dir.path()).unwrap())
        );
    }
}
