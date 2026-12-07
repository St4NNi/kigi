//! Embedded SPA assets with optional `--web-dir` override.
//! Owned by the web UI and static serving workstream.

use std::borrow::Cow;
use std::io::Read;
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
    /// Uses the override directory when it resolves to a directory. Only
    /// Linux can confirm which file a descriptor opened, so other platforms
    /// refuse the override.
    pub fn from_config(web_dir: Option<&Path>) -> Self {
        let Some(dir) = web_dir else {
            return Self::Embedded;
        };
        if !cfg!(target_os = "linux") {
            tracing::error!(
                web_dir = %dir.display(),
                "web_dir override requires Linux descriptor confinement, using the embedded UI"
            );
            return Self::Embedded;
        }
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
                let (root, relative) = (root.clone(), relative.to_owned());
                tokio::task::spawn_blocking(move || read_confined(&root, &relative))
                    .await
                    .ok()
                    .flatten()
                    .map(Cow::Owned)
            }
        }
    }
}

/// Opens `relative` below `root` once and validates the opened descriptor, so
/// a concurrent rename or symlink swap cannot redirect the read.
fn read_confined(root: &Path, relative: &str) -> Option<Vec<u8>> {
    if Path::new(relative).is_absolute() {
        return None;
    }
    let path = root.join(relative);
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO must not block the open; regular files ignore the flag.
        options.custom_flags(libc::O_NONBLOCK);
    }
    let mut file = options.open(&path).ok()?;
    if !file.metadata().ok()?.is_file() || !opened_path(&file, &path)?.starts_with(root) {
        return None;
    }
    let mut data = Vec::new();
    file.read_to_end(&mut data).ok()?;
    Some(data)
}

/// Where the opened descriptor really points, after every symlink.
#[cfg(target_os = "linux")]
fn opened_path(file: &std::fs::File, _path: &Path) -> Option<PathBuf> {
    use std::os::fd::AsRawFd;
    std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()
}

/// Without the descriptor's path, the opened file cannot be confirmed.
#[cfg(not(target_os = "linux"))]
fn opened_path(_file: &std::fs::File, _path: &Path) -> Option<PathBuf> {
    None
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

    #[cfg(target_os = "linux")]
    #[test]
    fn confined_read_checks_the_opened_file() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("web");
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(root.join("assets")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("assets/app.js"), "app").unwrap();
        std::fs::write(outside.join("secret.txt"), "secret").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape")).unwrap();
        std::os::unix::fs::symlink(root.join("assets/app.js"), root.join("alias.js")).unwrap();
        let root = std::fs::canonicalize(root).unwrap();
        assert_eq!(
            read_confined(&root, "assets/app.js").as_deref(),
            Some(&b"app"[..])
        );
        assert_eq!(
            read_confined(&root, "alias.js").as_deref(),
            Some(&b"app"[..])
        );
        assert_eq!(read_confined(&root, "escape/secret.txt"), None);
        assert_eq!(read_confined(&root, "assets"), None);
        let absolute = outside.join("secret.txt");
        assert_eq!(read_confined(&root, absolute.to_str().unwrap()), None);
    }

    #[test]
    fn missing_web_dir_falls_back_to_embedded() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        assert_eq!(
            AssetSource::from_config(Some(&missing)),
            AssetSource::Embedded
        );
        let expected = if cfg!(target_os = "linux") {
            AssetSource::Directory(std::fs::canonicalize(dir.path()).unwrap())
        } else {
            AssetSource::Embedded
        };
        assert_eq!(AssetSource::from_config(Some(dir.path())), expected);
    }
}
