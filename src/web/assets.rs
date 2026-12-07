//! Embedded SPA assets with optional `--web-dir` override.
//! Owned by the web UI and static serving workstream.

/// `frontend/dist`, embedded at build time (`build.rs` guarantees a
/// placeholder `index.html` when the UI has not been built).
#[derive(rust_embed::Embed)]
#[folder = "$CARGO_MANIFEST_DIR/frontend/dist/"]
pub struct Assets;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_html_is_always_embedded() {
        assert!(Assets::get("index.html").is_some());
    }
}
