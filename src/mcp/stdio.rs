//! Hardened stdio MCP child processes (static config only).
//! Owned by the MCP hub, gateway and web search workstream.
//!
//! Commands come only from `[mcp.stdio.<key>]` in `kigi.toml` and run only
//! when `mcp.enable_stdio` is set. The child gets an empty environment plus
//! its configured variables, a private working directory, no shell, piped
//! stdio and is killed when its session is dropped.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use rmcp::ServiceExt;
use rmcp::transport::TokioChildProcess;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::task::JoinHandle;

use super::names::validate_slug;
use super::upstream::{McpClient, describe};
use crate::config::{McpConfig, StdioServerConfig};
use crate::db::mcp::{McpRepo, McpSource, McpTransport, NewServer};
use crate::error::AppError;
use crate::llm::ProviderError;
use crate::net::NetworkScope;

/// A private working directory, removed when dropped.
#[derive(Debug)]
pub struct WorkDir {
    path: PathBuf,
    owned: bool,
}

impl WorkDir {
    /// Creates a new, uniquely named, owner-only directory under the system
    /// temp directory (`mkdir` fails instead of following an existing path).
    fn create(key: &str) -> Result<Self, AppError> {
        let path = std::env::temp_dir().join(format!("kigi-mcp-{key}-{}", uuid::Uuid::now_v7()));
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder
            .create(&path)
            .map_err(|e| AppError::internal(format!("creating {}: {e}", path.display())))?;
        Ok(Self { path, owned: true })
    }

    fn existing(path: &Path) -> Result<Self, AppError> {
        if !path.is_absolute() || !path.is_dir() {
            return Err(AppError::bad_request(
                "stdio cwd must be an absolute path to a directory",
            ));
        }
        Ok(Self {
            path: path.to_owned(),
            owned: false,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if self.owned
            && let Err(err) = std::fs::remove_dir_all(&self.path)
        {
            tracing::debug!(error = %err, "could not remove stdio MCP working directory");
        }
    }
}

/// The config entry for `key`, if stdio servers are enabled at all.
pub fn stdio_entry<'a>(
    config: &'a McpConfig,
    key: &str,
) -> Result<&'a StdioServerConfig, AppError> {
    if !config.enable_stdio {
        return Err(AppError::Unavailable(
            "stdio MCP servers are disabled (mcp.enable_stdio)".into(),
        ));
    }
    config
        .stdio
        .get(key)
        .ok_or_else(|| AppError::not_found(format!("stdio MCP server {key:?} in the config")))
}

fn check_executable(command: &Path) -> Result<(), AppError> {
    if !command.is_absolute() {
        return Err(AppError::bad_request(
            "stdio command must be an absolute path",
        ));
    }
    let meta = std::fs::metadata(command)
        .map_err(|_| AppError::bad_request("stdio command does not exist"))?;
    if !meta.is_file() {
        return Err(AppError::bad_request("stdio command is not a file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(AppError::bad_request("stdio command is not executable"));
        }
    }
    Ok(())
}

/// Builds the child command: no shell, empty environment plus the
/// configured variables, fixed working directory and kill on drop.
pub fn build_command(
    entry: &StdioServerConfig,
    workdir: &Path,
) -> Result<tokio::process::Command, AppError> {
    check_executable(&entry.command)?;
    for (name, value) in &entry.env {
        if name.is_empty() || name.contains(['=', '\0']) || value.contains('\0') {
            return Err(AppError::bad_request(format!(
                "invalid environment variable {name:?}"
            )));
        }
    }
    if entry.args.iter().any(|arg| arg.contains('\0')) {
        return Err(AppError::bad_request(
            "stdio arguments must not contain NUL",
        ));
    }
    let mut command = tokio::process::Command::new(&entry.command);
    command
        .args(&entry.args)
        .env_clear()
        .envs(&entry.env)
        .current_dir(workdir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    Ok(command)
}

/// Reads and discards stderr so a chatty child cannot block. The content can
/// hold tool arguments or credentials, so only its size is logged.
fn drain_stderr(
    key: String,
    mut stderr: impl AsyncRead + Unpin + Send + 'static,
) -> JoinHandle<usize> {
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        let mut discarded = 0usize;
        while let Ok(read @ 1..) = stderr.read(&mut buffer).await {
            discarded = discarded.saturating_add(read);
        }
        if discarded > 0 {
            tracing::debug!(server = %key, bytes = discarded, "stdio MCP stderr discarded");
        }
        discarded
    })
}

/// Starts the configured child and runs the initialize handshake. The
/// returned [`WorkDir`] must live as long as the client.
pub async fn connect_stdio(
    config: &McpConfig,
    key: &str,
    timeout: Duration,
) -> Result<(McpClient, WorkDir), AppError> {
    let entry = stdio_entry(config, key)?;
    let workdir = match &entry.cwd {
        Some(path) => WorkDir::existing(path)?,
        None => WorkDir::create(key)?,
    };
    let command = build_command(entry, workdir.path())?;
    let (process, stderr) = TokioChildProcess::builder(command)
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            AppError::Upstream(ProviderError::Connect(format!(
                "starting stdio MCP server: {}",
                describe(&e)
            )))
        })?;
    if let Some(stderr) = stderr {
        drain_stderr(key.to_owned(), stderr);
    }
    match tokio::time::timeout(timeout, ().serve(process)).await {
        Ok(Ok(client)) => Ok((client, workdir)),
        Ok(Err(err)) => Err(AppError::Upstream(ProviderError::Connect(format!(
            "MCP initialize failed: {}",
            describe(&err)
        )))),
        Err(_) => Err(AppError::Upstream(ProviderError::Timeout(
            "MCP initialize".into(),
        ))),
    }
}

/// Registers every `[mcp.stdio.<key>]` entry as a disabled `config` server
/// (the key is the slug) and disables rows whose entry was removed. Command,
/// arguments and environment are never stored.
pub async fn sync_config_servers(
    repo: &McpRepo,
    config: &McpConfig,
    tool_timeout_ms: i64,
) -> Result<(), AppError> {
    for (key, entry) in &config.stdio {
        if let Err(err) = validate_slug(key) {
            tracing::warn!(key = %key, error = %err, "skipping stdio MCP server with invalid key");
            continue;
        }
        let name = entry.display_name.clone().unwrap_or_else(|| key.clone());
        match repo.find_by_config_key(key).await? {
            Some(server) if server.source == McpSource::Config => {
                repo.set_name(&server.id, &name).await?;
            }
            Some(_) => {
                tracing::warn!(key = %key, "config key is used by another MCP server");
            }
            None => {
                let inserted = repo
                    .insert_server(NewServer {
                        slug: key.clone(),
                        name,
                        transport: McpTransport::Stdio,
                        url: None,
                        network_scope: NetworkScope::Loopback,
                        auth_secret_id: None,
                        headers: Default::default(),
                        config_key: Some(key.clone()),
                        enabled: false,
                        source: McpSource::Config,
                        tool_timeout_ms,
                    })
                    .await;
                if let Err(err) = inserted {
                    tracing::warn!(key = %key, error = %err, "could not register stdio MCP server");
                }
            }
        }
    }
    for server in repo.list_servers().await? {
        let missing = server.source == McpSource::Config
            && server
                .config_key
                .as_ref()
                .is_none_or(|key| !config.stdio.contains_key(key));
        if missing && server.enabled {
            repo.set_enabled(&server.id, false).await?;
            repo.set_status(
                &server.id,
                "missing",
                Some("removed from the config"),
                false,
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use super::*;
    use crate::clock::FixedClock;
    use crate::db::Db;

    fn entry(command: &str) -> StdioServerConfig {
        StdioServerConfig {
            command: PathBuf::from(command),
            args: vec!["-c".into()],
            env: BTreeMap::from([("ONLY".to_owned(), "this".to_owned())]),
            cwd: None,
            display_name: Some("Shell tools".into()),
        }
    }

    #[test]
    fn commands_must_be_absolute_executables() {
        let dir = std::env::temp_dir();
        assert!(build_command(&entry("sh"), &dir).is_err(), "relative");
        assert!(build_command(&entry("/nonexistent/kigi-mcp"), &dir).is_err());
        assert!(build_command(&entry("/"), &dir).is_err(), "directory");
        let mut bad_env = entry("/bin/sh");
        bad_env.env.insert("A=B".into(), "x".into());
        assert!(build_command(&bad_env, &dir).is_err());
    }

    #[tokio::test]
    async fn child_gets_only_the_configured_environment() {
        let workdir = WorkDir::create("envtest").expect("workdir");
        let mut config = entry("/usr/bin/env");
        config.args.clear();
        let mut command = build_command(&config, workdir.path()).expect("command");
        let output = command.output().await.expect("run env");
        let text = String::from_utf8_lossy(&output.stdout);
        assert_eq!(text.trim(), "ONLY=this");
        let path = workdir.path().to_owned();
        assert!(path.is_dir());
        drop(workdir);
        assert!(!path.exists(), "private workdir is removed");
    }

    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn stderr_is_drained_without_logging_its_content() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let noise = b"arguments {\"token\": \"Bearer s3cret\"}\n".repeat(2_000);
        let drained = drain_stderr("tools".into(), std::io::Cursor::new(noise.clone()))
            .await
            .expect("join");
        assert_eq!(drained, noise.len());
        let logs = String::from_utf8(captured.0.lock().expect("lock").clone()).expect("utf8");
        assert!(logs.contains("stdio MCP stderr discarded"), "{logs}");
        assert!(
            !logs.contains("s3cret") && !logs.contains("arguments"),
            "{logs}"
        );
    }

    #[tokio::test]
    async fn stdio_is_off_unless_enabled_and_configured() {
        let mut config = McpConfig::default();
        config.stdio.insert("tools".into(), entry("/bin/sh"));
        let err = stdio_entry(&config, "tools").expect_err("disabled");
        assert_eq!(err.status_code(), 503);
        config.enable_stdio = true;
        assert!(stdio_entry(&config, "tools").is_ok());
        assert_eq!(
            stdio_entry(&config, "other")
                .expect_err("missing")
                .status_code(),
            404
        );
    }

    #[tokio::test]
    async fn config_entries_are_registered_disabled() {
        let db = Db::in_memory_for_tests().await.expect("db");
        let repo = McpRepo::new(db, Arc::new(FixedClock::at_default()));
        let mut config = McpConfig::default();
        config.stdio.insert("tools".into(), entry("/bin/sh"));
        config.stdio.insert("Bad Key".into(), entry("/bin/sh"));
        sync_config_servers(&repo, &config, 5_000)
            .await
            .expect("sync");
        let servers = repo.list_servers().await.expect("list");
        assert_eq!(servers.len(), 1);
        let server = &servers[0];
        assert_eq!(server.transport, McpTransport::Stdio);
        assert_eq!(server.source, McpSource::Config);
        assert_eq!(server.name, "Shell tools");
        assert!(!server.enabled);
        assert_eq!(server.url, None);

        repo.set_enabled(&server.id, true).await.expect("enable");
        sync_config_servers(&repo, &config, 5_000)
            .await
            .expect("resync");
        assert!(repo.server(&server.id).await.expect("get").enabled, "kept");
        config.stdio.clear();
        sync_config_servers(&repo, &config, 5_000)
            .await
            .expect("removed");
        let server = repo.server(&server.id).await.expect("get");
        assert!(!server.enabled);
        assert_eq!(server.status.as_deref(), Some("missing"));
    }
}
