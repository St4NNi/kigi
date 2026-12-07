//! Startup wiring: PQ rustls provider, database, key hierarchy, AppState,
//! listeners and background tasks.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use axum::Router;
use axum::middleware::map_response_with_state;
use secrecy::SecretString;
use tokio::task::JoinHandle;
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::sensitive_headers::SetSensitiveHeadersLayer;
use tower_http::timeout::{DeadlineBody, RequestBodyTimeoutLayer};
use tower_http::trace::TraceLayer;

use crate::clock::{Clock, SystemClock};
use crate::config::{Config, StaticBackendConfig};
use crate::crypto::keys::MASTER_KEY_ENV;
use crate::crypto::pq::{build_pq_client_tls_config, build_pq_server_tls_config};
use crate::crypto::{MasterKey, PasswordHasher, Sealer};
use crate::db::backends::{self, BackendRecord, BackendSource};
use crate::db::{Db, DbAuditSink, DbPqSecurity, DbSecretStore, models};
use crate::error::AppError;
use crate::inference::service::InferenceService;
use crate::llm::{DiscoveredModel, ModelKind};
use crate::mcp::hub::{HubDeps, McpHub};
use crate::net::{HttpClientFactory, NetGuard};
use crate::providers::ProviderFactory;
use crate::quota::budget::QuotaService;
use crate::router::catalog::RouterCatalog;
use crate::state::{AppState, ModelCatalog, SecretPurpose, SecretStore};
use crate::telemetry::SENSITIVE_HEADERS;
use crate::web::SecurityHeaders;

/// How often revoked and expired sessions are deleted.
const SESSION_PURGE_SECS: u64 = 15 * 60;
/// How long open connections may finish after a shutdown signal.
const SHUTDOWN_GRACE_SECS: u64 = 10;
/// How long a client may take to send the first request and HTTP/1 headers.
const HEADER_READ_SECS: u64 = 15;
/// How long a request body may send no data before the read fails.
const BODY_IDLE_SECS: u64 = 30;
/// How long a whole request body may take on `/v1` and `/mcp`.
const DATA_BODY_SECS: u64 = 120;
/// How long a whole request body may take on every other route.
const OTHER_BODY_SECS: u64 = 30;

/// The fully wired application: shared state plus the concrete services
/// that need lifecycle calls.
pub struct Runtime {
    pub state: AppState,
    pub router: Arc<RouterCatalog>,
    pub quota: Arc<QuotaService>,
    pub hub: Arc<McpHub>,
    /// One-time first-run token, present while no user exists.
    pub setup_token: Option<String>,
}

/// Opens the database and secrets, builds every service and loads the
/// catalog. Spawns nothing and binds no listener.
pub async fn build_runtime(config: Config) -> Result<Runtime, AppError> {
    crate::crypto::install_pq_crypto_provider(config.tls.post_quantum);
    let config = Arc::new(config);
    let env_key = std::env::var(MASTER_KEY_ENV).ok();
    let (master, _) =
        MasterKey::load_or_generate(env_key.as_deref(), &config.crypto.master_key_file)?;
    let keys = Arc::new(master.key_ring()?);
    drop(master);
    let db = Db::open(&config.database).await?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let secrets =
        Arc::new(DbSecretStore::open(db.clone(), &keys, &config.crypto, clock.clone()).await?);
    let audit =
        Arc::new(DbAuditSink::open(db.clone(), &keys, &config.crypto, clock.clone()).await?);
    let pq = Arc::new(DbPqSecurity::new(
        secrets.clone(),
        audit.clone(),
        config.tls.clone(),
    ));
    let http = HttpClientFactory::new(
        Arc::new(NetGuard::new(own_listeners(&config))),
        Arc::new(build_pq_client_tls_config(&config.tls)?),
    );
    let providers = ProviderFactory::new(http.clone());
    let setup_token = crate::auth::setup::init_setup_token(&db, clock.as_ref()).await?;

    let quota = Arc::new(QuotaService::new(db.clone(), clock.clone(), &config.quota));
    let router = Arc::new(RouterCatalog::new(
        db.clone(),
        clock.clone(),
        secrets.clone(),
        Arc::new(providers.clone()),
        config.inference.clone(),
    ));
    sync_static_backends(&db, secrets.as_ref(), &config, clock.now_unix()).await?;
    router.reload().await?;
    let hub = Arc::new(McpHub::new(HubDeps {
        config: config.clone(),
        db: db.clone(),
        clock: clock.clone(),
        http: http.clone(),
        secrets: secrets.clone(),
        audit: audit.clone(),
    }));
    hub.sync_static_servers().await?;
    let inference = Arc::new(InferenceService::new(
        config.clone(),
        clock.clone(),
        router.clone(),
        quota.clone(),
        hub.clone(),
    ));
    let state = AppState {
        started_at: clock.now_unix(),
        cookie_sealer: Sealer::new(keys.oidc_cookie.expose()),
        passwords: PasswordHasher::new()?,
        config,
        clock,
        db,
        keys,
        http,
        providers,
        secrets,
        audit,
        pq,
        catalog: router.clone(),
        quota: quota.clone(),
        inference,
        tools: hub.clone(),
    };
    Ok(Runtime {
        state,
        router,
        quota,
        hub,
        setup_token,
    })
}

impl Runtime {
    /// The complete HTTP application with global layers.
    pub fn app(&self) -> Router {
        let config = &self.state.config;
        let headers = SecurityHeaders {
            hsts: SecurityHeaders::from_config(config).hsts || config.tls.inbound_enabled(),
        };
        let limits = BodyLimits {
            idle: Duration::from_secs(BODY_IDLE_SECS),
            data_plane: Duration::from_secs(DATA_BODY_SECS),
            other: Duration::from_secs(OTHER_BODY_SECS),
        };
        limit_slow_bodies(crate::api::router(self.state.clone()), limits)
            .layer(axum::Extension(self.router.clone()))
            .layer(CatchPanicLayer::new())
            .layer(map_response_with_state(
                headers,
                crate::web::security_headers,
            ))
            .layer(TraceLayer::new_for_http().make_span_with(request_span::<axum::body::Body>))
            .layer(SetSensitiveHeadersLayer::new(
                SENSITIVE_HEADERS.iter().cloned(),
            ))
    }

    /// Starts the sweeper, discovery, session purge and metrics tasks.
    pub fn spawn_background(&self) -> Result<Vec<JoinHandle<()>>, AppError> {
        let state = &self.state;
        crate::telemetry::install_metrics(&state.config.metrics)?;
        let sweeper = self.quota.spawn_sweeper();
        let discovery = crate::router::discovery::spawn_discovery_loop(self.router.clone());
        let purge = spawn_session_purge(state.db.clone(), state.clock.clone());
        Ok(vec![sweeper, discovery, purge])
    }

    /// Closes MCP sessions, waits for usage settlements and closes the
    /// database.
    pub async fn shutdown(&self) {
        self.hub.shutdown().await;
        self.quota.wait_settlements().await;
        self.state.db.close().await;
    }
}

/// The request span. It records the path only: query strings can carry
/// OIDC `code` and `state` values.
fn request_span<B>(request: &http::Request<B>) -> tracing::Span {
    tracing::debug_span!(
        "request",
        method = %request.method(),
        path = %request.uri().path(),
        version = ?request.version(),
    )
}

/// Every address Kigi listens on, so outbound requests can never reach them.
fn own_listeners(config: &Config) -> Vec<SocketAddr> {
    let mut addrs = vec![config.server.listen];
    if config.metrics.enabled {
        addrs.push(config.metrics.listen);
    }
    addrs
}

/// Closes connections whose first request or HTTP/1 headers do not arrive in
/// time. Responses that are already streaming, such as SSE, are not affected.
fn limit_slow_clients<A: axum_server::Address, Acc>(
    mut server: axum_server::Server<A, Acc>,
    timeout: Duration,
) -> axum_server::Server<A, Acc> {
    server.http_builder().http1().header_read_timeout(timeout);
    server.first_request_timeout(timeout)
}

/// Time limits for reading one request body.
#[derive(Debug, Clone, Copy)]
struct BodyLimits {
    /// The longest gap between two frames.
    idle: Duration,
    /// The whole body on `/v1` and `/mcp`.
    data_plane: Duration,
    /// The whole body on every other route.
    other: Duration,
}

impl BodyLimits {
    fn total(&self, path: &str) -> Duration {
        let data_plane = ["/v1", "/mcp"].iter().any(|prefix| {
            path.strip_prefix(prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        if data_plane {
            self.data_plane
        } else {
            self.other
        }
    }
}

/// Fails request body reads that stall or exceed the total time for their
/// route. Response streams, such as SSE, are not affected.
fn limit_slow_bodies(router: Router, limits: BodyLimits) -> Router {
    let deadline = move |request: axum::extract::Request| async move {
        let total = limits.total(request.uri().path());
        request.map(|body| axum::body::Body::new(DeadlineBody::new(total, body)))
    };
    router
        .layer(RequestBodyTimeoutLayer::new(limits.idle))
        .layer(axum::middleware::map_request(deadline))
}

fn spawn_session_purge(db: Db, clock: Arc<dyn Clock>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(SESSION_PURGE_SECS));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            match crate::db::sessions::purge_expired(&db, clock.now_unix()).await {
                Ok(0) => {}
                Ok(removed) => tracing::debug!(removed, "purged expired sessions"),
                Err(err) => tracing::warn!(error = %err, "session purge failed"),
            }
        }
    })
}

/// Upserts `[backends.static.*]` by name with `source = 'config'` and
/// attaches the listed models. Rows created elsewhere are never touched.
async fn sync_static_backends(
    db: &Db,
    secrets: &dyn SecretStore,
    config: &Config,
    now: i64,
) -> Result<(), AppError> {
    let existing = backends::list(db).await?;
    for (name, spec) in &config.backends.static_backends {
        let api_key = spec
            .api_key_env
            .as_deref()
            .and_then(|var| std::env::var(var).ok())
            .filter(|value| !value.trim().is_empty())
            .map(SecretString::from);
        let record = match existing.iter().find(|row| &row.name == name) {
            Some(row) if row.source != BackendSource::Config => {
                tracing::warn!(backend = %name, "a non-config backend has this name; skipped");
                continue;
            }
            Some(row) => resync_static(db, secrets, row, spec, api_key, now).await?,
            None => {
                let base_url = spec.base_url.as_str();
                let mut record =
                    BackendRecord::new(name, spec.kind, base_url, spec.network_scope, now);
                record.source = BackendSource::Config;
                apply_static(&mut record, spec);
                backends::insert_with_key(db, secrets, &mut record, api_key).await?;
                record
            }
        };
        for model in &spec.models {
            let found = DiscoveredModel {
                id: model.clone(),
                display_name: None,
                kind: ModelKind::Chat,
                capabilities: Vec::new(),
                context_window: None,
                max_output_tokens: None,
                owned_by: None,
            };
            models::upsert_discovered(db, &record, &found, now).await?;
        }
    }
    Ok(())
}

/// Applies the config to an existing config backend. A stored key never
/// follows the backend to another origin or kind: without a key from the
/// environment it is removed. A key gets a new secret ID, and the previous
/// secret is deleted once the row no longer uses it.
async fn resync_static(
    db: &Db,
    secrets: &dyn SecretStore,
    row: &BackendRecord,
    spec: &StaticBackendConfig,
    api_key: Option<SecretString>,
    now: i64,
) -> Result<BackendRecord, AppError> {
    let mut record = row.clone();
    apply_static(&mut record, spec);
    let moved = record.kind != row.kind
        || !url::Url::parse(&row.base_url).is_ok_and(|old| old.origin() == spec.base_url.origin());
    let previous = row.api_key_secret_id.clone();
    match api_key {
        Some(key) => {
            let id = secrets.put(SecretPurpose::BackendApiKey, key).await?;
            record.api_key_secret_id = Some(id);
        }
        None if moved => record.api_key_secret_id = None,
        None => {}
    }
    let replaced = record.api_key_secret_id != previous;
    if let Err(err) = backends::update(db, &record, now).await {
        if replaced
            && let Some(created) = &record.api_key_secret_id
            && let Err(cleanup) = secrets.delete(created).await
        {
            tracing::warn!(error = %cleanup, "could not remove an unused backend secret");
        }
        return Err(err);
    }
    if replaced
        && let Some(old) = &previous
        && let Err(err) = secrets.delete(old).await
    {
        tracing::warn!(backend = %record.name, error = %err, "could not remove a replaced backend secret");
    }
    Ok(record)
}

fn apply_static(record: &mut BackendRecord, spec: &StaticBackendConfig) {
    record.kind = spec.kind;
    record.preset = spec.preset.clone();
    record.base_url = spec.base_url.as_str().trim_end_matches('/').to_owned();
    record.network_scope = spec.network_scope;
    record.is_local = spec.network_scope != crate::net::NetworkScope::Public;
    record.enabled = spec.enabled;
    record.priority = spec.priority;
    record.weight = spec.weight;
}

/// Plain HTTP is only allowed on loopback unless explicitly permitted.
fn check_listener(config: &Config) -> anyhow::Result<()> {
    let listen = config.server.listen;
    if config.tls.inbound_enabled()
        || listen.ip().is_loopback()
        || config.server.allow_insecure_http
    {
        return Ok(());
    }
    anyhow::bail!(
        "refusing to serve plain HTTP on non-loopback address {listen}: set tls.cert_path and \
         tls.key_path for HTTPS, put Kigi behind a TLS proxy on a loopback listen address, or \
         set server.allow_insecure_http = true"
    )
}

fn print_setup_banner(config: &Config, token: &str) {
    let scheme = if config.tls.inbound_enabled() {
        "https"
    } else {
        "http"
    };
    let url = config.server.public_url.as_ref().map_or_else(
        || format!("{scheme}://{}/", config.server.listen),
        |url| url.to_string(),
    );
    let rule = "=".repeat(72);
    eprintln!(
        "\n{rule}\n  Kigi first-run setup\n\n  No user exists yet. Open {url} and create the first\n  \
         administrator with this one-time setup token:\n\n    {token}\n\n  The token stops \
         working once the first administrator exists.\n{rule}\n"
    );
}

async fn shutdown_signal() {
    let interrupt = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %err, "could not listen for SIGINT");
            std::future::pending::<()>().await;
        }
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::warn!(error = %err, "could not listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = interrupt => {}
        () = terminate => {}
    }
}

/// Runs the server until SIGINT or SIGTERM.
pub async fn run(config: Config) -> anyhow::Result<()> {
    check_listener(&config)?;
    let runtime = build_runtime(config).await.context("starting kigi")?;
    let config = runtime.state.config.clone();
    if let Some(token) = &runtime.setup_token {
        print_setup_banner(&config, token);
    }
    let tasks = runtime.spawn_background()?;
    let service = runtime
        .app()
        .into_make_service_with_connect_info::<SocketAddr>();
    let handle = axum_server::Handle::new();
    let watcher = {
        let handle = handle.clone();
        tokio::spawn(async move {
            shutdown_signal().await;
            tracing::info!("shutting down");
            handle.graceful_shutdown(Some(Duration::from_secs(SHUTDOWN_GRACE_SECS)));
        })
    };
    let listen = config.server.listen;
    let header_timeout = Duration::from_secs(HEADER_READ_SECS);
    let served = if config.tls.inbound_enabled() {
        let tls = build_pq_server_tls_config(&config.tls).context("loading the TLS certificate")?;
        let tls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(tls));
        tracing::info!(%listen, pq = config.tls.post_quantum.as_str(), "serving HTTPS");
        limit_slow_clients(axum_server::bind_rustls(listen, tls), header_timeout)
            .handle(handle)
            .serve(service)
            .await
    } else {
        tracing::info!(%listen, "serving HTTP");
        limit_slow_clients(axum_server::bind(listen), header_timeout)
            .handle(handle)
            .serve(service)
            .await
    };
    watcher.abort();
    for task in tasks {
        task.abort();
    }
    runtime.shutdown().await;
    served.with_context(|| format!("serving on {listen}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_needs_loopback_or_opt_in() {
        let mut config = Config::default();
        assert!(check_listener(&config).is_ok());
        config.server.listen = "0.0.0.0:8080".parse().expect("addr");
        let err = check_listener(&config).expect_err("refused");
        assert!(err.to_string().contains("allow_insecure_http"));
        config.server.allow_insecure_http = true;
        assert!(check_listener(&config).is_ok());
    }

    #[test]
    fn metrics_listener_is_an_own_listener() {
        let mut config = Config::default();
        let metrics =
            url::Url::parse(&format!("http://{}/metrics", config.metrics.listen)).expect("url");
        let guard = NetGuard::new(own_listeners(&config));
        let loopback = crate::net::NetworkScope::Loopback;
        assert!(guard.validate_url(&metrics, loopback).is_ok(), "disabled");
        config.metrics.enabled = true;
        let guard = NetGuard::new(own_listeners(&config));
        assert!(guard.validate_url(&metrics, loopback).is_err(), "enabled");
        let server = url::Url::parse(&format!("http://{}/", config.server.listen)).expect("url");
        assert!(guard.validate_url(&server, loopback).is_err());
    }

    /// Collects formatted log output for assertions.
    #[derive(Clone, Default)]
    struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for LogBuffer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log buffer").extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn request_span_omits_the_query() {
        let logs = LogBuffer::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        let request = http::Request::get("/auth/oidc/callback?code=c0de-secret&state=st4te")
            .body(())
            .expect("request");
        tracing::subscriber::with_default(subscriber, || {
            let span = request_span(&request);
            let _entered = span.enter();
            tracing::debug!("handled");
        });
        let text = String::from_utf8(logs.0.lock().expect("log buffer").clone()).expect("utf8");
        assert!(text.contains("/auth/oidc/callback"), "{text}");
        assert!(
            !text.contains("c0de-secret") && !text.contains("st4te"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn slow_headers_are_cut_but_streams_are_not() {
        use axum::response::sse::{Event, Sse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let events = || {
            Sse::new(async_stream::stream! {
                for i in 0..4 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    yield Ok::<_, std::convert::Infallible>(Event::default().data(format!("tick-{i}")));
                }
            })
        };
        let app = Router::new().route(
            "/events",
            axum::routing::get(move || async move { events() }),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let handle = axum_server::Handle::new();
        let server = limit_slow_clients(
            axum_server::from_tcp(listener).expect("server"),
            Duration::from_millis(300),
        )
        .handle(handle.clone());
        tokio::spawn(server.serve(app.into_make_service()));
        let cap = Duration::from_secs(30);

        let mut slow = tokio::net::TcpStream::connect(addr).await.expect("connect");
        slow.write_all(b"GET /events HTTP/1.1\r\nHost: kigi\r\n")
            .await
            .expect("write");
        let mut rest = Vec::new();
        let closed = tokio::time::timeout(cap, slow.read_to_end(&mut rest)).await;
        assert!(
            closed.is_ok(),
            "the server must close a connection with incomplete headers"
        );

        let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(b"GET /events HTTP/1.1\r\nHost: kigi\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut body = Vec::new();
        tokio::time::timeout(cap, client.read_to_end(&mut body))
            .await
            .expect("stream ends")
            .expect("read");
        let body = String::from_utf8_lossy(&body);
        assert!(body.starts_with("HTTP/1.1 200"), "{body}");
        assert!(
            (0..4).all(|i| body.contains(&format!("data: tick-{i}"))),
            "{body}"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn stalled_bodies_fail_but_streams_continue() {
        use axum::response::sse::{Event, Sse};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let echo = |body: String| async move {
            Sse::new(async_stream::stream! {
                for i in 0..4 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    yield Ok::<_, std::convert::Infallible>(Event::default().data(format!("{body}-{i}")));
                }
            })
        };
        let limits = BodyLimits {
            idle: Duration::from_millis(300),
            data_plane: Duration::from_secs(30),
            other: Duration::from_secs(30),
        };
        let app = limit_slow_bodies(
            Router::new().route("/echo", axum::routing::post(echo)),
            limits,
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        listener.set_nonblocking(true).expect("nonblocking");
        let addr = listener.local_addr().expect("addr");
        let handle = axum_server::Handle::new();
        let server = axum_server::from_tcp(listener)
            .expect("server")
            .handle(handle.clone());
        tokio::spawn(server.serve(app.into_make_service()));
        let cap = Duration::from_secs(30);
        let head = "POST /echo HTTP/1.1\r\nHost: kigi\r\nConnection: close\r\n";

        let mut slow = tokio::net::TcpStream::connect(addr).await.expect("connect");
        slow.write_all(format!("{head}Content-Length: 10\r\n\r\nping").as_bytes())
            .await
            .expect("write");
        let mut reply = Vec::new();
        tokio::time::timeout(cap, slow.read_to_end(&mut reply))
            .await
            .expect("the server must answer a stalled body")
            .expect("read");
        let reply = String::from_utf8_lossy(&reply);
        assert!(reply.starts_with("HTTP/1.1 400"), "{reply}");

        let mut client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        client
            .write_all(format!("{head}Content-Length: 4\r\n\r\nping").as_bytes())
            .await
            .expect("write");
        let mut body = Vec::new();
        tokio::time::timeout(cap, client.read_to_end(&mut body))
            .await
            .expect("stream ends")
            .expect("read");
        let body = String::from_utf8_lossy(&body);
        assert!(body.starts_with("HTTP/1.1 200"), "{body}");
        assert!(
            (0..4).all(|i| body.contains(&format!("data: ping-{i}"))),
            "{body}"
        );
        handle.shutdown();
    }

    #[tokio::test]
    async fn slow_bodies_hit_the_total_deadline() {
        use axum::response::sse::{Event, Sse};
        use http_body_util::BodyExt as _;
        use tower::ServiceExt as _;

        let echo = |body: String| async move {
            Sse::new(async_stream::stream! {
                for i in 0..4 {
                    tokio::time::sleep(Duration::from_millis(150)).await;
                    yield Ok::<_, std::convert::Infallible>(Event::default().data(format!("{}-{i}", body.len())));
                }
            })
        };
        let limits = BodyLimits {
            idle: Duration::from_secs(5),
            data_plane: Duration::from_secs(30),
            other: Duration::from_millis(300),
        };
        let app = limit_slow_bodies(
            Router::new()
                .route("/echo", axum::routing::post(echo))
                .route("/v1/echo", axum::routing::post(echo)),
            limits,
        );
        // One byte every 10 ms never looks idle.
        let drip = |bytes: usize| {
            axum::body::Body::from_stream(async_stream::stream! {
                for _ in 0..bytes {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    yield Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"x"));
                }
            })
        };
        let send = |path: &str, body: axum::body::Body| {
            let request = http::Request::post(path).body(body).expect("request");
            tokio::time::timeout(Duration::from_secs(30), app.clone().oneshot(request))
        };
        let cut = send("/echo", drip(1_000))
            .await
            .expect("answers")
            .expect("infallible");
        assert_eq!(cut.status(), http::StatusCode::BAD_REQUEST);
        let data = send("/v1/echo", drip(40))
            .await
            .expect("answers")
            .expect("infallible");
        assert_eq!(
            data.status(),
            http::StatusCode::OK,
            "the data plane allows longer bodies"
        );

        let quick = axum::body::Body::from("ping");
        let response = send("/echo", quick)
            .await
            .expect("answers")
            .expect("infallible");
        assert_eq!(response.status(), http::StatusCode::OK);
        let streamed =
            tokio::time::timeout(Duration::from_secs(30), response.into_body().collect())
                .await
                .expect("stream ends")
                .expect("stream")
                .to_bytes();
        let streamed = String::from_utf8_lossy(&streamed);
        assert!(
            (0..4).all(|i| streamed.contains(&format!("data: 4-{i}"))),
            "the response outlives the body deadline: {streamed}"
        );
    }

    #[tokio::test]
    async fn static_backends_drop_keys_when_the_destination_moves() {
        use crate::config::{CryptoConfig, ProviderKind};
        use crate::ids::SecretId;
        use crate::net::NetworkScope;

        async fn value(secrets: &DbSecretStore, id: &SecretId) -> Result<String, AppError> {
            use secrecy::ExposeSecret as _;
            Ok(secrets.get(id).await?.expose_secret().to_owned())
        }
        let db = Db::in_memory_for_tests().await.expect("db");
        let ring = MasterKey::from_bytes([7u8; 32]).key_ring().expect("ring");
        let clock: Arc<dyn Clock> = Arc::new(crate::clock::FixedClock::at_default());
        let secrets = DbSecretStore::open(db.clone(), &ring, &CryptoConfig::default(), clock)
            .await
            .expect("secrets");
        let spec = |url: &str| StaticBackendConfig {
            kind: ProviderKind::OpenaiCompat,
            preset: None,
            base_url: url.parse().expect("url"),
            network_scope: NetworkScope::Public,
            api_key_env: None,
            enabled: true,
            priority: 0,
            weight: 1,
            models: Vec::new(),
        };
        let key = |value: &str| Some(SecretString::from(value.to_owned()));
        let mut row = BackendRecord::new(
            "upstream",
            ProviderKind::OpenaiCompat,
            "https://a.example/v1",
            NetworkScope::Public,
            0,
        );
        row.source = BackendSource::Config;
        backends::insert_with_key(&db, &secrets, &mut row, key("key-a"))
            .await
            .expect("insert");
        let first = row.api_key_secret_id.clone().expect("secret");

        let same = resync_static(&db, &secrets, &row, &spec("https://a.example/v2"), None, 1)
            .await
            .expect("same origin");
        assert_eq!(same.api_key_secret_id.as_ref(), Some(&first));

        let moved = resync_static(&db, &secrets, &same, &spec("https://b.example/v1"), None, 2)
            .await
            .expect("new origin");
        let stored = backends::get(&db, &row.id)
            .await
            .expect("get")
            .expect("row");
        assert!(moved.api_key_secret_id.is_none() && stored.api_key_secret_id.is_none());
        assert!(matches!(
            value(&secrets, &first).await,
            Err(AppError::NotFound(_))
        ));

        let spec_c = spec("https://c.example/v1");
        let keyed = resync_static(&db, &secrets, &stored, &spec_c, key("key-c"), 3)
            .await
            .expect("new key");
        let second = keyed.api_key_secret_id.clone().expect("secret");
        let rekeyed = resync_static(&db, &secrets, &keyed, &spec_c, key("key-c2"), 4)
            .await
            .expect("replaced key");
        let third = rekeyed.api_key_secret_id.clone().expect("secret");
        assert_ne!(second, third, "a replacement key gets a new secret ID");
        assert!(matches!(
            value(&secrets, &second).await,
            Err(AppError::NotFound(_))
        ));
        assert_eq!(
            value(&secrets, &third).await.expect("stored").as_str(),
            "key-c2"
        );
        let stored = backends::get(&db, &row.id)
            .await
            .expect("get")
            .expect("row");
        assert_eq!(stored.api_key_secret_id, Some(third));
    }
}
