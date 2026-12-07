//! Guarded outbound HTTP: PQ-TLS rustls config, DNS answers filtered through
//! [`NetGuard`] at connect time (defeats DNS rebinding), redirects disabled
//! and environment proxies ignored.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::{Method, RequestBuilder, Response};
use url::Url;

use super::NetError;
use super::guard::{NetGuard, NetworkScope, validate_ip};

/// Resolves host names and drops every address outside the scope.
#[derive(Debug, Clone, Copy)]
struct GuardedResolver {
    scope: NetworkScope,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let scope = self.scope;
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let resolved = tokio::net::lookup_host((host.as_str(), 0)).await?;
            let allowed: Vec<SocketAddr> = resolved
                .filter(|addr| validate_ip(addr.ip(), scope).is_ok())
                .collect();
            if allowed.is_empty() {
                let err = NetError::Blocked(format!(
                    "{host} resolves to no address allowed in {} scope",
                    scope.as_str()
                ));
                return Err(Box::new(err) as Box<dyn std::error::Error + Send + Sync>);
            }
            let addrs: Addrs = Box::new(allowed.into_iter());
            Ok(addrs)
        })
    }
}

#[derive(Debug, Clone)]
pub struct HttpClientOptions {
    pub scope: NetworkScope,
    pub connect_timeout: Duration,
    pub pool_idle_timeout: Duration,
    /// Whole-request timeout. Leave `None` for long-lived streams.
    pub request_timeout: Option<Duration>,
    /// Maximum gap between body chunks.
    pub read_timeout: Option<Duration>,
    pub user_agent: String,
}

impl HttpClientOptions {
    pub fn new(scope: NetworkScope) -> Self {
        Self {
            scope,
            connect_timeout: Duration::from_secs(5),
            pool_idle_timeout: Duration::from_secs(90),
            request_timeout: None,
            read_timeout: None,
            user_agent: concat!("kigi/", env!("CARGO_PKG_VERSION")).to_owned(),
        }
    }
}

/// A `reqwest::Client` that only reaches addresses inside one scope.
#[derive(Debug, Clone)]
pub struct GuardedHttpClient {
    client: reqwest::Client,
    scope: NetworkScope,
    guard: Arc<NetGuard>,
}

impl GuardedHttpClient {
    pub fn new(
        guard: Arc<NetGuard>,
        tls: Arc<rustls::ClientConfig>,
        options: &HttpClientOptions,
    ) -> Result<Self, NetError> {
        let mut builder = reqwest::Client::builder()
            .tls_backend_preconfigured((*tls).clone())
            .dns_resolver(Arc::new(GuardedResolver {
                scope: options.scope,
            }))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(options.connect_timeout)
            .pool_idle_timeout(options.pool_idle_timeout)
            .tcp_keepalive(Duration::from_secs(30))
            .user_agent(options.user_agent.clone());
        if let Some(timeout) = options.request_timeout {
            builder = builder.timeout(timeout);
        }
        if let Some(timeout) = options.read_timeout {
            builder = builder.read_timeout(timeout);
        }
        let client = builder
            .build()
            .map_err(|e| NetError::Client(e.to_string()))?;
        Ok(Self {
            client,
            scope: options.scope,
            guard,
        })
    }

    pub fn scope(&self) -> NetworkScope {
        self.scope
    }

    pub fn guard(&self) -> &NetGuard {
        &self.guard
    }

    /// The raw client, for libraries that need one (for example rmcp). Call
    /// [`GuardedHttpClient::validate`] on every base URL you hand it.
    pub fn inner(&self) -> &reqwest::Client {
        &self.client
    }

    /// Static checks for `url` (scheme, credentials, IP literals, own listener).
    pub fn validate(&self, url: &Url) -> Result<(), NetError> {
        self.guard.validate_url(url, self.scope)
    }

    /// Pre-flight check that also resolves the host (use when saving config).
    pub async fn check(&self, url: &Url) -> Result<(), NetError> {
        self.guard.check_url(url, self.scope).await
    }

    pub fn request(&self, method: Method, url: Url) -> Result<RequestBuilder, NetError> {
        self.validate(&url)?;
        Ok(self.client.request(method, url))
    }

    pub fn get(&self, url: Url) -> Result<RequestBuilder, NetError> {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: Url) -> Result<RequestBuilder, NetError> {
        self.request(Method::POST, url)
    }

    pub async fn execute(&self, request: reqwest::Request) -> Result<Response, NetError> {
        self.validate(request.url())?;
        self.client
            .execute(request)
            .await
            .map_err(|e| NetError::Request(describe(&e)))
    }
}

/// Error text without URLs' query strings (they may carry tokens).
fn describe(err: &reqwest::Error) -> String {
    let kind = if err.is_timeout() {
        "timeout"
    } else if err.is_connect() {
        "connect"
    } else if err.is_body() || err.is_decode() {
        "body"
    } else {
        "request"
    };
    match err.url() {
        Some(url) => format!(
            "{kind} error for {}://{}{}",
            url.scheme(),
            url.host_str().unwrap_or(""),
            url.path()
        ),
        None => format!("{kind} error"),
    }
}

/// Reads a response body, failing once it exceeds `limit` bytes.
pub async fn read_limited(mut response: Response, limit: usize) -> Result<Vec<u8>, NetError> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| NetError::Request(describe(&e)))?
    {
        if body.len() + chunk.len() > limit {
            return Err(NetError::TooLarge(limit));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Builds guarded clients that share the PQ-TLS config and listener list.
#[derive(Debug, Clone)]
pub struct HttpClientFactory {
    guard: Arc<NetGuard>,
    tls: Arc<rustls::ClientConfig>,
}

impl HttpClientFactory {
    pub fn new(guard: Arc<NetGuard>, tls: Arc<rustls::ClientConfig>) -> Self {
        Self { guard, tls }
    }

    pub fn guard(&self) -> &Arc<NetGuard> {
        &self.guard
    }

    pub fn tls(&self) -> &Arc<rustls::ClientConfig> {
        &self.tls
    }

    pub fn build(&self, options: &HttpClientOptions) -> Result<GuardedHttpClient, NetError> {
        GuardedHttpClient::new(self.guard.clone(), self.tls.clone(), options)
    }

    pub fn oidc(&self, scope: NetworkScope) -> Result<GuardedOidcClient, NetError> {
        let mut options = HttpClientOptions::new(scope);
        options.request_timeout = Some(Duration::from_secs(15));
        Ok(GuardedOidcClient {
            http: self.build(&options)?,
        })
    }
}

/// Largest OIDC discovery / JWKS / token response accepted.
pub const OIDC_MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum OidcHttpError {
    #[error(transparent)]
    Net(#[from] NetError),
    #[error("invalid request: {0}")]
    Request(String),
}

/// `openidconnect` HTTP client on top of a guarded client.
#[derive(Debug, Clone)]
pub struct GuardedOidcClient {
    http: GuardedHttpClient,
}

impl GuardedOidcClient {
    pub fn new(http: GuardedHttpClient) -> Self {
        Self { http }
    }

    async fn send(
        &self,
        request: openidconnect::HttpRequest,
    ) -> Result<openidconnect::HttpResponse, OidcHttpError> {
        let (parts, body) = request.into_parts();
        let url = Url::parse(&parts.uri.to_string())
            .map_err(|e| OidcHttpError::Request(e.to_string()))?;
        self.http.guard().check_url(&url, self.http.scope()).await?;
        let response = self
            .http
            .request(parts.method, url)?
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|e| NetError::Request(describe(&e)))?;
        let status = response.status();
        let headers = response.headers().clone();
        let body = read_limited(response, OIDC_MAX_RESPONSE_BYTES).await?;
        let mut out = http::Response::new(body);
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        Ok(out)
    }
}

impl<'c> openidconnect::AsyncHttpClient<'c> for GuardedOidcClient {
    type Error = OidcHttpError;
    type Future = Pin<
        Box<dyn Future<Output = Result<openidconnect::HttpResponse, OidcHttpError>> + Send + 'c>,
    >;

    fn call(&'c self, request: openidconnect::HttpRequest) -> Self::Future {
        Box::pin(self.send(request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::TlsConfig;
    use crate::crypto::pq::build_pq_client_tls_config_with_roots;

    fn factory(self_addrs: Vec<SocketAddr>) -> HttpClientFactory {
        let tls = build_pq_client_tls_config_with_roots(
            &TlsConfig::default(),
            rustls::RootCertStore::empty(),
        )
        .expect("tls");
        HttpClientFactory::new(Arc::new(NetGuard::new(self_addrs)), Arc::new(tls))
    }

    #[tokio::test]
    async fn blocks_disallowed_targets_before_connecting() {
        let client = factory(Vec::new())
            .build(&HttpClientOptions::new(NetworkScope::Public))
            .expect("client");
        let err = client
            .get(Url::parse("http://127.0.0.1:1/").expect("url"))
            .expect_err("loopback blocked in public scope");
        assert!(matches!(err, NetError::Blocked(_)));
        let err = client
            .get(Url::parse("http://[::ffff:169.254.169.254]/").expect("url"))
            .expect_err("mapped metadata blocked");
        assert!(matches!(err, NetError::Blocked(_)));
    }

    #[tokio::test]
    async fn resolver_filters_names_at_connect_time() {
        use std::str::FromStr;
        let public = GuardedResolver {
            scope: NetworkScope::Public,
        };
        let name = Name::from_str("localhost").expect("name");
        let err = public
            .resolve(name)
            .await
            .err()
            .expect("loopback answers are dropped");
        assert!(err.to_string().contains("no address allowed"), "{err}");

        let loopback = GuardedResolver {
            scope: NetworkScope::Loopback,
        };
        let name = Name::from_str("localhost").expect("name");
        let addrs: Vec<SocketAddr> = loopback.resolve(name).await.expect("resolves").collect();
        assert!(addrs.iter().all(|a| a.ip().is_loopback()) && !addrs.is_empty());
    }

    #[tokio::test]
    async fn redirects_are_not_followed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let reply = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            socket.write_all(reply.as_bytes()).await.expect("write");
        });
        let client = factory(Vec::new())
            .build(&HttpClientOptions::new(NetworkScope::Loopback))
            .expect("client");
        let response = client
            .get(Url::parse(&format!("http://{addr}/")).expect("url"))
            .expect("request")
            .send()
            .await
            .expect("response");
        assert_eq!(response.status(), reqwest::StatusCode::FOUND);
        server.await.expect("server");
    }
}
