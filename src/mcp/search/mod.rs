//! Built-in proxied web search.
//! Owned by the MCP hub, gateway and web search workstream.
//!
//! Queries go to one configured provider through the guarded HTTP client.
//! Results are capped and result pages are never fetched.

pub mod brave;
pub mod searxng;
pub mod tavily;

use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::db::SettingsRepo;
use crate::error::AppError;
use crate::ids::SecretId;
use crate::llm::ProviderError;
use crate::net::client::read_limited;
use crate::net::{GuardedHttpClient, HttpClientFactory, HttpClientOptions, NetworkScope};
use crate::state::SecretStore;

/// Slug and config key of the built-in search server.
pub const SERVER_SLUG: &str = "search";
/// Name of the one tool the built-in server exposes.
pub const TOOL_NAME: &str = "web_search";
/// `settings` key of [`SearchConfig`].
pub const SETTINGS_KEY: &str = "search.config";
/// Most results one search returns.
pub const MAX_RESULTS: usize = 10;
const MAX_TITLE_CHARS: usize = 300;
const MAX_SNIPPET_CHARS: usize = 600;
const MAX_URL_CHARS: usize = 2048;
const MAX_QUERY_CHARS: usize = 400;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchProviderKind {
    Searxng,
    Brave,
    Tavily,
}

impl SearchProviderKind {
    /// Endpoint used when the admin sets no base URL.
    pub fn default_base_url(self) -> &'static str {
        match self {
            Self::Searxng => "http://127.0.0.1:8888",
            Self::Brave => "https://api.search.brave.com",
            Self::Tavily => "https://api.tavily.com",
        }
    }

    pub fn needs_api_key(self) -> bool {
        !matches!(self, Self::Searxng)
    }
}

/// Stored in `settings` under [`SETTINGS_KEY`]. The API key lives in the
/// secret store; only its ID is kept here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SearchConfig {
    pub enabled: bool,
    pub provider: SearchProviderKind,
    pub base_url: String,
    pub network_scope: NetworkScope,
    pub api_key_secret_id: Option<SecretId>,
    pub max_results: u32,
    pub timeout_ms: u64,
    pub auto_run: bool,
}

impl Default for SearchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: SearchProviderKind::Searxng,
            base_url: SearchProviderKind::Searxng.default_base_url().to_owned(),
            network_scope: NetworkScope::Loopback,
            api_key_secret_id: None,
            max_results: 5,
            timeout_ms: 10_000,
            auto_run: false,
        }
    }
}

impl SearchConfig {
    pub async fn load(settings: &SettingsRepo) -> Result<Self, AppError> {
        Ok(settings.get_json(SETTINGS_KEY).await?.unwrap_or_default())
    }

    pub async fn save(&self, settings: &SettingsRepo) -> Result<(), AppError> {
        settings.set_json(SETTINGS_KEY, self).await
    }

    pub fn base_url(&self) -> Result<Url, AppError> {
        let text = if self.base_url.trim().is_empty() {
            self.provider.default_base_url()
        } else {
            self.base_url.trim()
        };
        Url::parse(text).map_err(|e| AppError::bad_request(format!("invalid base_url: {e}")))
    }

    /// The guarded client for this config's scope and timeout.
    pub fn client(&self, http: &HttpClientFactory) -> Result<GuardedHttpClient, AppError> {
        let mut options = HttpClientOptions::new(self.network_scope);
        options.request_timeout = Some(Duration::from_millis(self.timeout_ms.max(1)));
        Ok(http.build(&options)?)
    }
}

/// One search hit. Fields are length-capped plain text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
    pub published_at: Option<String>,
}

#[async_trait]
pub trait SearchProvider: Send + Sync {
    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<SearchResult>, AppError>;
}

/// Builds the provider for `config`. `api_key` is required by Brave and Tavily.
pub fn build_provider(
    http: &HttpClientFactory,
    config: &SearchConfig,
    api_key: Option<SecretString>,
) -> Result<Box<dyn SearchProvider>, AppError> {
    let client = config.client(http)?;
    let base = config.base_url()?;
    client.validate(&base)?;
    let missing_key = || AppError::bad_request("the search provider needs an API key");
    Ok(match config.provider {
        SearchProviderKind::Searxng => Box::new(searxng::SearxngProvider::new(client, base)),
        SearchProviderKind::Brave => Box::new(brave::BraveProvider::new(
            client,
            base,
            api_key.ok_or_else(missing_key)?,
        )),
        SearchProviderKind::Tavily => Box::new(tavily::TavilyProvider::new(
            client,
            base,
            api_key.ok_or_else(missing_key)?,
        )),
    })
}

/// Runs one search with the configured provider and stored API key.
pub async fn run(
    http: &HttpClientFactory,
    secrets: &dyn SecretStore,
    config: &SearchConfig,
    query: &str,
    max_results: usize,
) -> Result<Vec<SearchResult>, AppError> {
    let query = clean_query(query)?;
    let api_key = match &config.api_key_secret_id {
        Some(id) => Some(secrets.get(id).await?),
        None => None,
    };
    build_provider(http, config, api_key)?
        .search(&query, max_results)
        .await
}

/// `base` with `path` appended to its path (keeps a path prefix such as
/// `/searx`).
pub(crate) fn endpoint(base: &Url, path: &str) -> Url {
    let mut url = base.clone();
    let joined = format!("{}/{}", base.path().trim_end_matches('/'), path);
    url.set_path(&joined);
    url.set_query(None);
    url.set_fragment(None);
    url
}

/// Sends a request and parses the JSON body, mapping HTTP errors.
pub(crate) async fn fetch_json(
    client: &GuardedHttpClient,
    request: reqwest::RequestBuilder,
) -> Result<Value, AppError> {
    let request = request
        .header(reqwest::header::ACCEPT, "application/json")
        .build()
        .map_err(|e| AppError::internal(format!("search request: {e}")))?;
    let response = client.execute(request).await?;
    let status = response.status();
    if !status.is_success() {
        return Err(AppError::Upstream(match status.as_u16() {
            401 | 403 => ProviderError::Auth("search provider rejected the API key".into()),
            429 => ProviderError::RateLimited {
                retry_after_secs: None,
                message: "search provider rate limit".into(),
            },
            code => ProviderError::Http {
                status: code,
                message: "search provider error".into(),
            },
        }));
    }
    let body = read_limited(response, MAX_RESPONSE_BYTES).await?;
    serde_json::from_slice(&body).map_err(|_| {
        AppError::Upstream(ProviderError::Decode("search response is not JSON".into()))
    })
}

fn clip(text: &str, max_chars: usize) -> String {
    let trimmed = text.trim();
    match trimmed.char_indices().nth(max_chars) {
        Some((end, _)) => format!("{}…", &trimmed[..end]),
        None => trimmed.to_owned(),
    }
}

/// A raw hit before capping.
pub(crate) struct RawResult<'a> {
    pub title: Option<&'a str>,
    pub url: Option<&'a str>,
    pub snippet: Option<&'a str>,
    pub published_at: Option<&'a str>,
}

/// Drops hits without an http(s) URL, caps text lengths and the count.
pub(crate) fn finish(raw: Vec<RawResult<'_>>, max_results: usize) -> Vec<SearchResult> {
    let limit = max_results.clamp(1, MAX_RESULTS);
    raw.into_iter()
        .filter_map(|hit| {
            let url = hit.url?.trim();
            let parsed = Url::parse(url).ok()?;
            if !matches!(parsed.scheme(), "http" | "https") || url.len() > MAX_URL_CHARS {
                return None;
            }
            Some(SearchResult {
                title: clip(hit.title.unwrap_or(url), MAX_TITLE_CHARS),
                url: url.to_owned(),
                snippet: clip(hit.snippet.unwrap_or_default(), MAX_SNIPPET_CHARS),
                published_at: hit
                    .published_at
                    .filter(|value| !value.trim().is_empty())
                    .map(|value| clip(value, 64)),
            })
        })
        .take(limit)
        .collect()
}

/// Validates and shortens a query.
pub fn clean_query(query: &str) -> Result<String, AppError> {
    let query = query.trim();
    if query.is_empty() {
        return Err(AppError::bad_request("query must not be empty"));
    }
    Ok(query.chars().take(MAX_QUERY_CHARS).collect())
}

/// Description of the `web_search` tool.
pub const TOOL_DESCRIPTION: &str = "Search the web. Returns titles, URLs and short snippets of \
     matching pages. Result pages are not fetched.";

/// JSON Schema of the `web_search` arguments.
pub fn tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": { "type": "string", "description": "Search terms" },
            "max_results": {
                "type": "integer",
                "minimum": 1,
                "maximum": MAX_RESULTS,
                "description": "Number of results to return"
            }
        },
        "required": ["query"],
        "additionalProperties": false
    })
}

/// Plain text rendering of results for models.
pub fn format_results(results: &[SearchResult]) -> String {
    if results.is_empty() {
        return "No results.".to_owned();
    }
    results
        .iter()
        .enumerate()
        .map(|(index, hit)| {
            let mut text = format!("{}. {}\n{}", index + 1, hit.title, hit.url);
            if let Some(date) = &hit.published_at {
                text.push_str(&format!("\nPublished: {date}"));
            }
            if !hit.snippet.is_empty() {
                text.push('\n');
                text.push_str(&hit.snippet);
            }
            text
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::crypto::pq::build_pq_client_tls_config_with_roots;
    use crate::net::NetGuard;

    pub(crate) fn http_factory() -> HttpClientFactory {
        let tls = build_pq_client_tls_config_with_roots(
            &crate::config::TlsConfig::default(),
            rustls::RootCertStore::empty(),
        )
        .expect("tls");
        HttpClientFactory::new(Arc::new(NetGuard::new(Vec::new())), Arc::new(tls))
    }

    pub(crate) fn config_for(provider: SearchProviderKind, base_url: &str) -> SearchConfig {
        SearchConfig {
            enabled: true,
            provider,
            base_url: base_url.to_owned(),
            network_scope: NetworkScope::Loopback,
            api_key_secret_id: None,
            max_results: 5,
            timeout_ms: 5_000,
            auto_run: false,
        }
    }

    #[test]
    fn results_are_filtered_and_capped() {
        let long = "x".repeat(5_000);
        let raw: Vec<RawResult<'_>> = (0..30)
            .map(|_| RawResult {
                title: Some("t"),
                url: Some("https://example.org/a"),
                snippet: Some(&long),
                published_at: Some(""),
            })
            .chain([RawResult {
                title: Some("evil"),
                url: Some("javascript:alert(1)"),
                snippet: None,
                published_at: None,
            }])
            .collect();
        let results = finish(raw, 50);
        assert_eq!(results.len(), MAX_RESULTS);
        assert!(results[0].snippet.chars().count() <= MAX_SNIPPET_CHARS + 1);
        assert_eq!(results[0].published_at, None);
        let none = finish(
            vec![RawResult {
                title: Some("evil"),
                url: Some("file:///etc/passwd"),
                snippet: None,
                published_at: None,
            }],
            5,
        );
        assert!(none.is_empty());
    }

    #[test]
    fn endpoints_keep_path_prefixes() {
        let base = Url::parse("http://127.0.0.1:8888/searx/?x=1").expect("url");
        assert_eq!(
            endpoint(&base, "search").as_str(),
            "http://127.0.0.1:8888/searx/search"
        );
        let root = Url::parse("https://api.tavily.com").expect("url");
        assert_eq!(
            endpoint(&root, "search").as_str(),
            "https://api.tavily.com/search"
        );
    }

    #[test]
    fn queries_are_checked() {
        assert!(clean_query("  ").is_err());
        assert_eq!(clean_query(" rust ").expect("query"), "rust");
        assert_eq!(
            clean_query(&"q".repeat(1000)).expect("query").len(),
            MAX_QUERY_CHARS
        );
    }

    #[test]
    fn providers_need_keys_and_allowed_urls() {
        let http = http_factory();
        let brave = config_for(SearchProviderKind::Brave, "http://127.0.0.1:1");
        assert!(build_provider(&http, &brave, None).is_err());
        let blocked = SearchConfig {
            network_scope: NetworkScope::Public,
            ..config_for(SearchProviderKind::Searxng, "http://169.254.169.254")
        };
        assert!(build_provider(&http, &blocked, None).is_err());
    }
}
