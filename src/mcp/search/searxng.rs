//! SearXNG search provider.
//! Owned by the MCP hub, gateway and web search workstream.

use async_trait::async_trait;
use serde_json::Value;
use url::Url;

use super::{RawResult, SearchProvider, SearchResult, endpoint, fetch_json, finish};
use crate::error::AppError;
use crate::net::GuardedHttpClient;

/// `GET {base}/search?q=...&format=json` (JSON output must be enabled).
#[derive(Debug, Clone)]
pub struct SearxngProvider {
    client: GuardedHttpClient,
    base: Url,
}

impl SearxngProvider {
    pub fn new(client: GuardedHttpClient, base: Url) -> Self {
        Self { client, base }
    }
}

#[async_trait]
impl SearchProvider for SearxngProvider {
    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<SearchResult>, AppError> {
        let mut url = endpoint(&self.base, "search");
        url.query_pairs_mut()
            .append_pair("q", query)
            .append_pair("format", "json");
        let request = self.client.get(url)?;
        let body = fetch_json(&self.client, request).await?;
        let hits = body["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let raw = hits
            .iter()
            .map(|hit| RawResult {
                title: hit["title"].as_str(),
                url: hit["url"].as_str(),
                snippet: hit["content"].as_str(),
                published_at: hit.get("publishedDate").and_then(Value::as_str),
            })
            .collect();
        Ok(finish(raw, max_results))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use wiremock::matchers::{method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::tests::{config_for, http_factory};
    use super::super::{SearchProviderKind, build_provider};

    #[tokio::test]
    async fn searxng_queries_json_and_caps_results() {
        let server = MockServer::start().await;
        let results: Vec<_> = (0..25)
            .map(|i| {
                json!({
                    "title": format!("Result {i}"),
                    "url": format!("https://example.org/{i}"),
                    "content": "snippet",
                    "publishedDate": "2026-01-01"
                })
            })
            .collect();
        Mock::given(method("GET"))
            .and(path("/searx/search"))
            .and(query_param("q", "rust mcp"))
            .and(query_param("format", "json"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "results": results })))
            .expect(2)
            .mount(&server)
            .await;
        let config = config_for(
            SearchProviderKind::Searxng,
            &format!("{}/searx", server.uri()),
        );
        let provider = build_provider(&http_factory(), &config, None).expect("provider");
        let hits = provider.search("rust mcp", 50).await.expect("search");
        assert_eq!(hits.len(), 10);
        assert_eq!(hits[0].title, "Result 0");
        assert_eq!(hits[0].published_at.as_deref(), Some("2026-01-01"));
        let few = provider.search("rust mcp", 3).await.expect("search");
        assert_eq!(few.len(), 3);
    }

    #[tokio::test]
    async fn searxng_http_errors_are_upstream_errors() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&server)
            .await;
        let config = config_for(SearchProviderKind::Searxng, &server.uri());
        let provider = build_provider(&http_factory(), &config, None).expect("provider");
        let err = provider.search("q", 5).await.expect_err("403");
        assert!(matches!(err, crate::error::AppError::Upstream(_)));
    }
}
