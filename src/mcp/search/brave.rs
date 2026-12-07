//! Brave Search provider.
//! Owned by the MCP hub, gateway and web search workstream.

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use url::Url;

use super::{MAX_RESULTS, RawResult, SearchProvider, SearchResult, endpoint, fetch_json, finish};
use crate::error::AppError;
use crate::net::GuardedHttpClient;

/// `GET {base}/res/v1/web/search` with the `X-Subscription-Token` header.
pub struct BraveProvider {
    client: GuardedHttpClient,
    base: Url,
    api_key: SecretString,
}

impl BraveProvider {
    pub fn new(client: GuardedHttpClient, base: Url, api_key: SecretString) -> Self {
        Self {
            client,
            base,
            api_key,
        }
    }
}

#[async_trait]
impl SearchProvider for BraveProvider {
    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<SearchResult>, AppError> {
        let count = max_results.clamp(1, MAX_RESULTS);
        let mut url = endpoint(&self.base, "res/v1/web/search");
        url.query_pairs_mut()
            .append_pair("q", query)
            .append_pair("count", &count.to_string());
        let request = self
            .client
            .get(url)?
            .header("X-Subscription-Token", self.api_key.expose_secret());
        let body = fetch_json(&self.client, request).await?;
        let hits = body["web"]["results"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let raw = hits
            .iter()
            .map(|hit| RawResult {
                title: hit["title"].as_str(),
                url: hit["url"].as_str(),
                snippet: hit["description"].as_str(),
                published_at: hit
                    .get("page_age")
                    .or_else(|| hit.get("age"))
                    .and_then(Value::as_str),
            })
            .collect();
        Ok(finish(raw, max_results))
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use serde_json::json;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::tests::{config_for, http_factory};
    use super::super::{SearchProviderKind, build_provider};

    #[tokio::test]
    async fn brave_sends_token_and_maps_results() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/res/v1/web/search"))
            .and(query_param("q", "kigi"))
            .and(query_param("count", "2"))
            .and(header("x-subscription-token", "brave-key"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "web": { "results": [
                    { "title": "A", "url": "https://a.example/", "description": "first",
                      "page_age": "2026-02-01T00:00:00" },
                    { "title": "B", "url": "https://b.example/", "description": "second" },
                    { "title": "C", "url": "https://c.example/", "description": "third" }
                ]}
            })))
            .expect(1)
            .mount(&server)
            .await;
        let config = config_for(SearchProviderKind::Brave, &server.uri());
        let key = SecretString::from("brave-key".to_owned());
        let provider = build_provider(&http_factory(), &config, Some(key)).expect("provider");
        let hits = provider.search("kigi", 2).await.expect("search");
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].snippet, "first");
        assert_eq!(hits[0].published_at.as_deref(), Some("2026-02-01T00:00:00"));
        assert_eq!(hits[1].published_at, None);
    }
}
