//! Tavily search provider.
//! Owned by the MCP hub, gateway and web search workstream.

use async_trait::async_trait;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use url::Url;

use super::{MAX_RESULTS, RawResult, SearchProvider, SearchResult, endpoint, fetch_json, finish};
use crate::error::AppError;
use crate::net::GuardedHttpClient;

/// `POST {base}/search` with a bearer token. Raw page content is not requested.
pub struct TavilyProvider {
    client: GuardedHttpClient,
    base: Url,
    api_key: SecretString,
}

impl TavilyProvider {
    pub fn new(client: GuardedHttpClient, base: Url, api_key: SecretString) -> Self {
        Self {
            client,
            base,
            api_key,
        }
    }
}

#[async_trait]
impl SearchProvider for TavilyProvider {
    async fn search(&self, query: &str, max_results: usize) -> Result<Vec<SearchResult>, AppError> {
        let body = json!({
            "query": query,
            "max_results": max_results.clamp(1, MAX_RESULTS),
            "search_depth": "basic",
            "include_answer": false,
            "include_raw_content": false,
            "include_images": false,
        });
        let request = self
            .client
            .post(endpoint(&self.base, "search"))?
            .bearer_auth(self.api_key.expose_secret())
            .json(&body);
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
                published_at: hit.get("published_date").and_then(Value::as_str),
            })
            .collect();
        Ok(finish(raw, max_results))
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;
    use serde_json::json;
    use wiremock::matchers::{body_partial_json, header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::super::tests::{config_for, http_factory};
    use super::super::{SearchProviderKind, build_provider};

    #[tokio::test]
    async fn tavily_posts_query_with_bearer_key() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/search"))
            .and(header("authorization", "Bearer tvly-key"))
            .and(body_partial_json(json!({
                "query": "post quantum",
                "max_results": 10,
                "include_raw_content": false
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "results": [
                    { "title": "PQC", "url": "https://pqc.example/", "content": "ML-KEM",
                      "published_date": "2026-03-03" },
                    { "title": "bad", "url": "ftp://x.example/", "content": "dropped" }
                ]
            })))
            .expect(1)
            .mount(&server)
            .await;
        let config = config_for(SearchProviderKind::Tavily, &server.uri());
        let key = SecretString::from("tvly-key".to_owned());
        let provider = build_provider(&http_factory(), &config, Some(key)).expect("provider");
        let hits = provider.search("post quantum", 99).await.expect("search");
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].title, "PQC");
        assert_eq!(hits[0].published_at.as_deref(), Some("2026-03-03"));
    }
}
