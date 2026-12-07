//! Backend adapters behind one streaming trait.
//!
//! Each adapter (`openai_compat`, `ollama`, `anthropic`) exposes
//! `pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError>`,
//! which [`ProviderFactory`] dispatches to by [`ProviderKind`].

pub mod anthropic;
pub mod ollama;
pub mod openai_compat;
pub mod presets;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use secrecy::SecretString;
use url::Url;

pub use crate::config::ProviderKind;
use crate::ids::{BackendId, RequestId};
use crate::llm::{
    ChatRequest, ChatStream, CompleteRequest, Dialect, EmbedRequest, EmbedResponse, ProviderError,
};
pub use crate::llm::{DiscoveredModel, LoadedModelInfo};
use crate::net::{GuardedHttpClient, HttpClientFactory, HttpClientOptions, NetworkScope};

/// Per-backend timeouts (from the `backends` row).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendTimeouts {
    pub connect: Duration,
    /// Until response headers arrive.
    pub first_byte: Duration,
    /// Maximum silence between stream frames.
    pub idle: Duration,
    /// Whole call.
    pub total: Duration,
}

impl Default for BackendTimeouts {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            first_byte: Duration::from_secs(120),
            idle: Duration::from_secs(60),
            total: Duration::from_secs(600),
        }
    }
}

/// Everything an adapter needs about one backend, with the API key already
/// decrypted. Built by the router from `backends` + `secrets`.
#[derive(Debug, Clone)]
pub struct BackendSnapshot {
    pub id: BackendId,
    pub name: String,
    pub kind: ProviderKind,
    /// Preset id from [`presets`], for example `"vllm"` or `"openrouter"`.
    pub preset: Option<String>,
    pub base_url: Url,
    pub network_scope: NetworkScope,
    pub api_key: Option<SecretString>,
    /// Non-secret extra request headers.
    pub headers: BTreeMap<String, String>,
    /// Extra body fields the admin allows through the dialect allowlist.
    pub extra_params: Vec<String>,
    /// API version header/query value (Azure `api-version`, `anthropic-version`).
    pub api_version: Option<String>,
    pub enabled: bool,
    pub is_local: bool,
    pub priority: i64,
    pub weight: u32,
    pub max_concurrency: Option<u32>,
    pub timeouts: BackendTimeouts,
}

/// Limits applied to one call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallLimits {
    pub first_byte_timeout: Duration,
    pub idle_timeout: Duration,
    pub total_timeout: Duration,
    /// Maximum SSE event / NDJSON line size.
    pub max_frame_bytes: usize,
    /// Maximum total response size.
    pub max_response_bytes: usize,
}

impl CallLimits {
    pub fn from_backend(
        timeouts: &BackendTimeouts,
        inference: &crate::config::InferenceConfig,
    ) -> Self {
        Self {
            first_byte_timeout: timeouts.first_byte,
            idle_timeout: timeouts.idle,
            total_timeout: timeouts.total,
            max_frame_bytes: inference.max_frame_bytes,
            max_response_bytes: inference.max_response_bytes,
        }
    }
}

impl Default for CallLimits {
    fn default() -> Self {
        Self::from_backend(
            &BackendTimeouts::default(),
            &crate::config::InferenceConfig::default(),
        )
    }
}

#[derive(Debug, Clone)]
pub struct ChatCall {
    pub request_id: RequestId,
    pub request: ChatRequest,
    /// Model name to send upstream (from the route).
    pub upstream_model: String,
    /// Forward `request.origin` with minimal edits and attach [`crate::llm::RawFrame`]s.
    /// Only set when `request.origin.dialect == provider.dialect()`.
    pub passthrough: bool,
    pub limits: CallLimits,
}

#[derive(Debug, Clone)]
pub struct CompleteCall {
    pub request_id: RequestId,
    pub request: CompleteRequest,
    pub upstream_model: String,
    pub passthrough: bool,
    pub limits: CallLimits,
}

#[derive(Debug, Clone)]
pub struct EmbedCall {
    pub request_id: RequestId,
    pub request: EmbedRequest,
    pub upstream_model: String,
    pub limits: CallLimits,
}

/// One backend. Streaming methods resolve once the upstream accepted the
/// request (2xx status received); errors before that point follow
/// [`ProviderError::retryable`]. Upstream calls always stream.
#[async_trait]
pub trait LlmProvider: Send + Sync + 'static {
    fn kind(&self) -> ProviderKind;
    fn dialect(&self) -> Dialect;
    fn backend(&self) -> &BackendSnapshot;

    async fn chat(&self, call: ChatCall) -> Result<ChatStream, ProviderError>;

    async fn complete(&self, call: CompleteCall) -> Result<ChatStream, ProviderError> {
        let _ = call;
        Err(ProviderError::Unsupported("text completions".into()))
    }

    async fn embed(&self, call: EmbedCall) -> Result<EmbedResponse, ProviderError> {
        let _ = call;
        Err(ProviderError::Unsupported("embeddings".into()))
    }

    /// Exact input token count when the backend offers one.
    async fn count_tokens(&self, call: ChatCall) -> Result<Option<u64>, ProviderError> {
        let _ = call;
        Ok(None)
    }

    async fn list_models(&self) -> Result<Vec<DiscoveredModel>, ProviderError>;

    async fn loaded_models(&self) -> Result<Vec<LoadedModelInfo>, ProviderError> {
        Ok(Vec::new())
    }

    /// Cheap reachability check used by health probes and "test backend".
    async fn health(&self) -> Result<(), ProviderError>;
}

/// What [`ProviderFactory`] hands to an adapter's `build`.
#[derive(Debug, Clone)]
pub struct ProviderConfig {
    pub backend: BackendSnapshot,
    /// Guarded client bound to `backend.network_scope`.
    pub http: GuardedHttpClient,
}

/// Builds adapters with guarded PQ-TLS HTTP clients.
#[derive(Debug, Clone)]
pub struct ProviderFactory {
    http: HttpClientFactory,
}

impl ProviderFactory {
    pub fn new(http: HttpClientFactory) -> Self {
        Self { http }
    }

    pub fn http(&self) -> &HttpClientFactory {
        &self.http
    }

    pub fn build(&self, backend: BackendSnapshot) -> Result<Arc<dyn LlmProvider>, ProviderError> {
        let mut options = HttpClientOptions::new(backend.network_scope);
        options.connect_timeout = backend.timeouts.connect;
        let http = self
            .http
            .build(&options)
            .map_err(|e| ProviderError::Internal(e.to_string()))?;
        http.validate(&backend.base_url)
            .map_err(|e| ProviderError::Blocked(e.to_string()))?;
        let config = ProviderConfig { backend, http };
        match config.backend.kind {
            ProviderKind::OpenaiCompat => openai_compat::build(config),
            ProviderKind::Ollama => ollama::build(config),
            ProviderKind::Anthropic => anthropic::build(config),
        }
    }
}
