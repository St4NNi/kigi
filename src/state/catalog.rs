use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::auth::principal::Principal;
use crate::config::ProviderKind;
use crate::error::AppError;
use crate::ids::{BackendId, ModelId, RequestId, RouteId};
use crate::llm::{
    ChatRequest, ChatStream, CompleteRequest, Dialect, EmbedRequest, EmbedResponse,
    ModelCapability, ModelKind, ProviderError,
};

/// One price tier. Prices are integer micro-USD per one million tokens; the
/// tier with the highest `min_input_tokens` not above the request's total
/// input tokens applies (tiered long-context pricing).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PriceTier {
    pub min_input_tokens: u64,
    pub input_micro_usd_per_mtok: i64,
    pub output_micro_usd_per_mtok: i64,
    pub cache_read_micro_usd_per_mtok: i64,
    pub cache_write_micro_usd_per_mtok: i64,
}

/// Prices for one model, tiers sorted by `min_input_tokens` ascending.
/// An empty list means the model is free (typical for local models).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModelPricing {
    pub tiers: Vec<PriceTier>,
}

impl ModelPricing {
    pub fn free() -> Self {
        Self::default()
    }

    pub fn is_free(&self) -> bool {
        self.tiers.iter().all(|tier| {
            tier.input_micro_usd_per_mtok == 0
                && tier.output_micro_usd_per_mtok == 0
                && tier.cache_read_micro_usd_per_mtok == 0
                && tier.cache_write_micro_usd_per_mtok == 0
        })
    }

    /// The tier that applies to a request with `total_input_tokens`.
    pub fn tier_for(&self, total_input_tokens: u64) -> Option<&PriceTier> {
        self.tiers
            .iter()
            .filter(|tier| tier.min_input_tokens <= total_input_tokens)
            .max_by_key(|tier| tier.min_input_tokens)
    }
}

/// A client-visible model as the catalog sees it right now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogModel {
    pub id: ModelId,
    /// Client-visible name (`model` in requests).
    pub name: String,
    pub display_name: String,
    pub description: String,
    pub kind: ModelKind,
    pub capabilities: Vec<ModelCapability>,
    pub context_window: Option<u32>,
    pub max_output_tokens: Option<u32>,
    /// Every enabled route goes to a local backend (and there is at least one).
    pub is_local: bool,
    /// Loaded in memory on at least one backend.
    pub loaded: bool,
    /// At least one enabled route is healthy (breaker closed).
    pub available: bool,
    pub pricing: ModelPricing,
}

/// The backend and route that actually served a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteTarget {
    pub model_id: ModelId,
    pub route_id: RouteId,
    pub backend_id: BackendId,
    pub backend_name: String,
    pub provider_kind: ProviderKind,
    pub dialect: Dialect,
    pub upstream_model: String,
    pub is_local: bool,
}

/// Per-call routing context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallContext {
    pub request_id: RequestId,
    /// The client's wire format.
    pub client_dialect: Dialect,
    /// Allow same-dialect passthrough (false while a server-side tool loop runs).
    pub allow_passthrough: bool,
}

/// An open upstream stream plus where it went.
pub struct RoutedStream {
    pub stream: ChatStream,
    pub target: RouteTarget,
    /// The provider was called in passthrough mode (frames carry `raw`).
    pub passthrough: bool,
    /// Attempts made, including retries and fallbacks (1 = first try).
    pub attempts: u32,
}

impl std::fmt::Debug for RoutedStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoutedStream")
            .field("target", &self.target)
            .field("passthrough", &self.passthrough)
            .field("attempts", &self.attempts)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RoutedEmbedding {
    pub response: EmbedResponse,
    pub target: RouteTarget,
}

/// Model catalog and router: resolution, selection, retries, fallback and
/// circuit breaking. Implemented by the routing workstream.
#[async_trait]
pub trait ModelCatalog: Send + Sync {
    /// Visible, enabled models the principal may use.
    async fn list_models(&self, principal: &Principal) -> Result<Vec<CatalogModel>, AppError>;

    /// Resolves a client-visible name. Unknown, disabled, wrong-kind and
    /// not-permitted models all return `NotFound` (no enumeration).
    async fn resolve(
        &self,
        principal: &Principal,
        model: &str,
        kind: ModelKind,
    ) -> Result<CatalogModel, AppError>;

    /// Selects a route and opens a chat stream. Retries and falls back across
    /// routes on retryable errors before any frame is returned.
    async fn open_chat(
        &self,
        model: &CatalogModel,
        request: ChatRequest,
        ctx: &CallContext,
    ) -> Result<RoutedStream, AppError>;

    /// Like [`Self::open_chat`], but every attempt uses a local backend, also
    /// when the model has gained cloud routes since it was resolved.
    async fn open_chat_local_only(
        &self,
        model: &CatalogModel,
        request: ChatRequest,
        ctx: &CallContext,
    ) -> Result<RoutedStream, AppError> {
        if !model.is_local {
            let reason = format!("no local backend for model {}", model.name);
            return Err(AppError::Upstream(ProviderError::NoRoute(reason)));
        }
        self.open_chat(model, request, ctx).await
    }

    async fn open_complete(
        &self,
        model: &CatalogModel,
        request: CompleteRequest,
        ctx: &CallContext,
    ) -> Result<RoutedStream, AppError>;

    async fn embed(
        &self,
        model: &CatalogModel,
        request: EmbedRequest,
        ctx: &CallContext,
    ) -> Result<RoutedEmbedding, AppError>;

    /// Exact upstream token count when a route supports it.
    async fn count_tokens(
        &self,
        model: &CatalogModel,
        request: ChatRequest,
        ctx: &CallContext,
    ) -> Result<Option<u64>, AppError>;

    /// Reloads backends, models, routes and prices from the database.
    async fn reload(&self) -> Result<(), AppError>;

    /// Output tokens a backend just streamed, recorded live by every call.
    fn record_output_tokens(&self, _backend_id: &BackendId, _tokens: u64) {}

    /// Final output tokens and generation time of one completed call.
    fn record_generation_sample(
        &self,
        _backend_id: &BackendId,
        _output_tokens: u64,
        _duration_ms: u64,
    ) {
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_selection_uses_highest_threshold_reached() {
        let pricing = ModelPricing {
            tiers: vec![
                PriceTier {
                    min_input_tokens: 0,
                    input_micro_usd_per_mtok: 3_000_000,
                    ..PriceTier::default()
                },
                PriceTier {
                    min_input_tokens: 200_000,
                    input_micro_usd_per_mtok: 6_000_000,
                    ..PriceTier::default()
                },
            ],
        };
        assert_eq!(
            pricing.tier_for(10).map(|t| t.input_micro_usd_per_mtok),
            Some(3_000_000)
        );
        assert_eq!(
            pricing
                .tier_for(200_000)
                .map(|t| t.input_micro_usd_per_mtok),
            Some(6_000_000)
        );
        assert!(!pricing.is_free());
        assert!(ModelPricing::free().is_free());
        assert!(ModelPricing::free().tier_for(5).is_none());
    }
}
