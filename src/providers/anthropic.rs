//! Anthropic Messages adapter (`/v1/messages`, `/v1/messages/count_tokens`).
//! Owned by the Anthropic dialect and provider workstream.

use std::sync::Arc;

use super::{LlmProvider, ProviderConfig};
use crate::llm::ProviderError;

/// Builds the adapter for one backend.
pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    let _ = config;
    Err(ProviderError::Unsupported(
        "anthropic adapter is not implemented yet".into(),
    ))
}
