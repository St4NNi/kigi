//! Ollama native adapter (`/api/chat`, `/api/generate`, `/api/embed`, `/api/tags`, `/api/ps`).
//! Owned by the OpenAI-compatible and Ollama providers workstream.

use std::sync::Arc;

use super::{LlmProvider, ProviderConfig};
use crate::llm::ProviderError;

/// Builds the adapter for one backend.
pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    let _ = config;
    Err(ProviderError::Unsupported(
        "ollama adapter is not implemented yet".into(),
    ))
}
