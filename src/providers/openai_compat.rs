//! OpenAI-compatible adapter (llama.cpp, vLLM, LM Studio, LocalAI and cloud presets).
//! Owned by the OpenAI-compatible and Ollama providers workstream.

use std::sync::Arc;

use super::{LlmProvider, ProviderConfig};
use crate::llm::ProviderError;

/// Builds the adapter for one backend.
pub fn build(config: ProviderConfig) -> Result<Arc<dyn LlmProvider>, ProviderError> {
    let _ = config;
    Err(ProviderError::Unsupported(
        "openai_compat adapter is not implemented yet".into(),
    ))
}
