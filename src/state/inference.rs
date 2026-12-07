use std::net::IpAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use super::catalog::RouteTarget;
use super::quota::UsageEndpoint;
use crate::auth::principal::Principal;
use crate::error::AppError;
use crate::ids::RequestId;
use crate::llm::{
    ChatRequest, ChatStream, CompleteRequest, Dialect, EmbedRequest, EmbedResponse, ProviderError,
};

/// Server-side MCP tool execution for a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum McpMode {
    /// No server-side tools (the default for `/v1/*`).
    #[default]
    Off,
    /// Inject permitted tools and run approved `auto_run` calls server-side
    /// (`X-Kigi-MCP: auto`, or Lite Chat with tools enabled).
    Auto,
}

#[derive(Debug, Clone)]
pub struct InferenceContext {
    pub principal: Arc<Principal>,
    pub request_id: RequestId,
    pub client_dialect: Dialect,
    pub endpoint: UsageEndpoint,
    pub client_ip: Option<IpAddr>,
    pub mcp: McpMode,
}

/// The response stream of an inference call. Quota settlement happens when
/// the stream ends or is dropped.
pub struct InferenceStream {
    pub stream: ChatStream,
    /// Client-visible model name.
    pub model: String,
    pub target: RouteTarget,
    /// Frames carry raw upstream bytes in the client's dialect.
    pub passthrough: bool,
}

impl std::fmt::Debug for InferenceStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InferenceStream")
            .field("model", &self.model)
            .field("target", &self.target)
            .field("passthrough", &self.passthrough)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenCount {
    pub input_tokens: u64,
    /// Counted locally rather than by the upstream.
    pub estimated: bool,
}

/// The unified inference pipeline: authorization, admission, reservation,
/// routing, the MCP tool loop and settlement. Implemented by the inference
/// workstream; called by `/v1/*`, `/v1/messages` and Lite Chat.
#[async_trait]
pub trait Inference: Send + Sync {
    async fn chat(
        &self,
        ctx: InferenceContext,
        request: ChatRequest,
    ) -> Result<InferenceStream, AppError>;

    /// Like [`Self::chat`], but the call only ever uses local backends.
    /// Pipelines that cannot guarantee this refuse the call.
    async fn chat_local_only(
        &self,
        _ctx: InferenceContext,
        _request: ChatRequest,
    ) -> Result<InferenceStream, AppError> {
        let reason = "local-only calls are not supported here".to_owned();
        Err(AppError::Upstream(ProviderError::NoRoute(reason)))
    }

    async fn complete(
        &self,
        ctx: InferenceContext,
        request: CompleteRequest,
    ) -> Result<InferenceStream, AppError>;

    async fn embed(
        &self,
        ctx: InferenceContext,
        request: EmbedRequest,
    ) -> Result<EmbedResponse, AppError>;

    async fn count_tokens(
        &self,
        ctx: InferenceContext,
        request: ChatRequest,
    ) -> Result<TokenCount, AppError>;
}
