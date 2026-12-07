//! Internal representation (IR) shared by dialects, providers and inference.
//!
//! This module depends on nothing else in the crate. Dialect codecs translate
//! wire formats to and from these types; providers stream [`StreamFrame`]s;
//! inference aggregates and meters them.

pub mod embed;
pub mod error;
pub mod event;
pub mod model;
pub mod request;
pub mod usage;

pub use embed::{EmbedInput, EmbedRequest, EmbedResponse, Embedding, EncodingFormat};
pub use error::ProviderError;
pub use event::{ChatEvent, FinishReason, RawFrame, StreamFrame};
pub use model::{DiscoveredModel, LoadedModelInfo, ModelCapability, ModelKind};
pub use request::{
    CacheControl, ChatRequest, CompleteRequest, ContentPart, Dialect, ImageSource, Message,
    OriginBody, ReasoningConfig, ReasoningMode, ResponseFormat, Role, ToolCall, ToolChoice,
    ToolDefinition,
};
pub use usage::Usage;

use std::pin::Pin;

use futures::Stream;

/// The stream every provider call and every inference call returns.
pub type ChatStream = Pin<Box<dyn Stream<Item = Result<StreamFrame, ProviderError>> + Send>>;
