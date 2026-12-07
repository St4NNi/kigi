//! Embedding requests and responses.

use serde::{Deserialize, Serialize};

use super::request::OriginBody;
use super::usage::Usage;

/// One input item: text, or pre-tokenized ids (OpenAI allows both).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EmbedInput {
    Text(String),
    Tokens(Vec<u32>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncodingFormat {
    #[default]
    Float,
    Base64,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct EmbedRequest {
    pub model: String,
    pub input: Vec<EmbedInput>,
    #[serde(default)]
    pub dimensions: Option<u32>,
    /// What the client asked for; providers always return floats and the API
    /// layer encodes base64 when requested.
    #[serde(default)]
    pub encoding_format: EncodingFormat,
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub origin: Option<OriginBody>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Embedding {
    pub index: u32,
    pub vector: Vec<f32>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EmbedResponse {
    /// Upstream model name.
    pub model: String,
    pub data: Vec<Embedding>,
    pub usage: Usage,
}
