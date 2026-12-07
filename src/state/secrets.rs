use async_trait::async_trait;
use secrecy::SecretString;
use serde::{Deserialize, Serialize};

use crate::error::AppError;
use crate::ids::SecretId;

/// Why a secret exists. Part of the AES-GCM associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretPurpose {
    BackendApiKey,
    OidcClientSecret,
    McpCredential,
    SearchApiKey,
    Generic,
}

impl SecretPurpose {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BackendApiKey => "backend_api_key",
            Self::OidcClientSecret => "oidc_client_secret",
            Self::McpCredential => "mcp_credential",
            Self::SearchApiKey => "search_api_key",
            Self::Generic => "generic",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "backend_api_key" => Some(Self::BackendApiKey),
            "oidc_client_secret" => Some(Self::OidcClientSecret),
            "mcp_credential" => Some(Self::McpCredential),
            "search_api_key" => Some(Self::SearchApiKey),
            "generic" => Some(Self::Generic),
            _ => None,
        }
    }
}

/// Encrypted credential storage (`secrets` table). Plaintext never touches
/// the database, logs or API responses.
#[async_trait]
pub trait SecretStore: Send + Sync {
    /// Stores a new secret and returns its ID.
    async fn put(&self, purpose: SecretPurpose, value: SecretString) -> Result<SecretId, AppError>;

    /// Replaces the value of an existing secret (same ID and purpose).
    async fn replace(&self, id: &SecretId, value: SecretString) -> Result<(), AppError>;

    /// Decrypts a secret. `NotFound` if the ID does not exist.
    async fn get(&self, id: &SecretId) -> Result<SecretString, AppError>;

    async fn delete(&self, id: &SecretId) -> Result<(), AppError>;
}
