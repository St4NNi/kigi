//! Static configuration types (`kigi.toml`, `KIGI__*` environment, CLI flags).

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::PathBuf;

use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use url::Url;

use crate::net::NetworkScope;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    pub tls: TlsConfig,
    pub crypto: CryptoConfig,
    pub database: DatabaseConfig,
    pub auth: AuthConfig,
    pub oidc: OidcConfig,
    pub metrics: MetricsConfig,
    pub logging: LoggingConfig,
    pub inference: InferenceConfig,
    pub quota: QuotaConfig,
    pub mcp: McpConfig,
    pub backends: BackendsConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    /// Address of the main HTTP(S) listener.
    pub listen: SocketAddr,
    /// External URL users reach Kigi at (used for OIDC redirects and cookies).
    pub public_url: Option<Url>,
    /// Allow plain HTTP on a non-loopback listener without TLS.
    pub allow_insecure_http: bool,
    /// Peers whose `X-Forwarded-For` / `Forwarded` headers are trusted.
    pub trusted_proxies: Vec<IpNet>,
    /// Serve the web UI from this directory instead of the embedded assets.
    pub web_dir: Option<PathBuf>,
    /// Body limit for `/v1/*` and `/mcp` requests.
    pub max_v1_body_bytes: usize,
    /// Body limit for `/api/*` and `/auth/*` requests.
    pub max_api_body_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8080)),
            public_url: None,
            allow_insecure_http: false,
            trusted_proxies: Vec::new(),
            web_dir: None,
            max_v1_body_bytes: 32 * 1024 * 1024,
            max_api_body_bytes: 1024 * 1024,
        }
    }
}

/// Post-quantum key exchange policy for TLS (inbound and outbound).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PqTlsMode {
    /// Offer `X25519MLKEM768` first, fall back to classical groups.
    #[default]
    Prefer,
    /// TLS 1.3 only with hybrid post-quantum groups only.
    StrictTls13,
    /// Classical groups only (for broken middleboxes).
    Classical,
}

impl PqTlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prefer => "prefer",
            Self::StrictTls13 => "strict_tls13",
            Self::Classical => "classical",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsMinVersion {
    #[default]
    Tls12,
    Tls13,
}

impl TlsMinVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
        }
    }
}

impl Serialize for TlsMinVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for TlsMinVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Text(String),
            Number(f64),
        }
        let text = match Raw::deserialize(deserializer)? {
            Raw::Text(text) => text,
            Raw::Number(number) => format!("{number:.1}"),
        };
        match text.trim().to_ascii_lowercase().as_str() {
            "1.2" | "tls12" | "tls1.2" => Ok(Self::Tls12),
            "1.3" | "tls13" | "tls1.3" => Ok(Self::Tls13),
            other => Err(serde::de::Error::custom(format!(
                "unsupported TLS version {other:?}, expected \"1.2\" or \"1.3\""
            ))),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain. Inbound HTTPS is enabled when both paths are set.
    pub cert_path: Option<PathBuf>,
    /// PEM private key.
    pub key_path: Option<PathBuf>,
    pub post_quantum: PqTlsMode,
    pub min_version: TlsMinVersion,
}

impl TlsConfig {
    pub fn inbound_enabled(&self) -> bool {
        self.cert_path.is_some() && self.key_path.is_some()
    }

    /// The effective minimum version (strict mode forces TLS 1.3).
    pub fn effective_min_version(&self) -> TlsMinVersion {
        match self.post_quantum {
            PqTlsMode::StrictTls13 => TlsMinVersion::Tls13,
            _ => self.min_version,
        }
    }
}

/// ML-KEM parameter set for the at-rest hybrid KEM.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PqKemLevel {
    #[default]
    #[serde(rename = "ml-kem-768", alias = "mlkem768", alias = "ml_kem_768")]
    MlKem768,
    #[serde(rename = "ml-kem-1024", alias = "mlkem1024", alias = "ml_kem_1024")]
    MlKem1024,
}

impl PqKemLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlKem768 => "ml-kem-768",
            Self::MlKem1024 => "ml-kem-1024",
        }
    }

    /// Name of the hybrid construction (`x25519-mlkem768` style).
    pub fn hybrid_name(self) -> &'static str {
        match self {
            Self::MlKem768 => "x25519-mlkem768",
            Self::MlKem1024 => "x25519-mlkem1024",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CryptoConfig {
    /// Used when `KIGI_MASTER_KEY` is not set. Created with mode 0600 if missing.
    pub master_key_file: PathBuf,
    /// Wrap the data encryption key with the hybrid X25519 + ML-KEM envelope.
    pub pq_envelope: bool,
    pub kem_level: PqKemLevel,
    /// Sign every audit log entry with ML-DSA-65.
    pub pq_audit_signing: bool,
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            master_key_file: PathBuf::from("kigi.master.key"),
            pq_envelope: true,
            kem_level: PqKemLevel::MlKem768,
            pq_audit_signing: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DatabaseConfig {
    pub path: PathBuf,
    pub read_pool_size: u32,
}

impl Default for DatabaseConfig {
    fn default() -> Self {
        Self {
            path: PathBuf::from("kigi.db"),
            read_pool_size: 8,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalLoginMode {
    #[default]
    Enabled,
    AdminOnly,
    Disabled,
}

impl LocalLoginMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "enabled",
            Self::AdminOnly => "admin_only",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AuthConfig {
    pub local_login: LocalLoginMode,
    pub session_idle_secs: u64,
    pub session_absolute_secs: u64,
    pub password_min_length: usize,
    /// Longest lifetime of a new or rotated API key under every policy. An
    /// admin setting saved in the console replaces it.
    pub api_key_max_ttl_secs: Option<i64>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            local_login: LocalLoginMode::Enabled,
            session_idle_secs: 8 * 3600,
            session_absolute_secs: 7 * 24 * 3600,
            password_min_length: 12,
            api_key_max_ttl_secs: None,
        }
    }
}

/// Optional OIDC bootstrap settings. The Admin UI can override them at runtime.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OidcConfig {
    pub enabled: bool,
    pub provider_name: String,
    pub issuer_url: Option<Url>,
    pub client_id: Option<String>,
    /// Name of the environment variable holding the client secret.
    pub client_secret_env: Option<String>,
    pub scopes: Vec<String>,
    pub groups_claim: String,
    pub admin_groups: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub network_scope: NetworkScope,
}

impl Default for OidcConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider_name: "Single sign-on".to_owned(),
            issuer_url: None,
            client_id: None,
            client_secret_env: None,
            scopes: vec!["openid".into(), "profile".into(), "email".into()],
            groups_claim: "groups".to_owned(),
            admin_groups: Vec::new(),
            allowed_groups: Vec::new(),
            network_scope: NetworkScope::Public,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MetricsConfig {
    pub enabled: bool,
    /// Separate Prometheus listener. Must be a loopback address.
    pub listen: SocketAddr,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9464)),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LoggingConfig {
    pub format: LogFormat,
    /// `tracing_subscriber::EnvFilter` directive; `RUST_LOG` wins when set.
    pub filter: String,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::Text,
            filter: "info".to_owned(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InferenceConfig {
    /// Maximum server-side MCP tool loop iterations per request.
    pub max_tool_iterations: u32,
    /// Maximum size of one upstream SSE event or NDJSON line.
    pub max_frame_bytes: usize,
    /// Maximum total upstream response size.
    pub max_response_bytes: usize,
    /// Abort an upstream stream that is silent for this long.
    pub stream_idle_timeout_secs: u64,
    /// Output token cap applied when the client sets none.
    pub default_max_output_tokens: Option<u32>,
}

impl Default for InferenceConfig {
    fn default() -> Self {
        Self {
            max_tool_iterations: 8,
            max_frame_bytes: 2 * 1024 * 1024,
            max_response_bytes: 64 * 1024 * 1024,
            stream_idle_timeout_secs: 120,
            default_max_output_tokens: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct QuotaConfig {
    /// Unauthenticated per-IP request limit (`None` disables it).
    pub ip_requests_per_minute: Option<u32>,
    /// Pending reservations older than this are settled as orphaned.
    pub reservation_timeout_secs: u64,
    pub sweep_interval_secs: u64,
}

impl Default for QuotaConfig {
    fn default() -> Self {
        Self {
            ip_requests_per_minute: Some(600),
            reservation_timeout_secs: 900,
            sweep_interval_secs: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    /// Allow the static stdio servers below to start. Off by default.
    pub enable_stdio: bool,
    pub stdio: BTreeMap<String, StdioServerConfig>,
    pub tool_timeout_secs: u64,
    pub max_tool_output_bytes: usize,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            enable_stdio: false,
            stdio: BTreeMap::new(),
            tool_timeout_secs: 60,
            max_tool_output_bytes: 256 * 1024,
        }
    }
}

/// A stdio MCP server. Only definable here, never through the Admin UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StdioServerConfig {
    /// Absolute path to the executable.
    pub command: PathBuf,
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment for the child. The parent environment is never inherited.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub display_name: Option<String>,
}

/// Backend adapter family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    OpenaiCompat,
    Ollama,
    Anthropic,
}

impl ProviderKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OpenaiCompat => "openai_compat",
            Self::Ollama => "ollama",
            Self::Anthropic => "anthropic",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "openai_compat" => Some(Self::OpenaiCompat),
            "ollama" => Some(Self::Ollama),
            "anthropic" => Some(Self::Anthropic),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BackendsConfig {
    /// Probe well-known local ports (Ollama, llama.cpp, vLLM, LM Studio).
    pub discover_local: bool,
    pub probe_timeout_ms: u64,
    /// Backends defined in this file, keyed by unique name.
    #[serde(rename = "static")]
    pub static_backends: BTreeMap<String, StaticBackendConfig>,
}

impl Default for BackendsConfig {
    fn default() -> Self {
        Self {
            discover_local: true,
            probe_timeout_ms: 800,
            static_backends: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticBackendConfig {
    pub kind: ProviderKind,
    #[serde(default)]
    pub preset: Option<String>,
    pub base_url: Url,
    #[serde(default = "default_backend_scope")]
    pub network_scope: NetworkScope,
    /// Name of the environment variable holding the API key (never inline).
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_priority")]
    pub priority: i64,
    #[serde(default = "default_weight")]
    pub weight: u32,
    /// Upstream models to expose. Empty means discover them.
    #[serde(default)]
    pub models: Vec<String>,
}

fn default_backend_scope() -> NetworkScope {
    NetworkScope::Loopback
}

fn default_true() -> bool {
    true
}

fn default_priority() -> i64 {
    100
}

fn default_weight() -> u32 {
    1
}
