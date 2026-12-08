//! Configuration loading: `kigi.toml` (optional), then `KIGI__SECTION__KEY`
//! environment overrides, then CLI flags.

mod types;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

pub use types::*;

/// Default config file looked up in the working directory.
pub const DEFAULT_CONFIG_FILE: &str = "kigi.toml";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("config file {0} does not exist")]
    Missing(PathBuf),
    #[error("could not load configuration: {0}")]
    Load(#[from] config::ConfigError),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

/// Values given on the command line. They win over file and environment.
#[derive(Debug, Clone, Default)]
pub struct ConfigOverrides {
    pub listen: Option<SocketAddr>,
    pub database_path: Option<PathBuf>,
    pub web_dir: Option<PathBuf>,
    pub master_key_file: Option<PathBuf>,
}

impl Config {
    /// Loads configuration from the process environment.
    pub fn load(path: Option<&Path>, overrides: &ConfigOverrides) -> Result<Self, ConfigError> {
        Self::load_with_env(path, None, overrides)
    }

    /// Loads configuration with an explicit environment map (tests) or the
    /// process environment when `env` is `None`.
    pub fn load_with_env(
        path: Option<&Path>,
        env: Option<HashMap<String, String>>,
        overrides: &ConfigOverrides,
    ) -> Result<Self, ConfigError> {
        let mut builder = config::Config::builder();
        match path {
            Some(path) => {
                if !path.exists() {
                    return Err(ConfigError::Missing(path.to_path_buf()));
                }
                builder = builder.add_source(
                    config::File::from(path)
                        .format(config::FileFormat::Toml)
                        .required(true),
                );
            }
            None => {
                builder = builder.add_source(
                    config::File::from(PathBuf::from(DEFAULT_CONFIG_FILE))
                        .format(config::FileFormat::Toml)
                        .required(false),
                );
            }
        }
        let environment = config::Environment::with_prefix("KIGI")
            .prefix_separator("__")
            .separator("__")
            .try_parsing(true)
            .list_separator(",")
            .with_list_parse_key("server.trusted_proxies")
            .with_list_parse_key("oidc.scopes")
            .with_list_parse_key("oidc.admin_groups")
            .with_list_parse_key("oidc.allowed_groups")
            .source(env.map(|map| map.into_iter().collect()));
        let mut config: Config = builder.add_source(environment).build()?.try_deserialize()?;
        config.apply_overrides(overrides);
        config.validate()?;
        Ok(config)
    }

    /// Parses a TOML document (no environment, no overrides).
    pub fn from_toml_str(text: &str) -> Result<Self, ConfigError> {
        let config: Config = config::Config::builder()
            .add_source(config::File::from_str(text, config::FileFormat::Toml))
            .build()?
            .try_deserialize()?;
        config.validate()?;
        Ok(config)
    }

    pub fn apply_overrides(&mut self, overrides: &ConfigOverrides) {
        if let Some(listen) = overrides.listen {
            self.server.listen = listen;
        }
        if let Some(path) = &overrides.database_path {
            self.database.path = path.clone();
        }
        if let Some(dir) = &overrides.web_dir {
            self.server.web_dir = Some(dir.clone());
        }
        if let Some(file) = &overrides.master_key_file {
            self.crypto.master_key_file = file.clone();
        }
    }

    /// Rejects unsafe or contradictory settings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let invalid = |msg: &str| Err(ConfigError::Invalid(msg.to_owned()));
        if self.tls.cert_path.is_some() != self.tls.key_path.is_some() {
            return invalid("tls.cert_path and tls.key_path must be set together");
        }
        let loopback = self.server.listen.ip().is_loopback();
        if !loopback && !self.tls.inbound_enabled() && !self.server.allow_insecure_http {
            return invalid(
                "server.listen is not a loopback address: configure [tls] or set \
                 server.allow_insecure_http = true (only behind a TLS-terminating proxy)",
            );
        }
        if self.metrics.enabled && !self.metrics.listen.ip().is_loopback() {
            return invalid("metrics.listen must be a loopback address");
        }
        if self.metrics.enabled && self.metrics.listen == self.server.listen {
            return invalid("metrics.listen must differ from server.listen");
        }
        if self.database.read_pool_size == 0 {
            return invalid("database.read_pool_size must be at least 1");
        }
        if self.auth.session_idle_secs == 0
            || self.auth.session_absolute_secs < self.auth.session_idle_secs
        {
            return invalid("auth.session_absolute_secs must be >= auth.session_idle_secs > 0");
        }
        if self.auth.api_key_max_ttl_secs.is_some_and(|ttl| ttl <= 0) {
            return invalid("auth.api_key_max_ttl_secs must be positive");
        }
        if self.inference.max_frame_bytes == 0
            || self.inference.max_response_bytes < self.inference.max_frame_bytes
        {
            return invalid("inference.max_response_bytes must be >= max_frame_bytes > 0");
        }
        for (name, server) in &self.mcp.stdio {
            if !server.command.is_absolute() {
                return Err(ConfigError::Invalid(format!(
                    "mcp.stdio.{name}.command must be an absolute path"
                )));
            }
        }
        if self.oidc.enabled && (self.oidc.issuer_url.is_none() || self.oidc.client_id.is_none()) {
            return invalid("oidc.enabled requires oidc.issuer_url and oidc.client_id");
        }
        let cleartext_issuer = self
            .oidc
            .issuer_url
            .as_ref()
            .is_some_and(|url| url.scheme() != "https");
        if self.oidc.enabled
            && self.oidc.network_scope == crate::net::NetworkScope::Public
            && cleartext_issuer
        {
            return invalid("oidc.issuer_url must use https when oidc.network_scope is public");
        }
        Ok(())
    }

    /// Cookies get the `Secure` attribute when users reach Kigi over HTTPS.
    pub fn secure_cookies(&self) -> bool {
        match &self.server.public_url {
            Some(url) => url.scheme() == "https",
            None => self.tls.inbound_enabled(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe() {
        let config = Config::from_toml_str("").expect("empty config is valid");
        assert!(config.server.listen.ip().is_loopback());
        assert!(config.crypto.pq_envelope);
        assert!(config.crypto.pq_audit_signing);
        assert_eq!(config.crypto.kem_level, PqKemLevel::MlKem768);
        assert_eq!(config.tls.post_quantum, PqTlsMode::Prefer);
        assert!(!config.mcp.enable_stdio);
        assert!(!config.metrics.enabled);
    }

    #[test]
    fn parses_example_config() {
        let text = include_str!("../../kigi.example.toml");
        let config = Config::from_toml_str(text).expect("example config parses");
        assert_eq!(config.tls.min_version, TlsMinVersion::Tls12);
        assert!(config.mcp.stdio.contains_key("filesystem"));
        assert!(config.backends.static_backends.contains_key("local-ollama"));
    }

    #[test]
    fn rejects_public_plain_http() {
        let err = Config::from_toml_str("[server]\nlisten = \"0.0.0.0:8080\"\n")
            .expect_err("public plain http must be rejected");
        assert!(err.to_string().contains("allow_insecure_http"));
    }

    #[test]
    fn rejects_a_public_cleartext_oidc_issuer() {
        let oidc = "[oidc]\nenabled = true\nclient_id = \"kigi\"\n";
        let public_http = format!("{oidc}issuer_url = \"http://idp.example.org\"\n");
        let err = Config::from_toml_str(&public_http).expect_err("public http issuer");
        assert!(err.to_string().contains("https"), "{err}");
        let public_https = format!("{oidc}issuer_url = \"https://idp.example.org\"\n");
        Config::from_toml_str(&public_https).expect("public https issuer");
        let private_http =
            format!("{oidc}issuer_url = \"http://idp.internal\"\nnetwork_scope = \"private\"\n");
        Config::from_toml_str(&private_http).expect("private http issuer");
    }

    #[test]
    fn rejects_a_non_positive_key_lifetime() {
        for value in ["0", "-1"] {
            let text = format!("[auth]\napi_key_max_ttl_secs = {value}\n");
            let err = Config::from_toml_str(&text).expect_err("non-positive lifetime");
            assert!(err.to_string().contains("api_key_max_ttl_secs"), "{err}");
        }
        let config =
            Config::from_toml_str("[auth]\napi_key_max_ttl_secs = 15552000\n").expect("six months");
        assert_eq!(config.auth.api_key_max_ttl_secs, Some(15_552_000));
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(Config::from_toml_str("[server]\nlisen = \"127.0.0.1:1\"\n").is_err());
    }

    #[test]
    fn env_overrides_and_cli_overrides_apply_in_order() {
        let env = HashMap::from([
            ("KIGI__DATABASE__READ_POOL_SIZE".to_owned(), "3".to_owned()),
            ("KIGI__TLS__MIN_VERSION".to_owned(), "1.3".to_owned()),
            (
                "KIGI__TLS__POST_QUANTUM".to_owned(),
                "strict_tls13".to_owned(),
            ),
            (
                "KIGI__SERVER__TRUSTED_PROXIES".to_owned(),
                "10.0.0.0/8,192.168.1.1/32".to_owned(),
            ),
            ("KIGI__DATABASE__PATH".to_owned(), "/env/kigi.db".to_owned()),
        ]);
        let overrides = ConfigOverrides {
            database_path: Some(PathBuf::from("/cli/kigi.db")),
            ..ConfigOverrides::default()
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("kigi.toml");
        std::fs::write(&path, "[database]\nread_pool_size = 5\n").expect("write config");
        let config = Config::load_with_env(Some(&path), Some(env), &overrides).expect("load");
        assert_eq!(config.database.read_pool_size, 3);
        assert_eq!(config.tls.min_version, TlsMinVersion::Tls13);
        assert_eq!(config.tls.post_quantum, PqTlsMode::StrictTls13);
        assert_eq!(config.server.trusted_proxies.len(), 2);
        assert_eq!(config.database.path, PathBuf::from("/cli/kigi.db"));
    }

    #[test]
    fn missing_explicit_file_is_an_error() {
        let result = Config::load_with_env(
            Some(Path::new("/nonexistent/kigi.toml")),
            Some(HashMap::new()),
            &ConfigOverrides::default(),
        );
        assert!(matches!(result, Err(ConfigError::Missing(_))));
    }
}
