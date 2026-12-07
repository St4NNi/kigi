//! Post-quantum TLS: a rustls aws-lc-rs provider that negotiates the hybrid
//! `X25519MLKEM768` group first, and config builders for clients and servers.

use std::sync::{Arc, OnceLock};

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, NamedGroup, RootCertStore, ServerConfig, SupportedProtocolVersion};
use serde::{Deserialize, Serialize};

use crate::config::{PqTlsMode, TlsConfig, TlsMinVersion};
use crate::crypto::CryptoError;

/// True for groups that include an ML-KEM component.
pub fn is_post_quantum_group(group: NamedGroup) -> bool {
    matches!(
        group,
        NamedGroup::X25519MLKEM768
            | NamedGroup::secp256r1MLKEM768
            | NamedGroup::MLKEM512
            | NamedGroup::MLKEM768
            | NamedGroup::MLKEM1024
    )
}

/// The aws-lc-rs provider restricted and ordered for `mode`.
pub fn provider_for_mode(mode: PqTlsMode) -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = match mode {
        PqTlsMode::Prefer => vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        PqTlsMode::StrictTls13 => vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768],
        PqTlsMode::Classical => vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1],
    };
    provider
}

/// Installs the provider for `mode` as the process default. Returns `false`
/// when a default was already installed (the existing one stays active).
pub fn install_pq_crypto_provider(mode: PqTlsMode) -> bool {
    provider_for_mode(mode).install_default().is_ok()
}

fn protocol_versions(min: TlsMinVersion) -> &'static [&'static SupportedProtocolVersion] {
    static BOTH: [&SupportedProtocolVersion; 2] =
        [&rustls::version::TLS13, &rustls::version::TLS12];
    static ONLY_13: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS13];
    match min {
        TlsMinVersion::Tls12 => &BOTH,
        TlsMinVersion::Tls13 => &ONLY_13,
    }
}

fn alpn() -> Vec<Vec<u8>> {
    vec![b"h2".to_vec(), b"http/1.1".to_vec()]
}

/// Mozilla roots plus the OS trust store, loaded once per process.
fn default_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut roots = RootCertStore::empty();
            roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let native = rustls_native_certs::load_native_certs();
            if !native.errors.is_empty() {
                tracing::debug!(
                    errors = native.errors.len(),
                    "some native certificates failed to load"
                );
            }
            let (added, ignored) = roots.add_parsable_certificates(native.certs);
            tracing::debug!(added, ignored, "loaded native root certificates");
            Arc::new(roots)
        })
        .clone()
}

/// Outbound TLS client config (public roots + OS store).
pub fn build_pq_client_tls_config(tls: &TlsConfig) -> Result<ClientConfig, CryptoError> {
    build_client(tls, (*default_roots()).clone())
}

/// Outbound TLS client config that trusts only `roots` (tests, private CAs).
pub fn build_pq_client_tls_config_with_roots(
    tls: &TlsConfig,
    roots: RootCertStore,
) -> Result<ClientConfig, CryptoError> {
    build_client(tls, roots)
}

fn build_client(tls: &TlsConfig, roots: RootCertStore) -> Result<ClientConfig, CryptoError> {
    let provider = Arc::new(provider_for_mode(tls.post_quantum));
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions(tls.effective_min_version()))
        .map_err(|e| CryptoError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn();
    Ok(config)
}

/// Inbound HTTPS config from the PEM files in `tls`.
pub fn build_pq_server_tls_config(tls: &TlsConfig) -> Result<ServerConfig, CryptoError> {
    let (Some(cert_path), Some(key_path)) = (&tls.cert_path, &tls.key_path) else {
        return Err(CryptoError::Tls(
            "tls.cert_path and tls.key_path are required".into(),
        ));
    };
    let certs = CertificateDer::pem_file_iter(cert_path)
        .map_err(|e| CryptoError::Tls(format!("reading certificate chain: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CryptoError::Tls(format!("parsing certificate chain: {e}")))?;
    if certs.is_empty() {
        return Err(CryptoError::Tls(
            "certificate file contains no certificates".into(),
        ));
    }
    let key = PrivateKeyDer::from_pem_file(key_path)
        .map_err(|e| CryptoError::Tls(format!("reading private key: {e}")))?;
    build_server(tls, certs, key)
}

/// Inbound HTTPS config from already-parsed certificates.
pub fn build_server(
    tls: &TlsConfig,
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, CryptoError> {
    let provider = Arc::new(provider_for_mode(tls.post_quantum));
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(protocol_versions(tls.effective_min_version()))
        .map_err(|e| CryptoError::Tls(e.to_string()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| CryptoError::Tls(e.to_string()))?;
    config.alpn_protocols = alpn();
    Ok(config)
}

/// What the TLS layer will negotiate, for `GET /api/admin/security/pq`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PqTlsPosture {
    pub mode: PqTlsMode,
    pub min_version: TlsMinVersion,
    /// Groups in preference order, for example `["X25519MLKEM768", "X25519", ...]`.
    pub key_exchange_groups: Vec<String>,
    pub preferred_group: Option<String>,
    /// The first offered group is a hybrid post-quantum group.
    pub hybrid_pq_preferred: bool,
    /// Classical groups are still accepted as a fallback.
    pub classical_fallback: bool,
    pub inbound_tls: bool,
    pub provider: String,
}

pub fn pq_tls_posture(tls: &TlsConfig) -> PqTlsPosture {
    let provider = provider_for_mode(tls.post_quantum);
    let groups: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
    PqTlsPosture {
        mode: tls.post_quantum,
        min_version: tls.effective_min_version(),
        key_exchange_groups: groups.iter().map(|g| format!("{g:?}")).collect(),
        preferred_group: groups.first().map(|g| format!("{g:?}")),
        hybrid_pq_preferred: groups.first().is_some_and(|g| is_post_quantum_group(*g)),
        classical_fallback: groups.iter().any(|g| !is_post_quantum_group(*g)),
        inbound_tls: tls.inbound_enabled(),
        provider: "aws-lc-rs".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const CA: &[u8] = include_bytes!("../../../tests/fixtures/tls/ca.pem");
    const CERT: &[u8] = include_bytes!("../../../tests/fixtures/tls/server.pem");
    const KEY: &[u8] = include_bytes!("../../../tests/fixtures/tls/server.key");

    fn tls(mode: PqTlsMode) -> TlsConfig {
        TlsConfig {
            post_quantum: mode,
            ..TlsConfig::default()
        }
    }

    #[test]
    fn client_config_prefers_x25519mlkem768() {
        let config =
            build_pq_client_tls_config_with_roots(&tls(PqTlsMode::Prefer), RootCertStore::empty())
                .expect("client config");
        let first = config.crypto_provider().kx_groups[0].name();
        assert_eq!(first, NamedGroup::X25519MLKEM768);
        assert_eq!(config.alpn_protocols[0], b"h2");
    }

    #[test]
    fn posture_reflects_mode() {
        let prefer = pq_tls_posture(&tls(PqTlsMode::Prefer));
        assert_eq!(prefer.preferred_group.as_deref(), Some("X25519MLKEM768"));
        assert!(prefer.hybrid_pq_preferred && prefer.classical_fallback);

        let strict = pq_tls_posture(&tls(PqTlsMode::StrictTls13));
        assert!(strict.hybrid_pq_preferred && !strict.classical_fallback);
        assert_eq!(strict.min_version, TlsMinVersion::Tls13);

        let classical = pq_tls_posture(&tls(PqTlsMode::Classical));
        assert!(!classical.hybrid_pq_preferred);
        assert_eq!(classical.preferred_group.as_deref(), Some("X25519"));
    }

    async fn handshake(server_mode: PqTlsMode, client_mode: PqTlsMode) -> Option<NamedGroup> {
        let certs = CertificateDer::pem_slice_iter(CERT)
            .collect::<Result<Vec<_>, _>>()
            .expect("certs");
        let key = PrivateKeyDer::from_pem_slice(KEY).expect("key");
        let server = build_server(&tls(server_mode), certs, key).expect("server config");
        let mut roots = RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(CA) {
            roots.add(ca.expect("ca")).expect("add ca");
        }
        let client =
            build_pq_client_tls_config_with_roots(&tls(client_mode), roots).expect("client config");

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
        let server_task = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await.ok()?;
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).await.ok()?;
            stream.write_all(b"pong").await.ok()?;
            stream.shutdown().await.ok()?;
            stream
                .get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|g| g.name())
        });
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let client_group = match connector.connect(name, client_io).await {
            Ok(mut stream) => {
                stream.write_all(b"ping").await.expect("write");
                let mut buf = [0u8; 4];
                stream.read_exact(&mut buf).await.expect("read");
                assert_eq!(&buf, b"pong");
                stream
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .map(|g| g.name())
            }
            Err(_) => None,
        };
        let server_group = server_task.await.expect("join");
        assert_eq!(client_group, server_group);
        client_group
    }

    #[tokio::test]
    async fn handshake_negotiates_hybrid_group() {
        let group = handshake(PqTlsMode::Prefer, PqTlsMode::Prefer).await;
        assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
        let group = handshake(PqTlsMode::StrictTls13, PqTlsMode::Prefer).await;
        assert_eq!(group, Some(NamedGroup::X25519MLKEM768));
    }

    #[tokio::test]
    async fn classical_peer_falls_back_unless_strict() {
        let group = handshake(PqTlsMode::Prefer, PqTlsMode::Classical).await;
        assert_eq!(group, Some(NamedGroup::X25519));
        let group = handshake(PqTlsMode::StrictTls13, PqTlsMode::Classical).await;
        assert_eq!(
            group, None,
            "strict server must refuse classical-only clients"
        );
    }
}
