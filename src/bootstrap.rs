//! Startup wiring: PQ rustls provider, database, key hierarchy, AppState,
//! listeners and background tasks. Completed during integration.

use crate::config::Config;

/// Runs the server until shutdown.
pub async fn run(config: Config) -> anyhow::Result<()> {
    crate::crypto::install_pq_crypto_provider(config.tls.post_quantum);
    anyhow::bail!("the server is not wired yet (integration stage)")
}
