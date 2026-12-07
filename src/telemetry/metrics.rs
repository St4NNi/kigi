//! Prometheus metrics on a separate loopback-only listener.

use std::net::IpAddr;

use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle};

use crate::config::MetricsConfig;
use crate::error::AppError;

/// Installs the global recorder and spawns the `/metrics` listener on
/// `config.listen` (must be loopback; only loopback peers are served).
/// Returns `None` when metrics are disabled. Call inside a Tokio runtime.
pub fn install_metrics(config: &MetricsConfig) -> Result<Option<PrometheusHandle>, AppError> {
    if !config.enabled {
        return Ok(None);
    }
    if !config.listen.ip().is_loopback() {
        return Err(AppError::BadRequest(
            "metrics.listen must be a loopback address".into(),
        ));
    }
    let allowed = match config.listen.ip() {
        IpAddr::V4(_) => "127.0.0.0/8",
        IpAddr::V6(_) => "::1/128",
    };
    let (recorder, exporter) = PrometheusBuilder::new()
        .with_http_listener(config.listen)
        .add_allowed_address(allowed)
        .map_err(|e| AppError::Internal(format!("metrics allow-list: {e}")))?
        .build()
        .map_err(|e| AppError::Internal(format!("metrics exporter: {e}")))?;
    let handle = recorder.handle();
    metrics::set_global_recorder(recorder)
        .map_err(|e| AppError::Internal(format!("metrics recorder: {e}")))?;
    tokio::spawn(async move {
        if let Err(err) = exporter.await {
            tracing::error!(error = ?err, "metrics listener stopped");
        }
    });
    tracing::info!(listen = %config.listen, "prometheus metrics enabled");
    Ok(Some(handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_metrics_install_nothing() {
        let config = MetricsConfig::default();
        assert!(install_metrics(&config).expect("ok").is_none());
    }

    #[test]
    fn non_loopback_listener_is_rejected() {
        let config = MetricsConfig {
            enabled: true,
            listen: "0.0.0.0:9464".parse().expect("addr"),
        };
        assert!(install_metrics(&config).is_err());
    }
}
