//! Outbound network isolation (SSRF guard, guarded HTTP clients) and inbound
//! client IP extraction.

pub mod client;
pub mod guard;
pub mod inbound;

pub use client::{GuardedHttpClient, GuardedOidcClient, HttpClientFactory, HttpClientOptions};
pub use guard::{IpClass, NetGuard, NetworkScope, classify_ip, validate_ip, validate_url};
pub use inbound::client_ip;

#[derive(Debug, Clone, thiserror::Error)]
pub enum NetError {
    #[error("blocked: {0}")]
    Blocked(String),
    #[error("invalid url: {0}")]
    InvalidUrl(String),
    #[error("dns resolution failed: {0}")]
    Resolve(String),
    #[error("http client: {0}")]
    Client(String),
    #[error("request failed: {0}")]
    Request(String),
    #[error("response too large (limit {0} bytes)")]
    TooLarge(usize),
}
