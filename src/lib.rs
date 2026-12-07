//! Kigi: a single-binary, local-AI-first, post-quantum-hardened LLM proxy and
//! MCP tool gateway with an embedded web UI.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod api;
pub mod auth;
pub mod bootstrap;
pub mod chat;
pub mod cli;
pub mod clock;
pub mod config;
pub mod crypto;
pub mod db;
pub mod dialect;
pub mod error;
pub mod ids;
pub mod inference;
pub mod llm;
pub mod mcp;
pub mod net;
pub mod providers;
pub mod quota;
pub mod router;
pub mod state;
pub mod telemetry;
pub mod web;

pub use error::{AppError, AppResult};
