//! Command-line interface.

pub mod admin;

use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::config::ConfigOverrides;

#[derive(Debug, Parser)]
#[command(
    name = "kigi",
    version,
    about = "Local-AI-first LLM proxy and MCP tool gateway"
)]
pub struct Cli {
    /// Configuration file (default: ./kigi.toml when present).
    #[arg(long, short, global = true, env = "KIGI_CONFIG")]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run the server (the default).
    Serve(ServeArgs),
    /// Manage users from the command line.
    #[command(subcommand)]
    Admin(AdminCommand),
    /// Inspect and verify post-quantum crypto state.
    #[command(subcommand)]
    Crypto(CryptoCommand),
}

#[derive(Debug, Args, Default)]
pub struct ServeArgs {
    /// Listen address (overrides server.listen).
    #[arg(long)]
    pub listen: Option<SocketAddr>,
    /// Database file (overrides database.path).
    #[arg(long)]
    pub database: Option<PathBuf>,
    /// Serve the web UI from this directory (development).
    #[arg(long)]
    pub web_dir: Option<PathBuf>,
}

impl ServeArgs {
    pub fn overrides(&self) -> ConfigOverrides {
        ConfigOverrides {
            listen: self.listen,
            database_path: self.database.clone(),
            web_dir: self.web_dir.clone(),
            master_key_file: None,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Create a local user.
    Create {
        login: String,
        #[arg(long)]
        admin: bool,
    },
    /// Set a new password for a local user (read from stdin).
    ResetPassword { login: String },
}

#[derive(Debug, Subcommand)]
pub enum CryptoCommand {
    /// Show TLS, envelope and audit signing status.
    Status,
    /// Verify the audit log hash chain and ML-DSA-65 signatures.
    VerifyAudit,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
        let cli =
            Cli::try_parse_from(["kigi", "serve", "--listen", "127.0.0.1:9000"]).expect("parse");
        match cli.command {
            Some(Command::Serve(args)) => {
                assert_eq!(args.overrides().listen.map(|a| a.port()), Some(9000))
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}
