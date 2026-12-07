//! `kigi admin ...` and `kigi crypto ...` commands.
//! Owned by the identity and auth workstream.

use crate::config::Config;

/// Runs an admin or crypto subcommand.
pub async fn run(config: Config, command: super::AdminCommand) -> anyhow::Result<()> {
    let _ = config;
    anyhow::bail!("{command:?} is not implemented yet")
}
