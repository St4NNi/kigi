#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

use std::process::ExitCode;

use clap::Parser;
use kigi::cli::{Cli, Command, ServeArgs};
use kigi::config::{Config, ConfigOverrides};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let overrides = match &cli.command {
        Some(Command::Serve(args)) => args.overrides(),
        _ => ConfigOverrides::default(),
    };
    let config = match Config::load(cli.config.as_deref(), &overrides) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("kigi: {err}");
            return ExitCode::from(2);
        }
    };
    kigi::telemetry::init_tracing(&config.logging);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            tracing::error!(error = %err, "could not start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(async move {
        match cli.command.unwrap_or(Command::Serve(ServeArgs::default())) {
            Command::Serve(_) => kigi::bootstrap::run(config).await,
            Command::Admin(command) => kigi::cli::admin::run(config, command).await,
            Command::Crypto(command) => {
                anyhow::bail!("{command:?} is not wired yet (integration stage)")
            }
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            tracing::error!(error = %format!("{err:#}"), "kigi stopped");
            ExitCode::FAILURE
        }
    }
}
