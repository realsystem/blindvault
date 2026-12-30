//! `bv-agent` binary.
#![forbid(unsafe_code)]

use bv_agent::Agent;
use bv_agent::config::AgentConfig;
use clap::Parser;
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use tokio::signal::unix::{SignalKind, signal};

/// blindvault host agent.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    /// Path to agent.toml.
    #[arg(long, default_value = "/etc/blindvault/agent.toml")]
    config: PathBuf,
    /// Fetch once and exit (non-zero unless every secret is rendered). For init containers.
    #[arg(long)]
    once: bool,
}

#[tokio::main]
async fn main() -> ExitCode {
    // Colour only for a person at a terminal, never in the journal.
    let ansi = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(ansi)
        .init();
    let args = Args::parse();
    if let Err(e) = bv_mem::disable_core_dumps() {
        tracing::error!("cannot disable core dumps: {e}");
        return ExitCode::FAILURE;
    }
    let cfg = match AgentConfig::load(&args.config) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("config: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut agent = match Agent::new(cfg) {
        Ok(a) => a,
        Err(e) => {
            tracing::error!("startup: {e}");
            return ExitCode::FAILURE;
        }
    };
    if args.once {
        agent.warn_expiring();
        let report = agent.poll_once().await;
        for (file, o) in &report.results {
            eprintln!("{file}: {o:?}");
        }
        return if report.all_ok() {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        tracing::error!("cannot install signal handlers");
        return ExitCode::FAILURE;
    };
    agent
        .run(async move {
            tokio::select! {
                _ = term.recv() => {}
                _ = int.recv() => {}
            }
        })
        .await;
    ExitCode::SUCCESS
}
