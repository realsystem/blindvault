//! `bv-server` binary.
#![forbid(unsafe_code)]

use bv_server::config::ServerConfig;
use clap::Parser;
use std::io::IsTerminal;
use std::path::PathBuf;
use tokio::signal::unix::{SignalKind, signal};

/// blindvault server: an untrusted ciphertext store.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Args {
    /// Path to server.toml.
    #[arg(long, default_value = "/etc/blindvault/server.toml")]
    config: PathBuf,
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    // Colour only for a person at a terminal, never in the journal.
    let ansi = std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    tracing_subscriber::fmt()
        .with_target(false)
        .with_ansi(ansi)
        .init();
    let args = Args::parse();
    if let Err(e) = bv_mem::disable_core_dumps() {
        tracing::warn!("could not disable core dumps: {e}");
    }
    let cfg = match ServerConfig::load(&args.config) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("config: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    let server = match bv_server::start(cfg).await {
        Ok(s) => s,
        Err(e) => {
            tracing::error!("startup: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    tracing::info!(addr = %server.addr, "listening (TLS 1.3, mTLS)");
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        tracing::error!("cannot install signal handlers");
        return std::process::ExitCode::FAILURE;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    tracing::info!("shutting down");
    server.stop().await;
    std::process::ExitCode::SUCCESS
}
