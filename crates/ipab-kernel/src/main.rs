//! IPAB 1.0.0 Microkernel Daemon CLI binary.

use std::path::PathBuf;

use clap::Parser;
use ipab_kernel::{KernelConfig, KernelDaemon};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ipab-kernel",
    version,
    about = "IPAB 1.0.0 Local Microkernel Daemon"
)]
struct Cli {
    /// Workbench state directory (deterministically derives the local IPC endpoint).
    #[arg(long)]
    state_dir: PathBuf,

    /// Path to the read-only Ed25519 cold owner root public JWK file.
    #[arg(long)]
    trust_root: Option<PathBuf>,

    /// Installation-fixed absolute path to the Node runtime binary.
    #[arg(long)]
    node_path: Option<PathBuf>,
}

fn main() {
    // Process-wide: do this before starting runtime threads, never around a bind.
    #[cfg(unix)]
    #[allow(unsafe_code)]
    unsafe {
        libc::umask(0o077);
    }
    run();
}

#[tokio::main]
async fn run() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let mut config = KernelConfig::new(cli.state_dir);
    config.trust_root_path = cli.trust_root;
    config.node_path = cli.node_path;

    let running = match KernelDaemon::start(config).await {
        Ok(k) => k,
        Err(err) => {
            eprintln!("ipab-kernel failed to start: {err}");
            std::process::exit(1);
        }
    };

    tracing::info!(
        endpoint = %running.endpoint(),
        device_id = %running.device_id(),
        boot_id = %running.boot_id(),
        abi_version = ipab_protocol::ABI_VERSION,
        "ipab-kernel ready"
    );

    if let Err(err) = wait_for_shutdown_signal().await {
        tracing::error!(error = %err, "failed waiting for shutdown signal");
    }

    if let Err(err) = running.shutdown().await {
        eprintln!("ipab-kernel shutdown error: {err}");
        std::process::exit(1);
    }
}

async fn wait_for_shutdown_signal() -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => res,
            _ = sigterm.recv() => Ok(()),
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await
    }
}
