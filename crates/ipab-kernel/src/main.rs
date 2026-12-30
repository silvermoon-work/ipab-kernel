//! IPAB 0.3.0 Microkernel Daemon CLI binary.

use std::path::PathBuf;

use clap::Parser;
use ipab_kernel::{KernelConfig, KernelDaemon};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ipab-kernel",
    version,
    about = "IPAB 0.3.0 Local Microkernel Daemon"
)]
struct Cli {
    /// Workbench state directory (deterministically derives the local IPC endpoint).
    #[arg(long)]
    state_dir: PathBuf,

    /// Path to the read-only Ed25519 cold owner root public JWK file (must reside outside content state).
    #[arg(long)]
    trust_root: Option<PathBuf>,

    /// Explicitly initialize a fresh isolated trust database on first startup (never resets existing state).
    #[arg(long, default_value_t = false)]
    init_trust: bool,

    /// Installation-fixed absolute path to the Node.js >= 22 LTS runtime binary.
    #[arg(long = "node-bin", alias = "node-path")]
    node_bin: Option<PathBuf>,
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
    config.init_trust_if_missing = cli.init_trust;
    config.node_path = cli.node_bin;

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
        abi_version = ipab_protocol::v2::ABI_VERSION,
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
