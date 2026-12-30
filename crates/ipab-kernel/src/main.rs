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

    /// Allow same-user local IPC to request GC (off by default; automatic GC is unaffected).
    #[arg(long)]
    allow_manual_gc: bool,

    /// Limit content store size in bytes (positive integer; no limit by default).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    max_storage_bytes: Option<u64>,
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
        .with_writer(std::io::stderr)
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("warn,ipab_kernel::gc=info")),
        )
        .init();

    let cli = Cli::parse();
    let mut config = KernelConfig::new(cli.state_dir);
    config.trust_root_path = cli.trust_root;
    config.init_trust_if_missing = cli.init_trust;
    config.node_path = cli.node_bin;
    config.allow_manual_gc = cli.allow_manual_gc;
    config.max_storage_bytes = cli.max_storage_bytes;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gc_startup_flags_are_explicit_and_do_not_accept_controls() {
        let parse = |extra: &[&str]| {
            Cli::try_parse_from(
                ["ipab-kernel", "--state-dir", "unused"]
                    .into_iter()
                    .chain(extra.iter().copied()),
            )
        };
        let default = parse(&[]).unwrap();
        assert!(!default.allow_manual_gc);
        assert_eq!(default.max_storage_bytes, None);
        let enabled = parse(&["--allow-manual-gc", "--max-storage-bytes", "100"]).unwrap();
        assert!(enabled.allow_manual_gc);
        assert_eq!(enabled.max_storage_bytes, Some(100));
        for args in [
            &["--allow-manual-gc=false"][..],
            &["--max-storage-bytes", "0"],
            &["--max-storage-bytes", "18446744073709551616"],
            &["--now-ms", "1"],
            &["--force-expire"],
        ] {
            assert!(parse(args).is_err());
        }
    }
}
