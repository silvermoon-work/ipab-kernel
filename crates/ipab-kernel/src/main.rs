//! IPAB microkernel daemon CLI binary.

use std::path::PathBuf;

use clap::Parser;
use ipab_kernel::{GcInterval, KernelConfig, KernelDaemon};
use ipab_store::gc::{
    ProtectionWindow, DEFAULT_OLD_HEAD_GRACE, DEFAULT_STAGING_TTL, MAX_GC_TIMING_MS,
};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "ipab-kernel",
    version,
    about = "IPAB local microkernel daemon",
    after_help = "Use shortened GC windows only in isolated CI/test state directories. \
                  Shorter windows waive the ABI 2.0.0 §4.5 production retention guarantees; \
                  a custom interval changes the production timer cadence."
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

    /// Upload, unbound block and probe protection in integer ms (1..=2592000000; default 3600000).
    #[arg(long, value_parser = parse_window, allow_hyphen_values = true)]
    gc_staging_ttl_ms: Option<ProtectionWindow>,

    /// Detached old HEAD protection in integer ms (1..=2592000000; default 900000).
    #[arg(long, value_parser = parse_window, allow_hyphen_values = true)]
    gc_old_head_grace_ms: Option<ProtectionWindow>,

    /// Running automatic GC interval in integer ms (100..=2592000000; default 900000).
    #[arg(long, value_parser = parse_interval, allow_hyphen_values = true)]
    gc_interval_ms: Option<GcInterval>,

    /// Limit content store size in bytes (positive integer; no limit by default).
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    max_storage_bytes: Option<u64>,
}

fn parse_gc_ms<T>(value: &str, min: u64, new: impl FnOnce(u64) -> Option<T>) -> Result<T, String> {
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        if let Some(parsed) = value.parse().ok().and_then(new) {
            return Ok(parsed);
        }
    }
    Err(format!(
        "expected ASCII decimal milliseconds in {min}..={MAX_GC_TIMING_MS}"
    ))
}

fn parse_window(value: &str) -> Result<ProtectionWindow, String> {
    parse_gc_ms(value, 1, ProtectionWindow::from_millis)
}

fn parse_interval(value: &str) -> Result<GcInterval, String> {
    parse_gc_ms(value, GcInterval::MIN_MS, GcInterval::from_millis)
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
    config.gc_staging_window = cli.gc_staging_ttl_ms;
    config.gc_old_head_window = cli.gc_old_head_grace_ms;
    config.gc_interval = cli.gc_interval_ms.unwrap_or_default();
    let staging = config
        .gc_staging_window
        .map_or(DEFAULT_STAGING_TTL, ProtectionWindow::duration);
    let grace = config
        .gc_old_head_window
        .map_or(DEFAULT_OLD_HEAD_GRACE, ProtectionWindow::duration);
    let interval = config.gc_interval.duration();
    if staging != DEFAULT_STAGING_TTL
        || grace != DEFAULT_OLD_HEAD_GRACE
        || config.gc_interval != GcInterval::default()
    {
        eprintln!(
            "ipab-kernel: non-default GC timings: staging-ttl-ms={}, old-head-grace-ms={}, interval-ms={}; \
             use shortened windows only in isolated CI/test state directories; shorter windows waive \
             ABI 2.0.0 §4.5 production retention guarantees",
            staging.as_millis(), grace.as_millis(), interval.as_millis(),
        );
    }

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
    fn gc_timing_options_are_independent() {
        let flags = [
            "--gc-staging-ttl-ms",
            "--gc-old-head-grace-ms",
            "--gc-interval-ms",
        ];
        for values in [["01", "2", "0250"], ["2592000000"; 3], ["1", "1", "100"]] {
            for mask in 0..8 {
                let cli = Cli::try_parse_from(
                    ["ipab-kernel", "--state-dir", "unused"].into_iter().chain(
                        flags
                            .into_iter()
                            .zip(values)
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << i) != 0)
                            .flat_map(|(_, (flag, value))| [flag, value]),
                    ),
                )
                .unwrap();
                let actual = [
                    cli.gc_staging_ttl_ms.map(ProtectionWindow::duration),
                    cli.gc_old_head_grace_ms.map(ProtectionWindow::duration),
                    cli.gc_interval_ms.map(GcInterval::duration),
                ];
                assert_eq!(
                    actual,
                    std::array::from_fn(|i| (mask & (1 << i) != 0)
                        .then(|| std::time::Duration::from_millis(values[i].parse().unwrap())))
                );
                assert!(!cli.allow_manual_gc);
            }
        }
    }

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
