//! IPAB 0.3.0 Local Microkernel Daemon (`ipab-kernel`, Layer 2).
//!
//! Wires `ipab-protocol`, `ipab-store`, `ipab-trust`, and `ipab-session` behind
//! a hardened local-only IPC transport (POSIX UDS / Windows Named Pipe),
//! strict HTTP/1.1 subset router, and authoritative SSE event bus.

pub mod events;
mod gc;
pub mod http;
pub mod ipc;
pub mod server;
pub mod wiring;
#[cfg(feature = "fault-injection")]
pub use gc::{GcTestHooks, GcTestRound};

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ipab_protocol::{Id, PublicJwk};
use ipab_session::{SessionConfig, SessionManager};
use ipab_store::budget::BlockBudget;
use ipab_store::{ContentStore, StoreConfig};
use ipab_trust::{TrustConfig, TrustError, TrustStore};
use thiserror::Error;
use tokio::sync::watch;
use tokio::task::JoinHandle;

pub use crate::events::{EventBus, EventQuery, EventRingConfig, EventSubscription, PublishedEvent};
pub use crate::gc::GcInterval;
pub use crate::ipc::{
    canonicalize_state_dir, compute_state_hash, derive_endpoint, harden_state_dir, Endpoint,
    IpcListener, StateDirLock,
};
pub use crate::server::{KernelRuntime, PlaneBudgets};
pub use crate::wiring::{EventBusSink, StoreProgramMaterializer, TrustGate, TrustLaunchAuthorizer};
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub use crate::wiring::{
    TrustApplyFaultHook, TrustApplyFaultPoint, TrustInstallFaultHook, TrustInstallFaultPoint,
    TrustLaunchFaultHook, TrustLaunchFaultPoint,
};

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone)]
pub struct StoreClockHook(pub Arc<dyn ipab_store::gc::Clock>);

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone)]
pub struct DownloadBufferHook(pub Arc<dyn Fn(usize, usize, bool) + Send + Sync>);

#[cfg(feature = "fault-injection")]
impl std::fmt::Debug for DownloadBufferHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("DownloadBufferHook(..)")
    }
}

#[cfg(feature = "fault-injection")]
impl std::fmt::Debug for StoreClockHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StoreClockHook(..)")
    }
}

/// Daemon startup, IPC, and lifecycle errors.
#[derive(Debug, Error)]
pub enum KernelError {
    #[error("IPC error: {0}")]
    Ipc(String),
    #[error("state directory lock is already held: {0}")]
    AlreadyLocked(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("storage initialization failed: {0}")]
    Storage(String),
    #[error("shutdown error: {0}")]
    Shutdown(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Configuration for launching an isolated [`KernelDaemon`] instance.
#[derive(Debug, Clone)]
pub struct KernelConfig {
    /// Workbench state directory (`--state-dir`).
    pub state_dir: PathBuf,
    /// Optional path to the read-only Ed25519 cold owner root public JWK file.
    pub trust_root_path: Option<PathBuf>,
    /// Optional in-memory Ed25519 cold owner root public JWK (takes precedence over path if set).
    pub trust_root_jwk: Option<PublicJwk>,
    /// Whether first-time trust DB initialization is permitted when no trust DB exists yet.
    pub init_trust_if_missing: bool,
    /// Optional installation-fixed absolute path to the Node runtime binary.
    pub node_path: Option<PathBuf>,
    /// Periodic `events.checkpoint` interval (ABI default: 15s).
    pub checkpoint_interval: Duration,
    /// Maximum bytes retained in the SSE event ring (ABI default: 32 MiB).
    pub event_ring_max_bytes: usize,
    /// Maximum events retained in the SSE event ring (ABI default: 32768).
    pub event_ring_max_events: usize,
    /// Maximum age of events retained in the SSE event ring (ABI default: 120s).
    pub event_ring_max_age: Duration,
    /// Maximum pending write bytes per SSE subscriber before disconnect (ABI default: 256 KiB).
    pub subscriber_max_pending_bytes: usize,
    /// Write timeout per SSE subscriber (ABI default: 60s).
    pub subscriber_write_timeout: Duration,
    /// HTTP header read timeout (ABI default: 5s).
    pub header_read_timeout: Duration,
    /// Idle control connection reclamation timeout (ABI default: 30s).
    pub idle_control_timeout: Duration,
    /// Streaming I/O progress stall timeout (ABI default: 60s).
    pub stream_stall_timeout: Duration,
    /// Concurrency budget: unclassified connections (ABI default: 32).
    pub max_unclassified_conns: usize,
    /// Concurrency budget: short control calls (ABI default: 64).
    pub max_short_control: usize,
    /// Concurrency budget: slow operations (ABI default: 32).
    pub max_slow_ops: usize,
    /// Concurrency budget: file/CAR data streams (ABI default: 16).
    pub max_data_streams: usize,
    /// Concurrency budget: SSE event subscriptions (ABI default: 32).
    pub max_subscriptions: usize,
    /// Global block memory budget in bytes (ABI default: 128 MiB).
    pub block_budget_bytes: usize,
    /// Optional content store byte quota.
    pub max_storage_bytes: Option<u64>,
    /// Enable manual collection on the same-user local IPC endpoint.
    pub allow_manual_gc: bool,
    /// Explicit staging window for uploads, probes and recovery; otherwise use the store defaults.
    pub gc_staging_window: Option<ipab_store::gc::ProtectionWindow>,
    /// Explicit old-HEAD protection window; otherwise use the store default.
    pub gc_old_head_window: Option<ipab_store::gc::ProtectionWindow>,
    /// Periodic automatic GC cadence; independent of manual GC permission.
    pub gc_interval: GcInterval,
    /// Graceful session stop timeout before force kill (ABI default: 5s).
    pub stop_grace: Duration,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub trust_apply_fault_hook: Option<TrustApplyFaultHook>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub trust_install_fault_hook: Option<TrustInstallFaultHook>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub trust_launch_fault_hook: Option<TrustLaunchFaultHook>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub store_clock: Option<StoreClockHook>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub store_staging_ttl: Option<Duration>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub store_old_head_grace: Option<Duration>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub store_sweep_batch_size: Option<usize>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub download_buffer_hook: Option<DownloadBufferHook>,
    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub gc_test_hooks: Option<GcTestHooks>,
}

impl KernelConfig {
    /// Construct a [`KernelConfig`] with ABI 2.0.0 normative defaults.
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            trust_root_path: None,
            trust_root_jwk: None,
            init_trust_if_missing: false,
            node_path: None,
            checkpoint_interval: Duration::from_secs(15),
            event_ring_max_bytes: 32 * 1024 * 1024,
            event_ring_max_events: 32_768,
            event_ring_max_age: Duration::from_secs(120),
            subscriber_max_pending_bytes: 256 * 1024,
            subscriber_write_timeout: Duration::from_secs(60),
            header_read_timeout: Duration::from_secs(5),
            idle_control_timeout: Duration::from_secs(30),
            stream_stall_timeout: Duration::from_secs(60),
            max_unclassified_conns: 32,
            max_short_control: 64,
            max_slow_ops: 32,
            max_data_streams: 16,
            max_subscriptions: 32,
            block_budget_bytes: 128 * 1024 * 1024,
            max_storage_bytes: None,
            allow_manual_gc: false,
            gc_staging_window: None,
            gc_old_head_window: None,
            gc_interval: GcInterval::default(),
            stop_grace: Duration::from_secs(5),
            #[cfg(feature = "fault-injection")]
            trust_apply_fault_hook: None,
            #[cfg(feature = "fault-injection")]
            trust_install_fault_hook: None,
            #[cfg(feature = "fault-injection")]
            trust_launch_fault_hook: None,
            #[cfg(feature = "fault-injection")]
            store_clock: None,
            #[cfg(feature = "fault-injection")]
            store_staging_ttl: None,
            #[cfg(feature = "fault-injection")]
            store_old_head_grace: None,
            #[cfg(feature = "fault-injection")]
            store_sweep_batch_size: None,
            #[cfg(feature = "fault-injection")]
            download_buffer_hook: None,
            #[cfg(feature = "fault-injection")]
            gc_test_hooks: None,
        }
    }
}

fn load_or_create_device_id(canonical_state_dir: &Path) -> Result<Id, KernelError> {
    let path = canonical_state_dir.join("device_id");
    if path.exists() {
        let raw = fs::read_to_string(&path)?;
        let id = Id::parse(raw.trim())
            .map_err(|e| KernelError::Storage(format!("corrupt persisted device_id file: {e}")))?;
        return Ok(id);
    }

    let id = Id::parse(&uuid::Uuid::new_v4().to_string()).expect("UUIDv4 is valid ABI Id");
    let tmp_path = canonical_state_dir.join(format!("device_id.{}.tmp", id.as_str()));
    {
        #[cfg(unix)]
        let mut f = {
            use std::os::unix::fs::OpenOptionsExt;
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)?
        };
        #[cfg(not(unix))]
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;
        f.write_all(id.as_str().as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp_path, &path)?;
    Ok(id)
}

fn open_isolated_trust_store(
    canonical_state_dir: &Path,
    config: &KernelConfig,
) -> Result<TrustStore, TrustError> {
    let trust_dir = canonical_state_dir.join("trust");
    let content_dir = canonical_state_dir.join("content");
    let marker = canonical_state_dir.join("trust.initialized");
    let unavailable = |_| TrustError::unavailable("trust initialization state is unavailable");
    let initialized = marker.try_exists().map_err(unavailable)?;
    let init = config.init_trust_if_missing && !initialized;
    if fs::symlink_metadata(&trust_dir).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return Err(TrustError::unavailable(
            "trust directory must not be a symlink",
        ));
    }
    let store = if let Some(jwk) = &config.trust_root_jwk {
        let mut tcfg = TrustConfig::new(trust_dir, jwk.clone());
        tcfg.init_if_missing = init;
        TrustStore::open(tcfg)
    } else if let Some(path) = &config.trust_root_path {
        let tcfg = TrustConfig::from_external_root_jwk_file(trust_dir, path, &content_dir, init)?;
        TrustStore::open(tcfg)
    } else {
        Err(TrustError::unavailable(
            "trust root public key is not configured; provision a read-only external Ed25519 \
             public JWK via --trust-root <PATH>",
        ))
    }?;
    // The first successful open must survive loss of the separate trust directory.
    // Never silently bootstrap an empty authority on a subsequent restart.
    if !initialized {
        File::create_new(marker)
            .and_then(|file| file.sync_all())
            .map_err(unavailable)?;
    }
    Ok(store)
}

/// Entrypoint for constructing and starting an IPAB microkernel daemon.
pub struct KernelDaemon;

impl KernelDaemon {
    /// Harden state directory, acquire exclusive lock, initialize subsystems,
    /// bind deterministic local IPC endpoint, and begin serving HTTP/1.1 requests.
    pub async fn start(config: KernelConfig) -> Result<RunningKernel, KernelError> {
        let canonical_state_dir = harden_state_dir(&config.state_dir)?;
        let lock = StateDirLock::acquire(&canonical_state_dir)?;
        for name in ["device_id", "content", "runtime"] {
            if fs::symlink_metadata(canonical_state_dir.join(name))
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(KernelError::Ipc("state entry must not be a symlink".into()));
            }
        }
        let device_id = load_or_create_device_id(&canonical_state_dir)?;

        let events = Arc::new(EventBus::new(EventRingConfig {
            max_bytes: config.event_ring_max_bytes,
            max_events: config.event_ring_max_events,
            max_age: config.event_ring_max_age,
            checkpoint_interval: config.checkpoint_interval,
            subscriber_max_pending_bytes: config.subscriber_max_pending_bytes,
            subscriber_write_timeout: config.subscriber_write_timeout,
        }));
        let boot_id = events.boot_id().to_string();
        let event_sink = Arc::new(EventBusSink::new(Arc::clone(&events)));

        let content_dir = canonical_state_dir.join("content");
        let gc = Arc::new(gc::GcHandle::default());
        let mut store_cfg = StoreConfig::new(content_dir);
        store_cfg.block_budget = Some(BlockBudget::new(config.block_budget_bytes));
        store_cfg.max_storage_bytes = config.max_storage_bytes;
        store_cfg.staging_window = config.gc_staging_window;
        store_cfg.old_head_window = config.gc_old_head_window;
        if config.max_storage_bytes.is_some() {
            let gc = Arc::clone(&gc);
            store_cfg.storage_pressure = Some(Arc::new(move || gc.pressure()));
        }
        store_cfg.event_publisher = Some(event_sink.clone());
        #[cfg(feature = "fault-injection")]
        {
            if let Some(clock) = &config.store_clock {
                store_cfg.clock = Some(Arc::clone(&clock.0));
            }
            if let Some(ttl) = config.store_staging_ttl {
                store_cfg.staging_ttl = ttl;
            }
            if let Some(grace) = config.store_old_head_grace {
                store_cfg.old_head_grace = grace;
            }
            if let Some(batch) = config.store_sweep_batch_size {
                store_cfg.sweep_batch_size = batch;
            }
        }
        let store = Arc::new(
            ContentStore::open(store_cfg).map_err(|e| KernelError::Storage(e.to_string()))?,
        );
        #[cfg(feature = "fault-injection")]
        let store_handle = Arc::clone(&store);

        let trust_result = open_isolated_trust_store(&canonical_state_dir, &config);
        let trust = TrustGate::new(trust_result, device_id.clone(), Arc::clone(&events));
        #[cfg(feature = "fault-injection")]
        let trust = trust
            .with_apply_fault_hook(config.trust_apply_fault_hook.clone())
            .with_install_fault_hook(config.trust_install_fault_hook.clone())
            .with_launch_fault_hook(config.trust_launch_fault_hook.clone());
        let trust = Arc::new(trust);

        let endpoint = derive_endpoint(&canonical_state_dir)?;
        let mut listener = IpcListener::bind(&endpoint, &lock)?;

        let workspace_root = canonical_state_dir.join("runtime");
        harden_state_dir(&workspace_root)?;
        // Keep the volume GUID for IPC identity, but Node's ESM file URLs
        // require a drive path for both cwd and the materialized entry.
        #[cfg(windows)]
        let workspace_root = {
            let dos = fs::canonicalize(&workspace_root)?;
            match dos.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
                Some(path) if std::path::Path::new(path).is_absolute() => PathBuf::from(path),
                _ => dos,
            }
        };
        let discovery = ipab_session::NodeDiscoveryConfig::from_env(
            config.node_path.clone(),
            Some(workspace_root.clone()),
        );
        let fallback_node_path = config
            .node_path
            .clone()
            .unwrap_or_else(|| PathBuf::from("/nonexistent-ipab-node"));
        let mut sess_cfg = SessionConfig::new(
            fallback_node_path,
            workspace_root,
            endpoint.as_endpoint_string(),
        );
        sess_cfg.node_discovery = Some(discovery);
        sess_cfg.stop_grace = config.stop_grace;

        let materializer = Arc::new(StoreProgramMaterializer::new(Arc::clone(&store)));
        let authorizer = Arc::new(TrustLaunchAuthorizer::new(Arc::clone(&trust)));
        let sessions = Arc::new(SessionManager::new(
            sess_cfg,
            materializer,
            authorizer,
            event_sink,
        ));

        let budgets = PlaneBudgets::from_config(&config);
        let runtime = Arc::new(KernelRuntime {
            config,
            device_id: device_id.clone(),
            store,
            trust,
            sessions: Some(sessions),
            events,
            budgets,
            gc,
            workers: watch::channel(()).0,
        });

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let accept_runtime = Arc::clone(&runtime);
        let accept_task = tokio::spawn(async move {
            let _lock = lock;
            let mut collection = tokio::spawn(gc::schedule(Arc::clone(&accept_runtime)));
            let mut connections = tokio::task::JoinSet::new();
            let scheduler_exited = loop {
                tokio::select! {
                    biased;
                    _ = shutdown_rx.changed() => {
                        break false;
                    }
                    _ = &mut collection => {
                        tracing::error!("GC scheduler exited unexpectedly");
                        break true;
                    }
                    _ = connections.join_next(), if !connections.is_empty() => {}
                    accepted = listener.accept() => {
                        match accepted {
                            Ok(stream) => {
                                let rt = Arc::clone(&accept_runtime);
                                connections.spawn(async move {
                                    #[cfg(unix)]
                                    crate::http::serve_connection(stream, rt).await;
                                    #[cfg(windows)]
                                    {
                                        let mut stream = stream;
                                        crate::http::serve_authenticated(&mut stream, rt, ipc::verify_pipe_peer).await;
                                    }
                                });
                            }
                            Err(err) => {
                                tracing::warn!(error = %err, "IPC accept rejected or failed");
                            }
                        }
                    }
                }
            };
            accept_runtime.gc.stop();
            connections.shutdown().await;
            if !scheduler_exited && collection.await.is_err() {
                tracing::error!("GC scheduler exited unexpectedly");
            }
            accept_runtime.shutdown().await;
            drop(accept_runtime);
            listener.cleanup();
        });

        Ok(RunningKernel {
            endpoint,
            state_dir: canonical_state_dir,
            boot_id,
            device_id,
            shutdown_tx,
            accept_task,
            #[cfg(feature = "fault-injection")]
            store: store_handle,
        })
    }
}

/// Handle to a live, serving IPAB microkernel daemon instance.
pub struct RunningKernel {
    endpoint: Endpoint,
    state_dir: PathBuf,
    boot_id: String,
    device_id: Id,
    shutdown_tx: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
    #[cfg(feature = "fault-injection")]
    store: Arc<ContentStore>,
}

impl RunningKernel {
    /// Deterministic local IPC endpoint bound by this daemon.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Canonicalized workbench state directory owned by this daemon.
    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    /// Per-boot UUIDv4 used in `Cursor` values (`<boot>:<seq>`).
    pub fn boot_id(&self) -> &str {
        &self.boot_id
    }

    /// Persistent local device UUIDv4 reported by `kernel.inspect`.
    pub fn device_id(&self) -> &Id {
        &self.device_id
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn content_store(&self) -> Arc<ContentStore> {
        Arc::clone(&self.store)
    }

    /// Gracefully stop accepting new requests, reap all supervised session trees,
    /// remove the owned IPC socket, and release the exclusive state-directory lock.
    pub async fn shutdown(self) -> Result<(), KernelError> {
        let _ = self.shutdown_tx.send(true);
        if let Err(err) = self.accept_task.await {
            return Err(KernelError::Shutdown(format!(
                "accept loop join error: {err}"
            )));
        }
        Ok(())
    }
}
