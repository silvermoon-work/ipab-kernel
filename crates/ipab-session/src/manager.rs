//! `SessionManager` facade implementing all 8 ABI §5 session methods,
//! active/tombstone tables, concurrency caps, and `shutdown_all`.

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipab_protocol::{
    Empty, Id, LogWindow, Payload, Process, SessionInspectRequest, SessionKillRequest,
    SessionListRequest, SessionListResponse, SessionLogEvent, SessionNotifyRequest,
    SessionReadLogsRequest, SessionRequestParams, SessionStartRequest, SessionStopRequest,
    Snapshot, State, Time, DEFAULT_MAX_ACTIVE_SESSIONS, DEFAULT_MAX_SESSION_TOMBSTONES,
    DEFAULT_TOMBSTONE_RETENTION_SECS, MAX_LOG_EVENT_BYTES, MAX_READ_LOGS_LIMIT,
};
use tokio::io::AsyncReadExt;
use tokio::sync::{mpsc, oneshot, watch};

use crate::channel::{ChannelConfig, ChannelHandle, GlobalWaiterBudget};
use crate::error::SessionError;
use crate::logs::LogRing;
use crate::materialize::{materialize_readonly, MaterializedWorkspace};
use crate::process::{SpawnSpec, SupervisedProcess};
use crate::runtime::{
    discover_and_validate_node, validate_node_binary, NodeDiscoveryConfig, NodeDiscoverySource,
};
use crate::traits::{
    ClosureGuard, LaunchTrustAuthorizer, ProgramMaterializer, SessionEvent, SessionEventSink,
};

/// Configuration for [`SessionManager`].
///
/// Defaults match ABI §5 normative values. Tests may shorten durations
/// (such as `stop_grace` or `tombstone_ttl`) for fast deterministic runs.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Installation-fixed absolute path to the Node runtime binary.
    pub node_path: PathBuf,
    /// Optional deterministic Node.js >= 22 LTS discovery configuration (`--node-bin` -> `IPAB_NODE_BIN` -> managed -> `PATH`).
    /// When `Some`, supersedes `node_path` and validates executability & major version >= 22 before launch.
    pub node_discovery: Option<NodeDiscoveryConfig>,
    /// Private parent directory for materialized read-only session workspaces.
    pub workspace_root: PathBuf,
    /// Local kernel instance endpoint provided to supervised child processes.
    pub instance_endpoint: String,
    /// Maximum concurrent active (`running` + `stopping`) sessions (default 128).
    pub max_active_sessions: usize,
    /// Maximum retained exited session tombstones (default 256).
    pub max_tombstones: usize,
    /// Retention TTL for exited session tombstones (default 60s).
    pub tombstone_ttl: Duration,
    /// Graceful stop grace period before force kill (default 5s).
    pub stop_grace: Duration,
    /// Bounded pipe-draining timeout after main process exit (default 1s).
    pub pipe_drain_timeout: Duration,
    /// Write deadline for `session.notify` (default 5s).
    pub notify_write_timeout: Duration,
    /// Maximum concurrent `session.request` waiters per session (default 32).
    pub max_waiters_per_session: usize,
    /// Maximum concurrent `session.request` waiters across all sessions (default 256).
    pub max_global_waiters: usize,
    /// Maximum queued write bytes per session excluding reserved stop slot (default 1 MiB).
    pub max_write_queue_bytes: usize,
    /// Per-session in-memory binary `stderr` ring capacity (default 256 KiB).
    pub log_ring_capacity: usize,
    /// Maximum bytes per `session.log` event slice (default 16 KiB).
    pub log_event_chunk_bytes: usize,
}

impl SessionConfig {
    /// Build a [`SessionConfig`] with ABI §5 normative defaults.
    pub fn new(
        node_path: PathBuf,
        workspace_root: PathBuf,
        instance_endpoint: impl Into<String>,
    ) -> Self {
        Self {
            node_path,
            node_discovery: None,
            workspace_root,
            instance_endpoint: instance_endpoint.into(),
            max_active_sessions: DEFAULT_MAX_ACTIVE_SESSIONS,
            max_tombstones: DEFAULT_MAX_SESSION_TOMBSTONES,
            tombstone_ttl: Duration::from_secs(DEFAULT_TOMBSTONE_RETENTION_SECS),
            stop_grace: Duration::from_secs(5),
            pipe_drain_timeout: Duration::from_secs(1),
            notify_write_timeout: Duration::from_secs(5),
            max_waiters_per_session: 32,
            max_global_waiters: 256,
            max_write_queue_bytes: 1024 * 1024,
            log_ring_capacity: MAX_READ_LOGS_LIMIT as usize,
            log_event_chunk_bytes: MAX_LOG_EVENT_BYTES,
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ControlCmd {
    Stop,
    Kill,
}

struct ActiveSession {
    process: Process,
    channel: ChannelHandle,
    log_ring: Arc<Mutex<LogRing>>,
    control_tx: mpsc::UnboundedSender<ControlCmd>,
    done_rx: watch::Receiver<bool>,
}

struct Tombstone {
    process: Process,
    log_ring: Arc<Mutex<LogRing>>,
    exited_at: Instant,
}

struct SessionTable {
    active: HashMap<Id, ActiveSession>,
    tombstones: VecDeque<Tombstone>,
    reserved_starts: usize,
    shutting_down: bool,
    max_active_sessions: usize,
    max_tombstones: usize,
    tombstone_ttl: Duration,
}

impl SessionTable {
    fn evict_expired_tombstones(&mut self, now: Instant) {
        while let Some(front) = self.tombstones.front() {
            if now.duration_since(front.exited_at) >= self.tombstone_ttl {
                self.tombstones.pop_front();
            } else {
                break;
            }
        }
    }

    fn find_tombstone(&self, id: &Id) -> Option<&Tombstone> {
        self.tombstones.iter().find(|t| t.process.session_id == *id)
    }
}

struct StartReservation {
    table: Arc<Mutex<SessionTable>>,
    shutdown: watch::Receiver<()>,
    active: bool,
}

impl StartReservation {
    fn acquire(
        table: Arc<Mutex<SessionTable>>,
        shutdown: &watch::Sender<()>,
    ) -> Result<Self, SessionError> {
        let shutdown = {
            let mut guard = table.lock().unwrap();
            if guard.shutting_down {
                return Err(SessionError::Busy(
                    "session manager is shutting down".into(),
                ));
            }
            if guard.active.len() + guard.reserved_starts >= guard.max_active_sessions {
                return Err(SessionError::Busy(
                    "maximum active session limit reached".into(),
                ));
            }
            guard.reserved_starts += 1;
            shutdown.subscribe()
        };
        Ok(Self {
            table,
            shutdown,
            active: true,
        })
    }

    async fn until_shutdown<T>(
        &mut self,
        work: impl std::future::Future<Output = Result<T, SessionError>>,
    ) -> Result<T, SessionError> {
        tokio::select! {
            biased;
            _ = self.shutdown.changed() => Err(SessionError::Busy("session manager is shutting down".into())),
            result = work => result,
        }
    }

    fn defuse_under_lock(&mut self, guard: &mut SessionTable) {
        if self.active {
            self.active = false;
            guard.reserved_starts = guard.reserved_starts.saturating_sub(1);
        }
    }
}

impl Drop for StartReservation {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            if let Ok(mut guard) = self.table.lock() {
                guard.reserved_starts = guard.reserved_starts.saturating_sub(1);
            }
        }
    }
}

/// Core session supervisor and lifecycle manager (§5).
pub struct SessionManager {
    config: SessionConfig,
    materializer: Arc<dyn ProgramMaterializer>,
    authorizer: Arc<dyn LaunchTrustAuthorizer>,
    events: Arc<dyn SessionEventSink>,
    global_waiters: GlobalWaiterBudget,
    table: Arc<Mutex<SessionTable>>,
    shutdown: watch::Sender<()>,
}

impl SessionManager {
    /// Construct a new `SessionManager` wired to decoupled Layer 1 boundary traits.
    pub fn new(
        config: SessionConfig,
        materializer: Arc<dyn ProgramMaterializer>,
        authorizer: Arc<dyn LaunchTrustAuthorizer>,
        events: Arc<dyn SessionEventSink>,
    ) -> Self {
        let global_waiters = GlobalWaiterBudget::new(config.max_global_waiters);
        let table = Arc::new(Mutex::new(SessionTable {
            active: HashMap::new(),
            tombstones: VecDeque::new(),
            reserved_starts: 0,
            shutting_down: false,
            max_active_sessions: config.max_active_sessions,
            max_tombstones: config.max_tombstones,
            tombstone_ttl: config.tombstone_ttl,
        }));
        Self {
            config,
            materializer,
            authorizer,
            events,
            global_waiters,
            table,
            shutdown: watch::channel(()).0,
        }
    }

    /// `session.start({appCid, argv}) -> Snapshot` (§5, §5.1).
    pub async fn start(&self, req: SessionStartRequest) -> Result<Snapshot, SessionError> {
        // 1. Validate caller arguments before any trust or storage work (PL-15).
        req.validate()?;

        // Bound even starts blocked in the preliminary trust check (CR-01).
        let mut reservation = StartReservation::acquire(Arc::clone(&self.table), &self.shutdown)?;
        reservation
            .until_shutdown(self.authorizer.precheck(&req.app_cid))
            .await?;

        // Yield once before potentially gated/slow preparation so concurrent tasks
        // polled in the same `join!`/`select!` can register waiters cleanly.
        tokio::task::yield_now().await;

        // 5. Pin, verify, and load immutable Bundle closure (PV-02, PV-03, PV-04).
        let prepared = reservation
            .until_shutdown(self.materializer.prepare_program(&req.app_cid))
            .await?;
        if prepared.app_cid != req.app_cid {
            return Err(SessionError::ContentDigestMismatch(
                "prepared program does not match requested CID".into(),
            ));
        }
        let closure_guard = prepared.closure_guard;
        let entry_path = prepared.entry_path;
        let entries = prepared.entries;

        // 6. Materialize read-only private workspace on a blocking thread (PV-05, PV-06, CR-04).
        let workspace_root = self.config.workspace_root.clone();
        // Dropping the caller cannot cancel a running blocking worker. Keep its
        // reservation and pin until the worker and any discarded workspace finish.
        let workspace;
        let pin;
        (workspace, pin, reservation) = tokio::task::spawn_blocking(move || {
            let workspace = materialize_readonly(&workspace_root, &entry_path, &entries)?;
            Ok::<_, SessionError>((workspace, closure_guard, reservation))
        })
        .await
        .map_err(|_| SessionError::Internal("materialization worker panicked".into()))??;

        // 6.5 Resolve & validate local Node.js >= 22 LTS runtime before acquiring final launch lock (N01-N08).
        let discovery_cfg = self.config.node_discovery.clone();
        let fallback_node_path = self.config.node_path.clone();
        let resolved_node = tokio::task::spawn_blocking(move || match discovery_cfg {
            Some(ref dcfg) => discover_and_validate_node(dcfg),
            None => validate_node_binary(&fallback_node_path, NodeDiscoverySource::CliOverride),
        })
        .await
        .map_err(|_| SessionError::Internal("node runtime discovery worker panicked".into()))?
        .map_err(|err| SessionError::StartFailed(err.wire_message()))?;

        // 7. Final serialized trust authorization held across OS process creation (PV-09, PV-10).
        let trust_guard = reservation
            .until_shutdown(self.authorizer.authorize_launch(&req.app_cid))
            .await?;

        if self.table.lock().unwrap().shutting_down {
            drop(trust_guard);
            drop(workspace);
            drop(pin);
            return Err(SessionError::Busy(
                "session manager is shutting down".into(),
            ));
        }

        let spec = SpawnSpec {
            node_path: resolved_node.path,
            entry_path: workspace.entry_file().to_path_buf(),
            workspace_dir: workspace.root_dir().to_path_buf(),
            argv: req.argv.clone(),
            instance_endpoint: self.config.instance_endpoint.clone(),
        };

        let mut proc = match SupervisedProcess::spawn(spec) {
            Ok(p) => p,
            Err(err) => {
                drop(trust_guard);
                drop(workspace);
                drop(pin);
                return Err(err);
            }
        };

        // Release final trust serialization lock immediately after OS creation succeeds.
        drop(trust_guard);

        let stdin = proc.take_stdin().ok_or_else(|| {
            let _ = proc.kill_tree();
            SessionError::StartFailed("missing child stdin pipe".into())
        })?;
        let stdout = proc.take_stdout().ok_or_else(|| {
            let _ = proc.kill_tree();
            SessionError::StartFailed("missing child stdout pipe".into())
        })?;
        let stderr = proc.take_stderr().ok_or_else(|| {
            let _ = proc.kill_tree();
            SessionError::StartFailed("missing child stderr pipe".into())
        })?;

        let session_id =
            Id::parse(&uuid::Uuid::new_v4().to_string()).expect("uuid v4 is always a valid ABI Id");
        let process = Process {
            session_id: session_id.clone(),
            app_cid: req.app_cid,
            argv: req.argv,
            started_at: now_time(),
            state: State::Running,
        };

        let log_ring = Arc::new(Mutex::new(LogRing::with_capacity(
            self.config.log_ring_capacity,
            self.config.log_event_chunk_bytes,
        )));
        let (control_tx, control_rx) = mpsc::unbounded_channel();
        let (done_tx, done_rx) = watch::channel(false);
        let (failure_tx, failure_rx) = oneshot::channel();

        let channel_cfg = ChannelConfig {
            notify_write_timeout: self.config.notify_write_timeout,
            max_waiters_per_session: self.config.max_waiters_per_session,
            max_write_queue_bytes: self.config.max_write_queue_bytes,
        };

        // Publish `running` and register active session atomically BEFORE starting I/O tasks
        // so no `session.message`, `session.log`, or `exited` event can predate `running` (PL-04, CH-12).
        let (cursor, channel, stdout_task) = {
            let mut guard = self.table.lock().unwrap();
            let cursor = self
                .events
                .publish(SessionEvent::StateChanged(process.clone()));
            let (channel, stdout_task) = ChannelHandle::start_managed(
                session_id.clone(),
                stdin,
                stdout,
                channel_cfg,
                self.global_waiters.clone(),
                Arc::clone(&self.events),
                failure_tx,
            );
            guard.active.insert(
                session_id.clone(),
                ActiveSession {
                    process: process.clone(),
                    channel: channel.clone(),
                    log_ring: Arc::clone(&log_ring),
                    control_tx,
                    done_rx,
                },
            );
            reservation.defuse_under_lock(&mut guard);
            (cursor, channel, stdout_task)
        };

        // Spawn stderr binary ring reader task.
        let stderr_ring = Arc::clone(&log_ring);
        let stderr_events = Arc::clone(&self.events);
        let stderr_sid = session_id.clone();
        let stderr_task = tokio::spawn(async move {
            run_stderr_reader(stderr_sid, stderr, stderr_ring, stderr_events).await;
        });

        // Spawn process lifecycle supervisor task.
        let sup_table = Arc::clone(&self.table);
        let sup_events = Arc::clone(&self.events);
        let stop_grace = self.config.stop_grace;
        let pipe_drain_timeout = self.config.pipe_drain_timeout;
        tokio::spawn(async move {
            run_supervisor(SupervisorArgs {
                session_id,
                proc,
                channel,
                stdout_task,
                stderr_task,
                control_rx,
                failure_rx,
                workspace,
                closure_guard: pin,
                table: sup_table,
                events: sup_events,
                stop_grace,
                pipe_drain_timeout,
                done_tx,
            })
            .await;
        });

        Ok(Snapshot { process, cursor })
    }

    /// `session.inspect({sessionId}) -> Snapshot` (§5, §5.1).
    pub async fn inspect(&self, req: SessionInspectRequest) -> Result<Snapshot, SessionError> {
        let mut guard = self.table.lock().unwrap();
        guard.evict_expired_tombstones(Instant::now());
        let cursor = self.events.current_cursor();
        if let Some(active) = guard.active.get(&req.session_id) {
            return Ok(Snapshot {
                process: active.process.clone(),
                cursor,
            });
        }
        if let Some(tomb) = guard.find_tombstone(&req.session_id) {
            return Ok(Snapshot {
                process: tomb.process.clone(),
                cursor,
            });
        }
        Err(SessionError::NotFound(req.session_id))
    }

    /// `session.list({}) -> {processes, cursor}` (§5, §5.1).
    pub async fn list(
        &self,
        _req: SessionListRequest,
    ) -> Result<SessionListResponse, SessionError> {
        let mut guard = self.table.lock().unwrap();
        guard.evict_expired_tombstones(Instant::now());
        let cursor = self.events.current_cursor();

        let mut processes: Vec<Process> =
            Vec::with_capacity(guard.active.len() + guard.tombstones.len());
        for active in guard.active.values() {
            processes.push(active.process.clone());
        }
        for tomb in &guard.tombstones {
            processes.push(tomb.process.clone());
        }
        processes
            .sort_by(|a, b| (&a.started_at, &a.session_id).cmp(&(&b.started_at, &b.session_id)));

        Ok(SessionListResponse { processes, cursor })
    }

    /// `session.stop({sessionId}) -> Snapshot` (§5, §5.1).
    pub async fn stop(&self, req: SessionStopRequest) -> Result<Snapshot, SessionError> {
        let mut guard = self.table.lock().unwrap();
        guard.evict_expired_tombstones(Instant::now());

        if let Some(active) = guard.active.get_mut(&req.session_id) {
            if active.process.state == State::Running {
                active.process.state = State::Stopping;
                let cursor = self
                    .events
                    .publish(SessionEvent::StateChanged(active.process.clone()));
                let _ = active.control_tx.send(ControlCmd::Stop);
                return Ok(Snapshot {
                    process: active.process.clone(),
                    cursor,
                });
            }
            // Already stopping: do NOT extend grace deadline (PL-06).
            let cursor = self.events.current_cursor();
            return Ok(Snapshot {
                process: active.process.clone(),
                cursor,
            });
        }

        if let Some(tomb) = guard.find_tombstone(&req.session_id) {
            let cursor = self.events.current_cursor();
            return Ok(Snapshot {
                process: tomb.process.clone(),
                cursor,
            });
        }

        Err(SessionError::NotFound(req.session_id))
    }

    /// `session.kill({sessionId}) -> Snapshot` (§5, §5.1).
    pub async fn kill(&self, req: SessionKillRequest) -> Result<Snapshot, SessionError> {
        let mut guard = self.table.lock().unwrap();
        guard.evict_expired_tombstones(Instant::now());

        if let Some(active) = guard.active.get_mut(&req.session_id) {
            let cursor = if active.process.state == State::Running {
                active.process.state = State::Stopping;
                self.events
                    .publish(SessionEvent::StateChanged(active.process.clone()))
            } else {
                self.events.current_cursor()
            };
            let _ = active.control_tx.send(ControlCmd::Kill);
            return Ok(Snapshot {
                process: active.process.clone(),
                cursor,
            });
        }

        if let Some(tomb) = guard.find_tombstone(&req.session_id) {
            let cursor = self.events.current_cursor();
            return Ok(Snapshot {
                process: tomb.process.clone(),
                cursor,
            });
        }

        Err(SessionError::NotFound(req.session_id))
    }

    /// `session.request({sessionId, payload, timeoutMilliseconds}) -> Payload` (§5, §5.2).
    pub async fn request(&self, req: SessionRequestParams) -> Result<Payload, SessionError> {
        req.validate()?;
        let channel = {
            let mut guard = self.table.lock().unwrap();
            guard.evict_expired_tombstones(Instant::now());
            if let Some(active) = guard.active.get(&req.session_id) {
                if active.process.state != State::Running {
                    return Err(SessionError::NotRunning(req.session_id));
                }
                active.channel.clone()
            } else if guard.find_tombstone(&req.session_id).is_some() {
                return Err(SessionError::NotRunning(req.session_id));
            } else {
                return Err(SessionError::NotFound(req.session_id));
            }
        };

        channel
            .request(
                req.payload,
                Duration::from_millis(u64::from(req.timeout_milliseconds.get())),
            )
            .await
    }

    /// `session.notify({sessionId, payload}) -> Empty` (§5, §5.2).
    pub async fn notify(&self, req: SessionNotifyRequest) -> Result<Empty, SessionError> {
        req.validate()?;
        let channel = {
            let mut guard = self.table.lock().unwrap();
            guard.evict_expired_tombstones(Instant::now());
            if let Some(active) = guard.active.get(&req.session_id) {
                if active.process.state != State::Running {
                    return Err(SessionError::NotRunning(req.session_id));
                }
                active.channel.clone()
            } else if guard.find_tombstone(&req.session_id).is_some() {
                return Err(SessionError::NotRunning(req.session_id));
            } else {
                return Err(SessionError::NotFound(req.session_id));
            }
        };

        channel.notify(req.payload).await?;
        Ok(Empty {})
    }

    /// `session.readLogs({sessionId, offset, limit}) -> LogWindow` (§5, §5.2).
    pub async fn read_logs(&self, req: SessionReadLogsRequest) -> Result<LogWindow, SessionError> {
        req.validate()?;
        let log_ring = {
            let mut guard = self.table.lock().unwrap();
            guard.evict_expired_tombstones(Instant::now());
            if let Some(active) = guard.active.get(&req.session_id) {
                Arc::clone(&active.log_ring)
            } else if let Some(tomb) = guard.find_tombstone(&req.session_id) {
                Arc::clone(&tomb.log_ring)
            } else {
                return Err(SessionError::NotFound(req.session_id));
            }
        };

        let ring = log_ring.lock().unwrap();
        let cursor = self.events.current_cursor();
        ring.read(req.offset, req.limit, cursor)
    }

    /// Gracefully shut down the manager: stop admitting launches, settle/reject
    /// in-flight starts, terminate all supervised process trees, and clean up
    /// all closure guards, waiters, and temporary materialization workspaces.
    pub async fn shutdown_all(&self) {
        {
            let mut guard = self.table.lock().unwrap();
            guard.shutting_down = true;
            self.shutdown.send_replace(());
        }
        // Starts already past final authorization must register before the
        // active snapshot. Others drop their receiver on failure/cancellation.
        self.shutdown.closed().await;
        let waiters: Vec<watch::Receiver<bool>> = {
            let mut guard = self.table.lock().unwrap();
            let mut done_rxs = Vec::with_capacity(guard.active.len());
            for active in guard.active.values_mut() {
                if active.process.state == State::Running {
                    active.process.state = State::Stopping;
                    self.events
                        .publish(SessionEvent::StateChanged(active.process.clone()));
                }
                let _ = active.control_tx.send(ControlCmd::Kill);
                done_rxs.push(active.done_rx.clone());
            }
            done_rxs
        };

        for mut rx in waiters {
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
    }
}

async fn run_stderr_reader(
    session_id: Id,
    mut stderr: impl tokio::io::AsyncRead + Unpin,
    log_ring: Arc<Mutex<LogRing>>,
    events: Arc<dyn SessionEventSink>,
) {
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match stderr.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                // Hold ring lock across append + event publish so `read_logs` always
                // observes a consistent (ring, cursor) watermark (LG-09).
                let mut ring = log_ring.lock().unwrap();
                let chunks = ring.append(&buf[..n]);
                for (offset, data) in chunks {
                    events.publish(SessionEvent::Log(SessionLogEvent {
                        session_id: session_id.clone(),
                        offset,
                        data,
                    }));
                }
            }
        }
    }
}

struct SupervisorArgs {
    session_id: Id,
    proc: SupervisedProcess,
    channel: ChannelHandle,
    stdout_task: tokio::task::JoinHandle<()>,
    stderr_task: tokio::task::JoinHandle<()>,
    control_rx: mpsc::UnboundedReceiver<ControlCmd>,
    failure_rx: oneshot::Receiver<String>,
    workspace: MaterializedWorkspace,
    closure_guard: ClosureGuard,
    table: Arc<Mutex<SessionTable>>,
    events: Arc<dyn SessionEventSink>,
    stop_grace: Duration,
    pipe_drain_timeout: Duration,
    done_tx: watch::Sender<bool>,
}

async fn run_supervisor(args: SupervisorArgs) {
    let SupervisorArgs {
        session_id,
        mut proc,
        channel,
        stdout_task,
        stderr_task,
        mut control_rx,
        mut failure_rx,
        workspace,
        closure_guard,
        table,
        events,
        stop_grace,
        pipe_drain_timeout,
        done_tx,
    } = args;

    let killer = proc.tree_killer();
    let mut forced_kill = false;
    let mut stop_deadline: Option<tokio::time::Instant> = None;
    let mut failure_triggered = false;

    let status = {
        let wait_fut = proc.wait_status();
        tokio::pin!(wait_fut);

        loop {
            tokio::select! {
                res = &mut wait_fut => {
                    break res;
                }
                cmd = control_rx.recv() => {
                    match cmd {
                        Some(ControlCmd::Stop) => {
                            if stop_deadline.is_none() && !forced_kill {
                                let ch = channel.clone();
                                tokio::spawn(async move {
                                    let _ = ch.send_stop().await;
                                });
                                stop_deadline = Some(tokio::time::Instant::now() + stop_grace);
                            }
                        }
                        Some(ControlCmd::Kill) => {
                            forced_kill = true;
                            stop_deadline = None;
                            let _ = killer.kill_tree();
                        }
                        None => {}
                    }
                }
                _ = &mut failure_rx, if !failure_triggered => {
                    failure_triggered = true;
                    forced_kill = true;
                    stop_deadline = None;
                    let _ = killer.kill_tree();
                }
                _ = async {
                    if let Some(deadline) = stop_deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                }, if stop_deadline.is_some() => {
                    stop_deadline = None;
                    forced_kill = true;
                    let _ = killer.kill_tree();
                }
            }
        }
    };

    // Reap any remaining descendants in the process tree (PL-08, PL-09).
    let exit = proc.finalize_exit(status, forced_kill).await;

    drain_pipes_and_settle_waiters(&channel, stdout_task, stderr_task, pipe_drain_timeout).await;

    // Clean up materialized read-only workspace and release closure pin BEFORE publishing `exited`
    // (PV-04, LG-10, CR-06).
    drop(workspace);
    drop(closure_guard);

    // Atomically transition from active to tombstone and publish `exited` (PL-13, PL-18).
    {
        let mut guard = table.lock().unwrap();
        let now = Instant::now();
        guard.evict_expired_tombstones(now);

        if let Some(mut active) = guard.active.remove(&session_id) {
            active.process.state = State::Exited {
                ended_at: now_time(),
                exit,
            };
            let exited_process = active.process.clone();

            if guard.max_tombstones > 0 {
                while guard.tombstones.len() >= guard.max_tombstones {
                    guard.tombstones.pop_front();
                }
                guard.tombstones.push_back(Tombstone {
                    process: active.process,
                    log_ring: active.log_ring,
                    exited_at: now,
                });
            }

            events.publish(SessionEvent::StateChanged(exited_process));
        }
    }

    let _ = done_tx.send(true);
}

async fn drain_pipes_and_settle_waiters(
    channel: &ChannelHandle,
    mut stdout_task: tokio::task::JoinHandle<()>,
    mut stderr_task: tokio::task::JoinHandle<()>,
    pipe_drain_timeout: Duration,
) {
    // Both readers share one drain budget (PL-09).
    let drain_deadline = tokio::time::Instant::now() + pipe_drain_timeout;
    if tokio::time::timeout_at(drain_deadline, &mut stdout_task)
        .await
        .is_err()
    {
        stdout_task.abort();
        let _ = stdout_task.await;
    }
    if tokio::time::timeout_at(drain_deadline, &mut stderr_task)
        .await
        .is_err()
    {
        stderr_task.abort();
        let _ = stderr_task.await;
    }

    channel.close("session exited").await;
}

/// Format current UTC wall-clock time as strict ABI §3 `YYYY-MM-DDTHH:mm:ss.sssZ`.
fn now_time() -> Time {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    let total_secs = dur.as_secs();
    let millis = dur.subsec_millis();

    let days = (total_secs / 86_400) as i64;
    let rem_secs = (total_secs % 86_400) as u32;
    let hour = rem_secs / 3600;
    let minute = (rem_secs % 3600) / 60;
    let second = rem_secs % 60;

    // Howard Hinnant's civil-from-days algorithm (exact UTC Gregorian calendar).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = (if month <= 2 { y + 1 } else { y }) as u32;

    let formatted =
        format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z");
    Time::parse(&formatted).expect("generated UTC timestamp is always valid ABI Time")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipab_protocol::{parse_down_frame, Bytes, Cursor, Down, U64};
    use tokio::io::{AsyncBufReadExt, BufReader};
    use tokio::time::Instant;

    struct NoEvents;

    impl SessionEventSink for NoEvents {
        fn publish(&self, event: SessionEvent) -> Cursor {
            panic!("unexpected event from silent pipes: {event:?}")
        }

        fn current_cursor(&self) -> Cursor {
            Cursor::new("93aaddbe-cd94-45ca-9bb2-b25d13b792b9", U64::new(0)).unwrap()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn pl09_open_pipes_share_one_drain_deadline_and_settle_waiter() {
        let sid = Id::parse("93aaddbe-cd94-45ca-9bb2-b25d13b792b9").unwrap();
        let events: Arc<dyn SessionEventSink> = Arc::new(NoEvents);
        let (stdin, child_stdin) = tokio::io::duplex(1024);
        let (stdout, inherited_stdout) = tokio::io::duplex(1024);
        let (stderr, inherited_stderr) = tokio::io::duplex(1024);
        let (failure_tx, _failure_rx) = oneshot::channel();
        let (channel, stdout_task) = ChannelHandle::start_managed(
            sid.clone(),
            stdin,
            stdout,
            ChannelConfig::default(),
            GlobalWaiterBudget::new(1),
            Arc::clone(&events),
            failure_tx,
        );
        let stderr_task = tokio::spawn(run_stderr_reader(
            sid,
            stderr,
            Arc::new(Mutex::new(LogRing::with_capacity(1024, 1024))),
            events,
        ));
        let stdout_done = stdout_task.abort_handle();
        let stderr_done = stderr_task.abort_handle();
        let requester = channel.clone();
        let waiter = tokio::spawn(async move {
            requester
                .request(
                    Payload {
                        data: Bytes::new(b"unanswered".to_vec()),
                    },
                    Duration::from_secs(10),
                )
                .await
        });
        let mut line = String::new();
        let mut child_stdin = BufReader::new(child_stdin);
        tokio::time::timeout(Duration::from_secs(1), child_stdin.read_line(&mut line))
            .await
            .expect("request must reach the child before drain starts")
            .unwrap();
        assert!(matches!(
            parse_down_frame(line.as_bytes()).unwrap(),
            Down::Request { .. }
        ));
        assert!(!waiter.is_finished());

        let config = SessionConfig::new(PathBuf::new(), PathBuf::new(), "");
        let budget = config.pipe_drain_timeout;
        let drain_started = Instant::now();
        eprintln!("PL-09 drain start: request pending and both inherited writers held open");
        let late_eof = tokio::spawn(async move {
            // A broken drain can still finish, but only after its deadline.
            tokio::time::sleep_until(drain_started + 3 * budget).await;
            drop((inherited_stdout, inherited_stderr));
        });

        drain_pipes_and_settle_waiters(&channel, stdout_task, stderr_task, budget).await;
        let elapsed = drain_started.elapsed();
        eprintln!("PL-09 drain returned at {elapsed:?}; configured budget {budget:?}");
        assert!(
            (budget..=budget + Duration::from_millis(1)).contains(&elapsed),
            "PL-09 drain duration {elapsed:?} did not honor the shared {budget:?} deadline"
        );
        assert!(stdout_done.is_finished() && stderr_done.is_finished());
        assert!(!late_eof.is_finished(), "drain must not wait for EOF");
        late_eof.abort();
        assert!(late_eof.await.unwrap_err().is_cancelled());

        let result = waiter.await.unwrap();
        assert!(
            matches!(result, Err(SessionError::ChannelFailed(reason)) if reason == "session exited")
        );
        eprintln!("PL-09 pending request settled by session exit, not by request timeout");
    }
}
