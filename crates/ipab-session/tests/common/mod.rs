//! Shared test harness for `ipab-session` Phase 4 TDD integration tests.

#![allow(dead_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipab_protocol::{Bytes, Cid, Cursor, Exit, Id, Payload, Process, State, U64};
use ipab_session::{
    BoxFuture, LaunchTrustAuthorizer, LaunchTrustGuard, PreparedProgram, ProgramEntry,
    ProgramEntryKind, ProgramMaterializer, SessionConfig, SessionError, SessionEvent,
    SessionEventSink, SessionManager,
};
use multihash::Multihash;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, Notify};

/// Deterministically construct a valid ABI §3 CIDv1 (dag-pb, sha2-256, lowercase base32).
pub fn make_cid(seed: &str) -> Cid {
    let digest = Sha256::digest(seed.as_bytes());
    let mh = Multihash::<64>::wrap(0x12, &digest).expect("sha2-256 multihash");
    let raw = cid::Cid::new_v1(0x70, mh);
    Cid::parse(&raw.to_string()).expect("valid ABI CIDv1")
}

/// Generate a fresh lowercase UUIDv4 `Id`.
pub fn random_id() -> Id {
    Id::parse(&uuid::Uuid::new_v4().to_string()).expect("valid UUIDv4")
}

/// Locate the installation-fixed local Node binary for real process supervision tests.
pub fn find_node_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("IPAB_TEST_NODE") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return path;
        }
    }
    #[cfg(unix)]
    let cmd = "which";
    #[cfg(windows)]
    let cmd = "where";

    let output = std::process::Command::new(cmd)
        .arg("node")
        .output()
        .expect("locate node binary");
    assert!(
        output.status.success(),
        "node binary must be installed to run ipab-session supervision tests"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().expect("node path line").trim();
    PathBuf::from(first_line)
}

/// Fast test configuration with shortened grace/tombstone/drain timers.
pub fn fast_config(workspace_root: PathBuf, endpoint: &str) -> SessionConfig {
    let mut cfg = SessionConfig::new(find_node_binary(), workspace_root, endpoint);
    cfg.stop_grace = Duration::from_millis(350);
    cfg.tombstone_ttl = Duration::from_millis(400);
    cfg.pipe_drain_timeout = Duration::from_millis(300);
    cfg.notify_write_timeout = Duration::from_millis(350);
    cfg
}

/// Check whether an OS process with `pid` is currently alive (Unix).
#[cfg(unix)]
pub fn is_pid_alive(pid: u32) -> bool {
    // SAFETY: `kill(pid, 0)` only probes process existence without sending a signal.
    #[allow(unsafe_code)]
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Check whether an OS process with `pid` is currently alive (Windows).
#[cfg(windows)]
pub fn is_pid_alive(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: Read-only process liveness probe; handle is closed immediately.
    #[allow(unsafe_code)]
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return false;
        }
        let mut exit_code: u32 = 0;
        let ok = GetExitCodeProcess(handle, &mut exit_code);
        CloseHandle(handle);
        ok != 0 && exit_code == STILL_ACTIVE as u32
    }
}

#[cfg(not(any(unix, windows)))]
pub fn is_pid_alive(_pid: u32) -> bool {
    false
}

/// Build a simple single-file `.mjs` Bundle entry list.
pub fn single_mjs_entries(entry: &str, source: &str) -> Vec<ProgramEntry> {
    vec![ProgramEntry {
        rel_path: entry.to_string(),
        kind: ProgramEntryKind::File(source.as_bytes().to_vec()),
    }]
}

/// Build a `Payload` from UTF-8 text.
pub fn text_payload(s: &str) -> Payload {
    Payload {
        data: Bytes::new(s.as_bytes().to_vec()),
    }
}

/// Build a `Payload` from raw bytes.
pub fn bytes_payload(b: Vec<u8>) -> Payload {
    Payload {
        data: Bytes::new(b),
    }
}

// ---------------------------------------------------------------------------
// Mock ProgramMaterializer with closure-pin tracking and optional delay/gate
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct ProgramFixture {
    pub entry_path: String,
    pub entries: Vec<ProgramEntry>,
}

struct TrackedClosureGuard {
    active: Arc<AtomicUsize>,
    total_acquired: Arc<AtomicUsize>,
}

impl Drop for TrackedClosureGuard {
    fn drop(&mut self) {
        let _ = &self.total_acquired;
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

pub struct MockProgramMaterializer {
    programs: Mutex<HashMap<Cid, Result<ProgramFixture, SessionError>>>,
    delay: Mutex<Duration>,
    gate: Mutex<Option<Arc<Notify>>>,
    gate_entered: Arc<Notify>,
    active_pins: Arc<AtomicUsize>,
    total_pins: Arc<AtomicUsize>,
}

impl MockProgramMaterializer {
    pub fn new() -> Self {
        Self {
            programs: Mutex::new(HashMap::new()),
            delay: Mutex::new(Duration::ZERO),
            gate: Mutex::new(None),
            gate_entered: Arc::new(Notify::new()),
            active_pins: Arc::new(AtomicUsize::new(0)),
            total_pins: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn insert_mjs(&self, cid: Cid, entry_path: &str, source: &str) {
        self.insert_entries(cid, entry_path, single_mjs_entries(entry_path, source));
    }

    pub fn insert_entries(&self, cid: Cid, entry_path: &str, entries: Vec<ProgramEntry>) {
        self.programs.lock().unwrap().insert(
            cid,
            Ok(ProgramFixture {
                entry_path: entry_path.to_string(),
                entries,
            }),
        );
    }

    pub fn insert_error(&self, cid: Cid, err: SessionError) {
        self.programs.lock().unwrap().insert(cid, Err(err));
    }

    pub fn set_delay(&self, d: Duration) {
        *self.delay.lock().unwrap() = d;
    }

    pub fn set_gate(&self, gate: Option<Arc<Notify>>) {
        *self.gate.lock().unwrap() = gate;
    }

    pub fn gate_entered(&self) -> Arc<Notify> {
        Arc::clone(&self.gate_entered)
    }

    pub fn active_pins(&self) -> usize {
        self.active_pins.load(Ordering::SeqCst)
    }

    pub fn total_pins(&self) -> usize {
        self.total_pins.load(Ordering::SeqCst)
    }
}

impl ProgramMaterializer for MockProgramMaterializer {
    fn prepare_program<'a>(
        &'a self,
        app_cid: &'a Cid,
    ) -> BoxFuture<'a, Result<PreparedProgram, SessionError>> {
        let app_cid = app_cid.clone();
        Box::pin(async move {
            let delay = *self.delay.lock().unwrap();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let gate = self.gate.lock().unwrap().clone();
            if let Some(g) = gate {
                self.gate_entered.notify_waiters();
                g.notified().await;
            }
            let entry = self
                .programs
                .lock()
                .unwrap()
                .get(&app_cid)
                .cloned()
                .unwrap_or_else(|| {
                    Err(SessionError::ContentNotFound(format!(
                        "missing program {app_cid}"
                    )))
                })?;

            self.active_pins.fetch_add(1, Ordering::SeqCst);
            self.total_pins.fetch_add(1, Ordering::SeqCst);
            let guard = TrackedClosureGuard {
                active: Arc::clone(&self.active_pins),
                total_acquired: Arc::clone(&self.total_pins),
            };

            Ok(PreparedProgram {
                app_cid,
                entry_path: entry.entry_path,
                entries: entry.entries,
                closure_guard: Box::new(guard),
            })
        })
    }
}

// ---------------------------------------------------------------------------
// Mock LaunchTrustAuthorizer with serialized final launch lock
// ---------------------------------------------------------------------------

struct TrustState {
    approved: HashSet<Cid>,
    unavailable: bool,
    precheck_calls: usize,
    final_calls: usize,
}

pub struct MockLaunchTrustAuthorizer {
    state: Arc<AsyncMutex<TrustState>>,
}

impl MockLaunchTrustAuthorizer {
    pub fn new() -> Self {
        Self {
            state: Arc::new(AsyncMutex::new(TrustState {
                approved: HashSet::new(),
                unavailable: false,
                precheck_calls: 0,
                final_calls: 0,
            })),
        }
    }

    pub async fn approve(&self, cid: Cid) {
        self.state.lock().await.approved.insert(cid);
    }

    pub async fn revoke(&self, cid: &Cid) {
        self.state.lock().await.approved.remove(cid);
    }

    pub async fn set_unavailable(&self, unavailable: bool) {
        self.state.lock().await.unavailable = unavailable;
    }

    pub async fn counts(&self) -> (usize, usize) {
        let s = self.state.lock().await;
        (s.precheck_calls, s.final_calls)
    }

    /// Acquire the same serialization lock that `authorize_launch` uses (simulating `trust.apply` / `trust.install`).
    pub async fn mutate_serialized<F>(&self, f: F)
    where
        F: FnOnce(&mut HashSet<Cid>),
    {
        let mut s = self.state.lock().await;
        f(&mut s.approved);
    }
}

impl LaunchTrustAuthorizer for MockLaunchTrustAuthorizer {
    fn precheck<'a>(&'a self, app_cid: &'a Cid) -> BoxFuture<'a, Result<(), SessionError>> {
        let app_cid = app_cid.clone();
        Box::pin(async move {
            let mut s = self.state.lock().await;
            s.precheck_calls += 1;
            if s.unavailable {
                return Err(SessionError::TrustUnavailable(
                    "trust database unavailable".into(),
                ));
            }
            if !s.approved.contains(&app_cid) {
                return Err(SessionError::Untrusted(format!(
                    "program {app_cid} is not trusted"
                )));
            }
            Ok(())
        })
    }

    fn authorize_launch<'a>(
        &'a self,
        app_cid: &'a Cid,
    ) -> BoxFuture<'a, Result<LaunchTrustGuard, SessionError>> {
        let app_cid = app_cid.clone();
        Box::pin(async move {
            let mut guard = Arc::clone(&self.state).lock_owned().await;
            guard.final_calls += 1;
            if guard.unavailable {
                return Err(SessionError::TrustUnavailable(
                    "trust database unavailable".into(),
                ));
            }
            if !guard.approved.contains(&app_cid) {
                return Err(SessionError::Untrusted(format!(
                    "program {app_cid} is not trusted at launch"
                )));
            }
            Ok(Box::new(guard) as LaunchTrustGuard)
        })
    }
}

// ---------------------------------------------------------------------------
// Mock SessionEventSink with authoritative boot:sequence cursor & wait helpers
// ---------------------------------------------------------------------------

pub struct MockEventSink {
    boot: String,
    seq: AtomicU64,
    events: Mutex<Vec<(Cursor, SessionEvent)>>,
    notify: Notify,
}

impl MockEventSink {
    pub fn new() -> Self {
        Self {
            boot: uuid::Uuid::new_v4().to_string(),
            seq: AtomicU64::new(0),
            events: Mutex::new(Vec::new()),
            notify: Notify::new(),
        }
    }

    pub fn boot(&self) -> &str {
        &self.boot
    }

    pub fn snapshot(&self) -> Vec<(Cursor, SessionEvent)> {
        self.events.lock().unwrap().clone()
    }

    /// Wait until an event matching `pred` is published or timeout expires.
    pub async fn wait_for<F>(&self, timeout: Duration, mut pred: F) -> (Cursor, SessionEvent)
    where
        F: FnMut(&(Cursor, SessionEvent)) -> bool,
    {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            {
                let guard = self.events.lock().unwrap();
                if let Some(found) = guard.iter().find(|e| pred(e)) {
                    return found.clone();
                }
            }
            let now = tokio::time::Instant::now();
            assert!(
                now < deadline,
                "timed out waiting for expected SessionEvent"
            );
            let _ = tokio::time::timeout(deadline - now, self.notify.notified()).await;
        }
    }

    /// Wait until `session_id` reaches `State::Exited` and return its `(Cursor, Process)`.
    pub async fn wait_exited(&self, session_id: &Id, timeout: Duration) -> (Cursor, Process) {
        let (cursor, ev) = self
            .wait_for(timeout, |(_, ev)| {
                matches!(
                    ev,
                    SessionEvent::StateChanged(p)
                        if p.session_id == *session_id && matches!(p.state, State::Exited { .. })
                )
            })
            .await;
        match ev {
            SessionEvent::StateChanged(p) => (cursor, p),
            _ => unreachable!(),
        }
    }
}

impl SessionEventSink for MockEventSink {
    fn publish(&self, event: SessionEvent) -> Cursor {
        let mut guard = self.events.lock().unwrap();
        let next = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let cursor = Cursor::new(&self.boot, U64::new(next)).expect("valid cursor");
        guard.push((cursor.clone(), event));
        drop(guard);
        self.notify.notify_waiters();
        cursor
    }

    fn current_cursor(&self) -> Cursor {
        let seq = self.seq.load(Ordering::SeqCst);
        Cursor::new(&self.boot, U64::new(seq)).expect("valid cursor")
    }
}

/// Convenience bundle of manager + mocks + temp workspace root.
pub struct TestHarness {
    pub _tmp: tempfile::TempDir,
    pub workspace_root: PathBuf,
    pub materializer: Arc<MockProgramMaterializer>,
    pub authorizer: Arc<MockLaunchTrustAuthorizer>,
    pub events: Arc<MockEventSink>,
    pub manager: SessionManager,
}

impl TestHarness {
    pub fn new(endpoint: &str) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let workspace_root = tmp.path().join("workspaces");
        std::fs::create_dir_all(&workspace_root).expect("create workspace_root");
        let cfg = fast_config(workspace_root.clone(), endpoint);
        Self::with_config(tmp, workspace_root, cfg)
    }

    pub fn with_config(
        tmp: tempfile::TempDir,
        workspace_root: PathBuf,
        cfg: SessionConfig,
    ) -> Self {
        let materializer = Arc::new(MockProgramMaterializer::new());
        let authorizer = Arc::new(MockLaunchTrustAuthorizer::new());
        let events = Arc::new(MockEventSink::new());
        let manager = SessionManager::new(
            cfg,
            Arc::clone(&materializer) as Arc<dyn ProgramMaterializer>,
            Arc::clone(&authorizer) as Arc<dyn LaunchTrustAuthorizer>,
            Arc::clone(&events) as Arc<dyn SessionEventSink>,
        );
        Self {
            _tmp: tmp,
            workspace_root,
            materializer,
            authorizer,
            events,
            manager,
        }
    }

    pub fn workspace_entry_count(&self) -> usize {
        count_entries(&self.workspace_root)
    }
}

pub fn count_entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).map(|rd| rd.count()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Reusable Node `.mjs` test programs
// ---------------------------------------------------------------------------

/// General-purpose NDJSON echo / RPC / graceful-stop Node `.mjs` app.
pub const GENERAL_APP_MJS: &str = r#"
import fs from 'node:fs';
import { spawn } from 'node:child_process';
import readline from 'node:readline';

const children = [];
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

function send(obj) {
  process.stdout.write(JSON.stringify(obj) + '\n');
}

rl.on('line', (line) => {
  const frame = JSON.parse(line);
  if (frame.kind === 'stop') {
    for (const c of children) {
      try { c.kill('SIGKILL'); } catch {}
    }
    process.exit(0);
  }
  if (frame.kind === 'notify') {
    const raw = Buffer.from(frame.payload.data, 'base64url');
    try {
      const cmd = JSON.parse(raw.toString('utf8'));
      if (cmd.op === 'stderr_hex') {
        process.stderr.write(Buffer.from(cmd.hex, 'hex'));
      } else if (cmd.op === 'emit') {
        send({ kind: 'message', payload: { data: cmd.data } });
      }
    } catch {}
    return;
  }
  if (frame.kind === 'request') {
    const raw = Buffer.from(frame.payload.data, 'base64url');
    let cmd = null;
    try { cmd = JSON.parse(raw.toString('utf8')); } catch {}
    if (!cmd || typeof cmd !== 'object' || !cmd.op) {
      send({ kind: 'response', id: frame.id, payload: { data: frame.payload.data } });
      return;
    }
    if (cmd.op === 'delay') {
      setTimeout(() => {
        send({ kind: 'response', id: frame.id, payload: { data: frame.payload.data } });
      }, cmd.ms || 0);
      return;
    }
    if (cmd.op === 'emit') {
      send({ kind: 'message', payload: { data: cmd.data } });
      send({ kind: 'response', id: frame.id, payload: { data: Buffer.from('ok').toString('base64url') } });
      return;
    }
    if (cmd.op === 'stderr_hex') {
      process.stderr.write(Buffer.from(cmd.hex, 'hex'));
      send({ kind: 'response', id: frame.id, payload: { data: Buffer.from('ok').toString('base64url') } });
      return;
    }
    if (cmd.op === 'env_info') {
      const info = {
        argv: process.argv.slice(2),
        endpoint: process.env.IPAB_KERNEL_ENDPOINT || null,
        envKeys: Object.keys(process.env).sort(),
      };
      send({ kind: 'response', id: frame.id, payload: { data: Buffer.from(JSON.stringify(info)).toString('base64url') } });
      return;
    }
    if (cmd.op === 'try_write') {
      try {
        fs.writeFileSync(cmd.path, 'mutated');
        send({ kind: 'response', id: frame.id, payload: { data: Buffer.from(JSON.stringify({ ok: true })).toString('base64url') } });
      } catch (e) {
        send({ kind: 'response', id: frame.id, payload: { data: Buffer.from(JSON.stringify({ ok: false, code: e.code || 'ERR' })).toString('base64url') } });
      }
      return;
    }
    if (cmd.op === 'spawn_child') {
      const c = spawn(process.execPath, ['-e', 'setInterval(() => {}, 60000);'], { stdio: 'ignore' });
      children.push(c);
      send({ kind: 'response', id: frame.id, payload: { data: Buffer.from(JSON.stringify({ childPid: c.pid })).toString('base64url') } });
      return;
    }
    if (cmd.op === 'malformed_stdout') {
      process.stdout.write('{not valid json\n');
      return;
    }
    if (cmd.op === 'oversized_stdout') {
      process.stdout.write('{"kind":"message","payload":{"data":"' + 'A'.repeat(140000) + '"}}\n');
      return;
    }
    if (cmd.op === 'wrong_dir_stdout') {
      process.stdout.write('{"kind":"stop"}\n');
      return;
    }
    if (cmd.op === 'exit') {
      process.exit(cmd.code ?? 0);
    }
    send({ kind: 'response', id: frame.id, payload: { data: frame.payload.data } });
  }
});

rl.on('close', () => {
  process.exit(0);
});
"#;

/// Uncooperative app that ignores `{"kind":"stop"}` and stdin EOF until killed.
pub const UNCOOPERATIVE_APP_MJS: &str = r#"
process.stdin.resume();
process.stdin.on('end', () => {});
setInterval(() => {}, 60000);
"#;

/// Helper assertion for exit code.
pub fn assert_exit_code(state: &State, expected: u32) {
    match state {
        State::Exited {
            exit: Exit::Code { code },
            ..
        } => assert_eq!(code.get(), expected),
        other => panic!("expected Exited(Code({expected})), got {other:?}"),
    }
}
