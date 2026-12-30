#![allow(dead_code)]

use std::io::{self, Read};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipab_protocol::{
    Change, Cid, Condition, ContentCommitRequest, ContentInspectRequest, ContentListRequest,
    ContentProbeRequest, Cursor, Path, Target, UInt, U64,
};
use ipab_store::commit::{EventPublisher, HeadChangedEvent};
use ipab_store::gc::{Clock, ManualClock};
use ipab_store::{ContentStore, StoreConfig};
use tempfile::TempDir;

/// Fixed test boot UUID for deterministic `Cursor` generation.
pub const TEST_BOOT_ID: &str = "93aaddbe-cd94-45ca-9bb2-b25d13b792b9";

/// Default starting UTC timestamp for deterministic `ManualClock` (2026-12-19T00:00:00.000Z).
pub const BASE_UTC_MILLIS: i64 = 1_797_638_400_000;

/// Event publisher that records every `content.headChanged` event with monotonic sequence numbers.
#[derive(Debug)]
pub struct RecordingEventPublisher {
    boot: String,
    state: Mutex<(u64, Vec<HeadChangedEvent>)>,
}

impl RecordingEventPublisher {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            boot: TEST_BOOT_ID.to_string(),
            state: Mutex::new((0, Vec::new())),
        })
    }

    pub fn events(&self) -> Vec<HeadChangedEvent> {
        self.state.lock().unwrap().1.clone()
    }

    pub fn sequence(&self) -> u64 {
        self.state.lock().unwrap().0
    }
}

impl EventPublisher for RecordingEventPublisher {
    fn current_cursor(&self) -> Cursor {
        let seq = self.state.lock().unwrap().0;
        Cursor::new(&self.boot, U64::new(seq)).unwrap()
    }

    fn publish_head_changed(&self, root_id: &str, previous_head: &Cid, head_cid: &Cid) -> Cursor {
        let mut guard = self.state.lock().unwrap();
        guard.0 += 1;
        let cursor = Cursor::new(&self.boot, U64::new(guard.0)).unwrap();
        guard.1.push(HeadChangedEvent {
            root_id: root_id.to_owned(),
            previous_head: previous_head.clone(),
            head_cid: head_cid.clone(),
            cursor: cursor.clone(),
        });
        cursor
    }
}

/// Test harness owning a temporary directory, clock, event publisher, and opened `ContentStore`.
pub struct TestHarness {
    pub dir: TempDir,
    pub clock: Arc<ManualClock>,
    pub events: Arc<RecordingEventPublisher>,
    pub store: ContentStore,
}

impl TestHarness {
    pub fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(BASE_UTC_MILLIS));
        let events = RecordingEventPublisher::new();
        let mut cfg = StoreConfig::new(dir.path().join("content"));
        cfg.clock = Some(clock.clone() as Arc<dyn Clock>);
        cfg.event_publisher = Some(events.clone() as Arc<dyn EventPublisher>);
        let store = ContentStore::open(cfg).unwrap();
        Self {
            dir,
            clock,
            events,
            store,
        }
    }

    pub fn with_quota(max_storage_bytes: u64) -> Self {
        let dir = TempDir::new().unwrap();
        let clock = Arc::new(ManualClock::new(BASE_UTC_MILLIS));
        let events = RecordingEventPublisher::new();
        let mut cfg = StoreConfig::new(dir.path().join("content"));
        cfg.max_storage_bytes = Some(max_storage_bytes);
        cfg.clock = Some(clock.clone() as Arc<dyn Clock>);
        cfg.event_publisher = Some(events.clone() as Arc<dyn EventPublisher>);
        let store = ContentStore::open(cfg).unwrap();
        Self {
            dir,
            clock,
            events,
            store,
        }
    }

    /// Reopen the same on-disk store directory with the existing clock and event publisher.
    pub fn reopen(&mut self) {
        let mut cfg = StoreConfig::new(self.dir.path().join("content"));
        cfg.clock = Some(self.clock.clone() as Arc<dyn Clock>);
        cfg.event_publisher = Some(self.events.clone() as Arc<dyn EventPublisher>);
        self.store = ContentStore::open(cfg).unwrap();
    }

    pub fn advance(&self, secs: u64) {
        self.clock.advance(Duration::from_secs(secs));
    }
}

/// Generate Phase 0 deterministic file bytes: `byte[i] = (i % 251) as u8`.
pub fn pattern_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Streaming reader emitting `byte[i] = (i % 251) as u8` without pre-allocating the entire file.
pub struct PatternReader {
    pos: u64,
    total: u64,
    max_chunk: usize,
}

impl PatternReader {
    pub fn new(total: u64) -> Self {
        Self {
            pos: 0,
            total,
            max_chunk: usize::MAX,
        }
    }

    pub fn with_max_chunk(total: u64, max_chunk: usize) -> Self {
        Self {
            pos: 0,
            total,
            max_chunk: max_chunk.max(1),
        }
    }
}

impl Read for PatternReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos >= self.total {
            return Ok(0);
        }
        let remaining = (self.total - self.pos) as usize;
        let n = buf.len().min(remaining).min(self.max_chunk);
        for (idx, slot) in buf[..n].iter_mut().enumerate() {
            *slot = ((self.pos + idx as u64) % 251) as u8;
        }
        self.pos += n as u64;
        Ok(n)
    }
}

/// Reader that yields data in small arbitrary fragments and optionally fails at a byte offset.
pub struct FragmentedReader {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
    fail_at: Option<usize>,
}

impl FragmentedReader {
    pub fn new(data: Vec<u8>, chunk_size: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size: chunk_size.max(1),
            fail_at: None,
        }
    }

    pub fn fail_after(data: Vec<u8>, chunk_size: usize, fail_at: usize) -> Self {
        Self {
            data,
            pos: 0,
            chunk_size: chunk_size.max(1),
            fail_at: Some(fail_at),
        }
    }
}

impl Read for FragmentedReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(limit) = self.fail_at {
            if self.pos >= limit {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "simulated stream disconnect",
                ));
            }
        }
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let mut end = (self.pos + self.chunk_size)
            .min(self.data.len())
            .min(self.pos + buf.len());
        if let Some(limit) = self.fail_at {
            end = end.min(limit);
        }
        let n = end - self.pos;
        buf[..n].copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(n)
    }
}

/// Generate directory names matching `spec/golden-vectors/unixfs-v1.json` rules.
pub fn generated_dir_names(count: usize, decimal_width: usize, last_suffix: &str) -> Vec<String> {
    (0..count)
        .map(|i| {
            let mut name = format!("{i:0decimal_width$}");
            if i + 1 == count {
                name.push_str(last_suffix);
            }
            name
        })
        .collect()
}

pub fn path(s: &str) -> Path {
    Path::parse(s).unwrap()
}

pub fn target(root: Option<Cid>, p: &str) -> Target {
    Target {
        root,
        path: path(p),
    }
}

pub fn inspect_req(root: Option<Cid>, p: &str) -> ContentInspectRequest {
    ContentInspectRequest {
        target: target(root, p),
    }
}

pub fn list_req(root: Option<Cid>, p: &str, after: Option<&str>, limit: u32) -> ContentListRequest {
    ContentListRequest {
        target: target(root, p),
        after: after.map(|s| s.to_string()),
        limit: UInt::new(limit),
    }
}

pub fn probe_req(cids: Vec<Cid>) -> ContentProbeRequest {
    ContentProbeRequest { cids }
}

pub fn bind_change(p: &str, cid: Cid, expect: Condition) -> Change {
    Change::Bind {
        path: path(p),
        cid,
        expect,
    }
}

pub fn remove_change(p: &str, expect: Condition) -> Change {
    Change::Remove {
        path: path(p),
        expect,
    }
}

pub fn commit_req(expected_head: Option<Cid>, changes: Vec<Change>) -> ContentCommitRequest {
    ContentCommitRequest {
        expected_head,
        changes,
    }
}

/// Upload and commit a valid Bundle directory at `prefix` (e.g. `"/my-bundle"`).
pub fn commit_valid_bundle(
    store: &ContentStore,
    prefix: &str,
    manifest_yaml: &str,
    type_yaml: &str,
    entry_bytes: &[u8],
    preview_yaml: Option<(&str, &[u8])>,
) -> (Cid, Cid) {
    let manifest_cid = store.upload_file(manifest_yaml.as_bytes()).unwrap().cid;
    let type_cid = store.upload_file(type_yaml.as_bytes()).unwrap().cid;
    let entry_cid = store.upload_file(entry_bytes).unwrap().cid;

    let mut changes = vec![
        bind_change(
            &format!("{prefix}/.bundle.yaml"),
            manifest_cid.clone(),
            Condition::Any,
        ),
        bind_change(&format!("{prefix}/type.yaml"), type_cid, Condition::Any),
        bind_change(&format!("{prefix}/index.json"), entry_cid, Condition::Any),
    ];
    if let Some((rel, bytes)) = preview_yaml {
        let preview_cid = store.upload_file(bytes).unwrap().cid;
        changes.push(bind_change(
            &format!("{prefix}/{rel}"),
            preview_cid,
            Condition::Any,
        ));
    }
    let outcome = store.commit(&commit_req(None, changes)).unwrap();
    (outcome.head_cid, manifest_cid)
}
