//! Multi-root UnixFS/CARv1 content store, `@ipab/bundle` parser, CAS commit, and write-barrier GC.
//!
//! Layer 1 crate: depends only on `ipab-protocol` and storage/encoding primitives.

pub mod blockstore;
pub mod budget;
pub mod bundle;
pub mod car;
pub mod commit;
pub mod error;
pub mod gc;
pub mod probe;
mod queue;
pub mod roots;
mod schema;
pub mod unixfs;

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub use ipab_protocol::ABI_VERSION;
use ipab_protocol::{
    resolve_range, Availability, ByteRange, Change, Cid, Condition, ContentCommitRequest,
    ContentInspectRequest, ContentListRequest, ContentProbeRequest, Cursor, Detail, Entry,
    ErrorCode, Head, Inspection, Node, Page, Presence, RangeResolution, Receipt, Resolved, Target,
    Time, UInt, U64,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::blockstore::{
    cid_from_bytes, cid_to_bytes, compute_cid, verify_content_block, CODEC_DAG_PB, CODEC_RAW,
    MAX_BLOCK_BYTES,
};
use crate::budget::{BlockBudget, DEFAULT_BLOCK_BUDGET_BYTES};
use crate::bundle::{parse_and_encode_bundle_type, parse_bundle_manifest, MAX_MANIFEST_BYTES};
use crate::car::{encode_car_v1_header, read_car_v1_header, read_car_v1_next_block};
#[cfg(feature = "fault-injection")]
use crate::commit::CommitCheckpoint;
use crate::commit::{CommitOutcome, EventPublisher, FaultPoint};
use crate::error::StoreError;
use crate::gc::{
    format_utc_millis, Clock, GcHooks, GcReport, NoopGcHooks, ProtectionHandle, SystemClock,
    DEFAULT_OLD_HEAD_GRACE, DEFAULT_STAGING_TTL, DEFAULT_SWEEP_BATCH_SIZE,
};
use crate::probe::validate_probe_request;
use crate::unixfs::dir::{encode_directory, murmur3_x64_64, DirEntryInput};
use crate::unixfs::file::{build_file_parent_node, read_exact_chunk, FileChildMeta};
use crate::unixfs::proto::{
    decode_pb_node_strict, decode_unixfs_data_strict, encode_varint, UnixFsType,
};
use crate::unixfs::validate::validate_graph;
use crate::unixfs::{CHUNK_SIZE, MAX_CHILDREN_PER_NODE};

#[cfg(feature = "fault-injection")]
type CommitHook = dyn Fn(&str, CommitCheckpoint) + Send + Sync;

#[cfg(feature = "fault-injection")]
type StoreIoHook = dyn Fn(StoreIoCheckpoint<'_>) + Send + Sync;

/// Store I/O boundaries for deterministic race tests.
#[cfg(feature = "fault-injection")]
#[doc(hidden)]
pub enum StoreIoCheckpoint<'a> {
    BlockDurable { cid: &'a Cid, version: u64 },
    BeforeBlockRead(&'a Cid),
    SnapshotRowsRead,
    PublishGateContended,
    CarImport,
    CarExport,
}

use ipab_protocol::v2::Target as RootTarget;
pub use roots::RootOpError;

/// Borrowed Store request for a commit to a single live root.
pub struct RootCommit<'a> {
    pub root_id: &'a str,
    pub expected_head: Option<&'a Cid>,
    pub changes: &'a [Change],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootCommitOutcome {
    pub root_id: String,
    pub previous_head: Cid,
    pub head_cid: Cid,
    pub cursor: Cursor,
}

/// A resolved immutable view; dropping it releases protection of the starting closure.
///
/// The protected origin and resolved node cannot be reassigned independently of the pin.
///
/// ```compile_fail,E0616
/// # use ipab_protocol::Cid;
/// # use ipab_store::Captured;
/// fn replace_origin(mut view: Captured, other: Cid) {
///     view.root_cid = other;
/// }
/// ```
///
/// ```compile_fail,E0616
/// # use ipab_protocol::Cid;
/// # use ipab_store::Captured;
/// fn replace_node(mut view: Captured, other: Cid) {
///     view.cid = other;
/// }
/// ```
pub struct Captured {
    root_cid: Cid,
    cid: Cid,
    _pin: ProtectionHandle,
    store: ContentStore,
}

impl Captured {
    /// Starting CID whose closure is pinned for the lifetime of the view.
    pub fn root_cid(&self) -> &Cid {
        &self.root_cid
    }

    /// Node CID resolved from the protected starting CID.
    pub fn cid(&self) -> &Cid {
        &self.cid
    }

    /// Stream this captured node without resolving the root a second time.
    pub fn download_to_writer<W: Write>(
        self,
        range: Option<&ByteRange>,
        writer: W,
    ) -> Result<FileDownloadMeta, StoreError> {
        self.store.clone().download_captured(self, range, writer)
    }

    /// Export this captured node without resolving the root a second time.
    pub fn export_to_writer<W: Write>(self, writer: W) -> Result<Resolved, StoreError> {
        self.store.clone().export_captured(self, writer)
    }
}

impl std::fmt::Debug for Captured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Captured")
            .field("root_cid", &self.root_cid)
            .field("cid", &self.cid)
            .finish_non_exhaustive()
    }
}

impl ContentStore {
    /// Capture and pin the starting CID before resolving paths outside the publication gate.
    pub fn capture(&self, target: &RootTarget) -> Result<Captured, RootOpError> {
        let ((root_cid, _pin), path) = match target {
            RootTarget::Root { root_id, path } => {
                let pinned = self.pin_root(root_id)?;
                #[cfg(feature = "fault-injection")]
                self.commit_checkpoint(root_id, CommitCheckpoint::Captured);
                (pinned, path)
            }
            RootTarget::Cid { cid, path } => {
                check_content_cid(cid)?;
                ((cid.clone(), self.inner.pin_existing(cid)?), path)
            }
        };
        let cid = self.inner.resolve_target(&root_cid, path)?;
        Ok(Captured {
            root_cid,
            cid,
            _pin,
            store: self.clone(),
        })
    }

    pub fn inspect_target(&self, target: &RootTarget) -> Result<Inspection, RootOpError> {
        let captured = self.capture(target)?;
        let node = self.inner.inspect_node(&captured.cid)?;
        Ok(Inspection {
            root_cid: captured.root_cid,
            cid: captured.cid,
            node,
        })
    }
}

fn legacy_target(target: &Target) -> RootTarget {
    match &target.root {
        Some(cid) => RootTarget::Cid {
            cid: cid.clone(),
            path: target.path.clone(),
        },
        None => RootTarget::Root {
            root_id: "main".into(),
            path: target.path.clone(),
        },
    }
}

fn legacy_error(error: RootOpError) -> StoreError {
    match error {
        RootOpError::Store(e) => e,
        RootOpError::Root(e) if e == ipab_protocol::v2::ROOT_BUSY => {
            StoreError::new(ErrorCode::KernelBusy, "main root queue is full")
        }
        RootOpError::Root(e) => StoreError::storage_failure(format!("main root: {}", e.code)),
    }
}

fn check_content_cid(cid: &Cid) -> Result<(), StoreError> {
    if matches!(cid.codec(), CODEC_RAW | CODEC_DAG_PB) {
        Ok(())
    } else {
        Err(StoreError::invalid_request("expected a content CID"))
    }
}

fn head_conflict(actual: &Cid) -> StoreError {
    StoreError::with_detail(
        ErrorCode::ContentHeadConflict,
        "HEAD does not match expectedHead",
        Detail::Head {
            actual: actual.clone(),
        },
    )
}

fn missing_link(cid: &Cid) -> StoreError {
    StoreError::with_detail(
        ErrorCode::ContentIncomplete,
        "missing descendant block",
        Detail::Missing {
            cids: vec![cid.clone()],
        },
    )
}

struct BuildSlot<'a>(&'a StoreInner);

impl Drop for BuildSlot<'_> {
    fn drop(&mut self) {
        *self.0.build_slots.lock().unwrap_or_else(|e| e.into_inner()) += 1;
        self.0.build_ready.notify_one();
    }
}

#[derive(Debug)]
struct LocalEventPublisher {
    boot: String,
    seq: AtomicU64,
}

impl Default for LocalEventPublisher {
    fn default() -> Self {
        Self {
            boot: uuid::Uuid::new_v4().to_string(),
            seq: AtomicU64::default(),
        }
    }
}

impl EventPublisher for LocalEventPublisher {
    fn current_cursor(&self) -> Cursor {
        let s = self.seq.load(Ordering::SeqCst);
        Cursor::new(&self.boot, U64::new(s)).expect("valid default cursor")
    }

    fn publish_head_changed(
        &self,
        _root_id: &str,
        _previous_head: &Cid,
        _head_cid: &Cid,
    ) -> Cursor {
        let s = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        Cursor::new(&self.boot, U64::new(s)).expect("valid default cursor")
    }
}

/// Configuration for opening a [`ContentStore`].
#[derive(Clone)]
pub struct StoreConfig {
    /// Directory owning the content metadata DB and immutable block files.
    pub state_dir: PathBuf,
    /// Shared block budget (default 128 MiB); must fit one 2 MiB block.
    pub block_budget: Option<Arc<BlockBudget>>,
    /// Optional storage byte quota for testing/enforcing `507 storage.full`.
    pub max_storage_bytes: Option<u64>,
    /// Post-completion staging retention lifetime (defaults to 1 hour).
    pub staging_ttl: Duration,
    /// Old-HEAD grace retention lifetime after switch (defaults to 15 minutes).
    pub old_head_grace: Duration,
    /// Bounded GC sweep batch size (defaults to 64).
    pub sweep_batch_size: usize,
    /// Optional deterministic clock override (defaults to [`gc::SystemClock`]).
    pub clock: Option<Arc<dyn Clock>>,
    /// Optional publication event hook for `content.headChanged` and `Cursor` assignment.
    pub event_publisher: Option<Arc<dyn EventPublisher>>,
    #[cfg(feature = "fault-injection")]
    pub root_checkpoint: Option<Arc<dyn Fn(roots::RootCheckpoint) + Send + Sync>>,
}

impl StoreConfig {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            block_budget: None,
            max_storage_bytes: None,
            staging_ttl: DEFAULT_STAGING_TTL,
            old_head_grace: DEFAULT_OLD_HEAD_GRACE,
            sweep_batch_size: DEFAULT_SWEEP_BATCH_SIZE,
            clock: None,
            event_publisher: None,
            #[cfg(feature = "fault-injection")]
            root_checkpoint: None,
        }
    }

    #[cfg(feature = "fault-injection")]
    fn root_checkpoint(&self, point: roots::RootCheckpoint) {
        if let Some(hook) = &self.root_checkpoint {
            hook(point);
        }
    }
}

/// Metadata accompanying a streaming file/raw-block download (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDownloadMeta {
    pub root_cid: Cid,
    pub node_cid: Cid,
    pub etag: String,
    pub resolution: RangeResolution,
}

/// Complete buffered result of a file/raw-block download (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDownload {
    pub meta: FileDownloadMeta,
    pub data: Vec<u8>,
}

/// Complete buffered result of a CARv1 export (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarDownload {
    pub root_cid: Cid,
    pub node_cid: Cid,
    pub bytes: Vec<u8>,
}

struct StoreInner {
    config: StoreConfig,
    blocks_dir: PathBuf,
    tmp_dir: PathBuf,
    clock: Arc<dyn Clock>,
    budget: Arc<BlockBudget>,
    events: Arc<dyn EventPublisher>,
    db: Mutex<Connection>,
    root_queues: queue::RootQueues,
    build_slots: Mutex<usize>,
    build_ready: Condvar,
    #[cfg(feature = "fault-injection")]
    before_commit_lock: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    #[cfg(feature = "fault-injection")]
    commit_hook: std::sync::OnceLock<Box<CommitHook>>,
    #[cfg(feature = "fault-injection")]
    io_hook: std::sync::OnceLock<Box<StoreIoHook>>,
    gc_lock: Mutex<()>,
    gc_generation: AtomicU64,
    next_storage_version: AtomicU64,
    next_pin_id: AtomicU64,
    fault_point: Mutex<FaultPoint>,
    active_pins: Mutex<HashMap<u64, Cid>>,
    /// Monotonic deadlines for current process lifetime (key: `"s:<cid>"` or `"h:<cid>"`).
    mono_deadlines: Mutex<HashMap<String, u64>>,
    lease_clock: Mutex<roots::LeaseClock>,
    gc_active: AtomicBool,
    barrier_queue: Mutex<Vec<Cid>>,
}

/// Persistent content store facade. Existing content operations default to `main`.
#[derive(Clone)]
pub struct ContentStore {
    inner: Arc<StoreInner>,
}

fn map_sqlite_err(err: rusqlite::Error) -> StoreError {
    if err.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) {
        StoreError::storage_full("SQLite disk full")
    } else {
        StoreError::storage_failure("SQLite storage error")
    }
}

#[cfg(not(windows))]
fn sync_dir(path: &FsPath) -> Result<(), StoreError> {
    fs::File::open(path)?.sync_all()?;
    Ok(())
}

// Windows has no portable directory fsync. Publish the already flushed,
// closed block with a write-through rename before committing SQLite metadata.
#[cfg(windows)]
fn publish_block(tmp: &FsPath, target: &FsPath) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    let wide = |path: &FsPath| {
        path.as_os_str()
            .encode_wide()
            .chain([0])
            .collect::<Vec<_>>()
    };
    let source = wide(tmp);
    let destination = wide(target);
    // SAFETY: both NUL-terminated UTF-16 buffers live through the call.
    #[allow(unsafe_code)]
    let moved = unsafe {
        MoveFileExW(
            source.as_ptr(),
            destination.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if moved == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

fn block_file_path(blocks_dir: &FsPath, cid: &Cid, storage_version: u64) -> PathBuf {
    let s = cid.as_str();
    let prefix = if s.len() >= 6 {
        &s[s.len() - 2..]
    } else {
        "00"
    };
    blocks_dir
        .join(prefix)
        .join(format!("{s}_{storage_version}.blk"))
}

fn extract_dag_pb_links(cid: &Cid, data: &[u8]) -> Result<Vec<Cid>, StoreError> {
    if cid.codec() != CODEC_DAG_PB {
        return Ok(Vec::new());
    }
    let pb = decode_pb_node_strict(data)?;
    let unixfs = decode_unixfs_data_strict(pb.data.as_deref().unwrap_or_default())?;
    let valid = match unixfs.data_type {
        UnixFsType::File => {
            unixfs.filesize.is_some()
                && unixfs.data.is_none()
                && unixfs.hash_type.is_none()
                && unixfs.fanout.is_none()
                && pb.links.len() <= MAX_CHILDREN_PER_NODE
                && pb.links.len() == unixfs.blocksizes.len()
                && pb.links.iter().all(|link| link.name.as_deref() == Some(""))
                && unixfs
                    .blocksizes
                    .iter()
                    .try_fold(0_u64, |n, &size| n.checked_add(size))
                    == unixfs.filesize
        }
        UnixFsType::Directory => {
            data.len() <= unixfs::HAMT_SPLIT_THRESHOLD_BYTES
                && unixfs.data.is_none()
                && unixfs.filesize.is_none()
                && unixfs.hash_type.is_none()
                && unixfs.fanout.is_none()
                && unixfs.blocksizes.is_empty()
                && pb.links.iter().all(|link| {
                    link.name
                        .as_ref()
                        .is_some_and(|name| ipab_protocol::validate_path_segment(name).is_ok())
                })
                && pb.links.windows(2).all(|pair| pair[0].name < pair[1].name)
        }
        UnixFsType::HamtShard => {
            let bitmap = unixfs::dir::decode_hamt_bitfield_strict(
                unixfs.data.as_deref().unwrap_or_default(),
            )?;
            unixfs.hash_type == Some(unixfs::HAMT_HASH_TYPE_MURMUR3_X64_64)
                && unixfs.fanout == Some(unixfs::HAMT_FANOUT as u64)
                && unixfs.filesize.is_none()
                && unixfs.blocksizes.is_empty()
                && bitmap.len() == pb.links.len()
                && bitmap.iter().zip(&pb.links).all(|(idx, link)| {
                    link.name.as_ref().is_some_and(|name| {
                        name.strip_prefix(&format!("{idx:02X}"))
                            .is_some_and(|tail| {
                                tail.is_empty()
                                    || ipab_protocol::validate_path_segment(tail).is_ok()
                            })
                    })
                })
        }
        _ => false,
    };
    if !valid {
        return Err(StoreError::invalid_graph("invalid UnixFS block encoding"));
    }
    let mut links = Vec::with_capacity(pb.links.len());
    for link in &pb.links {
        let child = cid_from_bytes(&link.hash)?;
        if !matches!(child.codec(), CODEC_DAG_PB | CODEC_RAW) {
            return Err(StoreError::invalid_graph("unsupported content link codec"));
        }
        links.push(child);
    }
    Ok(links)
}

enum OverlayNode {
    Dir(BTreeMap<String, OverlayNode>),
    Bind(Cid, u64),
    Remove,
}

enum StageSource {
    Probe,
    Upload(u64),
    Recovery,
}

impl StoreInner {
    #[cfg(feature = "fault-injection")]
    fn io_checkpoint(&self, phase: StoreIoCheckpoint<'_>) {
        if let Some(hook) = self.io_hook.get() {
            hook(phase);
        }
    }

    fn fault(&self) -> FaultPoint {
        *self.fault_point.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn push_barrier_if_active(&self, cid: &Cid) {
        if self.gc_active.load(Ordering::SeqCst) {
            self.barrier_queue
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(cid.clone());
        }
    }

    fn alloc_storage_version(&self, conn: &Connection) -> Result<u64, StoreError> {
        let ver = self.next_storage_version.fetch_add(1, Ordering::SeqCst);
        conn.execute(
            "INSERT OR REPLACE INTO meta (key, value) VALUES ('next_storage_version', ?1)",
            params![(ver + 1).to_string()],
        )
        .map_err(map_sqlite_err)?;
        Ok(ver)
    }

    fn total_stored_bytes(conn: &Connection) -> Result<u64, StoreError> {
        let sum: i64 = conn
            .query_row("SELECT COALESCE(SUM(size), 0) FROM blocks", [], |r| {
                r.get(0)
            })
            .map_err(map_sqlite_err)?;
        Ok(sum.max(0) as u64)
    }

    fn write_block_file_durable(
        &self,
        cid: &Cid,
        storage_version: u64,
        data: &[u8],
    ) -> Result<(), StoreError> {
        match self.fault() {
            FaultPoint::DiskFullOnBlockWrite => {
                return Err(StoreError::storage_full(
                    "simulated disk full on block write",
                ));
            }
            FaultPoint::DuringPartialBlockWrite => {
                let tmp_path = self.tmp_dir.join(format!("partial_{storage_version}.tmp"));
                let _ = fs::write(&tmp_path, &data[..data.len() / 2]);
                return Err(StoreError::storage_failure(
                    "simulated crash during partial block write",
                ));
            }
            _ => {}
        }

        let tmp_path = self.tmp_dir.join(format!("{storage_version}.tmp"));
        {
            let mut f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&tmp_path)?;
            f.write_all(data)?;
            f.sync_all()?;
        }

        let final_path = block_file_path(&self.blocks_dir, cid, storage_version);
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(windows)]
            publish_block(&tmp_path, &final_path)?;
            #[cfg(not(windows))]
            fs::rename(&tmp_path, &final_path)?;
            if self.fault() == FaultPoint::DirectorySync {
                return Err(StoreError::storage_failure(
                    "simulated directory sync failure",
                ));
            }
            #[cfg(not(windows))]
            {
                sync_dir(parent)?;
                sync_dir(&self.blocks_dir)?;
            }
        }
        Ok(())
    }

    /// Durably install a verified block (external CAS file fsynced BEFORE SQLite metadata insert).
    fn put_verified_block(self: &Arc<Self>, cid: &Cid, data: &[u8]) -> Result<(), StoreError> {
        self.install_block(cid, data, None)
    }

    fn install_block(
        self: &Arc<Self>,
        cid: &Cid,
        data: &[u8],
        upload: Option<u64>,
    ) -> Result<(), StoreError> {
        verify_content_block(cid, data)?;
        let links = extract_dag_pb_links(cid, data)?;
        let register = |conn: &Connection| -> Result<(), StoreError> {
            if let Some(id) = upload {
                conn.execute(
                    "INSERT OR IGNORE INTO active_uploads (id, cid) VALUES (?1, ?2)",
                    params![id, cid.as_str()],
                )
                .map_err(map_sqlite_err)?;
            }
            Ok(())
        };
        let version = |conn: &Connection| -> Result<Option<u64>, StoreError> {
            conn.query_row(
                "SELECT storage_version FROM blocks WHERE cid = ?1",
                [cid.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)
        };
        let reuse = |ver, _pin: ProtectionHandle| {
            let mut bytes = Vec::new();
            fs::File::open(block_file_path(&self.blocks_dir, cid, ver))?
                .take(MAX_BLOCK_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            verify_content_block(cid, &bytes)?;
            let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            if version(&conn)? != Some(ver) {
                return Err(StoreError::storage_failure(
                    "pinned block changed storage version",
                ));
            }
            register(&conn)
        };

        // Fast check if already present and quota check.
        let storage_version = {
            let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ver) = version(&conn)? {
                let pin = self.register_pin(cid);
                drop(conn);
                return reuse(ver, pin);
            } else {
                if let Some(limit) = self.config.max_storage_bytes {
                    let current = Self::total_stored_bytes(&conn)?;
                    if current.saturating_add(data.len() as u64) > limit {
                        return Err(StoreError::storage_full("storage byte quota exceeded"));
                    }
                }
                self.alloc_storage_version(&conn)?
            }
        };

        // Write external CAS file durably BEFORE committing metadata to SQLite.
        self.write_block_file_durable(cid, storage_version, data)?;
        #[cfg(feature = "fault-injection")]
        self.io_checkpoint(StoreIoCheckpoint::BlockDurable {
            cid,
            version: storage_version,
        });

        if self.fault() == FaultPoint::DiskFullOnMetadataWrite {
            let _ = fs::remove_file(block_file_path(&self.blocks_dir, cid, storage_version));
            return Err(StoreError::storage_full(
                "simulated disk full on metadata write",
            ));
        }

        let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let gen = self.gc_generation.load(Ordering::SeqCst);
        let tx = conn.transaction().map_err(map_sqlite_err)?;

        // Re-check existence inside transaction to handle concurrent identical uploads.
        if let Some(ver) = version(&tx)? {
            let pin = self.register_pin(cid);
            drop(tx);
            drop(conn);
            fs::remove_file(block_file_path(&self.blocks_dir, cid, storage_version))?;
            return reuse(ver, pin);
        }

        if let Some(limit) = self.config.max_storage_bytes {
            if Self::total_stored_bytes(&tx)?.saturating_add(data.len() as u64) > limit {
                let _ = fs::remove_file(block_file_path(&self.blocks_dir, cid, storage_version));
                return Err(StoreError::storage_full("storage byte quota exceeded"));
            }
        }
        register(&tx)?;
        tx.execute(
            "INSERT INTO blocks (cid, codec, size, storage_version, generation) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                cid.as_str(),
                cid.codec() as i64,
                data.len() as i64,
                storage_version as i64,
                gen as i64
            ],
        )
        .map_err(map_sqlite_err)?;

        for child in &links {
            tx.execute(
                "INSERT OR IGNORE INTO block_links (parent_cid, child_cid) VALUES (?1, ?2)",
                params![cid.as_str(), child.as_str()],
            )
            .map_err(map_sqlite_err)?;
        }

        tx.commit().map_err(map_sqlite_err)?;
        Ok(())
    }

    fn read_verified_block(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
        #[cfg(feature = "fault-injection")]
        self.io_checkpoint(StoreIoCheckpoint::BeforeBlockRead(cid));
        let storage_version: Option<i64> = {
            let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT storage_version FROM blocks WHERE cid = ?1",
                params![cid.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
        };
        let Some(ver) = storage_version else {
            return Ok(None);
        };
        let path = block_file_path(&self.blocks_dir, cid, ver as u64);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StoreError::from(e)),
        };
        verify_content_block(cid, &bytes)?;
        Ok(Some(bytes))
    }

    fn stage_cids(&self, source: StageSource, items: &[(Cid, bool)]) -> Result<Time, StoreError> {
        if self.fault() == FaultPoint::DiskFullOnMetadataWrite {
            return Err(StoreError::storage_full(
                "simulated disk full on staging write",
            ));
        }
        let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        let ttl_ms = self.config.staging_ttl.as_millis() as i64;
        let start = self.clock.now_utc_millis();
        let start = if matches!(source, StageSource::Recovery) {
            self.lease_clock
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .protection_start(start)?
        } else {
            roots::checked_utc(start)?
        };
        let utc_deadline = start.saturating_add(ttl_ms);
        let receipt_time = if matches!(source, StageSource::Recovery) {
            start
        } else {
            roots::checked_utc(utc_deadline)?
        };
        let mono_deadline = self
            .clock
            .now_monotonic_millis()
            .saturating_add(self.config.staging_ttl.as_millis() as u64);

        if !matches!(source, StageSource::Probe) {
            // A NULL id recovers every operation left active by the previous process.
            let id = if let StageSource::Upload(id) = source {
                Some(id)
            } else {
                None
            };
            tx.execute(
                "INSERT INTO upload_staging(cid, utc, mono)
                 SELECT cid, ?2, ?3 FROM active_uploads WHERE ?1 IS NULL OR id = ?1
                 ON CONFLICT(cid) DO UPDATE SET utc = MAX(utc, excluded.utc), mono = MAX(mono, excluded.mono)",
                params![id, utc_deadline, mono_deadline],
            ).map_err(map_sqlite_err)?;
            tx.execute(
                "DELETE FROM active_uploads WHERE ?1 IS NULL OR id = ?1",
                [id],
            )
            .map_err(map_sqlite_err)?;
        }
        {
            let mut mono_map = self
                .mono_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (cid, is_closure) in items {
                tx.execute(
                    "INSERT INTO staged (cid, is_closure, expires_utc_ms)
                     VALUES (?1, ?2, ?3)
                     ON CONFLICT(cid) DO UPDATE SET
                       is_closure = MAX(staged.is_closure, excluded.is_closure),
                       expires_utc_ms = MAX(staged.expires_utc_ms, excluded.expires_utc_ms)",
                    params![cid.as_str(), i64::from(*is_closure), utc_deadline],
                )
                .map_err(map_sqlite_err)?;

                let key = format!("s:{}", cid.as_str());
                let entry = mono_map.entry(key).or_insert(0);
                *entry = (*entry).max(mono_deadline);

                self.push_barrier_if_active(cid);
            }
            tx.commit().map_err(map_sqlite_err)?;
        }

        Ok(format_utc_millis(receipt_time))
    }

    fn head_cid(&self) -> Result<Cid, StoreError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        Self::read_head(&conn)
    }

    fn read_head(conn: &Connection) -> Result<Cid, StoreError> {
        let s: String = conn
            .query_row(
                "SELECT head_cid FROM roots WHERE root_id = 'main'",
                [],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        Cid::parse(&s).map_err(|_| StoreError::storage_failure("corrupt head_cid in metadata"))
    }

    fn pin_cid(self: &Arc<Self>, cid: &Cid) -> ProtectionHandle {
        let _conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        self.register_pin(cid)
    }

    fn register_pin(self: &Arc<Self>, cid: &Cid) -> ProtectionHandle {
        let id = self.next_pin_id.fetch_add(1, Ordering::SeqCst);
        {
            let mut pins = self.active_pins.lock().unwrap_or_else(|e| e.into_inner());
            pins.insert(id, cid.clone());
            self.push_barrier_if_active(cid);
        }
        let weak = Arc::downgrade(self);
        ProtectionHandle::new(
            id,
            Box::new(move || {
                if let Some(inner) = weak.upgrade() {
                    inner
                        .active_pins
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&id);
                }
            }),
        )
    }

    fn pin_indexed(
        self: &Arc<Self>,
        conn: &Connection,
        cid: &Cid,
    ) -> Result<ProtectionHandle, StoreError> {
        let present: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blocks WHERE cid=?1)",
                [cid.as_str()],
                |row| row.get(0),
            )
            .map_err(map_sqlite_err)?;
        if !present {
            return Err(StoreError::not_found(format!(
                "missing starting block {cid}"
            )));
        }
        Ok(self.register_pin(cid))
    }

    fn pin_existing(self: &Arc<Self>, cid: &Cid) -> Result<ProtectionHandle, StoreError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        self.pin_indexed(&conn, cid)
    }

    fn lookup_dir_entry(
        &self,
        dir_cid: &Cid,
        name: &str,
    ) -> Result<Option<(Cid, u64)>, StoreError> {
        let Some(bytes) = self.read_verified_block(dir_cid)? else {
            return Err(StoreError::not_found(format!("missing block {dir_cid}")));
        };
        if dir_cid.codec() != CODEC_DAG_PB {
            return Err(StoreError::wrong_kind("node is not a directory"));
        }
        let pb = decode_pb_node_strict(&bytes)?;
        let raw_data = pb
            .data
            .as_deref()
            .ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data"))?;
        let unixfs = decode_unixfs_data_strict(raw_data)?;

        match unixfs.data_type {
            UnixFsType::Directory => {
                let res = pb.links.binary_search_by(|l| {
                    l.name
                        .as_deref()
                        .unwrap_or("")
                        .as_bytes()
                        .cmp(name.as_bytes())
                });
                match res {
                    Ok(idx) => {
                        let link = &pb.links[idx];
                        let cid = cid_from_bytes(&link.hash)?;
                        Ok(Some((cid, link.tsize.unwrap_or(0))))
                    }
                    Err(_) => Ok(None),
                }
            }
            UnixFsType::HamtShard => {
                let hash = murmur3_x64_64(name.as_bytes());
                let mut cur_pb = pb;
                for &bucket in &hash {
                    let prefix = format!("{bucket:02X}");
                    let mut found_sub: Option<Cid> = None;
                    for link in &cur_pb.links {
                        let lname = link.name.as_deref().unwrap_or("");
                        if lname == prefix {
                            found_sub = Some(cid_from_bytes(&link.hash)?);
                            break;
                        } else if let Some(rest) = lname.strip_prefix(&prefix) {
                            if rest == name {
                                let cid = cid_from_bytes(&link.hash)?;
                                return Ok(Some((cid, link.tsize.unwrap_or(0))));
                            }
                        }
                    }
                    let Some(sub_cid) = found_sub else {
                        return Ok(None);
                    };
                    let Some(sub_bytes) = self.read_verified_block(&sub_cid)? else {
                        return Err(StoreError::with_detail(
                            ErrorCode::ContentIncomplete,
                            "missing HAMTShard sub-shard",
                            Detail::Missing {
                                cids: vec![sub_cid],
                            },
                        ));
                    };
                    cur_pb = decode_pb_node_strict(&sub_bytes)?;
                }
                Ok(None)
            }
            _ => Err(StoreError::wrong_kind("node is not a directory")),
        }
    }

    fn read_all_dir_entries(
        &self,
        dir_cid: &Cid,
    ) -> Result<BTreeMap<String, (Cid, u64)>, StoreError> {
        let Some(bytes) = self.read_verified_block(dir_cid)? else {
            return Err(StoreError::not_found(format!("missing block {dir_cid}")));
        };
        if dir_cid.codec() != CODEC_DAG_PB {
            return Err(StoreError::wrong_kind("node is not a directory"));
        }
        let pb = decode_pb_node_strict(&bytes)?;
        let raw_data = pb
            .data
            .as_deref()
            .ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data"))?;
        let unixfs = decode_unixfs_data_strict(raw_data)?;

        let mut out = BTreeMap::new();
        match unixfs.data_type {
            UnixFsType::Directory => {
                for link in &pb.links {
                    let name = link
                        .name
                        .clone()
                        .ok_or_else(|| StoreError::invalid_graph("Directory link missing Name"))?;
                    let cid = cid_from_bytes(&link.hash)?;
                    out.insert(name, (cid, link.tsize.unwrap_or(0)));
                }
                Ok(out)
            }
            UnixFsType::HamtShard => {
                let mut stack = vec![pb];
                while let Some(node) = stack.pop() {
                    for link in &node.links {
                        let lname = link
                            .name
                            .as_deref()
                            .ok_or_else(|| StoreError::invalid_graph("HAMT link missing Name"))?;
                        let child_cid = cid_from_bytes(&link.hash)?;
                        if lname.len() == 2 {
                            let Some(sub_bytes) = self.read_verified_block(&child_cid)? else {
                                return Err(StoreError::with_detail(
                                    ErrorCode::ContentIncomplete,
                                    "missing HAMT sub-shard",
                                    Detail::Missing {
                                        cids: vec![child_cid],
                                    },
                                ));
                            };
                            stack.push(decode_pb_node_strict(&sub_bytes)?);
                        } else if lname.len() > 2 {
                            out.insert(
                                lname
                                    .get(2..)
                                    .ok_or_else(|| {
                                        StoreError::invalid_graph("invalid HAMT prefix")
                                    })?
                                    .to_string(),
                                (child_cid, link.tsize.unwrap_or(0)),
                            );
                        }
                    }
                }
                Ok(out)
            }
            _ => Err(StoreError::wrong_kind("node is not a directory")),
        }
    }

    fn resolve_target(
        &self,
        root_cid: &Cid,
        path: &ipab_protocol::Path,
    ) -> Result<Cid, StoreError> {
        let mut cur = root_cid.clone();
        // Verify root exists.
        if self.read_verified_block(&cur)?.is_none() {
            return Err(StoreError::not_found(format!("root block {cur} not found")));
        }
        for (index, seg) in path.segments().into_iter().enumerate() {
            let child = self.lookup_dir_entry(&cur, seg).map_err(|e| {
                if index > 0 && e.code() == ErrorCode::ContentNotFound {
                    missing_link(&cur)
                } else {
                    e
                }
            })?;
            match child {
                Some((child, _)) => cur = child,
                None => {
                    return Err(StoreError::not_found(format!(
                        "path segment '{seg}' not found"
                    )));
                }
            }
        }
        if !path.is_root() && self.read_verified_block(&cur)?.is_none() {
            return Err(missing_link(&cur));
        }
        Ok(cur)
    }

    fn read_small_file_bytes(&self, cid: &Cid, max_bytes: usize) -> Result<Vec<u8>, StoreError> {
        let Some(bytes) = self.read_verified_block(cid)? else {
            return Err(StoreError::with_detail(
                ErrorCode::ContentIncomplete,
                "missing file block",
                Detail::Missing {
                    cids: vec![cid.clone()],
                },
            ));
        };
        if cid.codec() != CODEC_DAG_PB {
            return Err(StoreError::wrong_kind("expected UnixFS File node"));
        }
        let pb = decode_pb_node_strict(&bytes)?;
        let raw_data = pb
            .data
            .as_deref()
            .ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data"))?;
        let unixfs = decode_unixfs_data_strict(raw_data)?;
        if unixfs.data_type != UnixFsType::File {
            return Err(StoreError::wrong_kind("expected UnixFS File node"));
        }
        let total = unixfs.filesize.unwrap_or(0);
        if total > max_bytes as u64 {
            return Err(StoreError::too_large("file exceeds maximum allowed size"));
        }
        let mut out = Vec::with_capacity(total as usize);
        self.stream_file_range(cid, 0, 0, total, &mut out)?;
        Ok(out)
    }

    fn is_unixfs_file(&self, cid: &Cid) -> Result<bool, StoreError> {
        if cid.codec() != CODEC_DAG_PB {
            return Ok(false);
        }
        let Some(bytes) = self.read_verified_block(cid)? else {
            return Ok(false);
        };
        let Ok(pb) = decode_pb_node_strict(&bytes) else {
            return Ok(false);
        };
        let Some(raw) = pb.data.as_deref() else {
            return Ok(false);
        };
        let Ok(ufs) = decode_unixfs_data_strict(raw) else {
            return Ok(false);
        };
        Ok(ufs.data_type == UnixFsType::File)
    }

    fn inspect_node(&self, cid: &Cid) -> Result<Node, StoreError> {
        let Some(bytes) = self.read_verified_block(cid)? else {
            return Err(StoreError::not_found(format!("block {cid} not found")));
        };
        if cid.codec() == CODEC_RAW {
            return Ok(Node::Block {
                size: U64::new(bytes.len() as u64),
            });
        }
        let pb = decode_pb_node_strict(&bytes)?;
        let raw_data = pb
            .data
            .as_deref()
            .ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data"))?;
        let unixfs = decode_unixfs_data_strict(raw_data)?;

        match unixfs.data_type {
            UnixFsType::File => Ok(Node::File {
                size: U64::new(unixfs.filesize.unwrap_or(0)),
            }),
            UnixFsType::Directory | UnixFsType::HamtShard => {
                let entries_map = self.read_all_dir_entries(cid)?;
                let entry_count = U64::new(entries_map.len() as u64);

                let Some((manifest_cid, _)) = entries_map.get(".bundle.yaml") else {
                    return Ok(Node::Directory {
                        entries: entry_count,
                        invalid_manifest: false,
                    });
                };

                // Invalid manifests and references leave a browsable directory.
                let bundle_result: Result<Node, StoreError> = (|| {
                    let manifest_bytes =
                        self.read_small_file_bytes(manifest_cid, MAX_MANIFEST_BYTES)?;
                    let manifest = parse_bundle_manifest(&manifest_bytes)?;

                    // Resolve entry, type, and optional preview as existing in-bundle Files.
                    let entry_path = ipab_protocol::Path::parse(&format!("/{}", manifest.entry))?;
                    let entry_cid = self.resolve_target(cid, &entry_path)?;
                    if !self.is_unixfs_file(&entry_cid)? {
                        return Err(StoreError::wrong_kind("bundle entry is not a file"));
                    }

                    let type_path = ipab_protocol::Path::parse(&format!("/{}", manifest.r#type))?;
                    let type_cid = self.resolve_target(cid, &type_path)?;
                    if !self.is_unixfs_file(&type_cid)? {
                        return Err(StoreError::wrong_kind("bundle type is not a file"));
                    }
                    let type_bytes = self.read_small_file_bytes(&type_cid, MAX_BLOCK_BYTES)?;
                    let encoded_type = parse_and_encode_bundle_type(&type_bytes)?;

                    if let Some(ref preview_rel) = manifest.preview {
                        let preview_path = ipab_protocol::Path::parse(&format!("/{preview_rel}"))?;
                        let preview_cid = self.resolve_target(cid, &preview_path)?;
                        if !self.is_unixfs_file(&preview_cid)? {
                            return Err(StoreError::wrong_kind("bundle preview is not a file"));
                        }
                    }

                    Ok(Node::Bundle {
                        entries: entry_count,
                        tid: encoded_type.tid,
                        manifest_cid: manifest_cid.clone(),
                        manifest,
                    })
                })();

                match bundle_result {
                    Ok(bundle_node) => Ok(bundle_node),
                    Err(e)
                        if matches!(
                            e.code(),
                            ErrorCode::StorageFailure
                                | ErrorCode::StorageFull
                                | ErrorCode::ContentIncomplete
                                | ErrorCode::ContentDigestMismatch
                        ) =>
                    {
                        Err(e)
                    }
                    Err(_) => Ok(Node::Directory {
                        entries: entry_count,
                        invalid_manifest: true,
                    }),
                }
            }
            _ => Err(StoreError::invalid_graph("unsupported UnixFS node type")),
        }
    }

    fn stream_file_range<W: Write>(
        &self,
        cid: &Cid,
        node_offset: u64,
        req_start: u64,
        req_end: u64,
        writer: &mut W,
    ) -> Result<(), StoreError> {
        if req_start >= req_end {
            return Ok(());
        }
        let guard = self.budget.acquire(MAX_BLOCK_BYTES);
        let Some(bytes) = self.read_verified_block(cid)? else {
            return Err(StoreError::with_detail(
                ErrorCode::ContentIncomplete,
                "missing file block during download",
                Detail::Missing {
                    cids: vec![cid.clone()],
                },
            ));
        };
        if cid.codec() == CODEC_RAW {
            let node_end = node_offset
                .checked_add(bytes.len() as u64)
                .ok_or_else(|| StoreError::invalid_graph("file offset overflow"))?;
            let slice_start = req_start.max(node_offset);
            let slice_end = req_end.min(node_end);
            if slice_start < slice_end {
                let lo = (slice_start - node_offset) as usize;
                let hi = (slice_end - node_offset) as usize;
                writer.write_all(&bytes[lo..hi])?;
            }
            return Ok(());
        }

        let pb = decode_pb_node_strict(&bytes)?;
        let raw_data = pb
            .data
            .as_deref()
            .ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data"))?;
        let unixfs = decode_unixfs_data_strict(raw_data)?;
        if unixfs.data_type != UnixFsType::File {
            return Err(StoreError::invalid_graph("expected UnixFS File node"));
        }

        // Do not hold a parent reservation while waiting on a child.
        drop(bytes);
        drop(guard);
        let mut child_offset = node_offset;
        for (link, &bs) in pb.links.iter().zip(unixfs.blocksizes.iter()) {
            let child_end = child_offset
                .checked_add(bs)
                .ok_or_else(|| StoreError::invalid_graph("file offset overflow"))?;
            if child_end > req_start && child_offset < req_end {
                let child_cid = cid_from_bytes(&link.hash)?;
                self.stream_file_range(&child_cid, child_offset, req_start, req_end, writer)?;
            }
            child_offset = child_end;
            if child_offset >= req_end {
                break;
            }
        }
        Ok(())
    }

    fn rebuild_overlay_dir(
        &self,
        existing_cid: Option<&Cid>,
        overlay: OverlayNode,
        install: &mut impl FnMut(Cid, &[u8]) -> Result<(), StoreError>,
    ) -> Result<(Cid, u64), StoreError> {
        match overlay {
            OverlayNode::Bind(cid, tsize) => Ok((cid, tsize)),
            OverlayNode::Remove => {
                unreachable!("Remove is handled in parent Dir")
            }
            OverlayNode::Dir(children_overlay) => {
                let mut entries: BTreeMap<String, (Cid, u64)> = match existing_cid {
                    Some(dir_cid) => self.read_all_dir_entries(dir_cid)?,
                    None => BTreeMap::new(),
                };

                for (name, child_node) in children_overlay {
                    match child_node {
                        OverlayNode::Remove => {
                            entries.remove(&name);
                        }
                        OverlayNode::Bind(cid, tsize) => {
                            entries.insert(name, (cid, tsize));
                        }
                        OverlayNode::Dir(_) => {
                            let prev_child_cid = entries.get(&name).map(|(c, _)| c.clone());
                            let (new_child_cid, new_child_tsize) = self.rebuild_overlay_dir(
                                prev_child_cid.as_ref(),
                                child_node,
                                install,
                            )?;
                            entries.insert(name, (new_child_cid, new_child_tsize));
                        }
                    }
                }

                let dir_inputs: Vec<DirEntryInput> = entries
                    .into_iter()
                    .map(|(name, (cid, tsize))| DirEntryInput { name, cid, tsize })
                    .collect();
                let encoded = encode_directory(&dir_inputs)?;
                for (cid, bytes) in encoded.blocks {
                    if Some(&cid) != existing_cid {
                        install(cid, &bytes)?;
                    }
                }
                Ok((encoded.root_cid, encoded.tsize))
            }
        }
    }

    fn is_deadline_expired(
        &self,
        sample: Option<roots::Sample>,
        key: &str,
        expires_utc_ms: i64,
    ) -> bool {
        let Some(sample) = sample.filter(|s| s.utc >= expires_utc_ms) else {
            return false;
        };
        let mono_map = self
            .mono_deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(&mono_deadline) = mono_map.get(key) {
            sample.mono >= mono_deadline
        } else {
            true
        }
    }

    fn mark_closure(
        conn: &Connection,
        roots: &[Cid],
        marked: &mut HashSet<String>,
    ) -> Result<(), StoreError> {
        let mut queue: VecDeque<String> = VecDeque::new();
        for root in roots {
            let s = root.as_str().to_string();
            if marked.insert(s.clone()) {
                queue.push_back(s);
            }
        }
        let mut stmt = conn
            .prepare_cached("SELECT child_cid FROM block_links WHERE parent_cid = ?1")
            .map_err(map_sqlite_err)?;

        while let Some(cur) = queue.pop_front() {
            let children: Vec<String> = stmt
                .query_map(params![cur], |r| r.get(0))
                .map_err(map_sqlite_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_sqlite_err)?;
            for child in children {
                if marked.insert(child.clone()) {
                    queue.push_back(child);
                }
            }
        }
        Ok(())
    }

    fn reclaim(&self, cid: &str, ver: i64) -> Result<(), StoreError> {
        let cid =
            Cid::parse(cid).map_err(|_| StoreError::storage_failure("invalid pending CID"))?;
        let path = block_file_path(&self.blocks_dir, &cid, ver as u64);
        match fs::remove_file(&path) {
            Ok(()) => {
                #[cfg(not(windows))]
                sync_dir(path.parent().unwrap())?;
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        }
    }

    fn recover_pending(&self, conn: &Connection) -> Result<(), StoreError> {
        let pending: Vec<(i64, String)> = {
            let mut stmt = conn
                .prepare("SELECT storage_version,cid,EXISTS(
                     SELECT 1 FROM blocks WHERE blocks.storage_version=pending_unlinks.storage_version
                 ) FROM pending_unlinks")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, bool>(2)?)))
                .map_err(map_sqlite_err)?;
            let mut pending = Vec::new();
            for row in rows {
                let (version, cid, conflict) = row.map_err(map_sqlite_err)?;
                if conflict {
                    return Err(StoreError::storage_failure(
                        "pending unlink conflicts with a live block version",
                    ));
                }
                pending.push((version, cid));
            }
            pending
        };
        for (ver, cid_str) in &pending {
            self.reclaim(cid_str, *ver)?;
        }
        if !pending.is_empty() {
            conn.execute("DELETE FROM pending_unlinks", [])
                .map_err(map_sqlite_err)?;
        }

        Ok(())
    }

    fn run_recovery(&self, trusted_clock: bool) -> Result<(), StoreError> {
        {
            let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute("UPDATE upload_staging SET mono = 0", [])
                .map_err(map_sqlite_err)?;
        }
        self.stage_cids(StageSource::Recovery, &[])?;
        for entry in fs::read_dir(&self.tmp_dir)? {
            fs::remove_file(entry?.path())?;
        }
        if trusted_clock {
            let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            self.recover_pending(&conn)?;
        }
        Ok(())
    }
}

impl ContentStore {
    /// Open or initialize the content store at `config.state_dir`, running crash recovery.
    pub fn open(config: StoreConfig) -> Result<Self, StoreError> {
        Self::open_inner(config, false)
    }

    /// Open with an independently verified wall clock after calibrating it.
    ///
    /// Use this recovery entry point only when the caller has verified the configured wall
    /// clock against a trusted source and has exclusive ownership of the store. A normal
    /// restart cannot distinguish an uncorrected forward jump from elapsed downtime. This
    /// entry point only overrides the persisted forward-jump ceiling; the trusted lower
    /// bound, lease grants and normal startup validation still apply.
    pub fn open_with_verified_wall_clock(config: StoreConfig) -> Result<Self, StoreError> {
        Self::open_inner(config, true)
    }

    fn open_inner(config: StoreConfig, verified_wall: bool) -> Result<Self, StoreError> {
        if config
            .block_budget
            .as_ref()
            .is_some_and(|budget| budget.limit() < MAX_BLOCK_BYTES)
        {
            return Err(StoreError::invalid_request(
                "block budget cannot hold a 2 MiB block",
            ));
        }
        let blocks_dir = config.state_dir.join("blocks");
        let tmp_dir = config.state_dir.join("tmp");
        let clock = config
            .clock
            .clone()
            .unwrap_or_else(|| Arc::new(SystemClock));
        let opened = schema::open(&config.state_dir, clock.now_utc_millis())?;
        let budget = config
            .block_budget
            .clone()
            .unwrap_or_else(|| BlockBudget::new(DEFAULT_BLOCK_BUDGET_BYTES));
        let events = config
            .event_publisher
            .clone()
            .unwrap_or_else(|| Arc::new(LocalEventPublisher::default()));

        let inner = Arc::new(StoreInner {
            config,
            blocks_dir,
            tmp_dir,
            clock,
            budget,
            events,
            db: Mutex::new(opened.conn),
            root_queues: queue::RootQueues::default(),
            build_slots: Mutex::new(4),
            build_ready: Condvar::new(),
            #[cfg(feature = "fault-injection")]
            before_commit_lock: std::sync::OnceLock::new(),
            #[cfg(feature = "fault-injection")]
            commit_hook: std::sync::OnceLock::new(),
            #[cfg(feature = "fault-injection")]
            io_hook: std::sync::OnceLock::new(),
            gc_lock: Mutex::new(()),
            gc_generation: AtomicU64::new(opened.generation),
            next_storage_version: AtomicU64::new(opened.version),
            next_pin_id: AtomicU64::new(1),
            fault_point: Mutex::new(FaultPoint::None),
            active_pins: Mutex::new(HashMap::new()),
            mono_deadlines: Mutex::new(HashMap::new()),
            lease_clock: Mutex::new(roots::LeaseClock::new(opened.high, opened.forward_ceiling)),
            gc_active: AtomicBool::new(false),
            barrier_queue: Mutex::new(Vec::new()),
        });

        let trusted_clock = inner.open_roots(opened.fresh, verified_wall)?;
        if !opened.fresh {
            inner.run_recovery(trusted_clock)?;
        }

        Ok(Self { inner })
    }

    /// Return the current durable HEAD CID and authoritative cursor.
    pub fn head(&self) -> Result<Head, StoreError> {
        let conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
        let head_cid = StoreInner::read_head(&conn)?;
        let cursor = self.inner.events.current_cursor();
        Ok(Head { head_cid, cursor })
    }

    /// Return the current durable HEAD CID.
    pub fn head_cid(&self) -> Result<Cid, StoreError> {
        self.inner.head_cid()
    }

    /// `content.inspect` (§4.2).
    pub fn inspect(&self, req: &ContentInspectRequest) -> Result<Inspection, StoreError> {
        self.inspect_target(&legacy_target(&req.target))
            .map_err(legacy_error)
    }

    /// `content.list` (§4.2).
    pub fn list(&self, req: &ContentListRequest) -> Result<Page, StoreError> {
        self.list_target(&legacy_target(&req.target), req.after.as_deref(), req.limit)
            .map_err(legacy_error)
    }

    pub fn list_target(
        &self,
        target: &RootTarget,
        after: Option<&str>,
        limit: UInt,
    ) -> Result<Page, RootOpError> {
        if !(1..=ipab_protocol::MAX_LIST_LIMIT).contains(&limit.get()) {
            return Err(
                StoreError::invalid_request("content.list limit must be in 1..=1024").into(),
            );
        }
        if let Some(after) = after {
            ipab_protocol::validate_path_segment(after).map_err(StoreError::from)?;
        }
        let Captured {
            root_cid,
            cid,
            _pin,
            ..
        } = self.capture(target)?;
        let all_entries = self.inner.read_all_dir_entries(&cid)?;

        let limit = limit.get() as usize;
        let mut selected: Vec<(String, Cid)> = Vec::with_capacity(limit + 1);
        for (name, (child_cid, _)) in all_entries {
            if let Some(after) = after {
                if name.as_bytes() <= after.as_bytes() {
                    continue;
                }
            }
            selected.push((name, child_cid));
            if selected.len() > limit {
                break;
            }
        }

        let has_more = selected.len() > limit;
        if has_more {
            selected.truncate(limit);
        }

        let mut entries = Vec::with_capacity(selected.len());
        for (name, child_cid) in selected {
            let kind = self
                .inner
                .inspect_node(&child_cid)
                .map_err(|e| {
                    if e.code() == ErrorCode::ContentNotFound {
                        missing_link(&child_cid)
                    } else {
                        e
                    }
                })?
                .kind();
            entries.push(Entry {
                name,
                cid: child_cid,
                kind,
            });
        }

        let next = if has_more {
            entries.last().map(|e| e.name.clone())
        } else {
            None
        };

        Ok(Page {
            root_cid,
            cid,
            entries,
            next,
        })
    }

    /// `content.probe` (§4.2, §4.3, §4.5).
    pub fn probe(&self, req: &ContentProbeRequest) -> Result<Availability, StoreError> {
        validate_probe_request(req)?;
        let mut states = Vec::with_capacity(req.cids.len());
        let mut to_stage: Vec<(Cid, bool)> = Vec::new();
        let mut cache: HashMap<Cid, Presence> = HashMap::new();
        let mut pins = Vec::new();

        for cid in &req.cids {
            if let Some(&cached) = cache.get(cid) {
                states.push(cached);
                continue;
            }

            pins.push(self.inner.pin_cid(cid));
            let presence = match self.inner.read_verified_block(cid) {
                Ok(None) => Presence::Missing,
                Err(_) => Presence::Missing,
                Ok(Some(_)) => match validate_graph(cid, |c| self.inner.read_verified_block(c)) {
                    Ok(_) => {
                        to_stage.push((cid.clone(), true));
                        Presence::Complete
                    }
                    Err(e) if e.code() == ErrorCode::ContentIncomplete => {
                        to_stage.push((cid.clone(), false));
                        Presence::Partial
                    }
                    Err(_) => Presence::Missing,
                },
            };
            cache.insert(cid.clone(), presence);
            states.push(presence);
        }

        let protected_until = if to_stage.is_empty() {
            format_utc_millis(
                self.inner
                    .clock
                    .now_utc_millis()
                    .saturating_add(self.inner.config.staging_ttl.as_millis() as i64),
            )
        } else {
            self.inner.stage_cids(StageSource::Probe, &to_stage)?
        };

        Ok(Availability {
            states,
            protected_until,
        })
    }

    /// `content.commit` (§4.2, §4.4).
    pub fn commit(&self, req: &ContentCommitRequest) -> Result<CommitOutcome, StoreError> {
        req.validate().map_err(StoreError::from)?;
        let out = self
            .commit_validated(
                RootCommit {
                    root_id: "main",
                    expected_head: req.expected_head.as_ref(),
                    changes: &req.changes,
                },
                true,
            )
            .map_err(legacy_error)?;
        Ok(CommitOutcome {
            changed: out.head_cid != out.previous_head,
            previous_head: out.previous_head,
            head_cid: out.head_cid,
            cursor: out.cursor,
        })
    }

    /// Validate and serialize a commit with the other writers to this root.
    pub fn commit_root(&self, req: RootCommit<'_>) -> Result<RootCommitOutcome, RootOpError> {
        roots::check_id(req.root_id)?;
        if !(1..=ipab_protocol::MAX_COMMIT_CHANGES).contains(&req.changes.len()) {
            return Err(StoreError::invalid_request(
                "content.commit changes must contain 1..=1024 items",
            )
            .into());
        }
        ContentCommitRequest::validate_changes(req.changes).map_err(StoreError::from)?;
        if let Some(cid) = req.expected_head {
            check_content_cid(cid)?;
        }
        for change in req.changes {
            let expect = match change {
                Change::Bind { cid, expect, .. } => {
                    check_content_cid(cid)?;
                    expect
                }
                Change::Remove { expect, .. } => expect,
            };
            if let Condition::Equal { cid } = expect {
                check_content_cid(cid)?;
            }
        }
        self.commit_validated(req, false)
    }

    fn enter_root_write<'a>(&'a self, root_id: &'a str) -> Result<queue::Ticket<'a>, RootOpError> {
        let ticket = self.inner.root_queues.enqueue(root_id)?;
        #[cfg(feature = "fault-injection")]
        self.commit_checkpoint(root_id, CommitCheckpoint::Queued);
        ticket.wait();
        Ok(ticket)
    }

    fn commit_validated(
        &self,
        req: RootCommit<'_>,
        legacy_missing: bool,
    ) -> Result<RootCommitOutcome, RootOpError> {
        #[cfg(feature = "fault-injection")]
        if let Some(hook) = self.inner.before_commit_lock.get() {
            hook();
        }

        let _ticket = self.enter_root_write(req.root_id)?;
        let build_slot = {
            let slots = self
                .inner
                .build_slots
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut slots = self
                .inner
                .build_ready
                .wait_while(slots, |slots| *slots == 0)
                .unwrap_or_else(|e| e.into_inner());
            *slots -= 1;
            BuildSlot(&self.inner)
        };
        let (head_cid, _head_pin) = self.pin_root(req.root_id)?;

        // 1. Check expectedHead BEFORE path conditions (C-6).
        if let Some(expected) = req.expected_head {
            if expected != &head_cid {
                return Err(head_conflict(&head_cid).into());
            }
        }

        // 2. Pin and validate all Bind candidate closures.
        let mut candidate_pins = Vec::new();
        let mut candidate_tsizes: HashMap<Cid, u64> = HashMap::new();
        for change in req.changes {
            if let Change::Bind { cid, .. } = change {
                if !candidate_tsizes.contains_key(cid) {
                    candidate_pins.push(self.inner.pin_existing(cid).map_err(|e| {
                        if legacy_missing && e.code() == ErrorCode::ContentNotFound {
                            missing_link(cid)
                        } else {
                            e
                        }
                    })?);
                    let summary = validate_graph(cid, |c| {
                        let _budget = self.inner.budget.acquire(MAX_BLOCK_BYTES);
                        let bytes = self.inner.read_verified_block(c)?;
                        if !legacy_missing && c == cid && bytes.is_none() {
                            return Err(StoreError::not_found(format!(
                                "missing starting block {cid}"
                            )));
                        }
                        Ok(bytes)
                    })?;
                    candidate_tsizes.insert(cid.clone(), summary.tsize);
                }
            }
        }

        // 3. Check ancestor kinds and ordered `expect` conditions against captured HEAD snapshot.
        let mut effective = Vec::new();
        for (idx, change) in req.changes.iter().enumerate() {
            let (change_path, expect) = match change {
                Change::Bind { path, expect, .. } => (path, expect),
                Change::Remove { path, expect } => (path, expect),
            };
            let segments = change_path.segments();
            let mut cur = head_cid.clone();
            let mut actual: Option<Cid> = None;

            for (s_idx, seg) in segments.iter().enumerate() {
                let is_last = s_idx + 1 == segments.len();
                match self.inner.lookup_dir_entry(&cur, seg) {
                    Ok(Some((child, _))) => {
                        if is_last {
                            actual = Some(child);
                        } else {
                            // Verify intermediate ancestor is a directory.
                            let Some(b) = self.inner.read_verified_block(&child)? else {
                                return Err(StoreError::with_detail(
                                    ErrorCode::ContentIncomplete,
                                    "missing ancestor block",
                                    Detail::Missing { cids: vec![child] },
                                )
                                .into());
                            };
                            if child.codec() != CODEC_DAG_PB {
                                return Err(StoreError::wrong_kind(
                                    "ancestor path segment is not a directory",
                                )
                                .into());
                            }
                            let pb = decode_pb_node_strict(&b)?;
                            let ufs = decode_unixfs_data_strict(pb.data.as_deref().unwrap_or(&[]))?;
                            if !matches!(
                                ufs.data_type,
                                UnixFsType::Directory | UnixFsType::HamtShard
                            ) {
                                return Err(StoreError::wrong_kind(
                                    "ancestor path segment is not a directory",
                                )
                                .into());
                            }
                            cur = child;
                        }
                    }
                    Ok(None) => {
                        actual = None;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }

            let ok = match expect {
                Condition::Any => true,
                Condition::Absent => actual.is_none(),
                Condition::Equal { cid } => actual.as_ref() == Some(cid),
            };
            if !ok {
                return Err(StoreError::with_detail(
                    ErrorCode::ContentPathConflict,
                    format!("path condition failed at change index {idx}"),
                    Detail::Path {
                        index: (idx as u32).into(),
                        actual,
                    },
                )
                .into());
            }
            if match change {
                Change::Bind { cid, .. } => actual.as_ref() != Some(cid),
                Change::Remove { .. } => actual.is_some(),
            } {
                effective.push(change);
            }
        }

        // 4. Build overlay tree and compute new directory blocks bottom-up.
        let mut root_overlay = OverlayNode::Dir(BTreeMap::new());
        for change in effective {
            let segments = match change {
                Change::Bind { path, .. } | Change::Remove { path, .. } => path.segments(),
            };
            let mut cur_map = match &mut root_overlay {
                OverlayNode::Dir(m) => m,
                _ => unreachable!(),
            };
            for &seg in &segments[..segments.len() - 1] {
                let entry = cur_map
                    .entry(seg.to_string())
                    .or_insert_with(|| OverlayNode::Dir(BTreeMap::new()));
                cur_map = match entry {
                    OverlayNode::Dir(m) => m,
                    _ => unreachable!("overlap prevented by request validation"),
                };
            }
            let leaf_name = segments[segments.len() - 1].to_string();
            match change {
                Change::Bind { cid, .. } => {
                    let tsize = *candidate_tsizes.get(cid).unwrap();
                    cur_map.insert(leaf_name, OverlayNode::Bind(cid.clone(), tsize));
                }
                Change::Remove { .. } => {
                    cur_map.insert(leaf_name, OverlayNode::Remove);
                }
            }
        }

        let new_head = if matches!(&root_overlay, OverlayNode::Dir(m) if m.is_empty()) {
            head_cid.clone()
        } else {
            #[cfg(feature = "fault-injection")]
            let mut first = true;
            let (new_head, _) = self.inner.rebuild_overlay_dir(
                Some(&head_cid),
                root_overlay,
                &mut |cid, bytes| {
                    #[cfg(feature = "fault-injection")]
                    if std::mem::take(&mut first) {
                        self.commit_checkpoint(req.root_id, CommitCheckpoint::Building);
                    }
                    candidate_pins.push(self.inner.pin_cid(&cid));
                    self.inner.put_verified_block(&cid, bytes)
                },
            )?;
            validate_graph(&new_head, |c| {
                let _budget = self.inner.budget.acquire(MAX_BLOCK_BYTES);
                self.inner.read_verified_block(c)
            })?;
            new_head
        };
        drop(build_slot);
        let changed = new_head != head_cid;
        #[cfg(feature = "fault-injection")]
        self.commit_checkpoint(
            req.root_id,
            CommitCheckpoint::AfterBlockInstallBeforeHeadSwitch,
        );
        if changed && self.inner.fault() == FaultPoint::AfterBlockInstallBeforeHeadSwitch {
            return Err(StoreError::storage_failure(
                "simulated crash after block install before HEAD switch",
            )
            .into());
        }

        let cursor = self.publish_root(req.root_id, &head_cid, &new_head)?;

        #[cfg(feature = "fault-injection")]
        if changed {
            self.commit_checkpoint(req.root_id, CommitCheckpoint::AfterHeadSwitchBeforeResponse);
        }
        if changed && self.inner.fault() == FaultPoint::AfterHeadSwitchBeforeResponse {
            return Err(StoreError::storage_failure(
                "simulated crash after HEAD switch before response",
            )
            .into());
        }

        Ok(RootCommitOutcome {
            root_id: req.root_id.to_owned(),
            previous_head: head_cid,
            head_cid: new_head,
            cursor,
        })
    }

    fn upload(
        &self,
        ingest: impl FnOnce(u64) -> Result<Cid, StoreError>,
    ) -> Result<Receipt, StoreError> {
        let id = self.inner.next_pin_id.fetch_add(1, Ordering::SeqCst);
        let cid = match ingest(id) {
            Ok(cid) => cid,
            Err(err) => {
                self.inner.stage_cids(StageSource::Upload(id), &[])?;
                return Err(err);
            }
        };
        let protected_until = self
            .inner
            .stage_cids(StageSource::Upload(id), &[(cid.clone(), true)])?;
        Ok(Receipt {
            cid,
            protected_until,
        })
    }

    /// `POST /v1/content/file` streaming upload (§4.3).
    pub fn upload_file<R: Read>(&self, mut reader: R) -> Result<Receipt, StoreError> {
        self.upload(|id| {
            // Keep one unfinished group per height; flush singleton tails only at EOF.
            let mut levels: Vec<Vec<FileChildMeta>> = vec![Vec::new()];
            let parent = |group: &[FileChildMeta]| -> Result<FileChildMeta, StoreError> {
                let (cid, bytes, meta) = build_file_parent_node(group)?;
                self.inner.install_block(&cid, &bytes, Some(id))?;
                Ok(meta)
            };
            loop {
                let _budget_guard = self.inner.budget.acquire(CHUNK_SIZE);
                let chunk = read_exact_chunk(&mut reader)?;
                if chunk.is_empty() {
                    break;
                }
                let len = chunk.len() as u64;
                let cid = compute_cid(CODEC_RAW, &chunk);
                self.inner.install_block(&cid, &chunk, Some(id))?;
                drop(chunk);
                levels[0].push(FileChildMeta {
                    cid,
                    logical_size: len,
                    tsize: len,
                });
                let mut i = 0;
                while levels[i].len() == MAX_CHILDREN_PER_NODE {
                    let meta = parent(&levels[i])?;
                    levels[i].clear();
                    i += 1;
                    if i == levels.len() {
                        levels.push(Vec::new());
                    }
                    levels[i].push(meta);
                }
            }
            let _guard = self.inner.budget.acquire(CHUNK_SIZE);
            for i in 0..levels.len() - 1 {
                if !levels[i].is_empty() {
                    let meta = parent(&levels[i])?;
                    levels[i + 1].push(meta);
                }
            }
            let top = levels.last().unwrap();
            if levels.len() > 1 && top.len() == 1 {
                return Ok(top[0].cid.clone());
            }
            Ok(parent(top)?.cid)
        })
    }

    /// `GET /v1/content/file` download into memory (§4.3).
    pub fn download_file(
        &self,
        target: &Target,
        range: Option<&ByteRange>,
    ) -> Result<FileDownload, StoreError> {
        let mut buf = Vec::new();
        let meta = self.download_file_to_writer(target, range, &mut buf)?;
        Ok(FileDownload { meta, data: buf })
    }

    /// `GET /v1/content/file` streaming download to `writer` (§4.3).
    pub fn download_file_to_writer<W: Write>(
        &self,
        target: &Target,
        range: Option<&ByteRange>,
        writer: W,
    ) -> Result<FileDownloadMeta, StoreError> {
        self.download_target_to_writer(&legacy_target(target), range, writer)
            .map_err(legacy_error)
    }

    pub fn download_target_to_writer<W: Write>(
        &self,
        target: &RootTarget,
        range: Option<&ByteRange>,
        writer: W,
    ) -> Result<FileDownloadMeta, RootOpError> {
        Ok(self.capture(target)?.download_to_writer(range, writer)?)
    }

    fn download_captured<W: Write>(
        &self,
        captured: Captured,
        range: Option<&ByteRange>,
        mut writer: W,
    ) -> Result<FileDownloadMeta, StoreError> {
        let Captured {
            root_cid,
            cid: node_cid,
            _pin,
            ..
        } = captured;
        let Some(root_bytes) = self.inner.read_verified_block(&node_cid)? else {
            return Err(StoreError::not_found(format!("block {node_cid} not found")));
        };

        let total_length = if node_cid.codec() == CODEC_RAW {
            root_bytes.len() as u64
        } else {
            let pb = decode_pb_node_strict(&root_bytes)?;
            let raw_data = pb
                .data
                .as_deref()
                .ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data"))?;
            let unixfs = decode_unixfs_data_strict(raw_data)?;
            if unixfs.data_type != UnixFsType::File {
                return Err(StoreError::wrong_kind(
                    "target is a directory, not a file or raw block",
                ));
            }
            unixfs.filesize.unwrap_or(0)
        };

        let resolution = resolve_range(range, total_length);
        let (req_start, req_end) = match resolution {
            RangeResolution::Full { length } => (0, length),
            RangeResolution::Partial { start, end, .. } => (start, end.saturating_add(1)),
            RangeResolution::Unsatisfied { total_length } => {
                return Err(StoreError::unsatisfied_range(format!(
                    "range not satisfiable for total length {total_length}"
                )));
            }
        };

        self.inner
            .stream_file_range(&node_cid, 0, req_start, req_end, &mut writer)?;

        Ok(FileDownloadMeta {
            root_cid,
            etag: format!("\"{node_cid}\""),
            node_cid,
            resolution,
        })
    }

    /// `POST /v1/content/car` streaming CARv1 union-closure upload (§4.3).
    pub fn upload_car<R: Read>(&self, mut reader: R) -> Result<Receipt, StoreError> {
        #[cfg(feature = "fault-injection")]
        self.inner.io_checkpoint(StoreIoCheckpoint::CarImport);
        let header = read_car_v1_header(&mut reader)?;
        let root_cid = header.roots[0].clone();
        let mut root_pin = None;
        self.upload(|id| {
            loop {
                let _guard = self.inner.budget.acquire(MAX_BLOCK_BYTES);
                let Some(block) = read_car_v1_next_block(&mut reader)? else {
                    break;
                };
                self.inner
                    .install_block(&block.cid, &block.data, Some(id))?;
            }
            root_pin = Some(self.pin_closure(&root_cid)?);
            Ok(root_cid)
        })
    }

    /// `GET /v1/content/car` export into memory (§4.3).
    pub fn export_car(&self, target: &Target) -> Result<CarDownload, StoreError> {
        let mut bytes = Vec::new();
        let resolved = self.export_car_to_writer(target, &mut bytes)?;
        Ok(CarDownload {
            root_cid: resolved.root_cid,
            node_cid: resolved.cid,
            bytes,
        })
    }

    /// `GET /v1/content/car` streaming export to `writer` (§4.3).
    pub fn export_car_to_writer<W: Write>(
        &self,
        target: &Target,
        writer: W,
    ) -> Result<Resolved, StoreError> {
        self.export_target_to_writer(&legacy_target(target), writer)
            .map_err(legacy_error)
    }

    pub fn export_target_to_writer<W: Write>(
        &self,
        target: &RootTarget,
        writer: W,
    ) -> Result<Resolved, RootOpError> {
        Ok(self.capture(target)?.export_to_writer(writer)?)
    }

    fn export_captured<W: Write>(
        &self,
        captured: Captured,
        mut writer: W,
    ) -> Result<Resolved, StoreError> {
        let Captured {
            root_cid,
            cid: node_cid,
            _pin,
            ..
        } = captured;
        // Write CARv1 header `{version: 1, roots: [node_cid]}`.
        #[cfg(feature = "fault-injection")]
        self.inner.io_checkpoint(StoreIoCheckpoint::CarExport);
        let header_bytes = encode_car_v1_header(&node_cid)?;
        let mut prefix = Vec::with_capacity(10);
        encode_varint(header_bytes.len() as u64, &mut prefix);
        writer.write_all(&prefix)?;
        writer.write_all(&header_bytes)?;

        // Root-first DFS in encoded link order, deduplicating distinct CIDs.
        let mut visited: HashSet<Cid> = HashSet::new();
        let mut stack: Vec<Cid> = vec![node_cid.clone()];

        while let Some(cid) = stack.pop() {
            if !visited.insert(cid.clone()) {
                continue;
            }
            let _budget_guard = self.inner.budget.acquire(MAX_BLOCK_BYTES);
            let Some(data) = self.inner.read_verified_block(&cid)? else {
                return Err(StoreError::with_detail(
                    ErrorCode::ContentIncomplete,
                    "missing block during CAR export",
                    Detail::Missing { cids: vec![cid] },
                ));
            };

            let cid_bytes = cid_to_bytes(&cid);
            let section_len = (cid_bytes.len() as u64)
                .checked_add(data.len() as u64)
                .ok_or_else(|| StoreError::too_large("CAR section length overflow"))?;
            prefix.clear();
            encode_varint(section_len, &mut prefix);
            writer.write_all(&prefix)?;
            writer.write_all(&cid_bytes)?;
            writer.write_all(&data)?;

            if cid.codec() == CODEC_DAG_PB {
                let pb = decode_pb_node_strict(&data)?;
                // Push in reverse so pop() visits children in forward encoded-link order.
                for link in pb.links.iter().rev() {
                    let child = cid_from_bytes(&link.hash)?;
                    if !visited.contains(&child) {
                        stack.push(child);
                    }
                }
            }
        }

        Ok(Resolved {
            root_cid,
            cid: node_cid,
        })
    }

    /// Store and stage a standalone raw block (<= 2 MiB, ABI §4.1).
    pub fn put_raw_block(&self, data: &[u8]) -> Result<Receipt, StoreError> {
        if data.len() > MAX_BLOCK_BYTES {
            return Err(StoreError::too_large(format!(
                "raw block size {} exceeds 2 MiB limit",
                data.len()
            )));
        }
        let _budget_guard = self.inner.budget.acquire(data.len());
        let cid = compute_cid(CODEC_RAW, data);
        self.upload(|id| {
            self.inner.install_block(&cid, data, Some(id))?;
            Ok(cid)
        })
    }

    /// Pin an active closure (e.g., running program or long-lived export/read) against GC (§4.5).
    pub fn pin_closure(&self, root: &Cid) -> Result<ProtectionHandle, StoreError> {
        let pin = self.inner.pin_cid(root);
        validate_graph(root, |cid| self.inner.read_verified_block(cid))?;
        Ok(pin)
    }

    /// Capture and pin a snapshot root (`None` captures current HEAD atomically against sweep).
    pub fn pin_snapshot(&self, root: Option<&Cid>) -> Result<(Cid, ProtectionHandle), StoreError> {
        let captured = self
            .capture(&legacy_target(&Target {
                root: root.cloned(),
                path: ipab_protocol::Path::parse("/")?,
            }))
            .map_err(legacy_error)?;
        Ok((captured.root_cid, captured._pin))
    }

    /// Run a generational write-barrier GC cycle (§4.5).
    pub fn run_gc(&self) -> Result<GcReport, StoreError> {
        self.run_gc_with_hooks(&NoopGcHooks)
    }

    /// Run a generational write-barrier GC cycle with deterministic test hooks (§4.5).
    pub fn run_gc_with_hooks(&self, hooks: &dyn GcHooks) -> Result<GcReport, StoreError> {
        let _gc_guard = self.inner.gc_lock.lock().unwrap_or_else(|e| e.into_inner());

        let gen = {
            let conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
            let gen = self
                .inner
                .gc_generation
                .load(Ordering::SeqCst)
                .checked_add(1)
                .filter(|&gen| gen < i64::MAX as u64)
                .ok_or_else(|| StoreError::storage_failure("GC generation exhausted"))?;
            schema::set_meta(&conn, "gc_generation", gen)?;
            self.inner.gc_generation.store(gen, Ordering::SeqCst);
            gen
        };

        self.inner
            .barrier_queue
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        self.inner.gc_active.store(true, Ordering::SeqCst);

        struct ActiveReset<'a>(&'a AtomicBool);
        impl Drop for ActiveReset<'_> {
            fn drop(&mut self) {
                self.0.store(false, Ordering::SeqCst);
            }
        }
        let _reset = ActiveReset(&self.inner.gc_active);

        // Snapshot initial root set.
        let mut closure_roots: Vec<Cid> = Vec::new();
        let mut single_blocks: Vec<Cid> = Vec::new();
        {
            let mut conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
            let sample = self.inner.check_gc_clock(&mut conn)?;
            closure_roots.extend(roots::mounted_heads(&conn)?);
            if let Some(sample) = sample {
                self.inner.recover_pending(&conn)?;
                conn.execute(
                    "DELETE FROM upload_staging WHERE utc <= ?1 AND mono <= ?2",
                    params![sample.utc, sample.mono],
                )
                .map_err(map_sqlite_err)?;
            }

            // Active pins
            {
                let pins = self
                    .inner
                    .active_pins
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                for c in pins.values() {
                    closure_roots.push(c.clone());
                }
            }

            // Unexpired old HEADs
            {
                let mut stmt = conn
                    .prepare("SELECT cid, expires_utc_ms FROM old_heads")
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                    .map_err(map_sqlite_err)?;
                for row in rows {
                    let (cid_s, exp) = row.map_err(map_sqlite_err)?;
                    let key = format!("h:{cid_s}");
                    if !self.inner.is_deadline_expired(sample, &key, exp) {
                        closure_roots.push(Cid::parse(&cid_s).map_err(|_| {
                            StoreError::storage_failure("invalid protected old head")
                        })?);
                    }
                }
            }

            // Unexpired staged roots / blocks
            {
                let mut stmt = conn
                    .prepare("SELECT cid, is_closure, expires_utc_ms FROM staged")
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, i64>(1)?,
                            r.get::<_, i64>(2)?,
                        ))
                    })
                    .map_err(map_sqlite_err)?;
                for row in rows {
                    let (cid_s, is_closure, exp) = row.map_err(map_sqlite_err)?;
                    let key = format!("s:{cid_s}");
                    if !self.inner.is_deadline_expired(sample, &key, exp) {
                        if let Ok(c) = Cid::parse(&cid_s) {
                            if is_closure != 0 {
                                closure_roots.push(c);
                            } else {
                                single_blocks.push(c);
                            }
                        }
                    }
                }
            }
        }

        hooks.on_mark_started(gen);

        let mut marked: HashSet<String> = HashSet::new();
        let single_blocks: HashSet<_> = single_blocks.into_iter().map(|c| c.to_string()).collect();
        {
            let conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
            StoreInner::mark_closure(&conn, &closure_roots, &mut marked)?;
        }
        #[cfg(feature = "fault-injection")]
        hooks.on_initial_mark(gen, &marked);

        let batch_size = self.inner.config.sweep_batch_size.max(1);
        let mut batch_index = 0usize;
        let mut swept_blocks = 0usize;
        let mut reclaimed_bytes = 0u64;
        let mut skipped_new_blocks = 0usize;

        loop {
            hooks.on_before_sweep_batch(gen, batch_index);
            batch_index += 1;

            // Drain write barrier queue and mark transitive closures before each sweep batch.
            loop {
                let drained: Vec<Cid> = {
                    let mut q = self
                        .inner
                        .barrier_queue
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut *q)
                };
                if drained.is_empty() {
                    break;
                }
                let conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
                StoreInner::mark_closure(&conn, &drained, &mut marked)?;
                #[cfg(feature = "fault-injection")]
                {
                    drop(conn);
                    hooks.on_barrier_drained(gen, &drained, &marked);
                }
            }

            // Under DB lock, recheck barrier queue; if new protections arrived, loop & drain again.
            let batch_to_unlink: Vec<(String, i64, i64)> = {
                let mut conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
                let Some(sample) = self.inner.check_gc_clock(&mut conn)? else {
                    break;
                };
                let barrier_has_more = !self
                    .inner
                    .barrier_queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_empty();
                if barrier_has_more {
                    continue;
                }

                // Collect candidates with generation < gen and not in `marked`.
                let mut candidates: Vec<(String, i64, i64)> = Vec::new();
                let mut skipped_this_scan = 0usize;
                {
                    let mut stmt = conn
                        .prepare(
                            "SELECT cid, storage_version, size, generation FROM blocks
                                  WHERE cid NOT IN (SELECT cid FROM active_uploads)
                                  AND cid NOT IN (SELECT cid FROM upload_staging)",
                        )
                        .map_err(map_sqlite_err)?;
                    let rows = stmt
                        .query_map([], |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, i64>(1)?,
                                r.get::<_, i64>(2)?,
                                r.get::<_, i64>(3)?,
                            ))
                        })
                        .map_err(map_sqlite_err)?;
                    for row in rows {
                        let (cid_s, ver, size, blk_gen) = row.map_err(map_sqlite_err)?;
                        if (blk_gen as u64) >= gen {
                            skipped_this_scan += 1;
                            continue;
                        }
                        if !marked.contains(&cid_s)
                            && !single_blocks.contains(&cid_s)
                            && candidates.len() < batch_size
                        {
                            candidates.push((cid_s, ver, size));
                        }
                    }
                }
                skipped_new_blocks = skipped_new_blocks.max(skipped_this_scan);

                if candidates.is_empty() {
                    // Also clean up expired metadata rows.
                    let tx = conn.transaction().map_err(map_sqlite_err)?;
                    Self::cleanup_expired_metadata(&self.inner, &tx, sample)?;
                    tx.commit().map_err(map_sqlite_err)?;
                    break;
                }

                // Logical deletion + pending_unlinks committed together in one transaction.
                let tx = conn.transaction().map_err(map_sqlite_err)?;
                for (cid_s, ver, size) in &candidates {
                    tx.execute("DELETE FROM blocks WHERE cid = ?1", params![cid_s])
                        .map_err(map_sqlite_err)?;
                    tx.execute(
                        "DELETE FROM block_links WHERE parent_cid = ?1",
                        params![cid_s],
                    )
                    .map_err(map_sqlite_err)?;
                    tx.execute("DELETE FROM staged WHERE cid = ?1", params![cid_s])
                        .map_err(map_sqlite_err)?;
                    tx.execute("DELETE FROM old_heads WHERE cid = ?1", params![cid_s])
                        .map_err(map_sqlite_err)?;
                    tx.execute(
                        "INSERT OR REPLACE INTO pending_unlinks (storage_version, cid, size) VALUES (?1, ?2, ?3)",
                        params![ver, cid_s, size],
                    )
                    .map_err(map_sqlite_err)?;
                }
                tx.commit().map_err(map_sqlite_err)?;
                candidates
            };

            hooks.on_after_logical_delete(gen);

            if self.inner.fault() == FaultPoint::BetweenGcLogicalDeleteAndUnlink {
                return Err(StoreError::storage_failure(
                    "simulated crash between GC logical delete and physical unlink",
                ));
            }

            {
                let mut conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
                if self.inner.check_gc_clock(&mut conn)?.is_none() {
                    break;
                }
                // Physically unlink external CAS files by unique storage_version.
                for (cid_s, ver, size) in &batch_to_unlink {
                    self.inner.reclaim(cid_s, *ver)?;
                    swept_blocks += 1;
                    reclaimed_bytes = reclaimed_bytes.saturating_add((*size).max(0) as u64);
                }
                let tx = conn.transaction().map_err(map_sqlite_err)?;
                for (_, ver, _) in &batch_to_unlink {
                    tx.execute(
                        "DELETE FROM pending_unlinks WHERE storage_version = ?1",
                        params![ver],
                    )
                    .map_err(map_sqlite_err)?;
                }
                tx.commit().map_err(map_sqlite_err)?;
            }
        }

        Ok(GcReport {
            generation: gen,
            marked_blocks: marked.len(),
            swept_blocks,
            reclaimed_bytes,
            skipped_new_blocks,
        })
    }

    fn cleanup_expired_metadata(
        inner: &StoreInner,
        tx: &rusqlite::Transaction<'_>,
        sample: roots::Sample,
    ) -> Result<(), StoreError> {
        let mut expired_staged = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT cid, expires_utc_ms FROM staged")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (cid_s, exp) = row.map_err(map_sqlite_err)?;
                if inner.is_deadline_expired(Some(sample), &format!("s:{cid_s}"), exp) {
                    expired_staged.push(cid_s);
                }
            }
        }
        for cid_s in expired_staged {
            tx.execute("DELETE FROM staged WHERE cid = ?1", params![cid_s])
                .map_err(map_sqlite_err)?;
            inner
                .mono_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&format!("s:{cid_s}"));
        }

        let mut expired_heads = Vec::new();
        {
            let mut stmt = tx
                .prepare("SELECT cid, expires_utc_ms FROM old_heads")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (cid_s, exp) = row.map_err(map_sqlite_err)?;
                if inner.is_deadline_expired(Some(sample), &format!("h:{cid_s}"), exp) {
                    expired_heads.push(cid_s);
                }
            }
        }
        for cid_s in expired_heads {
            tx.execute("DELETE FROM old_heads WHERE cid = ?1", params![cid_s])
                .map_err(map_sqlite_err)?;
            inner
                .mono_deadlines
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&format!("h:{cid_s}"));
        }

        Ok(())
    }

    /// Return whether a verified block with `cid` currently exists in the store.
    pub fn has_block(&self, cid: &Cid) -> Result<bool, StoreError> {
        Ok(self.inner.read_verified_block(cid)?.is_some())
    }

    /// Read raw verified block bytes for `cid`, if present.
    pub fn block_bytes(&self, cid: &Cid) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.read_verified_block(cid)
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn set_before_commit_lock_hook(&self, hook: impl Fn() + Send + Sync + 'static) {
        assert!(self.inner.before_commit_lock.set(Box::new(hook)).is_ok());
    }

    #[cfg(feature = "fault-injection")]
    pub fn set_commit_hook(&self, hook: impl Fn(&str, CommitCheckpoint) + Send + Sync + 'static) {
        assert!(self.inner.commit_hook.set(Box::new(hook)).is_ok());
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn set_io_hook(&self, hook: impl Fn(StoreIoCheckpoint<'_>) + Send + Sync + 'static) {
        assert!(self.inner.io_hook.set(Box::new(hook)).is_ok());
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn is_pinned(&self, cid: &Cid) -> bool {
        self.inner
            .active_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .any(|pin| pin == cid)
    }

    #[cfg(feature = "fault-injection")]
    fn commit_checkpoint(&self, root_id: &str, phase: CommitCheckpoint) {
        if let Some(hook) = self.inner.commit_hook.get() {
            hook(root_id, phase);
        }
    }

    /// Configure a deterministic fault/crash injection point for recovery tests.
    pub fn set_fault_point(&self, fault: FaultPoint) {
        *self
            .inner
            .fault_point
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = fault;
    }

    /// Overwrite on-disk block bytes for `cid` with `corrupt_bytes` to test integrity verification (U-9).
    pub fn corrupt_block_on_disk(&self, cid: &Cid, corrupt_bytes: &[u8]) -> Result<(), StoreError> {
        let storage_version: Option<i64> = {
            let conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
            conn.query_row(
                "SELECT storage_version FROM blocks WHERE cid = ?1",
                params![cid.as_str()],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?
        };
        let Some(ver) = storage_version else {
            return Err(StoreError::not_found(format!("block {cid} not found")));
        };
        let path = block_file_path(&self.inner.blocks_dir, cid, ver as u64);
        fs::write(path, corrupt_bytes)?;
        Ok(())
    }

    /// Simulate an abandoned in-flight upload left on disk before crash recovery (G-5).
    pub fn record_abandoned_upload_for_recovery(
        &self,
        verified_blocks: &[(Cid, Vec<u8>)],
        partial_fragment: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        if let Some(frag) = partial_fragment {
            let partial_path = self.inner.tmp_dir.join("abandoned_partial.tmp");
            fs::write(partial_path, frag)?;
        }

        let id = self.inner.next_pin_id.fetch_add(1, Ordering::SeqCst);
        for (cid, bytes) in verified_blocks {
            self.inner.install_block(cid, bytes, Some(id))?;
        }
        Ok(())
    }
}
