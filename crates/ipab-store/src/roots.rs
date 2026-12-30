//! Durable root identities and lease operations. The DB mutex is the publication gate.
use ipab_protocol::v2::{self, RootError, MAX_ROOTS, ROOT_IMMUTABLE, ROOT_LIMIT, ROOT_NOT_FOUND};
use rusqlite::Transaction;

use super::*;
use crate::unixfs::validate::validate_directory;

const MAX_UTC: i64 = 253_402_300_799_999;
const MIN_TTL: u64 = 1000;
const MAX_TTL: u64 = 900_000;
const OLD_HEAD_MS: u64 = 900_000;

/// Transaction boundaries for process-exit tests.
#[cfg(feature = "fault-injection")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootCheckpoint {
    InitBeforeCommit,
    InitAfterCommit,
    MigrationBeforeCommit,
    MigrationAfterCommit,
    RemovalBeforeCommit,
    RemovalAfterCommit,
    StartupRootsValidated,
    CreateBlockValidated,
    RootExpiryBatch,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootRecord {
    pub root_id: String,
    pub head_cid: Cid,
    pub expires_at: Option<Time>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootSnapshot {
    pub root: RootRecord,
    pub cursor: Cursor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootList {
    pub roots: Vec<RootRecord>,
    pub cursor: Cursor,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RootOpError {
    #[error("{}", .0.code)]
    Root(RootError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

impl RootOpError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Root(e) => e.code,
            Self::Store(e) => e.code().as_str(),
        }
    }

    pub fn http_status(&self) -> u16 {
        match self {
            Self::Root(e) => e.status,
            Self::Store(e) => e.http_status(),
        }
    }

    pub fn detail(&self) -> Option<&Detail> {
        match self {
            Self::Root(_) => None,
            Self::Store(e) => e.detail(),
        }
    }
}

#[derive(Clone, Copy)]
struct Lease {
    utc: i64,
    ttl: u64,
}

struct Row {
    id: String,
    head: Cid,
    lease: Option<Lease>,
}

impl Row {
    fn record(self) -> RootRecord {
        RootRecord {
            root_id: self.id,
            head_cid: self.head,
            expires_at: self.lease.map(|lease| format_utc_millis(lease.utc)),
        }
    }
}

fn decode_row(
    row: &rusqlite::Row<'_>,
) -> rusqlite::Result<(String, String, Option<i64>, Option<i64>)> {
    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
}

fn all_rows(conn: &Connection) -> Result<Vec<Row>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT root_id,head_cid,expires_utc_ms,lease_ms FROM roots ORDER BY root_id COLLATE BINARY")
        .map_err(map_sqlite_err)?;
    let rows = stmt.query_map([], decode_row).map_err(map_sqlite_err)?;
    rows.map(|row| {
        let (id, head, utc, ttl) = row.map_err(map_sqlite_err)?;
        if !v2::root_id(&id) {
            return Err(StoreError::storage_failure(
                "invalid durable root identifier",
            ));
        }
        let head = Cid::parse(&head)
            .map_err(|_| StoreError::storage_failure("invalid durable root head"))?;
        let lease = match (utc, ttl) {
            (None, None) => None,
            (Some(utc), Some(ttl))
                if id != "main" && (MIN_TTL as i64..=MAX_TTL as i64).contains(&ttl) =>
            {
                Some(Lease {
                    utc: checked_utc(utc)?,
                    ttl: ttl as u64,
                })
            }
            _ => return Err(StoreError::storage_failure("invalid durable root lease")),
        };
        Ok(Row { id, head, lease })
    })
    .collect()
}

pub(super) fn mounted_heads(conn: &Connection) -> Result<Vec<Cid>, StoreError> {
    let rows = all_rows(conn)?;
    if !rows.iter().any(|row| row.id == "main") || rows.len() > MAX_ROOTS {
        return Err(StoreError::storage_failure("invalid mounted root set"));
    }
    Ok(rows.into_iter().map(|row| row.head).collect())
}

pub(super) fn checked_utc(utc: i64) -> Result<i64, StoreError> {
    if (0..=MAX_UTC).contains(&utc) {
        Ok(utc)
    } else {
        Err(StoreError::storage_failure(
            "UTC is outside the supported clock range",
        ))
    }
}

#[derive(Clone, Copy)]
pub(super) struct Sample {
    pub utc: i64,
    pub mono: u64,
}

impl Sample {
    fn deadlines(self, ms: u64) -> Result<(i64, u64), StoreError> {
        let utc = self
            .utc
            .checked_add(i64::try_from(ms).map_err(|_| clock_error())?)
            .ok_or_else(clock_error)?;
        let mono = self.mono.checked_add(ms).ok_or_else(clock_error)?;
        Ok((checked_utc(utc)?, mono))
    }
}

fn clock_error() -> StoreError {
    StoreError::storage_failure("root lease clock is guarded")
}

pub(super) struct LeaseClock {
    high: i64,
    forward_ceiling: Option<i64>,
    renew_floor: Option<i64>,
    observed_utc: i64,
    last_trusted: Option<Sample>,
    last_mono: Option<u64>,
    mono_failed: bool,
    guarded: bool,
    unusable: bool,
    old_heads_anchored: bool,
    deadlines: HashMap<String, u64>,
}

struct ClockPlan {
    sample: Sample,
    deadlines: HashMap<String, u64>,
    skewed: bool,
    forward_ceiling: Option<i64>,
}

impl LeaseClock {
    pub(super) fn new(high: i64, forward_ceiling: Option<i64>) -> Self {
        Self {
            high,
            forward_ceiling,
            renew_floor: None,
            observed_utc: high,
            last_trusted: None,
            last_mono: None,
            mono_failed: false,
            guarded: false,
            unusable: false,
            old_heads_anchored: false,
            deadlines: HashMap::new(),
        }
    }

    pub(super) fn protection_start(&self, utc: i64) -> Result<i64, StoreError> {
        if self.unusable {
            return Err(StoreError::storage_failure(
                "root transaction outcome uncertain; reopen store",
            ));
        }

        Ok(checked_utc(utc).map_or(self.observed_utc, |utc| utc.max(self.observed_utc)))
    }

    pub(super) fn disable(&mut self) {
        self.unusable = true;
    }

    fn guard(&mut self, reason: &'static str, utc: i64) {
        if !self.guarded {
            tracing::warn!(reason, utc, high = self.high, "root lease clock guarded");
            self.guarded = true;
        }
    }

    fn plan(
        &mut self,
        clock: &dyn Clock,
        rows: &[Row],
        verified_wall: bool,
    ) -> Result<Option<ClockPlan>, StoreError> {
        if self.unusable {
            return Err(StoreError::storage_failure(
                "root transaction outcome uncertain; reopen store",
            ));
        }
        let sample = Sample {
            utc: clock.now_utc_millis(),
            mono: clock.now_monotonic_millis(),
        };
        self.mono_failed |= self.last_mono.is_some_and(|last| sample.mono < last);
        self.last_mono = Some(sample.mono);
        // A live process can account for elapsed time since the last trusted pair.
        // Across boots only the conservative persisted ceiling is available.
        let forward_blocked = !verified_wall
            && self.forward_ceiling.is_some_and(|ceiling| {
                let projected = self.last_trusted.and_then(|anchor| {
                    let elapsed = i64::try_from(sample.mono.checked_sub(anchor.mono)?).ok()?;
                    anchor.utc.checked_add(elapsed)
                });
                sample.utc > projected.unwrap_or(ceiling)
            });
        let reason = if self.mono_failed {
            Some("monotonic clock regressed")
        } else if checked_utc(sample.utc).is_err() || sample.utc < self.observed_utc {
            Some("wall clock outside trusted range")
        } else if forward_blocked {
            Some("wall clock still beyond guarded lease deadline")
        } else if self.renew_floor.is_some_and(|floor| sample.utc < floor) {
            Some("wall clock still below the renewal guard floor")
        } else if sample.deadlines(OLD_HEAD_MS).is_err() {
            Some("protection deadline outside supported range")
        } else {
            None
        };
        if let Some(reason) = reason {
            self.guard(reason, sample.utc);
            return Ok(None);
        }

        let mut deadlines = HashMap::with_capacity(rows.len());
        let mut skewed = false;
        let mut forward_ceiling: Option<i64> = None;
        for row in rows {
            if let Some(lease) = row.lease {
                if let Some(&deadline) = self.deadlines.get(&row.id) {
                    deadlines.insert(row.id.clone(), deadline);
                    if deadline > sample.mono {
                        skewed |= !(1..=lease.ttl as i64).contains(&(lease.utc - sample.utc));
                        if lease.utc <= sample.utc {
                            let ceiling = lease.utc - 1;
                            forward_ceiling =
                                Some(forward_ceiling.map_or(ceiling, |old| old.min(ceiling)));
                        }
                    }
                    continue;
                }
                let remaining = (lease.utc - sample.utc).max(0) as u64;
                if remaining > lease.ttl {
                    self.guard("persisted lease exceeds grant", sample.utc);
                    return Ok(None);
                }
                let Some(deadline) = sample.mono.checked_add(remaining) else {
                    self.guard("restored monotonic deadline overflow", sample.utc);
                    return Ok(None);
                };
                deadlines.insert(row.id.clone(), deadline);
            }
        }
        if self.guarded && skewed {
            return Ok(None);
        }
        if !skewed {
            self.observed_utc = sample.utc;
            self.last_trusted = Some(sample);
        }
        Ok(Some(ClockPlan {
            sample,
            deadlines,
            skewed,
            forward_ceiling,
        }))
    }
}

fn ttl(ms: u64) -> Result<u64, StoreError> {
    if (MIN_TTL..=MAX_TTL).contains(&ms) {
        Ok(ms)
    } else {
        Err(StoreError::invalid_request(
            "ttlMs must be in 1000..=900000",
        ))
    }
}

pub(super) fn check_id(id: &str) -> Result<(), StoreError> {
    if !v2::root_id(id) {
        return Err(StoreError::invalid_request("invalid rootId"));
    }
    Ok(())
}

pub(super) struct IndexedBlock {
    pub(super) version: u64,
    size: usize,
    children: HashSet<String>,
}

pub(super) fn indexed_block(
    conn: &Connection,
    cid: &Cid,
) -> Result<Option<IndexedBlock>, StoreError> {
    let Some((version, size, codec)) = conn
        .query_row(
            "SELECT storage_version,size,codec FROM blocks WHERE cid=?1",
            [cid.as_str()],
            |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, usize>(1)?,
                    r.get::<_, u64>(2)?,
                ))
            },
        )
        .optional()
        .map_err(map_sqlite_err)?
    else {
        return Ok(None);
    };
    if size > MAX_BLOCK_BYTES {
        return Err(StoreError::too_large(
            "indexed block exceeds the block size limit",
        ));
    }
    if version == 0 || codec != cid.codec() {
        return Err(StoreError::storage_failure("invalid block metadata"));
    }
    let mut stmt = conn
        .prepare_cached("SELECT child_cid FROM block_links WHERE parent_cid=?1")
        .map_err(map_sqlite_err)?;
    let children = stmt
        .query_map([cid.as_str()], |r| r.get(0))
        .map_err(map_sqlite_err)?
        .collect::<Result<_, _>>()
        .map_err(map_sqlite_err)?;
    Ok(Some(IndexedBlock {
        version,
        size,
        children,
    }))
}

fn read_indexed(
    index: Option<IndexedBlock>,
    blocks: &FsPath,
    budget: &Arc<BlockBudget>,
    cid: &Cid,
) -> Result<Option<Vec<u8>>, StoreError> {
    let Some(index) = index else { return Ok(None) };
    Ok(read_verified_index(&index, blocks, budget, cid)?.map(|block| block.bytes))
}

pub(super) struct VerifiedBlock {
    pub(super) bytes: Vec<u8>,
    pub(super) links: Vec<Cid>,
}

pub(super) fn read_verified_index(
    index: &IndexedBlock,
    blocks: &FsPath,
    budget: &Arc<BlockBudget>,
    cid: &Cid,
) -> Result<Option<VerifiedBlock>, StoreError> {
    let path = block_file_path(blocks, cid, index.version);
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => {
            return Err(StoreError::storage_failure(
                "indexed block is not a regular file",
            ))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let file = fs::File::open(path)?;
    let _budget = budget.acquire(MAX_BLOCK_BYTES);
    let mut bytes = Vec::with_capacity(index.size);
    file.take(MAX_BLOCK_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    verify_content_block(cid, &bytes)?;
    let links = extract_dag_pb_links(cid, &bytes)?;
    let actual = links.iter().map(Cid::as_str).collect::<HashSet<_>>();
    if bytes.len() != index.size
        || actual.len() != index.children.len()
        || !actual.iter().all(|cid| index.children.contains(*cid))
    {
        return Err(StoreError::storage_failure(
            "block metadata disagrees with verified content",
        ));
    }
    Ok(Some(VerifiedBlock { bytes, links }))
}

pub(super) fn verify_durable_root(
    conn: &Connection,
    blocks: &FsPath,
    budget: &Arc<BlockBudget>,
    head: &Cid,
) -> Result<(), StoreError> {
    validate_directory(head, |cid| {
        read_indexed(indexed_block(conn, cid)?, blocks, budget, cid)
    })
    .map_err(|e| {
        StoreError::storage_failure(format!(
            "durable root closure validation failed: {}",
            e.code()
        ))
    })
}

struct RootTxn<'a> {
    tx: Transaction<'a>,
    rows: Vec<Row>,
    plan: Option<ClockPlan>,
    protected: Vec<(Cid, u64)>,
    detached: Vec<Row>,
    mounted: Option<Cid>,
    verified_wall: bool,
}

impl RootTxn<'_> {
    fn expired(&self, row: &Row) -> bool {
        self.plan.as_ref().is_some_and(|p| {
            p.deadlines
                .get(&row.id)
                .is_some_and(|&d| d <= p.sample.mono)
        })
    }

    fn remove(&mut self, row: Row) -> Result<(), StoreError> {
        let plan = self.plan.as_mut().ok_or_else(clock_error)?;
        plan.deadlines.remove(&row.id);
        self.detached.push(row);
        Ok(())
    }

    fn refresh(&mut self, inner: &StoreInner, state: &mut LeaseClock) -> Result<(), StoreError> {
        self.plan = state.plan(inner.clock.as_ref(), &self.rows, self.verified_wall)?;
        Ok(())
    }

    fn prepare(
        &mut self,
        inner: &StoreInner,
        state: &mut LeaseClock,
        require_utc: bool,
    ) -> Result<(), StoreError> {
        // Stage expiry decisions in memory, then resample before publishing any of them.
        loop {
            self.refresh(inner, state)?;
            let has_expired = self.rows.iter().any(|row| self.expired(row));
            if let Some(plan) = &self.plan {
                if plan.skewed && (require_utc || has_expired || !self.detached.is_empty()) {
                    state.guard("live lease cannot be represented in UTC", plan.sample.utc);
                    if let Some(ceiling) = plan.forward_ceiling {
                        state.forward_ceiling = Some(ceiling);
                    }
                    self.plan = None;
                }
            }
            if self.plan.is_none() && !self.detached.is_empty() {
                self.rows.append(&mut self.detached);
                self.rows.sort_unstable_by(|a, b| a.id.cmp(&b.id));
            }
            if !has_expired || self.plan.is_none() {
                return Ok(());
            }
            for row in std::mem::take(&mut self.rows) {
                if self.expired(&row) {
                    self.remove(row)?;
                } else {
                    self.rows.push(row);
                }
            }
            #[cfg(feature = "fault-injection")]
            inner
                .config
                .root_checkpoint(RootCheckpoint::RootExpiryBatch);
        }
    }

    fn locate(&self, id: &str) -> Result<usize, RootOpError> {
        let index = self.rows.binary_search_by(|row| row.id.as_str().cmp(id));
        match index {
            Ok(i) if self.plan.is_some() || self.rows[i].lease.is_none() => Ok(i),
            Err(_) => Err(RootOpError::Root(ROOT_NOT_FOUND)),
            _ => Err(clock_error().into()),
        }
    }

    fn finish(mut self, inner: &StoreInner, state: &mut LeaseClock) -> Result<(), StoreError> {
        if state.forward_ceiling.is_some() {
            if self.plan.as_ref().is_some_and(|p| !p.skewed) {
                self.tx
                    .execute(
                        "DELETE FROM meta WHERE key='clock_guard_ceiling_utc_ms'",
                        [],
                    )
                    .map_err(map_sqlite_err)?;
            } else if let Some(ceiling) = state.forward_ceiling {
                let ceiling = ceiling.to_string();
                if schema::meta(&self.tx, "clock_guard_ceiling_utc_ms")?.as_ref() != Some(&ceiling)
                {
                    schema::set_meta(&self.tx, "clock_guard_ceiling_utc_ms", ceiling)?;
                }
            }
        }
        if let Some(plan) = self.plan.as_ref().filter(|p| !p.skewed) {
            if !state.old_heads_anchored {
                let mut stmt = self
                    .tx
                    .prepare("SELECT cid,expires_utc_ms FROM old_heads WHERE expires_utc_ms>?1")
                    .map_err(map_sqlite_err)?;
                let rows = stmt
                    .query_map([plan.sample.utc], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                    })
                    .map_err(map_sqlite_err)?;
                for row in rows {
                    let (head, expiry) = row.map_err(map_sqlite_err)?;
                    let head = Cid::parse(&head)
                        .map_err(|_| StoreError::storage_failure("invalid protected old head"))?;
                    let Some(deadline) = plan
                        .sample
                        .mono
                        .checked_add((expiry - plan.sample.utc) as u64)
                    else {
                        state.guard("restored old-head deadline overflow", plan.sample.utc);
                        return Err(clock_error());
                    };
                    self.protected.push((head, deadline));
                }
            }
            if plan.sample.utc > state.high {
                schema::set_meta(&self.tx, "clock_high_utc_ms", plan.sample.utc)?;
            }
            if !self.detached.is_empty() {
                let grace = inner.config.old_head_grace.max(DEFAULT_OLD_HEAD_GRACE);
                let ms = u64::try_from(grace.as_millis()).map_err(|_| clock_error())?;
                let (utc, mono) = plan.sample.deadlines(ms)?;
                for row in &self.detached {
                    if self
                        .tx
                        .execute(
                            "DELETE FROM roots WHERE root_id=?1 AND root_id<>'main'",
                            [&row.id],
                        )
                        .map_err(map_sqlite_err)?
                        != 1
                    {
                        return Err(StoreError::storage_failure(
                            "root removal did not match exactly one row",
                        ));
                    }
                    protect_head(&self.tx, &row.head, utc)?;
                    self.protected.push((row.head.clone(), mono));
                }
            }
        }
        #[cfg(feature = "fault-injection")]
        if !self.detached.is_empty() {
            inner
                .config
                .root_checkpoint(RootCheckpoint::RemovalBeforeCommit);
        }
        if let Err(e) = self.tx.commit() {
            state.disable();
            return Err(map_sqlite_err(e));
        }
        #[cfg(feature = "fault-injection")]
        if !self.detached.is_empty() {
            inner
                .config
                .root_checkpoint(RootCheckpoint::RemovalAfterCommit);
        }
        if let Some(plan) = self.plan.filter(|p| !p.skewed) {
            state.forward_ceiling = None;
            state.renew_floor = None;
            state.high = plan.sample.utc;
            state.deadlines = plan.deadlines;
            state.old_heads_anchored = true;
            if state.guarded {
                tracing::info!(utc = state.high, "root lease clock guard cleared");
                state.guarded = false;
            }
        }
        if let Some(head) = self.mounted {
            inner.push_barrier_if_active(&head);
        }
        for (head, mono) in self.protected {
            inner.register_old_head(&head, mono);
        }
        Ok(())
    }
}

pub(super) fn protect_head(conn: &Connection, head: &Cid, utc: i64) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO old_heads (cid,expires_utc_ms) VALUES (?1,?2)
         ON CONFLICT(cid) DO UPDATE SET expires_utc_ms=MAX(old_heads.expires_utc_ms,excluded.expires_utc_ms)",
        params![head.as_str(), utc],
    ).map_err(map_sqlite_err)?;
    Ok(())
}

impl StoreInner {
    pub(super) fn register_old_head(&self, head: &Cid, mono: u64) {
        let mut deadlines = self
            .mono_deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        deadlines
            .entry(format!("h:{head}"))
            .and_modify(|d| *d = (*d).max(mono))
            .or_insert(mono);
        self.push_barrier_if_active(head);
    }

    fn root_txn<'a>(&self, conn: &'a mut Connection) -> Result<RootTxn<'a>, StoreError> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let rows = all_rows(&tx)?;
        Ok(RootTxn {
            tx,
            rows,
            plan: None,
            protected: Vec::new(),
            detached: Vec::new(),
            mounted: None,
            verified_wall: false,
        })
    }

    pub(super) fn open_roots(
        self: &Arc<Self>,
        fresh: bool,
        verified_wall: bool,
    ) -> Result<bool, StoreError> {
        if fresh {
            let empty = encode_directory(&[])?;
            self.put_verified_block(&empty.root_cid, &empty.root_bytes)?;
            let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            let tx = conn.transaction().map_err(map_sqlite_err)?;
            verify_durable_root(&tx, &self.blocks_dir, &self.budget, &empty.root_cid)?;
            let now = self.clock.now_utc_millis();
            schema::install_roots(&tx, &empty.root_cid, now)?;
            schema::set_meta(&tx, "gc_generation", 1)?;
            #[cfg(feature = "fault-injection")]
            self.config
                .root_checkpoint(RootCheckpoint::InitBeforeCommit);
            tx.commit().map_err(map_sqlite_err)?;
            #[cfg(feature = "fault-injection")]
            self.config.root_checkpoint(RootCheckpoint::InitAfterCommit);
            *self.lease_clock.lock().unwrap_or_else(|e| e.into_inner()) =
                LeaseClock::new(now, None);
            return Ok(true);
        }
        let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.lease_clock.lock().unwrap_or_else(|e| e.into_inner());
        let mut op = self.root_txn(&mut conn)?;
        op.verified_wall = verified_wall;
        if !op.rows.iter().any(|r| r.id == "main") {
            return Err(StoreError::storage_failure("missing durable main root"));
        }
        let unissued: bool = op.tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM roots WHERE root_id<>'main' AND root_id NOT IN (SELECT root_id FROM issued_root_ids))",
            [], |r| r.get(0),
        ).map_err(map_sqlite_err)?;
        let mut stmt = op
            .tx
            .prepare("SELECT root_id FROM issued_root_ids")
            .map_err(map_sqlite_err)?;
        let issued = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(map_sqlite_err)?;
        for id in issued {
            let id = id.map_err(map_sqlite_err)?;
            if id == "main" || !v2::root_id(&id) {
                return Err(StoreError::storage_failure("invalid issued root history"));
            }
        }
        drop(stmt);
        if unissued {
            return Err(StoreError::storage_failure("root has no issuance record"));
        }
        let mut checked = HashSet::new();
        op.refresh(self, &mut state)?;
        loop {
            for row in &op.rows {
                if !op.expired(row) && checked.insert(row.head.clone()) {
                    verify_durable_root(&op.tx, &self.blocks_dir, &self.budget, &row.head)?;
                }
            }
            #[cfg(feature = "fault-injection")]
            self.config
                .root_checkpoint(RootCheckpoint::StartupRootsValidated);
            op.prepare(self, &mut state, true)?;
            if !op
                .rows
                .iter()
                .any(|row| !op.expired(row) && !checked.contains(&row.head))
            {
                break;
            }
        }
        if op.rows.len() > MAX_ROOTS {
            return Err(StoreError::storage_failure(
                "durable root count exceeds quota",
            ));
        }
        let trusted = op.plan.is_some();
        if verified_wall && !trusted {
            return Err(clock_error());
        }
        op.finish(self, &mut state)?;
        Ok(trusted)
    }

    pub(super) fn check_gc_clock(
        &self,
        conn: &mut Connection,
    ) -> Result<Option<Sample>, StoreError> {
        let mut state = self.lease_clock.lock().unwrap_or_else(|e| e.into_inner());
        let mut op = self.root_txn(conn)?;
        op.prepare(self, &mut state, true)?;
        let sample = op.plan.as_ref().map(|plan| plan.sample);
        op.finish(self, &mut state)?;
        Ok(sample)
    }
}

impl ContentStore {
    fn with_roots<T>(
        &self,
        require_utc: bool,
        f: impl FnOnce(&mut RootTxn<'_>, &mut LeaseClock) -> Result<Result<T, RootOpError>, StoreError>,
    ) -> Result<T, RootOpError> {
        self.with_roots_then(require_utc, f, |value| value)
    }

    fn with_roots_then<T, U>(
        &self,
        require_utc: bool,
        f: impl FnOnce(&mut RootTxn<'_>, &mut LeaseClock) -> Result<Result<T, RootOpError>, StoreError>,
        after_commit: impl FnOnce(T) -> U,
    ) -> Result<U, RootOpError> {
        let mut conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self
            .inner
            .lease_clock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut op = self.inner.root_txn(&mut conn)?;
        op.prepare(&self.inner, &mut state, require_utc)?;
        let value = f(&mut op, &mut state)?;
        op.finish(&self.inner, &mut state)?;
        value.map(after_commit)
    }

    pub(super) fn pin_root(&self, root_id: &str) -> Result<(Cid, ProtectionHandle), RootOpError> {
        check_id(root_id)?;
        self.with_roots(false, |op, _| {
            let head = match op.locate(root_id) {
                Ok(i) => &op.rows[i].head,
                Err(e) => return Ok(Err(e)),
            };
            Ok(Ok((
                head.clone(),
                self.inner.pin_indexed(&op.tx, head, ProtectionKind::Head)?,
            )))
        })
    }

    pub(super) fn publish_root(
        &self,
        root_id: &str,
        previous: &Cid,
        next: &Cid,
    ) -> Result<Cursor, RootOpError> {
        let changed = next != previous;
        #[cfg(feature = "fault-injection")]
        if self.inner.io_hook.get().is_some()
            && matches!(
                self.inner.db.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            )
        {
            self.inner
                .io_checkpoint(crate::StoreIoCheckpoint::PublishGateContended);
        }
        self.with_roots_then(
            changed,
            |op, _| {
                let i = match op.locate(root_id) {
                    Ok(i) => i,
                    Err(e) => return Ok(Err(e)),
                };
                let actual = &op.rows[i].head;
                if actual != previous {
                    return Ok(Err(head_conflict(actual).into()));
                }
                if changed {
                    let grace = self.inner.config.old_head_grace.max(DEFAULT_OLD_HEAD_GRACE);
                    let ms = u64::try_from(grace.as_millis()).map_err(|_| clock_error())?;
                    let (utc, mono) = op
                        .plan
                        .as_ref()
                        .ok_or_else(clock_error)?
                        .sample
                        .deadlines(ms)?;
                    if op
                        .tx
                        .execute(
                            "UPDATE roots SET head_cid=?1 WHERE root_id=?2 AND head_cid=?3",
                            params![next.as_str(), root_id, previous.as_str()],
                        )
                        .map_err(map_sqlite_err)?
                        != 1
                    {
                        return Err(StoreError::storage_failure(
                            "root head update did not match exactly one row",
                        ));
                    }
                    protect_head(&op.tx, previous, utc)?;
                    op.mounted = Some(next.clone());
                    op.protected.push((previous.clone(), mono));
                }
                Ok(Ok(()))
            },
            |()| {
                if changed {
                    self.inner
                        .events
                        .publish_head_changed(root_id, previous, next)
                } else {
                    self.inner.events.current_cursor()
                }
            },
        )
    }

    /// Create a private root, optionally leased, from a complete locally stored directory.
    pub fn root_create(
        &self,
        initial_cid: Option<&Cid>,
        ttl_ms: Option<u64>,
    ) -> Result<RootSnapshot, RootOpError> {
        self.create_with(initial_cid, ttl_ms, || uuid::Uuid::new_v4().to_string())
    }

    fn create_with(
        &self,
        initial_cid: Option<&Cid>,
        ttl_ms: Option<u64>,
        mut generate: impl FnMut() -> String,
    ) -> Result<RootSnapshot, RootOpError> {
        let ttl_ms = ttl_ms.map(ttl).transpose()?;
        let empty = if initial_cid.is_none() {
            Some(encode_directory(&[])?)
        } else {
            None
        };
        let head = match (&empty, initial_cid) {
            (Some(empty), _) => &empty.root_cid,
            (_, Some(head)) => head,
            _ => unreachable!(),
        };
        let _pin = self.inner.pin_cid(head);
        if let Some(empty) = &empty {
            self.inner.put_verified_block(head, &empty.root_bytes)?;
        }
        validate_directory(head, |cid| {
            let index = {
                let conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
                indexed_block(&conn, cid)?
            };
            let bytes = read_indexed(index, &self.inner.blocks_dir, &self.inner.budget, cid)?;
            if bytes.is_none() && cid == head {
                return Err(StoreError::not_found("initial root block is absent"));
            }
            #[cfg(feature = "fault-injection")]
            if cid == head {
                self.inner
                    .config
                    .root_checkpoint(RootCheckpoint::CreateBlockValidated);
            }
            Ok(bytes)
        })?;
        self.with_roots(true, |op, state| {
            if op.plan.is_none() {
                return Ok(Err(clock_error().into()));
            }
            if op.rows.len() >= MAX_ROOTS {
                return Ok(Err(RootOpError::Root(ROOT_LIMIT)));
            }
            for _ in 0..8 {
                let id = generate();
                if id == "main" || !v2::root_id(&id) {
                    return Err(StoreError::storage_failure("generated invalid root ID"));
                }
                let issued: bool = op
                    .tx
                    .query_row(
                        "SELECT EXISTS(SELECT 1 FROM issued_root_ids WHERE root_id=?1)",
                        [&id],
                        |r| r.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                if issued {
                    continue;
                }
                op.prepare(&self.inner, state, true)?;
                let Some(plan) = &mut op.plan else {
                    return Ok(Err(clock_error().into()));
                };
                if op.rows.len() >= MAX_ROOTS {
                    return Ok(Err(RootOpError::Root(ROOT_LIMIT)));
                }
                op.tx
                    .execute("INSERT INTO issued_root_ids(root_id) VALUES (?1)", [&id])
                    .map_err(map_sqlite_err)?;
                let expires_at = if let Some(ttl) = ttl_ms {
                    let (utc, mono) = plan.sample.deadlines(ttl)?;
                    op.tx
                        .execute(
                            "INSERT INTO roots VALUES (?1,?2,?3,?4)",
                            params![id, head.as_str(), utc, ttl],
                        )
                        .map_err(map_sqlite_err)?;
                    plan.deadlines.insert(id.clone(), mono);
                    Some(format_utc_millis(utc))
                } else {
                    op.tx
                        .execute(
                            "INSERT INTO roots(root_id,head_cid) VALUES (?1,?2)",
                            params![id, head.as_str()],
                        )
                        .map_err(map_sqlite_err)?;
                    None
                };
                op.mounted = Some(head.clone());
                return Ok(Ok(RootSnapshot {
                    root: RootRecord {
                        root_id: id,
                        head_cid: head.clone(),
                        expires_at,
                    },
                    cursor: self.inner.events.current_cursor(),
                }));
            }
            Ok(Err(StoreError::storage_failure(
                "root ID allocation exhausted",
            )
            .into()))
        })
    }

    /// Inspect one root and capture the cursor without publishing an event.
    pub fn root_inspect(&self, root_id: &str) -> Result<RootSnapshot, RootOpError> {
        check_id(root_id)?;
        self.with_roots(false, |op, _| {
            Ok(op.locate(root_id).map(|i| {
                let root = op.rows.remove(i).record();
                #[cfg(feature = "fault-injection")]
                self.inner
                    .io_checkpoint(crate::StoreIoCheckpoint::SnapshotRowsRead);
                RootSnapshot {
                    root,
                    cursor: self.inner.events.current_cursor(),
                }
            }))
        })
    }

    /// Return live roots in binary root ID order with one cursor.
    pub fn root_list(&self) -> Result<RootList, RootOpError> {
        self.with_roots(false, |op, _| {
            if op.plan.is_none() {
                return Ok(Err(clock_error().into()));
            }
            let roots = std::mem::take(&mut op.rows)
                .into_iter()
                .map(Row::record)
                .collect();
            #[cfg(feature = "fault-injection")]
            self.inner
                .io_checkpoint(crate::StoreIoCheckpoint::SnapshotRowsRead);
            Ok(Ok(RootList {
                roots,
                cursor: self.inner.events.current_cursor(),
            }))
        })
    }

    /// Extend a live lease without shortening its original grant.
    pub fn root_renew(&self, root_id: &str, ttl_ms: u64) -> Result<RootSnapshot, RootOpError> {
        check_id(root_id)?;
        let ttl = ttl(ttl_ms)?;
        let _ticket = self.enter_root_write(root_id)?;
        self.with_roots(true, |op, state| {
            let i = match op.locate(root_id) {
                Ok(i) => i,
                Err(e) => return Ok(Err(e)),
            };
            let mut row = op.rows.remove(i);
            let Some(lease) = row.lease else {
                return Ok(Err(RootOpError::Root(ROOT_IMMUTABLE)));
            };
            let plan = op.plan.as_mut().ok_or_else(clock_error)?;
            let (utc, mono) = plan.sample.deadlines(ttl)?;
            let deadline = plan.deadlines.get_mut(root_id).ok_or_else(clock_error)?;
            if mono > *deadline {
                let utc = utc.max(lease.utc);
                if utc - plan.sample.utc > ttl as i64 {
                    state.guard(
                        "extended lease cannot be represented in UTC",
                        plan.sample.utc,
                    );
                    state.renew_floor = Some(utc - ttl as i64);
                    op.plan = None;
                    op.detached.clear();
                    return Ok(Err(clock_error().into()));
                }
                op.tx
                    .execute(
                        "UPDATE roots SET expires_utc_ms=?2,lease_ms=?3 WHERE root_id=?1",
                        params![root_id, utc, ttl],
                    )
                    .map_err(map_sqlite_err)?;
                *deadline = mono;
                row.lease = Some(Lease { utc, ttl });
            }
            Ok(Ok(RootSnapshot {
                root: row.record(),
                cursor: self.inner.events.current_cursor(),
            }))
        })
    }

    /// Remove a private root, retaining its original closure for the fixed grace period.
    pub fn root_delete(&self, root_id: &str) -> Result<(), RootOpError> {
        check_id(root_id)?;
        let _ticket = self.enter_root_write(root_id)?;
        self.with_roots(true, |op, _| {
            let i = match op.locate(root_id) {
                Ok(i) => i,
                Err(e) => return Ok(Err(e)),
            };
            if root_id == "main" {
                return Ok(Err(RootOpError::Root(ROOT_IMMUTABLE)));
            }
            if op.plan.is_none() {
                return Ok(Err(clock_error().into()));
            }
            let row = op.rows.remove(i);
            op.remove(row)?;
            Ok(Ok(()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_cache_tracks_only_mounted_ids_and_preserves_a_failed_detachment() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        let clock = Arc::new(crate::gc::ManualClock::new(1_797_638_400_000));
        cfg.clock = Some(clock.clone());
        let store = ContentStore::open(cfg).unwrap();
        let current = store.root_create(None, Some(900_000)).unwrap().root.root_id;
        let cache = || store.inner.lease_clock.lock().unwrap().deadlines.clone();
        for _ in 0..4 {
            let expired = store.root_create(None, Some(1000)).unwrap().root.root_id;
            clock.advance(std::time::Duration::from_secs(1));
            let replacement = store.root_create(None, Some(1000)).unwrap().root.root_id;
            let live = cache();
            assert_eq!(live.len(), 2);
            assert!(live.contains_key(&current) && live.contains_key(&replacement));
            assert!(!live.contains_key(&expired));

            let db = Connection::open(dir.path().join("metadata.db")).unwrap();
            db.execute_batch(
                "CREATE TRIGGER reject_protection BEFORE INSERT ON old_heads
                             BEGIN SELECT RAISE(ABORT,'protection failed'); END;",
            )
            .unwrap();
            clock.advance(std::time::Duration::from_secs(1));
            assert_eq!(store.root_list().unwrap_err().code(), "storage.failure");
            assert_eq!(cache(), live);
            db.execute("DROP TRIGGER reject_protection", []).unwrap();
            store.root_list().unwrap();
            assert_eq!(cache(), HashMap::from([(current.clone(), live[&current])]));
        }
    }

    #[test]
    fn create_samples_after_id_selection_and_releases_a_crossed_slot() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        let clock = Arc::new(crate::gc::ManualClock::new(1_797_638_400_000));
        cfg.clock = Some(clock.clone());
        let store = ContentStore::open(cfg).unwrap();
        let old = store.root_create(None, Some(1000)).unwrap().root;
        let created = store
            .create_with(None, Some(1000), || {
                clock.advance(std::time::Duration::from_millis(1000));
                "00000000-0000-4000-8000-000000000003".into()
            })
            .unwrap()
            .root;
        assert_eq!(
            created.expires_at,
            Some(format_utc_millis(1_797_638_402_000))
        );
        assert_eq!(
            store.root_inspect(&old.root_id),
            Err(RootOpError::Root(ROOT_NOT_FOUND))
        );
        assert!(store.root_inspect(&created.root_id).is_ok());
    }

    #[test]
    fn issuance_retries_deleted_and_expired_ids_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        let clock = Arc::new(crate::gc::ManualClock::new(1_797_638_400_000));
        cfg.clock = Some(clock.clone());
        let store = ContentStore::open(cfg.clone()).unwrap();
        let deleted = "00000000-0000-4000-8000-000000000001";
        let expired = "00000000-0000-4000-8000-000000000002";
        let fresh = "00000000-0000-4000-8000-000000000003";
        store.create_with(None, None, || deleted.into()).unwrap();
        store.root_delete(deleted).unwrap();
        store
            .create_with(None, Some(1000), || expired.into())
            .unwrap();
        clock.advance(std::time::Duration::from_secs(1));
        drop(store);

        let store = ContentStore::open(cfg).unwrap();
        let mut attempts = 0;
        let error = store
            .create_with(None, None, || {
                attempts += 1;
                expired.into()
            })
            .unwrap_err();
        assert_eq!(error.code(), "storage.failure");
        assert_eq!(attempts, 8);
        let mut sequence = [deleted, expired, fresh].into_iter();
        let new = store
            .create_with(None, None, || sequence.next().unwrap().into())
            .unwrap();
        assert_eq!(new.root.root_id, fresh);
        assert_eq!(store.root_list().unwrap().roots.len(), 2);
    }
}
