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
    all_rows(conn).map(|rows| rows.into_iter().map(|r| r.head).collect())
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
        let utc = self.utc.checked_add(ms as i64).ok_or_else(clock_error)?;
        let mono = self.mono.checked_add(ms).ok_or_else(clock_error)?;
        Ok((checked_utc(utc)?, mono))
    }
}

fn clock_error() -> StoreError {
    StoreError::storage_failure("root lease clock is guarded")
}

pub(super) struct LeaseClock {
    high: i64,
    observed_utc: i64,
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
}

impl LeaseClock {
    pub(super) fn new(high: i64) -> Self {
        Self {
            high,
            observed_utc: high,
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

    fn plan(&mut self, clock: &dyn Clock, rows: &[Row]) -> Result<Option<ClockPlan>, StoreError> {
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
        let reason = if self.mono_failed {
            Some("monotonic clock regressed")
        } else if checked_utc(sample.utc).is_err() || sample.utc < self.observed_utc {
            Some("wall clock outside trusted range")
        } else if sample.deadlines(OLD_HEAD_MS).is_err() {
            Some("protection deadline outside supported range")
        } else {
            None
        };
        if let Some(reason) = reason {
            self.guard(reason, sample.utc);
            return Ok(None);
        }

        let mut deadlines = self.deadlines.clone();
        for row in rows {
            if let Some(lease) = row.lease {
                if deadlines.contains_key(&row.id) {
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
        self.observed_utc = sample.utc;
        Ok(Some(ClockPlan { sample, deadlines }))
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

fn check_id(id: &str) -> Result<(), StoreError> {
    if !v2::root_id(id) {
        return Err(StoreError::invalid_request("invalid rootId"));
    }
    Ok(())
}

struct IndexedBlock {
    version: u64,
    size: usize,
    children: HashSet<String>,
}

fn indexed_block(conn: &Connection, cid: &Cid) -> Result<Option<IndexedBlock>, StoreError> {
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
    let file = match fs::File::open(block_file_path(blocks, cid, index.version)) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let _budget = budget.acquire(MAX_BLOCK_BYTES);
    let mut bytes = Vec::with_capacity(index.size);
    file.take(MAX_BLOCK_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    verify_content_block(cid, &bytes)?;
    let actual = extract_dag_pb_links(cid, &bytes)?
        .into_iter()
        .map(|cid| cid.to_string())
        .collect::<HashSet<_>>();
    if bytes.len() != index.size || actual != index.children {
        return Err(StoreError::storage_failure(
            "block metadata disagrees with verified content",
        ));
    }
    Ok(Some(bytes))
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
    created: Option<Cid>,
    #[cfg(feature = "fault-injection")]
    removed: bool,
}

impl RootTxn<'_> {
    fn remove(&mut self, row: Row) -> Result<(), StoreError> {
        let plan = self.plan.as_mut().ok_or_else(clock_error)?;
        let (utc, mono) = plan.sample.deadlines(OLD_HEAD_MS)?;
        protect_head(&self.tx, &row.head, utc)?;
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
        plan.deadlines.remove(&row.id);
        self.protected.push((row.head, mono));
        #[cfg(feature = "fault-injection")]
        {
            self.removed = true;
        }
        Ok(())
    }

    fn expire(&mut self) -> Result<(), StoreError> {
        if self.plan.is_none() {
            return Ok(());
        }
        let rows = std::mem::take(&mut self.rows);
        for row in rows {
            if self.plan.as_ref().is_some_and(|p| {
                p.deadlines
                    .get(&row.id)
                    .is_some_and(|&d| d <= p.sample.mono)
            }) {
                self.remove(row)?;
            } else {
                self.rows.push(row);
            }
        }
        Ok(())
    }

    fn locate(&self, id: &str) -> Result<usize, RootOpError> {
        let index = self.rows.binary_search_by(|row| row.id.as_str().cmp(id));
        match index {
            Ok(i) if self.plan.is_some() || self.rows[i].lease.is_none() => Ok(i),
            Err(_) => Err(RootOpError::Root(ROOT_NOT_FOUND)),
            _ => Err(clock_error().into()),
        }
    }

    fn finish(self, inner: &StoreInner, state: &mut LeaseClock) -> Result<(), StoreError> {
        if let Some(plan) = &self.plan {
            if plan.sample.utc > state.high {
                schema::set_meta(&self.tx, "clock_high_utc_ms", plan.sample.utc)?;
            }
        }
        #[cfg(feature = "fault-injection")]
        if self.removed {
            inner
                .config
                .root_checkpoint(RootCheckpoint::RemovalBeforeCommit);
        }
        if let Err(e) = self.tx.commit() {
            state.disable();
            return Err(map_sqlite_err(e));
        }
        #[cfg(feature = "fault-injection")]
        if self.removed {
            inner
                .config
                .root_checkpoint(RootCheckpoint::RemovalAfterCommit);
        }
        if let Some(plan) = self.plan {
            state.high = plan.sample.utc;
            state.deadlines = plan.deadlines;
            state.old_heads_anchored = true;
            if state.guarded {
                tracing::info!(utc = state.high, "root lease clock guard cleared");
                state.guarded = false;
            }
        }
        for (head, mono) in self.protected {
            inner.register_old_head(&head, mono);
        }
        if let Some(head) = self.created {
            inner.push_barrier_if_active(&head);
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

    fn root_txn<'a>(
        &self,
        conn: &'a mut Connection,
        state: &mut LeaseClock,
    ) -> Result<RootTxn<'a>, StoreError> {
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        let rows = all_rows(&tx)?;
        let mut plan = state.plan(self.clock.as_ref(), &rows)?;
        let mut protected = Vec::new();
        if let Some(sample) = plan
            .as_ref()
            .map(|plan| plan.sample)
            .filter(|_| !state.old_heads_anchored)
        {
            let mut stmt = tx
                .prepare("SELECT cid,expires_utc_ms FROM old_heads WHERE expires_utc_ms>?1")
                .map_err(map_sqlite_err)?;
            let rows = stmt
                .query_map([sample.utc], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
                })
                .map_err(map_sqlite_err)?;
            for row in rows {
                let (head, expiry) = row.map_err(map_sqlite_err)?;
                let head = Cid::parse(&head)
                    .map_err(|_| StoreError::storage_failure("invalid protected old head"))?;
                let Some(deadline) = sample.mono.checked_add((expiry - sample.utc) as u64) else {
                    state.guard("restored old-head deadline overflow", sample.utc);
                    plan = None;
                    protected.clear();
                    break;
                };
                protected.push((head, deadline));
            }
        }
        Ok(RootTxn {
            tx,
            rows,
            plan,
            protected,
            created: None,
            #[cfg(feature = "fault-injection")]
            removed: false,
        })
    }

    pub(super) fn open_roots(&self, fresh: bool) -> Result<bool, StoreError> {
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
            *self.lease_clock.lock().unwrap_or_else(|e| e.into_inner()) = LeaseClock::new(now);
            return Ok(true);
        }
        let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self.lease_clock.lock().unwrap_or_else(|e| e.into_inner());
        let mut op = self.root_txn(&mut conn, &mut state)?;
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
        for row in &op.rows {
            let expired = op.plan.as_ref().is_some_and(|p| {
                p.deadlines
                    .get(&row.id)
                    .is_some_and(|&d| d <= p.sample.mono)
            });
            if !expired && checked.insert(row.head.clone()) {
                verify_durable_root(&op.tx, &self.blocks_dir, &self.budget, &row.head)?;
            }
        }
        op.expire()?;
        if op.rows.len() > MAX_ROOTS {
            return Err(StoreError::storage_failure(
                "durable root count exceeds quota",
            ));
        }
        let trusted = op.plan.is_some();
        op.finish(self, &mut state)?;
        Ok(trusted)
    }

    pub(super) fn check_gc_clock(
        &self,
        conn: &mut Connection,
    ) -> Result<Option<Sample>, StoreError> {
        let mut state = self.lease_clock.lock().unwrap_or_else(|e| e.into_inner());
        let mut op = self.root_txn(conn, &mut state)?;
        let sample = op.plan.as_ref().map(|plan| plan.sample);
        op.expire()?;
        op.finish(self, &mut state)?;
        Ok(sample)
    }
}

impl ContentStore {
    fn with_roots<T>(
        &self,
        f: impl FnOnce(&mut RootTxn<'_>) -> Result<Result<T, RootOpError>, StoreError>,
    ) -> Result<T, RootOpError> {
        let mut conn = self.inner.db.lock().unwrap_or_else(|e| e.into_inner());
        let mut state = self
            .inner
            .lease_clock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut op = self.inner.root_txn(&mut conn, &mut state)?;
        op.expire()?;
        let value = f(&mut op)?;
        op.finish(&self.inner, &mut state)?;
        value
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
            Ok(bytes)
        })?;
        self.with_roots(|op| {
            let Some(plan) = &mut op.plan else { return Ok(Err(clock_error().into())) };
            if op.rows.len() >= MAX_ROOTS {
                return Ok(Err(RootOpError::Root(ROOT_LIMIT)));
            }
            for _ in 0..8 {
                let id = generate();
                if id == "main" || !v2::root_id(&id) {
                    return Err(StoreError::storage_failure("generated invalid root ID"));
                }
                if op.tx.execute(
                    "INSERT INTO issued_root_ids(root_id) VALUES (?1) ON CONFLICT(root_id) DO NOTHING", [&id],
                ).map_err(map_sqlite_err)? == 0 {
                    continue;
                }
                let expires_at = if let Some(ttl) = ttl_ms {
                    let (utc, mono) = plan.sample.deadlines(ttl)?;
                    op.tx.execute("INSERT INTO roots VALUES (?1,?2,?3,?4)", params![id, head.as_str(), utc, ttl])
                        .map_err(map_sqlite_err)?;
                    plan.deadlines.insert(id.clone(), mono);
                    Some(format_utc_millis(utc))
                } else {
                    op.tx.execute("INSERT INTO roots(root_id,head_cid) VALUES (?1,?2)", params![id, head.as_str()])
                        .map_err(map_sqlite_err)?;
                    None
                };
                op.created = Some(head.clone());
                return Ok(Ok(RootSnapshot {
                    root: RootRecord { root_id: id, head_cid: head.clone(), expires_at },
                    cursor: self.inner.events.current_cursor(),
                }));
            }
            Ok(Err(StoreError::storage_failure("root ID allocation exhausted").into()))
        })
    }

    /// Inspect one root and capture the cursor without publishing an event.
    pub fn root_inspect(&self, root_id: &str) -> Result<RootSnapshot, RootOpError> {
        check_id(root_id)?;
        self.with_roots(|op| {
            Ok(op.locate(root_id).map(|i| RootSnapshot {
                root: op.rows.remove(i).record(),
                cursor: self.inner.events.current_cursor(),
            }))
        })
    }

    /// Return live roots in binary root ID order with one cursor.
    pub fn root_list(&self) -> Result<RootList, RootOpError> {
        self.with_roots(|op| {
            if op.plan.is_none() {
                return Ok(Err(clock_error().into()));
            }
            Ok(Ok(RootList {
                roots: std::mem::take(&mut op.rows)
                    .into_iter()
                    .map(Row::record)
                    .collect(),
                cursor: self.inner.events.current_cursor(),
            }))
        })
    }

    /// Extend a live lease without shortening its original grant.
    pub fn root_renew(&self, root_id: &str, ttl_ms: u64) -> Result<RootSnapshot, RootOpError> {
        check_id(root_id)?;
        let ttl = ttl(ttl_ms)?;
        self.with_roots(|op| {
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
        self.with_roots(|op| {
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
