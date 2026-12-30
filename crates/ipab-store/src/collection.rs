//! A GC cycle plans against immutable block versions, then commits the whole plan or none of it.

use std::cell::Cell;

use super::*;
use crate::gc::GcCompletion;
use roots::{checked_utc, indexed_block, mounted_heads, read_verified_index, Sample};

#[derive(Default)]
struct Cooperate<'a> {
    stop: Option<&'a AtomicBool>,
    interrupted: Cell<bool>,
}

impl Cooperate<'_> {
    fn check(&self) -> Result<(), StoreError> {
        if self.stop.is_some_and(|stop| stop.load(Ordering::Acquire)) {
            self.interrupted.set(true);
            return Err(StoreError::storage_failure(
                "GC stopped at a batch boundary",
            ));
        }
        Ok(())
    }

    fn batch(&self) -> Result<(), StoreError> {
        std::thread::yield_now();
        self.check()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ProtectionKind {
    Block = 1,
    Pending,
    Closure,
    Head,
}

#[derive(Clone)]
pub(super) struct Protection {
    cid: Cid,
    kind: ProtectionKind,
}

impl Protection {
    pub(super) fn new(cid: Cid, kind: ProtectionKind) -> Self {
        Self { cid, kind }
    }

    #[cfg(feature = "fault-injection")]
    pub(super) fn cid(&self) -> &Cid {
        &self.cid
    }
}

#[derive(Default)]
pub(super) struct Barrier {
    pub(super) requests: Vec<Protection>,
    pub(super) missing: HashSet<Cid>,
}

struct ActiveReset<'a>(&'a AtomicBool);

impl Drop for ActiveReset<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

enum UnlinkOutcome {
    Removed(u64),
    AlreadyAbsent,
}

const DROP_PLAN: &str = "
    DROP TABLE IF EXISTS temp.gc_marks;
    DROP TABLE IF EXISTS temp.gc_upload_work;
    DROP TABLE IF EXISTS temp.gc_candidates;";
const PLAN: &str = "
    CREATE TEMP TABLE gc_marks(cid TEXT PRIMARY KEY NOT NULL, strength INTEGER NOT NULL) WITHOUT ROWID;
    CREATE TEMP TABLE gc_upload_work(cid TEXT PRIMARY KEY NOT NULL) WITHOUT ROWID;
    CREATE TEMP TABLE gc_candidates(storage_version INTEGER PRIMARY KEY, cid TEXT UNIQUE NOT NULL);";

fn stored_cid(text: &str) -> Result<Cid, StoreError> {
    let cid = Cid::parse(text).map_err(|_| StoreError::storage_failure("invalid GC CID"))?;
    check_content_cid(&cid).map_err(|_| StoreError::storage_failure("invalid GC content codec"))?;
    Ok(cid)
}

fn read_query<T>(
    conn: &Connection,
    sql: &str,
    args: impl rusqlite::Params,
    decode: impl FnMut(&rusqlite::Row<'_>) -> rusqlite::Result<T>,
) -> Result<Vec<T>, StoreError> {
    let mut stmt = conn.prepare_cached(sql).map_err(map_sqlite_err)?;
    let rows = stmt.query_map(args, decode).map_err(map_sqlite_err)?;
    rows.collect::<Result<_, _>>().map_err(map_sqlite_err)
}

impl StoreInner {
    fn collect_roots(
        &self,
        conn: &Connection,
        sample: Option<Sample>,
    ) -> Result<Vec<Protection>, StoreError> {
        let mut protections: Vec<_> = mounted_heads(conn)?
            .into_iter()
            .map(|cid| Protection::new(cid, ProtectionKind::Head))
            .collect();
        protections.extend(
            self.active_pins
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .values()
                .cloned(),
        );
        for (text, expiry, old_head, kind) in read_query(
            conn,
            "SELECT cid, expires_utc_ms, 1, 0 FROM old_heads
             UNION ALL SELECT cid, expires_utc_ms, 0, is_closure FROM staged",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, bool>(2)?,
                    r.get::<_, i64>(3)?,
                ))
            },
        )? {
            let cid = stored_cid(&text)?;
            checked_utc(expiry)?;
            let (prefix, kind) = match (old_head, kind) {
                (true, _) => ("h", ProtectionKind::Head),
                (false, 0) => ("s", ProtectionKind::Block),
                (false, 1) => ("s", ProtectionKind::Closure),
                _ => return Err(StoreError::storage_failure("invalid staged closure flag")),
            };
            if !self.is_deadline_expired(sample, &format!("{prefix}:{cid}"), expiry) {
                protections.push(Protection::new(cid, kind));
            }
        }
        Ok(protections)
    }

    fn mark(&self, mut todo: Vec<Protection>, control: &Cooperate<'_>) -> Result<(), StoreError> {
        for i in 0.. {
            let Some(Protection { cid, kind }) = todo.pop() else {
                break;
            };
            if i % self.batch_size() == 0 {
                control.batch()?;
            }
            let index = {
                let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                let known: Option<i64> = conn
                    .query_row(
                        "SELECT strength FROM gc_marks WHERE cid=?1",
                        [cid.as_str()],
                        |r| r.get(0),
                    )
                    .optional()
                    .map_err(map_sqlite_err)?;
                if known.is_some_and(|known| known >= kind as i64) {
                    continue;
                }
                let Some(index) = indexed_block(&conn, &cid).map_err(|e| mark_error(&cid, e))?
                else {
                    if kind == ProtectionKind::Pending {
                        // Register under the same lock as installation so a missing
                        // intermediate filled later in this cycle gets traversed.
                        self.barrier
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .missing
                            .insert(cid);
                        continue;
                    }
                    return Err(StoreError::storage_failure(format!(
                        "missing GC protected block {cid}"
                    )));
                };
                self.check_version(index.version)?;
                index
            };
            // Acquiring the block budget while holding db would deadlock an installer
            // holding budget and waiting to publish. No collector deletes before commit.
            if kind == ProtectionKind::Head {
                let mut reads = 0;
                crate::unixfs::validate::validate_directory(&cid, |child| {
                    if reads % self.batch_size() == 0 {
                        control.batch()?;
                    }
                    reads += 1;
                    let child_index = if child == &cid {
                        None
                    } else {
                        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                        indexed_block(&conn, child)?
                    };
                    let child_index = if child == &cid {
                        &index
                    } else {
                        let Some(ref index) = child_index else {
                            return Ok(None);
                        };
                        index
                    };
                    self.check_version(child_index.version)?;
                    let block = self.read_gc_block(child, child_index)?;
                    self.record_mark(child, ProtectionKind::Closure)?;
                    Ok(Some(block.bytes))
                })
                .map_err(|e| mark_error(&cid, e))?;
            } else {
                let block = self.read_gc_block(&cid, &index)?;
                if kind > ProtectionKind::Block {
                    todo.extend(
                        block
                            .links
                            .into_iter()
                            .map(|cid| Protection::new(cid, kind)),
                    );
                }
            }
            self.record_mark(&cid, kind)?;
        }
        Ok(())
    }

    fn read_gc_block(
        &self,
        cid: &Cid,
        index: &roots::IndexedBlock,
    ) -> Result<roots::VerifiedBlock, StoreError> {
        read_verified_index(index, &self.blocks_dir, &self.budget, cid)
            .map_err(|e| mark_error(cid, e))?
            .ok_or_else(|| StoreError::storage_failure(format!("missing indexed GC file {cid}")))
    }

    fn record_mark(&self, cid: &Cid, kind: ProtectionKind) -> Result<(), StoreError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO gc_marks VALUES (?1,?2)
             ON CONFLICT(cid) DO UPDATE SET strength=MAX(strength,excluded.strength)",
            params![cid.as_str(), kind as i64],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    fn validate_upload_metadata(conn: &Connection) -> Result<(), StoreError> {
        let invalid: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM active_uploads WHERE typeof(id)<>'integer' OR id<=0 OR typeof(cid)<>'text')
                 OR EXISTS(SELECT 1 FROM upload_staging
                               WHERE typeof(cid)<>'text' OR typeof(utc)<>'integer' OR typeof(mono)<>'integer'
                              OR utc<0 OR utc>253402300799999 OR mono<0)",
                [],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if invalid {
            return Err(StoreError::storage_failure(
                "invalid upload protection metadata",
            ));
        }
        Ok(())
    }

    fn snapshot_uploads(conn: &Connection, sample: Option<Sample>) -> Result<(), StoreError> {
        Self::validate_upload_metadata(conn)?;
        conn.execute(
            "INSERT OR IGNORE INTO gc_upload_work
             SELECT cid FROM active_uploads WHERE cid NOT IN (SELECT cid FROM gc_marks)",
            [],
        )
        .map_err(map_sqlite_err)?;
        conn.execute(
            "INSERT OR IGNORE INTO gc_upload_work
             SELECT cid FROM upload_staging WHERE (?1 IS NULL OR utc>?1 OR mono>?2)
                 AND cid NOT IN (SELECT cid FROM gc_marks)",
            params![sample.map(|s| s.utc), sample.map(|s| s.mono)],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }

    fn batch_size(&self) -> i64 {
        self.config.sweep_batch_size.clamp(1, i64::MAX as usize) as i64
    }

    fn mark_uploads(&self, control: &Cooperate<'_>) -> Result<(), StoreError> {
        loop {
            control.batch()?;
            let pending = {
                let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                read_query(
                    &conn,
                    "SELECT cid FROM gc_upload_work ORDER BY cid LIMIT ?1",
                    [self.batch_size()],
                    |r| r.get::<_, String>(0),
                )?
            };
            if pending.is_empty() {
                return Ok(());
            }
            self.mark(
                pending
                    .iter()
                    .map(|cid| Ok(Protection::new(stored_cid(cid)?, ProtectionKind::Block)))
                    .collect::<Result<_, StoreError>>()?,
                control,
            )?;
            let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            let tx = conn.transaction().map_err(map_sqlite_err)?;
            {
                let mut stmt = tx
                    .prepare_cached("DELETE FROM gc_upload_work WHERE cid=?1")
                    .map_err(map_sqlite_err)?;
                for cid in pending {
                    stmt.execute([cid]).map_err(map_sqlite_err)?;
                }
            }
            tx.commit().map_err(map_sqlite_err)?;
        }
    }

    #[cfg(feature = "fault-injection")]
    fn marked_cids(&self) -> Result<HashSet<String>, StoreError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        Ok(
            read_query(&conn, "SELECT cid FROM gc_marks", [], |r| r.get(0))?
                .into_iter()
                .collect(),
        )
    }

    pub(super) fn collect(
        &self,
        hooks: &dyn GcHooks,
        stop: Option<&AtomicBool>,
    ) -> (GcReport, Result<GcCompletion, StoreError>) {
        let _gc = self.gc_lock.lock().unwrap_or_else(|e| e.into_inner());
        let reset = ActiveReset(&self.gc_active);
        let control = Cooperate {
            stop,
            ..Cooperate::default()
        };
        let mut report = GcReport::default();
        let result = self.collect_cycle(hooks, &control, &mut report);
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        drop(reset);
        *self.barrier.lock().unwrap_or_else(|e| e.into_inner()) = Barrier::default();
        let cleanup = conn.execute_batch(DROP_PLAN).map_err(map_sqlite_err);
        let result = if control.interrupted.get() {
            Ok(GcCompletion::Stopped)
        } else {
            result
        };
        (report, result.and_then(|status| cleanup.map(|()| status)))
    }

    fn collect_cycle(
        &self,
        hooks: &dyn GcHooks,
        control: &Cooperate<'_>,
        report: &mut GcReport,
    ) -> Result<GcCompletion, StoreError> {
        control.check()?;
        let (generation, sample, protections) = {
            let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
            conn.execute_batch(DROP_PLAN).map_err(map_sqlite_err)?;
            conn.execute_batch(PLAN).map_err(map_sqlite_err)?;
            let generation = self
                .gc_generation
                .load(Ordering::SeqCst)
                .checked_add(1)
                .filter(|&gen| gen < i64::MAX as u64)
                .ok_or_else(|| StoreError::storage_failure("GC generation exhausted"))?;
            schema::set_meta(&conn, "gc_generation", generation)?;
            self.gc_generation.store(generation, Ordering::SeqCst);
            report.generation = generation;
            let sample = self.check_gc_clock(&mut conn)?;
            *self.barrier.lock().unwrap_or_else(|e| e.into_inner()) = Barrier::default();
            self.gc_active.store(true, Ordering::SeqCst);
            let protections = self.collect_roots(&conn, sample)?;
            Self::snapshot_uploads(&conn, sample)?;
            (generation, sample, protections)
        };
        hooks.on_mark_started(generation);
        self.mark(protections, control)?;
        self.mark_uploads(control)?;
        #[cfg(feature = "fault-injection")]
        hooks.on_initial_mark(generation, &self.marked_cids()?);

        let (committed, deleted) =
            self.plan_collection(sample.is_some(), hooks, report, control)?;
        if deleted != 0 {
            hooks.on_after_logical_delete(generation);
            if self.fault() == FaultPoint::BetweenGcLogicalDeleteAndUnlink {
                return Err(StoreError::storage_failure(
                    "simulated crash between GC logical delete and physical unlink",
                ));
            }
        }
        if committed {
            self.replay_pending(report, control)
        } else {
            Ok(GcCompletion::Frozen)
        }
    }

    fn plan_collection(
        &self,
        mut clock_trusted: bool,
        hooks: &dyn GcHooks,
        report: &mut GcReport,
        control: &Cooperate<'_>,
    ) -> Result<(bool, usize), StoreError> {
        let mut cursor = None;
        let mut batch = 0;
        loop {
            control.batch()?;
            if clock_trusted {
                hooks.on_before_sweep_batch(report.generation, batch);
            }
            loop {
                control.check()?;
                let drained = {
                    let mut barrier = self.barrier.lock().unwrap_or_else(|e| e.into_inner());
                    std::mem::take(&mut barrier.requests)
                };
                if !drained.is_empty() {
                    #[cfg(feature = "fault-injection")]
                    let roots: Vec<_> = drained.iter().map(|p| p.cid.clone()).collect();
                    self.mark(drained, control)?;
                    #[cfg(feature = "fault-injection")]
                    hooks.on_barrier_drained(report.generation, &roots, &self.marked_cids()?);
                    continue;
                }
                let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                let sample = if clock_trusted {
                    self.check_gc_clock(&mut conn)?
                } else {
                    None
                };
                clock_trusted = sample.is_some();
                if !self
                    .barrier
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .requests
                    .is_empty()
                {
                    continue;
                }
                if let Some(sample) = sample {
                    if let Some(next) =
                        self.plan_page(&mut conn, cursor.as_deref(), report.generation)?
                    {
                        cursor = Some(next);
                        batch += 1;
                        break;
                    }
                    // Upload blocks use a disk-backed barrier. The last snapshot and
                    // the decision must share the same db critical section.
                    Self::snapshot_uploads(&conn, Some(sample))?;
                } else {
                    Self::snapshot_uploads(&conn, None)?;
                }
                let uploads: bool = conn
                    .query_row("SELECT EXISTS(SELECT 1 FROM gc_upload_work)", [], |r| {
                        r.get(0)
                    })
                    .map_err(map_sqlite_err)?;
                if uploads {
                    drop(conn);
                    self.mark_uploads(control)?;
                    continue;
                }
                (report.marked_blocks, report.skipped_new_blocks) = conn
                    .query_row(
                        "SELECT (SELECT COUNT(*) FROM gc_marks),
                            (SELECT COUNT(*) FROM blocks WHERE generation=?1)",
                        [report.generation],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .map_err(map_sqlite_err)?;
                let result = match sample {
                    Some(sample) => (
                        true,
                        self.commit_plan(&mut conn, sample, report.generation)?,
                    ),
                    None => (false, 0),
                };
                self.gc_active.store(false, Ordering::SeqCst);
                return Ok(result);
            }
        }
    }

    fn plan_page(
        &self,
        conn: &mut Connection,
        cursor: Option<&str>,
        generation: u64,
    ) -> Result<Option<String>, StoreError> {
        let (query, key) = if let Some(cursor) = cursor {
            ("SELECT cid,storage_version,size,generation,codec FROM blocks WHERE cid>?1 ORDER BY cid LIMIT ?2", cursor)
        } else {
            (
                "SELECT cid,storage_version,size,generation,codec FROM blocks ORDER BY cid LIMIT ?2",
                "",
            )
        };
        let rows = read_query(conn, query, params![key, self.batch_size()], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, u64>(1)?,
                r.get::<_, usize>(2)?,
                r.get::<_, u64>(3)?,
                r.get::<_, u64>(4)?,
            ))
        })?;
        if rows.is_empty() {
            return Ok(None);
        }
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        {
            let mut insert = tx.prepare_cached(
                "INSERT INTO gc_candidates SELECT ?1,?2 WHERE ?2 NOT IN (SELECT cid FROM gc_marks)",
            ).map_err(map_sqlite_err)?;
            for (cid, version, size, born, codec) in &rows {
                let parsed = stored_cid(cid)?;
                self.check_version(*version)?;
                if *size > MAX_BLOCK_BYTES
                    || *born == 0
                    || *born > generation
                    || *codec != parsed.codec()
                {
                    return Err(StoreError::storage_failure("invalid GC candidate metadata"));
                }
                if *born < generation {
                    insert
                        .execute(params![version, cid])
                        .map_err(map_sqlite_err)?;
                }
            }
        }
        tx.commit().map_err(map_sqlite_err)?;
        Ok(rows.into_iter().last().map(|(cid, ..)| cid))
    }

    fn commit_plan(
        &self,
        conn: &mut Connection,
        sample: Sample,
        generation: u64,
    ) -> Result<usize, StoreError> {
        self.validate_pending(conn)?;
        let duplicate: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blocks GROUP BY storage_version HAVING COUNT(*)>1)",
                [],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        if duplicate {
            return Err(StoreError::storage_failure("duplicate live block version"));
        }
        let tx = conn.transaction().map_err(map_sqlite_err)?;
        tx.execute(
            "DELETE FROM gc_candidates WHERE cid IN (SELECT cid FROM gc_marks)
                 OR cid IN (SELECT cid FROM active_uploads)
                 OR cid IN (SELECT cid FROM upload_staging WHERE utc>?1 OR mono>?2)
                 OR NOT EXISTS(SELECT 1 FROM blocks b WHERE b.cid=gc_candidates.cid
                                AND b.storage_version=gc_candidates.storage_version AND b.generation<?3)",
            params![sample.utc, sample.mono, generation],
        ).map_err(map_sqlite_err)?;
        let inserted = tx.execute(
            "INSERT INTO pending_unlinks(storage_version,cid,size)
                 SELECT c.storage_version,c.cid,b.size FROM gc_candidates c JOIN blocks b USING(cid)",
            [],
        ).map_err(map_sqlite_err)?;
        tx.execute(
            "DELETE FROM block_links WHERE parent_cid IN (SELECT cid FROM gc_candidates)",
            [],
        )
        .map_err(map_sqlite_err)?;
        let deleted = tx
            .execute(
                "DELETE FROM blocks WHERE cid IN (SELECT cid FROM gc_candidates)",
                [],
            )
            .map_err(map_sqlite_err)?;
        if deleted != inserted {
            return Err(StoreError::storage_failure("GC candidate count changed"));
        }
        let mut expired = Vec::new();
        for (table, prefix) in [("staged", "s"), ("old_heads", "h")] {
            for (cid, expiry) in read_query(
                &tx,
                &format!("SELECT cid,expires_utc_ms FROM {table} WHERE expires_utc_ms<=?1"),
                [sample.utc],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)),
            )? {
                let key = format!("{prefix}:{cid}");
                if self.is_deadline_expired(Some(sample), &key, expiry) {
                    tx.execute(&format!("DELETE FROM {table} WHERE cid=?1"), [&cid])
                        .map_err(map_sqlite_err)?;
                    expired.push(key);
                }
            }
        }
        tx.execute(
            "DELETE FROM upload_staging WHERE utc<=?1 AND mono<=?2",
            params![sample.utc, sample.mono],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        let mut deadlines = self
            .mono_deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for key in expired {
            deadlines.remove(&key);
        }
        Ok(deleted)
    }

    fn check_version(&self, version: u64) -> Result<(), StoreError> {
        if version == 0 || version >= self.next_storage_version.load(Ordering::SeqCst) {
            return Err(StoreError::storage_failure("invalid GC storage version"));
        }
        Ok(())
    }

    fn validate_pending(&self, conn: &Connection) -> Result<(), StoreError> {
        let conflict: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM blocks b JOIN pending_unlinks p USING(storage_version))",
            [], |r| r.get(0),
        ).map_err(map_sqlite_err)?;
        if conflict {
            return Err(StoreError::storage_failure(
                "pending unlink conflicts with a live block version",
            ));
        }
        let mut stmt = conn
            .prepare("SELECT storage_version,cid,size FROM pending_unlinks")
            .map_err(map_sqlite_err)?;
        let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
        while let Some(row) = rows.next().map_err(map_sqlite_err)? {
            self.check_version(row.get(0).map_err(map_sqlite_err)?)?;
            stored_cid(&row.get::<_, String>(1).map_err(map_sqlite_err)?)?;
            if row.get::<_, usize>(2).map_err(map_sqlite_err)? > MAX_BLOCK_BYTES {
                return Err(StoreError::storage_failure("invalid pending block size"));
            }
        }
        Ok(())
    }

    fn reclaim(&self, cid: &Cid, version: u64) -> Result<UnlinkOutcome, StoreError> {
        let path = block_file_path(&self.blocks_dir, cid, version);
        let shard = path.parent().expect("version path has a shard");
        for dir in [&self.blocks_dir, shard] {
            match fs::symlink_metadata(dir) {
                Ok(meta) if meta.is_dir() => {}
                Ok(_) => {
                    return Err(StoreError::storage_failure(
                        "invalid pending block directory",
                    ))
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound && dir == shard => {
                    #[cfg(not(windows))]
                    sync_dir(&self.blocks_dir)?;
                    return Ok(UnlinkOutcome::AlreadyAbsent);
                }
                Err(e) => return Err(e.into()),
            }
        }
        let outcome = match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => match fs::remove_file(&path) {
                Ok(()) => UnlinkOutcome::Removed(meta.len()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => UnlinkOutcome::AlreadyAbsent,
                Err(e) => return Err(e.into()),
            },
            Ok(_) => {
                return Err(StoreError::storage_failure(
                    "pending block is not a regular file",
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => UnlinkOutcome::AlreadyAbsent,
            Err(e) => return Err(e.into()),
        };
        #[cfg(not(windows))]
        sync_dir(shard)?;
        Ok(outcome)
    }

    fn replay_pending(
        &self,
        report: &mut GcReport,
        control: &Cooperate<'_>,
    ) -> Result<GcCompletion, StoreError> {
        loop {
            control.batch()?;
            let pending = {
                let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                if self.check_gc_clock(&mut conn)?.is_none() {
                    return Ok(GcCompletion::Frozen);
                }
                read_query(&conn, "SELECT storage_version,cid FROM pending_unlinks ORDER BY storage_version LIMIT ?1",
                    [self.batch_size()], |r| Ok((r.get::<_, u64>(0)?, r.get::<_, String>(1)?)))?
            };
            if pending.is_empty() {
                return Ok(GcCompletion::Complete);
            }
            for (version, cid) in pending {
                let outcome = self.reclaim(&stored_cid(&cid)?, version)?;
                let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                if conn
                    .execute(
                        "DELETE FROM pending_unlinks WHERE storage_version=?1 AND cid=?2",
                        params![version, cid],
                    )
                    .map_err(map_sqlite_err)?
                    != 1
                {
                    return Err(StoreError::storage_failure(
                        "pending unlink acknowledgement did not match",
                    ));
                }
                if let UnlinkOutcome::Removed(bytes) = outcome {
                    report.swept_blocks = report
                        .swept_blocks
                        .checked_add(1)
                        .ok_or_else(|| StoreError::storage_failure("GC block count overflow"))?;
                    report.reclaimed_bytes = report
                        .reclaimed_bytes
                        .checked_add(bytes)
                        .ok_or_else(|| StoreError::storage_failure("GC byte count overflow"))?;
                }
            }
        }
    }

    pub(super) fn run_recovery(&self, trusted_clock: bool) -> Result<(), StoreError> {
        self.anchor_staging()?;
        self.stage_cids(StageSource::Recovery, &[])?;
        for entry in fs::read_dir(&self.tmp_dir)? {
            fs::remove_file(entry?.path())?;
        }
        if trusted_clock {
            let protections = {
                let mut conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
                let Some(sample) = self.check_gc_clock(&mut conn)? else {
                    return Ok(());
                };
                let pending: bool = conn
                    .query_row("SELECT EXISTS(SELECT 1 FROM pending_unlinks)", [], |r| {
                        r.get(0)
                    })
                    .map_err(map_sqlite_err)?;
                if !pending {
                    return Ok(());
                }
                self.validate_pending(&conn)?;
                conn.execute_batch(PLAN).map_err(map_sqlite_err)?;
                Self::snapshot_uploads(&conn, Some(sample))?;
                self.collect_roots(&conn, Some(sample))?
            };
            let control = Cooperate::default();
            self.mark(protections, &control)?;
            self.mark_uploads(&control)?;
            self.db
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .execute_batch(DROP_PLAN)
                .map_err(map_sqlite_err)?;
            self.replay_pending(&mut GcReport::default(), &control)?;
        }
        Ok(())
    }

    fn anchor_staging(&self) -> Result<(), StoreError> {
        let conn = self.db.lock().unwrap_or_else(|e| e.into_inner());
        Self::validate_upload_metadata(&conn)?;
        // On guarded startup use the last trusted UTC, never an untrusted forward
        // jump, to reconstruct elapsed-time protection in the new process.
        let utc = schema::meta(&conn, "clock_high_utc_ms")?
            .and_then(|value| value.parse::<i64>().ok())
            .ok_or_else(|| StoreError::storage_failure("missing staging clock anchor"))?;
        let utc = checked_utc(utc)?;
        let mono = self.clock.now_monotonic_millis();
        let mut deadlines = self
            .mono_deadlines
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (cid, expiry) in read_query(&conn, "SELECT cid,expires_utc_ms FROM staged", [], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })? {
            let expiry = checked_utc(expiry)?;
            if expiry > utc {
                let deadline = mono
                    .checked_add((expiry - utc) as u64)
                    .ok_or_else(|| StoreError::storage_failure("staging clock anchor overflow"))?;
                deadlines.insert(format!("s:{cid}"), deadline);
            }
        }
        let remaining: i64 = conn
            .query_row(
                "SELECT MAX(0,COALESCE(MAX(utc)-?1,0)) FROM upload_staging",
                [utc],
                |r| r.get(0),
            )
            .map_err(map_sqlite_err)?;
        mono.checked_add(remaining as u64)
            .filter(|&mono| mono <= i64::MAX as u64)
            .ok_or_else(|| StoreError::storage_failure("upload clock anchor overflow"))?;
        conn.execute(
            "UPDATE upload_staging SET mono=?1+MAX(0,utc-?2)",
            params![mono, utc],
        )
        .map_err(map_sqlite_err)?;
        Ok(())
    }
}

fn mark_error(cid: &Cid, e: StoreError) -> StoreError {
    StoreError::storage_failure(format!(
        "GC protection validation failed for {cid}: {}",
        e.code()
    ))
}
