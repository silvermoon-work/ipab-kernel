use rusqlite::{OpenFlags, TransactionBehavior};

use super::*;

// Keep this layout identical to the unversioned single-root layout.
const SHARED: &str = "
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE blocks (
    cid TEXT PRIMARY KEY, codec INTEGER NOT NULL, size INTEGER NOT NULL,
    storage_version INTEGER NOT NULL, generation INTEGER NOT NULL
);
CREATE TABLE block_links (
    parent_cid TEXT NOT NULL, child_cid TEXT NOT NULL, PRIMARY KEY (parent_cid, child_cid)
);
CREATE TABLE staged (cid TEXT PRIMARY KEY, is_closure INTEGER NOT NULL, expires_utc_ms INTEGER NOT NULL);
CREATE TABLE old_heads (cid TEXT PRIMARY KEY, expires_utc_ms INTEGER NOT NULL);
CREATE TABLE pending_unlinks (storage_version INTEGER PRIMARY KEY, cid TEXT NOT NULL, size INTEGER NOT NULL);
CREATE TABLE active_uploads (id INTEGER NOT NULL, cid TEXT NOT NULL, PRIMARY KEY (id, cid));
CREATE INDEX active_by_cid ON active_uploads(cid);
CREATE TABLE upload_staging (cid TEXT PRIMARY KEY, utc INTEGER NOT NULL, mono INTEGER NOT NULL);
";

const ROOTS: &str = "
CREATE TABLE roots (
    root_id TEXT PRIMARY KEY COLLATE BINARY NOT NULL,
    head_cid TEXT NOT NULL CHECK(typeof(head_cid)='text' AND length(head_cid)>0),
    expires_utc_ms INTEGER,
    lease_ms INTEGER,
    CHECK (root_id='main' OR (
        length(CAST(root_id AS BLOB))=36 AND length(root_id)=36 AND
        root_id GLOB '????????-????-4???-[89ab]???-????????????' AND
        length(replace(root_id,'-',''))=32 AND
        replace(root_id,'-','') NOT GLOB '*[^0-9a-f]*')),
    CHECK ((expires_utc_ms IS NULL AND lease_ms IS NULL) OR (
        root_id<>'main' AND typeof(expires_utc_ms)='integer' AND
        expires_utc_ms BETWEEN 0 AND 253402300799999 AND
        typeof(lease_ms)='integer' AND lease_ms BETWEEN 1000 AND 900000))
);
CREATE INDEX roots_expiry ON roots(expires_utc_ms) WHERE expires_utc_ms IS NOT NULL;
CREATE TRIGGER roots_keep_main BEFORE DELETE ON roots WHEN OLD.root_id='main'
    BEGIN SELECT RAISE(ABORT,'immutable main'); END;
CREATE TRIGGER roots_no_replace_main BEFORE INSERT ON roots
    WHEN NEW.root_id='main' AND EXISTS(SELECT 1 FROM roots WHERE root_id='main')
    BEGIN SELECT RAISE(ABORT,'immutable main'); END;
CREATE TRIGGER roots_keep_id BEFORE UPDATE OF root_id ON roots WHEN NEW.root_id<>OLD.root_id
    BEGIN SELECT RAISE(ABORT,'immutable root id'); END;
CREATE TABLE issued_root_ids(root_id TEXT PRIMARY KEY COLLATE BINARY NOT NULL) WITHOUT ROWID;
";

pub(super) fn meta(conn: &Connection, key: &str) -> Result<Option<String>, StoreError> {
    conn.query_row("SELECT value FROM meta WHERE key=?1", [key], |r| r.get(0))
        .optional()
        .map_err(map_sqlite_err)
}

pub(super) fn set_meta(
    conn: &Connection,
    key: &str,
    value: impl ToString,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO meta(key,value) VALUES (?1,?2)
         ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        params![key, value.to_string()],
    )
    .map_err(map_sqlite_err)?;
    Ok(())
}

fn layout(conn: &Connection) -> Result<BTreeMap<String, String>, StoreError> {
    let mut stmt = conn
        .prepare("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")
        .map_err(map_sqlite_err)?;
    let rows = stmt
        .query_map([], |r| {
            let sql: String = r.get(1)?;
            // SQLite preserves DDL formatting (but strips IF NOT EXISTS).
            Ok((r.get(0)?, sql.split_whitespace().collect()))
        })
        .map_err(map_sqlite_err)?;
    rows.collect::<Result<_, _>>().map_err(map_sqlite_err)
}

fn verify_layout(conn: &Connection, versioned: bool) -> Result<(), StoreError> {
    let expected = Connection::open_in_memory().map_err(map_sqlite_err)?;
    expected.execute_batch(SHARED).map_err(map_sqlite_err)?;
    if versioned {
        expected.execute_batch(ROOTS).map_err(map_sqlite_err)?;
    }
    if layout(conn)? != layout(&expected)? {
        return Err(StoreError::storage_failure(
            "unexpected metadata schema layout",
        ));
    }
    let check: String = conn
        .pragma_query_value(None, "integrity_check", |r| r.get(0))
        .map_err(map_sqlite_err)?;
    if check != "ok" {
        return Err(StoreError::storage_failure(
            "metadata integrity check failed",
        ));
    }
    Ok(())
}

fn connect(state_dir: &FsPath, fresh: bool) -> Result<Connection, StoreError> {
    let path = state_dir.join("metadata.db");
    if fresh {
        // Claim initialization before creating block directories or touching SQLite.
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        fs::create_dir(state_dir.join("blocks"))?;
        fs::create_dir(state_dir.join("tmp"))?;
        #[cfg(not(windows))]
        sync_dir(state_dir)?;
    } else if !fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() > 0) {
        return Err(StoreError::storage_failure(
            "missing or empty metadata database",
        ));
    }
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE)
        .map_err(map_sqlite_err)?;
    conn.execute_batch(
        "PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
         PRAGMA recursive_triggers=ON; PRAGMA busy_timeout=5000;",
    )
    .map_err(map_sqlite_err)?;
    if fresh {
        conn.execute_batch("PRAGMA journal_mode=WAL;")
            .map_err(map_sqlite_err)?;
    }
    let journal: String = conn
        .pragma_query_value(None, "journal_mode", |r| r.get(0))
        .map_err(map_sqlite_err)?;
    let sync: i64 = conn
        .pragma_query_value(None, "synchronous", |r| r.get(0))
        .map_err(map_sqlite_err)?;
    if journal != "wal" || sync != 2 {
        return Err(StoreError::storage_failure("SQLite WAL/FULL unavailable"));
    }
    Ok(conn)
}

fn counters(conn: &Connection) -> Result<(u64, u64), StoreError> {
    let read = |key| {
        meta(conn, key)?
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|&v| v > 0 && v < i64::MAX)
            .ok_or_else(|| StoreError::storage_failure(format!("invalid metadata counter {key}")))
    };
    let generation = read("gc_generation")?;
    let version = read("next_storage_version")?;
    let invalid: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM blocks WHERE storage_version<=0 OR storage_version>=?1
                             OR generation<=0 OR generation>?2)
             OR EXISTS(SELECT 1 FROM pending_unlinks WHERE storage_version<=0 OR storage_version>=?1)
             OR EXISTS(SELECT 1 FROM pending_unlinks JOIN blocks USING(storage_version))
             OR EXISTS(SELECT 1 FROM blocks GROUP BY storage_version HAVING COUNT(*)>1)",
        params![version, generation], |r| r.get(0),
    ).map_err(map_sqlite_err)?;
    if invalid {
        return Err(StoreError::storage_failure(
            "metadata storage versions or generations conflict",
        ));
    }
    Ok((generation as u64, version as u64))
}

pub(super) struct Opened {
    pub conn: Connection,
    pub fresh: bool,
    pub generation: u64,
    pub version: u64,
    pub high: i64,
    pub forward_ceiling: Option<i64>,
}

pub(super) fn check_directories(state_dir: &FsPath) -> Result<(), StoreError> {
    for name in ["blocks", "tmp"] {
        let valid = fs::metadata(state_dir.join(name)).is_ok_and(|m| m.is_dir());
        if !valid {
            return Err(StoreError::storage_failure(
                "missing store block or temporary directory",
            ));
        }
    }
    Ok(())
}

pub(super) fn open(state_dir: &FsPath, now: i64) -> Result<Opened, StoreError> {
    let fresh = match fs::read_dir(state_dir) {
        Ok(mut entries) => entries.next().transpose()?.is_none(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(state_dir)?;
            #[cfg(not(windows))]
            if let Some(parent) = state_dir.parent() {
                sync_dir(if parent.as_os_str().is_empty() {
                    FsPath::new(".")
                } else {
                    parent
                })?;
            }
            fs::read_dir(state_dir)?.next().transpose()?.is_none()
        }
        Err(e) => return Err(e.into()),
    };
    let conn = connect(state_dir, fresh)?;
    check_directories(state_dir)?;
    let (generation, version, high) = if fresh {
        roots::checked_utc(now)?;
        conn.execute_batch(SHARED).map_err(map_sqlite_err)?;
        (1, 1, now)
    } else {
        match meta(&conn, "schema_version")?.as_deref() {
            Some("2") => verify_layout(&conn, true)?,
            None => {
                legacy_head(&conn)?;
                return Err(StoreError::storage_failure(
                    "single-root database requires offline migration",
                ));
            }
            Some(_) => {
                return Err(StoreError::storage_failure(
                    "unknown metadata schema version",
                ))
            }
        }
        if meta(&conn, "head_cid")?.is_some() {
            return Err(StoreError::storage_failure(
                "obsolete head_cid in versioned metadata",
            ));
        }
        let high = meta(&conn, "clock_high_utc_ms")?
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| {
                StoreError::storage_failure("invalid persistent clock high-water mark")
            })?;
        roots::checked_utc(high)?;
        let (generation, version) = counters(&conn)?;
        (generation, version, high)
    };
    let forward_ceiling = meta(&conn, "clock_guard_ceiling_utc_ms")?
        .map(|value| {
            value
                .parse::<i64>()
                .ok()
                .filter(|v| *v >= high && *v < 253_402_300_799_999)
                .ok_or_else(|| StoreError::storage_failure("invalid clock guard ceiling"))
        })
        .transpose()?;
    Ok(Opened {
        conn,
        fresh,
        generation,
        version,
        high,
        forward_ceiling,
    })
}

fn legacy_head(conn: &Connection) -> Result<Cid, StoreError> {
    verify_layout(conn, false)?;
    counters(conn)?;
    if meta(conn, "clock_high_utc_ms")?.is_some()
        || meta(conn, "clock_guard_ceiling_utc_ms")?.is_some()
        || meta(conn, "schema_version")?.is_some()
    {
        return Err(StoreError::storage_failure("mixed single-root metadata"));
    }
    let head = meta(conn, "head_cid")?
        .ok_or_else(|| StoreError::storage_failure("missing legacy head_cid"))?;
    Cid::parse(&head).map_err(|_| StoreError::storage_failure("invalid legacy head_cid"))
}

pub(super) fn install_roots(conn: &Connection, head: &Cid, now: i64) -> Result<(), StoreError> {
    conn.execute_batch(ROOTS).map_err(map_sqlite_err)?;
    conn.execute(
        "INSERT INTO roots(root_id,head_cid) VALUES ('main',?1)",
        [head.as_str()],
    )
    .map_err(map_sqlite_err)?;
    set_meta(conn, "clock_high_utc_ms", roots::checked_utc(now)?)?;
    set_meta(conn, "schema_version", 2)
}

impl ContentStore {
    /// Migrate the original publication store in place. Stop all readers and writers, hold the
    /// state lock, and verify a restorable backup of the entire directory before calling.
    /// To roll back, restore that complete offline backup; never open the result with old code.
    pub fn migrate_single_root(config: StoreConfig) -> Result<Cid, StoreError> {
        check_directories(&config.state_dir)?;
        let mut conn = connect(&config.state_dir, false)?;
        let budget = config
            .block_budget
            .clone()
            .unwrap_or_else(|| BlockBudget::new(DEFAULT_BLOCK_BUDGET_BYTES));
        if budget.limit() < MAX_BLOCK_BYTES {
            return Err(StoreError::invalid_request(
                "block budget cannot hold a 2 MiB block",
            ));
        }
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sqlite_err)?;
        if meta(&tx, "schema_version")?.is_some() {
            return Err(StoreError::storage_failure(
                "offline migration requires unversioned single-root metadata",
            ));
        }
        let head = legacy_head(&tx)?;
        let blocks = config.state_dir.join("blocks");
        roots::verify_durable_root(&tx, &blocks, &budget, &head)?;
        let now = config
            .clock
            .as_deref()
            .unwrap_or(&SystemClock)
            .now_utc_millis();
        install_roots(&tx, &head, now)?;
        if tx
            .execute("DELETE FROM meta WHERE key='head_cid'", [])
            .map_err(map_sqlite_err)?
            != 1
            || StoreInner::read_head(&tx)? != head
        {
            return Err(StoreError::storage_failure(
                "migration head verification failed",
            ));
        }
        #[cfg(feature = "fault-injection")]
        config.root_checkpoint(roots::RootCheckpoint::MigrationBeforeCommit);
        tx.commit().map_err(map_sqlite_err)?;
        #[cfg(feature = "fault-injection")]
        config.root_checkpoint(roots::RootCheckpoint::MigrationAfterCommit);
        Ok(head)
    }
}
