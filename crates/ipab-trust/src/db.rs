//! Physically isolated SQLite trust database with WAL and `synchronous=FULL` (ADR-0002, §7.3).

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ipab_protocol::{
    parse_decision_jws, parse_roster_jws, Authority, Bytes, Decision, DecisionAction, ErrorCode,
    Evidence, KeyId, ParsedJws, PublicJwk, Roster, Signed, TrustApplyResponse,
    TrustEvaluateRequest, TrustListRequest, Verdict, U64,
};
use rusqlite::{
    params, Connection, OpenFlags, OptionalExtension, Transaction, TransactionBehavior,
};

use crate::barrier::{compute_barrier, RevocationEntry};
use crate::decision::{
    compare_decision_counter, validate_decision_against_roster, DecisionOutcome,
};
use crate::error::{TrustError, TrustResult};
use crate::jws::{jwk_thumbprint, parse_and_verify_roster_jws, verify_decision_jws};
use crate::roster::{validate_roster_transition, RosterTransition};

/// Filename of the isolated trust SQLite database inside the trust directory.
pub const TRUST_DB_FILENAME: &str = "trust.sqlite3";

const ACTION_REVOKE: i64 = 0;
const ACTION_APPROVE: i64 = 1;
const GLOBAL_SCOPE: &str = "";

const SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS authority_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    root_id TEXT NOT NULL,
    generation BLOB NOT NULL CHECK (length(generation) = 8),
    epoch BLOB NOT NULL CHECK (length(epoch) = 8),
    roster_jws TEXT,
    revision BLOB NOT NULL CHECK (length(revision) = 8),
    evidence_count INTEGER NOT NULL DEFAULT 0 CHECK (evidence_count >= 0)
);

CREATE TABLE IF NOT EXISTS decisions (
    epoch BLOB NOT NULL CHECK (length(epoch) = 8),
    app_cid TEXT NOT NULL,
    scope TEXT NOT NULL,
    issuer TEXT NOT NULL COLLATE BINARY,
    action INTEGER NOT NULL CHECK (action IN (0, 1)),
    counter BLOB NOT NULL CHECK (length(counter) = 8),
    barrier BLOB,
    signed_jws TEXT NOT NULL,
    PRIMARY KEY (epoch, app_cid, scope, issuer, action)
);

CREATE INDEX IF NOT EXISTS idx_decisions_list
    ON decisions (epoch, app_cid, scope, issuer COLLATE BINARY, action);
";

fn u64_to_be(v: U64) -> [u8; 8] {
    v.get().to_be_bytes()
}

fn u64_from_be(bytes: &[u8]) -> TrustResult<U64> {
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| TrustError::unavailable("corrupted integer in trust database"))?;
    Ok(U64::new(u64::from_be_bytes(arr)))
}

fn map_sqlite_err(_: rusqlite::Error) -> TrustError {
    TrustError::unavailable("trust database operation failed")
}

struct AuthorityRow {
    root_id: KeyId,
    generation: U64,
    epoch: U64,
    roster: Option<Signed>,
    revision: U64,
}

impl AuthorityRow {
    fn into_authority(self) -> Authority {
        Authority {
            root: self.root_id,
            generation: self.generation,
            epoch: self.epoch,
            roster: self.roster,
        }
    }
}

struct RawAuthorityRow {
    root_str: String,
    gen_bytes: Vec<u8>,
    epoch_bytes: Vec<u8>,
    roster_str: Option<String>,
    rev_bytes: Vec<u8>,
}

fn read_authority_row(tx: &Transaction<'_>) -> TrustResult<AuthorityRow> {
    let row = tx
        .query_row(
            "SELECT root_id, generation, epoch, roster_jws, revision FROM authority_state WHERE id = 1",
            [],
            |r| {
                Ok(RawAuthorityRow {
                    root_str: r.get(0)?,
                    gen_bytes: r.get(1)?,
                    epoch_bytes: r.get(2)?,
                    roster_str: r.get(3)?,
                    rev_bytes: r.get(4)?,
                })
            },
        )
        .optional()
        .map_err(map_sqlite_err)?;

    let raw = row.ok_or_else(|| TrustError::unavailable("trust authority state is missing"))?;

    let root_id = KeyId::parse(&raw.root_str)
        .map_err(|_| TrustError::unavailable("corrupted root key id in trust database"))?;
    let generation = u64_from_be(&raw.gen_bytes)?;
    let epoch = u64_from_be(&raw.epoch_bytes)?;
    let revision = u64_from_be(&raw.rev_bytes)?;
    let roster = match raw.roster_str {
        Some(s) => Some(
            Signed::parse(&s)
                .map_err(|_| TrustError::unavailable("corrupted roster JWS in trust database"))?,
        ),
        None => None,
    };

    Ok(AuthorityRow {
        root_id,
        generation,
        epoch,
        roster,
        revision,
    })
}

fn parse_stored_roster(signed: &Signed) -> TrustResult<Roster> {
    parse_roster_jws(signed)
        .map(|p| p.payload)
        .map_err(|_| TrustError::unavailable("corrupted stored roster in trust database"))
}

fn parse_stored_decision(raw: &str) -> TrustResult<Decision> {
    let signed = Signed::parse(raw)
        .map_err(|_| TrustError::unavailable("corrupted stored decision in trust database"))?;
    parse_decision_jws(&signed)
        .map(|p| p.payload)
        .map_err(|_| TrustError::unavailable("corrupted stored decision in trust database"))
}

fn next_revision(rev: U64) -> TrustResult<U64> {
    rev.get()
        .checked_add(1)
        .map(U64::new)
        .ok_or_else(|| TrustError::unavailable("trust revision counter overflow"))
}

// SQLite's integrity check does not bind the indexed columns to the signed credentials.
fn verify_snapshot(tx: &Transaction<'_>, root: &PublicJwk, root_id: &KeyId) -> TrustResult<()> {
    let invalid = || TrustError::unavailable("inconsistent persisted trust state");
    let row = read_authority_row(tx)?;
    let expected: u64 = tx
        .query_row(
            "SELECT evidence_count FROM authority_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .map_err(map_sqlite_err)?;
    let roster = match row.roster {
        Some(signed) => {
            let roster = parse_and_verify_roster_jws(signed.as_str(), root, root_id)
                .map_err(|_| invalid())?
                .payload;
            if roster.generation != row.generation
                || roster.epoch != row.epoch
                || row.revision.get() <= expected
            {
                return Err(invalid());
            }
            Some(roster)
        }
        None if row.generation == U64::ZERO
            && row.epoch == U64::ZERO
            && row.revision == U64::ZERO =>
        {
            None
        }
        None => return Err(invalid()),
    };
    let mut stmt = tx
        .prepare(
            "SELECT epoch, app_cid, scope, issuer, action, counter, barrier, signed_jws
         FROM decisions",
        )
        .map_err(map_sqlite_err)?;
    let mut rows = stmt.query([]).map_err(map_sqlite_err)?;
    let mut count = 0;
    while let Some(record) = rows.next().map_err(map_sqlite_err)? {
        let roster = roster.as_ref().ok_or_else(invalid)?;
        let signed = Signed::parse(&record.get::<_, String>(7).map_err(map_sqlite_err)?)
            .map_err(|_| invalid())?;
        let parsed = parse_decision_jws(&signed).map_err(|_| invalid())?;
        let key =
            validate_decision_against_roster(&parsed, roster, root_id).map_err(|_| invalid())?;
        verify_decision_jws(&parsed, &key).map_err(|_| invalid())?;
        let payload = &parsed.payload;
        let (action, counter, barrier) = match &payload.action {
            DecisionAction::Revoke { counter } => (ACTION_REVOKE, *counter, None),
            DecisionAction::Approve { counter, barrier } => {
                (ACTION_APPROVE, *counter, Some(barrier.as_slice()))
            }
        };
        if record.get::<_, Vec<u8>>(0).map_err(map_sqlite_err)? != u64_to_be(payload.epoch)
            || record.get::<_, String>(1).map_err(map_sqlite_err)? != payload.app_cid.as_str()
            || record.get::<_, String>(2).map_err(map_sqlite_err)?
                != payload
                    .device_id
                    .as_ref()
                    .map_or(GLOBAL_SCOPE, |id| id.as_str())
            || record.get::<_, String>(3).map_err(map_sqlite_err)? != parsed.header.kid.as_str()
            || record.get::<_, i64>(4).map_err(map_sqlite_err)? != action
            || record.get::<_, Vec<u8>>(5).map_err(map_sqlite_err)? != u64_to_be(counter)
            || record
                .get::<_, Option<Vec<u8>>>(6)
                .map_err(map_sqlite_err)?
                .as_deref()
                != barrier
        {
            return Err(invalid());
        }
        count += 1;
    }
    if count != expected {
        return Err(invalid());
    }
    Ok(())
}

#[derive(Debug)]
struct State {
    conn: Connection,
    data_version: i64,
    unavailable: bool,
}

/// Physically isolated transactional trust database handle.
#[derive(Debug)]
pub struct TrustDb {
    db_path: PathBuf,
    created: bool,
    state: Mutex<State>,
    #[cfg(unix)]
    identity: (u64, u64),
}

impl TrustDb {
    /// Open or explicitly initialize the isolated trust database.
    pub fn open(trust_dir: &Path, init_if_missing: bool) -> TrustResult<Self> {
        let db_path = trust_dir.join(TRUST_DB_FILENAME);
        let existed = db_path
            .try_exists()
            .map_err(|_| TrustError::unavailable("unable to inspect trust database"))?;

        if !existed && !init_if_missing {
            return Err(TrustError::unavailable(
                "trust database does not exist; run explicit first-time initialization with a valid \
                 --init-trust --trust-root <PATH> or restore the existing isolated trust database",
            ));
        }

        if existed {
            let meta = fs::symlink_metadata(&db_path)
                .map_err(|_| TrustError::unavailable("unable to inspect trust database"))?;
            if !meta.is_file() || meta.len() == 0 {
                return Err(TrustError::unavailable(
                    "trust database is truncated or corrupted",
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 {
                    return Err(TrustError::unavailable("trust database must not be shared"));
                }
            }
        } else {
            fs::create_dir_all(trust_dir)
                .map_err(|_| TrustError::unavailable("unable to initialize trust directory"))?;
        }

        let dir = fs::symlink_metadata(trust_dir)
            .map_err(|_| TrustError::unavailable("unable to inspect trust directory"))?;
        if !dir.is_dir() || db_path.is_symlink() {
            return Err(TrustError::unavailable("invalid trust storage path"));
        }
        if !existed {
            let mut entries = fs::read_dir(trust_dir)
                .map_err(|_| TrustError::unavailable("unable to inspect trust directory"))?;
            if entries.next().is_some() {
                return Err(TrustError::unavailable(
                    "trust initialization requires an empty directory",
                ));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if !existed {
                fs::set_permissions(trust_dir, fs::Permissions::from_mode(0o700))
                    .map_err(|_| TrustError::unavailable("unable to protect trust directory"))?;
            } else if dir.permissions().mode() & 0o777 != 0o700 {
                return Err(TrustError::unavailable("trust directory must be private"));
            }
        }

        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW;
        if !existed && init_if_missing {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }

        // NOFOLLOW also rejects system aliases in ancestor paths (e.g. macOS /var).
        #[cfg(unix)]
        let sqlite_path = fs::canonicalize(trust_dir)
            .map_err(|_| TrustError::unavailable("unable to resolve trust directory"))?
            .join(TRUST_DB_FILENAME);
        #[cfg(not(unix))]
        let sqlite_path = &db_path;
        let conn = Connection::open_with_flags(sqlite_path, flags).map_err(map_sqlite_err)?;

        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = FULL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;",
        )
        .map_err(map_sqlite_err)?;

        let journal_mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(map_sqlite_err)?;
        let synchronous: i64 = conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .map_err(map_sqlite_err)?;
        if !journal_mode.eq_ignore_ascii_case("wal") || synchronous != 2 {
            return Err(TrustError::unavailable(
                "failed to enforce durable WAL synchronous=FULL mode on trust database",
            ));
        }

        let integrity: String = conn
            .pragma_query_value(None, "quick_check", |row| row.get(0))
            .map_err(map_sqlite_err)?;
        if !integrity.eq_ignore_ascii_case("ok") {
            return Err(TrustError::unavailable(
                "trust database integrity check failed",
            ));
        }

        if !existed {
            conn.execute_batch(SCHEMA_SQL).map_err(map_sqlite_err)?;
        } else {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM authority_state WHERE id = 1",
                    [],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            if count != 1 {
                return Err(TrustError::unavailable(
                    "trust database is uninitialized or corrupted",
                ));
            }
        }

        let data_version = conn
            .pragma_query_value(None, "data_version", |r| r.get(0))
            .map_err(map_sqlite_err)?;
        #[cfg(unix)]
        let identity = {
            use std::os::unix::fs::MetadataExt;
            let meta = fs::metadata(&db_path)
                .map_err(|_| TrustError::unavailable("unable to inspect trust database"))?;
            (meta.dev(), meta.ino())
        };
        Ok(Self {
            db_path,
            created: !existed,
            state: Mutex::new(State {
                conn,
                data_version,
                unavailable: false,
            }),
            #[cfg(unix)]
            identity,
        })
    }

    pub(crate) fn db_path(&self) -> &Path {
        &self.db_path
    }

    fn transaction<T>(
        &self,
        behavior: TransactionBehavior,
        operation: impl FnOnce(Transaction<'_>) -> TrustResult<T>,
    ) -> TrustResult<T> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| TrustError::unavailable("trust database lock poisoned"))?;
        if state.unavailable {
            return Err(TrustError::unavailable("trust database requires recovery"));
        }
        let result = (|| {
            let invalid = || TrustError::unavailable("trust storage changed unexpectedly");
            let meta = fs::symlink_metadata(&self.db_path).map_err(|_| invalid())?;
            if !meta.is_file() || meta.len() < 100 || meta.permissions().readonly() {
                return Err(invalid());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let dir = fs::symlink_metadata(self.db_path.parent().ok_or_else(invalid)?)
                    .map_err(|_| invalid())?;
                if !dir.is_dir()
                    || dir.mode() & 0o777 != 0o700
                    || meta.mode() & 0o600 != 0o600
                    || meta.nlink() != 1
                    || (meta.dev(), meta.ino()) != self.identity
                {
                    return Err(invalid());
                }
            }
            // A second writer invalidates the snapshot authenticated at open.
            let expected = state.data_version;
            let tx = state
                .conn
                .transaction_with_behavior(behavior)
                .map_err(map_sqlite_err)?;
            let version: i64 = tx
                .pragma_query_value(None, "data_version", |r| r.get(0))
                .map_err(map_sqlite_err)?;
            if version != expected {
                return Err(invalid());
            }
            operation(tx)
        })();
        if matches!(&result, Err(e) if e.code() == ErrorCode::TrustUnavailable) {
            state.unavailable = true;
        }
        result
    }

    pub(crate) fn ensure_root(&self, root_id: &KeyId, root: &PublicJwk) -> TrustResult<()> {
        self.transaction(TransactionBehavior::Immediate, |tx| {
            self.initialize(tx, root_id, root)
        })
    }

    fn initialize(
        &self,
        tx: Transaction<'_>,
        root_id: &KeyId,
        root: &PublicJwk,
    ) -> TrustResult<()> {
        let existing: Option<String> = tx
            .query_row(
                "SELECT root_id FROM authority_state WHERE id = 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        match existing {
            Some(stored) => {
                if stored != root_id.as_str() {
                    return Err(TrustError::unavailable(
                        "configured root key does not match trust database",
                    ));
                }
            }
            None => {
                if !self.created {
                    return Err(TrustError::unavailable(
                        "trust database is missing authority state",
                    ));
                }
                let zero = u64_to_be(U64::ZERO);
                tx.execute(
                    "INSERT INTO authority_state (id, root_id, generation, epoch, roster_jws, revision)
                     VALUES (1, ?1, ?2, ?3, NULL, ?4)",
                    params![root_id.as_str(), zero.as_slice(), zero.as_slice(), zero.as_slice()],
                )
                .map_err(map_sqlite_err)?;
            }
        }

        verify_snapshot(&tx, root, root_id)?;
        tx.commit().map_err(map_sqlite_err)
    }

    pub(crate) fn inspect(&self) -> TrustResult<Authority> {
        self.transaction(TransactionBehavior::Deferred, |tx| {
            Ok(read_authority_row(&tx)?.into_authority())
        })
    }

    pub(crate) fn revision(&self) -> TrustResult<U64> {
        self.transaction(TransactionBehavior::Deferred, |tx| {
            Ok(read_authority_row(&tx)?.revision)
        })
    }

    pub(crate) fn install_with_outcome(
        &self,
        parsed: &ParsedJws<Roster>,
        configured_root: &KeyId,
    ) -> TrustResult<(Authority, crate::TrustWriteOutcome)> {
        self.transaction(TransactionBehavior::Immediate, |tx| {
            Self::install_in(tx, parsed, configured_root)
        })
    }

    /// Perform an explicit offline cold-root rotation paired with a new signed `Roster` epoch (T07).
    ///
    /// Requires both `generation` and `epoch` to strictly advance beyond the persisted authority,
    /// atomically purges all prior-epoch decisions, and updates the persisted `root_id`.
    pub(crate) fn rotate_root(
        &self,
        parsed: &ParsedJws<Roster>,
        new_root_id: &KeyId,
    ) -> TrustResult<Authority> {
        self.transaction(TransactionBehavior::Immediate, |tx| {
            let row = read_authority_row(&tx)?;
            if parsed.payload.root != *new_root_id {
                return Err(TrustError::invalid_credential(
                    "rotation roster root does not match new cold root key",
                ));
            }
            if row.root_id == *new_root_id {
                return Err(TrustError::invalid_credential(
                    "root rotation requires a different cold root key",
                ));
            }
            if parsed.payload.epoch <= row.generation
                || parsed.payload.epoch > parsed.payload.generation
            {
                return Err(TrustError::new(
                    ErrorCode::TrustEpochConflict,
                    "root rotation requires current generation < new epoch <= new generation",
                ));
            }
            let next_rev = next_revision(row.revision)?;
            tx.execute("DELETE FROM decisions", [])
                .map_err(map_sqlite_err)?;
            tx.execute(
                "UPDATE authority_state
                 SET root_id = ?1, generation = ?2, epoch = ?3, roster_jws = ?4,
                     revision = ?5, evidence_count = 0
                 WHERE id = 1",
                params![
                    new_root_id.as_str(),
                    u64_to_be(parsed.payload.generation).as_slice(),
                    u64_to_be(parsed.payload.epoch).as_slice(),
                    parsed.compact.as_str(),
                    u64_to_be(next_rev).as_slice(),
                ],
            )
            .map_err(map_sqlite_err)?;
            let updated = read_authority_row(&tx)?;
            tx.commit().map_err(map_sqlite_err)?;
            Ok(updated.into_authority())
        })
    }

    fn install_in(
        tx: Transaction<'_>,
        parsed: &ParsedJws<Roster>,
        configured_root: &KeyId,
    ) -> TrustResult<(Authority, crate::TrustWriteOutcome)> {
        let row = read_authority_row(&tx)?;
        let current_roster = match &row.roster {
            Some(signed) => Some(parse_stored_roster(signed)?),
            None => None,
        };

        let transition =
            validate_roster_transition(current_roster.as_ref(), &parsed.payload, configured_root)?;

        if transition == RosterTransition::Idempotent {
            let outcome = crate::TrustWriteOutcome {
                changed: false,
                revision: row.revision.get(),
                epoch: row.epoch.get(),
                generation: row.generation.get(),
            };
            return Ok((row.into_authority(), outcome));
        }
        let reset = transition == RosterTransition::EpochReset;
        if reset {
            tx.execute("DELETE FROM decisions", [])
                .map_err(map_sqlite_err)?;
        }
        let next_rev = next_revision(row.revision)?;
        tx.execute(
            "UPDATE authority_state
             SET generation = ?1, epoch = ?2, roster_jws = ?3, revision = ?4,
                 evidence_count = CASE WHEN ?5 THEN 0 ELSE evidence_count END
             WHERE id = 1",
            params![
                u64_to_be(parsed.payload.generation).as_slice(),
                u64_to_be(parsed.payload.epoch).as_slice(),
                parsed.compact.as_str(),
                u64_to_be(next_rev).as_slice(),
                reset,
            ],
        )
        .map_err(map_sqlite_err)?;
        tx.commit().map_err(map_sqlite_err)?;
        let outcome = crate::TrustWriteOutcome {
            changed: true,
            revision: next_rev.get(),
            epoch: parsed.payload.epoch.get(),
            generation: parsed.payload.generation.get(),
        };
        Ok((
            Authority {
                root: configured_root.clone(),
                generation: parsed.payload.generation,
                epoch: parsed.payload.epoch,
                roster: Some(parsed.compact.clone()),
            },
            outcome,
        ))
    }

    pub(crate) fn apply_with_outcome(
        &self,
        parsed: &ParsedJws<Decision>,
        configured_root: &KeyId,
        max_general_bytes: Option<u64>,
        revocation_reserve_bytes: u64,
    ) -> TrustResult<(TrustApplyResponse, crate::TrustWriteOutcome)> {
        self.transaction(TransactionBehavior::Immediate, |tx| {
            Self::apply_in(
                tx,
                parsed,
                configured_root,
                max_general_bytes,
                revocation_reserve_bytes,
            )
        })
    }

    fn apply_in(
        tx: Transaction<'_>,
        parsed: &ParsedJws<Decision>,
        configured_root: &KeyId,
        max_general_bytes: Option<u64>,
        revocation_reserve_bytes: u64,
    ) -> TrustResult<(TrustApplyResponse, crate::TrustWriteOutcome)> {
        let row = read_authority_row(&tx)?;
        let Some(roster_signed) = &row.roster else {
            return Err(TrustError::epoch_conflict(
                "no Roster is currently installed",
                row.generation,
                row.epoch,
            ));
        };
        let roster = parse_stored_roster(roster_signed)?;

        let issuer_key = validate_decision_against_roster(parsed, &roster, configured_root)?;
        verify_decision_jws(parsed, &issuer_key)?;

        let epoch_be = u64_to_be(parsed.payload.epoch);
        let scope = parsed
            .payload
            .device_id
            .as_ref()
            .map(|id| id.as_str())
            .unwrap_or(GLOBAL_SCOPE);
        let issuer = parsed.header.kid.as_str();
        let (action_code, counter, barrier_bytes): (i64, U64, Option<&[u8]>) =
            match &parsed.payload.action {
                DecisionAction::Revoke { counter } => (ACTION_REVOKE, *counter, None),
                DecisionAction::Approve { counter, barrier } => {
                    (ACTION_APPROVE, *counter, Some(barrier.as_slice()))
                }
            };

        let existing: Option<(Vec<u8>, String)> = tx
            .query_row(
                "SELECT counter, signed_jws FROM decisions
                 WHERE epoch = ?1 AND app_cid = ?2 AND scope = ?3 AND issuer = ?4 AND action = ?5",
                params![
                    epoch_be.as_slice(),
                    parsed.payload.app_cid.as_str(),
                    scope,
                    issuer,
                    action_code,
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(map_sqlite_err)?;

        let existing_len = existing.as_ref().map(|(_, s)| s.len() as u64).unwrap_or(0);
        let outcome = match existing {
            Some((existing_counter_be, existing_jws)) => {
                let existing_counter = u64_from_be(&existing_counter_be)?;
                let existing_decision = parse_stored_decision(&existing_jws)?;
                compare_decision_counter(
                    Some((existing_counter, &existing_decision)),
                    &parsed.payload,
                )?
            }
            None => compare_decision_counter(None, &parsed.payload)?,
        };

        if outcome == DecisionOutcome::NoOp {
            let write_outcome = crate::TrustWriteOutcome {
                changed: false,
                revision: row.revision.get(),
                epoch: row.epoch.get(),
                generation: row.generation.get(),
            };
            return Ok((TrustApplyResponse { changed: false }, write_outcome));
        }

        let new_len = parsed.compact.as_str().len() as u64;
        if action_code == ACTION_APPROVE {
            if let Some(cap) = max_general_bytes {
                let current_general: i64 = tx
                    .query_row(
                        "SELECT COALESCE(SUM(length(CAST(signed_jws AS BLOB))), 0)
                         FROM decisions WHERE epoch = ?1 AND action = ?2",
                        params![epoch_be.as_slice(), ACTION_APPROVE],
                        |r| r.get(0),
                    )
                    .map_err(map_sqlite_err)?;
                let projected = (current_general as u64)
                    .saturating_sub(existing_len)
                    .saturating_add(new_len);
                if projected > cap {
                    return Err(TrustError::storage_full(
                        "general trust storage quota exhausted",
                    ));
                }
            }
        } else if max_general_bytes.is_some() {
            let current_revocations: i64 = tx
                .query_row(
                    "SELECT COALESCE(SUM(length(CAST(signed_jws AS BLOB))), 0)
                     FROM decisions WHERE epoch = ?1 AND action = ?2",
                    params![epoch_be.as_slice(), ACTION_REVOKE],
                    |r| r.get(0),
                )
                .map_err(map_sqlite_err)?;
            let projected = (current_revocations as u64)
                .saturating_sub(existing_len)
                .saturating_add(new_len);
            if projected > revocation_reserve_bytes {
                return Err(TrustError::unavailable(
                    "revocation reserve capacity exhausted",
                ));
            }
        }

        tx.execute(
            "INSERT OR REPLACE INTO decisions
                (epoch, app_cid, scope, issuer, action, counter, barrier, signed_jws)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                epoch_be.as_slice(),
                parsed.payload.app_cid.as_str(),
                scope,
                issuer,
                action_code,
                u64_to_be(counter).as_slice(),
                barrier_bytes,
                parsed.compact.as_str(),
            ],
        )
        .map_err(map_sqlite_err)?;

        let new_rev = next_revision(row.revision)?;
        tx.execute(
            "UPDATE authority_state SET revision = ?1, evidence_count = evidence_count + ?2 WHERE id = 1",
            params![u64_to_be(new_rev).as_slice(), existing_len == 0],
        )
        .map_err(map_sqlite_err)?;

        tx.commit().map_err(map_sqlite_err)?;
        let write_outcome = crate::TrustWriteOutcome {
            changed: true,
            revision: new_rev.get(),
            epoch: row.epoch.get(),
            generation: row.generation.get(),
        };
        Ok((TrustApplyResponse { changed: true }, write_outcome))
    }

    pub(crate) fn evaluate(&self, request: &TrustEvaluateRequest) -> TrustResult<Verdict> {
        self.transaction(TransactionBehavior::Deferred, |tx| {
            let row = read_authority_row(&tx)?;
            let Some(roster_signed) = &row.roster else {
                return Ok(Verdict {
                    trusted: false,
                    epoch: U64::ZERO,
                    barrier: compute_barrier(&[], &[])?,
                });
            };
            let roster = parse_stored_roster(roster_signed)?;
            let epoch_be = u64_to_be(roster.epoch);

            let global_revocations =
                load_revocations(&tx, &epoch_be, request.app_cid.as_str(), GLOBAL_SCOPE)?;
            let targeted_revocations = load_revocations(
                &tx,
                &epoch_be,
                request.app_cid.as_str(),
                request.device_id.as_str(),
            )?;
            let barrier = compute_barrier(&global_revocations, &targeted_revocations)?;

            let target_is_member = roster
                .members
                .iter()
                .any(|m| m.device_id == request.device_id);
            if !target_is_member {
                return Ok(Verdict {
                    trusted: false,
                    epoch: roster.epoch,
                    barrier,
                });
            }

            let mut valid_issuers = HashSet::with_capacity(roster.members.len());
            for member in &roster.members {
                valid_issuers.insert(jwk_thumbprint(&member.key)?.as_str().to_string());
            }

            let has_targeted_approval = has_matching_approval(
                &tx,
                &epoch_be,
                request.app_cid.as_str(),
                request.device_id.as_str(),
                &valid_issuers,
                &barrier,
            )?;

            let has_global_approval = if !has_targeted_approval && targeted_revocations.is_empty() {
                has_matching_approval(
                    &tx,
                    &epoch_be,
                    request.app_cid.as_str(),
                    GLOBAL_SCOPE,
                    &valid_issuers,
                    &barrier,
                )?
            } else {
                false
            };

            Ok(Verdict {
                trusted: has_targeted_approval || has_global_approval,
                epoch: roster.epoch,
                barrier,
            })
        })
    }

    pub(crate) fn list(&self, request: &TrustListRequest) -> TrustResult<Evidence> {
        request.validate()?;

        self.transaction(TransactionBehavior::Deferred, |tx| {
            let row = read_authority_row(&tx)?;
            if row.roster.is_none() || row.epoch == U64::ZERO {
                return Ok(Evidence {
                    epoch: row.epoch,
                    records: Vec::new(),
                    next: None,
                    revision: row.revision,
                });
            }

            let epoch_be = u64_to_be(row.epoch);
            let scope = request
                .device_id
                .as_ref()
                .map(|id| id.as_str())
                .unwrap_or(GLOBAL_SCOPE);
            let after_str = request.after.as_ref().map(|k| k.as_str());
            let limit_usize = request.limit.get() as usize;
            let fetch_limit = (limit_usize + 1) as i64;

            let mut stmt = tx
                .prepare(
                    "SELECT DISTINCT issuer
                 FROM decisions
                 WHERE epoch = ?1 AND app_cid = ?2 AND scope = ?3
                   AND (?4 IS NULL OR issuer > ?4)
                 ORDER BY issuer COLLATE BINARY ASC
                 LIMIT ?5",
                )
                .map_err(map_sqlite_err)?;

            let issuer_rows = stmt
                .query_map(
                    params![
                        epoch_be.as_slice(),
                        request.app_cid.as_str(),
                        scope,
                        after_str,
                        fetch_limit,
                    ],
                    |r| r.get::<_, String>(0),
                )
                .map_err(map_sqlite_err)?;

            let mut issuers = Vec::with_capacity(limit_usize + 1);
            for item in issuer_rows {
                let issuer_str = item.map_err(map_sqlite_err)?;
                let kid = KeyId::parse(&issuer_str).map_err(|_| {
                    TrustError::unavailable("corrupted issuer key in trust database")
                })?;
                issuers.push(kid);
            }
            drop(stmt);

            let has_more = issuers.len() > limit_usize;
            if has_more {
                issuers.truncate(limit_usize);
            }
            let next = if has_more {
                issuers.last().cloned()
            } else {
                None
            };

            let mut rec_stmt = tx
                .prepare(
                    "SELECT signed_jws
                 FROM decisions
                 WHERE epoch = ?1 AND app_cid = ?2 AND scope = ?3 AND issuer = ?4
                 ORDER BY action ASC",
                )
                .map_err(map_sqlite_err)?;

            let mut records = Vec::with_capacity(issuers.len() * 2);
            for issuer in &issuers {
                let rows = rec_stmt
                    .query_map(
                        params![
                            epoch_be.as_slice(),
                            request.app_cid.as_str(),
                            scope,
                            issuer.as_str(),
                        ],
                        |r| r.get::<_, String>(0),
                    )
                    .map_err(map_sqlite_err)?;
                for raw in rows {
                    let raw_jws = raw.map_err(map_sqlite_err)?;
                    let signed = Signed::parse(&raw_jws).map_err(|_| {
                        TrustError::unavailable("corrupted signed record in trust database")
                    })?;
                    records.push(signed);
                }
            }

            Ok(Evidence {
                epoch: row.epoch,
                records,
                next,
                revision: row.revision,
            })
        })
    }
}

fn load_revocations(
    tx: &Transaction<'_>,
    epoch_be: &[u8; 8],
    app_cid: &str,
    scope: &str,
) -> TrustResult<Vec<RevocationEntry>> {
    let mut stmt = tx
        .prepare(
            "SELECT issuer, counter
             FROM decisions
             WHERE epoch = ?1 AND app_cid = ?2 AND scope = ?3 AND action = ?4
             ORDER BY issuer COLLATE BINARY ASC",
        )
        .map_err(map_sqlite_err)?;

    let rows = stmt
        .query_map(
            params![epoch_be.as_slice(), app_cid, scope, ACTION_REVOKE],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .map_err(map_sqlite_err)?;

    let mut out = Vec::new();
    for item in rows {
        let (issuer_str, counter_be) = item.map_err(map_sqlite_err)?;
        let issuer = KeyId::parse(&issuer_str)
            .map_err(|_| TrustError::unavailable("corrupted issuer key in trust database"))?;
        let counter = u64_from_be(&counter_be)?;
        out.push(RevocationEntry::new(issuer, counter));
    }
    Ok(out)
}

fn has_matching_approval(
    tx: &Transaction<'_>,
    epoch_be: &[u8; 8],
    app_cid: &str,
    scope: &str,
    valid_issuers: &HashSet<String>,
    expected_barrier: &Bytes,
) -> TrustResult<bool> {
    let mut stmt = tx
        .prepare(
            "SELECT issuer, barrier
             FROM decisions
             WHERE epoch = ?1 AND app_cid = ?2 AND scope = ?3 AND action = ?4",
        )
        .map_err(map_sqlite_err)?;

    let rows = stmt
        .query_map(
            params![epoch_be.as_slice(), app_cid, scope, ACTION_APPROVE],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<Vec<u8>>>(1)?)),
        )
        .map_err(map_sqlite_err)?;

    for item in rows {
        let (issuer, barrier_opt) = item.map_err(map_sqlite_err)?;
        if !valid_issuers.contains(&issuer) {
            continue;
        }
        if let Some(barrier_bytes) = barrier_opt {
            if barrier_bytes.as_slice() == expected_barrier.as_slice() {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
