mod common;

use std::sync::Arc;
use std::time::Duration;

use ipab_protocol::v2::{MAX_ROOTS, ROOT_IMMUTABLE, ROOT_LIMIT, ROOT_NOT_FOUND};
use ipab_protocol::{Cid, Detail, ErrorCode};
use ipab_store::blockstore::{compute_cid, CODEC_RAW};
use ipab_store::gc::{Clock, ManualClock};
use ipab_store::roots::RootOpError;
use ipab_store::unixfs::dir::{encode_directory, DirEntryInput};
use ipab_store::{ContentStore, StoreConfig};
use rusqlite::{params, Connection};

#[test]
fn fresh_store_has_an_immutable_durable_main() {
    let mut h = common::TestHarness::new();
    let head = h.store.head_cid().unwrap();
    let db = Connection::open(h.dir.path().join("content").join("metadata.db")).unwrap();
    let row: (String, Option<i64>, Option<i64>) = db
        .query_row(
            "SELECT head_cid, expires_utc_ms, lease_ms FROM roots WHERE root_id='main'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(row, (head.to_string(), None, None));
    assert!(db.execute("DELETE FROM roots", []).is_err());
    assert!(db
        .execute(
            "REPLACE INTO roots(root_id,head_cid) VALUES ('main','bad')",
            []
        )
        .is_err());
    assert!(db
        .execute(
            "UPDATE roots SET root_id='12345678-1234-4234-8234-123456789abc'",
            []
        )
        .is_err());
    assert!(db
        .execute(
            "INSERT INTO roots SELECT 'bad', head_cid, NULL, NULL FROM roots",
            []
        )
        .is_err());
    assert!(db
        .execute("INSERT INTO roots SELECT '12345678-1234-4234-8234-123456789abc', head_cid, NULL, 1000 FROM roots", [])
        .is_err());
    drop(db);
    h.reopen();
    assert_eq!(h.store.head_cid().unwrap(), head);
}

#[test]
fn nonempty_directory_without_metadata_is_not_initialized() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("metadata.db-wal"), b"residue").unwrap();
    assert!(ContentStore::open(StoreConfig::new(dir.path())).is_err());
    assert!(!dir.path().join("metadata.db").exists());
    assert!(!dir.path().join("blocks").exists());
}

#[test]
fn lifecycle_uses_monotonic_time_and_does_not_publish_events() {
    let h = common::TestHarness::new();
    let main = h.store.root_inspect("main").unwrap();
    let persistent = h.store.root_create(None, None).unwrap();
    let lease = h.store.root_create(None, Some(2000)).unwrap();
    let id = &lease.root.root_id;
    assert!(ipab_protocol::v2::root_id(id));
    assert_eq!(lease.root.head_cid, main.root.head_cid);
    assert!(
        matches!(h.store.root_delete("main"), Err(RootOpError::Root(e)) if e == ROOT_IMMUTABLE)
    );
    assert!(
        matches!(h.store.root_renew(&persistent.root.root_id, 1000), Err(RootOpError::Root(e)) if e == ROOT_IMMUTABLE)
    );
    for ttl in [999, 900001] {
        assert_eq!(
            h.store.root_create(None, Some(ttl)).unwrap_err().code(),
            "protocol.invalidRequest"
        );
    }
    let listed = h.store.root_list().unwrap();
    assert!(listed.roots.windows(2).all(|p| p[0].root_id < p[1].root_id));
    assert_eq!(listed.cursor, main.cursor);
    let short = h.store.root_renew(id, 1000).unwrap();
    assert_eq!(short.root.expires_at, lease.root.expires_at);

    h.clock.jump_utc_forward(Duration::from_secs(30));
    assert!(h.store.root_inspect(id).is_ok());
    h.clock.advance_monotonic(Duration::from_millis(1999));
    assert!(h.store.root_inspect(id).is_ok());
    h.clock.advance_monotonic(Duration::from_millis(1));
    assert!(matches!(h.store.root_inspect(id), Err(RootOpError::Root(e)) if e == ROOT_NOT_FOUND));
    let db = Connection::open(h.dir.path().join("content").join("metadata.db")).unwrap();
    let exp: i64 = db
        .query_row("SELECT expires_utc_ms FROM old_heads", [], |r| r.get(0))
        .unwrap();
    assert_eq!(exp, common::BASE_UTC_MILLIS + 930000);
    h.store.root_delete(&persistent.root.root_id).unwrap();
    assert_eq!(h.events.sequence(), 0);
}

#[test]
fn restart_guards_rollback_and_counts_downtime() {
    let h = common::TestHarness::new();
    let root = h.store.root_create(None, Some(3000)).unwrap().root;
    h.clock.advance(Duration::from_millis(1000));
    h.store.root_inspect(&root.root_id).unwrap();
    let mut cfg = StoreConfig::new(h.dir.path().join("content"));
    let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS + 500));
    cfg.clock = Some(clock.clone());
    drop(h.store);
    let store = ContentStore::open(cfg).unwrap();
    assert!(store.root_inspect("main").is_ok());
    assert_eq!(store.root_list().unwrap_err().code(), "storage.failure");
    assert_eq!(store.run_gc().unwrap().swept_blocks, 0);
    clock.jump_utc_forward(Duration::from_millis(2000));
    assert!(store.root_inspect(&root.root_id).is_ok());
    clock.advance(Duration::from_millis(499));
    assert!(store.root_inspect(&root.root_id).is_ok());
    clock.advance(Duration::from_millis(1));
    assert!(
        matches!(store.root_inspect(&root.root_id), Err(RootOpError::Root(e)) if e == ROOT_NOT_FOUND)
    );
}

#[test]
fn root_create_rejects_missing_and_non_directory_content() {
    let h = common::TestHarness::new();
    let other = common::TestHarness::new();
    let raw = other.store.put_raw_block(b"not a directory").unwrap().cid;
    assert!(
        matches!(h.store.root_create(Some(&raw), None), Err(RootOpError::Store(e)) if e.code() == ErrorCode::ContentNotFound)
    );
    h.store.put_raw_block(b"not a directory").unwrap();
    assert!(
        matches!(h.store.root_create(Some(&raw), None), Err(RootOpError::Store(e)) if e.code() == ErrorCode::ContentWrongKind)
    );
}

#[test]
fn skewed_short_renewal_is_guarded_without_persisting_the_bad_sample() {
    let h = common::TestHarness::new();
    let root = h.store.root_create(None, Some(3000)).unwrap().root;
    let dir = h.dir.path().join("content");
    h.clock.jump_utc_forward(Duration::from_secs(30));
    let err = h.store.root_renew(&root.root_id, 1000).unwrap_err();
    assert_eq!(err.code(), "storage.failure");
    assert_eq!(h.store.root_list().unwrap_err().code(), "storage.failure");
    assert!(h.store.root_inspect("main").is_ok());
    let db = db_at(&dir);
    assert_eq!(
        db.query_row(
            "SELECT value FROM meta WHERE key='clock_high_utc_ms'",
            [],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        common::BASE_UTC_MILLIS.to_string()
    );
    drop(h.store);
    let mut cfg = StoreConfig::new(dir);
    cfg.clock = Some(h.clock.clone());
    let store = ContentStore::open(cfg.clone()).unwrap();
    assert_eq!(
        store.root_inspect(&root.root_id).unwrap_err().code(),
        "storage.failure"
    );
    h.clock.jump_utc_backward(Duration::from_secs(30));
    assert_eq!(store.root_renew(&root.root_id, 1000).unwrap().root, root);
    drop(store);
    let store = ContentStore::open(cfg).unwrap();
    assert_eq!(store.root_inspect(&root.root_id).unwrap().root, root);
}

#[test]
fn delayed_calibration_releases_guard_and_detaches_expired_lease_atomically() {
    let h = common::TestHarness::new();
    let (head, child) = private_tree(&h.store);
    let dir = h.dir.path().join("content");
    let root = h.store.root_create(Some(&head), Some(3000)).unwrap().root;
    h.clock.jump_utc_forward(Duration::from_secs(30));
    assert_eq!(
        h.store.root_renew(&root.root_id, 1000).unwrap_err().code(),
        "storage.failure"
    );
    h.clock.advance(Duration::from_secs(4));
    assert_eq!(h.store.root_list().unwrap_err().code(), "storage.failure");
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 0);
    h.clock.jump_utc_backward(Duration::from_secs(30));
    assert_eq!(h.store.root_list().unwrap().roots.len(), 1);
    let db = db_at(&dir);
    let expires: i64 = db
        .query_row(
            "SELECT expires_utc_ms FROM old_heads WHERE cid=?1",
            [head.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(expires, common::BASE_UTC_MILLIS + 904_000);
    assert_eq!(
        h.store.root_inspect(&root.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    let created = h.store.root_create(None, None).unwrap().root;
    h.clock.advance(Duration::from_secs(7200));
    assert!(h.store.run_gc().unwrap().swept_blocks > 0);
    assert!(!h.store.has_block(&child).unwrap());
    drop(h.store);
    let mut cfg = StoreConfig::new(dir);
    cfg.clock = Some(h.clock);
    let store = ContentStore::open(cfg).unwrap();
    assert_eq!(store.root_inspect(&created.root_id).unwrap().root, created);
    assert_eq!(
        store.root_inspect(&root.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
}

#[test]
fn guarded_restart_requires_verified_calibration_when_past_the_old_deadline() {
    let h = common::TestHarness::new();
    let (head, _) = private_tree(&h.store);
    let root = h.store.root_create(Some(&head), Some(3000)).unwrap().root;
    h.clock.jump_utc_forward(Duration::from_secs(30));
    assert_eq!(
        h.store.root_renew(&root.root_id, 1000).unwrap_err().code(),
        "storage.failure"
    );
    drop(h.store);

    let dir = h.dir.path().join("content");
    let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS + 30_000));
    let mut cfg = StoreConfig::new(&dir);
    cfg.clock = Some(clock.clone());
    let uncorrected = ContentStore::open(cfg.clone()).unwrap();
    assert_eq!(
        uncorrected.root_inspect(&root.root_id).unwrap_err().code(),
        "storage.failure"
    );
    let db = db_at(&dir);
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM old_heads", [], |r| r.get::<_, u64>(0))
            .unwrap(),
        0
    );
    drop(uncorrected);

    clock.jump_utc_backward(Duration::from_millis(30_001));
    assert!(ContentStore::open_with_verified_wall_clock(cfg.clone()).is_err());
    // Independent calibration corrected UTC after the original lease had already elapsed.
    clock.jump_utc_forward(Duration::from_millis(4001));
    let guarded = ContentStore::open(cfg.clone()).unwrap();
    assert_eq!(guarded.root_list().unwrap_err().code(), "storage.failure");
    drop(guarded);
    let store = ContentStore::open_with_verified_wall_clock(cfg.clone()).unwrap();
    assert_eq!(
        store.root_inspect(&root.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    let protected_until: i64 = db
        .query_row(
            "SELECT expires_utc_ms FROM old_heads WHERE cid=?1",
            [head.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(protected_until, common::BASE_UTC_MILLIS + 904_000);
    assert!(store.root_create(None, None).is_ok());
    drop(store);
    let store = ContentStore::open(cfg).unwrap();
    assert!(store.root_list().is_ok());
    assert_eq!(
        store.root_inspect(&root.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
}

#[test]
fn skewed_longer_renewal_waits_until_utc_can_represent_its_grant() {
    let h = common::TestHarness::new();
    let root = h.store.root_create(None, Some(3000)).unwrap().root;
    h.clock.advance_monotonic(Duration::from_millis(2500));
    assert_eq!(
        h.store.root_renew(&root.root_id, 1000).unwrap_err().code(),
        "storage.failure"
    );
    assert_eq!(
        h.store.root_inspect(&root.root_id).unwrap_err().code(),
        "storage.failure"
    );
    h.clock.jump_utc_forward(Duration::from_millis(2000));
    assert_eq!(
        h.store
            .root_renew(&root.root_id, 1000)
            .unwrap()
            .root
            .expires_at,
        root.expires_at
    );
    h.clock.advance(Duration::from_millis(501));
    assert!(h.store.root_inspect(&root.root_id).is_ok());
}

#[test]
fn clock_guard_transitions_once_and_requires_restart_after_monotonic_regression() {
    use std::sync::atomic::{AtomicU64, Ordering};
    use tracing_subscriber::{layer::Context, prelude::*, Layer};

    struct ClockSource {
        wall: ManualClock,
        mono: AtomicU64,
    }
    impl Clock for ClockSource {
        fn now_utc_millis(&self) -> i64 {
            self.wall.now_utc_millis()
        }
        fn now_monotonic_millis(&self) -> u64 {
            self.mono.load(Ordering::SeqCst)
        }
    }
    #[derive(Clone)]
    struct Events {
        thread: std::thread::ThreadId,
        levels: Arc<std::sync::Mutex<Vec<tracing::Level>>>,
    }
    impl<S: tracing::Subscriber> Layer<S> for Events {
        fn on_event(&self, event: &tracing::Event<'_>, _: Context<'_, S>) {
            if std::thread::current().id() == self.thread
                && event.metadata().target() == "ipab_store::roots"
            {
                self.levels.lock().unwrap().push(*event.metadata().level());
            }
        }
    }

    let events = Events {
        thread: std::thread::current().id(),
        levels: Arc::default(),
    };
    tracing::subscriber::set_global_default(tracing_subscriber::registry().with(events.clone()))
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ClockSource {
        wall: ManualClock::new(common::BASE_UTC_MILLIS),
        mono: AtomicU64::new(1),
    });
    let mut cfg = StoreConfig::new(dir.path());
    cfg.clock = Some(clock.clone());
    let store = ContentStore::open(cfg.clone()).unwrap();
    let root = store.root_create(None, Some(1000)).unwrap().root;
    // Keep an otherwise structurally valid lease whose restart remainder exceeds the grant.
    drop(store);
    let db = db_at(dir.path());
    db.execute(
        "UPDATE roots SET expires_utc_ms=expires_utc_ms+10 WHERE root_id=?1",
        [&root.root_id],
    )
    .unwrap();
    let store = ContentStore::open(cfg.clone()).unwrap();
    assert_eq!(store.root_list().unwrap_err().code(), "storage.failure");
    assert_eq!(store.root_list().unwrap_err().code(), "storage.failure");
    clock.wall.jump_utc_forward(Duration::from_millis(10));
    assert!(store.root_inspect(&root.root_id).is_ok());
    clock.mono.store(0, Ordering::SeqCst);
    assert_eq!(
        store.root_inspect(&root.root_id).unwrap_err().code(),
        "storage.failure"
    );
    clock.mono.store(2, Ordering::SeqCst);
    assert_eq!(store.root_list().unwrap_err().code(), "storage.failure");
    assert_eq!(
        *events.levels.lock().unwrap(),
        [
            tracing::Level::WARN,
            tracing::Level::INFO,
            tracing::Level::WARN
        ]
    );
    drop(store);
    assert!(ContentStore::open(cfg)
        .unwrap()
        .root_inspect(&root.root_id)
        .is_ok());
}

#[cfg(feature = "fault-injection")]
#[test]
fn startup_and_expiry_batch_resample_before_renewal_and_protection() {
    use ipab_store::roots::RootCheckpoint;
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS));
    let mut cfg = StoreConfig::new(dir.path());
    cfg.clock = Some(clock.clone());
    let store = ContentStore::open(cfg.clone()).unwrap();
    let (head, _) = private_tree(&store);
    let boundary = store.root_create(Some(&head), Some(1000)).unwrap().root;
    let initialized = store.root_create(None, Some(2000)).unwrap().root;
    drop(store);
    let step = clock.clone();
    cfg.root_checkpoint = Some(Arc::new(move |point| {
        if point == RootCheckpoint::StartupRootsValidated {
            step.advance(Duration::from_millis(1200));
        }
    }));
    let store = ContentStore::open(cfg.clone()).unwrap();
    let db = db_at(dir.path());
    let protection = |cid: &Cid| {
        db.query_row(
            "SELECT expires_utc_ms FROM old_heads WHERE cid=?1",
            [cid.as_str()],
            |r| r.get::<_, i64>(0),
        )
        .unwrap()
    };
    assert_eq!(
        protection(&boundary.head_cid),
        common::BASE_UTC_MILLIS + 901200
    );
    assert_eq!(
        store.root_inspect(&boundary.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    let exp = store.root_create(Some(&head), Some(1000)).unwrap().root;
    let second = store.root_create(None, Some(1300)).unwrap().root;
    drop(store);

    let step = clock.clone();
    cfg.root_checkpoint = Some(Arc::new(move |point| {
        if point == RootCheckpoint::RootExpiryBatch {
            step.advance(Duration::from_millis(400));
        }
    }));
    let store = ContentStore::open(cfg).unwrap();
    assert!(store.root_inspect(&initialized.root_id).is_ok());
    clock.advance(Duration::from_millis(1000));
    assert_eq!(
        store.root_renew(&second.root_id, 5000),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    assert_eq!(
        store.root_inspect(&exp.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    assert_eq!(protection(&head), common::BASE_UTC_MILLIS + 903000);
}

fn db_at(dir: &std::path::Path) -> Connection {
    Connection::open(dir.join("metadata.db")).unwrap()
}

fn block_path(dir: &std::path::Path, cid: &Cid, version: u64) -> std::path::PathBuf {
    let s = cid.as_str();
    dir.join("blocks")
        .join(&s[s.len() - 2..])
        .join(format!("{s}_{version}.blk"))
}

fn legacy_store(dir: &std::path::Path) -> (Cid, Cid) {
    std::fs::create_dir(dir.join("tmp")).unwrap();
    let db = db_at(dir);
    db.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
    db.execute_batch(include_str!("common/single_root.sql"))
        .unwrap();
    let raw = b"legacy descendant";
    let child = compute_cid(CODEC_RAW, raw);
    let head = encode_directory(&[DirEntryInput {
        name: "child".to_owned(),
        cid: child.clone(),
        tsize: raw.len() as u64,
    }])
    .unwrap();
    for (cid, version, bytes) in [
        (&child, 1, raw.as_slice()),
        (&head.root_cid, 2, head.root_bytes.as_slice()),
    ] {
        let path = block_path(dir, cid, version);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
        db.execute(
            "INSERT INTO blocks VALUES (?1,?2,?3,?4,1)",
            params![cid.as_str(), cid.codec(), bytes.len(), version],
        )
        .unwrap();
    }
    db.execute(
        "INSERT INTO block_links VALUES (?1,?2)",
        params![head.root_cid.as_str(), child.as_str()],
    )
    .unwrap();
    db.execute("INSERT INTO meta VALUES ('head_cid',?1),('gc_generation','1'),('next_storage_version','3')", [head.root_cid.as_str()]).unwrap();
    db.execute("INSERT INTO active_uploads VALUES (9,?1)", [child.as_str()])
        .unwrap();
    (head.root_cid, child)
}

#[test]
fn offline_migration_preserves_head_blocks_and_uploads() {
    let dir = tempfile::tempdir().unwrap();
    let (head, child) = legacy_store(dir.path());
    let cfg = StoreConfig::new(dir.path());
    let err = ContentStore::open(cfg.clone()).err().unwrap();
    assert!(err.message.contains("requires offline migration"), "{err}");
    assert_eq!(
        ContentStore::migrate_single_root(cfg.clone()).unwrap(),
        head
    );
    let db = db_at(dir.path());
    let count = |sql| db.query_row(sql, [], |r| r.get::<_, u64>(0)).unwrap();
    assert_eq!(count("SELECT COUNT(*) FROM meta WHERE key='head_cid'"), 0);
    assert_eq!(count("SELECT COUNT(*) FROM active_uploads"), 1);
    assert_eq!(count("SELECT COUNT(*) FROM blocks"), 2);
    assert_eq!(count("SELECT COUNT(*) FROM block_links"), 1);
    assert!(ContentStore::migrate_single_root(cfg.clone()).is_err());
    drop(db);
    let store = ContentStore::open(cfg).unwrap();
    assert_eq!(store.head_cid().unwrap(), head);
    assert!(store.has_block(&child).unwrap());
}

#[test]
fn migration_rejects_missing_tmp_without_changing_the_legacy_store() {
    let dir = tempfile::tempdir().unwrap();
    let (head, child) = legacy_store(dir.path());
    let path = block_path(dir.path(), &child, 1);
    let bytes = std::fs::read(&path).unwrap();
    std::fs::remove_dir(dir.path().join("tmp")).unwrap();
    let cfg = StoreConfig::new(dir.path());
    assert!(ContentStore::migrate_single_root(cfg.clone()).is_err());
    let db = db_at(dir.path());
    assert_eq!(
        db.query_row("SELECT value FROM meta WHERE key='head_cid'", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap(),
        head.to_string()
    );
    assert_eq!(
        db.query_row(
            "SELECT COUNT(*) FROM meta WHERE key='schema_version'",
            [],
            |r| r.get::<_, u64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(std::fs::read(path).unwrap(), bytes);
    std::fs::create_dir(dir.path().join("tmp")).unwrap();
    assert_eq!(ContentStore::migrate_single_root(cfg).unwrap(), head);
}

#[test]
fn failed_gc_generation_write_cannot_stamp_a_later_upload() {
    let h = common::TestHarness::new();
    let dir = h.dir.path().join("content");
    let db = db_at(&dir);
    db.execute_batch(
        "CREATE TRIGGER fail_gc_insert BEFORE INSERT ON meta WHEN NEW.key='gc_generation'
         BEGIN SELECT RAISE(ABORT,'generation write failed'); END;
         CREATE TRIGGER fail_gc_update BEFORE UPDATE ON meta WHEN NEW.key='gc_generation'
         BEGIN SELECT RAISE(ABORT,'generation write failed'); END;",
    )
    .unwrap();
    assert_eq!(
        h.store.run_gc().unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    let cid = h
        .store
        .put_raw_block(b"written after a failed GC")
        .unwrap()
        .cid;
    db.execute_batch("DROP TRIGGER fail_gc_insert; DROP TRIGGER fail_gc_update;")
        .unwrap();
    drop(h.store);
    let store = ContentStore::open(StoreConfig::new(dir)).unwrap();
    assert!(store.has_block(&cid).unwrap());
}

#[test]
fn migration_rejects_block_index_disagreement_without_recovering_uploads() {
    let dir = tempfile::tempdir().unwrap();
    let (head, _) = legacy_store(dir.path());
    let db = db_at(dir.path());
    db.execute("DELETE FROM block_links", []).unwrap();
    let err = ContentStore::migrate_single_root(StoreConfig::new(dir.path())).unwrap_err();
    assert!(err.message.contains("closure validation"), "{err}");
    assert_eq!(
        db.query_row("SELECT value FROM meta WHERE key='head_cid'", [], |r| {
            r.get::<_, String>(0)
        })
        .unwrap(),
        head.to_string()
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM active_uploads", [], |r| r
            .get::<_, u64>(0))
            .unwrap(),
        1
    );
    assert!(db.prepare("SELECT * FROM roots").is_err());
}

#[test]
fn migration_rejects_missing_or_corrupt_descendant_without_versioning() {
    for missing in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (head, child) = legacy_store(dir.path());
        let path = block_path(dir.path(), &child, 1);
        if missing {
            std::fs::remove_file(&path).unwrap();
        } else {
            std::fs::write(&path, b"wrong bytes").unwrap();
        }
        let err = ContentStore::migrate_single_root(StoreConfig::new(dir.path())).unwrap_err();
        assert!(err.message.contains(if missing {
            "content.incomplete"
        } else {
            "content.digestMismatch"
        }));
        let db = db_at(dir.path());
        assert_eq!(
            db.query_row("SELECT value FROM meta WHERE key='head_cid'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
            head.to_string()
        );
        assert_eq!(
            db.query_row(
                "SELECT COUNT(*) FROM meta WHERE key='schema_version'",
                [],
                |r| r.get::<_, u64>(0)
            )
            .unwrap(),
            0
        );
    }
}

#[test]
fn existing_database_does_not_repair_unknown_version_missing_main_or_corrupt_root() {
    for damage in ["version", "main", "closure", "issuance", "unissued"] {
        let h = common::TestHarness::new();
        let dir = h.dir.path().join("content");
        let root = private_tree(&h.store);
        h.store.root_create(Some(&root.0), None).unwrap();
        let db = db_at(&dir);
        db.execute(
            "INSERT INTO active_uploads VALUES (99,?1)",
            [root.0.as_str()],
        )
        .unwrap();
        std::fs::write(dir.join("tmp").join("unfinished.tmp"), b"keep on failure").unwrap();
        match damage {
            "version" => {
                db.execute("UPDATE meta SET value='999' WHERE key='schema_version'", [])
                    .unwrap();
            }
            "main" => {
                db.execute_batch(
                    "DROP TRIGGER roots_keep_main; DELETE FROM roots WHERE root_id='main';
                CREATE TRIGGER roots_keep_main BEFORE DELETE ON roots WHEN OLD.root_id='main'
                BEGIN SELECT RAISE(ABORT,'immutable main'); END;",
                )
                .unwrap();
            }
            "closure" => {
                let version = db
                    .query_row(
                        "SELECT storage_version FROM blocks WHERE cid=?1",
                        [root.1.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                std::fs::write(block_path(&dir, &root.1, version), b"corrupt").unwrap();
            }
            "issuance" => {
                db.execute("INSERT INTO issued_root_ids VALUES ('bad')", [])
                    .unwrap();
            }
            "unissued" => {
                db.execute("DELETE FROM issued_root_ids", []).unwrap();
            }
            _ => unreachable!(),
        }
        drop(h.store);
        assert!(
            ContentStore::open(StoreConfig::new(&dir)).is_err(),
            "{damage}"
        );
        assert!(dir.join("tmp").join("unfinished.tmp").is_file(), "{damage}");
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM active_uploads", [], |r| r
                .get::<_, u64>(0))
                .unwrap(),
            1
        );
    }
}

fn private_tree(store: &ContentStore) -> (Cid, Cid) {
    let bytes = b"not a bundle manifest";
    let child = compute_cid(CODEC_RAW, bytes);
    let graph = encode_directory(&[DirEntryInput {
        name: ".bundle.yaml".to_owned(),
        cid: child.clone(),
        tsize: bytes.len() as u64,
    }])
    .unwrap();
    let mut car = Vec::new();
    ipab_store::car::write_car_v1(
        &graph.root_cid,
        &[
            (graph.root_cid.clone(), graph.root_bytes),
            (child.clone(), bytes.to_vec()),
        ],
        &mut car,
    )
    .unwrap();
    store.upload_car(car.as_slice()).unwrap();
    (graph.root_cid, child)
}

#[test]
fn closure_reports_missing_descendants_and_digest_mismatch() {
    let h = common::TestHarness::new();
    let (head, child) = private_tree(&h.store);
    let dir = h.dir.path().join("content");
    let db = db_at(&dir);
    let version = db
        .query_row(
            "SELECT storage_version FROM blocks WHERE cid=?1",
            [child.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let path = block_path(&dir, &child, version);
    std::fs::write(&path, b"wrong bytes").unwrap();
    assert_eq!(
        h.store.root_create(Some(&head), None).unwrap_err().code(),
        "content.digestMismatch"
    );
    std::fs::remove_file(path).unwrap();
    let err = h.store.root_create(Some(&head), None).unwrap_err();
    assert_eq!(err.code(), "content.incomplete");
    assert_eq!(err.detail(), Some(&Detail::Missing { cids: vec![child] }));
    assert_eq!(h.store.root_list().unwrap().roots.len(), 1);
}

#[test]
fn incomplete_root_deduplicates_and_caps_missing_details() {
    let h = common::TestHarness::new();
    let entries = (0..70)
        .map(|i| DirEntryInput {
            name: format!("child{i:02}"),
            cid: compute_cid(CODEC_RAW, &[i.min(65)]),
            tsize: 1,
        })
        .collect::<Vec<_>>();
    let graph = encode_directory(&entries).unwrap();
    let mut car = Vec::new();
    ipab_store::car::write_car_v1(
        &graph.root_cid,
        &[(graph.root_cid.clone(), graph.root_bytes)],
        &mut car,
    )
    .unwrap();
    assert_eq!(
        h.store.upload_car(car.as_slice()).unwrap_err().code(),
        ErrorCode::ContentIncomplete
    );
    let err = h
        .store
        .root_create(Some(&graph.root_cid), None)
        .unwrap_err();
    let Some(Detail::Missing { cids }) = err.detail() else {
        panic!("expected missing descendants: {err}");
    };
    assert_eq!(cids.len(), ipab_protocol::MAX_MISSING_CIDS_DETAIL);
    assert_eq!(
        cids.iter().collect::<std::collections::HashSet<_>>().len(),
        cids.len()
    );
}

#[test]
fn root_published_after_gc_snapshot_keeps_its_closure() {
    struct Publish<'a>(&'a ContentStore, &'a Cid);
    impl ipab_store::gc::GcHooks for Publish<'_> {
        fn on_mark_started(&self, _: u64) {
            self.0.root_create(Some(self.1), None).unwrap();
        }
    }

    let h = common::TestHarness::new();
    let (head, child) = private_tree(&h.store);
    h.clock.advance(Duration::from_secs(7200));
    h.store
        .run_gc_with_hooks(&Publish(&h.store, &head))
        .unwrap();
    assert!(h.store.has_block(&child).unwrap());
    assert_eq!(h.store.root_list().unwrap().roots[0].head_cid, head);
}

#[cfg(feature = "fault-injection")]
#[test]
fn root_validation_pin_keeps_an_unpublished_closure_through_concurrent_gc() {
    use ipab_store::roots::RootCheckpoint;
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS));
    let mut cfg = StoreConfig::new(dir.path());
    cfg.clock = Some(clock.clone());
    let gate = Arc::new(std::sync::Barrier::new(2));
    let step = gate.clone();
    cfg.root_checkpoint = Some(Arc::new(move |point| {
        if point == RootCheckpoint::CreateBlockValidated {
            step.wait();
            step.wait();
        }
    }));
    let store = ContentStore::open(cfg).unwrap();
    let (head, child) = private_tree(&store);
    clock.advance(Duration::from_secs(7200));
    std::thread::scope(|s| {
        let create = s.spawn(|| store.root_create(Some(&head), None));
        gate.wait();
        let before = store.root_list();
        let gc = store.run_gc();
        let protected = store.has_block(&child);
        gate.wait();
        assert_eq!(before.unwrap().roots.len(), 1);
        gc.unwrap();
        assert!(protected.unwrap());
        assert_eq!(create.join().unwrap().unwrap().root.head_cid, head);
    });
}

#[test]
fn concurrent_renew_and_delete_only_produce_serial_outcomes() {
    let h = common::TestHarness::new();
    let store = &h.store;
    let root = store.root_create(None, Some(1000)).unwrap().root;
    let gate = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let renew = s.spawn(|| {
            gate.wait();
            store.root_renew(&root.root_id, 2000)
        });
        gate.wait();
        store.root_delete(&root.root_id).unwrap();
        match renew.join().unwrap() {
            Ok(value) => assert!(value.root.expires_at != root.expires_at),
            Err(error) => assert_eq!(error, RootOpError::Root(ROOT_NOT_FOUND)),
        }
    });
    assert_eq!(
        store.root_inspect(&root.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
}
#[test]
fn competing_creates_claim_only_one_last_slot_and_expiry_releases_it() {
    let h = common::TestHarness::new();
    let exp = h.store.root_create(None, Some(1000)).unwrap().root;
    for _ in 2..MAX_ROOTS - 1 {
        h.store.root_create(None, None).unwrap();
    }
    let gate = std::sync::Barrier::new(2);
    let results = std::thread::scope(|s| {
        let create = || {
            gate.wait();
            h.store.root_create(None, None)
        };
        let a = s.spawn(create);
        let b = s.spawn(create);
        [a.join().unwrap(), b.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.contains(&Err(RootOpError::Root(ROOT_LIMIT))));
    h.clock.advance(Duration::from_secs(1));
    h.store.root_create(None, None).unwrap();
    assert_eq!(
        h.store.root_inspect(&exp.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    assert_eq!(h.store.root_list().unwrap().roots.len(), MAX_ROOTS);
}

#[test]
fn deleted_shared_head_is_retained_until_both_clocks_cross_restart_grace() {
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS));
    let mut cfg = StoreConfig::new(dir.path());
    cfg.clock = Some(clock.clone());
    cfg.old_head_grace = Duration::from_millis(1);
    cfg.staging_ttl = Duration::from_millis(1);
    let store = ContentStore::open(cfg.clone()).unwrap();
    let (head, child) = private_tree(&store);
    clock.advance(Duration::from_secs(3600));
    let a = store.root_create(Some(&head), None).unwrap().root;
    let b = store.root_create(Some(&head), None).unwrap().root;
    store.root_delete(&a.root_id).unwrap();
    clock.advance(Duration::from_millis(100));
    store.run_gc().unwrap();
    assert!(store.has_block(&child).unwrap());
    store.root_delete(&b.root_id).unwrap();
    clock.advance(Duration::from_millis(1));
    drop(store);
    let store = ContentStore::open(cfg).unwrap();
    clock.jump_utc_forward(Duration::from_secs(901));
    clock.advance_monotonic(Duration::from_millis(899_998));
    store.run_gc().unwrap();
    assert!(store.has_block(&child).unwrap());
    clock.advance_monotonic(Duration::from_millis(1));
    store.run_gc().unwrap();
    assert!(!store.has_block(&child).unwrap());
}

#[test]
fn explicit_grace_starts_at_detachment_for_deleted_and_late_expired_roots() {
    use ipab_store::gc::ProtectionWindow;

    for lease in [None, Some(1000)] {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS));
        let mut cfg = StoreConfig::new(dir.path());
        cfg.clock = Some(clock.clone());
        cfg.staging_window = ProtectionWindow::from_millis(1);
        cfg.old_head_window = ProtectionWindow::from_millis(250);
        let store = ContentStore::open(cfg).unwrap();
        let (head, child) = private_tree(&store);
        let root = store.root_create(Some(&head), lease).unwrap().root;
        clock.advance(Duration::from_millis(2000));
        if lease.is_some() {
            assert_eq!(
                store.root_inspect(&root.root_id),
                Err(RootOpError::Root(ROOT_NOT_FOUND))
            );
        } else {
            store.root_delete(&root.root_id).unwrap();
        }
        let expiry: i64 = db_at(dir.path())
            .query_row(
                "SELECT expires_utc_ms FROM old_heads WHERE cid=?1",
                [head.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(expiry, common::BASE_UTC_MILLIS + 2250);
        clock.advance(Duration::from_millis(249));
        store.run_gc().unwrap();
        assert!(store.has_block(&child).unwrap());
        clock.advance(Duration::from_millis(1));
        store.run_gc().unwrap();
        assert!(!store.has_block(&child).unwrap());
    }
}

#[test]
fn failed_protection_write_does_not_remove_an_expired_root() {
    let h = common::TestHarness::new();
    let lease = h.store.root_create(None, Some(1000)).unwrap().root;
    let db = db_at(&h.dir.path().join("content"));
    db.execute_batch(
        "CREATE TRIGGER deny_protection BEFORE INSERT ON old_heads
                      BEGIN SELECT RAISE(ABORT,'protection failed'); END;",
    )
    .unwrap();
    h.clock.advance(Duration::from_secs(2));
    assert_eq!(
        h.store.root_inspect(&lease.root_id).unwrap_err().code(),
        "storage.failure"
    );
    let count = |table| {
        db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
            r.get::<_, u64>(0)
        })
        .unwrap()
    };
    assert_eq!(count("roots"), 2);
    assert_eq!(count("old_heads"), 0);
    db.execute("DROP TRIGGER deny_protection", []).unwrap();
    assert_eq!(
        h.store.root_inspect(&lease.root_id),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
    assert_eq!(count("roots"), 1);
    assert_eq!(count("old_heads"), 1);
}

#[test]
fn longer_renewal_is_from_now_and_shorter_renewal_preserves_restart_grant() {
    let mut h = common::TestHarness::new();
    let root = h.store.root_create(None, Some(3000)).unwrap().root;
    h.clock.advance(Duration::from_millis(1000));
    let renewed = h.store.root_renew(&root.root_id, 4000).unwrap().root;
    let exact = h.store.root_create(None, Some(4000)).unwrap().root;
    assert_eq!(renewed.expires_at, exact.expires_at);
    assert_eq!(
        h.store
            .root_renew(&root.root_id, 1000)
            .unwrap()
            .root
            .expires_at,
        exact.expires_at
    );
    assert!(h.store.root_create(None, Some(900_000)).is_ok());
    h.reopen();
    assert_eq!(h.store.root_inspect(&root.root_id).unwrap().root, renewed);
    h.clock.advance(Duration::from_millis(4000));
    assert_eq!(
        h.store.root_renew(&root.root_id, 1000),
        Err(RootOpError::Root(ROOT_NOT_FOUND))
    );
}

#[test]
fn gc_clock_rollback_leaves_logically_deleted_file_pending_until_calibration() {
    use ipab_store::gc::GcCompletion;
    struct Rollback(Arc<ManualClock>);
    impl ipab_store::gc::GcHooks for Rollback {
        fn on_after_logical_delete(&self, _: u64) {
            self.0.jump_utc_backward(Duration::from_millis(100));
        }
    }

    let h = common::TestHarness::new();
    let cid = h
        .store
        .put_raw_block(b"pending during clock rollback")
        .unwrap()
        .cid;
    let dir = h.dir.path().join("content");
    let db = db_at(&dir);
    let version = db
        .query_row(
            "SELECT storage_version FROM blocks WHERE cid=?1",
            [cid.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let path = block_path(&dir, &cid, version);
    h.clock.advance(Duration::from_secs(7200));
    let hooks = Rollback(h.clock.clone());
    #[cfg(feature = "fault-injection")]
    let report = {
        let (report, completion) = h.store.run_gc_controlled_with_hooks(None, &hooks);
        assert_eq!(completion.unwrap(), GcCompletion::Frozen);
        report
    };
    #[cfg(not(feature = "fault-injection"))]
    let report = h.store.run_gc_with_hooks(&hooks).unwrap();
    assert_eq!((report.swept_blocks, report.reclaimed_bytes), (0, 0));
    assert!(!h.store.has_block(&cid).unwrap());
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT storage_version FROM pending_unlinks WHERE cid=?1",
            [cid.as_str()],
            |row| row.get::<_, u64>(0)
        )
        .unwrap(),
        version
    );
    assert_eq!(h.store.root_list().unwrap_err().code(), "storage.failure");
    h.clock.jump_utc_forward(Duration::from_millis(100));
    let (report, completion) = h.store.run_gc_controlled(None);
    assert_eq!(completion.unwrap(), GcCompletion::Complete);
    assert_eq!(
        (report.swept_blocks, report.reclaimed_bytes),
        (1, bytes.len() as u64)
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM pending_unlinks", [], |row| row
            .get::<_, usize>(0))
            .unwrap(),
        0
    );
    assert!(!path.exists());
}

#[cfg(feature = "fault-injection")]
#[test]
fn crash_child() {
    let Some(point) = std::env::var_os("IPAB_ROOT_CRASH_POINT") else {
        return;
    };
    let mut cfg = StoreConfig::new(std::env::var_os("IPAB_ROOT_CRASH_DIR").unwrap());
    cfg.clock = Some(Arc::new(ManualClock::new(common::BASE_UTC_MILLIS)));
    let target = point.clone();
    cfg.root_checkpoint = Some(Arc::new(move |actual| {
        if target == format!("{actual:?}").as_str() {
            std::process::exit(73);
        }
    }));
    let point = point.to_str().unwrap();
    if point.starts_with("Migration") {
        ContentStore::migrate_single_root(cfg).unwrap();
    } else {
        let store = ContentStore::open(cfg).unwrap();
        if point.starts_with("Removal") {
            store
                .root_delete(&std::env::var("IPAB_ROOT_CRASH_ID").unwrap())
                .unwrap();
        }
    }
    panic!("expected crash checkpoint was not reached: {point}");
}

#[cfg(feature = "fault-injection")]
#[test]
fn process_exit_on_both_sides_of_metadata_commit() {
    for (point, committed) in [
        ("InitBeforeCommit", false),
        ("InitAfterCommit", true),
        ("MigrationBeforeCommit", false),
        ("MigrationAfterCommit", true),
        ("RemovalBeforeCommit", false),
        ("RemovalAfterCommit", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = StoreConfig::new(dir.path());
        cfg.clock = Some(Arc::new(ManualClock::new(common::BASE_UTC_MILLIS)));
        let head = if point.starts_with("Migration") {
            Some(legacy_store(dir.path()).0)
        } else {
            None
        };
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", "crash_child", "--nocapture"])
            .env("IPAB_ROOT_CRASH_POINT", point)
            .env("IPAB_ROOT_CRASH_DIR", dir.path());
        let removed = if point.starts_with("Removal") {
            let store = ContentStore::open(cfg.clone()).unwrap();
            let (cid, _) = private_tree(&store);
            let row = store.root_create(Some(&cid), None).unwrap().root;
            child.env("IPAB_ROOT_CRASH_ID", &row.root_id);
            Some(row)
        } else {
            None
        };
        let output = child.output().unwrap();
        assert_eq!(
            output.status.code(),
            Some(73),
            "{point}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        if let Some(row) = removed {
            let store = ContentStore::open(cfg).unwrap();
            let db = db_at(dir.path());
            assert_eq!(store.root_inspect(&row.root_id).is_err(), committed);
            let protected: u64 = db
                .query_row(
                    "SELECT COUNT(*) FROM old_heads WHERE cid=?1",
                    [row.head_cid.as_str()],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(protected, u64::from(committed));
        } else if let Some(head) = head {
            if committed {
                assert_eq!(ContentStore::open(cfg).unwrap().head_cid().unwrap(), head);
            } else {
                assert!(ContentStore::open(cfg.clone())
                    .err()
                    .unwrap()
                    .message
                    .contains("offline migration"));
                assert_eq!(ContentStore::migrate_single_root(cfg).unwrap(), head);
            }
        } else if committed {
            assert_eq!(
                ContentStore::open(cfg).unwrap().head_cid().unwrap(),
                encode_directory(&[]).unwrap().root_cid
            );
        } else {
            assert!(ContentStore::open(cfg).is_err());
        }
    }
}
