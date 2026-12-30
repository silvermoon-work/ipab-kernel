//! Phase 2 TDD integration tests covering Section 6:
//! GC Write-Barrier Generation & Staged Protection Matrix (G-1 through G-14).

mod common;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ipab_protocol::{Cid, Condition, ErrorCode, Presence};
use ipab_store::blockstore::{compute_cid, CODEC_RAW};
use ipab_store::car::write_car_v1;
use ipab_store::commit::FaultPoint;
use ipab_store::gc::GcHooks;
use ipab_store::unixfs::file::encode_file_bytes;

use common::{bind_change, commit_req, inspect_req, probe_req, remove_change, target, TestHarness};

fn gc_db(h: &TestHarness) -> rusqlite::Connection {
    rusqlite::Connection::open(h.dir.path().join("content/metadata.db")).unwrap()
}

fn block_path(h: &TestHarness, cid: &Cid) -> (i64, std::path::PathBuf) {
    let version = gc_db(h)
        .query_row(
            "SELECT storage_version FROM blocks WHERE cid=?1",
            [cid.as_str()],
            |r| r.get(0),
        )
        .unwrap();
    let text = cid.as_str();
    let path = h
        .dir
        .path()
        .join("content/blocks")
        .join(&text[text.len() - 2..])
        .join(format!("{text}_{version}.blk"));
    (version, path)
}

#[test]
fn k5_verified_links_abort_without_replaying_pending() {
    let h = TestHarness::new();
    let pending = h.store.put_raw_block(b"prior pending").unwrap().cid;
    let (_, pending_path) = block_path(&h, &pending);
    h.advance(7200);
    h.store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    assert!(h.store.run_gc().is_err());
    h.store.set_fault_point(FaultPoint::None);

    let file = h.store.upload_file(b"live child".as_slice()).unwrap().cid;
    let head = h
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/file", file.clone(), Condition::Absent)],
        ))
        .unwrap()
        .head_cid;
    let victim = h.store.put_raw_block(b"unreferenced sentinel").unwrap().cid;
    let (_, victim_path) = block_path(&h, &victim);
    let (_, file_path) = block_path(&h, &file);
    h.advance(7200);
    let db = gc_db(&h);
    db.execute(
        "DELETE FROM block_links WHERE parent_cid=?1",
        [head.as_str()],
    )
    .unwrap();
    assert_eq!(
        h.store.run_gc().unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    assert!(victim_path.is_file() && file_path.is_file() && pending_path.is_file());
    assert!(h.store.has_block(&victim).unwrap());
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM pending_unlinks", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn k5_invalid_root_index_and_stage_fail_closed() {
    for fault in [
        "missing main",
        "staged flag",
        "extra link",
        "wrong version",
        "missing descendant",
    ] {
        let h = TestHarness::new();
        let v = h
            .store
            .put_raw_block(b"untouched on uncertain mark")
            .unwrap()
            .cid;
        let (_, watch) = block_path(&h, &v);
        let leaf = h.store.put_raw_block(b"verified child").unwrap().cid;
        let (_, leaf_path) = block_path(&h, &leaf);
        let head = h
            .store
            .commit(&commit_req(
                None,
                vec![bind_change("/file", leaf.clone(), Condition::Absent)],
            ))
            .unwrap()
            .head_cid;
        h.advance(7200);
        let db = gc_db(&h);
        match fault {
            "missing main" => db
                .execute_batch(
                    "DROP TRIGGER roots_keep_main; DELETE FROM roots WHERE root_id='main'",
                )
                .unwrap(),
            "staged flag" => {
                db.execute("UPDATE staged SET is_closure=2 WHERE cid=?1", [v.as_str()])
                    .unwrap();
            }
            "extra link" => {
                db.execute(
                    "INSERT INTO block_links VALUES(?1,?2)",
                    [head.as_str(), v.as_str()],
                )
                .unwrap();
            }
            "wrong version" => {
                db.execute(
                    "UPDATE blocks SET storage_version=2147483647 WHERE cid=?1",
                    [leaf.as_str()],
                )
                .unwrap();
            }
            "missing descendant" => {
                std::fs::remove_file(leaf_path).unwrap();
                db.execute("DELETE FROM blocks WHERE cid=?1", [leaf.as_str()])
                    .unwrap();
            }
            _ => unreachable!(),
        }
        let count = |table| {
            db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                r.get::<_, usize>(0)
            })
            .unwrap()
        };
        let before = count("blocks");
        assert_eq!(
            h.store.run_gc().unwrap_err().code(),
            ErrorCode::StorageFailure,
            "{fault}"
        );
        assert_eq!(count("blocks"), before, "{fault}");
        assert_eq!(count("pending_unlinks"), 0, "{fault}");
        assert!(watch.is_file(), "{fault}");
    }
}

#[test]
fn k5_startup_will_not_replay_pending_if_staged_metadata_is_invalid() {
    let h = TestHarness::new();
    let victim = h.store.put_raw_block(b"deferred version file").unwrap().cid;
    let (_, path) = block_path(&h, &victim);
    h.advance(7200);
    h.store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    assert!(h.store.run_gc().is_err());
    gc_db(&h)
        .execute(
            "INSERT INTO staged VALUES('not-a-cid',1,?1)",
            [ipab_store::gc::Clock::now_utc_millis(&*h.clock) + 3600],
        )
        .unwrap();
    let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
    cfg.clock = Some(h.clock.clone());
    assert_eq!(
        ipab_store::ContentStore::open(cfg.clone())
            .err()
            .unwrap()
            .code(),
        ErrorCode::StorageFailure
    );
    assert!(path.is_file());
    gc_db(&h)
        .execute("DELETE FROM staged WHERE cid='not-a-cid'", [])
        .unwrap();
    ipab_store::ContentStore::open(cfg).unwrap();
    assert!(!path.try_exists().unwrap());
}

#[test]
fn k5_lease_gc_uses_actual_detachment_time_for_the_full_grace_period() {
    let h = TestHarness::new();
    let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
    cfg.clock = Some(h.clock.clone());
    cfg.staging_ttl = Duration::from_millis(1);
    cfg.old_head_grace = Duration::from_millis(1);
    let h = TestHarness {
        store: ipab_store::ContentStore::open(cfg.clone()).unwrap(),
        ..h
    };
    let file = h.store.upload_file(b"leased leaf".as_slice()).unwrap().cid;
    let lease = h.store.root_create(None, Some(1000)).unwrap().root;
    let head = h
        .store
        .commit_root(ipab_store::RootCommit {
            root_id: &lease.root_id,
            expected_head: None,
            changes: &[bind_change("/file", file.clone(), Condition::Absent)],
        })
        .unwrap()
        .head_cid;
    let (_, path) = block_path(&h, &file);
    h.clock.advance(Duration::from_millis(999));
    assert_eq!(h.store.run_gc().unwrap().marked_blocks, 4);
    let db = gc_db(&h);
    let is_attached = || {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM roots WHERE root_id=?1)",
            [&lease.root_id],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    };
    assert!(is_attached());
    // The row is due but not detached. A guarded sample keeps it in the root set.
    h.clock.advance(Duration::from_millis(50_001));
    h.clock.jump_utc_backward(Duration::from_secs(60));
    let frozen = h.store.run_gc().unwrap();
    assert_eq!((frozen.marked_blocks, frozen.swept_blocks), (4, 0));
    assert!(is_attached() && path.is_file());
    assert!(!db
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM old_heads WHERE cid=?1)",
            [head.as_str()],
            |r| r.get::<_, bool>(0)
        )
        .unwrap());
    h.clock.jump_utc_forward(Duration::from_secs(60));
    h.store.run_gc().unwrap();
    assert!(!is_attached());

    h.clock.advance(Duration::from_millis(899_999));
    // Reopen with a fresh monotonic epoch, not just another clone of the old clock.
    let clock = Arc::new(ipab_store::gc::ManualClock::new(
        ipab_store::gc::Clock::now_utc_millis(&*h.clock),
    ));
    cfg.clock = Some(clock.clone());
    let store = ipab_store::ContentStore::open(cfg).unwrap();
    assert_eq!(store.run_gc().unwrap().swept_blocks, 0);
    assert!(path.is_file());
    clock.advance(Duration::from_millis(1));
    assert_eq!(store.run_gc().unwrap().swept_blocks, 3);
    assert!(!path.try_exists().unwrap());
}

#[test]
fn k5_partial_staging_does_not_invent_children_and_can_upgrade_to_a_closure() {
    let h = TestHarness::new();
    let mut data = vec![11; ipab_store::unixfs::CHUNK_SIZE];
    data.extend_from_slice(b"missing second leaf");
    let graph = encode_file_bytes(&data).unwrap();
    let first = h
        .store
        .put_raw_block(&data[..ipab_store::unixfs::CHUNK_SIZE])
        .unwrap()
        .cid;
    let second = compute_cid(CODEC_RAW, b"missing second leaf");
    let not_uploaded = compute_cid(CODEC_RAW, b"not uploaded at all");
    let (_, first_path) = block_path(&h, &first);
    h.advance(3600);
    let mut car = Vec::new();
    write_car_v1(
        &graph.root_cid,
        &[(graph.root_cid.clone(), graph.root_bytes.clone())],
        &mut car,
    )
    .unwrap();
    assert_eq!(
        h.store.upload_car(car.as_slice()).unwrap_err().code(),
        ErrorCode::ContentIncomplete
    );
    assert_eq!(
        h.store
            .probe(&probe_req(vec![
                graph.root_cid.clone(),
                not_uploaded.clone(),
                graph.root_cid.clone()
            ]))
            .unwrap()
            .states,
        [Presence::Partial, Presence::Missing, Presence::Partial],
    );
    let (_, parent_path) = block_path(&h, &graph.root_cid);
    let report = h.store.run_gc().unwrap();
    assert_eq!(report.marked_blocks, 2); // main and the partial parent, counted once
    assert!(!first_path.try_exists().unwrap() && parent_path.is_file());
    assert!(!h.store.has_block(&second).unwrap() && !h.store.has_block(&not_uploaded).unwrap());

    h.store
        .put_raw_block(&data[..ipab_store::unixfs::CHUNK_SIZE])
        .unwrap();
    h.store.put_raw_block(b"missing second leaf").unwrap();
    let (_, first_path) = block_path(&h, &first);
    let (_, second_path) = block_path(&h, &second);
    h.advance(60);
    assert_eq!(
        h.store
            .probe(&probe_req(vec![graph.root_cid.clone()]))
            .unwrap()
            .states,
        [Presence::Complete]
    );
    h.advance(3540);
    let report = h.store.run_gc().unwrap();
    assert_eq!(report.marked_blocks, 4);
    assert!(first_path.is_file() && second_path.is_file() && parent_path.is_file());
    h.advance(60);
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 3);
    for path in [first_path, second_path, parent_path] {
        assert!(!path.try_exists().unwrap());
    }
}

#[test]
fn k5_replay_counts_actual_old_version_files_without_touching_reinsertion() {
    let mut h = TestHarness::new();
    let payload = b"reinsert with delayed startup replay";
    let cid = h.store.put_raw_block(payload).unwrap().cid;
    let (_, old_path) = block_path(&h, &cid);
    let absent = h
        .store
        .put_raw_block(b"already physically absent")
        .unwrap()
        .cid;
    let (_, absent_path) = block_path(&h, &absent);
    h.advance(7200);
    h.store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    assert!(h.store.run_gc().is_err());
    assert!(!h.store.has_block(&cid).unwrap());
    std::fs::remove_file(absent_path).unwrap();
    std::fs::write(&old_path, b"actual bytes").unwrap();

    h.clock.jump_utc_backward(Duration::from_secs(60));
    h.reopen();
    assert!(old_path.is_file());
    assert_eq!(h.store.put_raw_block(payload).unwrap().cid, cid);
    let (_, new_path) = block_path(&h, &cid);
    assert_ne!(old_path, new_path);
    assert!(old_path.is_file() && new_path.is_file());
    h.clock.jump_utc_forward(Duration::from_secs(60));

    let report = h.store.run_gc().unwrap();
    assert_eq!(report.generation, 3);
    assert_eq!(report.marked_blocks, 2);
    assert_eq!(report.skipped_new_blocks, 0);
    assert_eq!(report.swept_blocks, 1);
    assert_eq!(report.reclaimed_bytes, b"actual bytes".len() as u64);
    assert!(!old_path.try_exists().unwrap());
    assert_eq!(std::fs::read(&new_path).unwrap(), payload);
    h.reopen();
    assert_eq!(h.store.block_bytes(&cid).unwrap().unwrap(), payload);
    let next = h.store.run_gc().unwrap();
    assert_eq!(next.generation, report.generation + 1);
    assert_eq!((next.swept_blocks, next.reclaimed_bytes), (0, 0));
}

#[test]
fn k5_logical_delete_hook_can_reinstall_same_cid_before_physical_replay() {
    struct Reinstall<'a> {
        h: &'a TestHarness,
        cid: Cid,
        old_path: std::path::PathBuf,
        new_path: std::sync::OnceLock<std::path::PathBuf>,
    }
    const PAYLOAD: &[u8] = b"same-process version test";
    impl GcHooks for Reinstall<'_> {
        fn on_after_logical_delete(&self, _: u64) {
            assert!(!self.h.store.has_block(&self.cid).unwrap());
            assert_eq!(self.h.store.put_raw_block(PAYLOAD).unwrap().cid, self.cid);
            let (_, path) = block_path(self.h, &self.cid);
            assert_ne!(path, self.old_path);
            assert!(path.is_file() && self.old_path.is_file());
            self.new_path.set(path).unwrap();
        }
    }
    let h = TestHarness::new();
    let cid = h.store.put_raw_block(PAYLOAD).unwrap().cid;
    let (_, old_path) = block_path(&h, &cid);
    h.advance(7200);
    let hook = Reinstall {
        h: &h,
        cid,
        old_path,
        new_path: Default::default(),
    };
    let report = h.store.run_gc_with_hooks(&hook).unwrap();
    assert_eq!((report.marked_blocks, report.skipped_new_blocks), (1, 0));
    assert_eq!(
        (report.swept_blocks, report.reclaimed_bytes),
        (1, PAYLOAD.len() as u64)
    );
    assert!(!hook.old_path.try_exists().unwrap());
    assert_eq!(
        std::fs::read(hook.new_path.get().unwrap()).unwrap(),
        PAYLOAD
    );
}

#[test]
fn k5_pending_conflict_fails_before_deleting_any_version() {
    let h = TestHarness::new();
    let payload = b"live version must not be replayed";
    let cid = h.store.put_raw_block(payload).unwrap().cid;
    let (version, path) = block_path(&h, &cid);
    let v = h.store.put_raw_block(b"expired sentinel").unwrap().cid;
    let (_, victim_path) = block_path(&h, &v);
    h.advance(7200);
    let db = gc_db(&h);
    db.execute(
        "INSERT INTO pending_unlinks VALUES(?1,?2,?3)",
        rusqlite::params![version, cid.as_str(), payload.len()],
    )
    .unwrap();
    assert_eq!(
        h.store.run_gc().unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    assert_eq!(std::fs::read(path).unwrap(), payload);
    assert!(victim_path.is_file() && h.store.has_block(&v).unwrap());
    db.execute(
        "DELETE FROM pending_unlinks WHERE storage_version=?1",
        [version],
    )
    .unwrap();
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 2);
}

#[test]
fn k5_mid_plan_clock_loss_discards_candidates_and_defers_replay() {
    struct Rollback<'a>(&'a TestHarness);
    impl GcHooks for Rollback<'_> {
        fn on_before_sweep_batch(&self, _: u64, batch: usize) {
            if batch == 2 {
                self.0.clock.jump_utc_backward(Duration::from_secs(60));
            }
        }
    }
    let h = TestHarness::new();
    let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
    cfg.clock = Some(h.clock.clone());
    cfg.sweep_batch_size = 1;
    let h = TestHarness {
        store: ipab_store::ContentStore::open(cfg).unwrap(),
        ..h
    };
    let old = h
        .store
        .put_raw_block(b"pending before clock loss")
        .unwrap()
        .cid;
    let (_, old_path) = block_path(&h, &old);
    h.advance(7200);
    h.store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    assert!(h.store.run_gc().is_err());
    h.store.set_fault_point(FaultPoint::None);
    let candidates = [b"earlier page".as_slice(), b"later page"]
        .map(|data| h.store.put_raw_block(data).unwrap().cid);
    let paths = candidates.each_ref().map(|cid| block_path(&h, cid).1);
    h.advance(7200);
    let frozen = h.store.run_gc_with_hooks(&Rollback(&h)).unwrap();
    assert_eq!((frozen.swept_blocks, frozen.reclaimed_bytes), (0, 0));
    assert!(old_path.is_file() && paths.iter().all(|path| path.is_file()));
    assert!(candidates.iter().all(|cid| h.store.has_block(cid).unwrap()));
    h.clock.jump_utc_forward(Duration::from_secs(60));
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 3);
    assert!(
        !old_path.try_exists().unwrap() && paths.iter().all(|path| !path.try_exists().unwrap())
    );
}

#[test]
fn k5_late_failure_cancels_every_planned_batch() {
    struct LateCorruption<'a> {
        h: &'a TestHarness,
        leaf: Cid,
    }
    impl GcHooks for LateCorruption<'_> {
        fn on_before_sweep_batch(&self, _: u64, index: usize) {
            if index == 2 {
                let _pin = self.h.store.pin_closure(&self.leaf).unwrap();
                self.h
                    .store
                    .corrupt_block_on_disk(&self.leaf, b"broken")
                    .unwrap();
            }
        }
    }
    let h = TestHarness::new();
    let a = h.store.put_raw_block(b"sentinel a").unwrap().cid;
    let b = h.store.put_raw_block(b"sentinel b").unwrap().cid;
    let leaf = h.store.put_raw_block(b"late closure").unwrap().cid;
    let paths = [&a, &b, &leaf].map(|cid| block_path(&h, cid).1);
    let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
    cfg.clock = Some(h.clock.clone());
    cfg.sweep_batch_size = 1;
    let h = TestHarness {
        store: ipab_store::ContentStore::open(cfg).unwrap(),
        ..h
    };
    h.advance(7200);
    let db = gc_db(&h);
    let hook = LateCorruption { h: &h, leaf };
    assert_eq!(
        h.store.run_gc_with_hooks(&hook).unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    assert!(paths.iter().all(|p| p.is_file()));
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM pending_unlinks", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        0
    );
    assert_eq!(
        db.query_row("SELECT COUNT(*) FROM blocks", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        4
    );
}

#[test]
fn k5_shared_tree_reclaims_only_deleted_roots_unique_blocks_at_grace_boundary() {
    let mut h = TestHarness::new();
    let main = h.store.head_cid().unwrap();
    let payloads = [
        b"shared two-block file".as_slice(),
        b"left file",
        b"right file",
    ];
    let files = payloads.map(|bytes| h.store.upload_file(bytes).unwrap().cid);
    let leaves = payloads.map(|bytes| compute_cid(CODEC_RAW, bytes));
    let mut heads = Vec::new();
    let mut ids = Vec::new();
    for (i, unique) in files[1..].iter().enumerate() {
        let root = h
            .store
            .root_create(None, (i == 1).then_some(900_000))
            .unwrap()
            .root;
        let changes = [
            bind_change("/shared", files[0].clone(), Condition::Absent),
            bind_change("/unique", unique.clone(), Condition::Absent),
        ];
        let outcome = h
            .store
            .commit_root(ipab_store::RootCommit {
                root_id: &root.root_id,
                expected_head: Some(&root.head_cid),
                changes: &changes,
            })
            .unwrap();
        heads.push(outcome.head_cid);
        ids.push(root.root_id);
    }
    // Keep the second root live across the grace window without any staging.
    // Mount a persistent alias of its distinct head before the lease can expire.
    let live = h.store.root_create(Some(&heads[1]), None).unwrap().root;
    h.advance(3600);
    h.store.run_gc().unwrap();
    let dead_cids = [&heads[0], &files[1], &leaves[1]];
    let live_cids = [
        &main, &heads[1], &files[0], &leaves[0], &files[2], &leaves[2],
    ];
    let dead_paths = dead_cids.map(|cid| block_path(&h, cid).1);
    let live_files = live_cids.map(|cid| {
        let path = block_path(&h, cid).1;
        let bytes = std::fs::read(&path).unwrap();
        (path, bytes)
    });
    let dead_len = dead_paths
        .iter()
        .map(|p| p.metadata().unwrap().len())
        .sum::<u64>();
    h.store.root_delete(&ids[0]).unwrap();
    h.clock.advance(Duration::from_millis(899_999));
    h.reopen();
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 0);
    assert!(dead_paths.iter().all(|p| p.is_file()));
    h.clock.advance(Duration::from_millis(1));
    let report = h.store.run_gc().unwrap();
    assert_eq!(report.marked_blocks, live_cids.len());
    assert_eq!(report.skipped_new_blocks, 0);
    assert_eq!(
        (report.swept_blocks, report.reclaimed_bytes),
        (dead_cids.len(), dead_len)
    );
    for (cid, path) in dead_cids.into_iter().zip(dead_paths) {
        assert!(!h.store.has_block(cid).unwrap());
        assert_eq!(
            path.metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    for (cid, (path, original)) in live_cids.into_iter().zip(live_files) {
        assert_eq!(block_path(&h, cid).1, path);
        let bytes = std::fs::read(path).unwrap();
        assert_eq!(bytes, original);
        assert_eq!(compute_cid(cid.codec(), &bytes), *cid);
    }
    for (path, expected) in [("/shared", payloads[0]), ("/unique", payloads[2])] {
        let req = ipab_protocol::v2::Target::Root {
            root_id: live.root_id.clone(),
            path: ipab_protocol::Path::parse(path).unwrap(),
        };
        let mut bytes = Vec::new();
        h.store
            .download_target_to_writer(&req, None, &mut bytes)
            .unwrap();
        assert_eq!(bytes, expected);
    }
}

#[test]
fn k5_physical_failure_keeps_unfinished_versions_and_retry_counts_only_removals() {
    let h = TestHarness::new();
    let a = h.store.put_raw_block(b"").unwrap().cid;
    let b = h.store.put_raw_block(b"will fail unlink").unwrap().cid;
    let c = h.store.put_raw_block(b"remove after repair").unwrap().cid;
    let (version_a, path_a) = block_path(&h, &a);
    let (version_b, path_b) = block_path(&h, &b);
    let (version_c, path_c) = block_path(&h, &c);
    assert!(version_a < version_b && version_b < version_c);
    std::fs::remove_file(&path_b).unwrap();
    std::fs::create_dir(&path_b).unwrap();
    h.advance(7200);
    assert_eq!(
        h.store.run_gc().unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    assert!(!path_a.try_exists().unwrap());
    assert!(path_b.is_dir() && path_c.is_file());
    let db = gc_db(&h);
    let pending = |version| {
        db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pending_unlinks WHERE storage_version=?1)",
            [version],
            |r| r.get::<_, bool>(0),
        )
        .unwrap()
    };
    assert!(!pending(version_a) && pending(version_b) && pending(version_c));
    std::fs::remove_dir(path_b).unwrap();
    let report = h.store.run_gc().unwrap();
    assert_eq!(
        (report.swept_blocks, report.reclaimed_bytes),
        (1, b"remove after repair".len() as u64)
    );
    assert!(!path_c.try_exists().unwrap());
    assert!(!pending(version_b) && !pending(version_c));
    let d = h.store.put_raw_block(b"").unwrap().cid;
    let (_, path_d) = block_path(&h, &d);
    h.advance(7200);
    let report = h.store.run_gc().unwrap();
    assert_eq!((report.swept_blocks, report.reclaimed_bytes), (1, 0));
    assert!(!path_d.try_exists().unwrap());
}

#[test]
fn k5_streams_and_program_pin_keep_unread_leaves_after_detach() {
    use std::io::{self, Write};

    struct PausedWriter<'a, F> {
        before: Option<F>,
        bytes: &'a mut Vec<u8>,
    }
    impl<F: FnOnce()> Write for PausedWriter<'_, F> {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            if let Some(before) = self.before.take() {
                before();
            }
            self.bytes.write(data)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    for car in [false, true] {
        let h = TestHarness::new();
        let data = common::pattern_bytes(ipab_store::unixfs::CHUNK_SIZE + 17);
        let file = h.store.upload_file(data.as_slice()).unwrap().cid;
        let head = h
            .store
            .commit(&commit_req(
                None,
                vec![bind_change("/file", file.clone(), Condition::Absent)],
            ))
            .unwrap()
            .head_cid;
        let root = h.store.root_create(Some(&head), None).unwrap().root;
        h.store
            .commit(&commit_req(
                None,
                vec![remove_change("/file", Condition::Any)],
            ))
            .unwrap();
        h.advance(3600);
        let program = h.store.put_raw_block(b"running program only").unwrap().cid;
        let program_pin = h.store.pin_closure(&program).unwrap();
        let leaf = compute_cid(CODEC_RAW, &data[ipab_store::unixfs::CHUNK_SIZE..]);
        let (_, leaf_path) = block_path(&h, &leaf);
        let (_, program_path) = block_path(&h, &program);
        let mut bytes = Vec::new();
        let writer = PausedWriter {
            before: Some(|| {
                h.store.root_delete(&root.root_id).unwrap();
                h.advance(3600);
                h.store.run_gc().unwrap();
                assert!(leaf_path.is_file() && program_path.is_file());
            }),
            bytes: &mut bytes,
        };
        let target = ipab_protocol::v2::Target::Root {
            root_id: root.root_id.clone(),
            path: ipab_protocol::Path::parse("/file").unwrap(),
        };
        if car {
            h.store.export_target_to_writer(&target, writer).unwrap();
            let other = TestHarness::new();
            assert_eq!(other.store.upload_car(bytes.as_slice()).unwrap().cid, file);
            assert_eq!(
                other
                    .store
                    .download_file(&common::target(Some(file), "/"), None)
                    .unwrap()
                    .data,
                data
            );
        } else {
            h.store
                .download_target_to_writer(&target, None, writer)
                .unwrap();
            assert_eq!(bytes, data);
        }
        assert!(leaf_path.is_file() && program_path.is_file());
        drop(program_pin);
        h.store.run_gc().unwrap();
        assert!(!leaf_path.try_exists().unwrap() && !program_path.try_exists().unwrap());
    }
}

#[cfg(feature = "fault-injection")]
#[test]
fn k5_late_remount_with_barrier_recheck_rescues_old_descendants() {
    struct Remount<'a> {
        h: &'a TestHarness,
        old_head: Cid,
        old_leaf: Cid,
        late: Cid,
        mounted: std::sync::OnceLock<String>,
        rechecked: AtomicBool,
        initial_unmarked: AtomicBool,
    }
    impl GcHooks for Remount<'_> {
        fn on_initial_mark(&self, _: u64, marked: &std::collections::HashSet<String>) {
            assert!(!marked.contains(self.old_head.as_str()));
            assert!(!marked.contains(self.old_leaf.as_str()));
            self.initial_unmarked.store(true, Ordering::SeqCst);
        }
        fn on_before_sweep_batch(&self, _: u64, batch: usize) {
            if batch == 3 {
                let root = self
                    .h
                    .store
                    .root_create(Some(&self.old_head), None)
                    .unwrap()
                    .root;
                // Build a new HEAD which still points into the rescued old tree.
                let fresh = self.h.store.put_raw_block(b"new during GC").unwrap().cid;
                self.h
                    .store
                    .commit_root(ipab_store::RootCommit {
                        root_id: &root.root_id,
                        expected_head: Some(&self.old_head),
                        changes: &[bind_change("/fresh", fresh, Condition::Absent)],
                    })
                    .unwrap();
                self.mounted.set(root.root_id).unwrap();
            }
        }
        fn on_barrier_drained(
            &self,
            _: u64,
            _: &[Cid],
            marked: &std::collections::HashSet<String>,
        ) {
            assert!(marked.contains(self.old_leaf.as_str()));
            if !self.rechecked.swap(true, Ordering::SeqCst) {
                assert!(!marked.contains(self.late.as_str()));
                assert_eq!(
                    self.h
                        .store
                        .probe(&probe_req(vec![self.late.clone()]))
                        .unwrap()
                        .states,
                    [Presence::Complete]
                );
            } else {
                assert!(marked.contains(self.late.as_str()));
            }
        }
    }
    let h = TestHarness::new();
    let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
    cfg.clock = Some(h.clock.clone());
    cfg.sweep_batch_size = 1;
    let h = TestHarness {
        store: ipab_store::ContentStore::open(cfg).unwrap(),
        ..h
    };
    let data = b"old descendant must survive";
    let old_leaf = compute_cid(CODEC_RAW, data);
    let file = h.store.upload_file(data.as_slice()).unwrap().cid;
    let old_head = h
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/tree/file", file, Condition::Absent)],
        ))
        .unwrap()
        .head_cid;
    h.store
        .commit(&commit_req(
            None,
            vec![remove_change("/tree", Condition::Any)],
        ))
        .unwrap();
    let late = h
        .store
        .put_raw_block(b"register after draining")
        .unwrap()
        .cid;
    let victim = h.store.put_raw_block(b"actual victim").unwrap().cid;
    let (_, victim_path) = block_path(&h, &victim);
    let (_, leaf_path) = block_path(&h, &old_leaf);
    h.advance(7200);
    let hook = Remount {
        h: &h,
        old_head,
        old_leaf,
        late,
        mounted: Default::default(),
        rechecked: AtomicBool::new(false),
        initial_unmarked: AtomicBool::new(false),
    };
    let report = h.store.run_gc_with_hooks(&hook).unwrap();
    assert!(hook.initial_unmarked.load(Ordering::SeqCst) && hook.rechecked.load(Ordering::SeqCst));
    assert_eq!(report.skipped_new_blocks, 2);
    assert_eq!(
        (report.swept_blocks, report.reclaimed_bytes),
        (1, b"actual victim".len() as u64)
    );
    assert_eq!(std::fs::read(leaf_path).unwrap(), data);
    assert!(!victim_path.try_exists().unwrap());
    assert!(h.store.has_block(&hook.late).unwrap());
    h.store.root_delete(hook.mounted.get().unwrap()).unwrap();
    h.advance(7200);
    assert!(h.store.run_gc().unwrap().swept_blocks > 0);
    assert!(!h.store.has_block(&hook.old_leaf).unwrap());
}

#[test]
fn active_upload_survives_gc_between_duplicate_chunk_and_eof() {
    use std::io::{self, Read};
    struct SweepOnRead<'a>(&'a TestHarness);
    impl Read for SweepOnRead<'_> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.0.advance(7200);
            self.0.store.run_gc().unwrap();
            Ok(0)
        }
    }
    let h = TestHarness::new();
    let chunk = vec![42; ipab_store::unixfs::CHUNK_SIZE];
    let leaf = h.store.put_raw_block(&chunk).unwrap().cid;
    let receipt = h
        .store
        .upload_file(chunk.as_slice().chain(SweepOnRead(&h)))
        .unwrap();
    h.advance(3599);
    h.store.run_gc().unwrap();
    assert_eq!(
        h.store
            .download_file(&target(Some(receipt.cid), "/"), None)
            .unwrap()
            .data,
        chunk
    );
    h.advance(2);
    h.store.run_gc().unwrap();
    assert!(!h.store.has_block(&leaf).unwrap());
    assert_eq!(
        h.store.pin_closure(&leaf).unwrap_err().code(),
        ErrorCode::ContentIncomplete
    );
    assert_eq!(
        h.store.pin_snapshot(Some(&leaf)).unwrap_err().code(),
        ErrorCode::ContentNotFound
    );
}

#[test]
fn k5_active_car_upload_counts_duplicate_and_new_blocks_before_root_arrives() {
    use std::io::{self, Read};

    struct PausedSuffix<'a> {
        h: &'a TestHarness,
        leaves: [&'a Cid; 2],
        root: &'a Cid,
        suffix: &'a [u8],
        paused: bool,
    }
    impl Read for PausedSuffix<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if !std::mem::replace(&mut self.paused, true) {
                assert!(!self.h.store.has_block(self.root).unwrap());
                self.h.advance(7200);
                let report = self.h.store.run_gc().unwrap();
                assert_eq!((report.marked_blocks, report.swept_blocks), (3, 0));
                for cid in self.leaves {
                    assert!(block_path(self.h, cid).1.is_file());
                }
            }
            self.suffix.read(buf)
        }
    }
    let h = TestHarness::new();
    let mut data = vec![23; ipab_store::unixfs::CHUNK_SIZE];
    let second_data = b"new verified CAR leaf";
    let first = h.store.put_raw_block(&data).unwrap().cid;
    let second = compute_cid(CODEC_RAW, second_data);
    data.extend_from_slice(second_data);
    let graph = encode_file_bytes(&data).unwrap();
    let leaves = [
        (first.clone(), graph.blocks[&first].clone()),
        (second.clone(), second_data.to_vec()),
    ];
    let mut prefix = Vec::new();
    write_car_v1(&graph.root_cid, &leaves, &mut prefix).unwrap();
    let mut full = Vec::new();
    write_car_v1(
        &graph.root_cid,
        &[
            leaves[0].clone(),
            leaves[1].clone(),
            (graph.root_cid.clone(), graph.root_bytes),
        ],
        &mut full,
    )
    .unwrap();
    let suffix = full.strip_prefix(prefix.as_slice()).unwrap();
    let car = prefix.as_slice().chain(PausedSuffix {
        h: &h,
        leaves: [&first, &second],
        root: &graph.root_cid,
        suffix,
        paused: false,
    });
    let receipt = h.store.upload_car(car).unwrap();
    assert_eq!(receipt.cid, graph.root_cid);
    assert_eq!(
        h.store
            .download_file(&target(Some(receipt.cid.clone()), "/"), None)
            .unwrap()
            .data,
        data
    );
    let paths = [&first, &second, &receipt.cid].map(|cid| block_path(&h, cid).1);
    h.advance(3599);
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 0);
    h.advance(1);
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 3);
    assert!(paths.iter().all(|path| !path.try_exists().unwrap()));
}

#[test]
fn failed_parent_install_stages_the_already_verified_leaf() {
    let h = TestHarness::with_quota(16);
    let bytes = b"12345678";
    let cid = compute_cid(CODEC_RAW, bytes);
    assert_eq!(
        h.store.upload_file(bytes.as_slice()).unwrap_err().code(),
        ErrorCode::StorageFull
    );
    h.advance(3599);
    h.store.run_gc().unwrap();
    assert!(h.store.has_block(&cid).unwrap());
    h.advance(2);
    h.store.run_gc().unwrap();
    assert!(!h.store.has_block(&cid).unwrap());
}

// ============================================================================
// G-1: Real roots vs CID text in files
// ============================================================================

#[test]
fn g1_real_roots_survive_while_cid_text_confers_no_retention() {
    let harness = TestHarness::new();

    // Upload a target file and do NOT bind it.
    let unlinked = harness
        .store
        .upload_file(b"secret-unlinked" as &[u8])
        .unwrap()
        .cid;

    // Bind a different file whose text contains `unlinked`'s CID string!
    let text_ref = format!("mentioning cid: {unlinked}");
    let mention_cid = harness.store.upload_file(text_ref.as_bytes()).unwrap().cid;
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change(
                "/note.txt",
                mention_cid.clone(),
                Condition::Absent,
            )],
        ))
        .unwrap();

    // Pin a program closure separately.
    let pinned_prog = harness
        .store
        .upload_file(b"running-program" as &[u8])
        .unwrap()
        .cid;
    let pin_guard = harness.store.pin_closure(&pinned_prog).unwrap();

    // Advance past staging TTL (1h) + old-HEAD grace (15m) and run GC.
    harness.advance(7200);
    let report = harness.store.run_gc().unwrap();
    assert!(
        report.swept_blocks > 0,
        "GC must actually reclaim unreachable blocks"
    );

    // HEAD-linked and pinned-closure survive; text-only referenced CID is reclaimed!
    assert!(harness.store.has_block(&mention_cid).unwrap());
    assert!(harness.store.has_block(&pinned_prog).unwrap());
    assert!(!harness.store.has_block(&unlinked).unwrap());

    // Dropping the active pin allows reclamation on the next GC cycle.
    drop(pin_guard);
    harness.advance(7200);
    let report2 = harness.store.run_gc().unwrap();
    assert!(report2.swept_blocks > 0);
    assert!(!harness.store.has_block(&pinned_prog).unwrap());
}

// ============================================================================
// G-2 & G-9: Atomic acquisition & Write-barrier generations (deterministic hooks)
// ============================================================================

#[test]
fn g2_g9_write_barrier_protects_new_registrations_and_new_blocks_during_gc() {
    let harness = TestHarness::new();
    let clock = Arc::clone(&harness.clock);
    let store = Arc::new(harness.store);

    // Upload two blocks: `victim` (will expire & be swept) and `rescued` (will expire, then be
    // protected by probe AFTER GC mark starts!).
    let victim = store.upload_file(b"gc-victim" as &[u8]).unwrap().cid;
    let rescued = store
        .upload_file(b"gc-rescued-via-barrier" as &[u8])
        .unwrap()
        .cid;

    // Advance past staging TTL so both look expired at GC start.
    clock.advance(Duration::from_secs(7200));

    struct BarrierHook {
        store: Arc<ipab_store::ContentStore>,
        rescued: Cid,
        fired_mark: AtomicBool,
        fired_batch: AtomicBool,
        newly_uploaded: std::sync::Mutex<Option<Cid>>,
    }

    impl GcHooks for BarrierHook {
        fn on_mark_started(&self, _generation: u64) {
            if !self.fired_mark.swap(true, Ordering::SeqCst) {
                // Register protection on `rescued` AFTER mark started (write barrier must drain it!).
                let avail = self
                    .store
                    .probe(&probe_req(vec![self.rescued.clone()]))
                    .unwrap();
                assert_eq!(avail.states, vec![Presence::Complete]);
            }
        }

        fn on_before_sweep_batch(&self, _generation: u64, _batch_index: usize) {
            if !self.fired_batch.swap(true, Ordering::SeqCst) {
                // Insert a brand-new block mid-sweep (must be skipped in this GC round!).
                let fresh = self.store.put_raw_block(b"mid-sweep-fresh").unwrap().cid;
                *self.newly_uploaded.lock().unwrap() = Some(fresh);
            }
        }
    }

    let hook = BarrierHook {
        store: Arc::clone(&store),
        rescued: rescued.clone(),
        fired_mark: AtomicBool::new(false),
        fired_batch: AtomicBool::new(false),
        newly_uploaded: std::sync::Mutex::new(None),
    };

    let report = store.run_gc_with_hooks(&hook).unwrap();
    assert!(report.swept_blocks > 0);
    assert!(!store.has_block(&victim).unwrap(), "victim must be swept");
    assert!(
        store.has_block(&rescued).unwrap(),
        "barrier-protected closure must survive"
    );
    if let Some(fresh) = hook.newly_uploaded.lock().unwrap().clone() {
        assert!(
            store.has_block(&fresh).unwrap(),
            "block inserted during GC round must be skipped this round"
        );
    }

    // Once rescued's renewed staging expires, a subsequent GC cycle reclaims it.
    clock.advance(Duration::from_secs(7200));
    store.run_gc().unwrap();
    assert!(!store.has_block(&rescued).unwrap());
}

#[cfg(feature = "fault-injection")]
#[test]
fn main_commit_queues_the_new_and_previous_heads_in_order() {
    struct Publish<'a> {
        store: &'a ipab_store::ContentStore,
        previous: Cid,
        file: Cid,
        committed: std::sync::OnceLock<Cid>,
        observed: AtomicBool,
    }

    impl GcHooks for Publish<'_> {
        fn on_mark_started(&self, _: u64) {
            let result = self
                .store
                .commit(&commit_req(
                    Some(self.previous.clone()),
                    vec![bind_change("/file", self.file.clone(), Condition::Absent)],
                ))
                .unwrap();
            self.committed.set(result.head_cid).unwrap();
        }

        fn on_barrier_drained(&self, _: u64, roots: &[Cid], _: &std::collections::HashSet<String>) {
            assert!(
                roots.ends_with(&[self.committed.get().unwrap().clone(), self.previous.clone()])
            );
            self.observed.store(true, Ordering::SeqCst);
        }
    }

    let h = TestHarness::new();
    let hook = Publish {
        store: &h.store,
        previous: h.store.head_cid().unwrap(),
        file: h
            .store
            .upload_file(b"main publication".as_slice())
            .unwrap()
            .cid,
        committed: std::sync::OnceLock::new(),
        observed: AtomicBool::new(false),
    };
    h.store.run_gc_with_hooks(&hook).unwrap();
    assert!(hook.observed.load(Ordering::SeqCst));
}

// ============================================================================
// G-3, G-4, G-5: Upload active set, successful staging, failed/abandoned staging
// ============================================================================

#[test]
fn g3_g4_g5_upload_staging_and_abandoned_recovery_lifetimes() {
    let mut harness = TestHarness::new();

    // G-4: Successful upload is staged for at least 1 hour from completion.
    let ok_cid = harness
        .store
        .upload_file(b"staged-ok" as &[u8])
        .unwrap()
        .cid;
    harness.advance(3500); // 58m20s < 1h
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&ok_cid).unwrap());

    harness.advance(200); // > 1h
    harness.store.run_gc().unwrap();
    assert!(!harness.store.has_block(&ok_cid).unwrap());

    // G-5: Crash-abandoned upload: verified blocks staged >= 1h from recovery, partial discarded.
    let verified_bytes = b"recovered-verified-block".to_vec();
    let verified_cid = compute_cid(CODEC_RAW, &verified_bytes);
    harness
        .store
        .record_abandoned_upload_for_recovery(
            &[(verified_cid.clone(), verified_bytes)],
            Some(b"half-written-fragment"),
        )
        .unwrap();

    // Recovery's new deadline must not be measured from initial installation.
    harness.advance(7200);
    harness.reopen();
    assert!(harness.store.has_block(&verified_cid).unwrap());

    // Survives 59 minutes after recovery, reclaimed after > 1 hour.
    harness.advance(3540);
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&verified_cid).unwrap());

    harness.advance(120);
    harness.store.run_gc().unwrap();
    assert!(!harness.store.has_block(&verified_cid).unwrap());
}

// ============================================================================
// G-6 & G-7: Probe hit protection, max-deadline merge, renewal, conflict safety
// ============================================================================

#[test]
fn g6_g7_probe_protection_renewal_and_commit_conflict_preserves_staging() {
    let harness = TestHarness::new();
    let file = encode_file_bytes(b"probe-protected-closure").unwrap();
    harness
        .store
        .upload_file(b"probe-protected-closure" as &[u8])
        .unwrap();

    // Partial block only (root without child)
    let partial_file = encode_file_bytes(b"only-root-here").unwrap();
    let mut partial_car = Vec::new();
    write_car_v1(
        &partial_file.root_cid,
        &[(
            partial_file.root_cid.clone(),
            partial_file.root_bytes.clone(),
        )],
        &mut partial_car,
    )
    .unwrap();
    assert!(harness.store.upload_car(&partial_car[..]).is_err());

    // Advance 45 min, then renew via `probe`.
    harness.advance(2700);
    let avail = harness
        .store
        .probe(&probe_req(vec![
            file.root_cid.clone(),
            partial_file.root_cid.clone(),
        ]))
        .unwrap();
    assert_eq!(avail.states, vec![Presence::Complete, Presence::Partial]);

    // Advance another 45 min (90m since upload, only 45m since probe renewal) -> MUST survive!
    harness.advance(2700);
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&file.root_cid).unwrap());
    assert!(harness.store.has_block(&partial_file.root_cid).unwrap());

    // G-7: Commit conflict does not shorten staging!
    let wrong_head = compute_cid(CODEC_RAW, b"wrong-head");
    assert_eq!(
        harness
            .store
            .commit(&commit_req(
                Some(wrong_head),
                vec![bind_change("/x", file.root_cid.clone(), Condition::Absent)],
            ))
            .unwrap_err()
            .code(),
        ErrorCode::ContentHeadConflict
    );
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&file.root_cid).unwrap());
}

// ============================================================================
// G-8: Old HEAD 15-minute grace & active snapshot extension
// ============================================================================

#[test]
fn g8_old_head_15m_grace_and_active_reader_extension() {
    let harness = TestHarness::new();
    let f1 = harness.store.upload_file(b"v1-only" as &[u8]).unwrap().cid;
    let c1 = harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/item", f1.clone(), Condition::Absent)],
        ))
        .unwrap();

    // Advance past f1's upload staging so only HEAD keeps it alive.
    harness.advance(4000);
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&f1).unwrap());

    // Pin an active snapshot of c1, then swap HEAD by removing /item.
    let (pinned_root, snap_guard) = harness.store.pin_snapshot(Some(&c1.head_cid)).unwrap();
    assert_eq!(pinned_root, c1.head_cid);

    harness
        .store
        .commit(&commit_req(
            None,
            vec![remove_change("/item", Condition::Any)],
        ))
        .unwrap();

    // Within 15m grace (14m): survives even if pin were dropped.
    harness.advance(840);
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&f1).unwrap());

    // Past 15m grace (20m total): still survives because active snapshot pin is held!
    harness.advance(360);
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&f1).unwrap());
    assert!(harness
        .store
        .inspect(&inspect_req(Some(c1.head_cid.clone()), "/item"))
        .is_ok());

    // Release active snapshot pin -> now eligible for reclamation.
    drop(snap_guard);
    harness.store.run_gc().unwrap();
    assert!(!harness.store.has_block(&f1).unwrap());
}

// ============================================================================
// G-10: Deletion consistency (crash between logical delete & unlink + reinsert)
// ============================================================================

#[test]
fn g10_deletion_consistency_reinsertion_and_crash_between_delete_and_unlink() {
    let mut harness = TestHarness::new();
    let payload = b"reinsert-me";
    let cid = harness.store.put_raw_block(payload).unwrap().cid;

    // Expire and inject crash between logical delete and physical unlink.
    harness.advance(7200);
    harness
        .store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    let _ = harness.store.run_gc();

    // Reopen: logical deletion must agree with integrity index (no stale Complete hit).
    harness.reopen();
    let avail = harness.store.probe(&probe_req(vec![cid.clone()])).unwrap();
    assert_eq!(avail.states, vec![Presence::Missing]);

    // Reinsert the exact same CID; subsequent GC recovery must NOT unlink the new copy!
    let receipt = harness.store.put_raw_block(payload).unwrap();
    assert_eq!(receipt.cid, cid);
    harness.store.run_gc().unwrap();
    assert_eq!(
        harness
            .store
            .download_file(&target(Some(cid), "/"), None)
            .unwrap()
            .data,
        payload
    );
}

// ============================================================================
// G-11: Clocks & restart (UTC forward/backward jumps delay expiry conservatively)
// ============================================================================

#[test]
fn g11_clock_anomalies_delay_expiry_conservatively_and_persist_across_reopen() {
    let mut harness = TestHarness::new();
    let cid = harness.store.put_raw_block(b"clock-sensitive").unwrap().cid;

    // Jump UTC wall clock forward 24h WITHOUT advancing monotonic clock -> must NOT expire prematurely!
    harness.clock.jump_utc_forward(Duration::from_secs(86_400));
    harness.store.run_gc().unwrap();
    assert!(
        harness.store.has_block(&cid).unwrap(),
        "forward UTC jump must not cause premature GC"
    );

    // Jump UTC wall clock backward 48h and advance monotonic clock 2h -> conservative delay!
    harness
        .clock
        .jump_utc_backward(Duration::from_secs(172_800));
    harness.clock.advance_monotonic(Duration::from_secs(7200));
    harness.store.run_gc().unwrap();
    assert!(
        harness.store.has_block(&cid).unwrap(),
        "backward UTC anomaly must conservatively delay expiry"
    );

    // Reopen with normal stable clock well past persistent UTC deadline -> eventually reclaimed.
    harness.clock.jump_utc_forward(Duration::from_secs(172_800));
    harness.reopen();
    harness.advance(7200);
    harness.store.run_gc().unwrap();
    assert!(!harness.store.has_block(&cid).unwrap());
}

// ============================================================================
// G-12 & G-13: Quota refuses eviction of protected blocks & eventual reclamation
// ============================================================================

#[test]
fn g12_g13_quota_never_evicts_protected_blocks_and_reclaims_shared_safely() {
    let harness = TestHarness::with_quota(128 * 1024);
    let protected = harness
        .store
        .put_raw_block(&vec![1u8; 32 * 1024])
        .unwrap()
        .cid;

    // Exceeding quota fails with 507 storage.full and MUST NOT evict `protected`!
    let err = harness
        .store
        .put_raw_block(&vec![2u8; 200 * 1024])
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StorageFull);
    assert!(harness.store.has_block(&protected).unwrap());

    // G-13: Shared block reachable via /keep survives when /drop is removed and expired.
    let shared = harness
        .store
        .upload_file(b"shared-content" as &[u8])
        .unwrap()
        .cid;
    let unique = harness
        .store
        .upload_file(b"unique-content" as &[u8])
        .unwrap()
        .cid;
    harness
        .store
        .commit(&commit_req(
            None,
            vec![
                bind_change("/keep", shared.clone(), Condition::Absent),
                bind_change("/drop-shared", shared.clone(), Condition::Absent),
                bind_change("/drop-unique", unique.clone(), Condition::Absent),
            ],
        ))
        .unwrap();
    harness
        .store
        .commit(&commit_req(
            None,
            vec![
                remove_change("/drop-shared", Condition::Any),
                remove_change("/drop-unique", Condition::Any),
            ],
        ))
        .unwrap();

    harness.advance(7200);
    harness.store.run_gc().unwrap();
    assert!(harness.store.has_block(&shared).unwrap());
    assert!(!harness.store.has_block(&unique).unwrap());
}

// ============================================================================
// G-14: Store & external trust directory isolation
// ============================================================================

#[test]
fn g14_store_isolation_and_external_trust_untouched() {
    let a = TestHarness::new();
    let b = TestHarness::new();

    // Create a simulated external trust DB file next to store A's content dir.
    let trust_dir = a.dir.path().join("trust");
    std::fs::create_dir_all(&trust_dir).unwrap();
    let trust_sentinel = trust_dir.join("trust.db");
    let sentinel_bytes = b"isolated-trust-state-v1";
    std::fs::write(&trust_sentinel, sentinel_bytes).unwrap();

    let cid = a.store.put_raw_block(b"only-in-a").unwrap().cid;
    assert!(a.store.has_block(&cid).unwrap());
    assert!(!b.store.has_block(&cid).unwrap());

    // GC in A never affects B or external trust state.
    a.advance(7200);
    a.store.run_gc().unwrap();
    assert_eq!(std::fs::read(&trust_sentinel).unwrap(), sentinel_bytes);
}
