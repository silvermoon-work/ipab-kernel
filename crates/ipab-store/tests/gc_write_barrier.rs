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
use ipab_store::gc::{GcCompletion, GcHooks};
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

fn pending_versions(h: &TestHarness) -> Vec<(i64, String, i64)> {
    let db = gc_db(h);
    let mut stmt = db
        .prepare("SELECT storage_version,cid,size FROM pending_unlinks ORDER BY storage_version")
        .unwrap();
    stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn assert_unlinked(path: &std::path::Path) {
    assert_eq!(
        path.metadata().unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
}

#[test]
fn controlled_gc_stops_at_batch_boundaries_without_losing_pending_versions() {
    struct Stop<'a>(&'a AtomicBool, bool);
    impl GcHooks for Stop<'_> {
        fn on_before_sweep_batch(&self, _: u64, index: usize) {
            if !self.1 && index == 1 {
                self.0.store(true, Ordering::Release);
            }
        }
        fn on_after_logical_delete(&self, _: u64) {
            if self.1 {
                self.0.store(true, Ordering::Release);
            }
        }
    }

    let h = TestHarness::new();
    let cids: Vec<_> = (0u16..66)
        .map(|i| h.store.put_raw_block(&i.to_le_bytes()).unwrap().cid)
        .collect();
    let paths: Vec<_> = cids.iter().map(|cid| block_path(&h, cid).1).collect();
    h.advance(3601);
    let stop = AtomicBool::new(false);
    for after_commit in [false, true] {
        stop.store(false, Ordering::Release);
        let (report, outcome) = h
            .store
            .run_gc_controlled_with_hooks(Some(&stop), &Stop(&stop, after_commit));
        assert_eq!(outcome.unwrap(), GcCompletion::Stopped);
        assert_eq!(report.swept_blocks, 0);
        assert_eq!(
            pending_versions(&h).len(),
            if after_commit { cids.len() } else { 0 }
        );
        for (cid, path) in cids.iter().zip(&paths) {
            assert!(path.is_file());
            assert_eq!(h.store.has_block(cid).unwrap(), !after_commit);
        }
    }
    let (report, outcome) = h.store.run_gc_controlled(None);
    assert_eq!(outcome.unwrap(), GcCompletion::Complete);
    assert_eq!((report.swept_blocks, report.reclaimed_bytes), (66, 132));
    assert!(pending_versions(&h).is_empty());
    for path in &paths {
        assert_unlinked(path);
    }
}

fn blocks(h: &TestHarness) -> Vec<(String, i64, i64, i64, i64)> {
    let db = gc_db(h);
    let mut stmt = db
        .prepare("SELECT cid,codec,size,storage_version,generation FROM blocks ORDER BY cid")
        .unwrap();
    stmt.query_map([], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

fn leave_pending(h: &TestHarness) -> std::path::PathBuf {
    let cid = h.store.put_raw_block(b"prior pending").unwrap().cid;
    let path = block_path(h, &cid).1;
    h.advance(7200);
    h.store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    assert_eq!(
        h.store.run_gc().unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    h.store.set_fault_point(FaultPoint::None);
    assert_eq!(pending_versions(h).len(), 1);
    assert!(path.is_file());
    path
}

#[test]
fn k5_one_cycle_marks_the_union_at_the_full_root_limit() {
    use std::collections::HashSet;
    use std::io::{self, Read, Write};
    use std::sync::{mpsc, Mutex};

    use ipab_protocol::v2::{root_id, MAX_ROOTS};
    use ipab_store::commit::CommitCheckpoint;
    use ipab_store::unixfs::dir::{encode_directory, DirEntryInput};

    struct AtIo<F>(Option<F>);
    impl<F: FnOnce()> Read for AtIo<F> {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            if let Some(f) = self.0.take() {
                f();
            }
            Ok(0)
        }
    }
    impl<F: FnOnce()> Write for AtIo<F> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(f) = self.0.take() {
                f();
            }
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    struct Expected<'a>(&'a HashSet<String>);
    impl GcHooks for Expected<'_> {
        fn on_initial_mark(&self, _: u64, marked: &HashSet<String>) {
            assert_eq!(marked, self.0);
        }
    }

    let h = TestHarness::new();
    let directory = |label: &str| {
        let leaf = compute_cid(CODEC_RAW, label.as_bytes());
        let graph = encode_directory(&[DirEntryInput {
            name: "entry".into(),
            cid: leaf.clone(),
            tsize: label.len() as u64,
        }])
        .unwrap();
        let mut car = Vec::new();
        write_car_v1(
            &graph.root_cid,
            &[
                (graph.root_cid.clone(), graph.root_bytes),
                (leaf.clone(), label.as_bytes().to_vec()),
            ],
            &mut car,
        )
        .unwrap();
        h.store.upload_car(car.as_slice()).unwrap();
        [graph.root_cid, leaf]
    };
    let raw = |label| h.store.put_raw_block(label).unwrap().cid;
    let main = h.store.root_inspect("main").unwrap().root.head_cid;
    let snapshot = directory("snapshot only");
    let old = directory("old head only");
    let staged = directory("staged closure only");
    let program = raw(b"program only");
    let file = raw(b"file stream only");
    let car = raw(b"CAR stream only");
    let bound_bytes = b"unpublished commit input only";
    let bound = raw(bound_bytes);
    let upload_bytes = b"active upload only";
    let upload = raw(upload_bytes);
    let victim = raw(b"not protected by any source");
    let victim_path = block_path(&h, &victim).1;
    let victim_bytes = victim_path.metadata().unwrap().len();
    let mounted: Vec<_> = (1..MAX_ROOTS)
        .map(|i| directory(&format!("mounted {i}")))
        .collect();
    h.advance(7200);

    let detached = h.store.root_create(Some(&old[0]), None).unwrap().root;
    h.store.root_delete(&detached.root_id).unwrap();
    for (i, [head, _]) in mounted.iter().enumerate() {
        let root = h
            .store
            .root_create(Some(head), (i % 2 == 0).then_some(900_000))
            .unwrap()
            .root;
        assert!(root_id(&root.root_id));
    }
    // The ABI list is not paginated; exercise every supported row, not a page-size proxy.
    assert_eq!(h.store.root_list().unwrap().roots.len(), MAX_ROOTS);
    assert_eq!(
        h.store.root_create(None, None),
        Err(ipab_store::RootOpError::Root(ipab_protocol::v2::ROOT_LIMIT))
    );
    assert_eq!(
        h.store
            .probe(&probe_req(vec![staged[0].clone()]))
            .unwrap()
            .states,
        [Presence::Complete]
    );
    let _snapshot = h.store.pin_snapshot(Some(&snapshot[0])).unwrap();
    let _program = h.store.pin_closure(&program).unwrap();
    let _duplicate = h.store.pin_closure(&mounted[0][1]).unwrap();
    let candidate = encode_directory(&[DirEntryInput {
        name: "commit".into(),
        cid: bound.clone(),
        tsize: bound_bytes.len() as u64,
    }])
    .unwrap()
    .root_cid;
    let expected: HashSet<_> = mounted
        .iter()
        .flatten()
        .chain(&snapshot)
        .chain(&old)
        .chain(&staged)
        .chain([&main, &program, &file, &car, &bound, &candidate, &upload])
        .map(ToString::to_string)
        .collect();
    assert_eq!(expected.len(), 2 * MAX_ROOTS + 11);

    let timeout = Duration::from_secs(60);
    let (arrive, paused) = mpsc::channel();
    let (resume, wait) = mpsc::channel();
    let wait = Mutex::new(wait);
    h.store.set_commit_hook(move |id, phase| {
        if id == "main" && phase == CommitCheckpoint::AfterBlockInstallBeforeHeadSwitch {
            arrive.send(()).unwrap();
            wait.lock().unwrap().recv_timeout(timeout).unwrap();
        }
    });
    std::thread::scope(|s| {
        let store = &h.store;
        let commit = s.spawn(|| {
            store.commit(&commit_req(
                Some(main.clone()),
                vec![bind_change("/commit", bound.clone(), Condition::Absent)],
            ))
        });
        paused.recv_timeout(timeout).unwrap();
        let download_target = target(Some(file), "/");
        let export_target = target(Some(car), "/");
        let mut upload_car = Vec::new();
        write_car_v1(
            &upload,
            &[(upload.clone(), upload_bytes.to_vec())],
            &mut upload_car,
        )
        .unwrap();
        let report = std::cell::OnceCell::new();
        store
            .download_file_to_writer(
                &download_target,
                None,
                AtIo(Some(|| {
                    store
                        .export_car_to_writer(
                            &export_target,
                            AtIo(Some(|| {
                                store
                                    .upload_car(upload_car.as_slice().chain(AtIo(Some(|| {
                                        report
                                            .set(
                                                store
                                                    .run_gc_with_hooks(&Expected(&expected))
                                                    .unwrap(),
                                            )
                                            .unwrap();
                                    }))))
                                    .unwrap();
                            })),
                        )
                        .unwrap();
                })),
            )
            .unwrap();
        resume.send(()).unwrap();
        assert_eq!(commit.join().unwrap().unwrap().head_cid, candidate);
        assert_eq!(
            report.into_inner().unwrap(),
            ipab_store::gc::GcReport {
                generation: 2,
                marked_blocks: expected.len(),
                swept_blocks: 1,
                reclaimed_bytes: victim_bytes,
                skipped_new_blocks: 0,
            }
        );
    });
    assert_unlinked(&victim_path);
    assert_eq!(
        blocks(&h)
            .iter()
            .map(|row| row.0.clone())
            .collect::<HashSet<_>>(),
        expected
    );
}

#[test]
fn k5_short_config_preserves_success_failure_and_disconnect_for_one_hour() {
    use std::io::{self, Read};

    struct Disconnect;
    impl Read for Disconnect {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::ConnectionReset))
        }
    }

    for mode in ["success", "truncated", "disconnect"] {
        let h = TestHarness::new();
        let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
        cfg.clock = Some(h.clock.clone());
        cfg.staging_ttl = Duration::from_secs(60);
        let h = TestHarness {
            store: ipab_store::ContentStore::open(cfg).unwrap(),
            ..h
        };
        let bytes = b"verified CAR prefix";
        let cid = compute_cid(CODEC_RAW, bytes);
        let missing = compute_cid(CODEC_RAW, b"incomplete block");
        let mut car = Vec::new();
        write_car_v1(
            &cid,
            &[
                (cid.clone(), bytes.to_vec()),
                (missing.clone(), b"incomplete block".to_vec()),
            ],
            &mut car,
        )
        .unwrap();
        match mode {
            "success" => {
                let receipt = h.store.upload_car(car.as_slice()).unwrap();
                let expected =
                    ipab_store::gc::ManualClock::new(common::BASE_UTC_MILLIS + 3_600_000)
                        .now_time();
                assert_eq!(receipt.protected_until, expected);
            }
            "truncated" => assert!(h.store.upload_car(&car[..car.len() - 1]).is_err()),
            "disconnect" => assert!(h
                .store
                .upload_car((&car[..car.len() - 1]).chain(Disconnect))
                .is_err()),
            _ => unreachable!(),
        }
        let paths = if mode == "success" {
            vec![block_path(&h, &cid).1, block_path(&h, &missing).1]
        } else {
            assert!(!h.store.has_block(&missing).unwrap());
            vec![block_path(&h, &cid).1]
        };
        let db = gc_db(&h);
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM active_uploads", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0
        );
        h.clock.advance(Duration::from_millis(3_599_999));
        assert_eq!(h.store.run_gc().unwrap().swept_blocks, 0, "{mode}");
        assert!(paths.iter().all(|p| p.is_file()), "{mode}");
        h.clock.advance(Duration::from_millis(1));
        assert_eq!(h.store.run_gc().unwrap().swept_blocks, paths.len());
        for path in paths {
            assert_unlinked(&path);
        }
    }
}

#[test]
fn k5_upload_dedup_uses_disk_barrier_during_paused_mark_and_handoff() {
    use std::io::{self, Read};
    use std::sync::{mpsc, Mutex};

    const TIMEOUT: Duration = Duration::from_secs(30);
    struct Eof {
        ready: mpsc::Sender<()>,
        resume: mpsc::Receiver<()>,
    }
    impl Read for Eof {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.ready.send(()).unwrap();
            self.resume.recv_timeout(TIMEOUT).unwrap();
            Ok(0)
        }
    }
    struct PausedMark<'a> {
        h: &'a TestHarness,
        start: mpsc::Sender<()>,
        ready: Mutex<mpsc::Receiver<()>>,
        finish: mpsc::Sender<()>,
        staged: Mutex<mpsc::Receiver<()>>,
        handoff: bool,
        old: &'a [(Cid, Vec<u8>)],
        new: &'a Cid,
        car_root: &'a Cid,
        queued: std::sync::atomic::AtomicUsize,
    }
    impl GcHooks for PausedMark<'_> {
        fn on_mark_started(&self, generation: u64) {
            self.start.send(()).unwrap();
            self.ready.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            let db = gc_db(self.h);
            assert_eq!(
                db.query_row("SELECT COUNT(*) FROM active_uploads", [], |r| r
                    .get::<_, usize>(0))
                    .unwrap(),
                self.old.len() + 1
            );
            for (cid, _) in self.old {
                let born: u64 = db
                    .query_row(
                        "SELECT generation FROM blocks WHERE cid=?1",
                        [cid.as_str()],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert!(born < generation);
            }
            assert_eq!(
                db.query_row(
                    "SELECT generation FROM blocks WHERE cid=?1",
                    [self.new.as_str()],
                    |r| r.get::<_, u64>(0)
                )
                .unwrap(),
                generation
            );
            if self.handoff {
                self.finish.send(()).unwrap();
                self.staged.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
                assert_eq!(
                    db.query_row("SELECT COUNT(*) FROM active_uploads", [], |r| r
                        .get::<_, usize>(0))
                        .unwrap(),
                    0
                );
                assert_eq!(
                    db.query_row(
                        "SELECT COUNT(*) FROM upload_staging WHERE utc>?1",
                        [ipab_store::gc::Clock::now_utc_millis(&*self.h.clock)],
                        |r| r.get::<_, usize>(0),
                    )
                    .unwrap(),
                    self.old.len() + 1
                );
            }
        }

        fn on_barrier_drained(&self, _: u64, roots: &[Cid], _: &std::collections::HashSet<String>) {
            self.queued.fetch_add(
                roots.iter().filter(|cid| *cid != self.car_root).count(),
                Ordering::SeqCst,
            );
        }
    }

    for handoff in [false, true] {
        let h = TestHarness::new();
        let old: Vec<_> = (0_u8..64)
            .map(|i| {
                let bytes = vec![b'o', i];
                (h.store.put_raw_block(&bytes).unwrap().cid, bytes)
            })
            .collect();
        let witness = h.store.put_raw_block(b"unprotected witness").unwrap().cid;
        let (_, witness_path) = block_path(&h, &witness);
        let new_bytes = b"installed within GC".to_vec();
        let new = compute_cid(CODEC_RAW, &new_bytes);
        let missing = compute_cid(CODEC_RAW, b"absent CAR root");
        let mut records = vec![(new.clone(), new_bytes); 64];
        records.extend(old.iter().cloned().cycle().take(4096));
        let mut car = Vec::new();
        write_car_v1(&missing, &records, &mut car).unwrap();
        h.advance(7200);

        std::thread::scope(|s| {
            let (start, go) = mpsc::channel();
            let (ready, paused) = mpsc::channel();
            let (finish, resume) = mpsc::channel();
            let (done, staged) = mpsc::channel();
            let store = &h.store;
            s.spawn(move || {
                go.recv_timeout(TIMEOUT).unwrap();
                assert!(store
                    .upload_car(car.as_slice().chain(Eof { ready, resume }))
                    .is_err());
                done.send(()).unwrap();
            });
            let hook = PausedMark {
                h: &h,
                start,
                ready: Mutex::new(paused),
                finish,
                staged: Mutex::new(staged),
                handoff,
                old: &old,
                new: &new,
                car_root: &missing,
                queued: Default::default(),
            };
            let report = h.store.run_gc_with_hooks(&hook);
            if !handoff {
                hook.finish.send(()).unwrap();
                hook.staged.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
            let report = report.unwrap();
            assert_eq!(
                hook.queued.load(Ordering::SeqCst),
                0,
                "upload CID queued in memory"
            );
            assert_eq!(
                (
                    report.generation,
                    report.marked_blocks,
                    report.skipped_new_blocks
                ),
                (2, 66, 1)
            );
            assert_eq!((report.swept_blocks, report.reclaimed_bytes), (1, 19));
            assert_unlinked(&witness_path);
            for cid in old.iter().map(|(cid, _)| cid).chain([&new]) {
                assert!(block_path(&h, cid).1.is_file());
            }
        });
        h.advance(3600);
        assert_eq!(h.store.run_gc().unwrap().swept_blocks, 65);
    }
}

#[test]
fn k5_upload_reinstalls_if_gc_wins_between_verification_and_registration() {
    let h = TestHarness::new();
    let data = b"stale upload reuse";
    let cid = h.store.put_raw_block(data).unwrap().cid;
    let (version, path) = block_path(&h, &cid);
    h.advance(3600);
    let (arrive, paused) = std::sync::mpsc::channel();
    let (resume, wait) = std::sync::mpsc::channel();
    let wait = std::sync::Mutex::new(wait);
    let target = cid.clone();
    let timeout = Duration::from_secs(30);
    h.store.set_io_hook(move |phase| {
        if let ipab_store::StoreIoCheckpoint::ReuseVerified {
            cid,
            version: observed,
        } = phase
        {
            assert_eq!(cid, &target);
            assert_eq!(observed as i64, version);
            arrive.send(()).unwrap();
            wait.lock().unwrap().recv_timeout(timeout).unwrap();
        }
    });
    std::thread::scope(|s| {
        let upload = s.spawn(|| h.store.put_raw_block(data));
        paused.recv_timeout(timeout).unwrap();
        let report = h.store.run_gc().unwrap();
        assert_eq!(
            (report.swept_blocks, report.reclaimed_bytes),
            (1, data.len() as u64)
        );
        assert_unlinked(&path);
        assert!(!h.store.has_block(&cid).unwrap());
        resume.send(()).unwrap();
        assert_eq!(upload.join().unwrap().unwrap().cid, cid);
    });
    let (new_version, new_path) = block_path(&h, &cid);
    assert!(new_version > version);
    assert_eq!(std::fs::read(&new_path).unwrap(), data);
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 0);
}

#[test]
fn k5_verified_links_abort_without_replaying_pending() {
    let h = TestHarness::new();
    let pending_path = leave_pending(&h);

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
    let before = blocks(&h);
    let pending = pending_versions(&h);
    assert_eq!(
        h.store.run_gc().unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    assert!(victim_path.is_file() && file_path.is_file() && pending_path.is_file());
    assert_eq!(blocks(&h), before);
    assert_eq!(pending_versions(&h), pending);
    db.execute(
        "INSERT INTO block_links VALUES(?1,?2)",
        [head.as_str(), file.as_str()],
    )
    .unwrap();
    assert!(h.store.run_gc().unwrap().swept_blocks >= 2);
    assert_unlinked(&victim_path);
    assert_unlinked(&pending_path);
    assert!(file_path.is_file());
    assert!(pending_versions(&h).is_empty());
}

#[test]
fn k5_invalid_root_index_and_stage_fail_closed() {
    for fault in [
        "missing main",
        "invalid main head",
        "root query",
        "illegal non-main",
        "staged flag",
        "extra link",
        "wrong version",
        "missing descendant",
        "damaged reachable file",
    ] {
        let h = TestHarness::new();
        let pending_path = leave_pending(&h);
        let v = h
            .store
            .put_raw_block(b"untouched on uncertain mark")
            .unwrap()
            .cid;
        let (_, watch) = block_path(&h, &v);
        let leaf = h.store.put_raw_block(b"verified child").unwrap().cid;
        let (version, leaf_path) = block_path(&h, &leaf);
        let leaf_bytes = std::fs::read(&leaf_path).unwrap();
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
        let original_blocks = blocks(&h);
        let (_, codec, size, _, generation) = original_blocks
            .iter()
            .find(|row| row.0 == leaf.as_str())
            .unwrap();
        let main_trigger: String = db
            .query_row(
                "SELECT sql FROM sqlite_master WHERE name='roots_keep_main'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        match fault {
            "missing main" => db
                .execute_batch(
                    "DROP TRIGGER roots_keep_main; DELETE FROM roots WHERE root_id='main'",
                )
                .unwrap(),
            "invalid main head" => {
                db.execute(
                    "UPDATE roots SET head_cid='not-a-cid' WHERE root_id='main'",
                    [],
                )
                .unwrap();
            }
            "root query" => db
                .execute_batch("ALTER TABLE roots RENAME TO inaccessible_roots")
                .unwrap(),
            "illegal non-main" => {
                db.execute_batch("PRAGMA ignore_check_constraints=ON")
                    .unwrap();
                db.execute(
                    "INSERT INTO roots(root_id,head_cid) VALUES('invalid-root',?1)",
                    [head.as_str()],
                )
                .unwrap();
            }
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
                std::fs::remove_file(&leaf_path).unwrap();
                db.execute("DELETE FROM blocks WHERE cid=?1", [leaf.as_str()])
                    .unwrap();
            }
            "damaged reachable file" => std::fs::write(&leaf_path, b"wrong bytes!!!").unwrap(),
            _ => unreachable!(),
        }
        let before = blocks(&h);
        let pending = pending_versions(&h);
        let files = [&watch, &pending_path, &block_path(&h, &head).1, &leaf_path];
        let snapshot = || {
            files.map(|path| match std::fs::read(path) {
                Ok(data) => Some(data),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => panic!("{path:?}: {error}"),
            })
        };
        let before_files = snapshot();
        assert_eq!(
            h.store.run_gc().unwrap_err().code(),
            ErrorCode::StorageFailure,
            "{fault}"
        );
        assert_eq!(blocks(&h), before, "{fault}");
        assert_eq!(pending_versions(&h), pending, "{fault}");
        assert_eq!(snapshot(), before_files, "{fault}");
        match fault {
            "missing main" => {
                db.execute(
                    "INSERT INTO roots(root_id,head_cid) VALUES('main',?1)",
                    [head.as_str()],
                )
                .unwrap();
                db.execute_batch(&main_trigger).unwrap();
            }
            "invalid main head" => {
                db.execute(
                    "UPDATE roots SET head_cid=?1 WHERE root_id='main'",
                    [head.as_str()],
                )
                .unwrap();
            }
            "root query" => db
                .execute_batch("ALTER TABLE inaccessible_roots RENAME TO roots")
                .unwrap(),
            "illegal non-main" => {
                db.execute("DELETE FROM roots WHERE root_id='invalid-root'", [])
                    .unwrap();
            }
            "staged flag" => {
                db.execute("UPDATE staged SET is_closure=1 WHERE cid=?1", [v.as_str()])
                    .unwrap();
            }
            "extra link" => {
                db.execute(
                    "DELETE FROM block_links WHERE parent_cid=?1 AND child_cid=?2",
                    [head.as_str(), v.as_str()],
                )
                .unwrap();
            }
            "wrong version" => {
                db.execute(
                    "UPDATE blocks SET storage_version=?2 WHERE cid=?1",
                    rusqlite::params![leaf.as_str(), version],
                )
                .unwrap();
            }
            "missing descendant" => {
                db.execute(
                    "INSERT INTO blocks VALUES(?1,?2,?3,?4,?5)",
                    rusqlite::params![leaf.as_str(), codec, size, version, generation],
                )
                .unwrap();
                std::fs::write(&leaf_path, &leaf_bytes).unwrap();
            }
            "damaged reachable file" => std::fs::write(&leaf_path, &leaf_bytes).unwrap(),
            _ => unreachable!(),
        }
        assert!(h.store.run_gc().unwrap().swept_blocks >= 2, "{fault}");
        assert_unlinked(&watch);
        assert_unlinked(&pending_path);
        assert!(pending_versions(&h).is_empty(), "{fault}");
        assert_eq!(std::fs::read(&leaf_path).unwrap(), leaf_bytes, "{fault}");
    }
}

#[test]
fn k5_startup_will_not_replay_pending_if_staged_metadata_is_invalid() {
    let h = TestHarness::new();
    let path = leave_pending(&h);
    let watch = h
        .store
        .put_raw_block(b"startup failure witness")
        .unwrap()
        .cid;
    let (_, watch_path) = block_path(&h, &watch);
    h.advance(7200);
    let before = blocks(&h);
    let pending = pending_versions(&h);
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
    assert_eq!(blocks(&h), before);
    assert_eq!(pending_versions(&h), pending);
    assert_eq!(std::fs::read(&path).unwrap(), b"prior pending");
    assert_eq!(
        std::fs::read(&watch_path).unwrap(),
        b"startup failure witness"
    );
    gc_db(&h)
        .execute("DELETE FROM staged WHERE cid='not-a-cid'", [])
        .unwrap();
    let store = ipab_store::ContentStore::open(cfg).unwrap();
    assert_unlinked(&path);
    assert!(pending_versions(&h).is_empty());
    assert_eq!(store.run_gc().unwrap().swept_blocks, 1);
    assert_unlinked(&watch_path);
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
    h.advance(3600);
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
    let (old_version, old_path) = block_path(&h, &cid);
    let absent = h
        .store
        .put_raw_block(b"already physically absent")
        .unwrap()
        .cid;
    let (absent_version, absent_path) = block_path(&h, &absent);
    h.advance(7200);
    h.store
        .set_fault_point(FaultPoint::BetweenGcLogicalDeleteAndUnlink);
    assert!(h.store.run_gc().is_err());
    assert!(!h.store.has_block(&cid).unwrap());
    let pending = vec![
        (old_version, cid.to_string(), payload.len() as i64),
        (
            absent_version,
            absent.to_string(),
            b"already physically absent".len() as i64,
        ),
    ];
    assert_eq!(pending_versions(&h), pending);
    std::fs::remove_file(absent_path).unwrap();
    std::fs::write(&old_path, b"actual bytes").unwrap();

    h.clock.jump_utc_backward(Duration::from_secs(60));
    h.reopen();
    assert!(old_path.is_file());
    assert_eq!(h.store.put_raw_block(payload).unwrap().cid, cid);
    let (new_version, new_path) = block_path(&h, &cid);
    assert!(new_version > absent_version);
    assert_eq!(pending_versions(&h), pending);
    let live_before = blocks(&h);
    assert!(live_before
        .iter()
        .any(|row| row.0 == cid.as_str() && row.3 == new_version));
    assert!(old_path.is_file() && new_path.is_file());
    h.clock.jump_utc_forward(Duration::from_secs(60));

    let db = gc_db(&h);
    db.execute_batch(
        "CREATE TABLE unlink_audit(storage_version INTEGER, cid TEXT, size INTEGER);
         CREATE TRIGGER record_unlink AFTER DELETE ON pending_unlinks
         BEGIN INSERT INTO unlink_audit VALUES(OLD.storage_version, OLD.cid, OLD.size); END;",
    )
    .unwrap();
    let report = h.store.run_gc().unwrap();
    assert_eq!(report.generation, 3);
    assert_eq!(report.marked_blocks, 2);
    assert_eq!(report.skipped_new_blocks, 0);
    assert_eq!(report.swept_blocks, 1);
    assert_eq!(report.reclaimed_bytes, b"actual bytes".len() as u64);
    assert_unlinked(&old_path);
    assert_eq!(blocks(&h), live_before);
    assert!(pending_versions(&h).is_empty());
    let confirmed = db
        .prepare("SELECT storage_version,cid,size FROM unlink_audit ORDER BY rowid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(confirmed, pending);
    db.execute_batch("DROP TRIGGER record_unlink; DROP TABLE unlink_audit")
        .unwrap();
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
    let (frozen, completion) = h.store.run_gc_controlled_with_hooks(None, &Rollback(&h));
    assert_eq!(completion.unwrap(), GcCompletion::Frozen);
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
    let mut cfg = ipab_store::StoreConfig::new(h.dir.path().join("content"));
    cfg.clock = Some(h.clock.clone());
    cfg.sweep_batch_size = 1;
    let h = TestHarness {
        store: ipab_store::ContentStore::open(cfg).unwrap(),
        ..h
    };
    let pending_path = leave_pending(&h);
    let a = h.store.put_raw_block(b"sentinel a").unwrap().cid;
    let b = h.store.put_raw_block(b"sentinel b").unwrap().cid;
    let leaf = h.store.put_raw_block(b"late closure").unwrap().cid;
    let paths = [&a, &b, &leaf].map(|cid| block_path(&h, cid).1);
    h.advance(7200);
    let before = blocks(&h);
    let pending = pending_versions(&h);
    let hook = LateCorruption { h: &h, leaf };
    assert_eq!(
        h.store.run_gc_with_hooks(&hook).unwrap_err().code(),
        ErrorCode::StorageFailure
    );
    assert_eq!(blocks(&h), before);
    assert_eq!(pending_versions(&h), pending);
    assert_eq!(std::fs::read(&paths[0]).unwrap(), b"sentinel a");
    assert_eq!(std::fs::read(&paths[1]).unwrap(), b"sentinel b");
    assert_eq!(std::fs::read(&paths[2]).unwrap(), b"broken");
    assert_eq!(std::fs::read(&pending_path).unwrap(), b"prior pending");
    std::fs::write(&paths[2], b"late closure").unwrap();
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 4);
    for path in paths.iter().chain([&pending_path]) {
        assert_unlinked(path);
    }
    assert!(pending_versions(&h).is_empty());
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
fn k5_unlink_succeeds_before_confirmation_failure_and_retry_does_not_count_it() {
    let h = TestHarness::new();
    let first = h
        .store
        .put_raw_block(b"unlink before confirmation")
        .unwrap()
        .cid;
    let second = h
        .store
        .put_raw_block(b"only counted removal on retry")
        .unwrap()
        .cid;
    let (v1, p1) = block_path(&h, &first);
    let (v2, p2) = block_path(&h, &second);
    let bytes1 = p1.metadata().unwrap().len();
    let bytes2 = p2.metadata().unwrap().len();
    let db = gc_db(&h);
    db.execute_batch(&format!(
        "CREATE TRIGGER reject_confirmation BEFORE DELETE ON pending_unlinks
         WHEN OLD.storage_version={v1} BEGIN SELECT RAISE(ABORT,'confirmation denied'); END;"
    ))
    .unwrap();
    h.advance(3600);
    let error = h.store.run_gc().unwrap_err();
    assert_eq!(error.code(), ErrorCode::StorageFailure);
    assert_unlinked(&p1);
    assert!(p2.is_file());
    assert!(!h.store.has_block(&first).unwrap() && !h.store.has_block(&second).unwrap());
    assert_eq!(
        pending_versions(&h),
        [
            (v1, first.to_string(), bytes1 as i64),
            (v2, second.to_string(), bytes2 as i64),
        ]
    );
    db.execute_batch("DROP TRIGGER reject_confirmation")
        .unwrap();
    let report = h.store.run_gc().unwrap();
    assert_eq!((report.swept_blocks, report.reclaimed_bytes), (1, bytes2));
    assert_unlinked(&p1);
    assert_unlinked(&p2);
    assert!(pending_versions(&h).is_empty());
    let empty = h.store.run_gc().unwrap();
    assert_eq!(
        (empty.generation, empty.swept_blocks, empty.reclaimed_bytes),
        (report.generation + 1, 0, 0)
    );
}

#[test]
fn k5_final_empty_batch_rechecks_protection_for_already_planned_blocks() {
    struct Tail<'a> {
        h: &'a TestHarness,
        empty_batch: usize,
        first: Cid,
        second: Cid,
        drains: std::sync::atomic::AtomicUsize,
    }
    impl GcHooks for Tail<'_> {
        fn on_before_sweep_batch(&self, _: u64, index: usize) {
            assert!(index <= self.empty_batch);
            if index == self.empty_batch {
                assert_eq!(
                    self.h
                        .store
                        .probe(&probe_req(vec![self.first.clone()]))
                        .unwrap()
                        .states,
                    [Presence::Complete]
                );
            }
        }

        fn on_barrier_drained(
            &self,
            _: u64,
            _: &[Cid],
            marked: &std::collections::HashSet<String>,
        ) {
            assert!(marked.contains(self.first.as_str()));
            if self.drains.fetch_add(1, Ordering::SeqCst) == 0 {
                assert!(!marked.contains(self.second.as_str()));
                assert_eq!(
                    self.h
                        .store
                        .probe(&probe_req(vec![self.second.clone()]))
                        .unwrap()
                        .states,
                    [Presence::Complete]
                );
            } else {
                assert!(marked.contains(self.second.as_str()));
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
    let first = h.store.put_raw_block(b"first tail rescue").unwrap().cid;
    let second = h.store.put_raw_block(b"second tail rescue").unwrap().cid;
    let victim = h.store.put_raw_block(b"not rescued").unwrap().cid;
    let paths = [&first, &second, &victim].map(|cid| block_path(&h, cid).1);
    let bytes = paths[2].metadata().unwrap().len();
    h.advance(3600);
    let empty_batch = blocks(&h).len();
    assert_eq!(empty_batch, 4);
    let hook = Tail {
        h: &h,
        empty_batch,
        first,
        second,
        drains: Default::default(),
    };
    let report = h.store.run_gc_with_hooks(&hook).unwrap();
    assert_eq!(hook.drains.load(Ordering::SeqCst), 2);
    assert_eq!(
        report,
        ipab_store::gc::GcReport {
            generation: 2,
            marked_blocks: 3,
            swept_blocks: 1,
            reclaimed_bytes: bytes,
            skipped_new_blocks: 0
        }
    );
    assert_eq!(std::fs::read(&paths[0]).unwrap(), b"first tail rescue");
    assert_eq!(std::fs::read(&paths[1]).unwrap(), b"second tail rescue");
    assert_unlinked(&paths[2]);
    h.advance(3600);
    assert_eq!(h.store.run_gc().unwrap().swept_blocks, 2);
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

#[test]
fn explicit_staging_recovery_merges_deadlines_across_configuration_changes() {
    use ipab_store::gc::{ManualClock, ProtectionWindow};
    use ipab_store::{ContentStore, StoreConfig};

    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(common::BASE_UTC_MILLIS));
    let mut config = StoreConfig::new(dir.path());
    config.clock = Some(clock.clone());
    let store = ContentStore::open(config.clone()).unwrap();
    let original = store.upload_file(b"original".as_slice()).unwrap();
    assert_eq!(
        original.protected_until.as_str(),
        "2026-12-19T01:00:00.000Z"
    );
    let bytes = b"recovered bytes".to_vec();
    let recovered = compute_cid(CODEC_RAW, &bytes);
    store
        .record_abandoned_upload_for_recovery(&[(recovered.clone(), bytes)], None)
        .unwrap();
    drop(store);

    clock.advance(Duration::from_millis(1000));
    config.staging_window = ProtectionWindow::from_millis(250);
    config.staging_ttl = Duration::from_secs(60);
    let store = ContentStore::open(config.clone()).unwrap();
    let dedup = store.upload_file(b"original".as_slice()).unwrap();
    assert_eq!(dedup.protected_until.as_str(), "2026-12-19T00:00:01.250Z");
    let missing = compute_cid(CODEC_RAW, b"missing");
    let probe = store.probe(&probe_req(vec![missing])).unwrap();
    assert_eq!(probe.states, [Presence::Missing]);
    assert_eq!(probe.protected_until, dedup.protected_until);
    drop(store);

    config.staging_window = None;
    let store = ContentStore::open(config).unwrap();
    clock.advance(Duration::from_millis(249));
    store.run_gc().unwrap();
    assert!(store.has_block(&recovered).unwrap());
    clock.advance_monotonic(Duration::from_millis(1));
    store.run_gc().unwrap();
    assert!(store.has_block(&recovered).unwrap());
    clock.jump_utc_forward(Duration::from_millis(1));
    store.run_gc().unwrap();
    assert!(!store.has_block(&recovered).unwrap());
    assert!(store.has_block(&original.cid).unwrap());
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
