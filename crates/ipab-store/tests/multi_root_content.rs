mod common;

use common::*;
use ipab_protocol::{v2::Target, Change, Cid, Condition, Detail, Node, UInt};
use ipab_store::{ContentStore, RootCommit, RootOpError};
use std::time::Duration;

fn metadata(h: &TestHarness) -> rusqlite::Connection {
    rusqlite::Connection::open(h.dir.path().join("content").join("metadata.db")).unwrap()
}

fn blocks(h: &TestHarness) -> std::collections::BTreeMap<String, u64> {
    let db = metadata(h);
    let mut statement = db
        .prepare("SELECT cid,storage_version FROM blocks")
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn assert_error(error: RootOpError, status: u16, code: &str, detail: Option<&Detail>) {
    assert_eq!(
        (error.http_status(), error.code(), error.detail()),
        (status, code, detail)
    );
}

fn target(root: &str, p: &str) -> Target {
    Target::Root {
        root_id: root.into(),
        path: path(p),
    }
}

fn commit(
    store: &ContentStore,
    root: &str,
    expected: Option<&Cid>,
    changes: &[Change],
) -> ipab_store::RootCommitOutcome {
    store
        .commit_root(RootCommit {
            root_id: root,
            expected_head: expected,
            changes,
        })
        .unwrap()
}

#[test]
fn private_capture_and_fixed_cid_pagination_survive_source_deletion() {
    let h = TestHarness::new();
    let root = h.store.root_create(None, None).unwrap().root;
    let file = h.store.upload_file(&b"source"[..]).unwrap().cid;
    let head = commit(
        &h.store,
        &root.root_id,
        Some(&root.head_cid),
        &[
            bind_change("/dir/a", file.clone(), Condition::Absent),
            bind_change("/dir/b", file.clone(), Condition::Absent),
        ],
    );
    assert_eq!(h.store.head_cid().unwrap(), root.head_cid);
    let first = h
        .store
        .list_target(&target(&root.root_id, "/dir"), None, UInt::new(1))
        .unwrap();
    let captured = h.store.capture(&target(&root.root_id, "/dir/a")).unwrap();
    let for_car = h.store.capture(&target(&root.root_id, "/dir/a")).unwrap();
    assert_eq!(
        (captured.root_cid(), captured.cid()),
        (&head.head_cid, &file)
    );
    let orphan = h.store.put_raw_block(b"unprotected").unwrap().cid;
    h.store.root_delete(&root.root_id).unwrap();
    let err = h.store.capture(&target(&root.root_id, "/")).unwrap_err();
    assert_eq!(
        (err.http_status(), err.code(), err.detail()),
        (404, "root.notFound", None)
    );
    let next = h
        .store
        .list_target(
            &Target::Cid {
                cid: first.cid,
                path: path("/"),
            },
            first.next.as_deref(),
            UInt::new(1),
        )
        .unwrap();
    assert_eq!(next.entries[0].name, "b");
    assert!(next.next.is_none());
    h.clock.advance(Duration::from_secs(3601));
    h.store.run_gc().unwrap();
    assert!(!h.store.has_block(&orphan).unwrap());
    let mut bytes = Vec::new();
    let meta = captured.download_to_writer(None, &mut bytes).unwrap();
    assert_eq!(meta.root_cid, head.head_cid);
    assert_eq!(meta.node_cid, file);
    assert_eq!(bytes, b"source");
    let mut car = Vec::new();
    let resolved = for_car.export_to_writer(&mut car).unwrap();
    assert_eq!((&resolved.root_cid, &resolved.cid), (&head.head_cid, &file));
    let imported = TestHarness::new();
    assert_eq!(imported.store.upload_car(car.as_slice()).unwrap().cid, file);
    let actual = imported
        .store
        .download_file(&common::target(Some(file.clone()), "/"), None)
        .unwrap();
    assert_eq!(actual.data, b"source");
    h.store.run_gc().unwrap();
    assert!(!h.store.has_block(&file).unwrap());
}

#[test]
fn cross_root_bind_conflicts_and_noops_use_target_head_and_global_cursor() {
    let h = TestHarness::new();
    let a = h.store.root_create(None, None).unwrap().root;
    let b = h.store.root_create(None, None).unwrap().root;
    let file = h.store.upload_file(&b"shared"[..]).unwrap().cid;
    commit(
        &h.store,
        &a.root_id,
        None,
        &[bind_change("/draft/file", file.clone(), Condition::Any)],
    );
    let source = h.store.capture(&target(&a.root_id, "/draft")).unwrap();
    let binding = bind_change("/release", source.cid().clone(), Condition::Absent);
    let published = commit(
        &h.store,
        &b.root_id,
        Some(&b.head_cid),
        std::slice::from_ref(&binding),
    );
    h.store.root_delete(&a.root_id).unwrap();
    assert_eq!(
        h.store
            .inspect_target(&target(&b.root_id, "/release/file"))
            .unwrap()
            .cid,
        file
    );
    let changes = [remove_change("/missing", Condition::Any), binding];
    let err = h
        .store
        .commit_root(RootCommit {
            root_id: &b.root_id,
            expected_head: Some(&b.head_cid),
            changes: &changes,
        })
        .unwrap_err();
    assert_eq!(err.code(), "content.headConflict");
    assert_eq!(
        err.detail(),
        Some(&Detail::Head {
            actual: published.head_cid.clone()
        })
    );
    let err = h
        .store
        .commit_root(RootCommit {
            root_id: &b.root_id,
            expected_head: None,
            changes: &changes,
        })
        .unwrap_err();
    assert_eq!(err.code(), "content.pathConflict");
    assert_eq!(
        err.detail(),
        Some(&Detail::Path {
            index: 1u32.into(),
            actual: Some(source.cid().clone())
        })
    );
    let unrelated = commit(
        &h.store,
        "main",
        None,
        &[bind_change("/other", file, Condition::Any)],
    );
    let noop = commit(
        &h.store,
        &b.root_id,
        None,
        &[bind_change(
            "/release",
            source.cid().clone(),
            Condition::Any,
        )],
    );
    assert_eq!(noop.previous_head, published.head_cid);
    assert_eq!(noop.head_cid, published.head_cid);
    assert_eq!(noop.cursor, unrelated.cursor);
    assert_eq!(h.events.sequence(), 3);
    assert_eq!(h.events.events()[1].root_id, b.root_id);
}

#[test]
fn bind_reuses_file_and_bundle_versions_and_reclassifies_manifest() {
    let h = TestHarness::new();
    commit_valid_bundle(
        &h.store,
        "/bundle",
        "title: B\nentry: index.json\ntype: type.yaml\n",
        "contentType: application/json\n",
        b"{}",
        None,
    );
    let bundle = h.store.capture(&target("main", "/bundle")).unwrap();
    let a = h.store.root_create(Some(bundle.cid()), None).unwrap().root;
    let b = h.store.root_create(None, None).unwrap().root;
    let file = h.store.capture(&target(&a.root_id, "/index.json")).unwrap();
    let before = blocks(&h);
    let b_head = commit(
        &h.store,
        &b.root_id,
        None,
        &[
            bind_change("/copy/bundle", bundle.cid().clone(), Condition::Absent),
            bind_change("/copy/file", file.cid().clone(), Condition::Absent),
        ],
    );
    let copy = h.store.capture(&target(&b.root_id, "/copy")).unwrap();
    let mut expected = before;
    let after = blocks(&h);
    for ancestor in [&b_head.head_cid, copy.cid()] {
        assert!(expected
            .insert(ancestor.as_str().into(), after[ancestor.as_str()])
            .is_none());
    }
    assert_eq!(expected, after);
    h.store.root_delete(&a.root_id).unwrap();
    assert!(matches!(
        h.store
            .inspect_target(&target(&b.root_id, "/copy/bundle"))
            .unwrap()
            .node,
        Node::Bundle { .. }
    ));
    let mut reused = Vec::new();
    h.store
        .download_target_to_writer(&target(&b.root_id, "/copy/file"), None, &mut reused)
        .unwrap();
    assert_eq!(reused, b"{}");
    commit(
        &h.store,
        &b.root_id,
        Some(&b_head.head_cid),
        &[remove_change("/copy/bundle/.bundle.yaml", Condition::Any)],
    );
    assert!(matches!(
        h.store
            .inspect_target(&target(&b.root_id, "/copy/bundle"))
            .unwrap()
            .node,
        Node::Directory {
            invalid_manifest: false,
            ..
        }
    ));
}

#[test]
fn missing_candidate_start_and_descendant_have_distinct_errors() {
    let h = TestHarness::new();
    let a = h.store.root_create(None, None).unwrap().root;
    let b = h.store.root_create(None, None).unwrap().root;
    let raw = h.store.put_raw_block(b"link target").unwrap().cid;
    commit(
        &h.store,
        &a.root_id,
        None,
        &[bind_change("/dir/link", raw.clone(), Condition::Any)],
    );
    let dir = h.store.capture(&target(&a.root_id, "/dir")).unwrap();
    let version = blocks(&h)[raw.as_str()];
    let tail = &raw.as_str()[raw.as_str().len() - 2..];
    std::fs::remove_file(
        h.dir
            .path()
            .join("content")
            .join("blocks")
            .join(tail)
            .join(format!("{raw}_{version}.blk")),
    )
    .unwrap();
    for (cid, status, code, detail) in [
        (raw.clone(), 404, "content.notFound", None),
        (
            dir.cid().clone(),
            409,
            "content.incomplete",
            Some(Detail::Missing {
                cids: vec![raw.clone()],
            }),
        ),
    ] {
        let err = h
            .store
            .commit_root(RootCommit {
                root_id: &b.root_id,
                expected_head: None,
                changes: &[bind_change("/bad", cid, Condition::Any)],
            })
            .unwrap_err();
        assert_error(err, status, code, detail.as_ref());
    }
    assert_error(
        h.store
            .capture(&target(&a.root_id, "/dir/link"))
            .unwrap_err(),
        409,
        "content.incomplete",
        Some(&Detail::Missing { cids: vec![raw] }),
    );
    assert_eq!(
        h.store.root_inspect(&b.root_id).unwrap().root.head_cid,
        b.head_cid
    );
    assert_eq!(h.events.sequence(), 1);
}

#[test]
fn protection_write_failure_rolls_back_private_head_without_event() {
    let h = TestHarness::new();
    let root = h.store.root_create(None, None).unwrap().root;
    let file = h.store.upload_file(&b"bytes"[..]).unwrap().cid;
    metadata(&h).execute_batch("CREATE TRIGGER deny_switch_protection BEFORE INSERT ON old_heads BEGIN SELECT RAISE(ABORT,'test protection failure'); END;").unwrap();
    let err = h
        .store
        .commit_root(RootCommit {
            root_id: &root.root_id,
            expected_head: None,
            changes: &[bind_change("/file", file, Condition::Any)],
        })
        .unwrap_err();
    assert_error(err, 500, "storage.failure", None);
    assert_eq!(h.store.root_inspect(&root.root_id).unwrap().root, root);
    assert_eq!(h.events.sequence(), 0);
}

#[test]
fn private_commit_validates_batch_and_never_partially_applies_a_late_conflict() {
    let h = TestHarness::new();
    let root = h.store.root_create(None, None).unwrap().root;
    let call = |changes: &[Change]| {
        h.store.commit_root(RootCommit {
            root_id: &root.root_id,
            expected_head: None,
            changes,
        })
    };
    let limit: Vec<_> = (0..1025)
        .map(|i| remove_change(&format!("/items/{i}"), Condition::Any))
        .collect();
    for batch in [
        &[][..],
        limit.as_slice(),
        &[remove_change("/", Condition::Any)],
        &[
            remove_change("/a", Condition::Any),
            remove_change("/a", Condition::Any),
        ],
        &[
            remove_change("/a", Condition::Any),
            remove_change("/a/b", Condition::Any),
        ],
    ] {
        assert_error(
            call(batch).unwrap_err(),
            400,
            "protocol.invalidRequest",
            None,
        );
    }
    let noop = call(&limit[..1024]).unwrap();
    assert_eq!(noop.head_cid, root.head_cid);
    let raw = h.store.put_raw_block(b"bound").unwrap().cid;
    let err = call(&[
        bind_change("/must-not-exist", raw.clone(), Condition::Absent),
        remove_change("/missing", Condition::Equal { cid: raw }),
    ])
    .unwrap_err();
    assert_error(
        err,
        409,
        "content.pathConflict",
        Some(&Detail::Path {
            index: 1u32.into(),
            actual: None,
        }),
    );
    assert_eq!(
        h.store.root_inspect(&root.root_id).unwrap().root.head_cid,
        root.head_cid
    );
    assert_eq!(h.events.sequence(), 0);
}

#[cfg(feature = "fault-injection")]
mod controlled {
    use super::*;
    use ipab_store::{
        commit::CommitCheckpoint as Phase, gc::ManualClock, RootCommitOutcome, StoreConfig,
        StoreIoCheckpoint,
    };
    use std::{
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc, Arc, Mutex,
        },
        thread,
    };

    const TIMEOUT: Duration = Duration::from_secs(30);
    type WriteResult = Result<RootCommitOutcome, RootOpError>;

    fn spawn_write(
        store: &ContentStore,
        root: &str,
        expected_head: Option<Cid>,
        change: Change,
    ) -> thread::JoinHandle<WriteResult> {
        let store = store.clone();
        let root = root.to_owned();
        thread::spawn(move || {
            store.commit_root(RootCommit {
                root_id: &root,
                expected_head: expected_head.as_ref(),
                changes: &[change],
            })
        })
    }

    fn pause_commit(
        store: &ContentStore,
        root: &str,
        phase: Phase,
    ) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (entered, observed) = mpsc::channel();
        let (release, blocker) = mpsc::channel();
        let blocker = Mutex::new(blocker);
        let root = root.to_owned();
        store.set_commit_hook(move |id, current| {
            if id == root && current == phase {
                entered.send(()).unwrap();
                blocker
                    .lock()
                    .unwrap()
                    .recv_timeout(TIMEOUT)
                    .expect("commit released");
            }
        });
        (observed, release)
    }

    fn assert_events(h: &TestHarness, outcomes: &[&RootCommitOutcome]) {
        let events = h.events.events();
        assert_eq!(events.len(), outcomes.len());
        for (i, (event, outcome)) in events.iter().zip(outcomes).enumerate() {
            assert_eq!(event.root_id, outcome.root_id);
            assert_eq!(event.previous_head, outcome.previous_head);
            assert_eq!(event.head_cid, outcome.head_cid);
            assert_eq!(event.cursor, outcome.cursor);
            assert_eq!(event.cursor.sequence().get(), (i + 1) as u64);
        }
    }

    #[test]
    fn concurrent_installs_deduplicate_after_both_versions_are_durable() {
        let h = TestHarness::new();
        let a = h.store.root_create(None, None).unwrap().root;
        let b = h.store.root_create(None, None).unwrap().root;
        let file = h.store.upload_file(&b"same file"[..]).unwrap().cid;
        let hits = AtomicUsize::new(0);
        let (durable, seen) = mpsc::channel();
        let (release, blocker) = mpsc::channel();
        let blocker = Mutex::new(blocker);
        h.store.set_io_hook(move |phase| {
            if let StoreIoCheckpoint::BlockDurable { cid, version } = phase {
                let i = hits.fetch_add(1, Ordering::SeqCst);
                durable.send((cid.clone(), version)).unwrap();
                if i == 0 {
                    blocker
                        .lock()
                        .unwrap()
                        .recv_timeout(TIMEOUT)
                        .expect("first install released");
                }
            }
        });
        let change = bind_change("/file", file.clone(), Condition::Absent);
        let pending = spawn_write(
            &h.store,
            &a.root_id,
            Some(a.head_cid.clone()),
            change.clone(),
        );
        let (cid, lost) = seen.recv_timeout(TIMEOUT).unwrap();
        assert!(!blocks(&h).contains_key(cid.as_str()));
        let (done, published) = mpsc::channel();
        let store = h.store.clone();
        let b_id = b.root_id.clone();
        let b_head = b.head_cid.clone();
        let second = thread::spawn(move || {
            done.send(commit(&store, &b_id, Some(&b_head), &[change]))
                .unwrap();
        });
        let (same, won) = seen.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(cid, same);
        assert_ne!(lost, won);
        let dir = h
            .dir
            .path()
            .join("content")
            .join("blocks")
            .join(&cid.as_str()[cid.as_str().len() - 2..]);
        let loser_file = dir.join(format!("{cid}_{lost}.blk"));
        let winner_file = dir.join(format!("{cid}_{won}.blk"));
        let b_out = published.recv_timeout(TIMEOUT).unwrap();
        assert_eq!(blocks(&h)[cid.as_str()], won);
        assert!(loser_file.is_file() && winner_file.is_file());
        assert_eq!(
            h.store.root_inspect(&a.root_id).unwrap().root.head_cid,
            a.head_cid
        );
        release.send(()).unwrap();
        second.join().unwrap();
        let a_out = pending.join().unwrap().unwrap();
        assert_eq!(
            (&a_out.previous_head, &b_out.previous_head),
            (&a.head_cid, &b.head_cid)
        );
        assert_eq!((&a_out.head_cid, &b_out.head_cid), (&cid, &cid));
        assert_eq!(blocks(&h)[cid.as_str()], won);
        assert!(!loser_file.exists() && winner_file.is_file());
        for root in [&a.root_id, &b.root_id] {
            let mut data = Vec::new();
            let meta = h
                .store
                .download_target_to_writer(&target(root, "/file"), None, &mut data)
                .unwrap();
            assert_eq!((meta.root_cid, meta.node_cid), (cid.clone(), file.clone()));
            assert_eq!(data, b"same file");
        }
        assert_events(&h, &[&b_out, &a_out]);
        assert_eq!(
            h.store.root_inspect(&a.root_id).unwrap().cursor,
            a_out.cursor
        );
    }

    #[test]
    fn noop_returns_watermark_advanced_after_capture_without_new_protection() {
        let h = TestHarness::new();
        let file = h.store.put_raw_block(b"no-op").unwrap().cid;
        let a = h.store.root_create(None, None).unwrap().root;
        let b = h.store.root_create(None, None).unwrap().root;
        let a_out = commit(
            &h.store,
            &a.root_id,
            None,
            &[bind_change("/file", file.clone(), Condition::Any)],
        );
        let (paused, release) = pause_commit(
            &h.store,
            &a.root_id,
            Phase::AfterBlockInstallBeforeHeadSwitch,
        );
        let noop = spawn_write(
            &h.store,
            &a.root_id,
            Some(a_out.head_cid.clone()),
            bind_change("/file", file.clone(), Condition::Any),
        );
        paused.recv_timeout(TIMEOUT).unwrap();
        let b_out = commit(
            &h.store,
            &b.root_id,
            Some(&b.head_cid),
            &[bind_change("/file", file, Condition::Any)],
        );
        let protections = || {
            let db = metadata(&h);
            let mut rows = db
                .prepare("SELECT cid,expires_utc_ms FROM old_heads ORDER BY cid")
                .unwrap();
            rows.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let before = protections();
        assert!(!before.iter().any(|(cid, _)| cid == a_out.head_cid.as_str()));
        release.send(()).unwrap();
        let out = noop.join().unwrap().unwrap();
        assert_eq!(
            (&out.previous_head, &out.head_cid),
            (&a_out.head_cid, &a_out.head_cid)
        );
        assert_eq!(out.cursor, b_out.cursor);
        assert_ne!(out.cursor, a_out.cursor);
        assert_eq!(protections(), before);
        assert_events(&h, &[&a_out, &b_out]);
    }

    #[test]
    fn in_flight_bind_lives_through_source_move_detach_and_gc_without_car() {
        let h = TestHarness::new();
        let (head, _) = commit_valid_bundle(
            &h.store,
            "/bundle",
            "title: Source\nentry: index.json\ntype: type.yaml\n",
            "contentType: application/json\n",
            b"{\"source\":true}",
            None,
        );
        let a = h.store.root_create(Some(&head), None).unwrap().root;
        let b = h.store.root_create(None, None).unwrap().root;
        let source = h.store.capture(&target(&a.root_id, "/bundle")).unwrap();
        let bundle = source.cid().clone();
        let imports = Arc::new(AtomicUsize::new(0));
        let exports = Arc::new(AtomicUsize::new(0));
        let inbound = imports.clone();
        let outbound = exports.clone();
        h.store.set_io_hook(move |phase| match phase {
            StoreIoCheckpoint::CarImport => {
                inbound.fetch_add(1, Ordering::SeqCst);
            }
            StoreIoCheckpoint::CarExport => {
                outbound.fetch_add(1, Ordering::SeqCst);
            }
            StoreIoCheckpoint::BlockDurable { .. } | StoreIoCheckpoint::ReuseVerified { .. } => {}
        });
        // Positive controls for the same instrumented store, before the measured window.
        let mut sample = Vec::new();
        h.store
            .capture(&target(&a.root_id, "/bundle"))
            .unwrap()
            .export_to_writer(&mut sample)
            .unwrap();
        assert_eq!(h.store.upload_car(sample.as_slice()).unwrap().cid, bundle);
        assert_eq!(imports.swap(0, Ordering::SeqCst), 1);
        assert_eq!(exports.swap(0, Ordering::SeqCst), 1);
        commit(
            &h.store,
            "main",
            Some(&head),
            &[remove_change("/bundle", Condition::Any)],
        );
        let orphan = h.store.put_raw_block(b"collect me").unwrap().cid;
        let (paused, release) = pause_commit(&h.store, &b.root_id, Phase::Building);
        let bind = spawn_write(
            &h.store,
            &b.root_id,
            Some(b.head_cid.clone()),
            bind_change("/release", bundle.clone(), Condition::Absent),
        );
        paused.recv_timeout(TIMEOUT).unwrap();
        let new_a = commit(
            &h.store,
            &a.root_id,
            Some(&head),
            &[remove_change("/bundle", Condition::Any)],
        );
        assert_ne!(new_a.head_cid, head);
        h.store.root_delete(&a.root_id).unwrap();
        drop(source);
        h.clock.advance(Duration::from_secs(3601));
        h.store.run_gc().unwrap();
        assert!(!h.store.has_block(&orphan).unwrap());
        assert!(!h.store.has_block(&head).unwrap());
        assert!(
            h.store.has_block(&bundle).unwrap(),
            "in-flight bind must pin the source closure"
        );
        assert_eq!(
            h.store.root_inspect(&b.root_id).unwrap().root.head_cid,
            b.head_cid
        );
        release.send(()).unwrap();
        let out = bind.join().unwrap().unwrap();
        assert_eq!(out.previous_head, b.head_cid);
        h.store.run_gc().unwrap();
        let reused = h
            .store
            .inspect_target(&target(&b.root_id, "/release"))
            .unwrap();
        assert_eq!(reused.cid, bundle);
        assert!(matches!(reused.node, Node::Bundle { .. }));
        let mut data = Vec::new();
        h.store
            .download_target_to_writer(&target(&b.root_id, "/release/index.json"), None, &mut data)
            .unwrap();
        assert_eq!(data, br#"{"source":true}"#);
        assert_eq!(
            (
                imports.load(Ordering::SeqCst),
                exports.load(Ordering::SeqCst)
            ),
            (0, 0)
        );
    }

    #[test]
    fn reciprocal_binds_build_together_without_taking_source_lanes() {
        let h = TestHarness::new();
        let a = h.store.root_create(None, None).unwrap().root;
        let b = h.store.root_create(None, None).unwrap().root;
        let fa = h.store.put_raw_block(b"A").unwrap().cid;
        let fb = h.store.put_raw_block(b"B").unwrap().cid;
        let ha = commit(
            &h.store,
            &a.root_id,
            None,
            &[bind_change("/mine", fa.clone(), Condition::Any)],
        );
        let hb = commit(
            &h.store,
            &b.root_id,
            None,
            &[bind_change("/mine", fb.clone(), Condition::Any)],
        );
        let sa = h.store.capture(&target(&a.root_id, "/mine")).unwrap();
        let sb = h.store.capture(&target(&b.root_id, "/mine")).unwrap();
        let a_id = a.root_id.clone();
        let b_id = b.root_id.clone();
        let (progress, seen) = mpsc::channel();
        let (release_a, wait_a) = mpsc::channel();
        let (release_b, wait_b) = mpsc::channel();
        let wait_a = Mutex::new(wait_a);
        let wait_b = Mutex::new(wait_b);
        h.store.set_commit_hook(move |id, phase| {
            if matches!(
                phase,
                Phase::Building | Phase::AfterHeadSwitchBeforeResponse
            ) {
                progress.send((id.to_owned(), phase)).unwrap();
            }
            if phase == Phase::Building {
                let gate = if id == a_id {
                    &wait_a
                } else {
                    assert_eq!(id, b_id);
                    &wait_b
                };
                gate.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
        });
        let one = spawn_write(
            &h.store,
            &a.root_id,
            Some(ha.head_cid),
            bind_change("/from-b", sb.cid().clone(), Condition::Absent),
        );
        let two = spawn_write(
            &h.store,
            &b.root_id,
            Some(hb.head_cid),
            bind_change("/from-a", sa.cid().clone(), Condition::Absent),
        );
        let left = seen.recv_timeout(TIMEOUT).unwrap();
        let right = seen.recv_timeout(TIMEOUT).unwrap();
        assert_ne!(left.0, right.0);
        assert_eq!((left.1, right.1), (Phase::Building, Phase::Building));
        release_a.send(()).unwrap();
        release_b.send(()).unwrap();
        for _ in 0..2 {
            assert_eq!(
                seen.recv_timeout(TIMEOUT).unwrap().1,
                Phase::AfterHeadSwitchBeforeResponse
            );
        }
        one.join().unwrap().unwrap();
        two.join().unwrap().unwrap();
        assert_eq!(
            h.store
                .inspect_target(&target(&a.root_id, "/from-b"))
                .unwrap()
                .cid,
            fb
        );
        assert_eq!(
            h.store
                .inspect_target(&target(&b.root_id, "/from-a"))
                .unwrap()
                .cid,
            fa
        );
    }

    #[test]
    fn full_lane_preserves_fifo_while_another_root_publishes_shared_directory() {
        let h = TestHarness::new();
        let a = h.store.root_create(None, Some(900_000)).unwrap().root;
        let b = h.store.root_create(None, Some(300_000)).unwrap().root;
        let cid = h.store.put_raw_block(b"shared").unwrap().cid;
        let (queued_tx, queued) = mpsc::channel();
        let (paused_tx, paused) = mpsc::channel();
        let (release, blocker) = mpsc::channel();
        let blocker = Mutex::new(blocker);
        let a_id = a.root_id.clone();
        h.store.set_commit_hook(move |id, phase| {
            if id == a_id && phase == Phase::Queued {
                queued_tx.send(()).unwrap();
            }
            if id == a_id && phase == Phase::Building && paused_tx.send(()).is_ok() {
                blocker
                    .lock()
                    .unwrap()
                    .recv_timeout(TIMEOUT)
                    .expect("build released");
            }
        });
        let same = bind_change("/same/file", cid.clone(), Condition::Absent);
        let first = spawn_write(&h.store, &a.root_id, Some(a.head_cid.clone()), same.clone());
        queued.recv_timeout(TIMEOUT).unwrap();
        paused.recv_timeout(TIMEOUT).unwrap();
        drop(paused);
        let fail = spawn_write(&h.store, &a.root_id, Some(a.head_cid.clone()), same.clone());
        queued.recv_timeout(TIMEOUT).unwrap();
        let store = h.store.clone();
        let root = a.root_id.clone();
        let renew = thread::spawn(move || store.root_renew(&root, 900_000));
        queued.recv_timeout(TIMEOUT).unwrap();
        let absent_conflict = spawn_write(&h.store, &a.root_id, None, same.clone());
        queued.recv_timeout(TIMEOUT).unwrap();
        let mut waiters = Vec::new();
        for i in 0..61 {
            waiters.push(spawn_write(
                &h.store,
                &a.root_id,
                None,
                bind_change(&format!("/items/{i}"), cid.clone(), Condition::Absent),
            ));
            queued.recv_timeout(TIMEOUT).unwrap();
        }

        let store = h.store.clone();
        let a_id = a.root_id.clone();
        let b_id = b.root_id.clone();
        let (result_tx, result) = mpsc::channel();
        let other = thread::spawn(move || {
            let busy = store.root_delete(&a_id).unwrap_err();
            assert_error(busy, 429, "root.busy", None);
            assert_eq!(store.root_inspect(&a_id).unwrap().root.head_cid, a.head_cid);
            store.root_renew(&b_id, 900_000).unwrap();
            let out = commit(&store, &b_id, Some(&b.head_cid), &[same]);
            assert_eq!(store.root_inspect(&b_id).unwrap().cursor, out.cursor);
            result_tx.send(out).unwrap();
        });
        let other_out = result.recv_timeout(TIMEOUT).unwrap();
        let shared_before = blocks(&h)[other_out.head_cid.as_str()];
        release.send(()).unwrap();
        other.join().unwrap();
        let first = first.join().unwrap().unwrap();
        assert_eq!(other_out.head_cid, first.head_cid);
        assert_eq!(blocks(&h)[first.head_cid.as_str()], shared_before);
        assert_error(
            fail.join().unwrap().unwrap_err(),
            409,
            "content.headConflict",
            Some(&Detail::Head {
                actual: first.head_cid.clone(),
            }),
        );
        assert_error(
            absent_conflict.join().unwrap().unwrap_err(),
            409,
            "content.pathConflict",
            Some(&Detail::Path {
                index: 0u32.into(),
                actual: Some(cid),
            }),
        );
        assert_eq!(renew.join().unwrap().unwrap().cursor, first.cursor);
        let mut previous = first;
        let published = h.events.events();
        assert_eq!(published[0].cursor, other_out.cursor);
        assert_eq!(published[1].cursor, previous.cursor);
        assert_eq!(published[0].root_id, b.root_id);
        assert_eq!(published[1].root_id, a.root_id);
        for (i, writer) in waiters.into_iter().enumerate() {
            let out = writer.join().unwrap().unwrap();
            assert_eq!(out.previous_head, previous.head_cid);
            let events = h.events.events();
            assert_eq!(events[2 + i].cursor, out.cursor);
            assert_eq!(events[2 + i].root_id, a.root_id);
            previous = out;
        }
        assert_eq!(h.events.sequence(), 63);
        assert_eq!(
            h.store.root_inspect(&a.root_id).unwrap().root.head_cid,
            previous.head_cid
        );
        h.store.root_delete(&a.root_id).unwrap();
        assert_error(
            spawn_write(
                &h.store,
                &a.root_id,
                None,
                remove_change("/same", Condition::Any),
            )
            .join()
            .unwrap()
            .unwrap_err(),
            404,
            "root.notFound",
            None,
        );
    }

    #[test]
    fn queued_and_built_writes_reject_exact_expiry_even_for_noop() {
        for noop in [false, true] {
            let h = TestHarness::new();
            let root = h.store.root_create(None, Some(1000)).unwrap().root;
            let cid = h.store.put_raw_block(b"new").unwrap().cid;
            let (queued_tx, queued) = mpsc::channel();
            let (paused_tx, paused) = mpsc::channel();
            let (release, blocker) = mpsc::channel();
            let blocker = Mutex::new(blocker);
            let id = root.root_id.clone();
            h.store.set_commit_hook(move |root_id, phase| {
                if root_id != id {
                    return;
                }
                if phase == Phase::Queued {
                    queued_tx.send(()).unwrap();
                }
                if phase == Phase::AfterBlockInstallBeforeHeadSwitch {
                    paused_tx.send(()).unwrap();
                    blocker
                        .lock()
                        .unwrap()
                        .recv_timeout(TIMEOUT)
                        .expect("publish released");
                }
            });
            let change = if noop {
                remove_change("/none", Condition::Any)
            } else {
                bind_change("/new", cid, Condition::Any)
            };
            let first = spawn_write(&h.store, &root.root_id, None, change.clone());
            queued.recv_timeout(TIMEOUT).unwrap();
            paused.recv_timeout(TIMEOUT).unwrap();
            let second = spawn_write(&h.store, &root.root_id, None, change);
            queued.recv_timeout(TIMEOUT).unwrap();
            h.clock.advance(Duration::from_millis(999));
            assert_eq!(h.store.root_inspect(&root.root_id).unwrap().root, root);
            h.clock.advance(Duration::from_millis(1));
            if noop {
                h.store.root_create(None, None).unwrap(); // Expire through another transaction.
            }
            release.send(()).unwrap();
            for writer in [first, second] {
                assert_error(
                    writer.join().unwrap().unwrap_err(),
                    404,
                    "root.notFound",
                    None,
                );
            }
            assert_error(
                h.store.capture(&target(&root.root_id, "/")).unwrap_err(),
                404,
                "root.notFound",
                None,
            );
            assert_eq!(h.events.sequence(), 0);
        }
    }

    #[test]
    fn root_capture_is_once_and_cid_read_skips_root_lookup_after_detach() {
        let h = TestHarness::new();
        let root = h.store.root_create(None, None).unwrap().root;
        let file = h.store.upload_file(&b"fixed"[..]).unwrap().cid;
        let out = commit(
            &h.store,
            &root.root_id,
            None,
            &[bind_change("/a/b/c/file", file.clone(), Condition::Any)],
        );
        let reader_store = h.store.clone();
        let (tx, rx) = mpsc::channel();
        let id = root.root_id.clone();
        let (resume, waiter) = mpsc::channel();
        let waiter = Mutex::new(waiter);
        h.store.set_commit_hook(move |root_id, phase| {
            if root_id == id && phase == Phase::Captured {
                tx.send(()).unwrap();
                waiter.lock().unwrap().recv_timeout(TIMEOUT).unwrap();
            }
        });
        let reader =
            thread::spawn(move || reader_store.capture(&target(&root.root_id, "/a/b/c/file")));
        rx.recv_timeout(TIMEOUT).unwrap();
        h.store.root_delete(&out.root_id).unwrap();
        assert_eq!(
            h.store
                .inspect_target(&Target::Cid {
                    cid: out.head_cid.clone(),
                    path: path("/a/b/c/file")
                })
                .unwrap()
                .cid,
            file
        );
        resume.send(()).unwrap();
        drop(resume);
        assert_eq!(reader.join().unwrap().unwrap().cid(), &file);
        assert!(rx.try_recv().is_err());
    }

    fn config(dir: &std::path::Path, clock: Arc<ManualClock>) -> StoreConfig {
        let mut cfg = StoreConfig::new(dir);
        cfg.clock = Some(clock);
        cfg.staging_ttl = Duration::from_millis(1);
        cfg
    }

    #[test]
    fn subprocess_commit_crash_fixture() {
        let Ok(dir) = std::env::var("IPAB_K3_CRASH_DIR") else {
            return;
        };
        let root = std::env::var("IPAB_K3_CRASH_ROOT").unwrap();
        let before = std::env::var("IPAB_K3_CRASH_PHASE").unwrap() == "before";
        let phase = if before {
            Phase::AfterBlockInstallBeforeHeadSwitch
        } else {
            Phase::AfterHeadSwitchBeforeResponse
        };
        let store = ContentStore::open(config(
            std::path::Path::new(&dir),
            Arc::new(ManualClock::new(BASE_UTC_MILLIS)),
        ))
        .unwrap();
        store.set_commit_hook(move |_, checkpoint| {
            if checkpoint == phase {
                std::process::exit(if before { 61 } else { 62 });
            }
        });
        let file = store.upload_file(&b"new"[..]).unwrap().cid;
        commit(
            &store,
            &root,
            None,
            &[
                remove_change("/old", Condition::Any),
                bind_change("/new/a", file.clone(), Condition::Any),
                bind_change("/new/b", file, Condition::Any),
            ],
        );
        panic!("child did not reach crash point");
    }

    fn recover_after_process_exit(before: bool) {
        let dir = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(BASE_UTC_MILLIS));
        let cfg = config(dir.path(), clock.clone());
        let store = ContentStore::open(cfg.clone()).unwrap();
        let id = store.root_create(None, None).unwrap().root.root_id;
        let file = store.upload_file(&b"old"[..]).unwrap().cid;
        let old = commit(
            &store,
            &id,
            None,
            &[
                bind_change("/old/x", file.clone(), Condition::Any),
                bind_change("/old/y", file, Condition::Any),
            ],
        );
        drop(store);
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "controlled::subprocess_commit_crash_fixture"])
            .env("IPAB_K3_CRASH_DIR", dir.path())
            .env("IPAB_K3_CRASH_ROOT", &id)
            .env(
                "IPAB_K3_CRASH_PHASE",
                if before { "before" } else { "after" },
            )
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(if before { 61 } else { 62 }));
        let store = ContentStore::open(cfg).unwrap();
        let snapshot = store.root_inspect(&id).unwrap();
        assert_ne!(snapshot.cursor.boot(), old.cursor.boot());
        assert_eq!(snapshot.cursor.sequence().get(), 0);
        assert_eq!(snapshot.root.head_cid == old.head_cid, before);
        for p in if before {
            ["/old/x", "/old/y"]
        } else {
            ["/new/a", "/new/b"]
        } {
            let mut data = Vec::new();
            store
                .download_target_to_writer(&target(&id, p), None, &mut data)
                .unwrap();
            assert_eq!(data, if before { b"old" } else { b"new" });
        }
        let absent = if before { "/new" } else { "/old" };
        assert_error(
            store.capture(&target(&id, absent)).unwrap_err(),
            404,
            "content.notFound",
            None,
        );
        if !before {
            let until: i64 = rusqlite::Connection::open(dir.path().join("metadata.db"))
                .unwrap()
                .query_row(
                    "SELECT expires_utc_ms FROM old_heads WHERE cid=?1",
                    [old.head_cid.as_str()],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(until, BASE_UTC_MILLIS + 900_000);
            clock.advance(Duration::from_millis(899_999));
            store.run_gc().unwrap();
            assert!(store.has_block(&old.head_cid).unwrap());
            clock.advance(Duration::from_millis(1));
            store.run_gc().unwrap();
            assert!(!store.has_block(&old.head_cid).unwrap());
        }
    }

    #[test]
    fn crash_after_block_install_before_head_switch() {
        recover_after_process_exit(true);
    }

    #[test]
    fn crash_after_head_switch_before_response() {
        recover_after_process_exit(false);
    }
}
