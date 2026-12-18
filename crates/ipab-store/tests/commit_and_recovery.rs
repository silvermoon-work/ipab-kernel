//! Phase 2 TDD integration tests covering Section 5:
//! CAS Commit, Crash-Atomic HEAD, Directory Operations, and Crash/Recovery
//! (C-1 through C-12 + Crash/Recovery acceptance scenarios).

mod common;

use std::sync::Arc;
use std::thread;

use ipab_protocol::{
    Change, Condition, Detail, ErrorCode, Node, NodeKind, Path, MAX_COMMIT_CHANGES, U64,
};
use ipab_store::blockstore::{compute_cid, CODEC_RAW};
use ipab_store::commit::FaultPoint;

use common::{
    bind_change, commit_req, commit_valid_bundle, inspect_req, list_req, remove_change, target,
    TestHarness,
};

#[test]
fn mixed_batch_does_not_create_parents_for_absent_removes() {
    let h = TestHarness::new();
    let cid = h.store.put_raw_block(b"live").unwrap().cid;
    h.store
        .commit(&commit_req(
            None,
            vec![
                remove_change("/ghost/a/b", Condition::Absent),
                bind_change("/live", cid, Condition::Any),
            ],
        ))
        .unwrap();
    assert_eq!(
        h.store
            .inspect(&inspect_req(None, "/ghost"))
            .unwrap_err()
            .code(),
        ErrorCode::ContentNotFound
    );
}

// ============================================================================
// C-1: Initial / snapshot roots
// ============================================================================

#[test]
fn c1_initial_empty_directory_head_reopen_and_snapshot_capture() {
    let mut harness = TestHarness::new();
    let initial_head = harness.store.head().unwrap();

    // Fresh store HEAD is a non-null empty directory.
    let inspected = harness.store.inspect(&inspect_req(None, "/")).unwrap();
    assert_eq!(inspected.root_cid, initial_head.head_cid);
    assert_eq!(inspected.cid, initial_head.head_cid);
    assert_eq!(
        inspected.node,
        Node::Directory {
            entries: U64::ZERO,
            invalid_manifest: false,
        }
    );

    // Commit a file and verify reopen preserves HEAD.
    let f = harness.store.upload_file(b"hello" as &[u8]).unwrap().cid;
    let c1 = harness
        .store
        .commit(&commit_req(
            Some(initial_head.head_cid.clone()),
            vec![bind_change("/hello.txt", f.clone(), Condition::Absent)],
        ))
        .unwrap();

    harness.reopen();
    assert_eq!(harness.store.head_cid().unwrap(), c1.head_cid);

    // Explicit historical snapshot root still resolves empty directory.
    let old = harness
        .store
        .inspect(&inspect_req(Some(initial_head.head_cid.clone()), "/"))
        .unwrap();
    assert_eq!(old.root_cid, initial_head.head_cid);
    assert_eq!(
        old.node,
        Node::Directory {
            entries: U64::ZERO,
            invalid_manifest: false,
        }
    );
}

// ============================================================================
// C-2: Inspect (raw/file/dir/bundle/invalid-manifest, 404, 422 wrongKind)
// ============================================================================

#[test]
fn c2_inspect_all_node_kinds_missing_and_file_ancestor() {
    let harness = TestHarness::new();
    let file_cid = harness.store.upload_file(b"abc" as &[u8]).unwrap().cid;
    let raw_cid = harness.store.put_raw_block(b"raw123").unwrap().cid;

    harness
        .store
        .commit(&commit_req(
            None,
            vec![
                bind_change("/f", file_cid.clone(), Condition::Absent),
                bind_change("/r", raw_cid.clone(), Condition::Absent),
            ],
        ))
        .unwrap();

    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/f"))
            .unwrap()
            .node,
        Node::File { size: U64::new(3) }
    );
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/r"))
            .unwrap()
            .node,
        Node::Block { size: U64::new(6) }
    );
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/missing"))
            .unwrap_err()
            .code(),
        ErrorCode::ContentNotFound
    );
    // Traversing through a file ancestor -> 422 content.wrongKind.
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/f/child"))
            .unwrap_err()
            .code(),
        ErrorCode::ContentWrongKind
    );
}

// ============================================================================
// C-3 & C-4: List pagination, bounds, UTF-8 ordering & stable continuation
// ============================================================================

#[test]
fn c3_c4_list_pagination_bounds_and_stable_continuation_across_head_change() {
    let harness = TestHarness::new();

    // Limit 0 and 1025 rejected with 400 protocol.invalidRequest.
    assert_eq!(
        harness
            .store
            .list(&list_req(None, "/", None, 0))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );
    assert_eq!(
        harness
            .store
            .list(&list_req(None, "/", None, 1025))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );

    let f = harness.store.upload_file(b"1" as &[u8]).unwrap().cid;
    harness
        .store
        .commit(&commit_req(
            None,
            vec![
                bind_change("/dir/😀", f.clone(), Condition::Absent),
                bind_change("/dir/a", f.clone(), Condition::Absent),
                bind_change("/dir/é", f.clone(), Condition::Absent),
                bind_change("/dir/z", f.clone(), Condition::Absent),
            ],
        ))
        .unwrap();

    // Wrong kind (file) -> 422 content.wrongKind
    assert_eq!(
        harness
            .store
            .list(&list_req(None, "/dir/a", None, 10))
            .unwrap_err()
            .code(),
        ErrorCode::ContentWrongKind
    );

    // Page 1 of size 2 from HEAD
    let p1 = harness
        .store
        .list(&list_req(None, "/dir", None, 2))
        .unwrap();
    let names1: Vec<&str> = p1.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names1, vec!["a", "z"]);
    assert_eq!(p1.next.as_deref(), Some("z"));
    assert_eq!(p1.entries[0].kind, NodeKind::File);

    // Mutate HEAD between pages (insert "/dir/b" and remove "/dir/😀").
    harness
        .store
        .commit(&commit_req(
            None,
            vec![
                bind_change("/dir/b", f.clone(), Condition::Absent),
                remove_change("/dir/😀", Condition::Any),
            ],
        ))
        .unwrap();

    // C-4 Stable continuation using `{root: p1.cid, path: "/"}` sees original snapshot!
    let p2 = harness
        .store
        .list(&list_req(Some(p1.cid.clone()), "/", p1.next.as_deref(), 2))
        .unwrap();
    let names2: Vec<&str> = p2.entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names2, vec!["é", "😀"]);
    assert_eq!(p2.next, None);
}

// ============================================================================
// C-5: Batch validation (0/1025, "/", duplicates, ancestor overlap -> 400/413)
// ============================================================================

#[test]
fn c5_commit_batch_validation_400_vs_413_and_no_head_mutation() {
    let harness = TestHarness::new();
    let head0 = harness.store.head_cid().unwrap();
    let f = harness.store.upload_file(b"x" as &[u8]).unwrap().cid;

    // Empty batch -> 400
    assert_eq!(
        harness
            .store
            .commit(&commit_req(None, vec![]))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );

    // 1025 changes -> 413 protocol.tooLarge
    let too_many: Vec<Change> = (0..=MAX_COMMIT_CHANGES)
        .map(|i| bind_change(&format!("/k{i}"), f.clone(), Condition::Any))
        .collect();
    assert_eq!(
        harness
            .store
            .commit(&commit_req(None, too_many))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolTooLarge
    );

    // Root path "/" -> 400
    assert_eq!(
        harness
            .store
            .commit(&commit_req(
                None,
                vec![Change::Bind {
                    path: Path::parse("/").unwrap(),
                    cid: f.clone(),
                    expect: Condition::Any,
                }],
            ))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );

    // Duplicate path -> 400
    assert_eq!(
        harness
            .store
            .commit(&commit_req(
                None,
                vec![
                    bind_change("/a", f.clone(), Condition::Any),
                    bind_change("/a", f.clone(), Condition::Any),
                ],
            ))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );

    // Ancestor/descendant overlap in both orders -> 400
    assert_eq!(
        harness
            .store
            .commit(&commit_req(
                None,
                vec![
                    bind_change("/a", f.clone(), Condition::Any),
                    bind_change("/a/b", f.clone(), Condition::Any),
                ],
            ))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );
    assert_eq!(
        harness
            .store
            .commit(&commit_req(
                None,
                vec![
                    bind_change("/a/b", f.clone(), Condition::Any),
                    remove_change("/a", Condition::Any),
                ],
            ))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolInvalidRequest
    );

    assert_eq!(harness.store.head_cid().unwrap(), head0);
    assert!(harness.events.events().is_empty());
}

// ============================================================================
// C-6 & C-7: HEAD CAS & ordered path assertions (first conflict, ABA, no partial)
// ============================================================================

#[test]
fn c6_c7_head_cas_precedence_ordered_path_conflicts_and_aba() {
    let harness = TestHarness::new();
    let head0 = harness.store.head_cid().unwrap();
    let f1 = harness.store.upload_file(b"one" as &[u8]).unwrap().cid;
    let f2 = harness.store.upload_file(b"two" as &[u8]).unwrap().cid;

    let c1 = harness
        .store
        .commit(&commit_req(
            Some(head0.clone()),
            vec![bind_change("/x", f1.clone(), Condition::Absent)],
        ))
        .unwrap();

    // Stale expectedHead takes precedence over failing path assertions -> 409 headConflict.
    let err_head = harness
        .store
        .commit(&commit_req(
            Some(head0.clone()),
            vec![bind_change("/x", f2.clone(), Condition::Absent)],
        ))
        .unwrap_err();
    assert_eq!(err_head.code(), ErrorCode::ContentHeadConflict);
    assert_eq!(
        err_head.detail(),
        Some(&Detail::Head {
            actual: c1.head_cid.clone()
        })
    );

    // Ordered path assertions: index 0 passes, index 1 fails -> 409 pathConflict with index=1 and NO partial write!
    let err_path = harness
        .store
        .commit(&commit_req(
            Some(c1.head_cid.clone()),
            vec![
                bind_change("/y", f2.clone(), Condition::Absent),
                bind_change("/x", f2.clone(), Condition::Equal { cid: f2.clone() }),
            ],
        ))
        .unwrap_err();
    assert_eq!(err_path.code(), ErrorCode::ContentPathConflict);
    assert_eq!(
        err_path.detail(),
        Some(&Detail::Path {
            index: 1u32.into(),
            actual: Some(f1.clone()),
        })
    );
    // Verify /y was NOT committed.
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/y"))
            .unwrap_err()
            .code(),
        ErrorCode::ContentNotFound
    );

    // Content-based ABA: f1 -> f2 -> f1, then Condition::Equal { cid: f1 } succeeds!
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/x", f2, Condition::Equal { cid: f1.clone() })],
        ))
        .unwrap();
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/x", f1.clone(), Condition::Any)],
        ))
        .unwrap();
    harness
        .store
        .commit(&commit_req(
            None,
            vec![remove_change("/x", Condition::Equal { cid: f1 })],
        ))
        .unwrap();
}

// ============================================================================
// C-8: Concurrent writers (same-name vs different-name, null vs explicit HEAD)
// ============================================================================

#[test]
fn c8_concurrent_writers_cas_semantics() {
    let harness = TestHarness::new();
    let store = Arc::new(harness.store);
    let f1 = store.upload_file(b"writer-1" as &[u8]).unwrap().cid;
    let f2 = store.upload_file(b"writer-2" as &[u8]).unwrap().cid;

    // 1. Two writers binding DIFFERENT names with expectedHead: null both succeed.
    let s1 = Arc::clone(&store);
    let s2 = Arc::clone(&store);
    let fa = f1.clone();
    let fb = f2.clone();
    let t1 = thread::spawn(move || {
        s1.commit(&commit_req(
            None,
            vec![bind_change("/diff-a", fa, Condition::Absent)],
        ))
    });
    let t2 = thread::spawn(move || {
        s2.commit(&commit_req(
            None,
            vec![bind_change("/diff-b", fb, Condition::Absent)],
        ))
    });
    assert!(t1.join().unwrap().is_ok());
    assert!(t2.join().unwrap().is_ok());

    // 2. Two writers binding SAME name with Condition::Absent and expectedHead: null: exactly one wins!
    let s1 = Arc::clone(&store);
    let s2 = Arc::clone(&store);
    let fa = f1.clone();
    let fb = f2.clone();
    let t1 = thread::spawn(move || {
        s1.commit(&commit_req(
            None,
            vec![bind_change("/race", fa, Condition::Absent)],
        ))
    });
    let t2 = thread::spawn(move || {
        s2.commit(&commit_req(
            None,
            vec![bind_change("/race", fb, Condition::Absent)],
        ))
    });
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_eq!(r1.is_ok() as u8 + r2.is_ok() as u8, 1);
    let loser = r1.err().or_else(|| r2.err()).unwrap();
    assert_eq!(loser.code(), ErrorCode::ContentPathConflict);

    // 3. Two writers with explicit shared old HEAD: at most one wins, loser gets headConflict.
    let shared_head = store.head_cid().unwrap();
    let s1 = Arc::clone(&store);
    let s2 = Arc::clone(&store);
    let h1 = shared_head.clone();
    let h2 = shared_head;
    let t1 = thread::spawn(move || {
        s1.commit(&commit_req(
            Some(h1),
            vec![bind_change("/cas-1", f1, Condition::Absent)],
        ))
    });
    let t2 = thread::spawn(move || {
        s2.commit(&commit_req(
            Some(h2),
            vec![bind_change("/cas-2", f2, Condition::Absent)],
        ))
    });
    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert_eq!(r1.is_ok() as u8 + r2.is_ok() as u8, 1);
    let loser = r1.err().or_else(|| r2.err()).unwrap();
    assert_eq!(loser.code(), ErrorCode::ContentHeadConflict);
}

// ============================================================================
// C-9, C-10, C-11, C-12: Directory changes, no-op events, candidate validation,
// reclassification, and publication boundary
// ============================================================================

#[test]
fn c9_c10_c11_c12_directory_merges_noop_candidate_validation_and_events() {
    let harness = TestHarness::new();
    let f1 = harness.store.upload_file(b"data" as &[u8]).unwrap().cid;

    // Bind creates missing parent dirs /a/b/c.
    let c1 = harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/a/b/c", f1.clone(), Condition::Absent)],
        ))
        .unwrap();
    assert!(c1.changed);
    assert_eq!(harness.events.events().len(), 1);
    assert_eq!(harness.events.events()[0].head_cid, c1.head_cid);
    assert_eq!(harness.events.events()[0].cursor, c1.cursor);

    // Removing absent path with satisfied Condition::Absent is a no-op -> NO headChanged event!
    let noop = harness
        .store
        .commit(&commit_req(
            None,
            vec![remove_change("/a/b/does-not-exist", Condition::Absent)],
        ))
        .unwrap();
    assert!(!noop.changed);
    assert_eq!(noop.head_cid, c1.head_cid);
    assert_eq!(harness.events.events().len(), 1);

    // Removing /a/b/c keeps empty parent /a/b!
    let c2 = harness
        .store
        .commit(&commit_req(
            None,
            vec![remove_change(
                "/a/b/c",
                Condition::Equal { cid: f1.clone() },
            )],
        ))
        .unwrap();
    assert!(c2.changed);
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/a/b"))
            .unwrap()
            .node,
        Node::Directory {
            entries: U64::ZERO,
            invalid_manifest: false,
        }
    );

    // C-10 Candidate validation: missing CID -> 409 content.incomplete.
    let missing_cid = compute_cid(CODEC_RAW, b"not-stored");
    let err_inc = harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/z", missing_cid, Condition::Absent)],
        ))
        .unwrap_err();
    assert_eq!(err_inc.code(), ErrorCode::ContentIncomplete);

    // C-10 File ancestor -> 422 content.wrongKind.
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/file-anc", f1.clone(), Condition::Absent)],
        ))
        .unwrap();
    let err_kind = harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/file-anc/sub", f1, Condition::Absent)],
        ))
        .unwrap_err();
    assert_eq!(err_kind.code(), ErrorCode::ContentWrongKind);

    // C-11 Reclassification: create Bundle, invalidate by removing type.yaml, repair back.
    commit_valid_bundle(
        &harness.store,
        "/bnd",
        "title: B\nentry: index.json\ntype: type.yaml\n",
        "contentType: application/json\n",
        b"{}",
        None,
    );
    assert!(matches!(
        harness
            .store
            .inspect(&inspect_req(None, "/bnd"))
            .unwrap()
            .node,
        Node::Bundle { .. }
    ));
    harness
        .store
        .commit(&commit_req(
            None,
            vec![remove_change("/bnd/type.yaml", Condition::Any)],
        ))
        .unwrap();
    assert!(matches!(
        harness
            .store
            .inspect(&inspect_req(None, "/bnd"))
            .unwrap()
            .node,
        Node::Directory {
            invalid_manifest: true,
            ..
        }
    ));
}

// ============================================================================
// Crash / Recovery Acceptance Scenarios
// ============================================================================

#[test]
fn crash_recovery_before_and_after_head_switch_and_disk_full() {
    let mut harness = TestHarness::new();
    let head0 = harness.store.head_cid().unwrap();
    let f1 = harness
        .store
        .upload_file(b"durable-1" as &[u8])
        .unwrap()
        .cid;

    harness.store.set_fault_point(FaultPoint::DirectorySync);
    let err = harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/unsynced", f1.clone(), Condition::Absent)],
        ))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StorageFailure);
    harness.reopen();
    assert_eq!(harness.store.head_cid().unwrap(), head0);
    assert!(harness.events.events().is_empty());

    // 1. Crash after candidate blocks durable, BEFORE HEAD switch -> reopen sees complete old HEAD.
    harness
        .store
        .set_fault_point(FaultPoint::AfterBlockInstallBeforeHeadSwitch);
    assert!(harness
        .store
        .commit(&commit_req(
            Some(head0.clone()),
            vec![bind_change("/before-switch", f1.clone(), Condition::Absent)],
        ))
        .is_err());

    harness.reopen();
    assert_eq!(harness.store.head_cid().unwrap(), head0);
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/before-switch"))
            .unwrap_err()
            .code(),
        ErrorCode::ContentNotFound
    );

    // 2. Crash AFTER durable HEAD switch, BEFORE response delivery -> reopen sees complete new HEAD.
    harness
        .store
        .set_fault_point(FaultPoint::AfterHeadSwitchBeforeResponse);
    assert!(harness
        .store
        .commit(&commit_req(
            Some(head0.clone()),
            vec![bind_change("/after-switch", f1.clone(), Condition::Absent)],
        ))
        .is_err());

    harness.reopen();
    let head1 = harness.store.head_cid().unwrap();
    assert_ne!(head1, head0);
    assert_eq!(harness.events.events().last().unwrap().head_cid, head1);
    assert_eq!(
        harness
            .store
            .inspect(&inspect_req(None, "/after-switch"))
            .unwrap()
            .cid,
        f1
    );
    // Old HEAD grace survives crash recovery!
    assert!(harness
        .store
        .inspect(&inspect_req(Some(head0), "/"))
        .is_ok());

    // 3. Disk-full on block write -> 507 storage.full, existing HEAD & data intact.
    harness
        .store
        .set_fault_point(FaultPoint::DiskFullOnBlockWrite);
    let err_full = harness
        .store
        .upload_file(b"cannot-fit" as &[u8])
        .unwrap_err();
    assert_eq!(err_full.code(), ErrorCode::StorageFull);
    harness.store.set_fault_point(FaultPoint::None);
    assert_eq!(harness.store.head_cid().unwrap(), head1);
    assert_eq!(
        harness
            .store
            .download_file(&target(None, "/after-switch"), None)
            .unwrap()
            .data,
        b"durable-1"
    );
}
