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
