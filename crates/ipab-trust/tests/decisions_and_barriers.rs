//! Matrix Group D (D-1 through D-12) + ABI §9.5 Full 120-Permutation Delivery Convergence.

mod common;

use std::sync::Arc;
use std::thread;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    app_cid, device_id, expected_barrier_b64, sign_approve, sign_revoke, sign_roster, TestKeyPair,
};
use ipab_protocol::{ErrorCode, TrustEvaluateRequest, TrustListRequest, UInt};
use ipab_trust::{compute_barrier, RevocationEntry, TrustConfig, TrustStore, EMPTY_BARRIER_B64};
use tempfile::TempDir;

#[test]
fn d1_apply_authority_scope_and_content_independence() {
    let root = TestKeyPair::from_seed_byte(1);
    let dev_a = TestKeyPair::from_seed_byte(2);
    let dev_b = TestKeyPair::from_seed_byte(3);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid1 = app_cid(1);
    let cid2 = app_cid(2);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(
            &root,
            1,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();

    // Approve cid1 globally even though no content store exists.
    assert!(
        store
            .apply_raw(&sign_approve(
                &dev_a,
                &root.key_id,
                1,
                &cid1,
                None,
                1,
                EMPTY_BARRIER_B64
            ))
            .unwrap()
            .changed
    );

    // cid1 is trusted for A and B; cid2 remains untrusted (CID isolation).
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid1.clone(),
                device_id: id_a.clone(),
            })
            .unwrap()
            .trusted
    );
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid1,
                device_id: id_b.clone(),
            })
            .unwrap()
            .trusted
    );
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid2,
                device_id: id_a,
            })
            .unwrap()
            .trusted
    );
}

#[test]
fn d2_highest_counter_per_action_replay_conflict_and_revoke_independence() {
    let root = TestKeyPair::from_seed_byte(10);
    let dev_a = TestKeyPair::from_seed_byte(11);
    let id_a = device_id(1);
    let cid = app_cid(10);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();

    let app_c5 = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 5, EMPTY_BARRIER_B64);
    let app_c3 = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 3, EMPTY_BARRIER_B64);
    let fake_barrier = URL_SAFE_NO_PAD.encode([0xabu8; 32]);
    let app_c5_conflict = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 5, &fake_barrier);

    // Initial c=5 applies.
    assert!(store.apply_raw(&app_c5).unwrap().changed);
    // Lower c=3 is a no-op.
    assert!(!store.apply_raw(&app_c3).unwrap().changed);
    // Identical replay c=5 is a no-op.
    assert!(!store.apply_raw(&app_c5).unwrap().changed);
    // Same counter c=5 with different barrier -> trust.counterConflict (409, detail: None).
    let err = store.apply_raw(&app_c5_conflict).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustCounterConflict);
    assert_eq!(err.http_status(), 409);
    assert_eq!(err.detail(), None);

    // Late lower-counter revoke (c=1) by the SAME issuer is NOT suppressed by higher approval (c=5).
    let rev_c1 = sign_revoke(&dev_a, &root.key_id, 1, &cid, None, 1);
    assert!(store.apply_raw(&rev_c1).unwrap().changed);
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_a,
            })
            .unwrap()
            .trusted
    );
}

#[test]
fn d3_counter_independence_and_u64_numeric_bounds() {
    let root = TestKeyPair::from_seed_byte(20);
    let dev_a = TestKeyPair::from_seed_byte(21);
    let dev_b = TestKeyPair::from_seed_byte(22);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(20);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(
            &root,
            1,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();

    // Numeric U64 comparison: 9 < 10 < 2^53 < i64::MAX < i64::MAX+1 < u64::MAX (never lexical or signed i64).
    let sequence = [
        9u64,
        10u64,
        (1u64 << 53),
        i64::MAX as u64,
        (i64::MAX as u64) + 1,
        u64::MAX,
    ];
    for c in sequence {
        assert!(
            store
                .apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid, None, c))
                .unwrap()
                .changed,
            "counter {c} must strictly advance"
        );
    }

    // Lower value i64::MAX is now stale (changed: false).
    assert!(
        !store
            .apply_raw(&sign_revoke(
                &dev_a,
                &root.key_id,
                1,
                &cid,
                None,
                i64::MAX as u64
            ))
            .unwrap()
            .changed
    );

    // Different issuer B still starts independently at counter 1.
    assert!(
        store
            .apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1))
            .unwrap()
            .changed
    );
}

#[test]
fn d4_d5_actual_revocation_lists_and_barrier_bytes() {
    let root = TestKeyPair::from_seed_byte(30);
    let dev_a = TestKeyPair::from_seed_byte(31);
    let dev_b = TestKeyPair::from_seed_byte(32);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(30);

    // Empty barrier matches normative constant.
    let empty_digest = compute_barrier(&[], &[]).unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD.encode(empty_digest.as_slice()),
        EMPTY_BARRIER_B64
    );

    // Arrival-order independence in compute_barrier.
    let e_a = RevocationEntry::new(dev_a.key_id.clone(), ipab_protocol::U64::new(2));
    let e_b = RevocationEntry::new(dev_b.key_id.clone(), ipab_protocol::U64::new(1));
    assert_eq!(
        compute_barrier(&[e_a.clone(), e_b.clone()], &[]).unwrap(),
        compute_barrier(&[e_b, e_a], &[]).unwrap()
    );

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(
            &root,
            1,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();

    // Global revoke by B (c=1) and targeted revoke for A by A (c=2).
    store
        .apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1))
        .unwrap();
    store
        .apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid, Some(&id_a), 2))
        .unwrap();

    let va = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap();
    let vb = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid,
            device_id: id_b,
        })
        .unwrap();

    assert_eq!(
        URL_SAFE_NO_PAD.encode(va.barrier.as_slice()),
        expected_barrier_b64(&[(&dev_b.key_id, 1)], &[(&dev_a.key_id, 2)])
    );
    // B's barrier contains ONLY global revocations, NOT A's targeted revocation.
    assert_eq!(
        URL_SAFE_NO_PAD.encode(vb.barrier.as_slice()),
        expected_barrier_b64(&[(&dev_b.key_id, 1)], &[])
    );
}

#[test]
fn d6_d7_d8_evaluation_gate_global_vs_targeted_and_global_dominance() {
    let root = TestKeyPair::from_seed_byte(40);
    let dev_a = TestKeyPair::from_seed_byte(41);
    let dev_b = TestKeyPair::from_seed_byte(42);
    let dev_c = TestKeyPair::from_seed_byte(43);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let id_c = device_id(3);
    let cid = app_cid(40);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(
            &root,
            1,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b), (&id_c, &dev_c)],
        ))
        .unwrap();

    // Global approval by A at empty barrier trusts all devices.
    store
        .apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a.clone(),
            })
            .unwrap()
            .trusted
    );
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_b.clone(),
            })
            .unwrap()
            .trusted
    );

    // Targeted revoke for B by A -> B untrusted, A & C remain trusted.
    store
        .apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid, Some(&id_b), 1))
        .unwrap();
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_b.clone(),
            })
            .unwrap()
            .trusted
    );
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a.clone(),
            })
            .unwrap()
            .trusted
    );

    // Global reapproval (even at high counter 100) CANNOT clear B's targeted revocation (L(B) is non-empty).
    store
        .apply_raw(&sign_approve(
            &dev_c,
            &root.key_id,
            1,
            &cid,
            None,
            100,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_b.clone(),
            })
            .unwrap()
            .trusted
    );

    // Targeted reapproval for B observing L(B) restores B only.
    let b_target_barrier = expected_barrier_b64(&[], &[(&dev_a.key_id, 1)]);
    store
        .apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &cid,
            Some(&id_b),
            2,
            &b_target_barrier,
        ))
        .unwrap();
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_b.clone(),
            })
            .unwrap()
            .trusted
    );

    // Global revocation dominance: B globally revokes (c=1) -> defeats ALL prior global and targeted approvals!
    store
        .apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1))
        .unwrap();
    for id in [&id_a, &id_b, &id_c] {
        assert!(
            !store
                .evaluate(&TrustEvaluateRequest {
                    app_cid: cid.clone(),
                    device_id: id.clone(),
                })
                .unwrap()
                .trusted,
            "global revoke must defeat all prior approvals"
        );
    }

    // Explicit global reapproval observing B's global revoke restores A & C, while B still needs targeted reapproval.
    let g_barrier = expected_barrier_b64(&[(&dev_b.key_id, 1)], &[]);
    store
        .apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &cid,
            None,
            3,
            &g_barrier,
        ))
        .unwrap();
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a,
            })
            .unwrap()
            .trusted
    );
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_b,
            })
            .unwrap()
            .trusted
    );
}

#[test]
fn d9_early_approval_stored_without_inferring_revocations() {
    let root = TestKeyPair::from_seed_byte(50);
    let dev_a = TestKeyPair::from_seed_byte(51);
    let dev_b = TestKeyPair::from_seed_byte(52);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(50);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(
            &root,
            1,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();

    // Early approval observing B's not-yet-delivered global revoke (c=1).
    let future_barrier = expected_barrier_b64(&[(&dev_b.key_id, 1)], &[]);
    assert!(
        store
            .apply_raw(&sign_approve(
                &dev_a,
                &root.key_id,
                1,
                &cid,
                None,
                1,
                &future_barrier
            ))
            .unwrap()
            .changed
    );

    // Must NOT infer revocation; current evaluated barrier is still empty, so verdict is untrusted.
    let v1 = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap();
    assert!(!v1.trusted);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(v1.barrier.as_slice()),
        EMPTY_BARRIER_B64
    );

    // Once B's revoke actually arrives, the stored early approval immediately becomes effective!
    assert!(
        store
            .apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1))
            .unwrap()
            .changed
    );
    let v2 = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid,
            device_id: id_a,
        })
        .unwrap();
    assert!(v2.trusted);
    assert_eq!(
        URL_SAFE_NO_PAD.encode(v2.barrier.as_slice()),
        future_barrier
    );
}

#[test]
fn d10_revision_increments_only_on_real_mutations_and_persists_across_restart_and_reset() {
    let root = TestKeyPair::from_seed_byte(60);
    let dev_a = TestKeyPair::from_seed_byte(61);
    let id_a = device_id(1);
    let cid = app_cid(60);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");
    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();

    let r0 = store.revision().unwrap().get();
    // Read-only inspect/evaluate/list do not advance revision.
    store.inspect().unwrap();
    store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap();
    store
        .list(&TrustListRequest {
            app_cid: cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        })
        .unwrap();
    assert_eq!(store.revision().unwrap().get(), r0);

    // Roster install advances revision by 1.
    let r11 = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    store.install_raw(&r11).unwrap();
    assert_eq!(store.revision().unwrap().get(), r0 + 1);

    // Replay roster does NOT advance revision.
    store.install_raw(&r11).unwrap();
    assert_eq!(store.revision().unwrap().get(), r0 + 1);

    // New decision advances revision by 1.
    let dec = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
    store.apply_raw(&dec).unwrap();
    assert_eq!(store.revision().unwrap().get(), r0 + 2);

    // Replay decision does NOT advance revision.
    store.apply_raw(&dec).unwrap();
    assert_eq!(store.revision().unwrap().get(), r0 + 2);

    // Epoch reset advances revision by 1 (never resets revision to 0!).
    let r22 = sign_roster(&root, 2, 2, &[(&id_a, &dev_a)]);
    store.install_raw(&r22).unwrap();
    assert_eq!(store.revision().unwrap().get(), r0 + 3);
    drop(store);

    // Reopen preserves revision.
    let reopened =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, root.jwk.clone())).unwrap();
    assert_eq!(reopened.revision().unwrap().get(), r0 + 3);
}

#[test]
fn d11_serialized_authority_mutation_under_concurrency() {
    let root = TestKeyPair::from_seed_byte(70);
    let dev_a = TestKeyPair::from_seed_byte(71);
    let id_a = device_id(1);
    let cid = app_cid(70);

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap(),
    );
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();

    let s_apply = Arc::clone(&store);
    let decs_e1: Vec<String> = (1..=20u64)
        .map(|c| sign_approve(&dev_a, &root.key_id, 1, &cid, None, c, EMPTY_BARRIER_B64))
        .collect();
    let t_apply = thread::spawn(move || {
        for d in &decs_e1 {
            // Either succeeds in epoch 1 or cleanly fails with TrustEpochConflict once reset lands.
            if let Err(err) = s_apply.apply_raw(d) {
                assert_eq!(err.code(), ErrorCode::TrustEpochConflict);
            }
        }
    });

    let r22 = sign_roster(&root, 2, 2, &[(&id_a, &dev_a)]);
    store.install_raw(&r22).unwrap();
    t_apply.join().unwrap();

    // After epoch reset, NO epoch-1 decision may have leaked into epoch 2.
    let ev = store
        .list(&TrustListRequest {
            app_cid: cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        })
        .unwrap();
    assert_eq!(ev.epoch.get(), 2);
    assert!(ev.records.is_empty());
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_a,
            })
            .unwrap()
            .trusted
    );
}

#[test]
fn d12_untrusted_execution_boundary_and_authorize_launch() {
    let root = TestKeyPair::from_seed_byte(80);
    let dev_a = TestKeyPair::from_seed_byte(81);
    let dev_b = TestKeyPair::from_seed_byte(82);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let id_absent = device_id(99);
    let cid = app_cid(80);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();

    // Before roster: authorize_launch fails with trust.untrusted (403).
    let err = store.authorize_launch(&cid, &id_a).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustUntrusted);
    assert_eq!(err.http_status(), 403);

    store
        .install_raw(&sign_roster(
            &root,
            1,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();

    // Approve ONLY remote device B; local device A and absent device are still blocked.
    store
        .apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &cid,
            Some(&id_b),
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    assert!(store.authorize_launch(&cid, &id_b).is_ok());
    assert_eq!(
        store.authorize_launch(&cid, &id_a).unwrap_err().code(),
        ErrorCode::TrustUntrusted
    );
    assert_eq!(
        store.authorize_launch(&cid, &id_absent).unwrap_err().code(),
        ErrorCode::TrustUntrusted
    );

    // Revoke B -> subsequent authorize_launch fails with trust.untrusted (403).
    store
        .apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid, Some(&id_b), 1))
        .unwrap();
    assert_eq!(
        store.authorize_launch(&cid, &id_b).unwrap_err().code(),
        ErrorCode::TrustUntrusted
    );
}

fn permutations(n: usize) -> Vec<Vec<usize>> {
    fn heap(k: usize, a: &mut Vec<usize>, out: &mut Vec<Vec<usize>>) {
        if k == 1 {
            out.push(a.clone());
            return;
        }
        heap(k - 1, a, out);
        for i in 0..(k - 1) {
            if k % 2 == 0 {
                a.swap(i, k - 1);
            } else {
                a.swap(0, k - 1);
            }
            heap(k - 1, a, out);
        }
    }
    let mut a: Vec<usize> = (0..n).collect();
    let mut out = Vec::new();
    heap(n, &mut a, &mut out);
    out
}

#[test]
fn abi_9_5_full_120_delivery_permutation_convergence() {
    let root = TestKeyPair::from_seed_byte(90);
    let dev_a = TestKeyPair::from_seed_byte(91);
    let dev_b = TestKeyPair::from_seed_byte(92);
    let dev_c = TestKeyPair::from_seed_byte(93);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let id_c = device_id(3);
    let cid = app_cid(95);

    let roster = sign_roster(
        &root,
        1,
        1,
        &[(&id_a, &dev_a), (&id_b, &dev_b), (&id_c, &dev_c)],
    );

    // The 5 canonical ABI §9.5 decisions:
    // 0: A globally approves at B([],[]) (c=1)
    // 1: A targeted-revokes B (c=1)
    // 2: C offline concurrent global approval at B([],[]) with high counter (c=99)
    // 3: B globally revokes (c=1)
    // 4: A explicitly reapproves B observing both B's global revoke and A's targeted revoke for B (c=2)
    let b_for_b = expected_barrier_b64(&[(&dev_b.key_id, 1)], &[(&dev_a.key_id, 1)]);
    let events = [
        sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64),
        sign_revoke(&dev_a, &root.key_id, 1, &cid, Some(&id_b), 1),
        sign_approve(&dev_c, &root.key_id, 1, &cid, None, 99, EMPTY_BARRIER_B64),
        sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1),
        sign_approve(&dev_a, &root.key_id, 1, &cid, Some(&id_b), 2, &b_for_b),
    ];

    let all_perms = permutations(events.len());
    assert_eq!(all_perms.len(), 120);

    let expected_g_only = expected_barrier_b64(&[(&dev_b.key_id, 1)], &[]);

    for perm in &all_perms {
        let tmp = TempDir::new().unwrap();
        let store =
            TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
        store.install_raw(&roster).unwrap();

        let mut delivered = [false; 5];
        for &idx in perm {
            store.apply_raw(&events[idx]).unwrap();
            delivered[idx] = true;

            // Prefix invariant: evaluated barrier reflects ONLY actually delivered revocations.
            let g_so_far: Vec<(&ipab_protocol::KeyId, u64)> = if delivered[3] {
                vec![(&dev_b.key_id, 1)]
            } else {
                vec![]
            };
            let l_b_so_far: Vec<(&ipab_protocol::KeyId, u64)> = if delivered[1] {
                vec![(&dev_a.key_id, 1)]
            } else {
                vec![]
            };
            let vb_prefix = store
                .evaluate(&TrustEvaluateRequest {
                    app_cid: cid.clone(),
                    device_id: id_b.clone(),
                })
                .unwrap();
            assert_eq!(
                URL_SAFE_NO_PAD.encode(vb_prefix.barrier.as_slice()),
                expected_barrier_b64(&g_so_far, &l_b_so_far)
            );
            let global_approved = (delivered[0] || delivered[2]) && !delivered[3];
            let target_approved =
                global_approved && !delivered[1] || delivered[4] && delivered[1] && delivered[3];
            assert_eq!(vb_prefix.trusted, target_approved, "prefix of {perm:?}");
            for id in [&id_a, &id_c] {
                let verdict = store
                    .evaluate(&TrustEvaluateRequest {
                        app_cid: cid.clone(),
                        device_id: id.clone(),
                    })
                    .unwrap();
                assert_eq!(verdict.trusted, global_approved, "prefix of {perm:?}");
                assert_eq!(
                    URL_SAFE_NO_PAD.encode(verdict.barrier.as_slice()),
                    expected_barrier_b64(&g_so_far, &[])
                );
            }
        }

        for (scope, indices) in [(None, vec![0, 2, 3]), (Some(id_b.clone()), vec![1, 4])] {
            let mut expected: Vec<_> = indices
                .into_iter()
                .map(|index| {
                    (
                        ipab_protocol::parse_decision_jws(
                            &ipab_protocol::Signed::parse(&events[index]).unwrap(),
                        )
                        .unwrap()
                        .header
                        .kid,
                        index,
                    )
                })
                .collect();
            expected.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()).then(a.1.cmp(&b.1)));
            let actual = store
                .list(&TrustListRequest {
                    app_cid: cid.clone(),
                    device_id: scope,
                    after: None,
                    limit: UInt::new(16),
                })
                .unwrap();
            assert_eq!(
                actual
                    .records
                    .iter()
                    .map(|record| record.as_str())
                    .collect::<Vec<_>>(),
                expected
                    .iter()
                    .map(|(_, index)| events[*index].as_str())
                    .collect::<Vec<_>>()
            );
        }

        // Final converged state must be identical across all 120 delivery orders:
        // - A & C: untrusted (B's global revoke defeated both A's c=1 and C's offline c=99 global approvals)
        // - B: trusted (A's explicit targeted reapproval matches B([B:1], [A:1]))
        let va = store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a.clone(),
            })
            .unwrap();
        let vb = store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_b.clone(),
            })
            .unwrap();
        let vc = store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_c.clone(),
            })
            .unwrap();

        assert!(!va.trusted);
        assert!(!vc.trusted);
        assert!(vb.trusted);
        assert_eq!(
            URL_SAFE_NO_PAD.encode(va.barrier.as_slice()),
            expected_g_only
        );
        assert_eq!(
            URL_SAFE_NO_PAD.encode(vc.barrier.as_slice()),
            expected_g_only
        );
        assert_eq!(URL_SAFE_NO_PAD.encode(vb.barrier.as_slice()), b_for_b);
    }
}
