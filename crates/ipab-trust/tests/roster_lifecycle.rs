//! Matrix Group R (R-1 through R-11): Offline Root & Device Roster Lifecycle.

mod common;

use std::sync::Arc;
use std::thread;

use common::{
    app_cid, device_id, expected_barrier_b64, sign_approve, sign_revoke, sign_roster, u64_val,
    TestKeyPair,
};
use ipab_protocol::{Detail, ErrorCode, TrustEvaluateRequest, TrustListRequest, UInt, U64};
use ipab_trust::{TrustConfig, TrustStore, EMPTY_BARRIER_B64};
use tempfile::TempDir;

#[test]
fn r1_initial_inspect_and_configured_root_immutable() {
    let root = TestKeyPair::from_seed_byte(1);
    let other_root = TestKeyPair::from_seed_byte(2);
    let dev_a = TestKeyPair::from_seed_byte(3);
    let id_a = device_id(1);
    let cid = app_cid(1);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();

    let auth = store.inspect().unwrap();
    assert_eq!(auth.root, root.key_id);
    assert_eq!(auth.generation, U64::ZERO);
    assert_eq!(auth.epoch, U64::ZERO);
    assert_eq!(auth.roster, None);

    // No initial approval before any roster is installed.
    let verdict = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap();
    assert!(!verdict.trusted);
    assert_eq!(verdict.epoch, U64::ZERO);

    // Attempted online root replacement via another root's signed roster fails.
    let rogue_roster = sign_roster(&other_root, 1, 1, &[(&id_a, &dev_a)]);
    assert_eq!(
        store.install_raw(&rogue_roster).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );
    assert_eq!(store.inspect().unwrap().root, root.key_id);
}

#[test]
fn r2_roster_membership_profile_bounds_ordering_uniqueness_and_no_root_member() {
    let root = TestKeyPair::from_seed_byte(10);
    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();

    // 0 members (empty roster) is valid.
    let empty_roster = sign_roster(&root, 1, 1, &[]);
    let auth = store.install_raw(&empty_roster).unwrap();
    assert_eq!(auth.generation.get(), 1);

    // 1 member is valid.
    let dev1 = TestKeyPair::from_seed_byte(11);
    let id1 = device_id(1);
    store
        .install_raw(&sign_roster(&root, 2, 1, &[(&id1, &dev1)]))
        .unwrap();

    // 128 members (exact maximum) is valid.
    let ids_128: Vec<_> = (1..=128u64).map(device_id).collect();
    let keys_128: Vec<_> = (1..=128u64)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0..8].copy_from_slice(&i.to_le_bytes());
            seed[8] = 0x55;
            TestKeyPair::from_seed(seed)
        })
        .collect();
    let pairs_128: Vec<_> = ids_128.iter().zip(keys_128.iter()).collect();
    let r128 = sign_roster(&root, 3, 3, &pairs_128);
    store.install_raw(&r128).expect("128 members must succeed");

    // 129 members exceeds MAX_ROSTER_MEMBERS -> protocol.tooLarge (413).
    let id129 = device_id(129);
    let key129 = TestKeyPair::from_seed_byte(200);
    let mut pairs_129 = pairs_128.clone();
    pairs_129.push((&id129, &key129));
    let r129 = sign_roster(&root, 4, 4, &pairs_129);
    let err_129 = store.install_raw(&r129).unwrap_err();
    assert_eq!(err_129.code(), ErrorCode::ProtocolTooLarge);
    assert_eq!(err_129.http_status(), 413);

    // Unsorted members, duplicate deviceId, duplicate public key, and root key as hot member -> trust.invalidCredential (422).
    let hdr =
        serde_json::json!({"alg":"EdDSA","kid":root.key_id.as_str(),"typ":"ipab-roster-v1+jws"})
            .to_string();
    let id_a = device_id(1);
    let id_b = device_id(2);
    let dev_a = TestKeyPair::from_seed_byte(21);
    let dev_b = TestKeyPair::from_seed_byte(22);

    let unsorted = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": "5",
        "epoch": "5",
        "members": [
            {"deviceId": id_b.as_str(), "key": dev_b.jwk},
            {"deviceId": id_a.as_str(), "key": dev_a.jwk}
        ]
    });
    let dup_id = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": "5",
        "epoch": "5",
        "members": [
            {"deviceId": id_a.as_str(), "key": dev_a.jwk},
            {"deviceId": id_a.as_str(), "key": dev_b.jwk}
        ]
    });
    let dup_key = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": "5",
        "epoch": "5",
        "members": [
            {"deviceId": id_a.as_str(), "key": dev_a.jwk},
            {"deviceId": id_b.as_str(), "key": dev_a.jwk}
        ]
    });
    let root_as_member = serde_json::json!({
        "root": root.key_id.as_str(),
        "generation": "5",
        "epoch": "5",
        "members": [
            {"deviceId": id_a.as_str(), "key": root.jwk}
        ]
    });

    for bad in [unsorted, dup_id, dup_key, root_as_member] {
        let jws = root.sign_jws_json(&hdr, &bad.to_string());
        assert_eq!(
            store.install_raw(&jws).unwrap_err().code(),
            ErrorCode::TrustInvalidCredential
        );
    }
}

#[test]
fn r3_version_domain_and_first_receive_direct_jump() {
    let root = TestKeyPair::from_seed_byte(30);
    let dev_a = TestKeyPair::from_seed_byte(31);
    let id_a = device_id(1);
    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();

    // Invalid domains: (0,0), (1,0), (1,2).
    for (g, e) in [(0, 0), (1, 0), (1, 2)] {
        let jws = sign_roster(&root, g, e, &[(&id_a, &dev_a)]);
        assert_eq!(
            store.install_raw(&jws).unwrap_err().code(),
            ErrorCode::TrustInvalidCredential
        );
    }

    // First installation directly at (5, 3) succeeds without requiring (1, 1).
    let r53 = sign_roster(&root, 5, 3, &[(&id_a, &dev_a)]);
    let auth = store.install_raw(&r53).unwrap();
    assert_eq!(auth.generation.get(), 5);
    assert_eq!(auth.epoch.get(), 3);
}

#[test]
fn r4_replay_and_rollback_including_u64_max_and_restart() {
    let root = TestKeyPair::from_seed_byte(40);
    let dev_a = TestKeyPair::from_seed_byte(41);
    let dev_b = TestKeyPair::from_seed_byte(42);
    let id_a = device_id(1);
    let id_b = device_id(2);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");
    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();

    let r2_a = sign_roster(&root, 2, 1, &[(&id_a, &dev_a)]);
    store.install_raw(&r2_a).unwrap();
    let rev_after_install = store.revision().unwrap();

    // Exact replay at same generation is idempotent and does NOT advance revision.
    let replay_auth = store.install_raw(&r2_a).unwrap();
    assert_eq!(replay_auth.generation.get(), 2);
    assert_eq!(store.revision().unwrap(), rev_after_install);

    // Different payload at same generation -> trust.generationConflict (409) with current authority.
    let r2_diff = sign_roster(&root, 2, 1, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    let err_diff = store.install_raw(&r2_diff).unwrap_err();
    assert_eq!(err_diff.code(), ErrorCode::TrustGenerationConflict);
    assert_eq!(err_diff.http_status(), 409);
    assert_eq!(
        err_diff.detail(),
        Some(&Detail::Authority {
            generation: u64_val(2),
            epoch: u64_val(1),
        })
    );

    // Lower generation -> trust.generationConflict (409).
    let r1 = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    let err_low = store.install_raw(&r1).unwrap_err();
    assert_eq!(err_low.code(), ErrorCode::TrustGenerationConflict);
    assert_eq!(
        err_low.detail(),
        Some(&Detail::Authority {
            generation: u64_val(2),
            epoch: u64_val(1),
        })
    );

    // Install U64::MAX generation, restart, and verify lower generation is still rejected.
    let r_max = sign_roster(&root, u64::MAX, u64::MAX, &[(&id_a, &dev_a)]);
    store.install_raw(&r_max).unwrap();
    drop(store);

    let reopened =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, root.jwk.clone())).unwrap();
    assert_eq!(reopened.inspect().unwrap().generation.get(), u64::MAX);
    let err_rollback = reopened.install_raw(&r2_a).unwrap_err();
    assert_eq!(err_rollback.code(), ErrorCode::TrustGenerationConflict);
    assert_eq!(
        err_rollback.detail(),
        Some(&Detail::Authority {
            generation: u64_val(u64::MAX),
            epoch: u64_val(u64::MAX),
        })
    );
}

#[test]
fn r5_expansion_preservation_abi_9_6_30_approvals_and_all_revocations() {
    let root = TestKeyPair::from_seed_byte(50);
    let dev_a = TestKeyPair::from_seed_byte(51);
    let dev_b = TestKeyPair::from_seed_byte(52);
    let dev_c = TestKeyPair::from_seed_byte(53);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let id_c = device_id(3);

    let r11 = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    let r21 = sign_roster(&root, 2, 1, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    let r31 = sign_roster(
        &root,
        3,
        1,
        &[(&id_a, &dev_a), (&id_b, &dev_b), (&id_c, &dev_c)],
    );

    // Prepare 30 distinct app CIDs:
    // - 0..20: globally approved by A (counter 1)
    // - 20..25: targeted approval for A only (counter 1)
    // - 25..30: globally revoked by A (counter 1) AND globally reapproved by A (counter 2) at B(G, [])
    let cids: Vec<_> = (1..=30u64).map(app_cid).collect();
    let mut decisions = Vec::new();
    for (idx, cid) in cids.iter().enumerate() {
        if idx < 20 {
            decisions.push(sign_approve(
                &dev_a,
                &root.key_id,
                1,
                cid,
                None,
                1,
                EMPTY_BARRIER_B64,
            ));
        } else if idx < 25 {
            decisions.push(sign_approve(
                &dev_a,
                &root.key_id,
                1,
                cid,
                Some(&id_a),
                1,
                EMPTY_BARRIER_B64,
            ));
        } else {
            decisions.push(sign_revoke(&dev_a, &root.key_id, 1, cid, None, 1));
            let b = expected_barrier_b64(&[(&dev_a.key_id, 1)], &[]);
            decisions.push(sign_approve(&dev_a, &root.key_id, 1, cid, None, 2, &b));
        }
    }

    // Run both sequential (1,1)->(2,1)->(3,1) and direct jump (1,1)->(3,1).
    for direct_jump in [false, true] {
        let tmp = TempDir::new().unwrap();
        let store =
            TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
        store.install_raw(&r11).unwrap();
        for d in &decisions {
            assert!(store.apply_raw(d).unwrap().changed);
        }
        let mut before = Vec::new();
        for cid in &cids {
            for scope in [None, Some(id_a.clone())] {
                let request = TrustListRequest {
                    app_cid: cid.clone(),
                    device_id: scope,
                    after: None,
                    limit: UInt::new(16),
                };
                let records = store.list(&request).unwrap().records;
                let verdict = store
                    .evaluate(&TrustEvaluateRequest {
                        app_cid: cid.clone(),
                        device_id: id_a.clone(),
                    })
                    .unwrap();
                before.push((request, records, verdict));
            }
        }

        if direct_jump {
            store.install_raw(&r31).unwrap();
        } else {
            store.install_raw(&r21).unwrap();
            store.install_raw(&r31).unwrap();
        }

        let auth = store.inspect().unwrap();
        assert_eq!(auth.generation.get(), 3);
        assert_eq!(auth.epoch.get(), 1);
        for (request, records, verdict) in before {
            assert_eq!(store.list(&request).unwrap().records, records);
            assert_eq!(
                store
                    .evaluate(&TrustEvaluateRequest {
                        app_cid: request.app_cid,
                        device_id: id_a.clone(),
                    })
                    .unwrap(),
                verdict
            );
        }

        // Verify all 30 approvals and all revocations survived byte-for-byte.
        for (idx, cid) in cids.iter().enumerate() {
            let va = store
                .evaluate(&TrustEvaluateRequest {
                    app_cid: cid.clone(),
                    device_id: id_a.clone(),
                })
                .unwrap();
            let vc = store
                .evaluate(&TrustEvaluateRequest {
                    app_cid: cid.clone(),
                    device_id: id_c.clone(),
                })
                .unwrap();
            assert!(va.trusted, "app {idx} must remain trusted for A");
            if !(20..25).contains(&idx) {
                // New member C inherits global approvals.
                assert!(vc.trusted, "app {idx} global approval must extend to C");
            } else {
                // Targeted approval for A must NOT leak to new member C.
                assert!(
                    !vc.trusted,
                    "app {idx} targeted approval must not leak to C"
                );
            }
            if idx >= 25 {
                // Revocation survived byte-for-byte in trust.list.
                let ev = store
                    .list(&TrustListRequest {
                        app_cid: cid.clone(),
                        device_id: None,
                        after: None,
                        limit: UInt::new(16),
                    })
                    .unwrap();
                assert_eq!(ev.records.len(), 2, "both revoke and approve must survive");
            }
        }
    }
}

#[test]
fn r6_same_epoch_substitution_attacks_rejected() {
    let root = TestKeyPair::from_seed_byte(60);
    let dev_a = TestKeyPair::from_seed_byte(61);
    let dev_b = TestKeyPair::from_seed_byte(62);
    let dev_c = TestKeyPair::from_seed_byte(63);
    let dev_d = TestKeyPair::from_seed_byte(64);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let id_c = device_id(3);
    let id_d = device_id(4);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(
            &root,
            2,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();

    // All of these keep epoch=1 while violating pairwise preservation -> trust.epochConflict (409).
    let attacks = [
        // Removal of B.
        sign_roster(&root, 3, 1, &[(&id_a, &dev_a)]),
        // Rekey B with C's key (same deviceId, different key).
        sign_roster(&root, 3, 1, &[(&id_a, &dev_a), (&id_b, &dev_c)]),
        // Key swap between A and B.
        sign_roster(&root, 3, 1, &[(&id_a, &dev_b), (&id_b, &dev_a)]),
        // Removal of B masked by larger expansion (+C, +D => 3 members > 2).
        sign_roster(
            &root,
            3,
            1,
            &[(&id_a, &dev_a), (&id_c, &dev_c), (&id_d, &dev_d)],
        ),
    ];

    for attack in &attacks {
        let err = store.install_raw(attack).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TrustEpochConflict);
        assert_eq!(err.http_status(), 409);
        assert_eq!(
            err.detail(),
            Some(&Detail::Authority {
                generation: u64_val(2),
                epoch: u64_val(1),
            })
        );
    }

    // Authority unchanged.
    assert_eq!(store.inspect().unwrap().generation.get(), 2);
}

#[test]
fn r7_epoch_transition_and_jump_rules() {
    let root = TestKeyPair::from_seed_byte(70);
    let dev_a = TestKeyPair::from_seed_byte(71);
    let dev_b = TestKeyPair::from_seed_byte(72);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(77);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(&root, 3, 1, &[(&id_a, &dev_a)]))
        .unwrap();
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

    // From (3,1): (5,3) and (5,2) violate `local_generation < new_epoch` -> trust.epochConflict (409).
    for bad_epoch in [2u64, 3u64] {
        let bad = sign_roster(&root, 5, bad_epoch, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
        let err = store.install_raw(&bad).unwrap_err();
        assert_eq!(err.code(), ErrorCode::TrustEpochConflict);
        assert_eq!(
            err.detail(),
            Some(&Detail::Authority {
                generation: u64_val(3),
                epoch: u64_val(1),
            })
        );
    }

    // Intrinsically invalid (4,5) -> trust.invalidCredential (422), NOT epochConflict.
    let malformed = sign_roster(&root, 4, 5, &[(&id_a, &dev_a)]);
    assert_eq!(
        store.install_raw(&malformed).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // Valid jump (5,4) succeeds and closes all epoch-1 evidence even though final pairs contain old pairs.
    let valid_jump = sign_roster(&root, 5, 4, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    let auth = store.install_raw(&valid_jump).unwrap();
    assert_eq!(auth.generation.get(), 5);
    assert_eq!(auth.epoch.get(), 4);

    let v = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid,
            device_id: id_a,
        })
        .unwrap();
    assert!(!v.trusted, "epoch reset must close all previous approvals");
    assert_eq!(v.epoch.get(), 4);
}

#[test]
fn r8_maximum_counter_removal_abi_9_6_staged_and_direct_jump() {
    let root = TestKeyPair::from_seed_byte(80);
    let dev_a = TestKeyPair::from_seed_byte(81);
    let dev_b = TestKeyPair::from_seed_byte(82);
    let dev_c = TestKeyPair::from_seed_byte(83);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let id_c = device_id(3);
    let cid = app_cid(88);

    let r31 = sign_roster(&root, 3, 1, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    let r44 = sign_roster(&root, 4, 4, &[(&id_a, &dev_a)]);
    let r54 = sign_roster(&root, 5, 4, &[(&id_a, &dev_a), (&id_c, &dev_c)]);

    for direct in [false, true] {
        let tmp = TempDir::new().unwrap();
        let store =
            TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
        store.install_raw(&r31).unwrap();
        // Removed key B holds u64::MAX revocation counter in epoch 1.
        store
            .apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, u64::MAX))
            .unwrap();

        if direct {
            store.install_raw(&r54).unwrap();
        } else {
            store.install_raw(&r44).unwrap();
            store.install_raw(&r54).unwrap();
        }

        // Old-epoch decision is rejected with trust.epochConflict.
        let old_dec = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
        assert_eq!(
            store.apply_raw(&old_dec).unwrap_err().code(),
            ErrorCode::TrustEpochConflict
        );

        // Old revocations are completely gone; barrier is empty.
        let v_before = store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a.clone(),
            })
            .unwrap();
        assert!(!v_before.trusted);
        assert_eq!(v_before.epoch.get(), 4);

        // Fresh hot-key decision in epoch 4 starts cleanly at counter 1.
        let new_dec = sign_approve(&dev_c, &root.key_id, 4, &cid, None, 1, EMPTY_BARRIER_B64);
        assert!(store.apply_raw(&new_dec).unwrap().changed);
        assert!(
            store
                .evaluate(&TrustEvaluateRequest {
                    app_cid: cid.clone(),
                    device_id: id_a.clone(),
                })
                .unwrap()
                .trusted
        );
    }
}

#[test]
fn r9_current_membership_and_early_new_member_decision_not_cached() {
    let root = TestKeyPair::from_seed_byte(90);
    let dev_a = TestKeyPair::from_seed_byte(91);
    let dev_b = TestKeyPair::from_seed_byte(92);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(99);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();

    // Valid issuer A signing for nonmember target B -> trust.invalidCredential (422).
    let nonmember_target = sign_approve(
        &dev_a,
        &root.key_id,
        1,
        &cid,
        Some(&id_b),
        1,
        EMPTY_BARRIER_B64,
    );
    assert_eq!(
        store.apply_raw(&nonmember_target).unwrap_err().code(),
        ErrorCode::TrustInvalidCredential
    );

    // Evaluate for nonmember target B returns trusted: false (not an error).
    let vb = store
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_b.clone(),
        })
        .unwrap();
    assert!(!vb.trusted);

    // Early decision from future member B is rejected with trust.invalidSignature and NOT cached.
    let early_b = sign_approve(&dev_b, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
    assert_eq!(
        store.apply_raw(&early_b).unwrap_err().code(),
        ErrorCode::TrustInvalidSignature
    );

    // Expand roster to include B; B's earlier rejected decision must NOT have been buffered.
    store
        .install_raw(&sign_roster(
            &root,
            2,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a.clone(),
            })
            .unwrap()
            .trusted
    );

    // Explicit resubmission after roster install succeeds.
    assert!(store.apply_raw(&early_b).unwrap().changed);
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_a,
            })
            .unwrap()
            .trusted
    );
}

#[test]
fn r10_authority_snapshots_coherent_under_concurrent_install_and_inspect() {
    let root = TestKeyPair::from_seed_byte(100);
    let dev_a = TestKeyPair::from_seed_byte(101);
    let dev_b = TestKeyPair::from_seed_byte(102);
    let id_a = device_id(1);
    let id_b = device_id(2);

    let tmp = TempDir::new().unwrap();
    let store = Arc::new(
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap(),
    );

    let r1 = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    let r2 = sign_roster(&root, 2, 1, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    let r3 = sign_roster(&root, 3, 3, &[(&id_a, &dev_a)]);

    let reader_store = Arc::clone(&store);
    let reader = thread::spawn(move || {
        for _ in 0..50 {
            let auth = reader_store.inspect().expect("inspect must not fail");
            auth.validate()
                .expect("authority snapshot must be internally coherent");
        }
    });

    for r in [&r1, &r2, &r3] {
        let installed = store.install_raw(r).unwrap();
        installed.validate().unwrap();
    }
    reader.join().unwrap();

    let final_auth = store.inspect().unwrap();
    assert_eq!(final_auth.generation.get(), 3);
    assert_eq!(final_auth.epoch.get(), 3);
}

#[test]
fn r11_revoker_removal_never_revives_old_approval() {
    let root = TestKeyPair::from_seed_byte(110);
    let dev_a = TestKeyPair::from_seed_byte(111);
    let dev_b = TestKeyPair::from_seed_byte(112);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(111);

    let r11 = sign_roster(&root, 1, 1, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    let r22 = sign_roster(&root, 2, 2, &[(&id_a, &dev_a)]); // B removed -> epoch reset to 2
    let a_approve_e1 = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);
    let b_revoke_e1 = sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1);

    // Replica 1: receives B's revoke BEFORE reset.
    let tmp1 = TempDir::new().unwrap();
    let s1 = TrustStore::open(TrustConfig::new(tmp1.path().join("t"), root.jwk.clone())).unwrap();
    s1.install_raw(&r11).unwrap();
    s1.apply_raw(&a_approve_e1).unwrap();
    s1.apply_raw(&b_revoke_e1).unwrap();
    s1.install_raw(&r22).unwrap();

    // Replica 2: receives reset BEFORE B's revoke.
    let tmp2 = TempDir::new().unwrap();
    let s2 = TrustStore::open(TrustConfig::new(tmp2.path().join("t"), root.jwk.clone())).unwrap();
    s2.install_raw(&r11).unwrap();
    s2.apply_raw(&a_approve_e1).unwrap();
    s2.install_raw(&r22).unwrap();
    assert_eq!(
        s2.apply_raw(&b_revoke_e1).unwrap_err().code(),
        ErrorCode::TrustEpochConflict
    );

    // Neither replica revives A's epoch-1 approval; both agree on untrusted in epoch 2.
    let v1 = s1
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap();
    let v2 = s2
        .evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap();
    assert_eq!(v1, v2);
    assert!(!v1.trusted);
    assert_eq!(v1.epoch.get(), 2);

    // Fresh epoch-2 approval from A restores trust on both.
    let a_approve_e2 = sign_approve(&dev_a, &root.key_id, 2, &cid, None, 1, EMPTY_BARRIER_B64);
    assert!(s1.apply_raw(&a_approve_e2).unwrap().changed);
    assert!(s2.apply_raw(&a_approve_e2).unwrap().changed);
    assert!(
        s1.evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap()
        .trusted
    );
    assert!(
        s2.evaluate(&TrustEvaluateRequest {
            app_cid: cid,
            device_id: id_a,
        })
        .unwrap()
        .trusted
    );
}
