//! TDD tests for `TrustWriteOutcome` internal write metadata (TRU-01 through TRU-06).

mod common;

use common::*;
use ipab_protocol::{
    to_string_canonical, ErrorCode, Signed, TrustApplyRequest, TrustInstallRequest,
};
use ipab_trust::{TrustConfig, TrustStore, TrustWriteOutcome, EMPTY_BARRIER_B64};
use tempfile::TempDir;

#[test]
fn tru01_tru02_install_outcomes_and_unchanged_public_schema() {
    let dir = TempDir::new().unwrap();
    let root = TestKeyPair::from_seed_byte(1);
    let dev_a = device_id(1);
    let dev_b = device_id(2);
    let key_a = TestKeyPair::from_seed_byte(11);
    let key_b = TestKeyPair::from_seed_byte(12);

    let store = TrustStore::open(TrustConfig::new(dir.path(), root.jwk.clone())).unwrap();
    assert_eq!(store.revision().unwrap().get(), 0);

    // 1. Initial roster (gen=1, epoch=1) -> changed=true, rev=1.
    let r1 = sign_roster(&root, 1, 1, &[(&dev_a, &key_a)]);
    let req1 = TrustInstallRequest {
        roster: Signed::parse(&r1).unwrap(),
    };
    let (auth1, out1) = store.install_with_outcome(&req1).unwrap();
    assert_eq!(
        out1,
        TrustWriteOutcome {
            changed: true,
            revision: 1,
            epoch: 1,
            generation: 1,
        }
    );
    assert_eq!(auth1.generation.get(), 1);
    assert_eq!(auth1.epoch.get(), 1);

    // Public Authority JSON schema remains strictly unchanged (no event metadata leaked).
    let auth_json: serde_json::Value =
        serde_json::from_str(&to_string_canonical(&auth1).unwrap()).unwrap();
    let mut keys: Vec<&str> = auth_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort();
    assert_eq!(keys, vec!["epoch", "generation", "root", "roster"]);

    // 2. Idempotent replay of r1 -> changed=false, rev=1 unchanged.
    let (auth1_replay, out1_replay) = store.install_with_outcome(&req1).unwrap();
    assert_eq!(auth1_replay, auth1);
    assert_eq!(
        out1_replay,
        TrustWriteOutcome {
            changed: false,
            revision: 1,
            epoch: 1,
            generation: 1,
        }
    );

    // 3. Pure expansion (gen=2, epoch=1) -> changed=true, rev=2.
    let r2 = sign_roster(&root, 2, 1, &[(&dev_a, &key_a), (&dev_b, &key_b)]);
    let (_, out2) = store.install_raw_with_outcome(&r2).unwrap();
    assert_eq!(
        out2,
        TrustWriteOutcome {
            changed: true,
            revision: 2,
            epoch: 1,
            generation: 2,
        }
    );

    // 4. Epoch-changing contraction with generation jump (gen=5, epoch=3) -> changed=true, rev=3.
    let r3 = sign_roster(&root, 5, 3, &[(&dev_a, &key_a)]);
    let (_, out3) = store.install_raw_with_outcome(&r3).unwrap();
    assert_eq!(
        out3,
        TrustWriteOutcome {
            changed: true,
            revision: 3,
            epoch: 3,
            generation: 5,
        }
    );

    // 5. Restart preserves durable revision and metadata.
    drop(store);
    let reopened = TrustStore::open(TrustConfig::open_existing(dir.path(), root.jwk)).unwrap();
    assert_eq!(reopened.revision().unwrap().get(), 3);
    let (_, out3_replay) = reopened.install_raw_with_outcome(&r3).unwrap();
    assert_eq!(
        out3_replay,
        TrustWriteOutcome {
            changed: false,
            revision: 3,
            epoch: 3,
            generation: 5,
        }
    );
}

#[test]
fn tru03_tru04_tru05_apply_outcomes_stale_idempotent_and_rejections() {
    let dir = TempDir::new().unwrap();
    let root = TestKeyPair::from_seed_byte(2);
    let dev_a = device_id(10);
    let key_a = TestKeyPair::from_seed_byte(21);
    let cid = app_cid(42);

    let store = TrustStore::open(TrustConfig::new(dir.path(), root.jwk.clone())).unwrap();
    let r1 = sign_roster(&root, 4, 2, &[(&dev_a, &key_a)]);
    let (_, install_out) = store.install_raw_with_outcome(&r1).unwrap();
    assert_eq!(install_out.revision, 1);

    // 1. Fresh approval (counter=10) -> changed=true, rev=2, epoch=2, gen=4 (NOT counter=10!).
    let appr_10 = sign_approve(&key_a, &root.key_id, 2, &cid, None, 10, EMPTY_BARRIER_B64);
    let req = TrustApplyRequest {
        decision: Signed::parse(&appr_10).unwrap(),
    };
    let (resp, out) = store.apply_with_outcome(&req).unwrap();
    assert!(resp.changed);
    assert_eq!(
        out,
        TrustWriteOutcome {
            changed: true,
            revision: 2,
            epoch: 2,
            generation: 4,
        }
    );
    // Public TrustApplyResponse schema contains ONLY `changed`.
    let resp_json: serde_json::Value =
        serde_json::from_str(&to_string_canonical(&resp).unwrap()).unwrap();
    let keys: Vec<&str> = resp_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, vec!["changed"]);

    // 2. Identical replay -> changed=false, rev stays 2.
    let (resp_dup, out_dup) = store.apply_with_outcome(&req).unwrap();
    assert!(!resp_dup.changed);
    assert_eq!(
        out_dup,
        TrustWriteOutcome {
            changed: false,
            revision: 2,
            epoch: 2,
            generation: 4,
        }
    );

    // 3. Stale lower counter (counter=5 < 10) -> changed=false, rev stays 2.
    let appr_5 = sign_approve(&key_a, &root.key_id, 2, &cid, None, 5, EMPTY_BARRIER_B64);
    let (resp_stale, out_stale) = store.apply_raw_with_outcome(&appr_5).unwrap();
    assert!(!resp_stale.changed);
    assert_eq!(
        out_stale,
        TrustWriteOutcome {
            changed: false,
            revision: 2,
            epoch: 2,
            generation: 4,
        }
    );

    // 4. Fresh revocation (counter=1) -> changed=true, rev=3.
    let rev_1 = sign_revoke(&key_a, &root.key_id, 2, &cid, None, 1);
    let (resp_rev, out_rev) = store.apply_raw_with_outcome(&rev_1).unwrap();
    assert!(resp_rev.changed);
    assert_eq!(
        out_rev,
        TrustWriteOutcome {
            changed: true,
            revision: 3,
            epoch: 2,
            generation: 4,
        }
    );

    // 5. Higher counter approval with stale barrier (does not make app trusted, yet IS a mutation).
    let appr_11_stale_barrier =
        sign_approve(&key_a, &root.key_id, 2, &cid, None, 11, EMPTY_BARRIER_B64);
    let (resp_mut, out_mut) = store
        .apply_raw_with_outcome(&appr_11_stale_barrier)
        .unwrap();
    assert!(resp_mut.changed);
    assert_eq!(
        out_mut,
        TrustWriteOutcome {
            changed: true,
            revision: 4,
            epoch: 2,
            generation: 4,
        }
    );
    let verdict = store
        .evaluate(&ipab_protocol::TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: dev_a.clone(),
        })
        .unwrap();
    assert!(
        !verdict.trusted,
        "stale-barrier approval must still be untrusted"
    );

    // 6. Conflicting decision at same counter (counter=11, different barrier) -> Err, rev stays 4.
    let new_barrier = expected_barrier_b64(&[(&key_a.key_id, 1)], &[]);
    let appr_11_conflict = sign_approve(&key_a, &root.key_id, 2, &cid, None, 11, &new_barrier);
    let err = store.apply_raw_with_outcome(&appr_11_conflict).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustCounterConflict);
    assert_eq!(store.revision().unwrap().get(), 4);

    // 7. Conflicting roster at same generation (gen=4) -> Err, rev stays 4.
    let dev_other = device_id(99);
    let key_other = TestKeyPair::from_seed_byte(99);
    let r_conflict = sign_roster(&root, 4, 2, &[(&dev_other, &key_other)]);
    let err = store.install_raw_with_outcome(&r_conflict).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustGenerationConflict);
    assert_eq!(store.revision().unwrap().get(), 4);

    // 8. Lower roster generation (gen=3 < 4) -> Err (not a no-op), rev stays 4.
    let r_old = sign_roster(&root, 3, 2, &[(&dev_a, &key_a)]);
    let err = store.install_raw_with_outcome(&r_old).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustGenerationConflict);
    assert_eq!(store.revision().unwrap().get(), 4);

    // 9. Bad signature -> Err, rev stays 4.
    let bad_roster = sign_roster(&key_other, 5, 2, &[(&dev_a, &key_a)]);
    assert!(store.install_raw_with_outcome(&bad_roster).is_err());
    assert_eq!(store.revision().unwrap().get(), 4);
}
