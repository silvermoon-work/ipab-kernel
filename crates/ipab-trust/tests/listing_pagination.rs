//! Matrix Group L (L-1 through L-6): Evidence Listing & Pagination.

mod common;

use common::{
    app_cid, device_id, expected_barrier_b64, sign_approve, sign_revoke, sign_roster, TestKeyPair,
};
use ipab_protocol::{
    parse_decision_jws, DecisionAction, ErrorCode, KeyId, TrustEvaluateRequest, TrustListRequest,
    UInt,
};
use ipab_trust::{TrustConfig, TrustStore, EMPTY_BARRIER_B64};
use tempfile::TempDir;

fn make_n_members(n: usize) -> Vec<(ipab_protocol::Id, TestKeyPair)> {
    (1..=n as u64)
        .map(|i| {
            let mut seed = [0u8; 32];
            seed[0..8].copy_from_slice(&i.to_le_bytes());
            seed[15] = 0x99;
            (device_id(i), TestKeyPair::from_seed(seed))
        })
        .collect()
}

#[test]
fn l1_exact_query_scope_cid_and_epoch_isolation() {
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

    let g1 = sign_approve(&dev_a, &root.key_id, 1, &cid1, None, 1, EMPTY_BARRIER_B64);
    let t1_a = sign_revoke(&dev_a, &root.key_id, 1, &cid1, Some(&id_a), 1);
    let g2 = sign_approve(&dev_b, &root.key_id, 1, &cid2, None, 1, EMPTY_BARRIER_B64);
    store.apply_raw(&g1).unwrap();
    store.apply_raw(&t1_a).unwrap();
    store.apply_raw(&g2).unwrap();

    // Global query for cid1 returns only g1.
    let ev_g1 = store
        .list(&TrustListRequest {
            app_cid: cid1.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(16),
        })
        .unwrap();
    assert_eq!(ev_g1.epoch.get(), 1);
    assert_eq!(ev_g1.records.len(), 1);
    assert_eq!(ev_g1.records[0].as_str(), g1);

    // Targeted query for (cid1, id_a) returns ONLY t1_a (never merges global g1).
    let ev_t1_a = store
        .list(&TrustListRequest {
            app_cid: cid1.clone(),
            device_id: Some(id_a.clone()),
            after: None,
            limit: UInt::new(16),
        })
        .unwrap();
    assert_eq!(ev_t1_a.records.len(), 1);
    assert_eq!(ev_t1_a.records[0].as_str(), t1_a);

    // Targeted query for (cid1, id_b) is empty.
    let ev_t1_b = store
        .list(&TrustListRequest {
            app_cid: cid1,
            device_id: Some(id_b),
            after: None,
            limit: UInt::new(16),
        })
        .unwrap();
    assert!(ev_t1_b.records.is_empty());
    assert_eq!(ev_t1_b.next, None);
}

#[test]
fn l2_l3_l4_issuer_ordering_bounds_continuation_and_complete_groups() {
    let root = TestKeyPair::from_seed_byte(10);
    let members = make_n_members(17);
    let member_refs: Vec<_> = members.iter().map(|(id, kp)| (id, kp)).collect();
    let cid = app_cid(10);

    let tmp = TempDir::new().unwrap();
    let store =
        TrustStore::open(TrustConfig::new(tmp.path().join("trust"), root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &member_refs))
        .unwrap();

    // Invalid limits 0 and 17 -> protocol.invalidRequest (400).
    for bad_lim in [0u32, 17u32] {
        let err = store
            .list(&TrustListRequest {
                app_cid: cid.clone(),
                device_id: None,
                after: None,
                limit: UInt::new(bad_lim),
            })
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolInvalidRequest);
        assert_eq!(err.http_status(), 400);
    }

    // Apply both revoke AND approve for all 17 issuers (plus superseded counter-1 records).
    for (_, kp) in &members {
        store
            .apply_raw(&sign_approve(
                kp,
                &root.key_id,
                1,
                &cid,
                None,
                1,
                EMPTY_BARRIER_B64,
            ))
            .unwrap();
        store
            .apply_raw(&sign_approve(
                kp,
                &root.key_id,
                1,
                &cid,
                None,
                2,
                EMPTY_BARRIER_B64,
            ))
            .unwrap();
        store
            .apply_raw(&sign_revoke(kp, &root.key_id, 1, &cid, None, 1))
            .unwrap();
    }

    // Expected issuer fingerprints in strict ASCII ascending order.
    let mut expected_issuers: Vec<KeyId> =
        members.iter().map(|(_, kp)| kp.key_id.clone()).collect();
    expected_issuers.sort_by(|a, b| a.as_str().cmp(b.as_str()));

    // Page 1 with limit=16 must return 16 issuers = 32 records (revoke before approve per issuer),
    // and `next` == 16th issuer.
    let req1 = TrustListRequest {
        app_cid: cid.clone(),
        device_id: None,
        after: None,
        limit: UInt::new(16),
    };
    let page1 = store.list(&req1).unwrap();
    page1.validate_for(&req1).unwrap();
    assert_eq!(page1.records.len(), 32);
    assert_eq!(page1.next.as_ref(), Some(&expected_issuers[15]));

    for (pair, expected_issuer) in page1
        .records
        .chunks_exact(2)
        .zip(expected_issuers.iter().take(16))
    {
        let rev = parse_decision_jws(&pair[0]).unwrap();
        let app = parse_decision_jws(&pair[1]).unwrap();
        assert_eq!(rev.header.kid, *expected_issuer);
        assert_eq!(app.header.kid, *expected_issuer);
        assert!(
            matches!(rev.payload.action, DecisionAction::Revoke { counter } if counter.get() == 1)
        );
        assert!(
            matches!(app.payload.action, DecisionAction::Approve { counter, .. } if counter.get() == 2)
        );
    }

    // Page 2 with `after = page1.next` returns the 17th issuer (2 records) and `next: None`.
    let req2 = TrustListRequest {
        app_cid: cid.clone(),
        device_id: None,
        after: page1.next.clone(),
        limit: UInt::new(16),
    };
    let page2 = store.list(&req2).unwrap();
    page2.validate_for(&req2).unwrap();
    assert_eq!(page2.records.len(), 2);
    assert_eq!(page2.next, None);
    assert_eq!(
        parse_decision_jws(&page2.records[0]).unwrap().header.kid,
        expected_issuers[16]
    );

    // Limit=1 pagination walks all 17 issuers without repeat or skip.
    let mut after = None;
    let mut walked = Vec::new();
    loop {
        let req = TrustListRequest {
            app_cid: cid.clone(),
            device_id: None,
            after: after.clone(),
            limit: UInt::new(1),
        };
        let p = store.list(&req).unwrap();
        p.validate_for(&req).unwrap();
        assert_eq!(p.records.len(), 2);
        walked.push(parse_decision_jws(&p.records[0]).unwrap().header.kid);
        after = p.next;
        if after.is_none() {
            break;
        }
    }
    assert_eq!(walked, expected_issuers);
}

#[test]
fn l5_snapshot_revision_signals_mutation_between_pages() {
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

    let p1 = store
        .list(&TrustListRequest {
            app_cid: cid.clone(),
            device_id: None,
            after: None,
            limit: UInt::new(1),
        })
        .unwrap();

    // Mutate between pages.
    store
        .apply_raw(&sign_approve(
            &dev_b,
            &root.key_id,
            1,
            &cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();

    let p2 = store
        .list(&TrustListRequest {
            app_cid: cid,
            device_id: None,
            after: p1.next,
            limit: UInt::new(1),
        })
        .unwrap();
    assert!(
        p2.revision > p1.revision,
        "mutation between pages must advance revision so client knows to restart"
    );
}

#[test]
fn l6_evidence_round_trip_reconstructs_identical_verdict_and_barrier() {
    let root = TestKeyPair::from_seed_byte(30);
    let dev_a = TestKeyPair::from_seed_byte(31);
    let dev_b = TestKeyPair::from_seed_byte(32);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(30);

    let tmp1 = TempDir::new().unwrap();
    let src = TrustStore::open(TrustConfig::new(tmp1.path().join("t1"), root.jwk.clone())).unwrap();
    let roster_jws = sign_roster(&root, 1, 1, &[(&id_a, &dev_a), (&id_b, &dev_b)]);
    src.install_raw(&roster_jws).unwrap();

    src.apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1))
        .unwrap();
    src.apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid, Some(&id_a), 1))
        .unwrap();
    let b_a = expected_barrier_b64(&[(&dev_b.key_id, 1)], &[(&dev_a.key_id, 1)]);
    src.apply_raw(&sign_approve(
        &dev_a,
        &root.key_id,
        1,
        &cid,
        Some(&id_a),
        2,
        &b_a,
    ))
    .unwrap();

    // Collect all pages from global and targeted scopes on src.
    let mut collected = Vec::new();
    for scope in [None, Some(id_a.clone()), Some(id_b.clone())] {
        let mut after = None;
        loop {
            let ev = src
                .list(&TrustListRequest {
                    app_cid: cid.clone(),
                    device_id: scope.clone(),
                    after: after.clone(),
                    limit: UInt::new(1),
                })
                .unwrap();
            collected.extend(ev.records);
            after = ev.next;
            if after.is_none() {
                break;
            }
        }
    }

    // Transfer roster + collected original signed records to an independently initialized replica.
    let tmp2 = TempDir::new().unwrap();
    let dst = TrustStore::open(TrustConfig::new(tmp2.path().join("t2"), root.jwk.clone())).unwrap();
    dst.install_raw(src.inspect().unwrap().roster.unwrap().as_str())
        .unwrap();
    for signed in &collected {
        dst.apply_raw(signed.as_str()).unwrap();
    }

    for id in [&id_a, &id_b] {
        let v_src = src
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id.clone(),
            })
            .unwrap();
        let v_dst = dst
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id.clone(),
            })
            .unwrap();
        assert_eq!(v_src, v_dst);
    }
}
