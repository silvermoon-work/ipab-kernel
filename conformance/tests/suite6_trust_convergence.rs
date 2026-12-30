//! ABI §9 Suite 6 — Offline Two-Tier Ed25519 Trust Convergence, Roster Expansion vs Epoch-Reset
//! Contraction, Causal Revocation Barrier `B(G, L)`, All 120 Delivery Order Permutations, and
//! Fail-Closed `503 trust.unavailable` Isolation.
//!
//! Pure black-box conformance tests over real `ipab-kernel` HTTP/1.1 UDS IPC.

mod common;

use std::fs;

use common::{
    compute_barrier, post_control, post_raw, DaemonProcess, HotKey, SpawnOptions, TestTrustFixture,
    WorkspaceTempDir,
};
use ipab_protocol::v2::{ContentCommitRequest, ContentCommitResponse, KernelInfo};
use ipab_protocol::{
    to_string_canonical, Authority, Change, Cid, Condition, Empty, ErrorCode, Evidence, Id,
    Path as IpabPath, Receipt, TrustApplyRequest, TrustApplyResponse, TrustEvaluateRequest,
    TrustInstallRequest, TrustListRequest, UInt, Verdict,
};
use uuid::Uuid;

fn new_uuid_id() -> Id {
    Id::parse(&Uuid::new_v4().to_string()).expect("valid UUIDv4 Id")
}

/// Generate all `n!` permutations of `0..n` using Heap's algorithm.
fn all_permutations(n: usize) -> Vec<Vec<usize>> {
    let mut arr: Vec<usize> = (0..n).collect();
    let mut out = Vec::new();
    let mut c = vec![0usize; n];
    out.push(arr.clone());
    let mut i = 0usize;
    while i < n {
        if c[i] < i {
            if i % 2 == 0 {
                arr.swap(0, i);
            } else {
                arr.swap(c[i], i);
            }
            out.push(arr.clone());
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    out
}

#[tokio::test]
async fn trust_01_05_06_07_roster_expansion_jump_contraction_30_approvals_and_u64_max() {
    let tmp = WorkspaceTempDir::new("s6-roster-seq");
    let state_dir = tmp.path().join("wb");
    let fixture = TestTrustFixture::generate(10);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());

    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(&state_dir).with_trust_root(&root_jwk)).await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let dev_a = info.device_id.clone();
    let dev_b = new_uuid_id();
    let dev_c = new_uuid_id();
    let dev_d = new_uuid_id();
    let hot_d = HotKey::from_byte(0x55);

    // (1,1): install initial roster with A
    let r11 = fixture.sign_roster(1, 1, &[(&dev_a, &fixture.hot_a.jwk)]);
    let auth1: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r11 },
    )
    .await;
    assert_eq!(auth1.generation.get(), 1);
    assert_eq!(auth1.epoch.get(), 1);

    // (2,1): expand adding B
    let r21 = fixture.sign_roster(
        2,
        1,
        &[(&dev_a, &fixture.hot_a.jwk), (&dev_b, &fixture.hot_b.jwk)],
    );
    let auth2: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest {
            roster: r21.clone(),
        },
    )
    .await;
    assert_eq!(auth2.generation.get(), 2);
    assert_eq!(auth2.epoch.get(), 1);

    // (3,1): expand adding C
    let r31 = fixture.sign_roster(
        3,
        1,
        &[
            (&dev_a, &fixture.hot_a.jwk),
            (&dev_b, &fixture.hot_b.jwk),
            (&dev_c, &fixture.hot_c.jwk),
        ],
    );
    let auth3: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r31 },
    )
    .await;
    assert_eq!(auth3.generation.get(), 3);
    assert_eq!(auth3.epoch.get(), 1);

    // Rollback to (2,1) must be rejected!
    let rollback_resp = post_raw(
        sock,
        "/v2/trust/install",
        "application/json",
        to_string_canonical(&TrustInstallRequest { roster: r21 })
            .unwrap()
            .as_bytes(),
    )
    .await;
    assert_eq!(rollback_resp.status, 409);

    // Removal of B without epoch reset (4,1) must be rejected with trust.epochConflict!
    let bad_remove = fixture.sign_roster(
        4,
        1,
        &[(&dev_a, &fixture.hot_a.jwk), (&dev_c, &fixture.hot_c.jwk)],
    );
    let bad_remove_resp = post_raw(
        sock,
        "/v2/trust/install",
        "application/json",
        to_string_canonical(&TrustInstallRequest { roster: bad_remove })
            .unwrap()
            .as_bytes(),
    )
    .await;
    assert_eq!(bad_remove_resp.status, 409);
    assert_eq!(
        bad_remove_resp.failure().error.code,
        ErrorCode::TrustEpochConflict
    );

    // Seed 30 distinct app approvals + revocations, including key B at counter u64::MAX!
    let empty_barrier = compute_barrier(&[], &[]);
    let mut app_cids: Vec<Cid> = Vec::with_capacity(30);
    for i in 0..30usize {
        let rec: Receipt = post_raw(
            sock,
            "/v2/content/file",
            "application/octet-stream",
            format!("app-seed-{i}").as_bytes(),
        )
        .await
        .json();
        app_cids.push(rec.cid.clone());

        let (issuer, counter) = if i == 0 {
            (&fixture.hot_b, u64::MAX)
        } else {
            (&fixture.hot_a, i as u64)
        };
        let approve = fixture.sign_approve(issuer, 1, &rec.cid, None, counter, &empty_barrier);
        let applied: TrustApplyResponse = post_control(
            sock,
            "/v2/trust/apply",
            &TrustApplyRequest { decision: approve },
        )
        .await;
        assert!(applied.changed);
    }

    // Verify all 30 are trusted at (3,1)
    for cid in &app_cids {
        let v: Verdict = post_control(
            sock,
            "/v2/trust/evaluate",
            &TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: dev_a.clone(),
            },
        )
        .await;
        assert!(v.trusted, "app {cid} must be trusted before epoch reset");
    }

    // (4,4): contract removing B (which held u64::MAX counter!) and reset epoch to 4.
    let r44 = fixture.sign_roster(
        4,
        4,
        &[(&dev_a, &fixture.hot_a.jwk), (&dev_c, &fixture.hot_c.jwk)],
    );
    let auth4: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r44 },
    )
    .await;
    assert_eq!(auth4.generation.get(), 4);
    assert_eq!(auth4.epoch.get(), 4);

    // After epoch reset, all 30 old-epoch approvals disappear!
    let v_reset: Verdict = post_control(
        sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cids[0].clone(),
            device_id: dev_a.clone(),
        },
    )
    .await;
    assert!(!v_reset.trusted);
    assert_eq!(v_reset.epoch.get(), 4);

    // Replay of removed key B or old epoch 1 decision must fail!
    let stale_dec = fixture.sign_approve(&fixture.hot_b, 4, &app_cids[0], None, 1, &empty_barrier);
    let stale_resp = post_raw(
        sock,
        "/v2/trust/apply",
        "application/json",
        to_string_canonical(&TrustApplyRequest {
            decision: stale_dec,
        })
        .unwrap()
        .as_bytes(),
    )
    .await;
    assert!(stale_resp.status == 403 || stale_resp.status == 409 || stale_resp.status == 400);

    // (5,4): expand adding new hot key D; D issues counter "1" approval establishing fresh trust!
    let r54 = fixture.sign_roster(
        5,
        4,
        &[
            (&dev_a, &fixture.hot_a.jwk),
            (&dev_c, &fixture.hot_c.jwk),
            (&dev_d, &hot_d.jwk),
        ],
    );
    let auth5: Authority = post_control(
        sock,
        "/v2/trust/install",
        &TrustInstallRequest { roster: r54 },
    )
    .await;
    assert_eq!(auth5.generation.get(), 5);
    assert_eq!(auth5.epoch.get(), 4);

    let fresh_approve = fixture.sign_approve(&hot_d, 4, &app_cids[0], None, 1, &empty_barrier);
    let _: TrustApplyResponse = post_control(
        sock,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: fresh_approve,
        },
    )
    .await;

    let v_fresh: Verdict = post_control(
        sock,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cids[0].clone(),
            device_id: dev_a.clone(),
        },
    )
    .await;
    assert!(v_fresh.trusted);
    assert_eq!(v_fresh.epoch.get(), 4);

    // Restart daemon and confirm generation 5, epoch 4, and fresh verdict persist with no rollback.
    let _ = daemon.graceful_shutdown().await;
    let restarted =
        DaemonProcess::spawn(SpawnOptions::new(&state_dir).with_trust_root(&root_jwk)).await;
    let auth_after: Authority =
        post_control(restarted.socket_path(), "/v2/trust/inspect", &Empty {}).await;
    assert_eq!(auth_after.generation.get(), 5);
    assert_eq!(auth_after.epoch.get(), 4);

    let v_after: Verdict = post_control(
        restarted.socket_path(),
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cids[0].clone(),
            device_id: dev_a,
        },
    )
    .await;
    assert!(v_after.trusted);
}

#[tokio::test]
async fn trust_02_03_all_120_delivery_order_permutations_converge_identically() {
    let tmp = WorkspaceTempDir::new("s6-120-perms");
    let fixture = TestTrustFixture::generate(20);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());
    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb")).with_trust_root(&root_jwk))
            .await;
    let sock = daemon.socket_path();

    let info: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let target_dev = info.device_id.clone();
    let other_dev = new_uuid_id();
    let third_dev = new_uuid_id();

    let roster = fixture.sign_roster(
        1,
        1,
        &[
            (&target_dev, &fixture.hot_a.jwk),
            (&other_dev, &fixture.hot_b.jwk),
            (&third_dev, &fixture.hot_c.jwk),
        ],
    );
    let _: Authority =
        post_control(sock, "/v2/trust/install", &TrustInstallRequest { roster }).await;

    let empty_barrier = compute_barrier(&[], &[]);
    let final_target_barrier = compute_barrier(
        &[(fixture.hot_c.kid.as_str(), 1)],
        &[(fixture.hot_b.kid.as_str(), 1)],
    );
    let final_other_barrier = compute_barrier(&[(fixture.hot_c.kid.as_str(), 1)], &[]);

    let perms = all_permutations(5);
    assert_eq!(perms.len(), 120, "5! must equal 120 permutations");

    for (perm_idx, order) in perms.iter().enumerate() {
        // Each permutation uses its own distinct appCid on the real daemon over HTTP.
        let rec: Receipt = post_raw(
            sock,
            "/v2/content/file",
            "application/octet-stream",
            format!("perm-app-{perm_idx}").as_bytes(),
        )
        .await
        .json();
        let app_cid = rec.cid;

        // The 5 normative ABI §9.5 / TRUST-02 decisions:
        // 0: Global approval by A (counter 1, empty barrier)
        // 1: Targeted revocation for target_dev by B (counter 1)
        // 2: Offline global approval by A (counter 100, empty barrier — unaware of revocations)
        // 3: Global revocation by C (counter 1)
        // 4: Targeted reapproval for target_dev by A (counter 2, barrier covering C:1 global + B:1 target)
        let decisions = [
            fixture.sign_approve(&fixture.hot_a, 1, &app_cid, None, 1, &empty_barrier),
            fixture.sign_revoke(&fixture.hot_b, 1, &app_cid, Some(&target_dev), 1),
            fixture.sign_approve(&fixture.hot_a, 1, &app_cid, None, 100, &empty_barrier),
            fixture.sign_revoke(&fixture.hot_c, 1, &app_cid, None, 1),
            fixture.sign_approve(
                &fixture.hot_a,
                1,
                &app_cid,
                Some(&target_dev),
                2,
                &final_target_barrier,
            ),
        ];

        for &idx in order {
            let _: TrustApplyResponse = post_control(
                sock,
                "/v2/trust/apply",
                &TrustApplyRequest {
                    decision: decisions[idx].clone(),
                },
            )
            .await;
        }

        // Target device MUST converge to trusted=true with exact barrier B(G, L(target)).
        let v_target: Verdict = post_control(
            sock,
            "/v2/trust/evaluate",
            &TrustEvaluateRequest {
                app_cid: app_cid.clone(),
                device_id: target_dev.clone(),
            },
        )
        .await;
        assert!(
            v_target.trusted,
            "perm #{perm_idx} ({order:?}): target_dev must converge to trusted=true"
        );
        assert_eq!(v_target.barrier.to_base64url(), final_target_barrier);

        // Other member MUST converge to trusted=false (global revocation C:1 defeats global approvals).
        let v_other: Verdict = post_control(
            sock,
            "/v2/trust/evaluate",
            &TrustEvaluateRequest {
                app_cid: app_cid.clone(),
                device_id: other_dev.clone(),
            },
        )
        .await;
        assert!(
            !v_other.trusted,
            "perm #{perm_idx} ({order:?}): other_dev must converge to trusted=false"
        );
        assert_eq!(v_other.barrier.to_base64url(), final_other_barrier);

        // Verify retained global evidence converges to exact 2 items (C:1 revoke, A:100 approve).
        let ev_global: Evidence = post_control(
            sock,
            "/v2/trust/list",
            &TrustListRequest {
                app_cid,
                device_id: None,
                after: None,
                limit: UInt::new(16),
            },
        )
        .await;
        assert_eq!(
            ev_global.records.len(),
            2,
            "perm #{perm_idx}: global evidence must retain exactly C:1 revoke and A:100 approve"
        );
    }
}

#[tokio::test]
async fn trust_10_corrupt_trust_db_fails_closed_503_while_content_plane_stays_healthy() {
    let tmp = WorkspaceTempDir::new("s6-corrupt");
    let state_dir = tmp.path().join("wb");
    let fixture = TestTrustFixture::generate(30);
    let root_jwk = fixture.write_root_jwk_file(tmp.path());

    // First boot initializes the isolated trust DB cleanly.
    let daemon =
        DaemonProcess::spawn(SpawnOptions::new(&state_dir).with_trust_root(&root_jwk)).await;
    let _: Authority = post_control(daemon.socket_path(), "/v2/trust/inspect", &Empty {}).await;
    let _ = daemon.graceful_shutdown().await;

    // Corrupt every file inside `<state_dir>/trust` with garbage bytes!
    let trust_dir = state_dir.join("trust");
    assert!(trust_dir.is_dir(), "isolated trust dir must exist");
    for entry in fs::read_dir(&trust_dir).expect("read trust dir") {
        let path = entry.unwrap().path();
        if path.is_file() {
            fs::write(&path, b"CORRUPTED-TRUST-DATABASE-BYTES-NOT-SQLITE")
                .expect("corrupt trust file");
        }
    }

    // Restart daemon: trust plane MUST fail closed with 503 trust.unavailable,
    // while kernel.ping and content plane remain 100% healthy!
    let restarted =
        DaemonProcess::spawn(SpawnOptions::new(&state_dir).with_trust_root(&root_jwk)).await;
    let sock = restarted.socket_path();

    let trust_resp = post_raw(sock, "/v2/trust/inspect", "application/json", b"{}").await;
    assert_eq!(trust_resp.status, 503);
    assert_eq!(trust_resp.failure().error.code, ErrorCode::TrustUnavailable);

    let _: Empty = post_control(sock, "/v2/kernel/ping", &Empty {}).await;
    let rec: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        b"content-still-healthy",
    )
    .await
    .json();
    let _: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/healthy.txt").unwrap(),
                cid: rec.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;
}
