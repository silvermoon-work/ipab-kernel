//! ABI §9 Suite 3 — Multi-Writer CAS, Deduplication Across HEAD Replacement,
//! Concurrent Uploads/Probes/Commits, and Real `SIGKILL` Crash Recovery.
//!
//! Pure black-box conformance tests spawning and `SIGKILL`-ing the real `ipab-kernel` binary.

mod common;

use common::{
    get_raw, post_control, post_raw, verify_car_v1, DaemonProcess, SpawnOptions, WorkspaceTempDir,
};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, KernelInfo, Target,
};
use ipab_protocol::{
    to_string_canonical, Availability, Change, Condition, ContentProbeRequest, Empty, ErrorCode,
    Inspection, Path as IpabPath, Presence, Receipt,
};

#[tokio::test]
async fn store_01_02_cas_expected_head_409_and_atomic_batch_rollback() {
    let tmp = WorkspaceTempDir::new("s3-cas");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path().to_path_buf();

    let info0: ipab_protocol::v2::RootSnapshot = post_control(
        &sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let r1: Receipt = post_raw(&sock, "/v2/content/file", "application/octet-stream", b"v1")
        .await
        .json();
    let r2: Receipt = post_raw(&sock, "/v2/content/file", "application/octet-stream", b"v2")
        .await
        .json();

    // Two concurrent writers race with the same expectedHead: exactly one must win, one must 409.
    let sock1 = sock.clone();
    let sock2 = sock.clone();
    let h0_a = info0.head_cid.clone();
    let h0_b = info0.head_cid.clone();
    let c1 = r1.cid.clone();
    let c2 = r2.cid.clone();

    let (resp1, resp2) = tokio::join!(
        async move {
            let body = to_string_canonical(&ContentCommitRequest {
                root_id: "main".into(),
                expected_head: Some(h0_a),
                changes: vec![Change::Bind {
                    path: IpabPath::parse("/race.txt").unwrap(),
                    cid: c1,
                    expect: Condition::Absent,
                }],
            })
            .unwrap();
            post_raw(
                &sock1,
                "/v2/content/commit",
                "application/json",
                body.as_bytes(),
            )
            .await
        },
        async move {
            let body = to_string_canonical(&ContentCommitRequest {
                root_id: "main".into(),
                expected_head: Some(h0_b),
                changes: vec![Change::Bind {
                    path: IpabPath::parse("/race.txt").unwrap(),
                    cid: c2,
                    expect: Condition::Absent,
                }],
            })
            .unwrap();
            post_raw(
                &sock2,
                "/v2/content/commit",
                "application/json",
                body.as_bytes(),
            )
            .await
        }
    );

    let statuses = [resp1.status, resp2.status];
    assert!(
        (statuses == [200, 409]) || (statuses == [409, 200]),
        "expected exactly one 200 and one 409, got {statuses:?}"
    );
    let loser = if resp1.status == 409 { resp1 } else { resp2 };
    assert_eq!(loser.failure().error.code, ErrorCode::ContentHeadConflict);

    // Late batch failure must leave HEAD completely unchanged (atomic rollback).
    let head_before: ipab_protocol::v2::RootSnapshot = post_control(
        &sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let bad_batch_body = to_string_canonical(&ContentCommitRequest {
        root_id: "main".into(),
        expected_head: Some(head_before.head_cid.clone()),
        changes: vec![
            Change::Bind {
                path: IpabPath::parse("/should-not-commit.txt").unwrap(),
                cid: r1.cid.clone(),
                expect: Condition::Absent,
            },
            // Fails because /race.txt already exists!
            Change::Bind {
                path: IpabPath::parse("/race.txt").unwrap(),
                cid: r2.cid.clone(),
                expect: Condition::Absent,
            },
        ],
    })
    .unwrap();
    let bad_batch = post_raw(
        &sock,
        "/v2/content/commit",
        "application/json",
        bad_batch_body.as_bytes(),
    )
    .await;
    assert_eq!(bad_batch.status, 409);
    assert_eq!(
        bad_batch.failure().error.code,
        ErrorCode::ContentPathConflict
    );

    let head_after: ipab_protocol::v2::RootSnapshot = post_control(
        &sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(
        head_before.head_cid, head_after.head_cid,
        "failed multi-change batch must not mutate HEAD"
    );
}

#[tokio::test]
async fn store_03_04_deduplication_across_head_replacement_and_concurrent_ops() {
    let tmp = WorkspaceTempDir::new("s3-dedup");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path().to_path_buf();

    let payload = vec![0x5Au8; 64 * 1024];
    let r: Receipt = post_raw(
        &sock,
        "/v2/content/file",
        "application/octet-stream",
        &payload,
    )
    .await
    .json();

    // Commit at /orig.bin, then remove /orig.bin (HEAD replacement).
    let _: ContentCommitResponse = post_control(
        &sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/orig.bin").unwrap(),
                cid: r.cid.clone(),
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    // Probe protects the subtree across HEAD replacement!
    let probe: Availability = post_control(
        &sock,
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![r.cid.clone()],
        },
    )
    .await;
    assert_eq!(probe.states, vec![Presence::Complete]);

    let _: ContentCommitResponse = post_control(
        &sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Remove {
                path: IpabPath::parse("/orig.bin").unwrap(),
                expect: Condition::Equal { cid: r.cid.clone() },
            }],
        },
    )
    .await;

    // Re-bind the same CID at /rebound.bin with ZERO file retransmission!
    let _: ContentCommitResponse = post_control(
        &sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/rebound.bin").unwrap(),
                cid: r.cid.clone(),
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let dl = get_raw(
        &sock,
        "/v2/content/file?rootId=main&path=%2Frebound.bin",
        &[],
    )
    .await;
    assert_eq!(dl.status, 200);
    assert_eq!(dl.body, payload);

    // Concurrent uploads + probes + independent-path commits with expectedHead: null.
    let mut handles = Vec::new();
    for i in 0..8usize {
        let s = sock.clone();
        handles.push(tokio::spawn(async move {
            let data = format!("concurrent-worker-payload-{i}").into_bytes();
            let rec: Receipt = post_raw(&s, "/v2/content/file", "application/octet-stream", &data)
                .await
                .json();
            let p: Availability = post_control(
                &s,
                "/v2/content/probe",
                &ContentProbeRequest {
                    cids: vec![rec.cid.clone()],
                },
            )
            .await;
            assert_eq!(p.states, vec![Presence::Complete]);
            let _: ContentCommitResponse = post_control(
                &s,
                "/v2/content/commit",
                &ContentCommitRequest {
                    root_id: "main".into(),
                    expected_head: None,
                    changes: vec![Change::Bind {
                        path: IpabPath::parse(&format!("/concurrent/f{i}.txt")).unwrap(),
                        cid: rec.cid,
                        expect: Condition::Absent,
                    }],
                },
            )
            .await;
        }));
    }
    for h in handles {
        h.await.expect("concurrent worker succeeded");
    }
}

#[tokio::test]
async fn store_07_08_09_real_sigkill_crash_recovery_preserves_head_and_blocks() {
    let tmp = WorkspaceTempDir::new("s3-sigkill");
    let state_dir = tmp.path().join("wb-crash");

    let daemon = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;
    let sock = daemon.socket_path();

    let payload_a = b"durable-before-sigkill-alpha";
    let payload_b = vec![0xABu8; 300 * 1024]; // multi-leaf UnixFS file

    let ra: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        payload_a,
    )
    .await
    .json();
    let rb: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        &payload_b,
    )
    .await
    .json();

    let commit: ContentCommitResponse = post_control(
        sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/docs/alpha.txt").unwrap(),
                    cid: ra.cid.clone(),
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/docs/large.bin").unwrap(),
                    cid: rb.cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;

    let info_before: KernelInfo = post_control(sock, "/v2/kernel/inspect", &Empty {}).await;
    let info_before_root: ipab_protocol::v2::RootSnapshot = post_control(
        sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_before_root.head_cid, commit.head_cid);

    // Abruptly terminate the real ipab-kernel OS process with SIGKILL!
    let kill_status = daemon.sigkill();
    assert!(
        !kill_status.success(),
        "SIGKILL should produce non-zero exit"
    );

    // Restart a brand-new ipab-kernel OS process on the same state_dir without any manual repair.
    let recovered = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;
    let rsock = recovered.socket_path();

    let info_after: KernelInfo = post_control(rsock, "/v2/kernel/inspect", &Empty {}).await;
    let info_after_root: ipab_protocol::v2::RootSnapshot = post_control(
        rsock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(
        info_after.device_id, info_before.device_id,
        "deviceId must survive SIGKILL"
    );
    assert_eq!(
        info_after_root.head_cid, info_before_root.head_cid,
        "committed HEAD must survive SIGKILL"
    );
    assert_ne!(
        info_after.cursor.boot(),
        info_before.cursor.boot(),
        "boot UUID must rotate after restart"
    );

    // Verify all committed blocks and full CAR closure are 100% intact.
    let dl_a = get_raw(
        rsock,
        "/v2/content/file?rootId=main&path=%2Fdocs%2Falpha.txt",
        &[],
    )
    .await;
    assert_eq!(dl_a.status, 200);
    assert_eq!(dl_a.body, payload_a);

    let dl_b = get_raw(
        rsock,
        "/v2/content/file?rootId=main&path=%2Fdocs%2Flarge.bin",
        &[],
    )
    .await;
    assert_eq!(dl_b.status, 200);
    assert_eq!(dl_b.body, payload_b);

    let car = get_raw(rsock, "/v2/content/car?rootId=main&path=%2F", &[]).await;
    assert_eq!(car.status, 200);
    let (ordered_cids, _blocks) = verify_car_v1(&car.body);
    assert_eq!(ordered_cids[0], info_after_root.head_cid.as_str());

    // Verify new commits work cleanly after crash recovery.
    let rc: Receipt = post_raw(
        rsock,
        "/v2/content/file",
        "application/octet-stream",
        b"post-recovery-commit",
    )
    .await
    .json();
    let _: ContentCommitResponse = post_control(
        rsock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(info_after_root.head_cid),
            changes: vec![Change::Bind {
                path: IpabPath::parse("/docs/post.txt").unwrap(),
                cid: rc.cid.clone(),
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let insp: Inspection = post_control(
        rsock,
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/docs/post.txt").unwrap(),
            },
        },
    )
    .await;
    assert_eq!(insp.cid, rc.cid);
}
