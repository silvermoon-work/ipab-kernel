//! ABI §9 Suite 2 — UnixFS v1, Bundle/TID Golden Vectors, CARv1 Interop, and HTTP Range.
//!
//! Pure black-box conformance tests cross-checked against `spec/golden-vectors/unixfs-v1.json`
//! and `spec/golden-vectors/bundle-tid.json` over real HTTP/1.1 UDS IPC.

mod common;

use std::fs;

use common::{
    get_raw, post_control, post_raw, verify_car_v1, workspace_root, DaemonProcess, SpawnOptions,
    WorkspaceTempDir,
};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, ContentListRequest, Target,
};
use ipab_protocol::{
    Availability, Change, Cid, Condition, ContentProbeRequest, ErrorCode, Inspection, Node, Page,
    Path as IpabPath, Presence, Receipt, UInt, HEADER_IPAB_NODE_CID, HEADER_IPAB_ROOT_CID,
    MEDIA_TYPE_CAR_V1,
};

const MANDATORY_JSON_TID: &str = "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am";
const MANDATORY_SCHEMA_TRUE_TID: &str =
    "bafyreicoahgtz7tqfow7gfmz2yxepbtt264o2dhsrrv2utbym6237oz5ia";

fn generate_pattern_bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

#[tokio::test]
async fn content_01_unixfs_golden_vectors_black_box() {
    let vec_path = workspace_root().join("spec/golden-vectors/unixfs-v1.json");
    let vec_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vec_path).expect("read unixfs-v1.json"))
            .expect("parse unixfs-v1.json");
    let vectors = vec_json["vectors"].as_array().expect("vectors array");

    let tmp = WorkspaceTempDir::new("s2-unixfs");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    // Test the normative file boundary vectors up to 262145 bytes (0, 1, 11, 262144, 262145).
    for v in vectors {
        let id = v["id"].as_str().unwrap();
        if v["input"]["kind"].as_str() != Some("file") {
            continue;
        }
        let byte_len = v["input"]["byteLength"].as_u64().unwrap() as usize;
        if byte_len > 300_000 {
            continue;
        }
        let expected_cid = v["expected"]["rootCid"].as_str().unwrap();
        let expected_blocks = v["expected"]["blockCount"].as_u64().unwrap() as usize;
        let expected_root_hex = v["expected"]["rootBlockHex"].as_str();

        let data = generate_pattern_bytes(byte_len);
        let receipt: Receipt =
            post_raw(sock, "/v2/content/file", "application/octet-stream", &data)
                .await
                .json();
        assert_eq!(
            receipt.cid.as_str(),
            expected_cid,
            "UnixFS golden CID mismatch for {id}"
        );

        let mount = format!("/{id}.bin");
        let _: ContentCommitResponse = post_control(
            sock,
            "/v2/content/commit",
            &ContentCommitRequest {
                root_id: "main".into(),
                expected_head: None,
                changes: vec![Change::Bind {
                    path: IpabPath::parse(&mount).unwrap(),
                    cid: receipt.cid.clone(),
                    expect: Condition::Absent,
                }],
            },
        )
        .await;

        // Export CARv1 and independently verify block count, digests, and exact root block bytes.
        let car_resp = get_raw(
            sock,
            &format!("/v2/content/car?rootId=main&path=%2F{id}.bin"),
            &[],
        )
        .await;
        assert_eq!(car_resp.status, 200);
        let (ordered_cids, blocks) = verify_car_v1(&car_resp.body);
        assert_eq!(
            ordered_cids.len(),
            expected_blocks,
            "CARv1 block count mismatch for {id}"
        );
        assert_eq!(
            ordered_cids[0], expected_cid,
            "CARv1 must export root block first for {id}"
        );
        if let Some(root_hex) = expected_root_hex {
            assert_eq!(
                hex::encode(&blocks[expected_cid]),
                root_hex,
                "root UnixFS block bytes mismatch for {id}"
            );
        }

        // If the golden vector defines a Range check, verify it black-box over HTTP!
        if let Some(range_hdr) = v["input"]["range"].as_str() {
            let range_resp = get_raw(
                sock,
                &format!("/v2/content/file?rootId=main&path=%2F{id}.bin"),
                &[("Range", range_hdr)],
            )
            .await;
            assert_eq!(range_resp.status, 206, "expected 206 for {id} {range_hdr}");
            assert_eq!(
                range_resp.header("content-range"),
                v["expected"]["range"]["contentRange"].as_str(),
                "Content-Range mismatch for {id}"
            );
            assert_eq!(
                hex::encode(&range_resp.body),
                v["expected"]["range"]["bytesHex"].as_str().unwrap(),
                "Range bytes mismatch for {id}"
            );
        }
    }
}

#[tokio::test]
async fn content_03_04_bundle_tid_golden_vectors_and_schema_distinction() {
    let vec_path = workspace_root().join("spec/golden-vectors/bundle-tid.json");
    let vec_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&vec_path).expect("read bundle-tid.json"))
            .expect("parse bundle-tid.json");
    let vectors = vec_json["vectors"].as_array().expect("vectors array");

    let tmp = WorkspaceTempDir::new("s2-bundle-tid");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    // Shared entry file for all type vectors.
    let entry_receipt: Receipt =
        post_raw(sock, "/v2/content/file", "application/octet-stream", b"{}")
            .await
            .json();
    let default_manifest = b"title: ' Demo '\nentry: index.json\ntype: type.yaml\n";
    let manifest_receipt: Receipt = post_raw(
        sock,
        "/v2/content/file",
        "application/octet-stream",
        default_manifest,
    )
    .await
    .json();

    let mut saw_mandatory_json_tid = false;
    let mut saw_schema_true_tid = false;

    for v in vectors {
        let id = v["id"].as_str().unwrap();
        let kind = v["input"]["kind"].as_str().unwrap();
        let valid = v["expected"]["valid"].as_bool().unwrap();
        let yaml = v["input"]["yaml"].as_str().unwrap();

        if kind == "type" && valid {
            let expected_tid = v["expected"]["tid"].as_str().unwrap();
            let type_receipt: Receipt = post_raw(
                sock,
                "/v2/content/file",
                "application/octet-stream",
                yaml.as_bytes(),
            )
            .await
            .json();

            let mount = format!("/types/{id}");
            let _: ContentCommitResponse = post_control(
                sock,
                "/v2/content/commit",
                &ContentCommitRequest {
                    root_id: "main".into(),
                    expected_head: None,
                    changes: vec![
                        Change::Bind {
                            path: IpabPath::parse(&format!("{mount}/.bundle.yaml")).unwrap(),
                            cid: manifest_receipt.cid.clone(),
                            expect: Condition::Any,
                        },
                        Change::Bind {
                            path: IpabPath::parse(&format!("{mount}/type.yaml")).unwrap(),
                            cid: type_receipt.cid,
                            expect: Condition::Any,
                        },
                        Change::Bind {
                            path: IpabPath::parse(&format!("{mount}/index.json")).unwrap(),
                            cid: entry_receipt.cid.clone(),
                            expect: Condition::Any,
                        },
                    ],
                },
            )
            .await;

            let insp: Inspection = post_control(
                sock,
                "/v2/content/inspect",
                &ContentInspectRequest {
                    target: Target::Root {
                        root_id: "main".into(),
                        path: IpabPath::parse(&mount).unwrap(),
                    },
                },
            )
            .await;

            match insp.node {
                Node::Bundle { tid, .. } => {
                    assert_eq!(tid.as_str(), expected_tid, "TID mismatch for vector {id}");
                    if expected_tid == MANDATORY_JSON_TID {
                        saw_mandatory_json_tid = true;
                    }
                    if expected_tid == MANDATORY_SCHEMA_TRUE_TID {
                        saw_schema_true_tid = true;
                    }
                }
                other => panic!("expected Node::Bundle for {id}, got {other:?}"),
            }
        } else if kind == "manifest" {
            let m_receipt: Receipt = post_raw(
                sock,
                "/v2/content/file",
                "application/octet-stream",
                yaml.as_bytes(),
            )
            .await
            .json();
            let t_receipt: Receipt = post_raw(
                sock,
                "/v2/content/file",
                "application/octet-stream",
                b"contentType: application/json\n",
            )
            .await
            .json();

            let mount = format!("/manifests/{id}");
            let normalized = &v["expected"]["normalized"];
            let entry = normalized["entry"].as_str().unwrap_or("index.json");
            let mut changes = vec![
                Change::Bind {
                    path: IpabPath::parse(&format!("{mount}/.bundle.yaml")).unwrap(),
                    cid: m_receipt.cid.clone(),
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse(&format!("{mount}/type.yaml")).unwrap(),
                    cid: t_receipt.cid,
                    expect: Condition::Any,
                },
                Change::Bind {
                    path: IpabPath::parse(&format!("{mount}/{entry}")).unwrap(),
                    cid: entry_receipt.cid.clone(),
                    expect: Condition::Any,
                },
            ];
            if let Some(preview) = normalized["preview"].as_str() {
                changes.push(Change::Bind {
                    path: IpabPath::parse(&format!("{mount}/{preview}")).unwrap(),
                    cid: entry_receipt.cid.clone(),
                    expect: Condition::Any,
                });
            }
            let _: ContentCommitResponse = post_control(
                sock,
                "/v2/content/commit",
                &ContentCommitRequest {
                    root_id: "main".into(),
                    expected_head: None,
                    changes,
                },
            )
            .await;

            let insp: Inspection = post_control(
                sock,
                "/v2/content/inspect",
                &ContentInspectRequest {
                    target: Target::Root {
                        root_id: "main".into(),
                        path: IpabPath::parse(&mount).unwrap(),
                    },
                },
            )
            .await;

            if valid {
                let expected_mcid = v["expected"]["manifestCid"].as_str().unwrap();
                match insp.node {
                    Node::Bundle {
                        manifest_cid,
                        manifest,
                        ..
                    } => {
                        assert_eq!(
                            manifest_cid.as_str(),
                            expected_mcid,
                            "manifestCid mismatch for {id}"
                        );
                        assert_eq!(
                            manifest.title,
                            v["expected"]["normalized"]["title"].as_str().unwrap()
                        );
                        assert_eq!(
                            manifest.description,
                            v["expected"]["normalized"]["description"].as_str().unwrap()
                        );
                        assert_eq!(
                            manifest.entry.as_str(),
                            v["expected"]["normalized"]["entry"].as_str().unwrap()
                        );
                        assert_eq!(
                            manifest.r#type.as_str(),
                            v["expected"]["normalized"]["type"].as_str().unwrap()
                        );
                        assert_eq!(
                            manifest.preview.as_ref().map(|p| p.as_str()),
                            v["expected"]["normalized"]["preview"].as_str()
                        );
                    }
                    other => panic!("expected valid Node::Bundle for {id}, got {other:?}"),
                }
            } else {
                // Invalid manifests must NEVER become executable Node::Bundle; they stay browsable Directory with invalid_manifest=true.
                match insp.node {
                    Node::Directory {
                        invalid_manifest, ..
                    } => {
                        assert!(
                            invalid_manifest,
                            "invalid manifest vector {id} must set invalidManifest=true"
                        );
                    }
                    other => panic!("expected invalid Directory for {id}, got {other:?}"),
                }
            }
        }
    }

    assert!(saw_mandatory_json_tid, "must verify mandatory json TID");
    assert!(saw_schema_true_tid, "must verify schema:true distinct TID");
}

#[tokio::test]
async fn content_05_06_07_car_roundtrip_probe_list_and_malformed_rejection() {
    let tmp = WorkspaceTempDir::new("s2-car");
    let daemon_a = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb-a"))).await;
    let daemon_b = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb-b"))).await;

    let file1: Receipt = post_raw(
        daemon_a.socket_path(),
        "/v2/content/file",
        "application/octet-stream",
        b"alpha-content",
    )
    .await
    .json();
    let file2: Receipt = post_raw(
        daemon_a.socket_path(),
        "/v2/content/file",
        "application/octet-stream",
        b"beta-content",
    )
    .await
    .json();

    let commit_a: ContentCommitResponse = post_control(
        daemon_a.socket_path(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/dir/a.txt").unwrap(),
                    cid: file1.cid.clone(),
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/dir/b.txt").unwrap(),
                    cid: file2.cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;

    // Directory pagination check via content.list
    let page1: Page = post_control(
        daemon_a.socket_path(),
        "/v2/content/list",
        &ContentListRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/dir").unwrap(),
            },
            after: None,
            limit: UInt::new(1),
        },
    )
    .await;
    assert_eq!(page1.entries.len(), 1);
    assert_eq!(page1.entries[0].name, "a.txt");
    assert!(page1.next.is_some());

    // Export entire HEAD tree as CARv1 from A.
    let car_resp = get_raw(
        daemon_a.socket_path(),
        "/v2/content/car?rootId=main&path=%2F",
        &[],
    )
    .await;
    assert_eq!(car_resp.status, 200);
    assert_eq!(car_resp.header("content-type"), Some(MEDIA_TYPE_CAR_V1));
    let (cids, _blocks) = verify_car_v1(&car_resp.body);
    assert_eq!(cids[0], commit_a.head_cid.as_str());

    // Probe on B before import -> Missing.
    let before_probe: Availability = post_control(
        daemon_b.socket_path(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![commit_a.head_cid.clone(), file1.cid.clone()],
        },
    )
    .await;
    assert_eq!(
        before_probe.states,
        vec![Presence::Missing, Presence::Missing]
    );

    // Import CARv1 into B; verify identical root CID and Complete probe.
    let import_resp = post_raw(
        daemon_b.socket_path(),
        "/v2/content/car",
        MEDIA_TYPE_CAR_V1,
        &car_resp.body,
    )
    .await;
    assert_eq!(import_resp.status, 200);
    let import_receipt: Receipt = import_resp.json();
    assert_eq!(import_receipt.cid, commit_a.head_cid);

    let after_probe: Availability = post_control(
        daemon_b.socket_path(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![commit_a.head_cid.clone(), file1.cid.clone()],
        },
    )
    .await;
    assert_eq!(
        after_probe.states,
        vec![Presence::Complete, Presence::Complete]
    );

    // Corrupted / truncated CARv1 must be rejected cleanly with 4xx.
    let truncated = &car_resp.body[..car_resp.body.len() / 2];
    let bad_car = post_raw(
        daemon_b.socket_path(),
        "/v2/content/car",
        MEDIA_TYPE_CAR_V1,
        truncated,
    )
    .await;
    assert!(
        bad_car.status == 400 || bad_car.status == 422,
        "truncated CAR must be rejected, got {}",
        bad_car.status
    );

    let updated: ContentCommitResponse = post_control(
        daemon_a.socket_path(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(commit_a.head_cid.clone()),
            changes: vec![Change::Remove {
                path: IpabPath::parse("/dir/b.txt").unwrap(),
                expect: Condition::Equal {
                    cid: file2.cid.clone(),
                },
            }],
        },
    )
    .await;
    assert_eq!(updated.previous_head, commit_a.head_cid);
    assert_ne!(updated.head_cid, commit_a.head_cid);
    let current: Page = post_control(
        daemon_a.socket_path(),
        "/v2/content/list",
        &ContentListRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse("/dir").unwrap(),
            },
            after: page1.next.clone(),
            limit: UInt::new(1),
        },
    )
    .await;
    assert!(current.entries.is_empty() && current.next.is_none());
    assert_ne!(current.cid, page1.cid);
    let page2: Page = post_control(
        daemon_a.socket_path(),
        "/v2/content/list",
        &ContentListRequest {
            target: Target::Cid {
                cid: page1.cid.clone(),
                path: IpabPath::parse("/").unwrap(),
            },
            after: page1.next,
            limit: UInt::new(1),
        },
    )
    .await;
    assert_eq!(page2.cid, page1.cid);
    assert_eq!(page2.entries.len(), 1);
    assert_eq!(page2.entries[0].name, "b.txt");
    assert_eq!(page2.entries[0].cid, file2.cid);
    assert!(page2.next.is_none());
}

#[tokio::test]
async fn content_08_09_http_range_206_416_400_and_cross_leaf_slices() {
    let tmp = WorkspaceTempDir::new("s2-range");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    // 300 KiB multi-leaf file (crosses 262144-byte UnixFS leaf boundary) + empty file.
    let data = generate_pattern_bytes(300 * 1024);
    let file_receipt: Receipt =
        post_raw(sock, "/v2/content/file", "application/octet-stream", &data)
            .await
            .json();
    let empty_receipt: Receipt =
        post_raw(sock, "/v2/content/file", "application/octet-stream", b"")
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
                    path: IpabPath::parse("/multi.bin").unwrap(),
                    cid: file_receipt.cid.clone(),
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/empty.bin").unwrap(),
                    cid: empty_receipt.cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;

    // 200 full download + headers
    let full = get_raw(sock, "/v2/content/file?rootId=main&path=%2Fmulti.bin", &[]).await;
    assert_eq!(full.status, 200);
    assert_eq!(full.body, data);
    assert_eq!(full.header("accept-ranges"), Some("bytes"));
    assert_eq!(
        full.header("etag"),
        Some(format!("\"{}\"", file_receipt.cid.as_str()).as_str())
    );
    assert_eq!(
        full.header(HEADER_IPAB_ROOT_CID),
        Some(commit.head_cid.as_str())
    );
    assert_eq!(
        full.header(HEADER_IPAB_NODE_CID),
        Some(file_receipt.cid.as_str())
    );

    // 206 cross-leaf closed range
    let cross = get_raw(
        sock,
        "/v2/content/file?rootId=main&path=%2Fmulti.bin",
        &[("Range", "bytes=262130-262160")],
    )
    .await;
    assert_eq!(cross.status, 206);
    assert_eq!(
        cross.header("content-range"),
        Some("bytes 262130-262160/307200")
    );
    assert_eq!(cross.body, &data[262130..=262160]);

    // 206 suffix range
    let suffix = get_raw(
        sock,
        "/v2/content/file?rootId=main&path=%2Fmulti.bin",
        &[("Range", "bytes=-32")],
    )
    .await;
    assert_eq!(suffix.status, 206);
    assert_eq!(
        suffix.header("content-range"),
        Some("bytes 307168-307199/307200")
    );
    assert_eq!(suffix.body, &data[data.len() - 32..]);

    // 206 clipped end range
    let clipped = get_raw(
        sock,
        "/v2/content/file?rootId=main&path=%2Fmulti.bin",
        &[("Range", "bytes=307190-999999")],
    )
    .await;
    assert_eq!(clipped.status, 206);
    assert_eq!(
        clipped.header("content-range"),
        Some("bytes 307190-307199/307200")
    );
    assert_eq!(clipped.body, &data[307190..]);

    // 416 unsatisfiable range (start beyond EOF, zero suffix, range on empty file)
    let r416_eof = get_raw(
        sock,
        "/v2/content/file?rootId=main&path=%2Fmulti.bin",
        &[("Range", "bytes=307200-307210")],
    )
    .await;
    assert_eq!(r416_eof.status, 416);
    assert_eq!(r416_eof.header("content-range"), Some("bytes */307200"));
    assert_eq!(
        r416_eof.failure().error.code,
        ErrorCode::ContentUnsatisfiedRange
    );

    let r416_empty = get_raw(
        sock,
        "/v2/content/file?rootId=main&path=%2Fempty.bin",
        &[("Range", "bytes=0-0")],
    )
    .await;
    assert_eq!(r416_empty.status, 416);
    assert_eq!(r416_empty.header("content-range"), Some("bytes */0"));

    // 400 invalid Range syntax (reversed, multipart, garbage)
    for bad in ["bytes=100-50", "bytes=0-1,2-3", "bytes=not-a-range"] {
        let r400 = get_raw(
            sock,
            "/v2/content/file?rootId=main&path=%2Fmulti.bin",
            &[("Range", bad)],
        )
        .await;
        assert_eq!(r400.status, 400, "expected 400 for Range: {bad}");
        assert_eq!(r400.failure().error.code, ErrorCode::ProtocolInvalidRange);
    }

    // Silence unused Cid import check on non-debug builds if any
    let _: Cid = commit.head_cid;
}
