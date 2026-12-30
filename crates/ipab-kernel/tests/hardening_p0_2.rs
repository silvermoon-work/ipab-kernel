//! Hardening Round 4 (P0-2): Multi-path `content.commit` overlapping real concurrent
//! GC sweep / write-barrier reference registration + real OS `SIGKILL` crash & restart,
//! plus the receipt CID-text non-retention ABI boundary and competing CAS conflict control.

#![cfg(unix)]

mod common;

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipab_kernel::{
    canonicalize_state_dir, derive_endpoint, Endpoint, KernelConfig, KernelDaemon, StoreClockHook,
};
use ipab_protocol::v2::{ContentCommitRequest, ContentCommitResponse};
use ipab_protocol::{
    to_string_canonical, Availability, Change, Cid, Condition, ContentProbeRequest, Detail,
    ErrorCode, Path as IpabPath, Presence, Receipt,
};
use ipab_store::gc::{Clock, GcHooks, ManualClock};
use ipab_store::unixfs::CHUNK_SIZE;
use ipab_store::{ContentStore, StoreConfig};

const BASE_UTC_MILLIS: i64 = 1_797_638_400_000;

struct ChildGuard {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
}

impl ChildGuard {
    fn new(child: Child, stdin: ChildStdin) -> Self {
        Self {
            child: Some(child),
            stdin: Some(stdin),
        }
    }

    fn send_cmd(&mut self, cmd: &str) {
        let stdin = self.stdin.as_mut().expect("child stdin open");
        writeln!(stdin, "{cmd}").expect("write command to child stdin");
        stdin.flush().expect("flush child stdin");
    }

    fn kill_and_wait(&mut self) -> std::process::ExitStatus {
        let _ = self.stdin.take();
        let mut child = self.child.take().expect("child already reaped");
        child.kill().expect("send SIGKILL to child daemon");
        child.wait().expect("wait for SIGKILLed child daemon")
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.stdin.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn pattern_bytes(seed: u8, len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| ((i.wrapping_mul(17).wrapping_add(seed as usize)) % 251) as u8)
        .collect()
}

fn spawn_p0_2_child(state_dir: &std::path::Path) -> (ChildGuard, BufReader<ChildStdout>) {
    let exe = std::env::current_exe().expect("current test executable");
    let mut child = Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "p0_2_child_daemon_runner",
            "--nocapture",
        ])
        .env("IPAB_P0_2_STATE_DIR", state_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn p0_2 child daemon runner");

    let stdin = child.stdin.take().expect("child stdin pipe");
    let stdout = child.stdout.take().expect("child stdout pipe");
    (ChildGuard::new(child, stdin), BufReader::new(stdout))
}

async fn read_child_marker(
    reader: BufReader<ChildStdout>,
    prefix: &'static str,
) -> (BufReader<ChildStdout>, String) {
    tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read child stdout line");
                assert!(
                    n > 0,
                    "child daemon exited before emitting marker `{prefix}`"
                );
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    return (reader, rest.trim().to_string());
                }
            }
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for child marker `{prefix}`"))
    .expect("join child stdout reader")
}

async fn upload_file_http(endpoint: &Endpoint, bytes: &[u8]) -> Receipt {
    let resp = common::post_raw(
        endpoint,
        "/v2/content/file",
        "application/octet-stream",
        bytes,
    )
    .await;
    assert_eq!(
        resp.status,
        200,
        "upload_file failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    resp.json()
}

async fn download_file_http(endpoint: &Endpoint, encoded_path: &str) -> Vec<u8> {
    let url = format!("/v2/content/file?rootId=main&path={encoded_path}");
    let resp = common::get_raw(endpoint, &url, &[]).await;
    assert_eq!(
        resp.status,
        200,
        "download_file `{encoded_path}` failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    resp.body
}

async fn commit_raw_http(
    endpoint: &Endpoint,
    req: &ContentCommitRequest,
) -> common::RawHttpResponse {
    let body = to_string_canonical(req).expect("canonicalize ContentCommitRequest");
    common::post_raw(
        endpoint,
        "/v2/content/commit",
        "application/json",
        body.as_bytes(),
    )
    .await
}

/// Export `/` as a CARv1 stream over HTTP and import it into a brand-new isolated
/// `ContentStore`, asserting every expected path reads back byte-for-byte with zero
/// missing blocks (`content.incomplete` / `content.notFound` never occur).
async fn verify_full_car_export_closure(
    endpoint: &Endpoint,
    expected_head: &Cid,
    expected_files: &[(&str, &[u8])],
) {
    let car_resp = common::get_raw(endpoint, "/v2/content/car?rootId=main&path=%2F", &[]).await;
    assert_eq!(
        car_resp.status,
        200,
        "CAR export of `/` failed: {}",
        String::from_utf8_lossy(&car_resp.body)
    );
    assert!(
        !car_resp.body.is_empty(),
        "CAR export of `/` must not be empty"
    );

    let verify_tmp = tempfile::tempdir().expect("tempdir for CAR import verification");
    let fresh_store = ContentStore::open(StoreConfig::new(verify_tmp.path().join("content")))
        .expect("open fresh ContentStore for CAR verification");
    let imported = fresh_store
        .upload_car(car_resp.body.as_slice())
        .expect("CAR export must import cleanly with zero missing blocks");
    assert_eq!(
        &imported.cid, expected_head,
        "imported CAR root CID must equal published HEAD"
    );

    for (path, expected_bytes) in expected_files {
        let target = ipab_protocol::Target {
            root: Some(imported.cid.clone()),
            path: IpabPath::parse(path).expect("valid path"),
        };
        let dl = fresh_store
            .download_file(&target, None)
            .unwrap_or_else(|e| panic!("CAR readback failed for `{path}`: {e}"));
        assert_eq!(
            dl.data.as_slice(),
            *expected_bytes,
            "CAR readback byte mismatch for `{path}`"
        );
    }
}

/// Scenario 1 — Multi-Path Content + Receipt CAS Overlapping Concurrent GC Sweep
/// + Real OS `SIGKILL` Crash & Restart.
#[tokio::test]
async fn p0_2_scenario_1_multipath_cas_overlapping_concurrent_gc_and_sigkill_restart() {
    use std::os::unix::process::ExitStatusExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-p0-2-scenario-1");

    let (mut child, stdout) = spawn_p0_2_child(&state_dir);
    let (stdout, ready_payload) = read_child_marker(stdout, "P0_2_READY ").await;
    let mut parts = ready_payload.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize child state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive child endpoint");

    // 1. Seed initial HEAD with multi-chunk `/work/a.bin` + `/receipt.json` (v1).
    let info0: ipab_protocol::v2::RootSnapshot = common::post_control(
        &old_endpoint,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let head0 = info0.head_cid;

    let work_a_bytes = pattern_bytes(11, 3 * CHUNK_SIZE + 137);
    let receipt_v1_bytes = br#"{"step":1,"files":["/work/a.bin"]}"#.to_vec();

    let a_receipt = upload_file_http(&old_endpoint, &work_a_bytes).await;
    let r1_receipt = upload_file_http(&old_endpoint, &receipt_v1_bytes).await;

    let c1: ContentCommitResponse = common::post_control(
        &old_endpoint,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(head0.clone()),
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/work/a.bin").unwrap(),
                    cid: a_receipt.cid.clone(),
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/receipt.json").unwrap(),
                    cid: r1_receipt.cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;
    assert_eq!(c1.previous_head, head0);
    let head1 = c1.head_cid;
    assert_ne!(head1, head0);

    // 2. Upload unreachable victim blocks (for real multi-batch GC sweeping) AND upload a
    //    multi-chunk closure `keep_bytes` that will expire past staging TTL BEFORE GC starts,
    //    so its survival when bound during GC strictly exercises write-barrier registration.
    let victim1 = upload_file_http(&old_endpoint, b"gc-victim-block-1")
        .await
        .cid;
    let victim2 = upload_file_http(&old_endpoint, b"gc-victim-block-2")
        .await
        .cid;
    let victim3 = upload_file_http(&old_endpoint, b"gc-victim-block-3")
        .await
        .cid;
    let victim_paths = [&victim1, &victim2, &victim3].map(|cid| {
        let text = cid.as_str();
        let shard = state_dir
            .join("content/blocks")
            .join(&text[text.len() - 2..]);
        let mut files = std::fs::read_dir(shard)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .split_once('_')
                    .is_some_and(|(prefix, _)| prefix == text)
            });
        let path = files.next().expect("victim version file exists before GC");
        assert!(path.is_file() && files.next().is_none());
        path
    });
    let keep_bytes = pattern_bytes(29, 2 * CHUNK_SIZE + 73);
    let keep_cid = upload_file_http(&old_endpoint, &keep_bytes).await.cid;

    // The short configured TTL cannot override the one-hour upload minimum.
    child.send_cmd("ADVANCE 3600");
    let (stdout, advanced) = read_child_marker(stdout, "P0_2_ADVANCED ").await;
    assert_eq!(advanced, "3600");

    // 3. Start a real concurrent GC sweep cycle. It completes the initial mark phase against
    //    earlier HEAD `head1` and pauses deterministically at `on_before_sweep_batch` (batch 0,
    //    `gc_active == true`) right before sweeping begins.
    child.send_cmd(&format!("START_GC {victim1} {victim2} {victim3}"));
    let (stdout, initial) = read_child_marker(stdout, "P0_2_INITIAL_MARK ").await;
    let (generation, initial): (u64, HashSet<String>) = serde_json::from_str(&initial).unwrap();
    assert!(initial.contains(head1.as_str()));
    let keep_graph = ipab_store::unixfs::file::encode_file_bytes(&keep_bytes).unwrap();
    assert_eq!(keep_graph.root_cid, keep_cid);
    assert!(keep_graph.blocks.len() > 1);
    for cid in keep_graph.blocks.keys() {
        assert!(!initial.contains(cid.as_str()), "already protected: {cid}");
    }
    let (stdout, batch_gen) = read_child_marker(stdout, "P0_2_GC_BEFORE_SWEEP_BATCH ").await;
    assert_eq!(batch_gen.parse::<u64>().unwrap(), generation);
    assert!(
        batch_gen.parse::<u64>().unwrap() >= 1,
        "GC generation must advance"
    );

    // 4. WHILE the GC sweep cycle is actively running:
    //    Upload multi-chunk `/work/b.bin` and updated `/receipt.json`, then atomically commit
    //    `/work/b.bin` + `/receipt.json` + `/closures/keep` (`expectedHead = head1`).
    let work_b_bytes = pattern_bytes(47, 3 * CHUNK_SIZE + 251);
    let b_receipt = upload_file_http(&old_endpoint, &work_b_bytes).await;
    let receipt_v2_bytes = format!(
        r#"{{"step":2,"workA":"{}","workB":"{}","closureKeep":"{}"}}"#,
        a_receipt.cid, b_receipt.cid, keep_cid
    )
    .into_bytes();
    let r2_receipt = upload_file_http(&old_endpoint, &receipt_v2_bytes).await;

    let c2: ContentCommitResponse = common::post_control(
        &old_endpoint,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(head1.clone()),
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/work/b.bin").unwrap(),
                    cid: b_receipt.cid.clone(),
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/receipt.json").unwrap(),
                    cid: r2_receipt.cid.clone(),
                    expect: Condition::Equal {
                        cid: r1_receipt.cid.clone(),
                    },
                },
                Change::Bind {
                    path: IpabPath::parse("/closures/keep").unwrap(),
                    cid: keep_cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;
    assert_eq!(c2.previous_head, head1);
    let head2 = c2.head_cid;
    assert_ne!(head2, head1);

    // 5. Resume GC so it drains the write barrier and commits the complete sweep plan
    //    (logically deleting all unreachable victims), pausing right at
    //    `on_after_logical_delete`.
    child.send_cmd("RESUME_GC_TO_LOGICAL_DELETE");
    let (stdout, drain) = read_child_marker(stdout, "P0_2_BARRIER_DRAINED ").await;
    let (drain_gen, roots, marked): (u64, Vec<Cid>, HashSet<String>) =
        serde_json::from_str(&drain).unwrap();
    assert_eq!(drain_gen, generation);
    assert!(roots.contains(&head2) && roots.contains(&keep_cid));
    // The candidate pin also queues head2; require the publication pair separately.
    assert!(roots.ends_with(&[head2.clone(), head1.clone()]));
    assert!(marked.contains(head2.as_str()));
    for cid in keep_graph.blocks.keys() {
        assert!(marked.contains(cid.as_str()), "barrier missed: {cid}");
    }
    let (_stdout, deleted) = read_child_marker(stdout, "P0_2_GC_AFTER_LOGICAL_DELETE ").await;
    assert_eq!(deleted.parse::<u64>().unwrap(), generation);

    // 6. Real forced termination (`SIGKILL`) immediately after commit + mid-GC-sweep.
    let status = child.kill_and_wait();
    assert_eq!(
        status.signal(),
        Some(libc::SIGKILL),
        "child daemon must terminate via SIGKILL"
    );
    assert!(victim_paths.iter().all(|path| path.is_file()));

    // 7. Reopen the identical `--state-dir` with a fresh daemon instance.
    let restart_clock = Arc::new(ManualClock::new(BASE_UTC_MILLIS + 3_600_000));
    let mut restart_cfg = KernelConfig::new(&state_dir);
    restart_cfg.store_clock = Some(StoreClockHook(Arc::clone(&restart_clock) as Arc<dyn Clock>));
    restart_cfg.store_staging_ttl = Some(Duration::from_secs(60));
    restart_cfg.store_old_head_grace = Some(Duration::from_secs(30));
    let restarted = KernelDaemon::start(restart_cfg)
        .await
        .expect("restart daemon on crashed state_dir");
    assert_ne!(
        restarted.boot_id(),
        old_boot_id,
        "restarted daemon must have a fresh boot ID"
    );

    // 8. Verify HEAD equals committed multi-path root `head2`.
    let info_restarted: ipab_protocol::v2::RootSnapshot = common::post_control(
        restarted.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(
        info_restarted.head_cid, head2,
        "published multi-path HEAD must survive concurrent GC + SIGKILL"
    );

    // 9. Verify full file readback of all 4 paths with exact byte integrity.
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Fwork%2Fa.bin").await,
        work_a_bytes
    );
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Fwork%2Fb.bin").await,
        work_b_bytes
    );
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Freceipt.json").await,
        receipt_v2_bytes
    );
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Fclosures%2Fkeep").await,
        keep_bytes
    );

    // 10. Verify full CAR export of `/` succeeds with zero missing blocks.
    verify_full_car_export_closure(
        restarted.endpoint(),
        &head2,
        &[
            ("/work/a.bin", &work_a_bytes),
            ("/work/b.bin", &work_b_bytes),
            ("/receipt.json", &receipt_v2_bytes),
            ("/closures/keep", &keep_bytes),
        ],
    )
    .await;

    // 11. Startup must physically replay the entire committed plan, not just
    // one former sweep batch. A subsequent GC must not count these files again.
    for path in victim_paths {
        assert_eq!(
            path.metadata().unwrap_err().kind(),
            std::io::ErrorKind::NotFound
        );
    }
    restart_clock.advance(Duration::from_secs(120));
    let post_gc = restarted
        .content_store()
        .run_gc()
        .expect("post-restart GC succeeds");
    assert_eq!((post_gc.swept_blocks, post_gc.reclaimed_bytes), (0, 0));
    let probe: Availability = common::post_control(
        restarted.endpoint(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![
                victim1,
                victim2,
                victim3,
                head2.clone(),
                a_receipt.cid,
                b_receipt.cid,
                r2_receipt.cid,
                keep_cid,
            ],
        },
    )
    .await;
    assert_eq!(
        probe.states,
        vec![
            Presence::Missing,
            Presence::Missing,
            Presence::Missing,
            Presence::Complete,
            Presence::Complete,
            Presence::Complete,
            Presence::Complete,
            Presence::Complete,
        ]
    );

    restarted
        .shutdown()
        .await
        .expect("shutdown restarted daemon");
}

/// Scenario 2 — Receipt CID-Text Non-Retention Boundary:
/// Plain CID text inside `/receipt.json` is strictly NOT a DAG retention link.
#[tokio::test]
async fn p0_2_scenario_2_receipt_cid_text_is_not_a_dag_retention_link() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-p0-2-scenario-2");
    let clock = Arc::new(ManualClock::new(BASE_UTC_MILLIS));

    let mut cfg = KernelConfig::new(&state_dir);
    cfg.store_clock = Some(StoreClockHook(Arc::clone(&clock) as Arc<dyn Clock>));
    cfg.store_staging_ttl = Some(Duration::from_secs(60));
    cfg.store_old_head_grace = Some(Duration::from_secs(30));

    let running = KernelDaemon::start(cfg).await.expect("start daemon");

    // 1. Upload unlinked block `X` (never linked into the HEAD DAG).
    let unlinked_x_bytes = b"unlinked-artifact-X-not-in-dag".to_vec();
    let x_cid = upload_file_http(running.endpoint(), &unlinked_x_bytes)
        .await
        .cid;

    // Confirm `X` is initially staged and Complete.
    let probe_before: Availability = common::post_control(
        running.endpoint(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![x_cid.clone()],
        },
    )
    .await;
    assert_eq!(probe_before.states, vec![Presence::Complete]);

    // 2. Upload DAG-reachable `/work/live.bin` and `/receipt.json` whose UTF-8 body
    //    records `X`'s CID string ONLY as plain JSON text (NOT a DAG-PB link).
    let live_bytes = pattern_bytes(73, 2 * CHUNK_SIZE + 99);
    let live_cid = upload_file_http(running.endpoint(), &live_bytes).await.cid;

    let receipt_bytes = format!(
        r#"{{"unlinkedCidText":"{}","liveCidText":"{}","note":"plain UTF-8 CID text is not a DAG link"}}"#,
        x_cid, live_cid
    )
    .into_bytes();
    let receipt_cid = upload_file_http(running.endpoint(), &receipt_bytes)
        .await
        .cid;

    let info0: ipab_protocol::v2::RootSnapshot = common::post_control(
        running.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let commit: ContentCommitResponse = common::post_control(
        running.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(info0.head_cid.clone()),
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/work/live.bin").unwrap(),
                    cid: live_cid.clone(),
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/receipt.json").unwrap(),
                    cid: receipt_cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;
    assert_eq!(commit.previous_head, info0.head_cid);
    let head_cid = commit.head_cid;
    assert_ne!(head_cid, commit.previous_head);

    // 3. Expire staged protection + old-HEAD grace using ManualClock (zero sleeps) and run GC.
    clock.advance(Duration::from_secs(3600));
    assert!(running.content_store().has_block(&x_cid).unwrap());
    let report = running
        .content_store()
        .run_gc()
        .expect("run GC after staging expiry");
    assert!(
        report.swept_blocks > 0,
        "GC must reclaim expired unlinked block X"
    );

    // 4. Verify `/receipt.json` and all DAG-reachable content under HEAD remain 100% intact.
    assert_eq!(
        download_file_http(running.endpoint(), "%2Freceipt.json").await,
        receipt_bytes
    );
    assert_eq!(
        download_file_http(running.endpoint(), "%2Fwork%2Flive.bin").await,
        live_bytes
    );
    verify_full_car_export_closure(
        running.endpoint(),
        &head_cid,
        &[
            ("/work/live.bin", &live_bytes),
            ("/receipt.json", &receipt_bytes),
        ],
    )
    .await;

    // 5. Verify unlinked block `X` IS reclaimed by GC (`content.probe` reports Missing
    //    and direct download returns `404 content.notFound`).
    let probe_after: Availability = common::post_control(
        running.endpoint(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![x_cid.clone(), receipt_cid.clone(), live_cid.clone()],
        },
    )
    .await;
    assert_eq!(
        probe_after.states,
        vec![Presence::Missing, Presence::Complete, Presence::Complete],
        "plain CID text inside /receipt.json must NOT retain unlinked block X"
    );

    let x_dl = common::get_raw(
        running.endpoint(),
        &format!("/v2/content/file?cid={}&path=%2F", x_cid.as_str()),
        &[],
    )
    .await;
    assert_eq!(x_dl.status, 404);
    assert_eq!(x_dl.failure().error.code, ErrorCode::ContentNotFound);

    running.shutdown().await.expect("shutdown daemon");

    // 6. Restart on identical `--state-dir` and confirm boundary persists cleanly.
    let restarted = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("restart daemon");
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Freceipt.json").await,
        receipt_bytes
    );
    let probe_restarted: Availability = common::post_control(
        restarted.endpoint(),
        "/v2/content/probe",
        &ContentProbeRequest {
            cids: vec![x_cid, receipt_cid, live_cid],
        },
    )
    .await;
    assert_eq!(
        probe_restarted.states,
        vec![Presence::Missing, Presence::Complete, Presence::Complete]
    );
    restarted
        .shutdown()
        .await
        .expect("shutdown restarted daemon");
}

/// Scenario 3 — Conflicting Multi-Path CAS + Crash Control:
/// Two concurrent multi-path CAS commits target the same `expectedHead`.
/// Winner commits cleanly, loser receives `409 content.headConflict` without corrupting
/// winner's content or receipt closure, surviving real OS `SIGKILL` + restart.
#[tokio::test]
async fn p0_2_scenario_3_competing_multipath_cas_conflict_and_sigkill_restart() {
    use std::os::unix::process::ExitStatusExt;

    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("wb-p0-2-scenario-3");

    let (mut child, stdout) = spawn_p0_2_child(&state_dir);
    let (stdout, ready_payload) = read_child_marker(stdout, "P0_2_READY ").await;
    let old_boot_id = ready_payload
        .split_whitespace()
        .next()
        .expect("old boot_id")
        .to_string();

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize child state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive child endpoint");

    // 1. Seed initial HEAD (`head1`) with `/work/a.bin` + `/receipt.json`.
    let info0: ipab_protocol::v2::RootSnapshot = common::post_control(
        &old_endpoint,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let work_a_bytes = pattern_bytes(5, CHUNK_SIZE + 55);
    let receipt_v1_bytes = br#"{"step":1,"branch":"init"}"#.to_vec();
    let a_cid = upload_file_http(&old_endpoint, &work_a_bytes).await.cid;
    let r1_cid = upload_file_http(&old_endpoint, &receipt_v1_bytes).await.cid;

    let c1: ContentCommitResponse = common::post_control(
        &old_endpoint,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(info0.head_cid),
            changes: vec![
                Change::Bind {
                    path: IpabPath::parse("/work/a.bin").unwrap(),
                    cid: a_cid,
                    expect: Condition::Absent,
                },
                Change::Bind {
                    path: IpabPath::parse("/receipt.json").unwrap(),
                    cid: r1_cid.clone(),
                    expect: Condition::Absent,
                },
            ],
        },
    )
    .await;
    let head1 = c1.head_cid;

    // 2. Upload payloads for two competing multi-path batches targeting `expectedHead = head1`.
    let shared_a_bytes = pattern_bytes(101, 2 * CHUNK_SIZE + 19);
    let receipt_a_bytes = br#"{"step":2,"winner":"A"}"#.to_vec();
    let branch_a_bytes = b"closure-exclusive-to-batch-A".to_vec();

    let shared_b_bytes = pattern_bytes(202, 2 * CHUNK_SIZE + 31);
    let receipt_b_bytes = br#"{"step":2,"winner":"B"}"#.to_vec();
    let branch_b_bytes = b"closure-exclusive-to-batch-B".to_vec();

    let shared_a_cid = upload_file_http(&old_endpoint, &shared_a_bytes).await.cid;
    let receipt_a_cid = upload_file_http(&old_endpoint, &receipt_a_bytes).await.cid;
    let branch_a_cid = upload_file_http(&old_endpoint, &branch_a_bytes).await.cid;

    let shared_b_cid = upload_file_http(&old_endpoint, &shared_b_bytes).await.cid;
    let receipt_b_cid = upload_file_http(&old_endpoint, &receipt_b_bytes).await.cid;
    let branch_b_cid = upload_file_http(&old_endpoint, &branch_b_bytes).await.cid;

    let req_a = ContentCommitRequest {
        root_id: "main".into(),
        expected_head: Some(head1.clone()),
        changes: vec![
            Change::Bind {
                path: IpabPath::parse("/work/shared.bin").unwrap(),
                cid: shared_a_cid,
                expect: Condition::Absent,
            },
            Change::Bind {
                path: IpabPath::parse("/receipt.json").unwrap(),
                cid: receipt_a_cid,
                expect: Condition::Equal {
                    cid: r1_cid.clone(),
                },
            },
            Change::Bind {
                path: IpabPath::parse("/closures/branch_a").unwrap(),
                cid: branch_a_cid,
                expect: Condition::Absent,
            },
        ],
    };
    let req_b = ContentCommitRequest {
        root_id: "main".into(),
        expected_head: Some(head1.clone()),
        changes: vec![
            Change::Bind {
                path: IpabPath::parse("/work/shared.bin").unwrap(),
                cid: shared_b_cid,
                expect: Condition::Absent,
            },
            Change::Bind {
                path: IpabPath::parse("/receipt.json").unwrap(),
                cid: receipt_b_cid,
                expect: Condition::Equal { cid: r1_cid },
            },
            Change::Bind {
                path: IpabPath::parse("/closures/branch_b").unwrap(),
                cid: branch_b_cid,
                expect: Condition::Absent,
            },
        ],
    };

    // 3. Fire both competing multi-path CAS commits concurrently over real UDS connections.
    child.send_cmd("ARM_CAS");
    let (stdout, _) = read_child_marker(stdout, "P0_2_CAS_ARMED ").await;
    let (resp_a, resp_b, _) = tokio::join!(
        commit_raw_http(&old_endpoint, &req_a),
        commit_raw_http(&old_endpoint, &req_b),
        read_child_marker(stdout, "P0_2_CAS_OVERLAP "),
    );

    let (
        winner_head,
        winner_shared,
        winner_receipt,
        winner_branch_path,
        winner_branch_encoded,
        winner_branch_bytes,
        loser_branch_encoded,
    ) = match (resp_a.status, resp_b.status) {
        (200, 409) => {
            let win: ContentCommitResponse = resp_a.json();
            let lose = resp_b.failure();
            assert_eq!(lose.error.code, ErrorCode::ContentHeadConflict);
            assert_eq!(
                lose.error.detail,
                Some(Detail::Head {
                    actual: win.head_cid.clone()
                })
            );
            assert_eq!(win.previous_head, head1);
            assert_ne!(win.head_cid, head1);
            (
                win.head_cid,
                shared_a_bytes,
                receipt_a_bytes,
                "/closures/branch_a",
                "%2Fclosures%2Fbranch_a",
                branch_a_bytes,
                "%2Fclosures%2Fbranch_b",
            )
        }
        (409, 200) => {
            let win: ContentCommitResponse = resp_b.json();
            let lose = resp_a.failure();
            assert_eq!(lose.error.code, ErrorCode::ContentHeadConflict);
            assert_eq!(
                lose.error.detail,
                Some(Detail::Head {
                    actual: win.head_cid.clone()
                })
            );
            assert_eq!(win.previous_head, head1);
            assert_ne!(win.head_cid, head1);
            (
                win.head_cid,
                shared_b_bytes,
                receipt_b_bytes,
                "/closures/branch_b",
                "%2Fclosures%2Fbranch_b",
                branch_b_bytes,
                "%2Fclosures%2Fbranch_a",
            )
        }
        (sa, sb) => panic!(
            "expected one 200 winner and one 409 content.headConflict loser, got ({sa}, {sb})"
        ),
    };

    // 4. Immediately SIGKILL the child daemon and reopen the identical `--state-dir`.
    let status = child.kill_and_wait();
    assert_eq!(status.signal(), Some(libc::SIGKILL));

    let restarted = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("restart daemon after competing CAS + SIGKILL");
    assert_ne!(restarted.boot_id(), old_boot_id);

    let info_restarted: ipab_protocol::v2::RootSnapshot = common::post_control(
        restarted.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_restarted.head_cid, winner_head);

    // 5. Verify winner's entire multi-path closure + CAR export survived uncorrupted,
    //    and loser's exclusive path is strictly absent.
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Fwork%2Fa.bin").await,
        work_a_bytes
    );
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Fwork%2Fshared.bin").await,
        winner_shared
    );
    assert_eq!(
        download_file_http(restarted.endpoint(), "%2Freceipt.json").await,
        winner_receipt
    );
    assert_eq!(
        download_file_http(restarted.endpoint(), winner_branch_encoded).await,
        winner_branch_bytes
    );

    let loser_dl = common::get_raw(
        restarted.endpoint(),
        &format!("/v2/content/file?rootId=main&path={loser_branch_encoded}"),
        &[],
    )
    .await;
    assert_eq!(loser_dl.status, 404);
    assert_eq!(loser_dl.failure().error.code, ErrorCode::ContentNotFound);

    verify_full_car_export_closure(
        restarted.endpoint(),
        &winner_head,
        &[
            ("/work/a.bin", &work_a_bytes),
            ("/work/shared.bin", &winner_shared),
            ("/receipt.json", &winner_receipt),
            (winner_branch_path, &winner_branch_bytes),
        ],
    )
    .await;

    restarted
        .shutdown()
        .await
        .expect("shutdown restarted daemon");
}

struct ChildGcHook {
    store: Arc<ContentStore>,
    victims: Vec<Cid>,
    resume_from_sweep_rx: Mutex<std::sync::mpsc::Receiver<()>>,
    fired_batch: AtomicBool,
    fired_after_delete: AtomicBool,
}

impl GcHooks for ChildGcHook {
    fn on_initial_mark(&self, generation: u64, marked: &HashSet<String>) {
        for cid in &self.victims {
            assert!(self.store.has_block(cid).unwrap());
            assert!(!marked.contains(cid.as_str()));
        }
        println!(
            "P0_2_INITIAL_MARK {}",
            serde_json::to_string(&(generation, marked)).unwrap()
        );
    }

    fn on_barrier_drained(&self, generation: u64, roots: &[Cid], marked: &HashSet<String>) {
        println!(
            "P0_2_BARRIER_DRAINED {}",
            serde_json::to_string(&(generation, roots, marked)).unwrap()
        );
    }

    fn on_before_sweep_batch(&self, generation: u64, batch_index: usize) {
        if batch_index == 0 && !self.fired_batch.swap(true, Ordering::SeqCst) {
            {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "P0_2_GC_BEFORE_SWEEP_BATCH {generation}");
                let _ = out.flush();
            }
            let rx = self.resume_from_sweep_rx.lock().expect("lock sweep resume");
            rx.recv().expect("parent resumed sweep");
        }
    }

    fn on_after_logical_delete(&self, generation: u64) {
        for cid in &self.victims {
            assert!(
                !self.store.has_block(cid).unwrap(),
                "victim not logically deleted: {cid}"
            );
        }
        if !self.fired_after_delete.swap(true, Ordering::SeqCst) {
            {
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "P0_2_GC_AFTER_LOGICAL_DELETE {generation}");
                let _ = out.flush();
            }
            // Hold at the exact post-logical-delete / pre-unlink boundary until SIGKILL.
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }
}

/// Child daemon entrypoint spawned by Scenario 1 & Scenario 3 via `std::env::current_exe()`.
#[ignore]
#[tokio::test]
async fn p0_2_child_daemon_runner() {
    let state_dir = PathBuf::from(
        std::env::var("IPAB_P0_2_STATE_DIR").expect("IPAB_P0_2_STATE_DIR must be set"),
    );

    let clock = Arc::new(ManualClock::new(BASE_UTC_MILLIS));
    let mut cfg = KernelConfig::new(state_dir);
    cfg.store_clock = Some(StoreClockHook(Arc::clone(&clock) as Arc<dyn Clock>));
    cfg.store_staging_ttl = Some(Duration::from_secs(60));
    cfg.store_old_head_grace = Some(Duration::from_secs(30));
    cfg.store_sweep_batch_size = Some(1);

    let running = KernelDaemon::start(cfg).await.expect("child daemon start");
    let store = running.content_store();

    {
        let mut out = std::io::stdout().lock();
        writeln!(
            out,
            "P0_2_READY {} {}",
            running.boot_id(),
            running.device_id()
        )
        .expect("emit P0_2_READY");
        out.flush().expect("flush P0_2_READY");
    }

    // Control loop driven by parent test over stdin so GC interleaving is 100% deterministic.
    let (resume_mark_tx, resume_mark_rx) = std::sync::mpsc::channel::<()>();
    let resume_mark_rx = Arc::new(Mutex::new(Some(resume_mark_rx)));

    tokio::task::spawn_blocking(move || {
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut line = String::new();
        loop {
            line.clear();
            let n = match reader.read_line(&mut line) {
                Ok(n) => n,
                Err(_) => break,
            };
            if n == 0 {
                break;
            }
            let cmd = line.trim();
            if let Some(secs_str) = cmd.strip_prefix("ADVANCE ") {
                let secs: u64 = secs_str.parse().expect("numeric ADVANCE secs");
                clock.advance(Duration::from_secs(secs));
                let mut out = std::io::stdout().lock();
                let _ = writeln!(out, "P0_2_ADVANCED {secs}");
                let _ = out.flush();
            } else if cmd == "ARM_CAS" {
                let rendezvous = std::sync::Barrier::new(2);
                store.set_before_commit_lock_hook(move || {
                    if rendezvous.wait().is_leader() {
                        println!("P0_2_CAS_OVERLAP 2");
                    }
                });
                println!("P0_2_CAS_ARMED 2");
            } else if let Some(victims) = cmd.strip_prefix("START_GC ") {
                let victims = victims
                    .split_whitespace()
                    .map(|s| Cid::parse(s).unwrap())
                    .collect();
                let store = Arc::clone(&store);
                let rx = resume_mark_rx
                    .lock()
                    .unwrap()
                    .take()
                    .expect("START_GC called once");
                std::thread::spawn(move || {
                    let hook = ChildGcHook {
                        store: Arc::clone(&store),
                        victims,
                        resume_from_sweep_rx: Mutex::new(rx),
                        fired_batch: AtomicBool::new(false),
                        fired_after_delete: AtomicBool::new(false),
                    };
                    store.run_gc_with_hooks(&hook).expect("child GC");
                    panic!("GC completed without pausing on a victim deletion");
                });
            } else if cmd == "RESUME_GC_TO_LOGICAL_DELETE" {
                let _ = resume_mark_tx.send(());
            }
        }
    })
    .await
    .ok();

    std::future::pending::<()>().await;
}
