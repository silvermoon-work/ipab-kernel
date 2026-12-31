use super::{file, raw_car, request, Endpoint, Value};
use ipab_kernel::ipc::derive_endpoint;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::json;
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    time::{timeout, Instant},
};

const STAGING: i64 = 2500;
const GRACE: i64 = 5000;
const MAX: &str = "2592000000";
const FLAGS: [&str; 3] = [
    "--gc-staging-ttl-ms",
    "--gc-old-head-grace-ms",
    "--gc-interval-ms",
];

fn daemon(state: &Path) -> Command {
    let mut cmd = Command::new(
        std::env::var_os("IPAB_GC_TEST_BIN")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_ipab-kernel").into()),
    );
    cmd.args(["--state-dir"]).arg(state).arg("--init-trust");
    cmd.kill_on_drop(true).env("NO_COLOR", "1");
    cmd
}

#[tokio::test]
async fn invalid_gc_options_do_not_start_the_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("existing");
    let absent = tmp.path().join("absent");
    fs::create_dir(&state).unwrap();
    fs::write(state.join("sentinel"), b"untouched").unwrap();
    for (flag, min) in FLAGS.into_iter().zip(["1", "1", "100"]) {
        let invalid = [
            "0",
            "-1",
            "+1",
            "1.5",
            "1e3",
            "1s",
            "text",
            "",
            " 100",
            "１００",
            "2592000001",
            "18446744073709551616",
        ];
        let mut cases: Vec<_> = invalid
            .into_iter()
            .map(|value| vec![format!("{flag}={value}")])
            .collect();
        cases.push(vec![flag.into()]);
        cases.push(vec![format!("{flag}={min}"); 2]);
        if min == "100" {
            cases.push(vec![format!("{flag}=99")]);
        }
        for dir in [&state, &absent] {
            for args in &cases {
                let result = timeout(Duration::from_secs(5), daemon(dir).args(args).output())
                    .await
                    .expect("invalid CLI should exit without serving")
                    .unwrap();
                let stderr = String::from_utf8_lossy(&result.stderr);
                assert_eq!(result.status.code(), Some(2), "{args:?}: {stderr}");
                assert!(stderr.contains(flag), "{args:?}: {stderr}");
                if args.len() == 1 && args[0].contains('=') && args[0] != format!("{flag}=") {
                    assert!(stderr.contains(MAX), "{args:?}: {stderr}");
                }
                assert!(!absent.exists());
                assert_eq!(fs::read_dir(&state).unwrap().count(), 1);
                assert_eq!(fs::read(state.join("sentinel")).unwrap(), b"untouched");
            }
        }
    }
}

fn utc_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

fn receipt_ms(db: &Connection, value: &Value) -> i64 {
    db.query_row(
        "SELECT unixepoch(?1) * 1000 + CAST(substr(?1, 21, 3) AS INTEGER)",
        [value["protectedUntil"].as_str().unwrap()],
        |r| r.get(0),
    )
    .unwrap()
}

fn deadline(db: &Connection, sql: &str, cid: &str) -> Option<i64> {
    db.query_row(sql, [cid], |r| r.get(0)).optional().unwrap()
}

const STAGED: &str = "SELECT expires_utc_ms FROM staged WHERE cid=?1";
const UPLOAD: &str = "SELECT utc FROM upload_staging WHERE cid=?1";
const OLD: &str = "SELECT expires_utc_ms FROM old_heads WHERE cid=?1";

type Blocks = BTreeMap<String, (u64, u64)>;

fn blocks(db: &Connection) -> Blocks {
    db.prepare("SELECT cid, storage_version, size FROM blocks")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, (r.get(1)?, r.get(2)?))))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

fn block_path(content: &Path, cid: &str, version: u64) -> PathBuf {
    content
        .join("blocks")
        .join(&cid[cid.len() - 2..])
        .join(format!("{cid}_{version}.blk"))
}

async fn next_round(
    logs: &mut tokio::io::Lines<BufReader<tokio::process::ChildStderr>>,
    source: &str,
) -> u64 {
    let mut last_line = String::new();
    loop {
        let line = logs.next_line().await.unwrap().unwrap_or_else(|| {
            panic!("daemon exited before {source} GC; last stderr: {last_line}")
        });
        if line.contains("GC round") && line.contains(&format!("sources={source} ")) {
            assert!(line.contains("result=\"complete\""), "{line}");
            let (_, rest) = line.split_once("generation=Some(").expect(&line);
            return rest.split(')').next().unwrap().parse().unwrap();
        }
        last_line = line;
    }
}

async fn physical_gc(manual: bool) {
    let started = Instant::now();
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("wb");
    let content = state.join("content");
    let mut cmd = daemon(&state);
    cmd.args([FLAGS[0], "2500", FLAGS[1], "5000"])
        .env("RUST_LOG", "ipab_kernel=info")
        .stderr(Stdio::piped());
    if manual {
        cmd.arg("--allow-manual-gc");
    } else {
        cmd.args([FLAGS[2], "250"]);
    }
    let mut child = cmd.spawn().unwrap();
    let (tx, mut rounds) = tokio::sync::mpsc::unbounded_channel();
    let stderr = child.stderr.take().unwrap();
    let source = if manual { "manual" } else { "timer" };
    let log_reader = tokio::spawn(async move {
        let mut logs = BufReader::new(stderr).lines();
        let warning = logs
            .next_line()
            .await
            .unwrap()
            .expect("missing GC timing warning");
        let interval = if manual { 900000 } else { 250 };
        assert!(
            warning.contains(&format!(
                "staging-ttl-ms=2500, old-head-grace-ms=5000, interval-ms={interval};"
            )) && warning.contains("isolated CI/test"),
            "{warning}"
        );
        let startup = next_round(&mut logs, "startup").await;
        if tx.send(startup).is_ok() {
            loop {
                let generation = next_round(&mut logs, source).await;
                if tx.send(generation).is_err() {
                    break;
                }
            }
        }
    });
    let mut generation = rounds.recv().await.expect("startup GC did not finish");
    let endpoint: Endpoint = derive_endpoint(&state).unwrap();
    let db = Connection::open_with_flags(
        content.join("metadata.db"),
        OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_millis(100)).unwrap();

    let mut uploaded = Vec::new();
    for data in [b"unused".as_slice(), b"old only", b"shared"] {
        let before = utc_now();
        let (status, wire) = raw_car(&endpoint, data).await;
        let after = utc_now();
        assert_eq!(status, 200, "{wire}");
        let cid = wire["cid"].as_str().unwrap().to_owned();
        let expiry = receipt_ms(&db, &wire);
        assert!((before + STAGING..=after + STAGING).contains(&expiry));
        assert_eq!(deadline(&db, STAGED, &cid), Some(expiry));
        assert_eq!(deadline(&db, UPLOAD, &cid), Some(expiry));
        uploaded.push((cid, expiry));
    }
    let [(u, u_upload_until), (x, x_until), (s, s_until)] = uploaded.as_slice() else {
        unreachable!()
    };
    let commit =
        |changes: Value| json!({"rootId":"main","expectedHead":null,"changes":changes}).to_string();
    let bind =
        |path, cid: &String| json!({"kind":"bind","path":path,"cid":cid,"expect":{"kind":"any"}});
    let (status, h) = request(
        &endpoint,
        "POST",
        "/v2/content/commit",
        &commit(json!([bind("/x", x), bind("/s", s)])),
    )
    .await;
    assert_eq!(status, 200, "{h}");
    let h = h["headCid"].as_str().unwrap();
    let before = utc_now();
    let (status, n) = request(
        &endpoint,
        "POST",
        "/v2/content/commit",
        &commit(json!([{"kind":"remove","path":"/x","expect":{"kind":"any"}}])),
    )
    .await;
    let after = utc_now();
    assert_eq!(status, 200, "{n}");
    let n = n["headCid"].as_str().unwrap();
    let old_until = deadline(&db, OLD, h).unwrap();
    assert!((before + GRACE..=after + GRACE).contains(&old_until));
    let before = utc_now();
    let (status, probe) = request(
        &endpoint,
        "POST",
        "/v2/content/probe",
        &json!({"cids":[u]}).to_string(),
    )
    .await;
    let after = utc_now();
    assert_eq!(status, 200, "{probe}");
    let u_until = receipt_ms(&db, &probe);
    assert!((before + STAGING..=after + STAGING).contains(&u_until));
    assert_eq!(deadline(&db, STAGED, u), Some(u_until));
    let originals = blocks(&db);
    let mut previous = originals.clone();
    let originals_bytes: BTreeMap<_, _> = originals
        .iter()
        .map(|(cid, &(version, size))| {
            let bytes = fs::read(block_path(&content, cid, version)).unwrap();
            assert_eq!(bytes.len() as u64, size);
            (cid.as_str(), bytes)
        })
        .collect();

    for (phase, earliest, latest, gone) in [
        ("A", 0, *x_until, vec![]),
        ("B", u_until.max(*x_until), old_until, vec![u.as_str()]),
        ("C", old_until, i64::MAX, vec![u.as_str(), h, x.as_str()]),
    ] {
        let watchdog = Instant::now() + Duration::from_secs(7);
        while utc_now() < earliest {
            assert!(Instant::now() < watchdog, "{phase}: waiting for {earliest}");
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        if !manual {
            while rounds.try_recv().is_ok() {}
            if phase == "A" {
                // Discard a round that may have started before the fixture was fully populated.
                generation = rounds.recv().await.expect("missing initial timer round");
            }
        }
        let mut report = None;
        let after = loop {
            if manual {
                let (status, body) = request(&endpoint, "POST", "/v2/gc/run", "{}").await;
                assert_eq!(status, 200, "{body}");
                report = Some(body);
            }
            let next = rounds.recv().await.expect("missing GC completion");
            assert!(next > generation);
            generation = next;
            let after = blocks(&db);
            assert!(utc_now() < latest && Instant::now() < watchdog,
                "{source} phase {phase}, generation={generation}, staging={u_until}, old={old_until}, remaining={after:?}");
            if manual || gone.iter().all(|cid| !after.contains_key(*cid)) {
                break after;
            }
        };
        for cid in [u.as_str(), h, x.as_str(), s.as_str(), n] {
            let (version, _) = originals[cid];
            let path = block_path(&content, cid, version);
            if gone.contains(&cid) {
                assert!(
                    !after.contains_key(cid) && !path.exists(),
                    "{phase} failed to reclaim {cid}"
                );
                assert_eq!(deadline(&db, STAGED, cid), None);
                assert_eq!(deadline(&db, UPLOAD, cid), None);
                assert_eq!(
                    deadline(&db, "SELECT size FROM pending_unlinks WHERE cid=?1", cid),
                    None
                );
            } else {
                assert_eq!(after.get(cid), originals.get(cid), "{phase} lost {cid}");
                assert_eq!(
                    fs::read(path).unwrap(),
                    originals_bytes[cid],
                    "{phase} changed {cid}"
                );
            }
        }
        assert_eq!(deadline(&db, OLD, h), (phase != "C").then_some(old_until));
        if phase == "A" {
            for (cid, staged_until, upload_until) in [
                (u, u_until, *u_upload_until),
                (x, *x_until, *x_until),
                (s, *s_until, *s_until),
            ] {
                assert_eq!(
                    deadline(&db, STAGED, cid),
                    Some(staged_until),
                    "{source} phase A: staged deadline for {cid}"
                );
                assert_eq!(
                    deadline(&db, UPLOAD, cid),
                    Some(upload_until),
                    "{source} phase A: upload_staging deadline for {cid}"
                );
                assert!(
                    utc_now() < staged_until.min(upload_until).min(old_until),
                    "{source} phase A: protection expired before observing {cid}"
                );
            }
            println!("{source} phase A: staged/upload_staging unchanged for U={u_until}/{u_upload_until}, X={x_until}/{x_until}, S={s_until}/{s_until}; old_heads={old_until}");
        } else if phase == "B" {
            assert_eq!(deadline(&db, STAGED, x), None);
            assert_eq!(deadline(&db, UPLOAD, x), None);
        }
        let deleted: Vec<_> = previous
            .iter()
            .filter(|(cid, _)| !after.contains_key(*cid))
            .collect();
        assert!(after
            .iter()
            .all(|(cid, block)| previous.get(cid) == Some(block)));
        for (cid, (version, _)) in &deleted {
            assert!(
                !block_path(&content, cid, *version).exists(),
                "{phase} left {cid} on disk"
            );
        }
        let bytes = deleted.iter().map(|(_, (_, size))| size).sum::<u64>();
        if let Some(report) = report {
            assert_eq!(report["generation"], generation.to_string());
            assert_eq!(report["sweptBlocks"], deleted.len().to_string());
            assert_eq!(report["reclaimedBytes"], bytes.to_string());
        }
        let db_generation: String = db
            .query_row(
                "SELECT value FROM meta WHERE key='gc_generation'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert!(db_generation.parse::<u64>().unwrap() >= generation);
        println!("{source} phase {phase}: generation={generation} staging={u_until} old={old_until} deleted={} bytes={bytes}", deleted.len());
        previous = after;
    }
    let (status, bytes) = file(
        &endpoint,
        &format!("/v2/content/file?cid={n}&path=%2Fs"),
        "GET",
        "",
    )
    .await;
    assert_eq!((status, bytes.as_slice()), (200, b"shared".as_slice()));
    log_reader.abort();
    child.kill().await.unwrap();
    #[cfg(unix)]
    fs::remove_file(endpoint.path()).unwrap();
    println!("{source} real GC: {:?}", started.elapsed());
}

#[tokio::test]
async fn real_manual_gc_with_short_windows() {
    timeout(Duration::from_secs(17), physical_gc(true))
        .await
        .unwrap();
}

#[tokio::test]
async fn real_timer_gc_with_short_windows() {
    timeout(Duration::from_secs(17), physical_gc(false))
        .await
        .unwrap();
}
