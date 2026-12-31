use ipab_kernel::{ipc::Endpoint, KernelConfig, KernelDaemon, KernelError, RunningKernel};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[path = "common/v2_downloads.rs"]
mod downloads;
#[path = "common/gc_cli.rs"]
mod gc_cli;

async fn start_kernel(config: KernelConfig) -> Result<RunningKernel, KernelError> {
    init_gc_logging();
    KernelDaemon::start(config).await
}

#[cfg(windows)]
async fn connect_pipe(endpoint: &Endpoint) -> tokio::net::windows::named_pipe::NamedPipeClient {
    use std::time::Duration;
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    use windows_sys::Win32::Storage::FileSystem::SECURITY_IDENTIFICATION;

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(endpoint.pipe_name())
        {
            Ok(client) => return client,
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(error) => panic!("connect to kernel named pipe: {error}"),
        }
    }
}

async fn connect(endpoint: &Endpoint) -> impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin {
    #[cfg(unix)]
    return tokio::net::UnixStream::connect(endpoint.path())
        .await
        .unwrap();
    #[cfg(windows)]
    return connect_pipe(endpoint).await;
}

async fn exchange(endpoint: &Endpoint, method: &str, target: &str, body: &str) -> (String, Value) {
    let mut stream = connect(endpoint).await;
    let request = format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = std::str::from_utf8(&response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").unwrap();
    let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
    assert!(headers
        .to_ascii_lowercase()
        .contains("\r\ncache-control: no-store"));
    let length = headers
        .lines()
        .filter_map(|line| line.split_once(": "))
        .find_map(|(key, value)| key.eq_ignore_ascii_case("content-length").then_some(value));
    assert_eq!(length.unwrap().parse::<usize>().unwrap(), body.len());
    if status >= 400 {
        ipab_protocol::v2::failure(status, body.as_bytes()).unwrap();
    }
    (headers.to_owned(), serde_json::from_str(body).unwrap())
}

fn status(headers: &str) -> u16 {
    headers.split_whitespace().nth(1).unwrap().parse().unwrap()
}

async fn request(endpoint: &Endpoint, method: &str, target: &str, body: &str) -> (u16, Value) {
    let (headers, body) = exchange(endpoint, method, target, body).await;
    (status(&headers), body)
}

#[tokio::test]
async fn only_v2_and_root_snapshots_use_the_closed_wire_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = start_kernel(KernelConfig::new(tmp.path().join("wb")))
        .await
        .unwrap();
    let endpoint = kernel.endpoint();
    for (allow, paths) in [
        (
            "POST",
            &[
                "kernel/ping",
                "kernel/inspect",
                "root/create",
                "root/inspect",
                "root/list",
                "root/renew",
                "root/delete",
                "content/inspect",
                "content/list",
                "content/probe",
                "content/commit",
                "gc/run",
                "session/start",
                "session/inspect",
                "session/list",
                "session/stop",
                "session/kill",
                "session/request",
                "session/notify",
                "session/readLogs",
                "trust/inspect",
                "trust/install",
                "trust/evaluate",
                "trust/apply",
                "trust/list",
            ][..],
        ),
        ("GET, POST", &["content/file", "content/car"][..]),
        ("GET", &["events"][..]),
    ] {
        for path in paths {
            for method in ["GET", "POST", "PUT"] {
                let old = format!("/v1/{path}?bad=%xx");
                let (code, err) = request(endpoint, method, &old, "{").await;
                assert_eq!(
                    (code, &err["error"]["code"]),
                    (404, &json!("protocol.unknownRoute")),
                    "{method} {old}"
                );
            }
            let current = format!("/v2/{path}?bad=%xx");
            let (headers, err) = exchange(endpoint, "PUT", &current, "{").await;
            assert_eq!(
                (status(&headers), &err["error"]["code"]),
                (405, &json!("protocol.wrongMethod")),
                "{current}"
            );
            assert_eq!(
                headers
                    .lines()
                    .filter_map(|line| line.split_once(": "))
                    .find_map(|(key, value)| key.eq_ignore_ascii_case("allow").then_some(value)),
                Some(allow),
                "{current}: {headers}"
            );
        }
    }
    for (method, path) in [
        ("POST", "/v1/kernel/ping"),
        ("GET", "/v1/events?bad=%xx"),
        ("POST", "/v2/kernel/%70ing"),
        ("PUT", "/v2/Kernel/ping?bad=%xx"),
        ("GET", "/v2/kernel//ping?bad=%xx"),
    ] {
        let (status, error) = request(endpoint, method, path, "{}").await;
        assert_eq!(status, 404, "{path}: {error}");
        assert_eq!(error["error"]["code"], "protocol.unknownRoute");
    }
    let (status, error) = request(endpoint, "POST", "/v2/gc/run", "{}").await;
    assert_eq!(
        (status, &error["error"]["code"]),
        (403, &json!("gc.disabled"))
    );
    for path in ["/v2/kernel/ping?", "/v2/content/file?", "/v2/content/car?"] {
        let (status, _) = request(endpoint, "POST", path, "{}").await;
        assert_eq!(status, 400, "{path}");
    }
    let (status, info) = request(endpoint, "POST", "/v2/kernel/inspect", "{}").await;
    assert_eq!(status, 200);
    assert_eq!(info["abiVersion"], "2.0.0");
    assert_eq!(info.as_object().unwrap().len(), 4);
    assert!(info.get("headCid").is_none());
    let (status, root) = request(
        endpoint,
        "POST",
        "/v2/root/create",
        r#"{"initialCid":null,"ttlMs":null}"#,
    )
    .await;
    assert_eq!(status, 200, "{root}");
    assert_eq!(root.as_object().unwrap().len(), 4);
    assert_eq!(root["expiresAt"], Value::Null);
    assert!(ipab_protocol::Id::parse(root["rootId"].as_str().unwrap()).is_ok());
    assert_eq!(root["cursor"], info["cursor"]);
    let id = json!({"rootId": root["rootId"]}).to_string();
    assert_eq!(
        request(endpoint, "POST", "/v2/root/inspect", &id).await,
        (200, root)
    );
    assert_eq!(
        request(endpoint, "POST", "/v2/root/delete", &id).await,
        (200, json!({}))
    );
    let (status, err) = request(endpoint, "POST", "/v2/root/delete", &id).await;
    assert_eq!(
        (status, &err["error"]["code"]),
        (404, &json!("root.notFound"))
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn v2_get_rejects_ambiguous_targets_and_requires_all_event_filters() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = start_kernel(KernelConfig::new(tmp.path().join("wb")))
        .await
        .unwrap();
    for kind in ["file", "car"] {
        let cid = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
        for query in [
            "rootId=main".into(),
            "path=%2F".into(),
            "root=main&path=%2F".into(),
            "rootId=&path=%2F".into(),
            "cid=&path=%2F".into(),
            "rootId=main&path=".into(),
            format!("rootId=main&cid={cid}&path=%2F"),
            "rootId=main&path=%252F".into(),
            "rootId=main&rootId=main&path=%2F".into(),
            "rootId=main&%72ootId=main&path=%2F".into(),
            "rootId=main&path=%FF".into(),
            "rootId=main&path=%x".into(),
            "rootId=main&path=%2F&extra=1".into(),
        ] {
            let target = format!("/v2/content/{kind}?{query}");
            let (code, err) = request(kernel.endpoint(), "GET", &target, "").await;
            assert_eq!(
                (code, &err["error"]["code"]),
                (400, &json!("protocol.invalidRequest")),
                "{target}"
            );
        }
    }
    for target in [
        "/v2/events?sessions=*&roots=*",
        "/v2/events?topics=*&roots=*",
        "/v2/events?topics=*&sessions=*",
        "/v2/events?topics=*&sessions=*&roots=main,*",
        "/v2/events?topics=*&sessions=*&roots=MAIN",
        "/v2/events?topics=*&sessions=*&roots=main&%72oots=main",
    ] {
        let (status, err) = request(kernel.endpoint(), "GET", target, "").await;
        assert_eq!(status, 400, "{target}: {err}");
        assert_eq!(err["error"]["code"], "protocol.invalidRequest", "{target}");
    }
    for (key, value) in [
        ("topics", "content.headChanged"),
        ("sessions", "33333333-3333-4333-8333-333333333333"),
        ("roots", "main"),
    ] {
        let query = |count| {
            ["topics", "sessions", "roots"]
                .map(|field| {
                    format!(
                        "{field}={}",
                        if field == key {
                            vec![value; count].join(",")
                        } else {
                            "*".into()
                        }
                    )
                })
                .join("&")
        };
        let mut stream = connect(kernel.endpoint()).await;
        stream
            .write_all(
                format!(
                    "GET /v2/events?{} HTTP/1.1\r\nHost: localhost\r\n\r\n",
                    query(128)
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let headers = read_head(&mut stream).await;
        assert_eq!(status(&headers), 200, "{key}: {headers}");
        assert!(headers.contains("text/event-stream"));
        drop(stream);
        let (code, err) = request(
            kernel.endpoint(),
            "GET",
            &format!("/v2/events?{}", query(129)),
            "",
        )
        .await;
        assert_eq!(
            (code, &err["error"]["code"]),
            (400, &json!("protocol.invalidRequest")),
            "{key}"
        );
    }
    kernel.shutdown().await.unwrap();
}

async fn read_head(stream: &mut (impl tokio::io::AsyncRead + Unpin)) -> String {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
            assert!(head.len() < 8192);
        }
        String::from_utf8(head).unwrap()
    })
    .await
    .expect("HTTP response headers")
}

async fn start_get(
    endpoint: &Endpoint,
    target: &str,
    extra_headers: &str,
) -> (String, BufReader<impl tokio::io::AsyncRead + Unpin>) {
    let mut stream = BufReader::new(connect(endpoint).await);
    stream
        .get_mut()
        .write_all(
            format!("GET {target} HTTP/1.1\r\nHost: localhost\r\n{extra_headers}\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let head = read_head(&mut stream).await;
    (head, stream)
}

async fn read_chunk(stream: &mut (impl tokio::io::AsyncBufRead + Unpin)) -> Option<Vec<u8>> {
    let mut line = String::new();
    if stream.read_line(&mut line).await.unwrap() == 0 {
        return None;
    }
    let size = usize::from_str_radix(line.strip_suffix("\r\n").unwrap(), 16).unwrap();
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes).await.unwrap();
    let mut suffix = [0; 2];
    stream.read_exact(&mut suffix).await.unwrap();
    assert_eq!(&suffix, b"\r\n");
    Some(bytes)
}

async fn assert_sse(
    stream: &mut (impl tokio::io::AsyncBufRead + Unpin),
    id: &Value,
    event: &str,
    expected: &Value,
) {
    let bytes = tokio::time::timeout(std::time::Duration::from_secs(5), read_chunk(stream))
        .await
        .unwrap()
        .unwrap();
    let frame = std::str::from_utf8(&bytes)
        .unwrap()
        .strip_suffix("\n\n")
        .unwrap();
    let lines: Vec<_> = frame.lines().collect();
    assert_eq!(lines.len(), 3, "{frame}");
    assert_eq!(lines[0], format!("id: {}", id.as_str().unwrap()));
    assert_eq!(lines[1], format!("event: {event}"));
    let data = lines[2].strip_prefix("data: ").unwrap();
    assert_eq!(
        &ipab_protocol::v2::event(event, data.as_bytes()).unwrap(),
        expected
    );
}

async fn bind(endpoint: &Endpoint, root: &Value, path: &str, cid: &ipab_protocol::Cid) -> Value {
    let body = json!({"rootId":root,"expectedHead":null,"changes":[
        {"kind":"bind","path":path,"cid":cid,"expect":{"kind":"any"}}
    ]});
    let (code, response) = request(endpoint, "POST", "/v2/content/commit", &body.to_string()).await;
    assert_eq!(code, 200, "{response}");
    response
}

#[tokio::test(flavor = "current_thread")]
async fn gc_manual_and_timer_reclaim_only_unprotected_physical_versions() {
    use ipab_kernel::{GcTestHooks, StoreClockHook};
    use ipab_store::gc::ManualClock;
    use std::{collections::BTreeMap, fs, path::Path, sync::Arc, time::Duration};

    capture_gc_logs();
    fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        fs::read_dir(dir)
            .unwrap()
            .flat_map(|entry| fs::read_dir(entry.unwrap().path()).unwrap())
            .map(|entry| {
                let entry = entry.unwrap();
                let path = entry.path();
                (
                    path.strip_prefix(dir).unwrap().to_str().unwrap().to_owned(),
                    fs::read(&path).unwrap(),
                )
            })
            .collect()
    }

    for manual in [true, false] {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("wb");
        let blocks = state.join("content").join("blocks");
        let clock = Arc::new(ManualClock::new(1_750_000_000_000));
        let (time, ticks) = tokio::sync::watch::channel(Duration::ZERO);
        let (finished, mut rounds) = tokio::sync::mpsc::unbounded_channel();
        let mut config = KernelConfig::new(&state);
        config.allow_manual_gc = manual;
        config.store_clock = Some(StoreClockHook(clock.clone()));
        config.gc_test_hooks = Some(GcTestHooks {
            elapsed: ticks,
            completed: finished,
            store_hooks: None,
            before_pressure_check: None,
        });
        let kernel = start_kernel(config).await.unwrap();
        let endpoint = kernel.endpoint();
        let startup_generation = gc_success(&mut rounds, "startup").await.generation;
        let x = upload(endpoint, "orphan X").await;
        let s = upload(endpoint, "shared S").await;
        let y = upload(endpoint, "retained Y").await;
        let (code, a) = request(
            endpoint,
            "POST",
            "/v2/root/create",
            r#"{"initialCid":null,"ttlMs":null}"#,
        )
        .await;
        assert_eq!(code, 200);
        let a = &a["rootId"];
        bind(endpoint, a, "/x", &x).await;
        bind(endpoint, a, "/s", &s).await;
        let b = json!("main");
        bind(endpoint, &b, "/s", &s).await;
        bind(endpoint, &b, "/y", &y).await;
        let change = json!({"rootId":a,"expectedHead":null,"changes":[
            {"kind":"remove","path":"/x","expect":{"kind":"any"}}
        ]});
        assert_eq!(
            request(endpoint, "POST", "/v2/content/commit", &change.to_string())
                .await
                .0,
            200
        );
        for body in [
            "",
            "[]",
            "{",
            r#"{"nowMs":1,"nowMs":2}"#,
            r#"{"forceExpire":true}"#,
            r#"{"deleteCid":"x"}"#,
        ] {
            if manual {
                let (code, error) = request(endpoint, "POST", "/v2/gc/run", body).await;
                assert_eq!(
                    (code, &error["error"]["code"]),
                    (400, &json!("protocol.invalidRequest"))
                );
            }
            if manual {
                let (code, error) =
                    request(endpoint, "POST", "/v2/gc/run?forceExpire=true", "{}").await;
                assert_eq!(
                    (code, &error["error"]["code"]),
                    (400, &json!("protocol.invalidRequest"))
                );
            }
        }
        let before = snapshot(&blocks);
        for (tick_ms, expired) in [(900_000, false), (1_800_000, true)] {
            if expired {
                clock.advance(Duration::from_secs(3601));
            }
            let wire = if manual {
                let (status, body) = request(endpoint, "POST", "/v2/gc/run", "{}").await;
                assert_eq!(status, 200, "{body}");
                ipab_protocol::v2::success("gc.run", body.to_string().as_bytes()).unwrap();
                Some(body)
            } else {
                time.send_replace(Duration::from_millis(tick_ms - 1));
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), rounds.recv())
                        .await
                        .is_err(),
                    "unexpected GC round before the timer tick at {tick_ms} ms"
                );
                time.send_replace(Duration::from_millis(tick_ms));
                None
            };
            let sources = if manual { "manual" } else { "timer" };
            let report = gc_success(&mut rounds, sources).await;
            assert_eq!(
                report.generation,
                startup_generation + if expired { 2 } else { 1 }
            );
            if let Some(wire) = wire {
                assert_eq!(
                    wire,
                    json!({
                        "generation": report.generation.to_string(),
                        "markedBlocks": report.marked_blocks.to_string(),
                        "sweptBlocks": report.swept_blocks.to_string(),
                        "reclaimedBytes": report.reclaimed_bytes.to_string(),
                        "skippedNewBlocks": report.skipped_new_blocks.to_string()
                    })
                );
            }
            let after = snapshot(&blocks);
            assert!(after
                .iter()
                .all(|(path, bytes)| before.get(path) == Some(bytes)));
            let deleted: Vec<_> = before
                .iter()
                .filter(|(path, _)| !after.contains_key(*path))
                .collect();
            assert_eq!(report.swept_blocks, deleted.len());
            assert_eq!(
                report.reclaimed_bytes,
                deleted
                    .iter()
                    .map(|(_, bytes)| bytes.len() as u64)
                    .sum::<u64>()
            );
            assert_eq!(
                deleted.iter().any(|(path, _)| path.contains(x.as_str())),
                expired
            );
            if expired {
                let logs = gc_logs();
                let line = logs
                    .lines()
                    .find(|line| {
                        line.contains(&format!("sources={sources} "))
                            && line.contains(&format!("generation=Some({})", report.generation))
                    })
                    .expect("post-expiry physical bytes must appear in real completion logs");
                assert!(line.contains("result=\"complete\""), "{line}");
                assert!(
                    line.contains(&format!("swept=Some({})", report.swept_blocks)),
                    "{line}"
                );
                assert!(
                    line.contains(&format!("bytes=Some({})", report.reclaimed_bytes)),
                    "{line}"
                );
                assert_gc_elapsed(line);
                assert!(!deleted.is_empty());
                for cid in [&s, &y] {
                    assert!(after.keys().any(|path| path.contains(cid.as_str())));
                }
                assert_eq!(
                    file(
                        endpoint,
                        &format!("/v2/content/file?cid={x}&path=%2F"),
                        "GET",
                        ""
                    )
                    .await
                    .0,
                    404
                );
                for (path, body) in [("s", "shared S"), ("y", "retained Y")] {
                    assert_eq!(
                        file(
                            endpoint,
                            &format!("/v2/content/file?rootId=main&path=%2F{path}"),
                            "GET",
                            ""
                        )
                        .await,
                        (200, body.as_bytes().to_vec())
                    );
                }
            } else {
                assert_eq!(before, after);
            }
            eprintln!(
                "{} generation={} expired={expired} report={report:?} deleted={:?}",
                sources,
                report.generation,
                deleted
                    .iter()
                    .map(|(path, bytes)| (path, bytes.len()))
                    .collect::<Vec<_>>()
            );
        }
        assert!(rounds.try_recv().is_err());
        kernel.shutdown().await.unwrap();
    }
}

async fn file(endpoint: &Endpoint, target: &str, method: &str, body: &str) -> (u16, Vec<u8>) {
    io_request(
        endpoint,
        target,
        method,
        "application/octet-stream",
        body.as_bytes(),
    )
    .await
}

async fn io_request(
    endpoint: &Endpoint,
    target: &str,
    method: &str,
    media: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let mut stream = connect(endpoint).await;
    stream.write_all(format!(
        "{method} {target} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    ).as_bytes()).await.unwrap();
    stream.write_all(body).await.unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).await.unwrap();
    let end = bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    (
        status(std::str::from_utf8(&bytes[..end]).unwrap()),
        bytes.split_off(end + 4),
    )
}

async fn raw_car(endpoint: &Endpoint, data: &[u8]) -> (u16, Value) {
    let cid = ipab_store::blockstore::compute_cid(ipab_store::blockstore::CODEC_RAW, data);
    let mut car = Vec::new();
    ipab_store::car::write_car_v1(&cid, &[(cid.clone(), data.to_vec())], &mut car).unwrap();
    let (status, response) = io_request(
        endpoint,
        "/v2/content/car",
        "POST",
        "application/vnd.ipld.car; version=1",
        &car,
    )
    .await;
    (status, serde_json::from_slice(&response).unwrap())
}

async fn upload(endpoint: &Endpoint, data: &str) -> ipab_protocol::Cid {
    let (status, response) = file(endpoint, "/v2/content/file", "POST", data).await;
    assert_eq!(status, 200, "{response:?}");
    let response: Value = serde_json::from_slice(&response).unwrap();
    serde_json::from_value(response["cid"].clone()).unwrap()
}

async fn gc_completed(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<ipab_kernel::GcTestRound>,
) -> ipab_kernel::GcTestRound {
    tokio::time::timeout(std::time::Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap()
}

async fn gc_success(
    rx: &mut tokio::sync::mpsc::UnboundedReceiver<ipab_kernel::GcTestRound>,
    sources: &str,
) -> ipab_store::gc::GcReport {
    let round = gc_completed(rx).await;
    assert_eq!(
        (round.sources.as_str(), round.outcome, round.retry_after),
        (sources, "complete", None)
    );
    round.report.unwrap()
}

#[tokio::test]
async fn sdk_gc_busy_and_physical_reclaim_over_native_ipc() {
    use ipab_kernel::{GcTestHooks, StoreClockHook};
    use ipab_store::gc::{GcHooks, ManualClock};
    use std::{collections::BTreeMap, fs, path::Path, sync::Arc, time::Duration};
    use tokio::{process::Command, sync::mpsc, time::timeout};

    struct Gate {
        entered: mpsc::UnboundedSender<()>,
        release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl GcHooks for Gate {
        fn on_before_sweep_batch(&self, _: u64, index: usize) {
            if index == 0 {
                self.entered.send(()).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(30))
                    .unwrap();
            }
        }
    }
    fn snapshot(dir: &Path) -> BTreeMap<std::path::PathBuf, u64> {
        fs::read_dir(dir)
            .unwrap()
            .flat_map(|bucket| fs::read_dir(bucket.unwrap().path()).unwrap())
            .map(|entry| {
                let entry = entry.unwrap();
                (entry.path(), entry.metadata().unwrap().len())
            })
            .collect()
    }
    fn node(endpoint: &Endpoint, mode: &str) -> Command {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packages/kernel-client/test/gc-native.mjs");
        let mut command = Command::new("node");
        command
            .arg(script)
            .arg(endpoint.as_endpoint_string())
            .arg(mode)
            .kill_on_drop(true);
        command
    }

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("wb");
    let blocks = state.join("content").join("blocks");
    let clock = Arc::new(ManualClock::new(1_750_000_000_000));
    let (_time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
    let (release, gate) = std::sync::mpsc::channel();
    let (entered, mut at_gate) = mpsc::unbounded_channel();
    let (completed, mut rounds) = mpsc::unbounded_channel();
    let mut config = KernelConfig::new(&state);
    config.allow_manual_gc = true;
    config.store_clock = Some(StoreClockHook(clock.clone()));
    config.gc_test_hooks = Some(GcTestHooks {
        elapsed,
        completed,
        before_pressure_check: None,
        store_hooks: Some(Arc::new(Gate {
            entered,
            release: std::sync::Mutex::new(gate),
        })),
    });
    let kernel = start_kernel(config).await.unwrap();
    let endpoint = kernel.endpoint();
    timeout(Duration::from_secs(10), at_gate.recv())
        .await
        .unwrap()
        .unwrap();
    release.send(()).unwrap();
    gc_success(&mut rounds, "startup").await;

    let orphan = upload(endpoint, "SDK GC orphan").await;
    let live = upload(endpoint, "SDK GC live").await;
    let (status, root) = request(
        endpoint,
        "POST",
        "/v2/root/create",
        r#"{"initialCid":null,"ttlMs":null}"#,
    )
    .await;
    assert_eq!(status, 200);
    bind(endpoint, &root["rootId"], "/orphan", &orphan).await;
    bind(endpoint, &json!("main"), "/live", &live).await;
    let removal = json!({"rootId":root["rootId"],"expectedHead":null,"changes":[
        {"kind":"remove","path":"/orphan","expect":{"kind":"any"}}
    ]});
    assert_eq!(
        request(endpoint, "POST", "/v2/content/commit", &removal.to_string())
            .await
            .0,
        200
    );
    let before = snapshot(&blocks);
    clock.advance(Duration::from_secs(3601));

    let child = node(endpoint, "reclaim")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    timeout(Duration::from_secs(10), at_gate.recv())
        .await
        .unwrap()
        .unwrap();
    let busy = timeout(Duration::from_secs(10), node(endpoint, "busy").output()).await;
    release.send(()).unwrap();
    let busy = busy.unwrap().unwrap();
    assert!(
        busy.status.success(),
        "{}",
        String::from_utf8_lossy(&busy.stderr)
    );
    let result = timeout(Duration::from_secs(15), child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let after = snapshot(&blocks);
    let deleted: Vec<_> = before
        .iter()
        .filter(|(path, _)| !after.contains_key(*path))
        .collect();
    assert!(deleted
        .iter()
        .any(|(path, _)| path.to_string_lossy().contains(orphan.as_str())));
    assert_eq!(report["sweptBlocks"], deleted.len().to_string());
    assert_eq!(
        report["reclaimedBytes"],
        deleted
            .iter()
            .map(|(_, size)| **size)
            .sum::<u64>()
            .to_string()
    );
    assert_eq!(
        file(
            endpoint,
            &format!("/v2/content/file?cid={orphan}&path=%2F"),
            "GET",
            ""
        )
        .await
        .0,
        404
    );
    let (status, body) = file(
        endpoint,
        "/v2/content/file?rootId=main&path=%2Flive",
        "GET",
        "",
    )
    .await;
    assert_eq!((status, body.as_slice()), (200, b"SDK GC live".as_slice()));
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn gc_busy_precedes_slow_budget_and_disconnected_manual_round_drains() {
    use ipab_kernel::GcTestHooks;
    use ipab_store::gc::GcHooks;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    struct Gate {
        entered: tokio::sync::mpsc::UnboundedSender<u64>,
        release: Mutex<std::sync::mpsc::Receiver<()>>,
    }
    impl GcHooks for Gate {
        fn on_before_sweep_batch(&self, generation: u64, index: usize) {
            if index == 0 {
                self.entered.send(generation).unwrap();
                self.release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let (release, gate) = std::sync::mpsc::channel();
    let (entered, mut at_gate) = tokio::sync::mpsc::unbounded_channel();
    let (completed, mut rounds) = tokio::sync::mpsc::unbounded_channel();
    let (time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
    let mut config = KernelConfig::new(tmp.path().join("wb"));
    config.allow_manual_gc = true;
    config.max_slow_ops = 1;
    config.gc_test_hooks = Some(GcTestHooks {
        elapsed,
        completed,
        store_hooks: Some(Arc::new(Gate {
            entered,
            release: Mutex::new(gate),
        })),
        before_pressure_check: None,
    });
    let kernel = start_kernel(config.clone()).await.unwrap();
    let endpoint = kernel.endpoint();
    let enter = async |at_gate: &mut tokio::sync::mpsc::UnboundedReceiver<u64>| {
        tokio::time::timeout(Duration::from_secs(5), at_gate.recv())
            .await
            .unwrap()
            .unwrap()
    };
    let assert_busy = async |endpoint: &Endpoint| {
        let (code, err) = tokio::time::timeout(
            Duration::from_secs(3),
            request(endpoint, "POST", "/v2/gc/run", "{}"),
        )
        .await
        .unwrap();
        assert_eq!((code, &err["error"]["code"]), (409, &json!("gc.busy")));
        assert_eq!(
            request(endpoint, "POST", "/v2/kernel/ping", "{}").await.0,
            200
        );
    };

    let startup = enter(&mut at_gate).await;
    assert_busy(endpoint).await;
    assert_eq!(
        request(
            endpoint,
            "POST",
            "/v2/root/create",
            r#"{"initialCid":null,"ttlMs":null}"#
        )
        .await
        .0,
        200
    );
    release.send(()).unwrap();
    assert_eq!(
        gc_completed(&mut rounds).await.report.unwrap().generation,
        startup
    );

    let mut abandoned = connect(endpoint).await;
    abandoned.write_all(b"POST /v2/gc/run HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
    let manual = enter(&mut at_gate).await;
    assert_busy(endpoint).await;
    drop(abandoned);
    assert_busy(endpoint).await;
    for tick in 1..=12 {
        time.send_replace(Duration::from_secs(tick * 900));
    }
    release.send(()).unwrap();
    let done = gc_completed(&mut rounds).await;
    assert_eq!(
        (
            done.sources.as_str(),
            done.outcome,
            done.report.unwrap().generation
        ),
        ("manual", "complete", manual)
    );
    let timer = enter(&mut at_gate).await;
    assert_eq!(timer, manual + 1);
    release.send(()).unwrap();
    assert_eq!(gc_completed(&mut rounds).await.sources, "timer");
    let endpoint = endpoint.clone();
    let followup =
        tokio::spawn(async move { request(&endpoint, "POST", "/v2/gc/run", "{}").await });
    assert_eq!(enter(&mut at_gate).await, timer + 1);
    assert!(!followup.is_finished());
    release.send(()).unwrap();
    assert_eq!(followup.await.unwrap().0, 200);
    assert_eq!(
        gc_success(&mut rounds, "manual").await.generation,
        timer + 1
    );

    let mut observer = gc_shutdown_observer(kernel.endpoint()).await;
    let mut waiting = connect(kernel.endpoint()).await;
    waiting.write_all(b"POST /v2/gc/run HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
    let draining = enter(&mut at_gate).await;
    let shutdown = tokio::spawn(kernel.shutdown());
    gc_wait_for_ipc_shutdown(&mut observer).await;
    assert!(!shutdown.is_finished());
    assert!(rounds.try_recv().is_err());
    release.send(()).unwrap();
    assert_eq!(gc_success(&mut rounds, "manual").await.generation, draining);
    shutdown.await.unwrap().unwrap();

    config.allow_manual_gc = false;
    // Reset the isolated scheduling clock before reopening the same store.
    time.send_replace(Duration::ZERO);
    let reopen_config = KernelConfig::new(&config.state_dir);
    let kernel = start_kernel(config).await.unwrap();
    assert_eq!(enter(&mut at_gate).await, draining + 1);
    let (code, err) = request(kernel.endpoint(), "POST", "/v2/gc/run", "{}").await;
    assert_eq!((code, &err["error"]["code"]), (403, &json!("gc.disabled")));
    let mut observer = gc_shutdown_observer(kernel.endpoint()).await;
    let shutdown = tokio::spawn(kernel.shutdown());
    gc_wait_for_ipc_shutdown(&mut observer).await;
    assert!(!shutdown.is_finished());
    release.send(()).unwrap();
    let stopped = gc_completed(&mut rounds).await;
    assert_eq!(
        (stopped.sources.as_str(), stopped.outcome),
        ("startup", "stopped")
    );
    shutdown.await.unwrap().unwrap();
    let reopened = start_kernel(reopen_config).await.unwrap();
    reopened.shutdown().await.unwrap();
}

async fn gc_shutdown_observer(
    endpoint: &Endpoint,
) -> BufReader<impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin> {
    let mut observer = BufReader::new(connect(endpoint).await);
    observer.get_mut().write_all(b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
    let mut line = String::new();
    assert_ne!(observer.read_line(&mut line).await.unwrap(), 0);
    assert_eq!(status(&line), 200);
    loop {
        line.clear();
        observer.read_line(&mut line).await.unwrap();
        if line == "\r\n" {
            break;
        }
    }
    let mut body = [0; 2];
    observer.read_exact(&mut body).await.unwrap();
    assert_eq!(&body, b"{}");
    observer
}

async fn gc_wait_for_ipc_shutdown(observer: &mut (impl tokio::io::AsyncRead + Unpin)) {
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(3),
            observer.read(&mut [0; 1])
        )
        .await
        .unwrap()
        .unwrap(),
        0
    );
}

#[tokio::test]
async fn gc_manual_race_has_one_winner_and_respects_non_gc_slow_budget() {
    use ipab_kernel::GcTestHooks;
    use ipab_store::{commit::CommitCheckpoint, gc::GcHooks};
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    struct Gate(Mutex<std::sync::mpsc::Receiver<()>>);
    impl GcHooks for Gate {
        fn on_before_sweep_batch(&self, _: u64, index: usize) {
            if index == 0 {
                self.0
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let (_time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
    let (completed, mut rounds) = tokio::sync::mpsc::unbounded_channel();
    let (release, latch) = std::sync::mpsc::channel();
    let mut config = KernelConfig::new(tmp.path().join("wb"));
    config.allow_manual_gc = true;
    config.max_slow_ops = 2;
    config.gc_test_hooks = Some(GcTestHooks {
        elapsed,
        completed,
        store_hooks: Some(Arc::new(Gate(Mutex::new(latch)))),
        before_pressure_check: None,
    });
    let kernel = start_kernel(config).await.unwrap();
    let endpoint = kernel.endpoint();
    release.send(()).unwrap();
    let generation = gc_success(&mut rounds, "startup").await.generation;
    let (at_commit, mut commits) = tokio::sync::mpsc::unbounded_channel();
    let (commit_release, commit_latch) = std::sync::mpsc::channel();
    let commit_latch = Mutex::new(commit_latch);
    kernel
        .content_store()
        .set_commit_hook(move |_, checkpoint| {
            if checkpoint == CommitCheckpoint::Queued {
                at_commit.send(()).unwrap();
                commit_latch
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10))
                    .unwrap();
            }
        });
    let cid = upload(endpoint, "non-GC slow slot").await;
    let mut work = tokio::task::JoinSet::new();
    for path in ["/one", "/two"] {
        let endpoint = endpoint.clone();
        let cid = cid.clone();
        work.spawn(async move { bind(&endpoint, &json!("main"), path, &cid).await });
        tokio::time::timeout(Duration::from_secs(5), commits.recv())
            .await
            .unwrap()
            .unwrap();
    }
    let (code, error) = request(endpoint, "POST", "/v2/gc/run", "{}").await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (503, &json!("kernel.busy"))
    );
    for _ in 0..2 {
        commit_release.send(()).unwrap();
    }
    for _ in 0..2 {
        work.join_next().await.unwrap().unwrap();
    }
    let mut requests = tokio::task::JoinSet::new();
    let go = Arc::new(tokio::sync::Barrier::new(3));
    for _ in 0..2 {
        let endpoint = endpoint.clone();
        let go = Arc::clone(&go);
        requests.spawn(async move {
            go.wait().await;
            request(&endpoint, "POST", "/v2/gc/run", "{}").await
        });
    }
    go.wait().await;
    let (code, error) = tokio::time::timeout(Duration::from_secs(5), requests.join_next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!((code, &error["error"]["code"]), (409, &json!("gc.busy")));
    assert!(rounds.try_recv().is_err());
    release.send(()).unwrap();
    assert_eq!(requests.join_next().await.unwrap().unwrap().0, 200);
    assert_eq!(
        gc_success(&mut rounds, "manual").await.generation,
        generation + 1
    );
    assert!(rounds.try_recv().is_err());
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn gc_frozen_rounds_back_off_without_disabling_manual_admission() {
    use ipab_kernel::{GcInterval, GcTestHooks, StoreClockHook};
    use ipab_store::gc::ManualClock;
    use std::{sync::Arc, time::Duration};

    let tmp = tempfile::tempdir().unwrap();
    let store_clock = Arc::new(ManualClock::new(1_750_000_000_000));
    let (completed, mut rounds) = tokio::sync::mpsc::unbounded_channel();
    let (time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
    let mut config = KernelConfig::new(tmp.path().join("wb"));
    config.allow_manual_gc = true;
    config.gc_interval = GcInterval::from_millis(250).unwrap();
    config.store_clock = Some(StoreClockHook(store_clock.clone()));
    config.gc_test_hooks = Some(GcTestHooks {
        elapsed,
        completed,
        store_hooks: None,
        before_pressure_check: None,
    });
    let kernel = start_kernel(config).await.unwrap();
    let endpoint = kernel.endpoint();
    assert_eq!(gc_completed(&mut rounds).await.outcome, "complete");
    store_clock.jump_utc_backward(Duration::from_secs(3600));
    time.send_replace(Duration::from_millis(249));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rounds.recv())
            .await
            .is_err()
    );
    let mut now = 250;
    time.send_replace(Duration::from_millis(now));
    for (index, seconds) in [60, 120, 240, 480, 900, 900].into_iter().enumerate() {
        let round = gc_completed(&mut rounds).await;
        assert!(round
            .sources
            .contains(if index == 0 { "timer" } else { "retry" }));
        assert_eq!(round.outcome, "failed");
        assert_eq!(round.retry_after, Some(Duration::from_secs(seconds)));
        time.send_replace(Duration::from_millis(now + seconds * 1000 - 1));
        if index == 0 {
            let (code, error) = request(endpoint, "POST", "/v2/gc/run", "{}").await;
            assert_eq!(
                (code, &error["error"]["code"]),
                (500, &json!("storage.failure"))
            );
            let round = gc_completed(&mut rounds).await;
            assert_eq!(
                (round.sources.as_str(), round.retry_after),
                ("manual", None)
            );
        }
        assert_eq!(
            request(endpoint, "POST", "/v2/kernel/ping", "{}").await.0,
            200
        );
        assert!(rounds.try_recv().is_err());
        now += seconds * 1000;
        if index == 5 {
            store_clock.jump_utc_forward(Duration::from_secs(3600));
        }
        time.send_replace(Duration::from_millis(now));
    }
    assert_eq!(gc_completed(&mut rounds).await.outcome, "complete");
    store_clock.jump_utc_backward(Duration::from_secs(3600));
    time.send_replace(Duration::from_millis(now + 249));
    assert!(
        tokio::time::timeout(Duration::from_millis(50), rounds.recv())
            .await
            .is_err()
    );
    time.send_replace(Duration::from_millis(now + 250));
    assert_eq!(
        gc_completed(&mut rounds).await.retry_after,
        Some(Duration::from_secs(60))
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn gc_pressure_threshold_and_cooldown_follow_committed_bytes() {
    use ipab_kernel::GcTestHooks;
    use std::time::Duration;

    let tmp = tempfile::tempdir().unwrap();
    let (completed, mut rounds) = tokio::sync::mpsc::unbounded_channel();
    let (time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
    let mut config = KernelConfig::new(tmp.path().join("wb"));
    config.max_storage_bytes = Some(100);
    config.gc_test_hooks = Some(GcTestHooks {
        elapsed,
        completed,
        store_hooks: None,
        before_pressure_check: None,
    });
    let kernel = start_kernel(config).await.unwrap();
    let endpoint = kernel.endpoint();
    assert_eq!(gc_completed(&mut rounds).await.sources, "startup");
    let no_round =
        async |rx: &mut tokio::sync::mpsc::UnboundedReceiver<ipab_kernel::GcTestRound>| {
            assert!(tokio::time::timeout(Duration::from_millis(100), rx.recv())
                .await
                .is_err());
        };

    // The canonical empty directory occupies four bytes.
    let data = vec![b'a'; 80];
    let (status, receipt) = raw_car(endpoint, &data).await;
    assert_eq!(status, 200, "{receipt}");
    let kept = receipt["cid"].as_str().unwrap();
    assert_eq!(raw_car(endpoint, &data).await.1["cid"], kept);
    no_round(&mut rounds).await;
    assert_eq!(raw_car(endpoint, b"b").await.0, 200);
    assert_eq!(gc_completed(&mut rounds).await.sources, "pressure");
    assert_eq!(raw_car(endpoint, b"c").await.0, 200);
    time.send_replace(Duration::from_secs(59));
    no_round(&mut rounds).await;
    time.send_replace(Duration::from_secs(60));
    let round = gc_completed(&mut rounds).await;
    assert_eq!(round.sources, "pressure");
    assert_eq!(round.report.unwrap().swept_blocks, 0);
    time.send_replace(Duration::from_secs(120));
    no_round(&mut rounds).await;
    let (status, response) = raw_car(endpoint, &[b'd'; 15]).await;
    assert_eq!(status, 507);
    assert_eq!(response["error"]["code"], "storage.full");
    assert_eq!(
        file(
            endpoint,
            &format!("/v2/content/file?cid={kept}&path=%2F"),
            "GET",
            ""
        )
        .await,
        (200, data)
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn gc_pressure_cooldown_starts_after_delayed_preflight_and_rechecks_usage() {
    use ipab_kernel::{GcTestHooks, StoreClockHook};
    use ipab_store::gc::ManualClock;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    capture_gc_logs();
    for drops_below_threshold in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let clock = Arc::new(ManualClock::new(1_750_000_000_000));
        let (completed, mut rounds) = tokio::sync::mpsc::unbounded_channel();
        let (time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
        let (entered, mut preflight) = tokio::sync::mpsc::unbounded_channel();
        let (release, latch) = std::sync::mpsc::channel();
        let latch = Mutex::new(Some(latch));
        let mut config = KernelConfig::new(tmp.path().join("wb"));
        config.max_storage_bytes = Some(100);
        config.allow_manual_gc = true;
        config.store_clock = Some(StoreClockHook(clock.clone()));
        config.gc_test_hooks = Some(GcTestHooks {
            elapsed,
            completed,
            store_hooks: None,
            before_pressure_check: Some(Arc::new(move || {
                if let Some(latch) = latch.lock().unwrap().take() {
                    entered.send(()).unwrap();
                    latch.recv_timeout(Duration::from_secs(10)).unwrap();
                }
            })),
        });
        let kernel = start_kernel(config).await.unwrap();
        let endpoint = kernel.endpoint();
        tokio::time::timeout(Duration::from_secs(5), preflight.recv())
            .await
            .unwrap()
            .unwrap();
        time.send_replace(Duration::from_secs(65));
        assert_eq!(raw_car(endpoint, &[b'a'; 81]).await.0, 200);
        release.send(()).unwrap();
        let startup = gc_completed(&mut rounds).await;
        assert_eq!(
            (startup.sources.as_str(), startup.outcome),
            ("startup,pressure", "complete")
        );
        let no_round =
            async |rx: &mut tokio::sync::mpsc::UnboundedReceiver<ipab_kernel::GcTestRound>| {
                let unexpected = tokio::time::timeout(Duration::from_millis(150), rx.recv()).await;
                assert!(
                    unexpected.is_err(),
                    "pressure collected before eligibility: {unexpected:?}"
                );
            };
        time.send_replace(Duration::from_secs(124));
        no_round(&mut rounds).await;
        if drops_below_threshold {
            clock.advance(Duration::from_secs(3601));
            assert_eq!(request(endpoint, "POST", "/v2/gc/run", "{}").await.0, 200);
            assert_eq!(
                gc_completed(&mut rounds)
                    .await
                    .report
                    .unwrap()
                    .reclaimed_bytes,
                81
            );
        }
        time.send_replace(Duration::from_secs(125));
        if drops_below_threshold {
            no_round(&mut rounds).await;
            time.send_replace(Duration::from_secs(900));
            assert_eq!(gc_completed(&mut rounds).await.sources, "timer");
        } else {
            assert_eq!(gc_completed(&mut rounds).await.sources, "pressure");
        }
        kernel.shutdown().await.unwrap();
    }
    let logs = gc_logs();
    let line = logs
        .lines()
        .find(|line| line.contains("sources=startup,pressure") && line.contains("backlog=pressure"))
        .expect("startup completion must log accumulated pressure");
    assert_gc_elapsed(line);
}

thread_local! {
    static GC_LOGS: std::cell::RefCell<Option<Vec<u8>>> = const { std::cell::RefCell::new(None) };
}

fn init_gc_logging() {
    struct Capture;
    impl std::io::Write for Capture {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            GC_LOGS.with_borrow_mut(|logs| {
                if let Some(logs) = logs {
                    logs.extend_from_slice(data);
                }
            });
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // Install before any daemon starts so parallel tests share a stable callsite cache.
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_writer(|| Capture)
            .init();
    });
}

fn capture_gc_logs() {
    GC_LOGS.with_borrow_mut(|logs| *logs = Some(Vec::new()));
}

fn gc_logs() -> String {
    GC_LOGS.with_borrow(|logs| String::from_utf8(logs.as_ref().unwrap().clone()).unwrap())
}

fn assert_gc_elapsed(line: &str) {
    let elapsed = line
        .split_whitespace()
        .find_map(|field| field.strip_prefix("elapsed_ms="));
    assert!(
        elapsed.is_some_and(|elapsed| elapsed.parse::<u64>().is_ok()),
        "{line}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn gc_failed_physical_unlink_retries_the_pending_version() {
    use ipab_kernel::{GcTestHooks, StoreClockHook};
    use ipab_store::gc::ManualClock;
    use std::{fs, sync::Arc, time::Duration};

    capture_gc_logs();
    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_750_000_000_000));
    let (completed, mut rounds) = tokio::sync::mpsc::unbounded_channel();
    let (time, elapsed) = tokio::sync::watch::channel(Duration::ZERO);
    let mut config = KernelConfig::new(tmp.path().join("wb"));
    config.allow_manual_gc = true;
    config.store_clock = Some(StoreClockHook(clock.clone()));
    config.gc_test_hooks = Some(GcTestHooks {
        elapsed,
        completed,
        store_hooks: None,
        before_pressure_check: None,
    });
    let kernel = start_kernel(config).await.unwrap();
    let endpoint = kernel.endpoint();
    gc_success(&mut rounds, "startup").await;
    let payload = "physical failure fixture";
    let (status, receipt) = raw_car(endpoint, payload.as_bytes()).await;
    assert_eq!(status, 200, "{receipt}");
    let cid = receipt["cid"].as_str().unwrap();
    let version = fs::read_dir(
        kernel
            .state_dir()
            .join("content")
            .join("blocks")
            .join(&cid[cid.len() - 2..]),
    )
    .unwrap()
    .map(|entry| entry.unwrap().path())
    .find(|path| path.file_name().unwrap().to_str().unwrap().starts_with(cid))
    .unwrap();
    let bytes = version.metadata().unwrap().len();
    let saved = tmp.path().join("saved-version");
    fs::rename(&version, &saved).unwrap();
    fs::create_dir(&version).unwrap();
    clock.advance(Duration::from_secs(3601));

    time.send_replace(Duration::from_secs(900));
    let first = gc_completed(&mut rounds).await;
    assert_eq!(
        (first.outcome, first.retry_after),
        ("failed", Some(Duration::from_secs(60)))
    );
    assert_eq!(first.report.unwrap().reclaimed_bytes, 0);
    let (code, error) = request(endpoint, "POST", "/v2/gc/run", "{}").await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (500, &json!("storage.failure"))
    );
    assert_eq!(gc_completed(&mut rounds).await.outcome, "failed");
    assert_eq!(fs::read(&saved).unwrap(), payload.as_bytes());
    fs::remove_dir(&version).unwrap();
    fs::rename(&saved, &version).unwrap();

    time.send_replace(Duration::from_secs(960));
    let report = gc_success(&mut rounds, "timer,retry").await;
    assert_eq!((report.swept_blocks, report.reclaimed_bytes), (1, bytes));
    assert!(!version.try_exists().unwrap());
    let logs = gc_logs();
    let failure = logs
        .lines()
        .find(|line| line.contains("sources=timer ") && line.contains("retry_seconds=Some(60)"))
        .expect("automatic failure log");
    for field in [
        "result=\"failed\"",
        "error=\"storage.failure\"",
        "backlog=timer,retry",
        "swept=Some(0)",
        "bytes=Some(0)",
    ] {
        assert!(failure.contains(field), "missing {field}: {failure}");
    }
    assert_gc_elapsed(failure);
    let recovery = logs
        .lines()
        .find(|line| line.contains("sources=timer,retry") && line.contains("result=\"complete\""))
        .unwrap_or_else(|| panic!("missing automatic recovery log in:\n{logs}"));
    assert!(recovery.contains("swept=Some(1)"), "{recovery}");
    assert!(
        recovery.contains(&format!("bytes=Some({bytes})")),
        "{recovery}"
    );
    assert_gc_elapsed(recovery);
    eprintln!("{failure}\n{recovery}");
    kernel.shutdown().await.unwrap();
}

fn head_event(commit: &Value) -> Value {
    json!({"rootId":commit["rootId"],"previousHead":commit["previousHead"],"headCid":commit["headCid"]})
}

#[tokio::test]
async fn v2_http_snapshots_serialize_with_switches_and_replay_into_live() {
    use ipab_store::{commit::CommitCheckpoint, StoreIoCheckpoint};
    use std::{sync::Mutex, time::Duration};

    for (route, list) in [("/v2/root/inspect", false), ("/v2/root/list", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = start_kernel(KernelConfig::new(tmp.path().join("wb")))
            .await
            .unwrap();
        let endpoint = kernel.endpoint();
        let store = kernel.content_store();
        let raw = store.put_raw_block(b"snapshot").unwrap().cid;
        let (code, created) = request(
            endpoint,
            "POST",
            "/v2/root/create",
            r#"{"initialCid":null,"ttlMs":null}"#,
        )
        .await;
        assert_eq!(code, 200, "{created}");
        let a = created["rootId"].clone();
        let b = json!("main");
        let a1 = bind(endpoint, &a, "/first", &raw).await;
        let b1 = bind(endpoint, &b, "/other-first", &raw).await;

        let (read, reading) = tokio::sync::oneshot::channel();
        let (blocked, contention) = tokio::sync::oneshot::channel();
        let (release_read, wait_read) = std::sync::mpsc::channel();
        let read_gate = Mutex::new(Some((read, wait_read)));
        let blocked = Mutex::new(Some(blocked));
        store.set_io_hook(move |phase| match phase {
            StoreIoCheckpoint::SnapshotRowsRead => {
                let gate = read_gate.lock().unwrap().take();
                if let Some((read, wait)) = gate {
                    read.send(()).unwrap();
                    let _ = wait.recv_timeout(Duration::from_secs(20));
                }
            }
            StoreIoCheckpoint::PublishGateContended => {
                if let Some(blocked) = blocked.lock().unwrap().take() {
                    blocked.send(()).unwrap();
                }
            }
            _ => {}
        });
        let (ready, prepared) = tokio::sync::oneshot::channel();
        let (release_write, wait_write) = std::sync::mpsc::channel();
        let write_gate = Mutex::new(Some((ready, wait_write)));
        store.set_commit_hook(move |_, phase| {
            if phase == CommitCheckpoint::AfterBlockInstallBeforeHeadSwitch {
                let gate = write_gate.lock().unwrap().take();
                if let Some((ready, wait)) = gate {
                    ready.send(()).unwrap();
                    let _ = wait.recv_timeout(Duration::from_secs(20));
                }
            }
        });
        let pending = {
            let (endpoint, a, raw) = (endpoint.clone(), a.clone(), raw.clone());
            tokio::spawn(async move { bind(&endpoint, &a, "/second", &raw).await })
        };
        tokio::time::timeout(Duration::from_secs(5), prepared)
            .await
            .unwrap()
            .unwrap();
        let snapshot = {
            let endpoint = endpoint.clone();
            let body = if list {
                "{}".into()
            } else {
                json!({"rootId":a}).to_string()
            };
            tokio::spawn(async move { request(&endpoint, "POST", route, &body).await })
        };
        tokio::time::timeout(Duration::from_secs(5), reading)
            .await
            .unwrap()
            .unwrap();
        release_write.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), contention)
            .await
            .unwrap()
            .unwrap();
        let (code, kernel_snapshot) = request(endpoint, "POST", "/v2/kernel/inspect", "{}").await;
        assert_eq!(code, 200);
        assert!(kernel_snapshot.get("headCid").is_none());
        assert_eq!(kernel_snapshot["cursor"], b1["cursor"]);
        release_read.send(()).unwrap();
        let (code, snapshot) = snapshot.await.unwrap();
        assert_eq!(code, 200);
        assert_eq!(snapshot["cursor"], b1["cursor"]);
        if list {
            for commit in [&a1, &b1] {
                let record = snapshot["roots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|row| row["rootId"] == commit["rootId"])
                    .unwrap();
                assert_eq!(record["headCid"], commit["headCid"]);
            }
        } else {
            assert_eq!(snapshot["headCid"], a1["headCid"]);
        }
        let a2 = pending.await.unwrap();
        let b2 = bind(endpoint, &b, "/other-second", &raw).await;
        assert_eq!(a2["previousHead"], a1["headCid"]);
        assert_eq!(b2["previousHead"], b1["headCid"]);

        let query = format!(
            "/v2/events?topics=content.*,content.headChanged&sessions=*&roots={}",
            a.as_str().unwrap()
        );
        let mut streams = Vec::new();
        for baseline in [&snapshot, &kernel_snapshot] {
            let (headers, mut stream) = start_get(
                endpoint,
                &query,
                &format!(
                    "Last-Event-ID: {}\r\n",
                    baseline["cursor"].as_str().unwrap()
                ),
            )
            .await;
            assert_eq!(status(&headers), 200);
            assert_sse(
                &mut stream,
                &a2["cursor"],
                "content.headChanged",
                &head_event(&a2),
            )
            .await;
            assert_sse(&mut stream, &b2["cursor"], "events.checkpoint", &json!({})).await;
            streams.push(stream);
        }
        let _hidden = bind(endpoint, &b, "/other-last", &raw).await;
        let a3 = bind(endpoint, &a, "/last", &raw).await;
        assert_eq!(a3["previousHead"], a2["headCid"]);
        for stream in &mut streams {
            assert_sse(
                stream,
                &a3["cursor"],
                "content.headChanged",
                &head_event(&a3),
            )
            .await;
        }
        drop(streams);
        kernel.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn v2_root_create_projects_initial_directory_and_graph_errors() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = start_kernel(KernelConfig::new(tmp.path().join("wb")))
        .await
        .unwrap();
    let store = kernel.content_store();
    let raw = store.put_raw_block(b"initial child").unwrap().cid;
    let bind = json!({"rootId":"main","expectedHead":null,"changes":[
        {"kind":"bind","path":"/child","cid":raw,"expect":{"kind":"any"}}
    ]});
    let (code, commit) = request(
        kernel.endpoint(),
        "POST",
        "/v2/content/commit",
        &bind.to_string(),
    )
    .await;
    assert_eq!(code, 200, "{commit}");
    let create = |cid: &Value| {
        let body = json!({"initialCid":cid,"ttlMs":null}).to_string();
        let endpoint = kernel.endpoint();
        async move { request(endpoint, "POST", "/v2/root/create", &body).await }
    };
    let (code, created) = create(&commit["headCid"]).await;
    assert_eq!(code, 200, "{created}");
    assert_eq!(created["headCid"], commit["headCid"]);
    assert_eq!(created["cursor"], commit["cursor"]);

    let (code, error) = create(&json!(raw)).await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (422, &json!("content.wrongKind"))
    );
    let missing = json!("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku");
    let (code, error) = create(&missing).await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (404, &json!("content.notFound"))
    );
    let bad =
        ipab_store::unixfs::dir::encode_directory(&[ipab_store::unixfs::dir::DirEntryInput {
            name: "child".into(),
            cid: raw.clone(),
            tsize: 1,
        }])
        .unwrap();
    let mut car = Vec::new();
    ipab_store::car::write_car_v1(
        &bad.root_cid,
        &[(bad.root_cid.clone(), bad.root_bytes)],
        &mut car,
    )
    .unwrap();
    assert_eq!(
        store.upload_car(car.as_slice()).unwrap_err().code(),
        ipab_protocol::ErrorCode::ContentInvalidGraph
    );
    let (code, error) = create(&json!(bad.root_cid)).await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (422, &json!("content.invalidGraph"))
    );
    let corrupt = b"corrupted bytes";
    store.corrupt_block_on_disk(&raw, corrupt).unwrap();
    let (code, error) = create(&commit["headCid"]).await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (422, &json!("content.digestMismatch"))
    );

    let state = kernel.state_dir().join("content").join("blocks");
    let cid = raw.as_str();
    let file = std::fs::read_dir(state.join(&cid[cid.len() - 2..]))
        .unwrap()
        .map(Result::unwrap)
        .find(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with(&format!("{cid}_"))
        })
        .unwrap();
    std::fs::remove_file(file.path()).unwrap();
    let (code, error) = create(&commit["headCid"]).await;
    assert_eq!(
        (code, &error["error"]["code"]),
        (409, &json!("content.incomplete"))
    );
    assert_eq!(
        error["error"]["detail"],
        json!({"kind":"missing","cids":[raw]})
    );
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn v2_http_root_lane_is_distinct_from_the_global_slow_pool() {
    use ipab_store::commit::CommitCheckpoint;
    use std::{sync::Mutex, time::Duration};

    for (expanded, admitted, status, error) in [
        (false, 32, 503, "kernel.busy"),
        (true, 65, 429, "root.busy"),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let mut config = KernelConfig::new(tmp.path().join("wb"));
        if expanded {
            config.max_slow_ops = 66;
        }
        let kernel = start_kernel(config).await.unwrap();
        let endpoint = kernel.endpoint().clone();
        let store = kernel.content_store();
        let raw = store.put_raw_block(b"lane test").unwrap().cid;
        let (queued, mut entries) = tokio::sync::mpsc::unbounded_channel();
        let (release, gate) = std::sync::mpsc::channel();
        let gate = Mutex::new(Some(gate));
        store.set_commit_hook(move |id, phase| {
            assert_eq!(id, "main");
            if phase == CommitCheckpoint::Queued {
                queued.send(()).unwrap();
                let blocker = gate.lock().unwrap().take();
                if let Some(blocker) = blocker {
                    let _ = blocker.recv_timeout(Duration::from_secs(30));
                }
            }
        });
        let mut pending = tokio::task::JoinSet::new();
        for i in 0..admitted {
            let endpoint = endpoint.clone();
            let body = json!({"rootId":"main","expectedHead":null,"changes":[
                {"kind":"bind","path":format!("/item-{i}"),"cid":raw,"expect":{"kind":"any"}}
            ]})
            .to_string();
            pending.spawn(
                async move { request(&endpoint, "POST", "/v2/content/commit", &body).await },
            );
            tokio::time::timeout(Duration::from_secs(5), entries.recv())
                .await
                .unwrap()
                .unwrap();
        }
        let body = json!({"rootId":"main","expectedHead":null,"changes":[
            {"kind":"bind","path":"/overflow","cid":raw,"expect":{"kind":"any"}}
        ]})
        .to_string();
        let (code, reply) = tokio::time::timeout(
            Duration::from_secs(5),
            request(&endpoint, "POST", "/v2/content/commit", &body),
        )
        .await
        .unwrap();
        assert_eq!((code, &reply["error"]["code"]), (status, &json!(error)));
        assert_eq!(reply["error"]["detail"], Value::Null);
        assert_eq!(
            request(&endpoint, "POST", "/v2/kernel/ping", "{}").await,
            (200, json!({}))
        );
        release.send(()).unwrap();
        while let Some(done) = pending.join_next().await {
            let (code, reply) = done.unwrap();
            assert_eq!(code, 200, "{reply}");
        }
        kernel.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn v2_lease_renewal_never_shortens_and_expired_roots_are_not_visible() {
    use ipab_kernel::StoreClockHook;
    use ipab_store::gc::ManualClock;
    use std::{sync::Arc, time::Duration};

    let tmp = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::new(1_750_000_000_000));
    let mut config = KernelConfig::new(tmp.path().join("wb"));
    config.store_clock = Some(StoreClockHook(clock.clone()));
    let kernel = start_kernel(config).await.unwrap();
    let endpoint = kernel.endpoint();
    for input in [
        r#"{"initialCid":null}"#,
        r#"{"initialCid":null,"ttlMs":null,"rootId":"main"}"#,
        r#"{"initialCid":null,"ttlMs":null,"instanceId":"x"}"#,
        r#"{"initialCid":null,"ttlMs":999}"#,
        r#"{"initialCid":null,"ttlMs":900001}"#,
        r#"{"initialCid":null,"ttlMs":1000.5}"#,
    ] {
        assert_eq!(
            request(endpoint, "POST", "/v2/root/create", input).await.0,
            400
        );
    }
    for (path, body) in [
        ("/v2/root/renew", r#"{"rootId":"main","ttlMs":1000}"#),
        ("/v2/root/delete", r#"{"rootId":"main"}"#),
    ] {
        let (status, error) = request(endpoint, "POST", path, body).await;
        assert_eq!(
            (status, &error["error"]["code"]),
            (409, &json!("root.immutable"))
        );
    }
    let (status, root) = request(
        endpoint,
        "POST",
        "/v2/root/create",
        r#"{"initialCid":null,"ttlMs":1000}"#,
    )
    .await;
    assert_eq!(status, 200);
    clock.advance(Duration::from_millis(500));
    let renew = |ttl| json!({"rootId":root["rootId"],"ttlMs":ttl}).to_string();
    let (status, extended) = request(endpoint, "POST", "/v2/root/renew", &renew(900000)).await;
    assert_eq!(status, 200);
    assert!(extended["expiresAt"].as_str() > root["expiresAt"].as_str());
    assert_eq!(
        request(endpoint, "POST", "/v2/root/renew", &renew(1000)).await,
        (200, extended)
    );
    clock.advance(Duration::from_millis(900000));
    let id = json!({"rootId":root["rootId"]}).to_string();
    let (status, error) = request(endpoint, "POST", "/v2/root/inspect", &id).await;
    assert_eq!(
        (status, &error["error"]["code"]),
        (404, &json!("root.notFound"))
    );
    let (_, list) = request(endpoint, "POST", "/v2/root/list", "{}").await;
    assert_eq!(list["roots"].as_array().unwrap().len(), 1);
    assert_eq!(list["roots"][0]["rootId"], "main");
    assert_eq!(list["cursor"], root["cursor"]);
    kernel.shutdown().await.unwrap();
}

#[tokio::test]
async fn v2_concurrent_create_reports_root_limit_for_the_losing_request() {
    use ipab_protocol::v2::MAX_ROOTS;
    use ipab_store::{ContentStore, StoreConfig};

    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("wb");
    {
        let store = ContentStore::open(StoreConfig::new(state.join("content"))).unwrap();
        for _ in 1..MAX_ROOTS - 1 {
            store.root_create(None, None).unwrap();
        }
    }
    let kernel = start_kernel(KernelConfig::new(state)).await.unwrap();
    let endpoint = kernel.endpoint();
    let create = || {
        request(
            endpoint,
            "POST",
            "/v2/root/create",
            r#"{"initialCid":null,"ttlMs":null}"#,
        )
    };
    let (a, b) = tokio::join!(create(), create());
    let (winner, loser) = if a.0 == 200 { (a, b) } else { (b, a) };
    assert_eq!(winner.0, 200);
    assert_eq!(loser.0, 429);
    assert_eq!(loser.1["error"]["code"], "root.limit");
    let (status, list) = request(endpoint, "POST", "/v2/root/list", "{}").await;
    assert_eq!(status, 200);
    let roots = list["roots"].as_array().unwrap();
    assert_eq!(roots.len(), MAX_ROOTS);
    assert!(roots
        .windows(2)
        .all(|pair| { pair[0]["rootId"].as_str().unwrap() < pair[1]["rootId"].as_str().unwrap() }));
    kernel.shutdown().await.unwrap();
}
