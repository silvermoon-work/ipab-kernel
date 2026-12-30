use ipab_kernel::{ipc::Endpoint, KernelConfig, KernelDaemon};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

#[path = "common/v2_downloads.rs"]
mod downloads;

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
    let kernel = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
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
        ("POST", "/v2/gc/run"),
        ("POST", "/v2/kernel/%70ing"),
        ("PUT", "/v2/Kernel/ping?bad=%xx"),
        ("GET", "/v2/kernel//ping?bad=%xx"),
    ] {
        let (status, error) = request(endpoint, method, path, "{}").await;
        assert_eq!(status, 404, "{path}: {error}");
        assert_eq!(error["error"]["code"], "protocol.unknownRoute");
    }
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
    let kernel = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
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

fn head_event(commit: &Value) -> Value {
    json!({"rootId":commit["rootId"],"previousHead":commit["previousHead"],"headCid":commit["headCid"]})
}

#[tokio::test]
async fn v2_http_snapshots_serialize_with_switches_and_replay_into_live() {
    use ipab_store::{commit::CommitCheckpoint, StoreIoCheckpoint};
    use std::{sync::Mutex, time::Duration};

    for (route, list) in [("/v2/root/inspect", false), ("/v2/root/list", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let kernel = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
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
    let kernel = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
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
        let kernel = KernelDaemon::start(config).await.unwrap();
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
    let kernel = KernelDaemon::start(config).await.unwrap();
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
    let kernel = KernelDaemon::start(KernelConfig::new(state)).await.unwrap();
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
