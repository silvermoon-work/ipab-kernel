use ipab_kernel::{ipc::Endpoint, KernelConfig, KernelDaemon};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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

async fn request(endpoint: &Endpoint, method: &str, target: &str, body: &str) -> (u16, Value) {
    #[cfg(unix)]
    let mut stream = tokio::net::UnixStream::connect(endpoint.path())
        .await
        .unwrap();
    #[cfg(windows)]
    let mut stream = connect_pipe(endpoint).await;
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
    if status >= 400 {
        ipab_protocol::v2::failure(status, body.as_bytes()).unwrap();
    }
    (status, serde_json::from_str(body).unwrap())
}

#[tokio::test]
async fn only_v2_and_root_snapshots_use_the_closed_wire_contract() {
    let tmp = tempfile::tempdir().unwrap();
    let kernel = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .unwrap();
    let endpoint = kernel.endpoint();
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
    for target in [
        "/v2/content/file?rootId=main",
        "/v2/content/car?root=&path=%2F",
        "/v2/content/car?rootId=main&cid=x&path=%2F",
        "/v2/content/file?rootId=main&path=%252F",
        "/v2/content/file?rootId=main&%72ootId=main&path=%2F",
        "/v2/content/car?rootId=main&path=%FF",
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
    let roots = vec!["main"; 129].join(",");
    let (status, _) = request(
        kernel.endpoint(),
        "GET",
        &format!("/v2/events?topics=*&sessions=*&roots={roots}"),
        "",
    )
    .await;
    assert_eq!(status, 400);
    kernel.shutdown().await.unwrap();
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
