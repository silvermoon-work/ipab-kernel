//! ABI §9 Suite 1 — Hardened IPC, Isolation, Strict HTTP/1.1 Framing, and Bounded-Memory Streaming.
//!
//! Pure black-box conformance tests spawning the real compiled `ipab-kernel` binary.

mod common;

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use common::{
    connect_ipc, derive_endpoint_path, get_file_stream_digest, get_raw,
    post_chunked_deterministic_file, post_control, post_raw, send_raw_http, try_send_raw_http,
    DaemonProcess, SpawnOptions, WorkspaceTempDir,
};
use ipab_protocol::v2::{ContentCommitRequest, ContentCommitResponse, KernelInfo};
use ipab_protocol::{Change, Condition, Empty, ErrorCode, Path as IpabPath, Receipt};
use tokio::io::AsyncWriteExt;

#[tokio::test]
async fn ipc_01_02_03_deterministic_endpoint_hardening_and_exclusive_lock() {
    let tmp = WorkspaceTempDir::new("s1-ipc-lock");
    let state_dir = tmp.path().join("nested").join("wb-alpha");

    let daemon = DaemonProcess::spawn(SpawnOptions::new(&state_dir)).await;

    // Independent ABI §2.1 endpoint derivation must match the live endpoint.
    let expected_endpoint = derive_endpoint_path(&state_dir);
    assert_eq!(daemon.socket_path(), expected_endpoint.as_path());

    #[cfg(unix)]
    {
        assert!(expected_endpoint.exists(), "derived UDS must exist");

        // Verify 0700 state directory hardening and 0600 socket permissions.
        let dir_mode = fs::metadata(&state_dir)
            .expect("stat state_dir")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "state directory must be hardened to 0700");

        let sock_mode = fs::metadata(&expected_endpoint)
            .expect("stat socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600, "UDS socket must be hardened to 0600");
    }

    // Second daemon on exact same state directory must fail without disturbing winner.
    let (status1, _stderr1) = DaemonProcess::spawn_expect_failure(&SpawnOptions::new(&state_dir));
    assert!(
        !status1.success(),
        "second ipab-kernel on same state_dir must fail"
    );

    // Second daemon via symlink alias to the same state directory must also fail (Unix).
    #[cfg(unix)]
    {
        let alias = tmp.path().join("wb-alpha-alias");
        std::os::unix::fs::symlink(&state_dir, &alias).expect("create symlink alias");
        let (status2, _stderr2) = DaemonProcess::spawn_expect_failure(&SpawnOptions::new(&alias));
        assert!(
            !status2.success(),
            "second ipab-kernel via symlink alias must fail"
        );
    }

    #[cfg(windows)]
    {
        let alias = state_dir.join("..").join("wb-alpha");
        assert_eq!(derive_endpoint_path(&alias), expected_endpoint);
        let (status, _) = DaemonProcess::spawn_expect_failure(&SpawnOptions::new(alias));
        assert!(!status.success(), "alias must not create a second writer");
    }

    // Winner must still be healthy and responsive.
    let _: Empty = post_control(daemon.socket_path(), "/v2/kernel/ping", &Empty {}).await;
}

#[tokio::test]
async fn ipc_05_multi_instance_isolation() {
    let tmp = WorkspaceTempDir::new("s1-multi");
    let dir_a = tmp.path().join("deep/a/wb");
    let dir_b = tmp.path().join("deep/b/wb");

    let daemon_a = DaemonProcess::spawn(SpawnOptions::new(&dir_a)).await;
    let daemon_b = DaemonProcess::spawn(SpawnOptions::new(&dir_b)).await;
    assert_ne!(daemon_a.socket_path(), daemon_b.socket_path());

    let info_a: KernelInfo =
        post_control(daemon_a.socket_path(), "/v2/kernel/inspect", &Empty {}).await;
    let info_a_root: ipab_protocol::v2::RootSnapshot = post_control(
        daemon_a.socket_path(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    let info_b: KernelInfo =
        post_control(daemon_b.socket_path(), "/v2/kernel/inspect", &Empty {}).await;
    let info_b_root: ipab_protocol::v2::RootSnapshot = post_control(
        daemon_b.socket_path(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_ne!(info_a.device_id, info_b.device_id);
    assert_ne!(info_a.cursor.boot(), info_b.cursor.boot());

    // Mutate HEAD on A only; B's HEAD must remain untouched.
    let r: Receipt = post_raw(
        daemon_a.socket_path(),
        "/v2/content/file",
        "application/octet-stream",
        b"only-in-workbench-a",
    )
    .await
    .json();
    let commit_a: ContentCommitResponse = post_control(
        daemon_a.socket_path(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: Some(info_a_root.head_cid),
            changes: vec![Change::Bind {
                path: IpabPath::parse("/a.txt").unwrap(),
                cid: r.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let info_b_after: ipab_protocol::v2::RootSnapshot = post_control(
        daemon_b.socket_path(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_b_after.head_cid, info_b_root.head_cid);
    assert_ne!(info_b_after.head_cid, commit_a.head_cid);

    // Stop A; B must stay completely operational.
    let exit_a = daemon_a.graceful_shutdown().await;
    #[cfg(unix)]
    assert!(exit_a.success(), "daemon A should exit cleanly on SIGTERM");
    #[cfg(windows)]
    let _ = exit_a;
    let _: Empty = post_control(daemon_b.socket_path(), "/v2/kernel/ping", &Empty {}).await;
}

#[tokio::test]
async fn ipc_06_07_08_strict_http11_errors_fragmentation_and_truncated_upload() {
    let tmp = WorkspaceTempDir::new("s1-http");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path();

    // Fragmented writes across arbitrary byte boundaries must still succeed.
    {
        let mut stream = connect_ipc(sock).await.expect("connect IPC");
        let req = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
        for chunk in req.chunks(3) {
            stream.write_all(chunk).await.expect("write fragment");
            stream.flush().await.expect("flush fragment");
        }
        let resp = common::read_http_response(&mut stream).await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("cache-control"), Some("no-store"));
    }

    // 404 Not Found
    let r404 = post_raw(sock, "/v2/no/such/method", "application/json", b"{}").await;
    assert_eq!(r404.status, 404);
    assert_eq!(r404.failure().error.code, ErrorCode::ProtocolUnknownRoute);

    // 405 Method Not Allowed
    let r405 = get_raw(sock, "/v2/kernel/ping", &[]).await;
    assert_eq!(r405.status, 405);
    assert_eq!(r405.failure().error.code, ErrorCode::ProtocolWrongMethod);

    // 415 Unsupported Media Type
    let r415 = post_raw(sock, "/v2/kernel/ping", "text/plain", b"{}").await;
    assert_eq!(r415.status, 415);
    assert_eq!(
        r415.failure().error.code,
        ErrorCode::ProtocolUnsupportedMedia
    );

    // 413 Payload Too Large (> 2 MiB JSON control request)
    let big_body = vec![b' '; 2 * 1024 * 1024 + 64];
    let r413 = post_raw(sock, "/v2/kernel/ping", "application/json", &big_body).await;
    assert_eq!(r413.status, 413);
    assert_eq!(r413.failure().error.code, ErrorCode::ProtocolTooLarge);

    // 431 Request Header Fields Too Large (> 32 KiB headers)
    let huge_hdr = "X".repeat(33 * 1024);
    let raw_431 = format!(
        "POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nX-Pad: {huge_hdr}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let r431 = send_raw_http(sock, raw_431.as_bytes()).await;
    assert_eq!(r431.status, 431);
    assert_eq!(
        r431.failure().error.code,
        ErrorCode::ProtocolHeadersTooLarge
    );

    // 400 Bad Request: duplicate Content-Length
    let dup_cl = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    if let Some(resp) = try_send_raw_http(sock, dup_cl).await {
        assert_eq!(resp.status, 400);
    }

    // 400 Bad Request: Content-Length + Transfer-Encoding together
    let cl_te = b"POST /v2/content/file HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nhi\r\n0\r\n\r\n";
    if let Some(resp) = try_send_raw_http(sock, cl_te).await {
        assert_eq!(resp.status, 400);
    }

    // 400 Bad Request: chunked control JSON rejected per ABI §2.2
    let chunked_ctrl = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    let resp_cc = send_raw_http(sock, chunked_ctrl).await;
    assert_eq!(resp_cc.status, 400);

    // 400 Bad Request: closed JSON object rejects unknown field
    let unknown_field = post_raw(
        sock,
        "/v2/kernel/ping",
        "application/json",
        br#"{"unexpected":true}"#,
    )
    .await;
    assert_eq!(unknown_field.status, 400);
    assert_eq!(
        unknown_field.failure().error.code,
        ErrorCode::ProtocolInvalidRequest
    );

    // Truncated upload must never return a 200 receipt or mutate HEAD.
    let head_before: ipab_protocol::v2::RootSnapshot = post_control(
        sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    {
        let mut stream = connect_ipc(sock).await.expect("connect IPC");
        let partial = b"POST /v2/content/file HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nContent-Length: 4096\r\nConnection: close\r\n\r\nonly-partial-bytes";
        stream.write_all(partial).await.expect("write partial");
        let _ = stream.flush().await;
        #[cfg(unix)]
        {
            stream.shutdown().await.expect("close before completion");
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                common::try_read_http_response(&mut stream),
            )
            .await
            .expect("truncated upload must be rejected or closed promptly");
            if let Ok(response) = response {
                assert_ne!(response.status, 200, "truncated upload must not succeed");
            }
        }
        #[cfg(windows)]
        {
            // Named Pipes do not support TCP-style half-close; dropping the handle
            // immediately closes the pipe before Content-Length is satisfied.
            drop(stream);
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    }
    let head_after: ipab_protocol::v2::RootSnapshot = post_control(
        sock,
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(head_before.head_cid, head_after.head_cid);
}

#[tokio::test]
async fn ipc_10_bounded_memory_multi_mib_streaming_upload_and_download() {
    let tmp = WorkspaceTempDir::new("s1-stream-8m");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path().to_path_buf();

    const SIZE_BYTES: u64 = 8 * 1024 * 1024; // 8 MiB unique non-deduplicating stream
    let ping_sock = sock.clone();
    let ping_task = tokio::spawn(async move {
        for _ in 0..5 {
            let _: Empty = post_control(&ping_sock, "/v2/kernel/ping", &Empty {}).await;
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });

    let (receipt, upload_sha256) =
        post_chunked_deterministic_file(&sock, SIZE_BYTES, 64 * 1024, 7).await;
    ping_task.await.expect("concurrent pings succeeded");

    let _: ContentCommitResponse = post_control(
        &sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/stream-8m.bin").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let (status, downloaded_bytes, download_sha256) =
        get_file_stream_digest(&sock, "/v2/content/file?rootId=main&path=%2Fstream-8m.bin").await;
    assert_eq!(status, 200);
    assert_eq!(downloaded_bytes, SIZE_BYTES);
    assert_eq!(download_sha256, upload_sha256);
}

struct EarlyCloseMockStream {
    write_limit: usize,
    written: usize,
    write_err_kind: std::io::ErrorKind,
    response: Vec<u8>,
    read_pos: usize,
}

impl tokio::io::AsyncRead for EarlyCloseMockStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let remaining = &self.response[self.read_pos..];
        let n = remaining.len().min(buf.remaining());
        buf.put_slice(&remaining[..n]);
        self.read_pos += n;
        std::task::Poll::Ready(Ok(()))
    }
}

impl tokio::io::AsyncWrite for EarlyCloseMockStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        if self.written >= self.write_limit {
            return std::task::Poll::Ready(Err(std::io::Error::new(
                self.write_err_kind,
                "peer closed socket after sending early HTTP error",
            )));
        }
        let n = (self.write_limit - self.written).min(buf.len());
        self.written += n;
        std::task::Poll::Ready(Ok(n))
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn send_raw_http_reads_early_error_response_on_not_connected_write() {
    let body = r#"{"error":{"code":"protocol.tooLarge","message":"too large","detail":null}}"#;
    let raw_response = format!(
        "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = EarlyCloseMockStream {
        write_limit: 8192,
        written: 0,
        write_err_kind: std::io::ErrorKind::NotConnected,
        response: raw_response.into_bytes(),
        read_pos: 0,
    };

    let big_req = vec![b'X'; 64 * 1024];
    let resp = common::send_raw_http_over_stream(&mut stream, &big_req).await;
    assert_eq!(resp.status, 413);
    assert_eq!(resp.failure().error.code, ErrorCode::ProtocolTooLarge);
}

#[tokio::test]
#[should_panic(expected = "no HTTP response was readable")]
async fn send_raw_http_still_panics_on_not_connected_without_response() {
    let mut stream = EarlyCloseMockStream {
        write_limit: 16,
        written: 0,
        write_err_kind: std::io::ErrorKind::NotConnected,
        response: Vec::new(),
        read_pos: 0,
    };

    let big_req = vec![b'X'; 1024];
    let _ = common::send_raw_http_over_stream(&mut stream, &big_req).await;
}

#[tokio::test]
#[ignore = "Opt-in 10 GiB ABI §9.1 stress profile (requires >= 12 GiB free disk); run with --ignored"]
async fn ipc_10_opt_in_10_gib_stress_transfer() {
    let tmp = WorkspaceTempDir::new("s1-stress-10g");
    let daemon = DaemonProcess::spawn(SpawnOptions::new(tmp.path().join("wb"))).await;
    let sock = daemon.socket_path().to_path_buf();

    const TEN_GIB: u64 = 10 * 1024 * 1024 * 1024;
    let (receipt, upload_sha256) =
        post_chunked_deterministic_file(&sock, TEN_GIB, 256 * 1024, 99).await;

    let _: ContentCommitResponse = post_control(
        &sock,
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/ten-gib.bin").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let (status, downloaded_bytes, download_sha256) =
        get_file_stream_digest(&sock, "/v2/content/file?rootId=main&path=%2Ften-gib.bin").await;
    assert_eq!(status, 200);
    assert_eq!(downloaded_bytes, TEN_GIB);
    assert_eq!(download_sha256, upload_sha256);
}
