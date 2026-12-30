//! Phase 5 TDD Suite 2: Strict local HTTP/1.1 subset framing, routing, limits, and JSON validation.
//! Covers test-plan rows HTTP-01–07, HTTP-12–13.

#![cfg(unix)]

mod common;

use ipab_kernel::{KernelConfig, KernelDaemon};
use ipab_protocol::{ErrorCode, MAX_CONTROL_REQUEST_BYTES, MAX_HEADER_BYTES};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

const PING: &[u8] = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";

#[tokio::test]
async fn http_08_10_recheck_every_header_and_reclaim_idle_controls() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = KernelConfig::new(tmp.path().join("wb"));
    cfg.idle_control_timeout = Duration::from_millis(150);
    let daemon = KernelDaemon::start(cfg).await.unwrap();
    let mut client = UnixStream::connect(daemon.endpoint().path()).await.unwrap();
    for _ in 0..2 {
        client.write_all(PING).await.unwrap();
        assert_eq!(common::read_http_response(&mut client).await.status, 200);
    }
    client.write_all(b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}").await.unwrap();
    let bad = common::read_http_response(&mut client).await;
    assert_eq!(bad.status, 400);
    assert_eq!(bad.failure().error.code, ErrorCode::ProtocolInvalidRequest);
    let mut idle = UnixStream::connect(daemon.endpoint().path()).await.unwrap();
    idle.write_all(PING).await.unwrap();
    assert_eq!(common::read_http_response(&mut idle).await.status, 200);
    let eof = tokio::time::timeout(Duration::from_secs(2), idle.read(&mut [0]))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(eof, 0);
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn http_10_11_timeouts_busy_and_reserved_ping() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = KernelConfig::new(tmp.path().join("wb"));
    cfg.header_read_timeout = Duration::from_millis(150);
    cfg.max_short_control = 0;
    let daemon = KernelDaemon::start(cfg).await.unwrap();
    let busy = common::post_raw(
        daemon.endpoint(),
        "/v2/kernel/inspect",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(busy.status, 503);
    assert_eq!(busy.failure().error.code, ErrorCode::KernelBusy);
    for request in [&PING[..10], &PING[..PING.len() - 1]] {
        let response = common::send_raw_http(daemon.endpoint(), request).await;
        assert_eq!(response.status, 408);
        assert_eq!(response.failure().error.code, ErrorCode::ProtocolTimeout);
    }
    assert_eq!(
        common::send_raw_http(daemon.endpoint(), PING).await.status,
        200
    );
    daemon.shutdown().await.unwrap();
}

#[tokio::test]
async fn http_03_07_reject_encoded_body_and_upload_trailers() {
    let tmp = tempfile::tempdir().unwrap();
    let daemon = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .unwrap();
    let encoded = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 2\r\n\r\n{}";
    assert_eq!(
        common::send_raw_http(daemon.endpoint(), encoded)
            .await
            .status,
        415
    );
    for (end, status) in [("\r\n", 200), ("X-Trailer: forbidden\r\n\r\n", 400)] {
        let upload = format!("POST /v2/content/file HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n{end}");
        assert_eq!(
            common::send_raw_http(daemon.endpoint(), upload.as_bytes())
                .await
                .status,
            status
        );
    }
    daemon.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn http_01_unknown_route_returns_404_and_no_store() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    let resp = common::post_raw(
        running.endpoint(),
        "/v2/does/notExist",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(resp.status, 404);
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    assert_eq!(resp.failure().error.code, ErrorCode::ProtocolUnknownRoute);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_01_wrong_method_returns_405_with_allow_header() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    // GET on a POST-only control route -> 405 + Allow: POST
    let resp1 = common::get_raw(running.endpoint(), "/v2/kernel/ping", &[]).await;
    assert_eq!(resp1.status, 405);
    assert_eq!(resp1.header("cache-control"), Some("no-store"));
    assert_eq!(resp1.header("allow"), Some("POST"));
    assert_eq!(resp1.failure().error.code, ErrorCode::ProtocolWrongMethod);

    // DELETE on /v2/content/file -> 405 + Allow: GET, POST
    let raw_del =
        b"DELETE /v2/content/file HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let resp2 = common::send_raw_http(running.endpoint(), raw_del).await;
    assert_eq!(resp2.status, 405);
    assert_eq!(resp2.header("allow"), Some("GET, POST"));
    assert_eq!(resp2.failure().error.code, ErrorCode::ProtocolWrongMethod);

    // POST on GET-only /v2/events -> 405 + Allow: GET
    let resp3 = common::post_raw(
        running.endpoint(),
        "/v2/events?topics=*&sessions=*&roots=*",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(resp3.status, 405);
    assert_eq!(resp3.header("allow"), Some("GET"));
    assert_eq!(resp3.failure().error.code, ErrorCode::ProtocolWrongMethod);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_03_unsupported_media_type_returns_415() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    let r1 = common::post_raw(running.endpoint(), "/v2/kernel/ping", "text/plain", b"{}").await;
    assert_eq!(r1.status, 415);
    assert_eq!(r1.failure().error.code, ErrorCode::ProtocolUnsupportedMedia);

    let r2 = common::post_raw(
        running.endpoint(),
        "/v2/content/file",
        "application/json",
        b"{}",
    )
    .await;
    assert_eq!(r2.status, 415);
    assert_eq!(r2.failure().error.code, ErrorCode::ProtocolUnsupportedMedia);

    let r3 = common::post_raw(
        running.endpoint(),
        "/v2/content/car",
        "application/octet-stream",
        b"",
    )
    .await;
    assert_eq!(r3.status, 415);
    assert_eq!(r3.failure().error.code, ErrorCode::ProtocolUnsupportedMedia);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_04_strict_json_rejects_duplicate_keys_bom_and_unknown_fields() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    // Duplicate JSON key
    let r_dup = common::post_raw(
        running.endpoint(),
        "/v2/content/inspect",
        "application/json",
        br#"{"target":{"rootId":"main","path":"/"},"target":{"rootId":"main","path":"/"}}"#,
    )
    .await;
    assert_eq!(r_dup.status, 400);
    assert_eq!(
        r_dup.failure().error.code,
        ErrorCode::ProtocolInvalidRequest
    );

    // UTF-8 BOM prefix
    let mut bom_body = vec![0xEF, 0xBB, 0xBF];
    bom_body.extend_from_slice(b"{}");
    let r_bom = common::post_raw(
        running.endpoint(),
        "/v2/kernel/ping",
        "application/json",
        &bom_body,
    )
    .await;
    assert_eq!(r_bom.status, 400);
    assert_eq!(
        r_bom.failure().error.code,
        ErrorCode::ProtocolInvalidRequest
    );

    // Unknown field on closed object
    let r_unknown = common::post_raw(
        running.endpoint(),
        "/v2/kernel/ping",
        "application/json",
        br#"{"extra":true}"#,
    )
    .await;
    assert_eq!(r_unknown.status, 400);
    assert_eq!(
        r_unknown.failure().error.code,
        ErrorCode::ProtocolInvalidRequest
    );

    // Empty body instead of `{}`
    let r_empty = common::post_raw(
        running.endpoint(),
        "/v2/kernel/ping",
        "application/json",
        b"",
    )
    .await;
    assert_eq!(r_empty.status, 400);
    assert_eq!(
        r_empty.failure().error.code,
        ErrorCode::ProtocolInvalidRequest
    );

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_05_oversized_headers_return_431() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    let huge_val = "a".repeat(MAX_HEADER_BYTES + 1024);
    let raw = format!(
        "POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nX-Huge: {huge_val}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let resp = common::send_raw_http(running.endpoint(), raw.as_bytes()).await;
    assert_eq!(resp.status, 431);
    assert_eq!(
        resp.failure().error.code,
        ErrorCode::ProtocolHeadersTooLarge
    );

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_06_oversized_control_body_returns_413() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    // Control JSON body exceeding 2 MiB must be rejected with 413 protocol.tooLarge.
    let over_len = MAX_CONTROL_REQUEST_BYTES + 64;
    let body = vec![b' '; over_len];
    let resp = common::post_raw(
        running.endpoint(),
        "/v2/kernel/ping",
        "application/json",
        &body,
    )
    .await;
    assert_eq!(resp.status, 413);
    assert_eq!(resp.failure().error.code, ErrorCode::ProtocolTooLarge);

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_07_ambiguous_framing_and_chunked_json_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    // Duplicate Content-Length
    let dup_cl = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    if let Some(resp) = common::try_send_raw_http(running.endpoint(), dup_cl).await {
        assert_eq!(resp.status, 400);
        assert_eq!(resp.failure().error.code, ErrorCode::ProtocolInvalidRequest);
    }

    // Both Content-Length and Transfer-Encoding
    let cl_te = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    if let Some(resp) = common::try_send_raw_http(running.endpoint(), cl_te).await {
        assert_eq!(resp.status, 400);
        assert_eq!(resp.failure().error.code, ErrorCode::ProtocolInvalidRequest);
    }

    // Chunked JSON control request (ABI §2.2 forbids chunked for JSON controls)
    let chunked_json = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n";
    if let Some(resp) = common::try_send_raw_http(running.endpoint(), chunked_json).await {
        assert_eq!(resp.status, 400);
        assert_eq!(resp.failure().error.code, ErrorCode::ProtocolInvalidRequest);
    }

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn http_02_unknown_and_duplicate_query_params_rejected() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let running = KernelDaemon::start(KernelConfig::new(tmp.path().join("wb")))
        .await
        .expect("start daemon");

    let r1 = common::get_raw(
        running.endpoint(),
        "/v2/content/file?rootId=main&path=/&extra=1",
        &[],
    )
    .await;
    assert_eq!(r1.status, 400);
    assert_eq!(r1.failure().error.code, ErrorCode::ProtocolInvalidRequest);

    let r2 = common::get_raw(
        running.endpoint(),
        "/v2/events?topics=*&topics=*&sessions=*&roots=*",
        &[],
    )
    .await;
    assert_eq!(r2.status, 400);
    assert_eq!(r2.failure().error.code, ErrorCode::ProtocolInvalidRequest);

    running.shutdown().await.expect("shutdown");
}
