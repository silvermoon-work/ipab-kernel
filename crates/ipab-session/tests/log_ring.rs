//! Phase 4 TDD integration tests — Section 5:
//! Bounded Binary Stderr Ring Buffer & `session.readLogs` (LG-01 .. LG-10).

mod common;

use std::time::Duration;

use common::{make_cid, text_payload, TestHarness, GENERAL_APP_MJS};
use ipab_protocol::{
    from_slice_strict, to_string_canonical, Cursor, ErrorCode, LogWindow, SessionReadLogsRequest,
    SessionRequestParams, SessionStartRequest, UInt, MAX_LOG_EVENT_BYTES, MAX_READ_LOGS_LIMIT, U64,
};
use ipab_session::{LogRing, SessionEvent};

fn dummy_cursor(seq: u64) -> Cursor {
    Cursor::new("93aaddbe-cd94-45ca-9bb2-b25d13b792b9", U64::new(seq)).unwrap()
}

/// LG-01: Empty stderr, arbitrary binary/NUL/invalid UTF-8 without LF, bounded 256 KiB storage.
#[test]
fn lg01_binary_non_utf8_and_bounded_capacity() {
    let mut ring = LogRing::new();
    assert_eq!(ring.capacity(), MAX_READ_LOGS_LIMIT as usize);
    assert_eq!(ring.first(), U64::ZERO);
    assert_eq!(ring.end(), U64::ZERO);

    let raw = vec![0x00, 0xff, 0xfe, 0x80, 0x81, 0x01, 0x02];
    let chunks = ring.append(&raw);
    assert_eq!(chunks.len(), 1);
    assert_eq!(chunks[0].0, U64::ZERO);
    assert_eq!(chunks[0].1.as_slice(), raw.as_slice());

    let win = ring
        .read(None, UInt::new(MAX_READ_LOGS_LIMIT), dummy_cursor(1))
        .unwrap();
    assert_eq!(win.first, U64::ZERO);
    assert_eq!(win.next, U64::new(raw.len() as u64));
    assert_eq!(win.end, U64::new(raw.len() as u64));
    assert_eq!(win.data.as_slice(), raw.as_slice());
}

/// LG-02: Wraparound preserves newest suffix in exact byte order; `first` advances, `end` is monotonic.
#[test]
fn lg02_wraparound_preserves_newest_suffix_and_monotonic_offsets() {
    let mut ring = LogRing::with_capacity(10, 4);

    // Append 6 bytes: [0..6]
    ring.append(&[0, 1, 2, 3, 4, 5]);
    assert_eq!(ring.first(), U64::new(0));
    assert_eq!(ring.end(), U64::new(6));

    // Append 8 more bytes: total 14 -> retains [4..14]
    ring.append(&[6, 7, 8, 9, 10, 11, 12, 13]);
    assert_eq!(ring.first(), U64::new(4));
    assert_eq!(ring.end(), U64::new(14));

    let win = ring.read(None, UInt::new(100), dummy_cursor(2)).unwrap();
    assert_eq!(win.first, U64::new(4));
    assert_eq!(win.next, U64::new(14));
    assert_eq!(win.end, U64::new(14));
    assert_eq!(win.data.as_slice(), &[4, 5, 6, 7, 8, 9, 10, 11, 12, 13]);

    // Single append larger than ring capacity (15 bytes) -> retains last 10 bytes [19..29]
    let big: Vec<u8> = (14u8..29u8).collect();
    ring.append(&big);
    assert_eq!(ring.first(), U64::new(19));
    assert_eq!(ring.end(), U64::new(29));
    let win2 = ring.read(None, UInt::new(100), dummy_cursor(3)).unwrap();
    assert_eq!(win2.data.as_slice(), &(19u8..29u8).collect::<Vec<_>>());
}

/// LG-03: Event slices are <= 16 KiB each and reconstruct exact stderr without gaps or duplication.
#[test]
fn lg03_event_slices_capped_at_16kib_and_reconstruct_exact_stream() {
    let mut ring = LogRing::with_capacity(262_144, MAX_LOG_EVENT_BYTES * 2);
    let payload: Vec<u8> = (0..(MAX_LOG_EVENT_BYTES * 2 + 123))
        .map(|i| (i % 251) as u8)
        .collect();

    let chunks = ring.append(&payload);
    assert_eq!(chunks.len(), 3);
    assert!(chunks.iter().all(|(_, b)| b.len() <= MAX_LOG_EVENT_BYTES));

    let mut reconstructed = Vec::new();
    let mut expected_off = 0u64;
    for (off, data) in chunks {
        assert_eq!(off.get(), expected_off);
        reconstructed.extend_from_slice(data.as_slice());
        expected_off += data.len() as u64;
    }
    assert_eq!(reconstructed, payload);
}

/// LG-04: `offset: null`, offset at `first`, mid-window, and at `end` (empty data, `next == end`).
#[test]
fn lg04_read_at_null_first_middle_and_end() {
    let mut ring = LogRing::with_capacity(16, 16);
    ring.append(b"abcdefghij");

    let w_null = ring.read(None, UInt::new(4), dummy_cursor(1)).unwrap();
    assert_eq!(w_null.first, U64::new(0));
    assert_eq!(w_null.next, U64::new(4));
    assert_eq!(w_null.end, U64::new(10));
    assert_eq!(w_null.data.as_slice(), b"abcd");

    let w_mid = ring
        .read(Some(U64::new(4)), UInt::new(3), dummy_cursor(2))
        .unwrap();
    assert_eq!(w_mid.next, U64::new(7));
    assert_eq!(w_mid.data.as_slice(), b"efg");

    let w_end = ring
        .read(Some(U64::new(10)), UInt::new(10), dummy_cursor(3))
        .unwrap();
    assert!(w_end.data.is_empty());
    assert_eq!(w_end.next, U64::new(10));
    assert_eq!(w_end.end, U64::new(10));
}

/// LG-05: Requested offset older than `first` clamps to `first` and signals gap via `first > offset` (NO `truncated` field!).
#[test]
fn lg05_old_offset_clamps_to_first_without_truncated_field() {
    let mut ring = LogRing::with_capacity(8, 8);
    ring.append(b"0123456789abcdef"); // 16 bytes -> first=8, end=16, data="89abcdef"

    let requested = U64::new(2);
    let win = ring
        .read(Some(requested), UInt::new(4), dummy_cursor(5))
        .unwrap();
    assert_eq!(win.first, U64::new(8));
    assert!(win.first > requested, "gap signaled by first > requested");
    assert_eq!(win.next, U64::new(12));
    assert_eq!(win.end, U64::new(16));
    assert_eq!(win.data.as_slice(), b"89ab");

    // Verify closed JSON wire shape has NO `truncated` field
    let wire = to_string_canonical(&win).unwrap();
    let v: serde_json::Value = serde_json::from_str(&wire).unwrap();
    let obj = v.as_object().unwrap();
    assert_eq!(obj.len(), 5);
    assert!(obj.get("truncated").is_none());
    let roundtrip: LogWindow = from_slice_strict(wire.as_bytes()).unwrap();
    assert_eq!(roundtrip, win);
}

/// LG-06: Offset > `end` returns 422 `session.invalidOffset`; malformed wire U64 returns 400.
#[test]
fn lg06_future_offset_returns_422_and_malformed_wire_offset_returns_400() {
    let mut ring = LogRing::with_capacity(16, 16);
    ring.append(b"hello");

    let err = ring
        .read(Some(U64::new(6)), UInt::new(10), dummy_cursor(1))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionInvalidOffset);
    assert_eq!(err.http_status(), 422);

    // Non-canonical / out-of-range wire U64 rejected at protocol boundary with 400
    for bad in ["01", "-1", "18446744073709551616", "abc"] {
        let e = U64::parse(bad).unwrap_err();
        assert_eq!(e.code(), ErrorCode::ProtocolInvalidRequest);
        assert_eq!(e.http_status(), 400);
    }
}

/// LG-07: Offset arithmetic crossing 32-bit, `2^53 - 1`, and `u64::MAX` boundaries stays exact.
#[test]
fn lg07_u64_offset_arithmetic_across_32bit_53bit_and_max() {
    // Crossing 2^32
    let mut r32 = LogRing::with_initial_offset(16, 16, (1u64 << 32) - 2);
    r32.append(b"abcd");
    assert_eq!(r32.end(), U64::new((1u64 << 32) + 2));

    // Crossing 2^53 - 1 (JSON safe integer max)
    let safe_max = 9_007_199_254_740_991u64;
    let mut r53 = LogRing::with_initial_offset(16, 16, safe_max - 2);
    r53.append(b"wxyz");
    let w53 = r53
        .read(Some(U64::new(safe_max - 2)), UInt::new(4), dummy_cursor(1))
        .unwrap();
    assert_eq!(w53.next, U64::new(safe_max + 2));
    assert_eq!(w53.end.to_decimal_string(), (safe_max + 2).to_string());

    // Reaching u64::MAX exactly
    let mut rmax = LogRing::with_initial_offset(16, 16, u64::MAX - 3);
    rmax.append(b"1234");
    assert_eq!(rmax.end(), U64::MAX);
    let wmax = rmax
        .read(Some(U64::new(u64::MAX - 3)), UInt::new(4), dummy_cursor(2))
        .unwrap();
    assert_eq!(wmax.next, U64::MAX);
    assert_eq!(wmax.data.as_slice(), b"123");
}

/// LG-08: Limit `1..=262144` accepted; `0` and `262145` -> 400; small repeated reads stitch seamlessly.
#[test]
fn lg08_limit_bounds_and_repeated_small_reads() {
    let mut ring = LogRing::new();
    ring.append(b"0123456789");

    for bad_lim in [0u32, MAX_READ_LOGS_LIMIT + 1] {
        let err = ring
            .read(None, UInt::new(bad_lim), dummy_cursor(1))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolInvalidRequest);
        assert_eq!(err.http_status(), 400);
    }

    // Read 3 bytes at a time using `next`
    let mut acc = Vec::new();
    let mut off = None;
    loop {
        let w = ring.read(off, UInt::new(3), dummy_cursor(2)).unwrap();
        if w.data.is_empty() {
            break;
        }
        acc.extend_from_slice(w.data.as_slice());
        off = Some(w.next);
    }
    assert_eq!(acc, b"0123456789");
}

/// LG-09: End-to-end live stderr -> `session.log` events + `session.readLogs` share exact offsets & watermark.
#[tokio::test]
async fn lg09_live_stderr_events_and_read_logs_match_offsets() {
    let h = TestHarness::new("unix:///tmp/ipab-test-lg09.sock");
    let cid = make_cid("lg09-stderr");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();

    // Write raw non-UTF-8 binary bytes to stderr via RPC
    let hex_bytes = "00fffe80deadbeef";
    let cmd = serde_json::json!({ "op": "stderr_hex", "hex": hex_bytes }).to_string();
    h.manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(&cmd),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .unwrap();

    // Wait for session.log event
    let (_, ev) = h
        .events
        .wait_for(
            Duration::from_secs(2),
            |(_, e)| matches!(e, SessionEvent::Log(l) if l.session_id == snap.process.session_id),
        )
        .await;
    let expected = [0x00u8, 0xff, 0xfe, 0x80, 0xde, 0xad, 0xbe, 0xef];
    match ev {
        SessionEvent::Log(l) => {
            assert_eq!(l.offset, U64::ZERO);
            assert_eq!(l.data.as_slice(), expected.as_slice());
        }
        _ => unreachable!(),
    }

    let win = h
        .manager
        .read_logs(SessionReadLogsRequest {
            session_id: snap.process.session_id,
            offset: None,
            limit: UInt::new(1024),
        })
        .await
        .unwrap();
    assert_eq!(win.first, U64::ZERO);
    assert_eq!(win.next, U64::new(expected.len() as u64));
    assert_eq!(win.end, U64::new(expected.len() as u64));
    assert_eq!(win.data.as_slice(), expected.as_slice());

    h.manager.shutdown_all().await;
}

/// LG-10: Logs remain readable on retained tombstone, disappear on tombstone expiry, never persisted to disk.
#[tokio::test]
async fn lg10_logs_live_with_tombstone_and_disappear_on_expiry() {
    let h = TestHarness::new("unix:///tmp/ipab-test-lg10.sock");
    let cid = make_cid("lg10-tombstone-logs");
    h.authorizer.approve(cid.clone()).await;
    h.materializer.insert_mjs(
        cid.clone(),
        "index.mjs",
        "process.stderr.write('ephemeral-log'); process.exit(0);\n",
    );

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap();
    h.events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;

    // Readable while tombstone is retained
    let win = h
        .manager
        .read_logs(SessionReadLogsRequest {
            session_id: snap.process.session_id.clone(),
            offset: None,
            limit: UInt::new(1024),
        })
        .await
        .unwrap();
    assert_eq!(win.data.as_slice(), b"ephemeral-log");

    // Workspace cleaned up (no log files persisted to disk)
    assert_eq!(h.workspace_entry_count(), 0);

    // After tombstone TTL (400ms in fast_config), readLogs returns 404 session.notFound
    tokio::time::sleep(Duration::from_millis(500)).await;
    let err = h
        .manager
        .read_logs(SessionReadLogsRequest {
            session_id: snap.process.session_id,
            offset: None,
            limit: UInt::new(1024),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionNotFound);
}
