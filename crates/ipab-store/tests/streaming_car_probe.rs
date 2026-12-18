//! Phase 2 TDD integration tests covering Section 4:
//! Streaming File Read/Write, HTTP Range, CARv1 Closure, Incremental Probe, and Bounded Resources
//! (S-1 through S-12).

mod common;

use std::collections::HashSet;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ipab_protocol::{
    parse_range_header, Cid, Condition, Detail, ErrorCode, Presence, RangeResolution,
    MAX_MISSING_CIDS_DETAIL, MAX_PROBE_CIDS,
};
use ipab_store::blockstore::{compute_cid, CODEC_RAW, MAX_BLOCK_BYTES};
use ipab_store::budget::BlockBudget;
use ipab_store::car::{read_car_v1_blocks, write_car_v1, MAX_CAR_HEADER_BYTES};
use ipab_store::unixfs::dir::{encode_directory, DirEntryInput};
use ipab_store::unixfs::file::encode_file_bytes;
use ipab_store::unixfs::CHUNK_SIZE;

use common::{
    bind_change, commit_req, pattern_bytes, probe_req, target, FragmentedReader, PatternReader,
    TestHarness,
};

// ============================================================================
// S-1: File transfer (empty/small/multilevel/raw, fragmentation, HEAD unchanged)
// ============================================================================

#[test]
fn s1_file_transfer_fragmented_duplicate_raw_and_head_unchanged() {
    let harness = TestHarness::new();
    let initial_head = harness.store.head_cid().unwrap();

    // Empty file
    let r0 = harness.store.upload_file(&[][..]).unwrap();
    let d0 = harness
        .store
        .download_file(&target(Some(r0.cid.clone()), "/"), None)
        .unwrap();
    assert!(d0.data.is_empty());
    assert_eq!(d0.meta.resolution, RangeResolution::Full { length: 0 });
    assert_eq!(d0.meta.etag, format!("\"{}\"", r0.cid));

    // Multi-chunk file uploaded with arbitrary fragmentation and uploaded twice (duplicate)
    let payload = pattern_bytes(CHUNK_SIZE + 500);
    let r1 = harness
        .store
        .upload_file(FragmentedReader::new(payload.clone(), 137))
        .unwrap();
    let r2 = harness.store.upload_file(&payload[..]).unwrap();
    assert_eq!(r1.cid, r2.cid);

    let d1 = harness
        .store
        .download_file(&target(Some(r1.cid.clone()), "/"), None)
        .unwrap();
    assert_eq!(d1.data, payload);

    // Raw block distinct from File wrapper
    let raw_bytes = b"raw-payload";
    let raw_receipt = harness.store.put_raw_block(raw_bytes).unwrap();
    let file_receipt = harness.store.upload_file(&raw_bytes[..]).unwrap();
    assert_ne!(raw_receipt.cid, file_receipt.cid);
    let raw_dl = harness
        .store
        .download_file(&target(Some(raw_receipt.cid.clone()), "/"), None)
        .unwrap();
    assert_eq!(raw_dl.data, raw_bytes);

    // Uploads never mutate HEAD.
    assert_eq!(harness.store.head_cid().unwrap(), initial_head);
}

// ============================================================================
// S-2: Range success (closed, open, suffix, clipping, cross-chunk, raw, > U64)
// ============================================================================

#[test]
fn s2_range_success_across_chunks_raw_and_clipping() {
    let harness = TestHarness::new();
    let payload = pattern_bytes(CHUNK_SIZE + 100);
    let receipt = harness.store.upload_file(&payload[..]).unwrap();
    let t = target(Some(receipt.cid.clone()), "/");

    // Cross-chunk closed range
    let r = parse_range_header("bytes=262140-262150").unwrap();
    let dl = harness.store.download_file(&t, Some(&r)).unwrap();
    assert_eq!(dl.meta.resolution.http_status(), 206);
    assert_eq!(
        dl.meta.resolution.content_range_header().as_deref(),
        Some("bytes 262140-262150/262244")
    );
    assert_eq!(dl.data, &payload[262140..=262150]);

    // Open-ended range
    let r_open = parse_range_header("bytes=262240-").unwrap();
    let dl_open = harness.store.download_file(&t, Some(&r_open)).unwrap();
    assert_eq!(dl_open.data, &payload[262240..]);

    // Suffix range & oversized suffix
    let r_suf = parse_range_header("bytes=-10").unwrap();
    let dl_suf = harness.store.download_file(&t, Some(&r_suf)).unwrap();
    assert_eq!(dl_suf.data, &payload[payload.len() - 10..]);

    let r_big_suf = parse_range_header("bytes=-999999999").unwrap();
    let dl_big = harness.store.download_file(&t, Some(&r_big_suf)).unwrap();
    assert_eq!(dl_big.data, payload);

    // Clipping beyond EOF including decimal > U64::MAX
    let r_clip = parse_range_header("bytes=262240-99999999999999999999999999999").unwrap();
    let dl_clip = harness.store.download_file(&t, Some(&r_clip)).unwrap();
    assert_eq!(dl_clip.data, &payload[262240..]);

    // Range on standalone raw block
    let raw = harness.store.put_raw_block(b"0123456789").unwrap();
    let r_raw = parse_range_header("bytes=2-5").unwrap();
    let dl_raw = harness
        .store
        .download_file(&target(Some(raw.cid), "/"), Some(&r_raw))
        .unwrap();
    assert_eq!(dl_raw.data, b"2345");
}

// ============================================================================
// S-3: Range rejection (400 invalidRange vs 416 unsatisfiedRange)
// ============================================================================

#[test]
fn s3_range_rejection_400_and_416() {
    // 400 protocol.invalidRange
    for bad in [
        "items=0-1",
        "bytes=5-2",
        "bytes=0-1,2-3",
        "bytes=-",
        "bytes=abc-def",
    ] {
        assert_eq!(
            parse_range_header(bad).unwrap_err().code(),
            ErrorCode::ProtocolInvalidRange,
            "expected 400 for {bad}"
        );
    }

    // 416 content.unsatisfiedRange
    let harness = TestHarness::new();
    let empty_cid = harness.store.upload_file(&[][..]).unwrap().cid;
    let r0 = parse_range_header("bytes=0-0").unwrap();
    let err = harness
        .store
        .download_file(&target(Some(empty_cid), "/"), Some(&r0))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentUnsatisfiedRange);
    assert_eq!(err.http_status(), 416);

    let file_cid = harness.store.upload_file(b"abc" as &[u8]).unwrap().cid;
    for unsat in ["bytes=-0", "bytes=3-", "bytes=10-20"] {
        let r = parse_range_header(unsat).unwrap();
        let err = harness
            .store
            .download_file(&target(Some(file_cid.clone()), "/"), Some(&r))
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::ContentUnsatisfiedRange);
    }
}

// ============================================================================
// S-4: Read contract (ETag, concurrent HEAD immutability, 404, 422 wrongKind)
// ============================================================================

#[test]
fn s4_read_contract_headers_and_error_codes() {
    let harness = TestHarness::new();
    let f1 = harness.store.upload_file(b"v1" as &[u8]).unwrap().cid;
    let f2 = harness.store.upload_file(b"v2" as &[u8]).unwrap().cid;
    let c1 = harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/doc", f1.clone(), Condition::Absent)],
        ))
        .unwrap();

    // Update HEAD to v2; reading explicit snapshot c1.head_cid still yields v1.
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change(
                "/doc",
                f2,
                Condition::Equal { cid: f1.clone() },
            )],
        ))
        .unwrap();

    let dl = harness
        .store
        .download_file(&target(Some(c1.head_cid.clone()), "/doc"), None)
        .unwrap();
    assert_eq!(dl.meta.root_cid, c1.head_cid);
    assert_eq!(dl.meta.node_cid, f1);
    assert_eq!(dl.meta.etag, format!("\"{f1}\""));
    assert_eq!(dl.data, b"v1");

    // Wrong kind (directory) -> 422 content.wrongKind
    let err_dir = harness
        .store
        .download_file(&target(None, "/"), None)
        .unwrap_err();
    assert_eq!(err_dir.code(), ErrorCode::ContentWrongKind);

    // Absent path -> 404 content.notFound
    let err_missing = harness
        .store
        .download_file(&target(None, "/nope"), None)
        .unwrap_err();
    assert_eq!(err_missing.code(), ErrorCode::ContentNotFound);
}

// ============================================================================
// S-5: CAR export (DAG-CBOR header, DFS root-first order, distinct CIDs once)
// ============================================================================

#[test]
fn s5_car_export_dfs_order_and_deduplication() {
    let harness = TestHarness::new();
    let shared = harness
        .store
        .upload_file(b"shared-leaf" as &[u8])
        .unwrap()
        .cid;
    let unrelated = harness
        .store
        .upload_file(b"unrelated" as &[u8])
        .unwrap()
        .cid;
    let outcome = harness
        .store
        .commit(&commit_req(
            None,
            vec![
                bind_change("/dir/a", shared.clone(), Condition::Absent),
                bind_change("/dir/b", shared.clone(), Condition::Absent),
            ],
        ))
        .unwrap();

    let exported = harness
        .store
        .export_car(&target(Some(outcome.head_cid.clone()), "/dir"))
        .unwrap();
    assert_eq!(exported.root_cid, outcome.head_cid);

    let (header, blocks) = read_car_v1_blocks(&exported.bytes[..]).unwrap();
    assert_eq!(header.version, 1);
    assert_eq!(header.roots, vec![exported.node_cid.clone()]);
    assert_eq!(blocks[0].cid, exported.node_cid, "root block must be first");

    let mut seen = HashSet::new();
    for b in &blocks {
        assert!(seen.insert(b.cid.clone()), "duplicate CID in CAR export");
        assert_ne!(b.cid, unrelated, "unrelated block leaked into CAR export");
    }
    assert_eq!(blocks.len(), 3); // dir + shared file root + shared raw leaf
}

// ============================================================================
// S-6: CAR import (out-of-order, duplicates, local union, header-only, unrelated)
// ============================================================================

#[test]
fn s6_car_import_out_of_order_duplicates_union_and_header_only() {
    let harness = TestHarness::new();
    let file = encode_file_bytes(&pattern_bytes(CHUNK_SIZE + 5)).unwrap();
    let extra_raw = b"unrelated-block";
    let extra_cid = compute_cid(CODEC_RAW, extra_raw);

    // Build out-of-order CAR with duplicate block + unrelated valid block.
    let mut records: Vec<(Cid, Vec<u8>)> = file
        .blocks
        .iter()
        .map(|(c, b)| (c.clone(), b.clone()))
        .collect();
    records.reverse();
    records.push(records[0].clone()); // duplicate
    records.push((extra_cid.clone(), extra_raw.to_vec()));

    let mut car_bytes = Vec::new();
    write_car_v1(&file.root_cid, &records, &mut car_bytes).unwrap();
    let receipt = harness.store.upload_car(&car_bytes[..]).unwrap();
    assert_eq!(receipt.cid, file.root_cid);
    assert!(harness.store.has_block(&extra_cid).unwrap());

    // Header-only CAR import succeeds when full closure already exists locally!
    let mut header_only = Vec::new();
    write_car_v1(&file.root_cid, &[], &mut header_only).unwrap();
    let receipt2 = harness.store.upload_car(&header_only[..]).unwrap();
    assert_eq!(receipt2.cid, file.root_cid);
}

// ============================================================================
// S-7: CAR framing validation (bad version/roots, >4 KiB header, truncation)
// ============================================================================

#[test]
fn s7_car_framing_rejection_and_truncation() {
    let harness = TestHarness::new();

    // Empty stream -> 422 content.invalidGraph
    assert_eq!(
        harness.store.upload_car(&[][..]).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );

    // Header > 4 KiB -> 413 protocol.tooLarge
    let mut oversized_hdr = Vec::new();
    // Encode varint 4097 = 0x81 0x20 followed by 4097 zero bytes.
    oversized_hdr.push(0x81);
    oversized_hdr.push(0x20);
    oversized_hdr.resize(2 + MAX_CAR_HEADER_BYTES + 1, 0);
    assert_eq!(
        harness
            .store
            .upload_car(&oversized_hdr[..])
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolTooLarge
    );

    // Non-shortest varint length (0x80 0x00) -> 422 content.invalidGraph
    assert_eq!(
        harness
            .store
            .upload_car(&[0x80, 0x00][..])
            .unwrap_err()
            .code(),
        ErrorCode::ContentInvalidGraph
    );

    // Truncated valid CAR at every prefix must never succeed.
    let file = encode_file_bytes(b"truncate-me").unwrap();
    let records: Vec<(Cid, Vec<u8>)> = file
        .blocks
        .iter()
        .map(|(c, b)| (c.clone(), b.clone()))
        .collect();
    let mut valid_car = Vec::new();
    write_car_v1(&file.root_cid, &records, &mut valid_car).unwrap();
    for cut in [1, 5, valid_car.len() / 2, valid_car.len() - 1] {
        assert!(
            harness.store.upload_car(&valid_car[..cut]).is_err(),
            "truncated CAR at {cut} must fail"
        );
    }

    // Oversized block record (> 2 MiB) -> 413 protocol.tooLarge
    let big_data = vec![0x11u8; MAX_BLOCK_BYTES + 1];
    let big_cid = compute_cid(CODEC_RAW, &big_data);
    let mut big_car = Vec::new();
    write_car_v1(&big_cid, &[(big_cid.clone(), big_data)], &mut big_car).unwrap();
    assert_eq!(
        harness.store.upload_car(&big_car[..]).unwrap_err().code(),
        ErrorCode::ProtocolTooLarge
    );
}

#[test]
fn car_rejects_duplicate_header_keys_and_unrelated_unsupported_nodes() {
    let h = TestHarness::new();
    let root = h.store.put_raw_block(b"root").unwrap().cid;
    let mut header = Vec::new();
    write_car_v1(&root, &[], &mut header).unwrap();
    header[0] += 9;
    header[1] = 0xa3;
    header.extend_from_slice(b"\x67version\x01");
    assert_eq!(
        h.store.upload_car(header.as_slice()).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );

    let symlink = vec![0x0a, 2, 8, 4];
    let cid = compute_cid(ipab_store::blockstore::CODEC_DAG_PB, &symlink);
    let mut car = Vec::new();
    write_car_v1(&root, &[(cid.clone(), symlink)], &mut car).unwrap();
    assert_eq!(
        h.store.upload_car(car.as_slice()).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );
    assert!(!h.store.has_block(&cid).unwrap());
}

#[test]
fn block_budget_reserved_before_car_payload_and_released_between_file_layers() {
    use ipab_store::{ContentStore, StoreConfig};
    use std::io::{self, Read};
    struct Checked<'a> {
        bytes: &'a [u8],
        budget: Arc<BlockBudget>,
    }
    impl Read for Checked<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            assert!(self.budget.in_use() >= self.bytes.len());
            self.bytes.read(buf)
        }
    }
    let dir = tempfile::TempDir::new().unwrap();
    let mut cfg = StoreConfig::new(dir.path());
    cfg.block_budget = Some(BlockBudget::new(MAX_BLOCK_BYTES - 1));
    assert!(ContentStore::open(cfg.clone()).is_err());
    let budget = BlockBudget::new(MAX_BLOCK_BYTES);
    cfg.block_budget = Some(Arc::clone(&budget));
    let store = ContentStore::open(cfg).unwrap();
    let bytes = b"checked";
    let cid = compute_cid(CODEC_RAW, bytes);
    let mut car = Vec::new();
    write_car_v1(&cid, &[(cid.clone(), bytes.to_vec())], &mut car).unwrap();
    let split = car.len() - bytes.len();
    let checked = Checked {
        bytes: &car[split..],
        budget: Arc::clone(&budget),
    };
    store.upload_car(car[..split].chain(checked)).unwrap();
    let file = store.upload_file(bytes.as_slice()).unwrap().cid;
    assert_eq!(
        store
            .download_file(&target(Some(file), "/"), None)
            .unwrap()
            .data,
        bytes
    );
    assert_eq!(budget.in_use(), 0);
}

// ============================================================================
// S-8: CAR integrity & closure (digestMismatch, invalidGraph, 65 missing cap)
// ============================================================================

#[test]
fn s8_car_integrity_and_missing_closure_capped_at_64() {
    let harness = TestHarness::new();

    // Digest mismatch -> 422 content.digestMismatch
    let good = b"good";
    let cid = compute_cid(CODEC_RAW, good);
    let mut bad_car = Vec::new();
    write_car_v1(&cid, &[(cid.clone(), b"evil".to_vec())], &mut bad_car).unwrap();
    assert_eq!(
        harness.store.upload_car(&bad_car[..]).unwrap_err().code(),
        ErrorCode::ContentDigestMismatch
    );

    // Directory referencing 65 missing files -> 409 content.incomplete with Detail::Missing capped at 64.
    let mut entries = Vec::new();
    for i in 0..65usize {
        let f = encode_file_bytes(format!("missing-file-{i}").as_bytes()).unwrap();
        entries.push(DirEntryInput {
            name: format!("f{i:03}"),
            cid: f.root_cid,
            tsize: f.tsize,
        });
    }
    let dir = encode_directory(&entries).unwrap();
    let mut incomplete_car = Vec::new();
    write_car_v1(
        &dir.root_cid,
        &[(dir.root_cid.clone(), dir.root_bytes.clone())],
        &mut incomplete_car,
    )
    .unwrap();
    let err = harness.store.upload_car(&incomplete_car[..]).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentIncomplete);
    match err.detail() {
        Some(Detail::Missing { cids }) => {
            assert_eq!(cids.len(), MAX_MISSING_CIDS_DETAIL);
        }
        other => panic!("expected Detail::Missing capped at 64, got {other:?}"),
    }
}

// ============================================================================
// S-9: Cancellation / failure retains verified blocks & leaves HEAD intact
// ============================================================================

#[test]
fn s9_upload_disconnect_stages_verified_blocks_and_discards_partial() {
    let harness = TestHarness::new();
    let payload = pattern_bytes(CHUNK_SIZE + 100);
    let full = encode_file_bytes(&payload).unwrap();
    let first_chunk_cid = compute_cid(CODEC_RAW, &payload[..CHUNK_SIZE]);
    let head_before = harness.store.head_cid().unwrap();

    // Disconnect mid-second-chunk: first chunk was verified, root was never completed.
    let reader = FragmentedReader::fail_after(payload, 16 * 1024, CHUNK_SIZE + 32);
    assert!(harness.store.upload_file(reader).is_err());

    assert_eq!(harness.store.head_cid().unwrap(), head_before);
    // First verified raw leaf should be staged & probeable as Complete (it's a raw leaf),
    // while the unreached root is Missing.
    let avail = harness
        .store
        .probe(&probe_req(vec![first_chunk_cid, full.root_cid]))
        .unwrap();
    assert_eq!(avail.states, vec![Presence::Complete, Presence::Missing]);
}

// ============================================================================
// S-10 & S-11: Incremental probe (bounds, states, incremental CAR, retry)
// ============================================================================

#[test]
fn s10_s11_incremental_probe_bounds_mixed_states_and_retry_workflow() {
    let harness = TestHarness::new();

    // 0 CIDs -> 400 protocol.invalidRequest; 4097 CIDs -> 413 protocol.tooLarge.
    assert_eq!(
        harness.store.probe(&probe_req(vec![])).unwrap_err().code(),
        ErrorCode::ProtocolInvalidRequest
    );
    let dummy = compute_cid(CODEC_RAW, b"x");
    assert_eq!(
        harness
            .store
            .probe(&probe_req(vec![dummy.clone(); MAX_PROBE_CIDS + 1]))
            .unwrap_err()
            .code(),
        ErrorCode::ProtocolTooLarge
    );
    // Exact 4096 CIDs succeeds.
    let max_avail = harness
        .store
        .probe(&probe_req(vec![dummy.clone(); MAX_PROBE_CIDS]))
        .unwrap();
    assert_eq!(max_avail.states.len(), MAX_PROBE_CIDS);

    // Mixed states: Complete, Partial (root present, child missing), Missing.
    let file_complete = encode_file_bytes(b"complete-file").unwrap();
    harness
        .store
        .upload_file(b"complete-file" as &[u8])
        .unwrap();

    let file_partial = encode_file_bytes(b"partial-file").unwrap();
    // Upload ONLY the root block of file_partial via CAR (fails with incomplete, stages verified root!).
    let mut partial_car = Vec::new();
    write_car_v1(
        &file_partial.root_cid,
        &[(
            file_partial.root_cid.clone(),
            file_partial.root_bytes.clone(),
        )],
        &mut partial_car,
    )
    .unwrap();
    assert_eq!(
        harness
            .store
            .upload_car(&partial_car[..])
            .unwrap_err()
            .code(),
        ErrorCode::ContentIncomplete
    );

    let missing_cid = compute_cid(CODEC_RAW, b"never-uploaded");

    let avail = harness
        .store
        .probe(&probe_req(vec![
            file_complete.root_cid.clone(),
            file_partial.root_cid.clone(),
            missing_cid.clone(),
        ]))
        .unwrap();
    assert_eq!(
        avail.states,
        vec![Presence::Complete, Presence::Partial, Presence::Missing]
    );

    // S-11 Retry: upload ONLY the missing child leaf for file_partial to complete closure!
    let leaf_entry = file_partial
        .blocks
        .iter()
        .find(|(c, _)| *c != &file_partial.root_cid)
        .unwrap();
    let mut delta_car = Vec::new();
    write_car_v1(
        &file_partial.root_cid,
        &[(leaf_entry.0.clone(), leaf_entry.1.clone())],
        &mut delta_car,
    )
    .unwrap();
    let receipt = harness.store.upload_car(&delta_car[..]).unwrap();
    assert_eq!(receipt.cid, file_partial.root_cid);

    let avail_after = harness
        .store
        .probe(&probe_req(vec![file_partial.root_cid]))
        .unwrap();
    assert_eq!(avail_after.states, vec![Presence::Complete]);
}

// ============================================================================
// S-12: Bounded resources (BlockBudget backpressure & 507 storage.full quota)
// ============================================================================

#[test]
fn s12_bounded_resources_budget_backpressure_and_disk_quota() {
    // 1. BlockBudget enforces backpressure and resumes fairly when released.
    let budget = BlockBudget::new(1024);
    let g1 = budget.acquire(768);
    assert_eq!(budget.in_use(), 768);
    assert_eq!(budget.available(), 256);
    assert!(budget.try_acquire(512).is_none());

    let b2 = Arc::clone(&budget);
    let waiter = thread::spawn(move || {
        let g2 = b2.acquire(512);
        g2.bytes()
    });
    thread::sleep(Duration::from_millis(20));
    drop(g1);
    assert_eq!(waiter.join().unwrap(), 512);
    assert_eq!(budget.in_use(), 0);

    // 2. Storage quota exhaustion yields 507 storage.full (never silent memory fallback).
    let small_quota = TestHarness::with_quota(64 * 1024);
    let err = small_quota
        .store
        .upload_file(PatternReader::new(512 * 1024))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::StorageFull);
    assert_eq!(err.http_status(), 507);
}
