//! Phase 2 TDD integration tests covering:
//! - Section 2: UnixFS v1 invariants & rejection boundaries (U-1 through U-9)
//! - Section 3: Bundle manifest & canonical DAG-CBOR TID invariants (B-1 through B-11)

mod common;

use std::collections::BTreeMap;

use ipab_protocol::{
    BundleRelativePath, Cid, Condition, Detail, ErrorCode, Node, Path, Presence, U64,
};
use ipab_store::blockstore::{
    cid_to_bytes, compute_cid, verify_content_block, CODEC_DAG_CBOR, CODEC_DAG_PB, CODEC_RAW,
    MAX_BLOCK_BYTES,
};
use ipab_store::bundle::{
    encode_bundle_type, parse_and_encode_bundle_type, parse_bundle_manifest, parse_bundle_type,
    NormalizedBundleType, MAX_MANIFEST_BYTES, MAX_TYPE_DEPTH, MAX_TYPE_NODES,
};
use ipab_store::car::write_car_v1;
use ipab_store::unixfs::dir::{
    encode_directory, flat_directory_encoded_size, murmur3_x64_64, DirEntryInput, DirectoryLayout,
};
use ipab_store::unixfs::file::{encode_file, encode_file_bytes};
use ipab_store::unixfs::proto::{
    decode_pb_node_strict, decode_unixfs_data_strict, encode_pb_node, encode_unixfs_data, PbLink,
    PbNode, UnixFsData, UnixFsType,
};
use ipab_store::unixfs::validate::validate_graph;
use ipab_store::unixfs::{CHUNK_SIZE, HAMT_SPLIT_THRESHOLD_BYTES, MAX_GRAPH_DEPTH};

use common::{
    bind_change, commit_req, commit_valid_bundle, generated_dir_names, inspect_req, list_req,
    pattern_bytes, probe_req, remove_change, target, FragmentedReader, PatternReader, TestHarness,
};

// ============================================================================
// U-1: File topology
// ============================================================================

#[test]
fn u1_file_topology_fragmentation_invariance_and_reject_noncanonical() {
    let payload = pattern_bytes(CHUNK_SIZE + 13);
    let direct = encode_file_bytes(&payload).unwrap();
    let fragmented = encode_file(FragmentedReader::new(payload.clone(), 73)).unwrap();
    assert_eq!(direct.root_cid, fragmented.root_cid);
    assert_eq!(direct.root_bytes, fragmented.root_bytes);

    // Non-canonical: early short chunk followed by another chunk must be rejected.
    let c1 = vec![1u8; 10];
    let c2 = vec![2u8; 10];
    let cid1 = compute_cid(CODEC_RAW, &c1);
    let cid2 = compute_cid(CODEC_RAW, &c2);
    let data = encode_unixfs_data(&UnixFsData {
        data_type: UnixFsType::File,
        data: None,
        filesize: Some(20),
        blocksizes: vec![10, 10],
        hash_type: None,
        fanout: None,
    })
    .unwrap();
    let bad_root_bytes = encode_pb_node(&PbNode {
        links: vec![
            PbLink {
                hash: cid_to_bytes(&cid1),
                name: Some(String::new()),
                tsize: Some(10),
            },
            PbLink {
                hash: cid_to_bytes(&cid2),
                name: Some(String::new()),
                tsize: Some(10),
            },
        ],
        data: Some(data),
    })
    .unwrap();
    let bad_root_cid = compute_cid(CODEC_DAG_PB, &bad_root_bytes);

    let mut blocks = BTreeMap::new();
    blocks.insert(cid1, c1);
    blocks.insert(cid2, c2);
    blocks.insert(bad_root_cid.clone(), bad_root_bytes);

    let err = validate_graph(&bad_root_cid, |c| Ok(blocks.get(c).cloned())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentInvalidGraph);
}

#[test]
fn redundant_singleton_file_parent_is_not_a_logical_root() {
    let f = encode_file_bytes(b"x").unwrap();
    let mut pb = decode_pb_node_strict(&f.root_bytes).unwrap();
    pb.links[0].hash = cid_to_bytes(&f.root_cid);
    pb.links[0].tsize = Some(f.tsize);
    let bytes = encode_pb_node(&pb).unwrap();
    let cid = compute_cid(CODEC_DAG_PB, &bytes);
    let mut blocks = f.blocks;
    blocks.insert(cid.clone(), bytes);
    let dir = encode_directory(&[DirEntryInput {
        name: "file".into(),
        cid: cid.clone(),
        tsize: f.tsize + blocks[&cid].len() as u64,
    }])
    .unwrap();
    blocks.extend(dir.blocks);
    for root in [cid, dir.root_cid] {
        assert_eq!(
            validate_graph(&root, |c| Ok(blocks.get(c).cloned()))
                .unwrap_err()
                .code(),
            ErrorCode::ContentInvalidGraph
        );
    }
}

// ============================================================================
// U-2: Canonical DAG-PB & UnixFS Data encoding
// ============================================================================

#[test]
fn u2_canonical_dag_pb_rejects_noncanonical_order_varints_packed_and_extra_fields() {
    // Valid empty file Data: field 1 (Type=2), field 3 (filesize=0) -> 0a 04 08 02 18 00
    let valid_pb = hex::decode("0a0408021800").unwrap();
    let decoded = decode_pb_node_strict(&valid_pb).unwrap();
    assert!(decoded.links.is_empty());

    // Non-shortest varint in UnixFS Data (filesize 0 encoded as 0x80 0x00).
    let non_shortest_data = hex::decode("0802188000").unwrap();
    assert_eq!(
        decode_unixfs_data_strict(&non_shortest_data)
            .unwrap_err()
            .code(),
        ErrorCode::ContentInvalidGraph
    );

    // Packed blocksizes (field 4 wire type 2 = 0x22) must be rejected (must be unpacked 0x20).
    let packed_blocksizes = hex::decode("08021801220101").unwrap();
    assert_eq!(
        decode_unixfs_data_strict(&packed_blocksizes)
            .unwrap_err()
            .code(),
        ErrorCode::ContentInvalidGraph
    );

    // Extra mode field (field 7 = 0x38) must be rejected.
    let with_mode = hex::decode("0802180038ed01").unwrap();
    assert_eq!(
        decode_unixfs_data_strict(&with_mode).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );

    // PBNode with Data before Links violates canonical Links-before-Data order.
    let file1 = encode_file_bytes(&[0u8]).unwrap();
    let parsed = decode_pb_node_strict(&file1.root_bytes).unwrap();
    let mut reversed = Vec::new();
    // Put Data (tag 0x0a) before Links (tag 0x12).
    let d = parsed.data.unwrap();
    reversed.push(0x0a);
    reversed.push(d.len() as u8);
    reversed.extend_from_slice(&d);
    reversed.extend_from_slice(&file1.root_bytes[..file1.root_bytes.len() - d.len() - 2]);
    assert_eq!(
        decode_pb_node_strict(&reversed).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );
}

// ============================================================================
// U-3: File metadata consistency & U64 overflow
// ============================================================================

#[test]
fn u3_file_metadata_mismatches_and_u64_overflow_rejected() {
    let leaf = vec![42u8; 5];
    let leaf_cid = compute_cid(CODEC_RAW, &leaf);

    // Mismatched filesize (claims 99 instead of 5).
    let bad_data = encode_unixfs_data(&UnixFsData {
        data_type: UnixFsType::File,
        data: None,
        filesize: Some(99),
        blocksizes: vec![5],
        hash_type: None,
        fanout: None,
    })
    .unwrap();
    let bad_node = encode_pb_node(&PbNode {
        links: vec![PbLink {
            hash: cid_to_bytes(&leaf_cid),
            name: Some(String::new()),
            tsize: Some(5),
        }],
        data: Some(bad_data),
    })
    .unwrap();
    let bad_cid = compute_cid(CODEC_DAG_PB, &bad_node);

    let mut blocks = BTreeMap::new();
    blocks.insert(leaf_cid.clone(), leaf.clone());
    blocks.insert(bad_cid.clone(), bad_node);
    assert_eq!(
        validate_graph(&bad_cid, |c| Ok(blocks.get(c).cloned()))
            .unwrap_err()
            .code(),
        ErrorCode::ContentInvalidGraph
    );

    // Mismatched Tsize (claims 999 instead of 5).
    let ok_data = encode_unixfs_data(&UnixFsData {
        data_type: UnixFsType::File,
        data: None,
        filesize: Some(5),
        blocksizes: vec![5],
        hash_type: None,
        fanout: None,
    })
    .unwrap();
    let bad_tsize_node = encode_pb_node(&PbNode {
        links: vec![PbLink {
            hash: cid_to_bytes(&leaf_cid),
            name: Some(String::new()),
            tsize: Some(999),
        }],
        data: Some(ok_data),
    })
    .unwrap();
    let bad_tsize_cid = compute_cid(CODEC_DAG_PB, &bad_tsize_node);
    blocks.insert(bad_tsize_cid.clone(), bad_tsize_node);
    assert_eq!(
        validate_graph(&bad_tsize_cid, |c| Ok(blocks.get(c).cloned()))
            .unwrap_err()
            .code(),
        ErrorCode::ContentInvalidGraph
    );
}

// ============================================================================
// U-4: Directory paths, NFC, case sensitivity, UTF-8 ordering
// ============================================================================

#[test]
fn u4_directory_paths_utf8_order_case_sensitivity_and_invalid_segments() {
    let f = encode_file_bytes(b"x").unwrap();
    let entries = vec![
        DirEntryInput {
            name: "B".to_string(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        },
        DirEntryInput {
            name: "b".to_string(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        },
        DirEntryInput {
            name: "😀".to_string(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        },
        DirEntryInput {
            name: "\u{E000}".to_string(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        },
    ];
    let dir = encode_directory(&entries).unwrap();
    let decoded = decode_pb_node_strict(&dir.root_bytes).unwrap();
    let names: Vec<&str> = decoded
        .links
        .iter()
        .map(|l| l.name.as_deref().unwrap())
        .collect();
    assert_eq!(names, vec!["B", "b", "\u{E000}", "😀"]);

    // Duplicate segment rejected.
    let dup = vec![
        DirEntryInput {
            name: "dup".to_string(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        },
        DirEntryInput {
            name: "dup".to_string(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        },
    ];
    assert_eq!(
        encode_directory(&dup).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );

    // Non-NFC (decomposed e + combining acute) rejected.
    let nfd = vec![DirEntryInput {
        name: "e\u{0301}".to_string(),
        cid: f.root_cid.clone(),
        tsize: f.tsize,
    }];
    assert_eq!(
        encode_directory(&nfd).unwrap_err().code(),
        ErrorCode::ContentInvalidGraph
    );
}

// ============================================================================
// U-5: HAMT behavior & hidden bucket prefixes
// ============================================================================

#[test]
fn u5_hamt_threshold_murmur3_and_logical_listing() {
    let h = murmur3_x64_64(b"0000");
    assert_eq!(h.len(), 8);

    let f = encode_file_bytes(&[0u8]).unwrap();
    let names_flat = generated_dir_names(5461, 4, "xxxxxxxxxxxx");
    let entries_flat: Vec<DirEntryInput> = names_flat
        .iter()
        .map(|n| DirEntryInput {
            name: n.clone(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        })
        .collect();
    assert_eq!(
        flat_directory_encoded_size(&entries_flat).unwrap(),
        HAMT_SPLIT_THRESHOLD_BYTES
    );
    assert_eq!(
        encode_directory(&entries_flat).unwrap().layout,
        DirectoryLayout::Directory
    );

    let names_hamt = generated_dir_names(5461, 4, "xxxxxxxxxxxxx");
    let entries_hamt: Vec<DirEntryInput> = names_hamt
        .iter()
        .map(|n| DirEntryInput {
            name: n.clone(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        })
        .collect();
    assert_eq!(
        flat_directory_encoded_size(&entries_hamt).unwrap(),
        HAMT_SPLIT_THRESHOLD_BYTES + 1
    );
    let hamt = encode_directory(&entries_hamt).unwrap();
    assert_eq!(hamt.layout, DirectoryLayout::HamtShard);

    // Swap whole collision subtrees, keeping each local bitmap, prefix and Tsize valid.
    let mut swapped = decode_pb_node_strict(&hamt.root_bytes).unwrap();
    let mut buckets = swapped
        .links
        .iter_mut()
        .filter(|l| l.name.as_ref().unwrap().len() == 2);
    let a = buckets.next().unwrap();
    let b = buckets.next().unwrap();
    std::mem::swap(&mut a.hash, &mut b.hash);
    std::mem::swap(&mut a.tsize, &mut b.tsize);
    let bytes = encode_pb_node(&swapped).unwrap();
    let cid = compute_cid(CODEC_DAG_PB, &bytes);
    let err = validate_graph(&cid, |c| {
        Ok(if c == &cid {
            Some(bytes.clone())
        } else {
            hamt.blocks.get(c).or_else(|| f.blocks.get(c)).cloned()
        })
    })
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentInvalidGraph);

    // Import HAMT via CAR and verify `content.list` exposes logical names, never hex bucket prefixes.
    let harness = TestHarness::new();
    let mut car_blocks: Vec<(Cid, Vec<u8>)> = hamt
        .blocks
        .iter()
        .map(|(c, b)| (c.clone(), b.clone()))
        .collect();
    car_blocks.extend(f.blocks.iter().map(|(c, b)| (c.clone(), b.clone())));
    let mut car_bytes = Vec::new();
    write_car_v1(&hamt.root_cid, &car_blocks, &mut car_bytes).unwrap();
    let receipt = harness.store.upload_car(&car_bytes[..]).unwrap();
    let mounted = harness
        .store
        .root_create(Some(&hamt.root_cid), None)
        .unwrap();
    assert_eq!(mounted.root.head_cid, hamt.root_cid);
    let mut invalid_car = Vec::new();
    car_blocks.push((cid.clone(), bytes));
    write_car_v1(&cid, &car_blocks, &mut invalid_car).unwrap();
    assert_eq!(
        harness
            .store
            .upload_car(invalid_car.as_slice())
            .unwrap_err()
            .code(),
        ErrorCode::ContentInvalidGraph
    );
    assert_eq!(
        harness
            .store
            .root_create(Some(&cid), None)
            .unwrap_err()
            .code(),
        "content.invalidGraph"
    );
    assert_eq!(receipt.cid, hamt.root_cid);

    let page = harness
        .store
        .list(&list_req(Some(hamt.root_cid.clone()), "/", None, 10))
        .unwrap();
    assert_eq!(page.entries.len(), 10);
    assert_eq!(page.entries[0].name, "0000");
    assert_eq!(page.entries[9].name, "0009");
}

// ============================================================================
// U-6: HAMT shrink-back to flat Directory
// ============================================================================

#[test]
fn u6_hamt_shrink_back_restores_canonical_flat_directory_cid() {
    let harness = TestHarness::new();
    let file_cid = harness.store.upload_file(&[0u8][..]).unwrap().cid;
    let f = encode_file_bytes(&[0u8]).unwrap();

    // Start from HAMTShard directory (5461 entries with 13 x's on last entry).
    let names_hamt = generated_dir_names(5461, 4, "xxxxxxxxxxxxx");
    let entries_hamt: Vec<DirEntryInput> = names_hamt
        .iter()
        .map(|n| DirEntryInput {
            name: n.clone(),
            cid: f.root_cid.clone(),
            tsize: f.tsize,
        })
        .collect();
    let hamt = encode_directory(&entries_hamt).unwrap();
    assert_eq!(hamt.layout, DirectoryLayout::HamtShard);

    let mut car_blocks: Vec<(Cid, Vec<u8>)> = hamt
        .blocks
        .iter()
        .map(|(c, b)| (c.clone(), b.clone()))
        .collect();
    car_blocks.extend(f.blocks.iter().map(|(c, b)| (c.clone(), b.clone())));
    let mut car_bytes = Vec::new();
    write_car_v1(&hamt.root_cid, &car_blocks, &mut car_bytes).unwrap();
    harness.store.upload_car(&car_bytes[..]).unwrap();

    // Bind HAMT at /d, then remove the last entry so /d shrinks back below 256 KiB.
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change("/d", hamt.root_cid.clone(), Condition::Absent)],
        ))
        .unwrap();

    let last_name = names_hamt.last().unwrap().clone();
    harness
        .store
        .commit(&commit_req(
            None,
            vec![remove_change(
                &format!("/d/{last_name}"),
                Condition::Equal { cid: file_cid },
            )],
        ))
        .unwrap();

    let expected_flat = encode_directory(&entries_hamt[..entries_hamt.len() - 1]).unwrap();
    assert_eq!(expected_flat.layout, DirectoryLayout::Directory);

    let inspected = harness.store.inspect(&inspect_req(None, "/d")).unwrap();
    assert_eq!(inspected.cid, expected_flat.root_cid);
}

// ============================================================================
// U-7: Block envelope (2 MiB cap, raw vs dag-pb, reject DAG-CBOR content)
// ============================================================================

#[test]
fn u7_block_envelope_2mib_cap_and_codec_restrictions() {
    let harness = TestHarness::new();

    // Standalone raw block at exact 2 MiB cap succeeds.
    let at_cap = vec![0xABu8; MAX_BLOCK_BYTES];
    let receipt = harness.store.put_raw_block(&at_cap).unwrap();
    assert_eq!(receipt.cid.codec(), CODEC_RAW);

    // 2 MiB + 1 byte fails with 413 protocol.tooLarge.
    let over_cap = vec![0xCDu8; MAX_BLOCK_BYTES + 1];
    let err = harness.store.put_raw_block(&over_cap).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ProtocolTooLarge);
    assert_eq!(err.http_status(), 413);

    // Unsupported codec (DAG-CBOR TID submitted as content block) fails with 422 content.invalidGraph.
    let tid_encoded = parse_and_encode_bundle_type(b"contentType: application/json\n").unwrap();
    assert_eq!(tid_encoded.tid.codec(), CODEC_DAG_CBOR);
    let err = verify_content_block(&tid_encoded.tid, &tid_encoded.dag_cbor).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentInvalidGraph);
    assert_eq!(err.http_status(), 422);
}

// ============================================================================
// U-8: Graph safety (missing closure, cycles, depth 1024 vs 1025, shared DAG)
// ============================================================================

#[test]
fn u8_graph_safety_missing_cycles_depth_limit_and_shared_dag() {
    // Missing child -> 409 content.incomplete with Detail::Missing.
    let file = encode_file_bytes(b"hello").unwrap();
    let err = validate_graph(&file.root_cid, |c| {
        if c == &file.root_cid {
            Ok(Some(file.root_bytes.clone()))
        } else {
            Ok(None)
        }
    })
    .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentIncomplete);
    assert!(matches!(err.detail(), Some(Detail::Missing { cids }) if cids.len() == 1));

    // Shared DAG (two directory entries pointing to same file) is valid, not a cycle.
    let entries = vec![
        DirEntryInput {
            name: "a".to_string(),
            cid: file.root_cid.clone(),
            tsize: file.tsize,
        },
        DirEntryInput {
            name: "b".to_string(),
            cid: file.root_cid.clone(),
            tsize: file.tsize,
        },
    ];
    let dir = encode_directory(&entries).unwrap();
    let mut blocks = dir.blocks.clone();
    blocks.extend(file.blocks.clone());
    let summary = validate_graph(&dir.root_cid, |c| Ok(blocks.get(c).cloned())).unwrap();
    assert_eq!(summary.block_count, 3); // dir + file root + raw leaf

    // Physical depth > 1024 -> 413 protocol.tooLarge.
    let mut deep_blocks = BTreeMap::new();
    let mut cur_cid = file.root_cid.clone();
    let mut cur_tsize = file.tsize;
    deep_blocks.extend(file.blocks);
    for _ in 0..(MAX_GRAPH_DEPTH + 1) {
        let d = encode_directory(&[DirEntryInput {
            name: "n".to_string(),
            cid: cur_cid.clone(),
            tsize: cur_tsize,
        }])
        .unwrap();
        cur_cid = d.root_cid.clone();
        cur_tsize = d.tsize;
        deep_blocks.extend(d.blocks);
    }
    let err = validate_graph(&cur_cid, |c| Ok(deep_blocks.get(c).cloned())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::ProtocolTooLarge);
}

// ============================================================================
// U-9: Block integrity & corrupt local block detection
// ============================================================================

#[test]
fn u9_integrity_digest_mismatch_and_corrupt_local_block() {
    let data = b"authentic bytes";
    let cid = compute_cid(CODEC_RAW, data);
    assert!(verify_content_block(&cid, data).is_ok());

    let err = verify_content_block(&cid, b"tampered bytes!").unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentDigestMismatch);
    assert_eq!(err.http_status(), 422);

    // Corrupting a stored block on disk must prevent it from reading as valid or complete.
    let harness = TestHarness::new();
    let receipt = harness.store.put_raw_block(data).unwrap();
    harness
        .store
        .corrupt_block_on_disk(&receipt.cid, b"corrupted on disk")
        .unwrap();

    let download_err = harness
        .store
        .download_file(&target(Some(receipt.cid.clone()), "/"), None)
        .unwrap_err();
    assert_eq!(
        harness.store.put_raw_block(data).unwrap_err().code(),
        ErrorCode::ContentDigestMismatch
    );
    assert!(matches!(
        download_err.code(),
        ErrorCode::ContentDigestMismatch | ErrorCode::StorageFailure
    ));
}

// ============================================================================
// B-1: YAML domain (strict JSON-compatible single document, nested dup keys)
// ============================================================================

#[test]
fn b1_yaml_domain_rejects_nested_duplicates_multidoc_and_non_json() {
    // JSON is valid YAML 1.2 single document.
    let json_manifest = br#"{"title":"Demo","entry":"index.json","type":"type.yaml"}"#;
    assert!(parse_bundle_manifest(json_manifest).is_ok());

    // Multi-document YAML rejected.
    let multi_doc = b"title: Demo\nentry: index.json\ntype: type.yaml\n---\ntitle: Second\n";
    assert!(parse_bundle_manifest(multi_doc).is_err());

    // Invalid UTF-8 rejected.
    assert!(parse_bundle_manifest(&[0xFF, 0xFE, 0x00]).is_err());

    // Nested duplicate key inside type schema rejected.
    let nested_dup_type =
        b"contentType: application/json\nschema:\n  type: object\n  properties:\n    a: {type: string}\n    a: {type: number}\n";
    assert!(parse_bundle_type(nested_dup_type).is_err());

    // Non-finite number (.nan / .inf) rejected.
    let nan_type = b"contentType: application/json\nschema:\n  minimum: .nan\n";
    assert!(parse_bundle_type(nan_type).is_err());
    assert!(parse_bundle_type(b"contentType: text/plain\nschema: {x: &x true, y: *x}").is_err());
    assert!(parse_bundle_manifest(b"title: 1.2.3\nentry: a\ntype: t").is_ok());
    assert!(parse_bundle_manifest(b"title: 18446744073709551616\nentry: a\ntype: t").is_err());
}

#[test]
fn draft_2020_12_checks_nested_keywords_without_fetching_refs() {
    for schema in [
        r#"{"$defs":{"bad":{"type":0}}}"#,
        r#"{"if":null}"#,
        r#"{"contains":{"minLength":-1}}"#,
        r#"{"multipleOf":0}"#,
        r#"{"$ref":false}"#,
        r#"{"dependentRequired":{"foo":["bar","bar"]}}"#,
    ] {
        let source = format!("contentType: text/plain\nschema: {schema}");
        assert!(
            parse_and_encode_bundle_type(source.as_bytes()).is_err(),
            "{schema}"
        );
    }
    assert!(parse_and_encode_bundle_type(
        b"contentType: text/plain\nschema: {$ref: 'https://example.invalid/schema'}"
    )
    .is_ok());
}

// ============================================================================
// B-2: Manifest 64 KiB byte limit
// ============================================================================

#[test]
fn b2_manifest_64kib_source_byte_limit() {
    let base = "title: Demo\nentry: index.json\ntype: type.yaml\n# ";
    let pad_exact = MAX_MANIFEST_BYTES - base.len() - 1;
    let exact = format!("{base}{}\n", "a".repeat(pad_exact));
    assert_eq!(exact.len(), MAX_MANIFEST_BYTES);
    assert!(parse_bundle_manifest(exact.as_bytes()).is_ok());

    let over = format!("{base}{}\n", "a".repeat(pad_exact + 1));
    assert_eq!(over.len(), MAX_MANIFEST_BYTES + 1);
    assert!(parse_bundle_manifest(over.as_bytes()).is_err());
}

// ============================================================================
// B-3 & B-4: Five-field normalization, version: 0, unknown fields
// ============================================================================

#[test]
fn b3_b4_manifest_normalization_and_version_rules() {
    let m =
        parse_bundle_manifest(b"title: '  Keep Spaces  '\nentry: a.json\ntype: t.yaml\n").unwrap();
    assert_eq!(m.title, "  Keep Spaces  ");
    assert_eq!(m.description, "");
    assert_eq!(m.preview, None);

    // Blank title rejected.
    assert!(parse_bundle_manifest(b"title: '   '\nentry: a.json\ntype: t.yaml\n").is_err());
    // Non-zero version rejected.
    assert!(parse_bundle_manifest(b"version: 1\ntitle: A\nentry: a.json\ntype: t.yaml\n").is_err());
    assert!(
        parse_bundle_manifest(b"version: '0'\ntitle: A\nentry: a.json\ntype: t.yaml\n").is_err()
    );
    // Type version: 1 rejected, unknown field rejected.
    assert!(parse_bundle_type(b"version: 1\ncontentType: application/json\n").is_err());
    assert!(parse_bundle_type(b"contentType: application/json\nextra: true\n").is_err());
}

// ============================================================================
// B-5: Relative-path boundaries (1024 UTF-16 code units + 4096-byte store Path)
// ============================================================================

#[test]
fn b5_bundle_relative_path_utf16_limits_and_ordinary_4096_path() {
    // 512 supplementary emoji characters = 1024 UTF-16 code units (split across segments <= 255 UTF-8 bytes).
    // Each 😀 is 4 UTF-8 bytes and 2 UTF-16 code units. 50 emojis = 200 UTF-8 bytes, 100 UTF-16 units.
    let seg50 = "😀".repeat(50); // 100 UTF-16 units
    let mut parts = vec![seg50.as_str(); 10]; // 1000 UTF-16 units + 9 slashes = 1009 UTF-16 units
    let tail_ok = "a".repeat(14); // + 1 slash + 14 = 1024 UTF-16 units
    parts.push(&tail_ok);
    let exact_1024 = parts.join("/");
    assert_eq!(exact_1024.encode_utf16().count(), 1024);
    assert!(BundleRelativePath::parse(&exact_1024).is_ok());

    let over_1025 = format!("{exact_1024}a");
    assert_eq!(over_1025.encode_utf16().count(), 1025);
    assert!(BundleRelativePath::parse(&over_1025).is_err());

    // Ordinary store target path at exact 4096 UTF-8 bytes succeeds.
    let mut ordinary = String::new();
    while ordinary.len() + 201 <= 4096 {
        ordinary.push('/');
        ordinary.push_str(&"a".repeat(200));
    }
    let rem = 4096 - ordinary.len() - 1;
    ordinary.push('/');
    ordinary.push_str(&"b".repeat(rem));
    assert_eq!(ordinary.len(), 4096);
    assert!(Path::parse(&ordinary).is_ok());
}

// ============================================================================
// B-6 & B-7: Collisions, file resolution, Bundle recognition & repair
// ============================================================================

#[test]
fn b6_b7_bundle_recognition_invalid_manifest_and_repair_by_commit() {
    let harness = TestHarness::new();

    // Directory with malformed `.bundle.yaml` stays browseable with invalidManifest: true.
    let bad_manifest_cid = harness
        .store
        .upload_file(b"title: ''\nentry: index.json\ntype: type.yaml\n" as &[u8])
        .unwrap()
        .cid;
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change(
                "/app/.bundle.yaml",
                bad_manifest_cid,
                Condition::Absent,
            )],
        ))
        .unwrap();

    let inspected = harness.store.inspect(&inspect_req(None, "/app")).unwrap();
    assert_eq!(
        inspected.node,
        Node::Directory {
            entries: U64::new(1),
            invalid_manifest: true,
        }
    );

    // Valid manifest YAML whose referenced `entry` / `type` files do not exist yet is still invalidManifest: true.
    let valid_yaml = "title: Demo\nentry: index.json\ntype: type.yaml\n";
    let manifest_cid = harness
        .store
        .upload_file(valid_yaml.as_bytes())
        .unwrap()
        .cid;
    harness
        .store
        .commit(&commit_req(
            None,
            vec![bind_change(
                "/app/.bundle.yaml",
                manifest_cid.clone(),
                Condition::Any,
            )],
        ))
        .unwrap();
    let missing_refs = harness.store.inspect(&inspect_req(None, "/app")).unwrap();
    assert!(matches!(
        missing_refs.node,
        Node::Directory {
            invalid_manifest: true,
            ..
        }
    ));

    // Repair by adding `index.json` and `type.yaml` -> becomes Node::Bundle!
    let type_cid = harness
        .store
        .upload_file(b"contentType: application/json\n" as &[u8])
        .unwrap()
        .cid;
    let entry_cid = harness.store.upload_file(b"{}" as &[u8]).unwrap().cid;
    harness
        .store
        .commit(&commit_req(
            None,
            vec![
                bind_change("/app/type.yaml", type_cid, Condition::Absent),
                bind_change("/app/index.json", entry_cid, Condition::Absent),
            ],
        ))
        .unwrap();

    let repaired = harness.store.inspect(&inspect_req(None, "/app")).unwrap();
    match repaired.node {
        Node::Bundle {
            entries,
            tid,
            manifest_cid: mc,
            manifest,
        } => {
            assert_eq!(entries, U64::new(3));
            assert_eq!(
                tid.as_str(),
                "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am"
            );
            assert_eq!(mc, manifest_cid);
            assert_eq!(manifest.title, "Demo");
        }
        other => panic!("expected Node::Bundle after repair, got {other:?}"),
    }
}

// ============================================================================
// B-8, B-9, B-10: Schema semantics, type limits, TID identity
// ============================================================================

#[test]
fn b8_b9_b10_schema_semantics_type_limits_and_tid_identity() {
    // Missing schema != true != false != {}.
    let t_missing = parse_and_encode_bundle_type(b"contentType: application/json\n").unwrap();
    let t_true =
        parse_and_encode_bundle_type(b"contentType: application/json\nschema: true\n").unwrap();
    let t_false =
        parse_and_encode_bundle_type(b"contentType: application/json\nschema: false\n").unwrap();
    let t_empty =
        parse_and_encode_bundle_type(b"contentType: application/json\nschema: {}\n").unwrap();
    assert_ne!(t_missing.tid, t_true.tid);
    assert_ne!(t_missing.tid, t_false.tid);
    assert_ne!(t_missing.tid, t_empty.tid);
    assert_ne!(t_true.tid, t_false.tid);
    assert_ne!(t_true.tid, t_empty.tid);

    // Invalid MIME rejected.
    assert!(parse_bundle_type(b"contentType: not-a-mime\n").is_err());

    // Depth limit: 64 ok vs 65 rejected.
    let mut deep = serde_json::json!({"type": "string"});
    for _ in 0..(MAX_TYPE_DEPTH - 2) {
        deep = serde_json::json!({"items": deep});
    }
    let ok_deep = NormalizedBundleType {
        content_type: "application/json".to_string(),
        schema: Some(deep.clone()),
    };
    assert!(encode_bundle_type(&ok_deep).is_ok());

    let too_deep = NormalizedBundleType {
        content_type: "application/json".to_string(),
        schema: Some(serde_json::json!({"items": {"items": deep}})),
    };
    assert!(encode_bundle_type(&too_deep).is_err());

    // Node count > 100,000 rejected.
    let arr: Vec<serde_json::Value> = (0..(MAX_TYPE_NODES + 1))
        .map(|i| serde_json::Value::from(i as u64))
        .collect();
    let too_many_nodes = NormalizedBundleType {
        content_type: "application/json".to_string(),
        schema: Some(serde_json::json!({"enum": arr})),
    };
    assert!(encode_bundle_type(&too_many_nodes).is_err());

    let mut exact_nodes = NormalizedBundleType {
        content_type: "application/json".into(),
        schema: Some(serde_json::json!({"enum": vec![0; MAX_TYPE_NODES - 4]})),
    };
    encode_bundle_type(&exact_nodes).unwrap();
    exact_nodes.schema.as_mut().unwrap()["enum"]
        .as_array_mut()
        .unwrap()
        .push(1.into());
    assert!(encode_bundle_type(&exact_nodes).is_err());

    let padded = |n| NormalizedBundleType {
        content_type: "application/json".into(),
        schema: Some(serde_json::json!({"description": "x".repeat(n)})),
    };
    let limit = ipab_store::bundle::MAX_TYPE_CANONICAL_BYTES;
    let overhead = encode_bundle_type(&padded(limit / 2))
        .unwrap()
        .dag_cbor
        .len()
        - limit / 2;
    assert_eq!(
        encode_bundle_type(&padded(limit - overhead))
            .unwrap()
            .dag_cbor
            .len(),
        limit
    );
    assert!(encode_bundle_type(&padded(limit - overhead + 1)).is_err());

    // Comment/key-order edits preserve TID while changing file/Bundle CIDs.
    let t1 = parse_and_encode_bundle_type(
        b"contentType: application/json\nschema: {type: object, additionalProperties: false}\n",
    )
    .unwrap();
    let t2 = parse_and_encode_bundle_type(
        b"# comment\nschema: {additionalProperties: false, type: object}\ncontentType: application/json\n",
    )
    .unwrap();
    assert_eq!(t1.tid, t2.tid);
    assert_eq!(t1.dag_cbor, t2.dag_cbor);
}

// ============================================================================
// B-11: Source retention across CAR export/import & GC
// ============================================================================

#[test]
fn b11_bundle_source_retention_across_car_roundtrip_and_gc() {
    let harness = TestHarness::new();
    let manifest_yaml = "title: Retain\nentry: index.json\ntype: type.yaml\n";
    let type_yaml = "contentType: application/json\n";
    let (head_cid, manifest_cid) = commit_valid_bundle(
        &harness.store,
        "/pkg",
        manifest_yaml,
        type_yaml,
        b"{\"ok\":true}",
        None,
    );

    // Export Bundle via CAR, import into a fresh store, run GC after staging expires.
    let exported = harness
        .store
        .export_car(&target(Some(head_cid), "/pkg"))
        .unwrap();

    let dest = TestHarness::new();
    let receipt = dest.store.upload_car(&exported.bytes[..]).unwrap();
    dest.store
        .commit(&commit_req(
            None,
            vec![bind_change(
                "/imported",
                receipt.cid.clone(),
                Condition::Absent,
            )],
        ))
        .unwrap();

    // Advance past staging TTL + old-HEAD grace and run GC.
    dest.advance(7200);
    dest.store.run_gc().unwrap();

    let inspected = dest.store.inspect(&inspect_req(None, "/imported")).unwrap();
    match inspected.node {
        Node::Bundle {
            tid,
            manifest_cid: mc,
            ..
        } => {
            assert_eq!(mc, manifest_cid);
            assert_eq!(
                tid.as_str(),
                "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am"
            );
        }
        other => panic!("expected preserved Bundle after CAR+GC, got {other:?}"),
    }

    // Probe confirms manifestCid is still complete via real directory links.
    let avail = dest.store.probe(&probe_req(vec![manifest_cid])).unwrap();
    assert_eq!(avail.states, vec![Presence::Complete]);
}

#[test]
fn bundle_car_import_preserves_literal_manifest_paths_in_a_fresh_store() {
    let fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../../spec/golden-vectors/literal-paths.json"
    ))
    .unwrap();
    let source = TestHarness::new();
    let mut changes = Vec::new();
    for section in ["files", "bundleFiles"] {
        for (name, value) in fixture[section].as_object().unwrap() {
            let bytes = value.as_str().unwrap().as_bytes();
            let cid = source.store.upload_file(bytes).unwrap().cid;
            changes.push(bind_change(&format!("/pkg/{name}"), cid, Condition::Absent));
        }
    }
    source.store.commit(&commit_req(None, changes)).unwrap();
    let original = source.store.inspect(&inspect_req(None, "/pkg")).unwrap();
    let exported = source.store.export_car(&target(None, "/pkg")).unwrap();

    let dest = TestHarness::new();
    let receipt = dest.store.upload_car(&exported.bytes[..]).unwrap();
    assert_eq!(receipt.cid, original.cid);
    dest.store
        .commit(&commit_req(
            None,
            vec![bind_change("/pkg", receipt.cid, Condition::Absent)],
        ))
        .unwrap();
    let rebound = dest.store.inspect(&inspect_req(None, "/pkg")).unwrap();
    assert_eq!(rebound.cid, original.cid);
    let Node::Bundle { manifest, .. } = rebound.node else {
        panic!("expected a recognized Bundle after CAR import");
    };
    assert_eq!(manifest.entry.as_str(), "issue #37.md");
    assert_eq!(manifest.r#type.as_str(), "type%.yaml");
    assert_eq!(manifest.preview.unwrap().as_str(), "C#/%20preview.yaml");
}

#[test]
fn u1_multilevel_file_175_chunks_smoke() {
    // Ensure PatternReader streams cleanly for 175 chunks (45,875,200 bytes).
    let graph = encode_file(PatternReader::new(175 * CHUNK_SIZE as u64)).unwrap();
    assert_eq!(
        graph.root_cid.as_str(),
        "bafybeie73j3heycdgkdsehpoe6cxh2y3iywtf6djpi3dzqrywevvjmazny"
    );
}
