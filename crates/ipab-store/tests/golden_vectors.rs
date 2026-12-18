//! Locked golden vector verification for Phase 2 (`ipab-store`):
//! - All 11 vectors in `spec/golden-vectors/unixfs-v1.json`
//! - All 27 vectors in `spec/golden-vectors/bundle-tid.json`

mod common;

use std::collections::{BTreeMap, HashSet};

use ipab_protocol::{parse_range_header, Cid, Manifest, RangeResolution};
use ipab_store::blockstore::CODEC_DAG_PB;
use ipab_store::bundle::{parse_and_encode_bundle_type, parse_bundle_manifest};
use ipab_store::unixfs::dir::{encode_directory, DirEntryInput, DirectoryLayout};
use ipab_store::unixfs::file::{encode_file, encode_file_bytes};
use ipab_store::unixfs::proto::decode_pb_node_strict;
use ipab_store::unixfs::validate::validate_graph;
use serde_json::Value;
use sha2::{Digest, Sha256};

use common::{generated_dir_names, target, PatternReader, TestHarness};

const UNIXFS_VECTORS_JSON: &str = include_str!("../../../spec/golden-vectors/unixfs-v1.json");
const BUNDLE_VECTORS_JSON: &str = include_str!("../../../spec/golden-vectors/bundle-tid.json");

#[test]
fn golden_unixfs_v1_all_11_vectors() {
    let suite: Value = serde_json::from_str(UNIXFS_VECTORS_JSON).expect("valid unixfs-v1.json");
    assert_eq!(suite["schemaVersion"].as_u64(), Some(1));
    assert_eq!(suite["specVersion"].as_str(), Some("1.0.0"));
    assert_eq!(suite["suite"].as_str(), Some("unixfs-v1"));

    let vectors = suite["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 11, "unixfs-v1.json must contain 11 vectors");

    let mut seen_ids = HashSet::new();
    let mut encoded_files: BTreeMap<String, (Cid, u64)> = BTreeMap::new();
    let harness = TestHarness::new();

    for vec in vectors {
        let id = vec["id"].as_str().expect("vector id");
        assert!(seen_ids.insert(id.to_string()), "duplicate vector id: {id}");

        let input = &vec["input"];
        let expected = &vec["expected"];
        let expected_cid = Cid::parse(expected["rootCid"].as_str().unwrap()).unwrap();
        let expected_block_count = expected["blockCount"].as_u64().unwrap() as usize;
        let expected_tsize = expected["tsize"].as_u64().unwrap();
        let expected_root_bytes_len = expected["rootBlockBytes"].as_u64().unwrap() as usize;
        let expected_sha256 = expected["rootSha256Hex"].as_str().unwrap();
        let expected_links = expected["rootLinks"].as_u64().unwrap() as usize;

        match input["kind"].as_str().unwrap() {
            "file" => {
                assert_eq!(input["pattern"].as_str(), Some("i % 251"));
                let byte_len = input["byteLength"].as_u64().unwrap();

                let graph = encode_file(PatternReader::new(byte_len))
                    .unwrap_or_else(|e| panic!("[{id}] encode_file failed: {e}"));

                assert_eq!(graph.root_cid, expected_cid, "[{id}] rootCid");
                assert_eq!(graph.root_cid.codec(), CODEC_DAG_PB, "[{id}] root codec");
                assert_eq!(
                    graph.blocks.len(),
                    expected_block_count,
                    "[{id}] blockCount"
                );
                assert_eq!(graph.tsize, expected_tsize, "[{id}] tsize");
                assert_eq!(
                    graph.root_bytes.len(),
                    expected_root_bytes_len,
                    "[{id}] rootBlockBytes"
                );
                assert_eq!(
                    hex::encode(Sha256::digest(&graph.root_bytes)),
                    expected_sha256,
                    "[{id}] rootSha256Hex"
                );

                let decoded_root = decode_pb_node_strict(&graph.root_bytes)
                    .unwrap_or_else(|e| panic!("[{id}] decode_pb_node_strict failed: {e}"));
                assert_eq!(decoded_root.links.len(), expected_links, "[{id}] rootLinks");

                if let Some(hex_str) = expected.get("rootBlockHex").and_then(Value::as_str) {
                    assert_eq!(
                        hex::encode(&graph.root_bytes),
                        hex_str,
                        "[{id}] rootBlockHex"
                    );
                }

                if let Some(tail) = expected.get("tailGroup") {
                    let tail_cid = Cid::parse(tail["cid"].as_str().unwrap()).unwrap();
                    let tail_tsize = tail["tsize"].as_u64().unwrap();
                    let tail_hex = tail["blockHex"].as_str().unwrap();
                    let tail_bytes = graph
                        .blocks
                        .get(&tail_cid)
                        .unwrap_or_else(|| panic!("[{id}] missing tailGroup block {tail_cid}"));
                    assert_eq!(
                        hex::encode(tail_bytes),
                        tail_hex,
                        "[{id}] tailGroup.blockHex"
                    );
                    let tail_link = decoded_root.links.last().unwrap();
                    assert_eq!(tail_link.tsize, Some(tail_tsize), "[{id}] tailGroup.tsize");
                }

                let summary = validate_graph(&graph.root_cid, |c| Ok(graph.blocks.get(c).cloned()))
                    .unwrap_or_else(|e| panic!("[{id}] validate_graph failed: {e}"));
                assert_eq!(
                    summary.block_count, expected_block_count,
                    "[{id}] validated block_count"
                );
                assert_eq!(summary.tsize, expected_tsize, "[{id}] validated tsize");

                // Also verify streaming upload + Range read when range is specified.
                if let Some(range_header) = input.get("range").and_then(Value::as_str) {
                    let receipt = harness
                        .store
                        .upload_file(PatternReader::new(byte_len))
                        .unwrap_or_else(|e| panic!("[{id}] upload_file failed: {e}"));
                    assert_eq!(receipt.cid, expected_cid, "[{id}] uploaded receipt cid");

                    let parsed_range = parse_range_header(range_header).unwrap();
                    let download = harness
                        .store
                        .download_file(&target(Some(receipt.cid.clone()), "/"), Some(&parsed_range))
                        .unwrap_or_else(|e| panic!("[{id}] download_file range failed: {e}"));
                    let exp_range = &expected["range"];
                    assert_eq!(
                        download.meta.resolution.content_range_header().as_deref(),
                        exp_range["contentRange"].as_str(),
                        "[{id}] Content-Range"
                    );
                    assert!(matches!(
                        download.meta.resolution,
                        RangeResolution::Partial { .. }
                    ));
                    assert_eq!(
                        hex::encode(&download.data),
                        exp_range["bytesHex"].as_str().unwrap(),
                        "[{id}] range bytesHex"
                    );
                }

                encoded_files.insert(id.to_string(), (graph.root_cid, graph.tsize));
            }
            "directory" => {
                let file_id = input["fileId"].as_str().unwrap();
                let (file_cid, file_tsize) = encoded_files
                    .get(file_id)
                    .unwrap_or_else(|| panic!("[{id}] referenced fileId {file_id} not yet encoded"))
                    .clone();

                let names: Vec<String> = if let Some(literal) =
                    input["entries"].get("names").and_then(Value::as_array)
                {
                    literal
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect()
                } else {
                    let count = input["entries"]["count"].as_u64().unwrap() as usize;
                    let width = input["entries"]["decimalWidth"].as_u64().unwrap() as usize;
                    let suffix = input["entries"]["lastSuffix"].as_str().unwrap();
                    generated_dir_names(count, width, suffix)
                };

                let dir_inputs: Vec<DirEntryInput> = names
                    .iter()
                    .map(|name| DirEntryInput {
                        name: name.clone(),
                        cid: file_cid.clone(),
                        tsize: file_tsize,
                    })
                    .collect();

                let encoded = encode_directory(&dir_inputs)
                    .unwrap_or_else(|e| panic!("[{id}] encode_directory failed: {e}"));

                assert_eq!(encoded.root_cid, expected_cid, "[{id}] rootCid");
                assert_eq!(encoded.root_cid.codec(), CODEC_DAG_PB, "[{id}] root codec");
                assert_eq!(
                    encoded.root_bytes.len(),
                    expected_root_bytes_len,
                    "[{id}] rootBlockBytes"
                );
                assert_eq!(
                    hex::encode(Sha256::digest(&encoded.root_bytes)),
                    expected_sha256,
                    "[{id}] rootSha256Hex"
                );
                assert_eq!(encoded.tsize, expected_tsize, "[{id}] tsize");
                assert_eq!(
                    encoded.flat_block_bytes,
                    expected["flatBlockBytes"].as_u64().unwrap() as usize,
                    "[{id}] flatBlockBytes"
                );

                let expected_layout = match expected["layout"].as_str().unwrap() {
                    "Directory" => DirectoryLayout::Directory,
                    "HAMTShard" => DirectoryLayout::HamtShard,
                    other => panic!("unexpected layout {other}"),
                };
                assert_eq!(encoded.layout, expected_layout, "[{id}] layout");

                let decoded_root = decode_pb_node_strict(&encoded.root_bytes)
                    .unwrap_or_else(|e| panic!("[{id}] decode_pb_node_strict failed: {e}"));
                assert_eq!(decoded_root.links.len(), expected_links, "[{id}] rootLinks");

                if let Some(hex_str) = expected.get("rootBlockHex").and_then(Value::as_str) {
                    assert_eq!(
                        hex::encode(&encoded.root_bytes),
                        hex_str,
                        "[{id}] rootBlockHex"
                    );
                }
                if let Some(data_hex) = expected.get("rootDataHex").and_then(Value::as_str) {
                    assert_eq!(
                        hex::encode(decoded_root.data.as_deref().unwrap_or(&[])),
                        data_hex,
                        "[{id}] rootDataHex"
                    );
                }
                if let Some(sorted) = expected.get("sortedNames").and_then(Value::as_array) {
                    let expected_sorted: Vec<&str> =
                        sorted.iter().map(|v| v.as_str().unwrap()).collect();
                    let actual_sorted: Vec<&str> = decoded_root
                        .links
                        .iter()
                        .map(|l| l.name.as_deref().unwrap())
                        .collect();
                    assert_eq!(actual_sorted, expected_sorted, "[{id}] sortedNames");
                }

                // Combine directory blocks with the shared file-1 blocks to verify full reachable blockCount.
                let file1 = encode_file(PatternReader::new(1)).unwrap();
                let mut all_blocks = encoded.blocks.clone();
                all_blocks.extend(file1.blocks);
                let summary = validate_graph(&encoded.root_cid, |c| Ok(all_blocks.get(c).cloned()))
                    .unwrap_or_else(|e| panic!("[{id}] validate_graph failed: {e}"));
                assert_eq!(
                    summary.block_count, expected_block_count,
                    "[{id}] reachable distinct blockCount"
                );
                assert_eq!(summary.tsize, expected_tsize, "[{id}] validated tsize");
            }
            other => panic!("unexpected unixfs vector kind: {other}"),
        }
    }

    assert_eq!(seen_ids.len(), 11);
}

#[test]
fn golden_bundle_tid_all_27_vectors() {
    let suite: Value = serde_json::from_str(BUNDLE_VECTORS_JSON).expect("valid bundle-tid.json");
    assert_eq!(suite["schemaVersion"].as_u64(), Some(1));
    assert_eq!(suite["specVersion"].as_str(), Some("1.0.0"));
    assert_eq!(suite["suite"].as_str(), Some("bundle-tid"));

    let vectors = suite["vectors"].as_array().expect("vectors array");
    assert_eq!(vectors.len(), 27, "bundle-tid.json must contain 27 vectors");

    let mut seen_ids = HashSet::new();

    for vec in vectors {
        let id = vec["id"].as_str().expect("vector id");
        assert!(seen_ids.insert(id.to_string()), "duplicate vector id: {id}");

        let input = &vec["input"];
        let expected = &vec["expected"];
        let yaml_bytes = input["yaml"].as_str().unwrap().as_bytes();
        let expect_valid = expected["valid"].as_bool().unwrap();

        match input["kind"].as_str().unwrap() {
            "type" => {
                assert!(expect_valid, "[{id}] type vectors in suite are valid");
                let encoded = parse_and_encode_bundle_type(yaml_bytes)
                    .unwrap_or_else(|e| panic!("[{id}] parse_and_encode_bundle_type failed: {e}"));

                let expected_norm = &expected["normalized"];
                assert_eq!(
                    encoded.normalized.content_type,
                    expected_norm["contentType"].as_str().unwrap(),
                    "[{id}] normalized.contentType"
                );
                assert_eq!(
                    encoded.normalized.schema.as_ref(),
                    expected_norm.get("schema"),
                    "[{id}] normalized.schema"
                );
                assert_eq!(
                    hex::encode(&encoded.dag_cbor),
                    expected["dagCborHex"].as_str().unwrap(),
                    "[{id}] dagCborHex"
                );
                assert_eq!(
                    encoded.tid.as_str(),
                    expected["tid"].as_str().unwrap(),
                    "[{id}] tid"
                );
            }
            "manifest" => {
                if expect_valid {
                    let parsed = parse_bundle_manifest(yaml_bytes)
                        .unwrap_or_else(|e| panic!("[{id}] parse_bundle_manifest failed: {e}"));
                    let expected_manifest: Manifest =
                        serde_json::from_value(expected["normalized"].clone()).unwrap();
                    assert_eq!(parsed, expected_manifest, "[{id}] five-field manifest view");

                    // Verify original UTF-8 YAML bytes produce the exact UnixFS manifestCid.
                    let file_graph = encode_file_bytes(yaml_bytes).unwrap();
                    assert_eq!(
                        file_graph.root_cid.as_str(),
                        expected["manifestCid"].as_str().unwrap(),
                        "[{id}] manifestCid"
                    );
                } else {
                    let res = parse_bundle_manifest(yaml_bytes);
                    assert!(
                        res.is_err(),
                        "[{id}] expected invalid manifest to be rejected, got Ok({:?})",
                        res.ok()
                    );
                }
            }
            other => panic!("unexpected bundle-tid vector kind: {other}"),
        }
    }

    assert_eq!(seen_ids.len(), 27);
}

#[test]
fn golden_mandatory_application_json_tid_known_answer() {
    let encoded = parse_and_encode_bundle_type(b"contentType: application/json\n").unwrap();
    assert_eq!(
        hex::encode(&encoded.dag_cbor),
        "a16b636f6e74656e7454797065706170706c69636174696f6e2f6a736f6e"
    );
    assert_eq!(
        encoded.tid.as_str(),
        "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am"
    );
}
