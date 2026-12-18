//! Phase 1 TDD tests: Cross-Language / Golden Vector Compatibility Checks (G01–G05).

use std::path::PathBuf;

use ipab_protocol::*;
use serde_json::Value;

fn load_vector_file(name: &str) -> Value {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let path = manifest_dir.join("../../spec/golden-vectors").join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    serde_json::from_str(&raw).unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()))
}

#[test]
fn g01_unixfs_v1_golden_vectors_protocol_crosscheck() {
    let doc = load_vector_file("unixfs-v1.json");
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());

    for v in vectors {
        let id = v["id"].as_str().unwrap();
        let expected = &v["expected"];

        if let Some(root_cid) = expected["rootCid"].as_str() {
            Cid::parse(root_cid).unwrap_or_else(|e| panic!("{id}: invalid rootCid: {e}"));
        }
        if let Some(tail_cid) = expected["tailGroup"]["cid"].as_str() {
            Cid::parse(tail_cid).unwrap_or_else(|e| panic!("{id}: invalid tailGroup.cid: {e}"));
        }
        if let Some(names) = expected["sortedNames"].as_array() {
            for name in names {
                validate_path_segment(name.as_str().unwrap())
                    .unwrap_or_else(|e| panic!("{id}: invalid directory name: {e}"));
            }
        }
        if let (Some(byte_len), Some(range_hdr), Some(expected_cr)) = (
            v["input"]["byteLength"].as_u64(),
            v["input"]["range"].as_str(),
            expected["range"]["contentRange"].as_str(),
        ) {
            let parsed = parse_range_header(range_hdr)
                .unwrap_or_else(|e| panic!("{id}: range parse failed: {e}"));
            let res = resolve_range(Some(&parsed), byte_len);
            assert_eq!(
                res.content_range_header().as_deref(),
                Some(expected_cr),
                "{id}: range mismatch"
            );
        }
    }
}

#[test]
fn g02_bundle_tid_golden_vectors_protocol_crosscheck() {
    let doc = load_vector_file("bundle-tid.json");
    let vectors = doc["vectors"].as_array().unwrap();
    let mut saw_mandatory_tid = false;

    for v in vectors {
        let id = v["id"].as_str().unwrap();
        let expected = &v["expected"];

        if let Some(tid) = expected["tid"].as_str() {
            let parsed = Cid::parse(tid).unwrap_or_else(|e| panic!("{id}: invalid tid: {e}"));
            assert_eq!(parsed.codec(), 0x71, "{id}: TID must be dag-cbor (0x71)");
            if tid == "bafyreih6dqouekbhhaxm6vzlueav7k3dw37mxjmhsybbn5qzgv37mq57am" {
                saw_mandatory_tid = true;
            }
        }
        if let Some(mcid) = expected["manifestCid"].as_str() {
            Cid::parse(mcid).unwrap_or_else(|e| panic!("{id}: invalid manifestCid: {e}"));
        }
        if v["input"]["kind"].as_str() == Some("manifest")
            && expected["valid"].as_bool() == Some(true)
        {
            let normalized_json = serde_json::to_string(&expected["normalized"]).unwrap();
            let manifest: Manifest = from_str_strict(&normalized_json)
                .unwrap_or_else(|e| panic!("{id}: normalized Manifest failed: {e}"));
            manifest
                .validate()
                .unwrap_or_else(|e| panic!("{id}: Manifest::validate failed: {e}"));
        }
    }
    assert!(
        saw_mandatory_tid,
        "mandatory §4.1 TID vector must be present"
    );
}

#[test]
fn g03_trust_jws_golden_vectors_protocol_crosscheck() {
    let doc = load_vector_file("trust-jws.json");
    let vectors = doc["vectors"].as_array().unwrap();

    for v in vectors {
        let id = v["id"].as_str().unwrap();
        let kind = v["input"]["kind"].as_str().unwrap();
        let expected = &v["expected"];

        match kind {
            "key" => {
                let jwk_json = serde_json::to_string(&expected["jwk"]).unwrap();
                let jwk: PublicJwk = from_str_strict(&jwk_json).unwrap();
                jwk.validate().unwrap();
                let kid = KeyId::parse(expected["keyId"].as_str().unwrap()).unwrap();
                assert_eq!(kid.decode_bytes().unwrap().len(), 32);
            }
            "barrier" => {
                let b =
                    Bytes::from_base64url(expected["digestBase64Url"].as_str().unwrap()).unwrap();
                assert_eq!(b.len(), 32, "{id}: barrier digest must be 32 bytes");
            }
            "roster" => {
                let jws_str = v["input"]["jws"].as_str().unwrap();
                let err_code = expected["errorCode"].as_str();
                if err_code == Some("trust.invalidCredential") {
                    let res = Signed::parse(jws_str).and_then(|s| parse_roster_jws(&s));
                    assert!(
                        res.is_err(),
                        "{id}: structural negative must fail in Phase 1"
                    );
                } else {
                    // Valid or Phase-3 crypto/state negative: must pass Phase-1 structural parse.
                    let s = Signed::parse(jws_str).unwrap();
                    let parsed = parse_roster_jws(&s)
                        .unwrap_or_else(|e| panic!("{id}: structural parse failed: {e}"));
                    parsed.payload.validate().unwrap();
                    assert_eq!(parsed.compact.as_str(), jws_str);
                }
            }
            "decision" => {
                let jws_str = v["input"]["jws"].as_str().unwrap();
                let err_code = expected["errorCode"].as_str();
                if err_code == Some("trust.invalidCredential") {
                    let res = Signed::parse(jws_str)
                        .and_then(|s| parse_decision_jws(&s))
                        .and_then(|p| p.payload.validate());
                    assert!(
                        res.is_err(),
                        "{id}: structural negative must fail in Phase 1"
                    );
                } else {
                    let s = Signed::parse(jws_str).unwrap();
                    let parsed = parse_decision_jws(&s)
                        .unwrap_or_else(|e| panic!("{id}: structural parse failed: {e}"));
                    parsed.payload.validate().unwrap();
                    assert_eq!(parsed.compact.as_str(), jws_str);
                }
            }
            _ => {}
        }
    }
}

#[test]
fn g04_cross_language_wire_corpus_invariants() {
    // Key order & insignificant whitespace do not alter ordinary wire equality.
    let t1: Target = from_str_strict(r#"{"root":null,"path":"/"}"#).unwrap();
    let t2: Target = from_str_strict("{\n  \"path\" : \"/\" ,\n  \"root\" : null\n}").unwrap();
    assert_eq!(t1, t2);

    // U64 above JS MAX_SAFE_INTEGER round-trips losslessly as string.
    let big = U64::parse("18446744073709551615").unwrap();
    assert_eq!(
        to_string_canonical(&big).unwrap(),
        r#""18446744073709551615""#
    );
}

#[test]
fn g05_fixture_coverage_accounting() {
    for (file, suite) in [
        ("unixfs-v1.json", "unixfs-v1"),
        ("bundle-tid.json", "bundle-tid"),
        ("trust-jws.json", "trust-jws"),
    ] {
        let doc = load_vector_file(file);
        assert_eq!(doc["schemaVersion"].as_u64(), Some(1), "{file}");
        assert_eq!(doc["specVersion"].as_str(), Some(ABI_VERSION), "{file}");
        assert_eq!(doc["suite"].as_str(), Some(suite), "{file}");
        assert!(!doc["vectors"].as_array().unwrap().is_empty(), "{file}");
    }
}
