//! Phase 1 TDD tests: Content domain wire contracts (C01–C10).

mod common;

use common::*;
use ipab_protocol::*;

#[test]
fn c01_manifest_and_node_variants() {
    let manifest_json = r#"{"title":"Demo","description":"","entry":"index.mjs","type":"type.yaml","preview":null}"#;
    let m: Manifest = from_str_strict(manifest_json).unwrap();
    assert!(m.validate().is_ok());
    assert_eq!(to_string_canonical(&m).unwrap(), manifest_json);
    assert!(Manifest {
        preview: Some(BundleRelativePath::parse("\u{a0}").unwrap()),
        ..m
    }
    .validate()
    .is_err());

    assert!(from_str_strict::<Manifest>(
        r#"{"title":"   ","description":"","entry":"index.mjs","type":"type.yaml","preview":null}"#
    )
    .and_then(|m| m.validate().map(|_| m))
    .is_err());
    assert!(from_str_strict::<Manifest>(
        r#"{"version":0,"title":"Demo","description":"","entry":"index.mjs","type":"type.yaml","preview":null}"#
    )
    .is_err());
    assert!(from_str_strict::<Manifest>(
        r#"{"title":"Demo","description":"","entry":"index.mjs","type":"type.yaml"}"#
    )
    .is_err());

    let file: Node = from_str_strict(r#"{"kind":"file","size":"123"}"#).unwrap();
    assert_eq!(file.kind(), NodeKind::File);

    let block: Node = from_str_strict(r#"{"kind":"block","codec":"raw","size":"42"}"#).unwrap();
    assert_eq!(block.kind(), NodeKind::Block);

    let dir: Node =
        from_str_strict(r#"{"kind":"directory","entries":"5","invalidManifest":false}"#).unwrap();
    assert_eq!(dir.kind(), NodeKind::Directory);

    let bundle_json = format!(
        r#"{{"kind":"bundle","entries":"3","tid":"{CID_TID_JSON}","manifestCid":"{CID_MANIFEST}","manifest":{manifest_json}}}"#
    );
    let bundle: Node = from_str_strict(&bundle_json).unwrap();
    assert_eq!(bundle.kind(), NodeKind::Bundle);
    for invalid in [
        bundle_json.replace(CID_TID_JSON, CID_FILE_1),
        bundle_json.replace(CID_MANIFEST, CID_RAW_EMPTY),
        bundle_json.replace("Demo", " "),
    ] {
        assert!(from_str_strict::<Node>(&invalid).is_err());
    }

    assert!(from_str_strict::<Node>(r#"{"kind":"symlink","size":"1"}"#).is_err());
    assert!(from_str_strict::<Node>(r#"{"kind":"block","codec":"dag-pb","size":"1"}"#).is_err());
    assert!(from_str_strict::<Node>(r#"{"kind":"file","size":"1","entries":"0"}"#).is_err());
}

#[test]
fn c02_resolved_inspection_entry_and_page() {
    let insp_json = format!(
        r#"{{"rootCid":"{CID_DIR_UTF8}","cid":"{CID_FILE_1}","node":{{"kind":"file","size":"1"}}}}"#
    );
    let insp: Inspection = from_str_strict(&insp_json).unwrap();
    assert_eq!(insp.root_cid.as_str(), CID_DIR_UTF8);
    assert_eq!(insp.cid.as_str(), CID_FILE_1);

    let page_json = format!(
        r#"{{"rootCid":"{CID_DIR_UTF8}","cid":"{CID_DIR_UTF8}","entries":[{{"name":"a","cid":"{CID_FILE_1}","kind":"file"}}],"next":null}}"#
    );
    let page: Page = from_str_strict(&page_json).unwrap();
    let mut request = ContentListRequest {
        target: Target {
            root: None,
            path: Path::parse("/").unwrap(),
        },
        after: None,
        limit: UInt::new(1),
    };
    page.validate_for(&request).unwrap();
    request.after = Some("a".into());
    assert!(page.validate_for(&request).is_err());
    assert_eq!(page.entries.len(), 1);
    assert_eq!(page.next, None);
    let mut page = page;
    page.next = Some("nonexistent".into());
    assert!(from_str_strict::<Page>(&to_string_canonical(&page).unwrap()).is_err());
    page.next = None;
    page.entries.push(page.entries[0].clone());
    assert!(from_str_strict::<Page>(&to_string_canonical(&page).unwrap()).is_err());

    assert!(from_str_strict::<Entry>(&format!(
        r#"{{"name":"a/b","cid":"{CID_FILE_1}","kind":"file"}}"#
    ))
    .is_err());
}

#[test]
fn c03_content_inspect_request() {
    let req: ContentInspectRequest =
        from_str_strict(r#"{"target":{"root":null,"path":"/"}}"#).unwrap();
    assert_eq!(req.target.root, None);
    assert!(req.target.path.is_root());

    let req2: ContentInspectRequest = from_str_strict(&format!(
        r#"{{"target":{{"root":"{CID_DIR_UTF8}","path":"/sub/file"}}}}"#
    ))
    .unwrap();
    assert_eq!(req2.target.root.unwrap().as_str(), CID_DIR_UTF8);
    assert!(from_str_strict::<ContentInspectRequest>(r#"{"path":"/"}"#).is_err());
}

#[test]
fn c04_content_list_limits_and_opaque_after() {
    let ok: ContentListRequest =
        from_str_strict(r#"{"target":{"root":null,"path":"/"},"after":null,"limit":1024}"#)
            .unwrap();
    assert!(ok.validate().is_ok());

    let opaque: ContentListRequest =
        from_str_strict(r#"{"target":{"root":null,"path":"/"},"after":"../not-a-path","limit":1}"#)
            .unwrap();
    assert!(opaque.validate().is_ok());

    let zero: ContentListRequest =
        from_str_strict(r#"{"target":{"root":null,"path":"/"},"after":null,"limit":0}"#).unwrap();
    assert!(zero.validate().is_err());

    let too_high: ContentListRequest =
        from_str_strict(r#"{"target":{"root":null,"path":"/"},"after":null,"limit":1025}"#)
            .unwrap();
    assert!(too_high.validate().is_err());
}

#[test]
fn c05_receipt_presence_and_availability() {
    assert!(from_str_strict::<Availability>(&format!(
        r#"{{"states":[],"protectedUntil":"{TIME_VALID}"}}"#
    ))
    .is_err());
    let receipt: Receipt = from_str_strict(&format!(
        r#"{{"cid":"{CID_FILE_1}","protectedUntil":"{TIME_VALID}"}}"#
    ))
    .unwrap();
    assert_eq!(receipt.cid.as_str(), CID_FILE_1);

    let avail: Availability = from_str_strict(&format!(
        r#"{{"states":["missing","partial","complete"],"protectedUntil":"{TIME_VALID}"}}"#
    ))
    .unwrap();
    assert_eq!(
        avail.states,
        vec![Presence::Missing, Presence::Partial, Presence::Complete]
    );

    assert!(from_str_strict::<Presence>(r#""unknown""#).is_err());
}

#[test]
fn c06_content_probe_batch_bounds_and_duplicates() {
    let req = ContentProbeRequest {
        cids: vec![
            Cid::parse(CID_FILE_1).unwrap(),
            Cid::parse(CID_FILE_1).unwrap(),
        ],
    };
    assert!(req.validate().is_ok());
    assert_eq!(req.cids.len(), 2);
    let mut response = Availability {
        states: vec![Presence::Complete],
        protected_until: Time::parse(TIME_VALID).unwrap(),
    };
    assert!(response.validate_for(&req).is_err());
    response.states.push(Presence::Complete);
    response.validate_for(&req).unwrap();

    assert!(ContentProbeRequest { cids: vec![] }.validate().is_err());
    assert!(ContentProbeRequest {
        cids: vec![Cid::parse(CID_FILE_1).unwrap(); 4096],
    }
    .validate()
    .is_ok());
    assert_eq!(
        ContentProbeRequest {
            cids: vec![Cid::parse(CID_FILE_1).unwrap(); 4097],
        }
        .validate()
        .unwrap_err()
        .http_status(),
        413
    );
}

#[test]
fn c07_condition_and_change_unions() {
    assert_eq!(
        from_str_strict::<Condition>(r#"{"kind":"any"}"#).unwrap(),
        Condition::Any
    );
    assert_eq!(
        from_str_strict::<Condition>(r#"{"kind":"absent"}"#).unwrap(),
        Condition::Absent
    );
    assert!(
        from_str_strict::<Condition>(&format!(r#"{{"kind":"equal","cid":"{CID_FILE_1}"}}"#))
            .is_ok()
    );
    assert!(from_str_strict::<Condition>(r#"{"kind":"equal"}"#).is_err());
    assert!(
        from_str_strict::<Condition>(&format!(r#"{{"kind":"any","cid":"{CID_FILE_1}"}}"#)).is_err()
    );

    let bind: Change = from_str_strict(&format!(
        r#"{{"kind":"bind","path":"/a","cid":"{CID_FILE_1}","expect":{{"kind":"absent"}}}}"#
    ))
    .unwrap();
    assert_eq!(bind.path().as_str(), "/a");

    let remove: Change =
        from_str_strict(r#"{"kind":"remove","path":"/a","expect":{"kind":"any"}}"#).unwrap();
    assert_eq!(remove.path().as_str(), "/a");

    assert!(from_str_strict::<Change>(&format!(
        r#"{{"kind":"remove","path":"/a","cid":"{CID_FILE_1}","expect":{{"kind":"any"}}}}"#
    ))
    .is_err());
}

#[test]
fn c08_content_commit_batch_and_overlap_rules() {
    let cid = Cid::parse(CID_FILE_1).unwrap();
    let mk_bind = |p: &str| Change::Bind {
        path: Path::parse(p).unwrap(),
        cid: cid.clone(),
        expect: Condition::Any,
    };

    let ok = ContentCommitRequest {
        expected_head: None,
        changes: vec![
            mk_bind("/a"),
            mk_bind("/ab"),
            mk_bind("/A"),
            mk_bind("/%2F"),
        ],
    };
    assert!(ok.validate().is_ok());

    assert!(ContentCommitRequest {
        expected_head: None,
        changes: vec![]
    }
    .validate()
    .is_err());

    assert!(ContentCommitRequest {
        expected_head: None,
        changes: vec![mk_bind("/")]
    }
    .validate()
    .is_err());

    assert!(ContentCommitRequest {
        expected_head: None,
        changes: vec![mk_bind("/a"), mk_bind("/a")]
    }
    .validate()
    .is_err());

    assert!(ContentCommitRequest {
        expected_head: None,
        changes: vec![mk_bind("/a"), mk_bind("/a/b")]
    }
    .validate()
    .is_err());
    assert!(ContentCommitRequest {
        expected_head: None,
        changes: vec![mk_bind("/a/b"), mk_bind("/a")]
    }
    .validate()
    .is_err());

    let c1024: Vec<Change> = (0..1024).map(|i| mk_bind(&format!("/p{i}"))).collect();
    assert!(ContentCommitRequest {
        expected_head: None,
        changes: c1024
    }
    .validate()
    .is_ok());

    let c1025: Vec<Change> = (0..1025).map(|i| mk_bind(&format!("/p{i}"))).collect();
    assert_eq!(
        ContentCommitRequest {
            expected_head: None,
            changes: c1025
        }
        .validate()
        .unwrap_err()
        .http_status(),
        413
    );
    let overlap = ContentCommitRequest {
        expected_head: None,
        changes: vec![mk_bind("/a/b"), mk_bind("/a!"), mk_bind("/a")],
    };
    assert_eq!(overlap.validate().unwrap_err().http_status(), 400);
}

#[test]
fn c09_commit_wire_response_and_conflict_invariants() {
    let resp_json = format!(
        r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}","previousHead":"{CID_EMPTY_FILE}"}}"#
    );
    let resp: ContentCommitResponse = from_str_strict(&resp_json).unwrap();
    assert_eq!(resp.previous_head.as_str(), CID_EMPTY_FILE);
    assert_eq!(resp.head_cid.as_str(), CID_DIR_UTF8);

    let noop_json = format!(
        r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}","previousHead":"{CID_DIR_UTF8}"}}"#
    );
    assert!(from_str_strict::<ContentCommitResponse>(&noop_json).is_ok());
}

#[test]
fn c10_data_route_download_headers() {
    let root = Cid::parse(CID_DIR_UTF8).unwrap();
    let node = Cid::parse(CID_FILE_1).unwrap();

    let full = FileDownloadHeaders::from_resolution(
        root.clone(),
        node.clone(),
        &RangeResolution::Full { length: 10 },
    )
    .unwrap();
    assert_eq!(full.etag, format!("\"{CID_FILE_1}\""));
    assert_eq!(full.accept_ranges, "bytes");
    assert_eq!(full.content_length, 10);
    assert_eq!(full.content_range, None);

    let partial = FileDownloadHeaders::from_resolution(
        root.clone(),
        node.clone(),
        &RangeResolution::Partial {
            start: 2,
            end: 5,
            total_length: 10,
        },
    )
    .unwrap();
    assert_eq!(partial.content_length, 4);
    assert_eq!(partial.content_range.as_deref(), Some("bytes 2-5/10"));

    assert!(FileDownloadHeaders::from_resolution(
        root,
        node,
        &RangeResolution::Unsatisfied { total_length: 10 }
    )
    .is_err());

    assert_eq!(HEADER_IPAB_ROOT_CID, "Ipab-Root-Cid");
    assert_eq!(HEADER_IPAB_NODE_CID, "Ipab-Node-Cid");
}
