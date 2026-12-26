//! Phase 1 TDD tests: Strict JSON & Primitive Value Validation Matrix (P01–P21).

mod common;

use common::*;
use ipab_protocol::*;

// ---------------------------------------------------------------------------
// P01–P06: Strict JSON
// ---------------------------------------------------------------------------

#[test]
fn p01_strict_json_single_value_and_syntax() {
    assert!(validate_strict_json(b" \t\r\n { } \r\n ").is_ok());
    assert!(from_str_strict::<Empty>(" \n\t{}\r\n ").is_ok());

    for bad in [
        b"".as_slice(),
        b"   ",
        b"{",
        b"{}{}",
        b"{} true",
        b"{} // comment",
        b"/* comment */ {}",
        b"{'a': 1}",
        b"{\"a\": 1,}",
        b"undefined",
    ] {
        assert!(
            validate_strict_json(bad).is_err(),
            "expected strict JSON rejection for {:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[test]
fn p02_closed_objects_reject_unknown_keys() {
    assert!(from_str_strict::<Empty>(r#"{"extra":1}"#).is_err());
    assert!(from_str_strict::<Target>(r#"{"root":null,"path":"/","extra":true}"#).is_err());
    assert!(from_str_strict::<KernelInfo>(&format!(
        r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_0}","abiVersion":"1.0.0","implementation":{{"name":"ipab","version":"0.1.0","extra":1}},"deviceId":"{UUID_V4_A}"}}"#
    ))
    .is_err());
}

#[test]
fn wire_objects_are_not_positional_arrays() {
    assert!(from_str_strict::<Target>(r#"[null,"/"]"#).is_err());
    assert!(from_str_strict::<ContentInspectRequest>(r#"{"target":[null,"/"]}"#).is_err());
    assert!(from_str_strict::<State>(r#"["running"]"#).is_err());
    assert!(parse_up_frame(b"{\"kind\":\"message\",\"payload\":[\"\"]}\n").is_err());
    assert!(from_str_strict::<TrustApplyResponse>("[true]").is_err());
    let err = from_str_strict::<Target>(r#"{"secret-input":0}"#).unwrap_err();
    assert!(!err.into_failure().error.message.contains("secret-input"));
}

#[test]
fn strict_depth_limit_and_long_utf8_runs() {
    let nested = format!("{}0{}", "[".repeat(129), "]".repeat(129));
    assert_eq!(
        validate_strict_json(nested.as_bytes())
            .unwrap_err()
            .http_status(),
        413
    );
    let text = "🙂".repeat(65536);
    assert_eq!(
        from_str_strict::<String>(&format!("\"{text}\"")).unwrap(),
        text
    );
}

#[test]
fn p03_required_fields_and_explicit_nulls() {
    assert!(from_str_strict::<Target>(r#"{"path":"/"}"#).is_err());
    let ok = from_str_strict::<Target>(r#"{"root":null,"path":"/"}"#).unwrap();
    assert_eq!(ok.root, None);
    assert_eq!(ok.path.as_str(), "/");

    assert!(from_str_strict::<Target>(r#"{"root":null,"path":null}"#).is_err());
}

#[test]
fn p04_duplicate_keys_rejected_at_all_depths_and_escapes() {
    for bad in [
        r#"{"a":1,"a":1}"#,
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":1}"#,
        r#"{"outer":{"inner":1,"inner":2}}"#,
        r#"{"arr":[{"k":1,"k":1}]}"#,
        r#"{"root":null,"root":null,"path":"/"}"#,
        r#"{"root":null,"path":"/","\u0070ath":"/"}"#,
    ] {
        assert!(
            validate_strict_json(bad.as_bytes()).is_err(),
            "duplicate key must be rejected: {bad}"
        );
    }
    assert!(from_str_strict::<Target>(r#"{"root":null,"path":"/","path":"/"}"#).is_err());
}

#[test]
fn p05_unicode_bom_and_surrogates() {
    let with_bom = [0xEF, 0xBB, 0xBF, b'{', b'}'];
    assert!(validate_strict_json(&with_bom).is_err());
    assert!(validate_strict_json(&[b'"', 0xFF, 0xFE, b'"']).is_err());

    assert!(validate_strict_json(br#"{"s":"\uD800"}"#).is_err());
    assert!(validate_strict_json(br#"{"s":"\uDC00"}"#).is_err());
    assert!(validate_strict_json(br#"{"s":"\uD83D\u0041"}"#).is_err());

    assert!(validate_strict_json(br#"{"s":"\uD83D\uDE00"}"#).is_ok());
    assert!(validate_strict_json(br#"{"s":"\uFEFF"}"#).is_ok());
}

#[test]
fn p06_numbers_safe_integer_and_finite_rules() {
    assert!(validate_strict_json(b"9007199254740991").is_ok());
    assert!(validate_strict_json(b"-9007199254740991").is_ok());
    assert!(validate_strict_json(b"3.14159").is_ok());

    for bad in [
        "9007199254740992",
        "-9007199254740992",
        "9007199254740992.0",
        "-9007199254740992.0",
        "1e20",
        "1e400",
        "-1e400",
        r#"{"nested":[9007199254740992]}"#,
        "NaN",
        "Infinity",
        "-Infinity",
    ] {
        assert!(
            validate_strict_json(bad.as_bytes()).is_err(),
            "unsafe/non-finite number must be rejected: {bad}"
        );
    }

    assert!(from_str_strict::<UInt>("1.5").is_err());
    assert!(from_str_strict::<UInt>(r#""1""#).is_err());
}

// ---------------------------------------------------------------------------
// P07–P13: Scalar Primitives
// ---------------------------------------------------------------------------

#[test]
fn p07_empty_object() {
    let e = from_str_strict::<Empty>("{}").unwrap();
    assert_eq!(to_string_canonical(&e).unwrap(), "{}");

    for bad in [r#"{"a":1}"#, "[]", "null", "0", r#""""#, "true"] {
        assert!(
            from_str_strict::<Empty>(bad).is_err(),
            "should reject {bad}"
        );
    }
}

#[test]
fn p08_uint_bounds_and_spellings() {
    assert_eq!(from_str_strict::<UInt>("0").unwrap().get(), 0);
    assert_eq!(
        from_str_strict::<UInt>("4294967295").unwrap().get(),
        u32::MAX
    );
    assert_eq!(from_str_strict::<UInt>("1e2").unwrap().get(), 100);
    assert_eq!(from_str_strict::<UInt>("42.0").unwrap().get(), 42);
    assert_eq!(from_str_strict::<UInt>("4200.00e-2").unwrap().get(), 42);
    for rounded in [
        "1.00000000000000001",
        "1e-999",
        "-1e-999",
        "4294967295.00000001",
    ] {
        assert!(from_str_strict::<UInt>(rounded).is_err());
        assert!(
            from_str_strict::<Exit>(&format!(r#"{{"kind":"code","code":{rounded}}}"#)).is_err()
        );
    }

    for bad in ["-1", "4294967296", "1.5", r#""0""#, "true", "null"] {
        assert!(from_str_strict::<UInt>(bad).is_err(), "should reject {bad}");
    }
}

#[test]
fn p09_u64_canonical_decimal_strings() {
    assert_eq!(U64::parse("0").unwrap().get(), 0);
    assert_eq!(U64::parse("18446744073709551615").unwrap().get(), u64::MAX);
    let above_safe = from_str_strict::<U64>(r#""9007199254740993""#).unwrap();
    assert_eq!(above_safe.get(), 9_007_199_254_740_993);
    assert_eq!(
        to_string_canonical(&above_safe).unwrap(),
        r#""9007199254740993""#
    );

    for bad in [
        "",
        "00",
        "01",
        "+1",
        "-1",
        " 1",
        "1 ",
        "1.0",
        "1e2",
        "١",
        "18446744073709551616",
    ] {
        assert!(U64::parse(bad).is_err(), "should reject U64 {bad:?}");
    }
    assert!(from_str_strict::<U64>("1").is_err());
    assert!(from_str_strict::<U64>("null").is_err());
}

#[test]
fn p10_time_strict_utc_calendar() {
    for good in [
        TIME_VALID,
        TIME_LEAP,
        "2000-02-29T00:00:00.000Z",
        "0001-01-01T00:00:00.000Z",
        "9999-12-31T23:59:59.999Z",
    ] {
        let t = Time::parse(good).unwrap();
        assert_eq!(t.as_str(), good);
    }

    for bad in [
        "2023-02-29T00:00:00.000Z",
        "1900-02-29T00:00:00.000Z",
        "2026-04-31T00:00:00.000Z",
        "2026-13-01T00:00:00.000Z",
        "2026-00-01T00:00:00.000Z",
        "2026-01-00T00:00:00.000Z",
        "2026-01-01T24:00:00.000Z",
        "2026-01-01T00:60:00.000Z",
        "2026-01-01T00:00:60.000Z",
        "2026-01-01t00:00:00.000Z",
        "2026-01-01T00:00:00.000z",
        "2026-01-01T00:00:00Z",
        "2026-01-01T00:00:00.0Z",
        "2026-01-01T00:00:00.00Z",
        "2026-01-01T00:00:00.0000Z",
        "2026-01-01T00:00:00.000+00:00",
        " 2026-01-01T00:00:00.000Z",
        "2026-01-01T00:00:00.000Z ",
    ] {
        assert!(Time::parse(bad).is_err(), "should reject Time {bad:?}");
    }
}

#[test]
fn p11_id_lowercase_uuid_v4() {
    for good in [UUID_V4_A, UUID_V4_B, UUID_V4_C, UUID_BOOT] {
        assert_eq!(Id::parse(good).unwrap().as_str(), good);
    }

    for bad in [
        "00000000-0000-4000-8000-00000000000A",
        UUID_V1_NON_V4,
        "00000000-0000-3000-8000-000000000001",
        "00000000-0000-5000-8000-000000000001",
        "00000000-0000-4000-c000-000000000001",
        "00000000-0000-4000-7000-000000000001",
        "00000000-0000-0000-0000-000000000000",
        "00000000000040008000000000000001",
        "{00000000-0000-4000-8000-000000000001}",
        "urn:uuid:00000000-0000-4000-8000-000000000001",
        " 00000000-0000-4000-8000-000000000001",
    ] {
        assert!(Id::parse(bad).is_err(), "should reject Id {bad:?}");
    }
}

#[test]
fn p12_bytes_canonical_unpadded_base64url() {
    let empty = Bytes::from_base64url("").unwrap();
    assert!(empty.is_empty());
    assert_eq!(empty.to_base64url(), "");

    let bin = Bytes::new(vec![0x00, 0xFF, 0xFE, 0x80, 0x7F]);
    let enc = bin.to_base64url();
    assert_eq!(Bytes::from_base64url(&enc).unwrap(), bin);

    for bad in [
        "AA==", "AA=", "ab+c", "ab/c", "AA BB", "A", "AB", "AAB", "***",
    ] {
        assert!(
            Bytes::from_base64url(bad).is_err(),
            "should reject Bytes {bad:?}"
        );
    }
}

#[test]
fn p13_cid_strict_cidv1_base32_sha256() {
    assert_eq!(Cid::parse(CID_RAW_EMPTY).unwrap().codec(), 0x55);
    assert_eq!(Cid::parse(CID_EMPTY_FILE).unwrap().codec(), 0x70);
    assert_eq!(Cid::parse(CID_TID_JSON).unwrap().codec(), 0x71);

    for bad in [
        "QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn",
        "BAFYBEIF7ZTNHQ65LUMVVTR4EKCWD2IFWGM3AWQ4ZFR3SRH462RWYINLB4Y",
        "z2j2...",
        "f01551220e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "bafybeif7ztnhq65lumvvtr4ekcwd2ifwgm3awq4zfr3srh462rwyinlb4y==",
        "bafybei",
        "bafybeif7ztnhq65lumvvtr4ekcwd2ifwgm3awq4zfr3srh462rwyinlb4yaaaa",
    ] {
        assert!(Cid::parse(bad).is_err(), "should reject Cid {bad:?}");
    }
}

// ---------------------------------------------------------------------------
// P14–P18: Paths, GET Query, Target & Cursor
// ---------------------------------------------------------------------------

#[test]
fn p14_path_shape() {
    assert!(Path::parse("/").unwrap().is_root());
    assert_eq!(Path::parse("/a/b").unwrap().segments(), vec!["a", "b"]);

    for bad in [
        "",
        "a",
        "a/b",
        "/a/",
        "//",
        "/a//b",
        "/.",
        "/..",
        "/a/./b",
        "/a/../b",
        "/a\\b",
        "/a\0b",
        "/a\x01b",
        "/a\x1fb",
        "/a\x7fb",
        "/a\u{0085}b",
    ] {
        assert!(Path::parse(bad).is_err(), "should reject Path {bad:?}");
    }
}

#[test]
fn p15_path_byte_and_segment_limits() {
    assert!(Path::parse(&format!("/{}", "a".repeat(254))).is_ok());
    assert!(Path::parse(&format!("/{}", "a".repeat(255))).is_ok());
    assert!(Path::parse(&format!("/{}", "a".repeat(256))).is_err());

    assert!(Path::parse(&format!("/{}", "中".repeat(85))).is_ok());
    assert!(Path::parse(&format!("/{}a", "中".repeat(85))).is_err());

    assert!(Path::parse(&"/a".repeat(255)).is_ok());
    assert!(Path::parse(&"/a".repeat(256)).is_ok());
    assert!(Path::parse(&"/a".repeat(257)).is_err());

    let seg255 = "a".repeat(255);
    let mut p4096 = String::new();
    for _ in 0..16 {
        p4096.push('/');
        p4096.push_str(&seg255);
    }
    assert_eq!(p4096.len(), 4096);
    assert!(Path::parse(&p4096).is_ok());
    assert!(Path::parse(&p4096[..4095]).is_ok());

    let mut p4097 = String::new();
    for _ in 0..16 {
        p4097.push('/');
        p4097.push_str(&"a".repeat(254));
    }
    p4097.push('/');
    p4097.push_str(&"a".repeat(16));
    assert_eq!(p4097.len(), 4097);
    assert!(Path::parse(&p4097).is_err());
}

#[test]
fn p16_path_nfc_case_and_literal_percent() {
    assert!(Path::parse("/\u{00E9}").is_ok());
    assert!(Path::parse("/e\u{0301}").is_err());
    assert_ne!(
        Path::parse("/Alpha").unwrap(),
        Path::parse("/alpha").unwrap()
    );

    let p = Path::parse("/a+b/%2F/col:on").unwrap();
    assert_eq!(p.segments(), vec!["a+b", "%2F", "col:on"]);
    for path in [
        "/issue #37.md",
        "/100% complete.txt",
        "/C#/%20literal.txt",
        "/C#/ literal.txt",
        "/a%GGb",
        "/%2520",
        "/a?b",
        "/foo.",
        "/bar ",
    ] {
        assert_eq!(Path::parse(path).unwrap().as_str(), path);
    }
    for json in [
        r##"{"root":null,"path":"/issue #\uD800.md"}"##,
        r#"{"root":null,"path":"/100%\uDC00.txt"}"#,
    ] {
        assert!(serde_json::from_str::<Target>(json).is_err());
    }
}

#[test]
fn p17_get_target_query_decoding_and_validation() {
    assert_eq!(
        parse_get_target_query("root=head&path=/a+%20%23")
            .unwrap()
            .path
            .as_str(),
        "/a+ #"
    );
    for raw in ["/a b", "/c#d", "/é"] {
        assert!(parse_get_target_query(&format!("root=head&path={raw}")).is_err());
    }
    let t = parse_get_target_query("root=head&path=%2Fa%2Bb%2F%252F").unwrap();
    assert_eq!(t.root, None);
    assert_eq!(t.path.as_str(), "/a+b/%2F");

    let t_cid = parse_get_target_query(&format!("root={CID_DIR_UTF8}&path=%2F")).unwrap();
    assert_eq!(t_cid.root.as_ref().unwrap().as_str(), CID_DIR_UTF8);
    assert!(t_cid.path.is_root());

    for bad in [
        "root=HEAD&path=%2F",
        "root=head",
        "path=%2F",
        "root=head&path=%2F&extra=1",
        "root=head&root=head&path=%2F",
        "root=head&path=%2F%GG",
        "root=head&path=%2F%FF",
        "root=head&path=%2F%00",
        "root=head&path=%2F..%2Fa",
        "root=not-a-cid&path=%2F",
    ] {
        assert!(
            parse_get_target_query(bad).is_err(),
            "should reject GET target query: {bad}"
        );
    }
}

#[test]
fn range_rejects_non_ascii_unit_and_invalid_partial_lengths_without_panicking() {
    assert_eq!(
        parse_range_header("bytesé0-1").unwrap_err().code(),
        ErrorCode::ProtocolInvalidRange
    );
    for (start, end) in [(1, 0), (0, u64::MAX)] {
        assert_eq!(
            RangeResolution::Partial {
                start,
                end,
                total_length: u64::MAX
            }
            .content_length(),
            None
        );
    }
}

#[test]
fn p18_target_and_cursor() {
    let c0 = Cursor::parse(CURSOR_0).unwrap();
    assert_eq!(c0.sequence().get(), 0);
    let cmax = Cursor::parse(CURSOR_MAX).unwrap();
    assert_eq!(cmax.sequence().get(), u64::MAX);

    let non_v4 = Cursor::parse(&format!("{UUID_V1_NON_V4}:7")).unwrap();
    assert_eq!(non_v4.boot(), UUID_V1_NON_V4);
    assert_eq!(non_v4.sequence().get(), 7);

    for bad in [
        "",
        UUID_BOOT,
        ":0",
        "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:",
        "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:01",
        "93aaddbe-cd94-45ca-9bb2-b25d13b792b9:1:2",
        "93AADDBE-CD94-45CA-9BB2-B25D13B792B9:0",
    ] {
        assert!(Cursor::parse(bad).is_err(), "should reject Cursor {bad:?}");
    }
}

// ---------------------------------------------------------------------------
// P19–P20: Single HTTP Range Syntax & Resolution
// ---------------------------------------------------------------------------

#[test]
fn p19_range_syntax() {
    assert!(parse_range_header("bytes=0-0").is_ok());
    assert!(parse_range_header("BYTES=0001-0005").is_ok());
    assert!(parse_range_header("ByTeS=10-").is_ok());
    assert!(parse_range_header("bytes=-500").is_ok());
    assert!(parse_range_header("bytes=1-18446744073709551616").is_ok());

    for bad in [
        "",
        "items=0-5",
        "bytes=",
        "bytes=-",
        "bytes=a-b",
        "bytes=10-5",
        "bytes=0-1,2-3",
        "bytes=0-1, 2-3",
        "bytes=+0-5",
        "bytes=0-5.5",
        "bytes=1-2-3",
    ] {
        let err = parse_range_header(bad).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolInvalidRange, "bad={bad:?}");
        assert_eq!(err.http_status(), 400);
    }
}

#[test]
fn p20_range_resolution() {
    assert_eq!(resolve_range(None, 0), RangeResolution::Full { length: 0 });
    assert_eq!(
        resolve_range(None, 10),
        RangeResolution::Full { length: 10 }
    );

    let r = parse_range_header("bytes=1-18446744073709551616").unwrap();
    let res = resolve_range(Some(&r), 10);
    assert_eq!(
        res,
        RangeResolution::Partial {
            start: 1,
            end: 9,
            total_length: 10
        }
    );
    assert_eq!(res.http_status(), 206);
    assert_eq!(res.content_range_header().as_deref(), Some("bytes 1-9/10"));
    assert_eq!(res.content_length(), Some(9));

    let r_suf = parse_range_header("bytes=-18446744073709551616").unwrap();
    assert_eq!(
        resolve_range(Some(&r_suf), 10),
        RangeResolution::Partial {
            start: 0,
            end: 9,
            total_length: 10
        }
    );

    let r_unsat = parse_range_header("bytes=18446744073709551616-").unwrap();
    let res_416 = resolve_range(Some(&r_unsat), 10);
    assert_eq!(res_416, RangeResolution::Unsatisfied { total_length: 10 });
    assert_eq!(res_416.http_status(), 416);
    assert_eq!(
        res_416.content_range_header().as_deref(),
        Some("bytes */10")
    );

    let r0 = parse_range_header("bytes=0-0").unwrap();
    assert_eq!(
        resolve_range(Some(&r0), 0),
        RangeResolution::Unsatisfied { total_length: 0 }
    );
    let r_zero_suf = parse_range_header("bytes=-0").unwrap();
    assert_eq!(
        resolve_range(Some(&r_zero_suf), 10),
        RangeResolution::Unsatisfied { total_length: 10 }
    );
    let r_at_end = parse_range_header("bytes=10-").unwrap();
    assert_eq!(
        resolve_range(Some(&r_at_end), 10),
        RangeResolution::Unsatisfied { total_length: 10 }
    );

    let r_max = parse_range_header("bytes=18446744073709551614-18446744073709551614").unwrap();
    assert_eq!(
        resolve_range(Some(&r_max), u64::MAX),
        RangeResolution::Partial {
            start: u64::MAX - 1,
            end: u64::MAX - 1,
            total_length: u64::MAX
        }
    );
}

// ---------------------------------------------------------------------------
// P21: Bundle-Relative Path Contract
// ---------------------------------------------------------------------------

#[test]
fn p21_bundle_relative_paths_and_collisions() {
    let entry = BundleRelativePath::parse("issue #37.md").unwrap();
    let ty = BundleRelativePath::parse("100% complete.txt").unwrap();
    let preview = BundleRelativePath::parse("C#/%20literal.txt").unwrap();
    assert!(validate_bundle_path_set(&entry, &ty, Some(&preview)).is_ok());
    for path in [
        entry.as_str(),
        ty.as_str(),
        preview.as_str(),
        "C#/ literal.txt",
        "C#.md",
        "100%.txt",
        "notes/a%GGb.txt",
        "notes/%2520.txt",
        "notes/a+b#1%.md",
        "notes/%2e%2e",
        "a%20b",
        "a#b",
    ] {
        assert_eq!(BundleRelativePath::parse(path).unwrap().as_str(), path);
    }

    let seg60 = "😀".repeat(60);
    let mut p1024 = Vec::new();
    for _ in 0..8 {
        p1024.push(seg60.clone());
    }
    p1024.push("#%".repeat(28));
    let s1024 = p1024.join("/");
    assert_eq!(s1024.encode_utf16().count(), 1024);
    assert!(BundleRelativePath::parse(&s1024).is_ok());
    let s1025 = format!("{s1024}a");
    assert_eq!(s1025.encode_utf16().count(), 1025);
    assert!(BundleRelativePath::parse(&s1025).is_err());

    for bad in [
        "",
        "/leading",
        "trailing/",
        "a:b",
        "a*b",
        "a?b",
        "a\"b",
        "a<b",
        "a>b",
        "a|b",
        "dir./file",
        "file.",
        "dir /file",
        "file ",
        "C#//file.txt",
        "C#/../escape.txt",
        "100%/./file.txt",
        "C#\\file.txt",
        "C#:bad.txt",
        "100%?.txt",
        "issue #37.",
        "100% ",
        "issue #\x1f.md",
        "100%\x7f.txt",
    ] {
        assert!(
            BundleRelativePath::parse(bad).is_err(),
            "should reject bundle relative path {bad:?}"
        );
    }

    let entry_upper = BundleRelativePath::parse("100% COMPLETE.TXT").unwrap();
    assert!(validate_bundle_path_set(&entry_upper, &ty, None).is_err());

    let ancestor = BundleRelativePath::parse("c#").unwrap();
    assert!(validate_bundle_path_set(&ancestor, &ty, Some(&preview)).is_err());

    let reserved1 = BundleRelativePath::parse(".BUNDLE.YAML").unwrap();
    assert!(validate_bundle_path_set(&reserved1, &ty, None).is_err());

    let reserved2 = BundleRelativePath::parse(".bundle-ignore/sub").unwrap();
    assert!(validate_bundle_path_set(&entry, &reserved2, None).is_err());
}
