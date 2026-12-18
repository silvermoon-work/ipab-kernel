//! Phase 1 TDD tests: Kernel contracts (K01–K03) and Route/Method mappings (R01–R04).

mod common;

use common::*;
use ipab_protocol::*;

// ---------------------------------------------------------------------------
// K01–K03: Kernel
// ---------------------------------------------------------------------------

#[test]
fn k01_kernel_ping_empty_request_and_response() {
    let req: KernelPingRequest = from_str_strict("{}").unwrap();
    let res: KernelPingResponse = from_str_strict("{}").unwrap();
    assert_eq!(to_string_canonical(&req).unwrap(), "{}");
    assert_eq!(to_string_canonical(&res).unwrap(), "{}");
    assert!(from_str_strict::<KernelPingRequest>(r#"{"id":1}"#).is_err());
}

#[test]
fn k02_head_and_kernel_info_semver_validation() {
    let head_json = format!(r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}"}}"#);
    let head: Head = from_str_strict(&head_json).unwrap();
    assert_eq!(head.head_cid.as_str(), CID_DIR_UTF8);
    assert_eq!(head.cursor.sequence().get(), 42);

    let info_json = format!(
        r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}","abiVersion":"1.2.3-rc.1+build.42","implementation":{{"name":"ipab-kernel","version":"0.1.0-alpha.1+git.abc"}},"deviceId":"{UUID_V4_A}"}}"#
    );
    let info: KernelInfo = from_str_strict(&info_json).unwrap();
    assert_eq!(info.abi_version.major(), 1);
    assert_eq!(info.implementation.version.major(), 0);
    let round_trip: KernelInfo = from_str_strict(&to_string_canonical(&info).unwrap()).unwrap();
    assert_eq!(round_trip, info);

    for bad in [
        format!(
            r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}","abiVersion":"2.0.0","implementation":{{"name":"ipab","version":"0.1.0"}},"deviceId":"{UUID_V4_A}"}}"#
        ),
        format!(
            r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_42}","abiVersion":"1.01.0","implementation":{{"name":"ipab","version":"0.1.0"}},"deviceId":"{UUID_V4_A}"}}"#
        ),
        format!(
            r#"{{"headCid":null,"cursor":"{CURSOR_42}","abiVersion":"1.0.0","implementation":{{"name":"ipab","version":"0.1.0"}},"deviceId":"{UUID_V4_A}"}}"#
        ),
    ] {
        assert!(
            from_str_strict::<KernelInfo>(&bad).is_err(),
            "should reject {bad}"
        );
    }
}

#[test]
fn k03_kernel_inspect_empty_request_and_full_response() {
    let req: KernelInspectRequest = from_str_strict("{}").unwrap();
    assert_eq!(to_string_canonical(&req).unwrap(), "{}");

    let info_json = format!(
        r#"{{"headCid":"{CID_DIR_UTF8}","cursor":"{CURSOR_0}","abiVersion":"1.0.0","implementation":{{"name":"ipab-kernel","version":"0.1.0"}},"deviceId":"{UUID_V4_A}"}}"#
    );
    let info: KernelInfo = from_str_strict(&info_json).unwrap();
    assert_eq!(info.device_id.as_str(), UUID_V4_A);
}

// ---------------------------------------------------------------------------
// R01–R04: Route & Method Mapping
// ---------------------------------------------------------------------------

#[test]
fn r01_all_19_control_method_mappings() {
    let expected = [
        (ControlMethod::KernelPing, "kernel.ping", "/v1/kernel/ping"),
        (
            ControlMethod::KernelInspect,
            "kernel.inspect",
            "/v1/kernel/inspect",
        ),
        (
            ControlMethod::ContentInspect,
            "content.inspect",
            "/v1/content/inspect",
        ),
        (
            ControlMethod::ContentList,
            "content.list",
            "/v1/content/list",
        ),
        (
            ControlMethod::ContentProbe,
            "content.probe",
            "/v1/content/probe",
        ),
        (
            ControlMethod::ContentCommit,
            "content.commit",
            "/v1/content/commit",
        ),
        (
            ControlMethod::SessionStart,
            "session.start",
            "/v1/session/start",
        ),
        (
            ControlMethod::SessionInspect,
            "session.inspect",
            "/v1/session/inspect",
        ),
        (
            ControlMethod::SessionList,
            "session.list",
            "/v1/session/list",
        ),
        (
            ControlMethod::SessionStop,
            "session.stop",
            "/v1/session/stop",
        ),
        (
            ControlMethod::SessionKill,
            "session.kill",
            "/v1/session/kill",
        ),
        (
            ControlMethod::SessionRequest,
            "session.request",
            "/v1/session/request",
        ),
        (
            ControlMethod::SessionNotify,
            "session.notify",
            "/v1/session/notify",
        ),
        (
            ControlMethod::SessionReadLogs,
            "session.readLogs",
            "/v1/session/readLogs",
        ),
        (
            ControlMethod::TrustInspect,
            "trust.inspect",
            "/v1/trust/inspect",
        ),
        (
            ControlMethod::TrustInstall,
            "trust.install",
            "/v1/trust/install",
        ),
        (
            ControlMethod::TrustEvaluate,
            "trust.evaluate",
            "/v1/trust/evaluate",
        ),
        (ControlMethod::TrustApply, "trust.apply", "/v1/trust/apply"),
        (ControlMethod::TrustList, "trust.list", "/v1/trust/list"),
    ];
    assert_eq!(ControlMethod::ALL.len(), 19);

    for (method, name, path) in expected {
        assert_eq!(method.method_name(), name);
        assert_eq!(method.path(), path);
        assert_eq!(
            resolve_route(&HttpMethod::Post, path),
            Ok(Route::Control(method))
        );
    }

    assert_eq!(
        resolve_route(&HttpMethod::Post, "/v1/session/readlogs"),
        Err(RouteError::UnknownRoute)
    );
}

#[test]
fn r02_control_wire_surface_contracts() {
    for method in ControlMethod::ALL {
        let route = Route::Control(method);
        assert_eq!(route.request_content_type(), Some(MEDIA_TYPE_JSON));
        assert_eq!(route.response_content_type(), MEDIA_TYPE_JSON);
        assert!(route.forbids_query());
    }
    assert_eq!(
        resolve_route(&HttpMethod::Post, "/v2/kernel/ping"),
        Err(RouteError::UnknownRoute)
    );
}

#[test]
fn r03_data_and_event_route_mappings() {
    let file_up = resolve_route(&HttpMethod::Post, "/v1/content/file").unwrap();
    assert_eq!(file_up, Route::ContentFileUpload);
    assert_eq!(
        file_up.request_content_type(),
        Some(MEDIA_TYPE_OCTET_STREAM)
    );
    assert_eq!(file_up.response_content_type(), MEDIA_TYPE_JSON);
    assert!(file_up.forbids_query());

    let file_dn = resolve_route(&HttpMethod::Get, "/v1/content/file").unwrap();
    assert_eq!(file_dn, Route::ContentFileDownload);
    assert_eq!(file_dn.request_content_type(), None);
    assert_eq!(file_dn.response_content_type(), MEDIA_TYPE_OCTET_STREAM);
    assert!(file_dn.requires_query());

    let car_up = resolve_route(&HttpMethod::Post, "/v1/content/car").unwrap();
    assert_eq!(car_up, Route::ContentCarUpload);
    assert_eq!(car_up.request_content_type(), Some(MEDIA_TYPE_CAR_V1));
    assert_eq!(car_up.response_content_type(), MEDIA_TYPE_JSON);
    assert!(car_up.forbids_query());

    let car_dn = resolve_route(&HttpMethod::Get, "/v1/content/car").unwrap();
    assert_eq!(car_dn, Route::ContentCarDownload);
    assert_eq!(car_dn.request_content_type(), None);
    assert_eq!(car_dn.response_content_type(), MEDIA_TYPE_CAR_V1);
    assert!(car_dn.requires_query());

    let events = resolve_route(&HttpMethod::Get, "/v1/events").unwrap();
    assert_eq!(events, Route::Events);
    assert_eq!(events.request_content_type(), None);
    assert_eq!(events.response_content_type(), MEDIA_TYPE_SSE);
    assert!(events.requires_query());
}

#[test]
fn r04_negative_routes_wrong_methods_and_size_constants() {
    let err404 = resolve_route(&HttpMethod::Get, "/v1/nonexistent").unwrap_err();
    assert_eq!(err404.error_code(), ErrorCode::ProtocolUnknownRoute);
    assert_eq!(err404.http_status(), 404);
    assert_eq!(err404.allow_header(), None);

    let err_ctrl = resolve_route(&HttpMethod::Get, "/v1/kernel/ping").unwrap_err();
    assert_eq!(err_ctrl, RouteError::WrongMethod { allow: "POST" });
    assert_eq!(err_ctrl.error_code(), ErrorCode::ProtocolWrongMethod);
    assert_eq!(err_ctrl.http_status(), 405);

    let err_data = resolve_route(&HttpMethod::Delete, "/v1/content/file").unwrap_err();
    assert_eq!(err_data, RouteError::WrongMethod { allow: "GET, POST" });

    let err_evt = resolve_route(&HttpMethod::Post, "/v1/events").unwrap_err();
    assert_eq!(err_evt, RouteError::WrongMethod { allow: "GET" });

    assert_eq!(CACHE_CONTROL_NO_STORE, "no-store");
    assert_eq!(MAX_HEADER_BYTES, 32 * 1024);
    assert_eq!(MAX_CONTROL_REQUEST_BYTES, 2 * 1024 * 1024);
    assert_eq!(MAX_JSON_SUCCESS_BYTES, 4 * 1024 * 1024);
    assert_eq!(MAX_ERROR_RESPONSE_BYTES, 16 * 1024);
}
