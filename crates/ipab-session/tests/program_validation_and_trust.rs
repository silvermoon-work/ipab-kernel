//! Phase 4 TDD integration tests — Section 2:
//! Program Validation, Read-Only Materialization & Launch Trust Serialization (PV-01 .. PV-12).

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{make_cid, text_payload, TestHarness, GENERAL_APP_MJS};
use ipab_protocol::{
    from_slice_strict, Detail, ErrorCode, SessionRequestParams, SessionStartRequest,
    SessionStopRequest, State, UInt,
};
use ipab_session::{
    materialize_readonly, validate_entry_path, validate_program_entries, ProgramEntry,
    ProgramEntryKind, SessionError,
};
use tokio::sync::Notify;

#[tokio::test]
async fn pv04_mismatched_prepared_cid_releases_pin_before_launch() {
    use ipab_session::{BoxFuture, PreparedProgram, ProgramMaterializer, SessionManager};
    struct WrongCid(Arc<common::MockProgramMaterializer>);
    impl ProgramMaterializer for WrongCid {
        fn prepare_program<'a>(
            &'a self,
            cid: &'a ipab_protocol::Cid,
        ) -> BoxFuture<'a, Result<PreparedProgram, SessionError>> {
            Box::pin(async move {
                let mut prepared = self.0.prepare_program(cid).await?;
                prepared.app_cid = make_cid("other");
                Ok(prepared)
            })
        }
    }
    let h = TestHarness::new("test-endpoint");
    let cid = make_cid("requested");
    h.authorizer.approve(cid.clone()).await;
    h.materializer.insert_mjs(cid.clone(), "index.mjs", "");
    let manager = SessionManager::new(
        common::fast_config(h.workspace_root.clone(), "test-endpoint"),
        Arc::new(WrongCid(h.materializer.clone())),
        h.authorizer.clone(),
        h.events.clone(),
    );
    let err = manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ContentDigestMismatch);
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
}

/// PV-01: Valid `.mjs` Bundle, nested safe entry, bundled dependencies, empty and nonempty argv.
#[tokio::test]
async fn pv01_valid_nested_mjs_bundle_with_bundled_deps_and_argv() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv01.sock");
    let cid = make_cid("pv01-nested-bundle");
    h.authorizer.approve(cid.clone()).await;

    let entry_src = r#"
import { greet } from '../lib/helper.mjs';
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  const f = JSON.parse(line);
  if (f.kind === 'stop') process.exit(0);
  if (f.kind === 'request') {
    const out = JSON.stringify({ greeting: greet('world'), argv: process.argv.slice(2) });
    process.stdout.write(JSON.stringify({
      kind: 'response',
      id: f.id,
      payload: { data: Buffer.from(out).toString('base64url') }
    }) + '\n');
  }
});
"#;
    let helper_src = "export function greet(name) { return `hello:${name}`; }\n";

    h.materializer.insert_entries(
        cid.clone(),
        "bin/main.mjs",
        vec![
            ProgramEntry {
                rel_path: "bin".into(),
                kind: ProgramEntryKind::Directory,
            },
            ProgramEntry {
                rel_path: "bin/main.mjs".into(),
                kind: ProgramEntryKind::File(entry_src.as_bytes().to_vec()),
            },
            ProgramEntry {
                rel_path: "lib".into(),
                kind: ProgramEntryKind::Directory,
            },
            ProgramEntry {
                rel_path: "lib/helper.mjs".into(),
                kind: ProgramEntryKind::File(helper_src.as_bytes().to_vec()),
            },
        ],
    );

    // Empty argv
    let snap_empty = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .expect("start with empty argv");
    assert_eq!(snap_empty.process.app_cid, cid);
    assert!(snap_empty.process.argv.is_empty());
    assert_eq!(snap_empty.process.state, State::Running);

    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap_empty.process.session_id.clone(),
            payload: text_payload("ping"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .expect("request to nested mjs bundle");
    let v: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
    assert_eq!(v["greeting"], "hello:world");
    assert_eq!(v["argv"], serde_json::json!([]));

    // Non-empty argv
    let args = vec!["--flag".to_string(), "value with spaces".to_string()];
    let snap_nonempty = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: args.clone(),
        })
        .await
        .expect("start with nonempty argv");
    assert_eq!(snap_nonempty.process.argv, args);
    let reply2 = h
        .manager
        .request(SessionRequestParams {
            session_id: snap_nonempty.process.session_id.clone(),
            payload: text_payload("ping"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .expect("request with argv");
    let v2: serde_json::Value = serde_json::from_slice(reply2.data.as_slice()).unwrap();
    assert_eq!(v2["argv"], serde_json::json!(args));

    h.manager.shutdown_all().await;
}

/// PV-02: Non-executable program (non-.mjs, missing entry, non-file entry, invalid profile) -> 422 session.invalidProgram.
#[tokio::test]
async fn pv02_invalid_program_rejected_without_process_or_events() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv02.sock");

    // 1. Direct invalidProgram error from materializer (ordinary file / invalid bundle / unknown profile)
    let cid_invalid = make_cid("pv02-invalid-bundle");
    h.authorizer.approve(cid_invalid.clone()).await;
    h.materializer.insert_error(
        cid_invalid.clone(),
        SessionError::InvalidProgram("not an executable .mjs bundle".into()),
    );
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_invalid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionInvalidProgram);
    assert_eq!(err.http_status(), 422);

    // 2. Non-.mjs entry (.cjs / .js / .sh)
    let cid_non_mjs = make_cid("pv02-non-mjs");
    h.authorizer.approve(cid_non_mjs.clone()).await;
    h.materializer
        .insert_mjs(cid_non_mjs.clone(), "index.js", "console.log('hi');");
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_non_mjs,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionInvalidProgram);
    assert_eq!(err.http_status(), 422);

    // 3. Entry points to a directory instead of a file
    let cid_dir_entry = make_cid("pv02-dir-entry");
    h.authorizer.approve(cid_dir_entry.clone()).await;
    h.materializer.insert_entries(
        cid_dir_entry.clone(),
        "app.mjs",
        vec![ProgramEntry {
            rel_path: "app.mjs".into(),
            kind: ProgramEntryKind::Directory,
        }],
    );
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_dir_entry,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionInvalidProgram);
    assert_eq!(err.http_status(), 422);

    // 4. Entry file missing from entries
    let cid_missing_entry = make_cid("pv02-missing-entry");
    h.authorizer.approve(cid_missing_entry.clone()).await;
    h.materializer
        .insert_entries(cid_missing_entry.clone(), "missing.mjs", vec![]);
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid_missing_entry,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SessionInvalidProgram);

    // No lifecycle events, no leaked pins, no leaked workspaces
    assert!(h.events.snapshot().is_empty());
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
}

/// PV-03: Preserve content/storage ABI errors (404, 409 with <=64 missing CIDs, 422, 500, 507).
#[tokio::test]
async fn pv03_content_and_storage_errors_preserved_and_cleaned_up() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv03.sock");

    let missing_70: Vec<_> = (0..70)
        .map(|i| make_cid(&format!("pv03-missing-{i}")))
        .collect();

    let cases: Vec<(&str, SessionError, ErrorCode, u16)> = vec![
        (
            "not-found",
            SessionError::ContentNotFound("root missing".into()),
            ErrorCode::ContentNotFound,
            404,
        ),
        (
            "incomplete",
            SessionError::ContentIncomplete {
                message: "blocks missing".into(),
                missing: missing_70,
            },
            ErrorCode::ContentIncomplete,
            409,
        ),
        (
            "invalid-graph",
            SessionError::ContentInvalidGraph("cycle detected".into()),
            ErrorCode::ContentInvalidGraph,
            422,
        ),
        (
            "digest-mismatch",
            SessionError::ContentDigestMismatch("corrupt block".into()),
            ErrorCode::ContentDigestMismatch,
            422,
        ),
        (
            "storage-failure",
            SessionError::StorageFailure("io error".into()),
            ErrorCode::StorageFailure,
            500,
        ),
        (
            "storage-full",
            SessionError::StorageFull("quota exceeded".into()),
            ErrorCode::StorageFull,
            507,
        ),
    ];

    for (name, err_val, expected_code, expected_status) in cases {
        let cid = make_cid(&format!("pv03-{name}"));
        h.authorizer.approve(cid.clone()).await;
        h.materializer.insert_error(cid.clone(), err_val);
        let err = h
            .manager
            .start(SessionStartRequest {
                app_cid: cid,
                argv: vec![],
            })
            .await
            .unwrap_err();
        assert_eq!(err.code(), expected_code);
        assert_eq!(err.http_status(), expected_status);
        let failure = err.into_failure();
        failure.validate().expect("valid closed ABI failure");
        if expected_code == ErrorCode::ContentIncomplete {
            match failure.error.detail {
                Some(Detail::Missing { cids }) => assert_eq!(cids.len(), 64),
                other => panic!("expected Detail::Missing capped at 64, got {other:?}"),
            }
        }
    }

    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
    assert!(h.events.snapshot().is_empty());
}

/// PV-04: Closure protection remains active while process tree runs and is released only after exit.
#[tokio::test]
async fn pv04_closure_pinned_for_entire_process_tree_lifetime() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv04.sock");
    let cid = make_cid("pv04-immutable-cid");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .expect("start");
    assert_eq!(h.materializer.active_pins(), 1);

    // Replace/remove mapping in materializer (simulating HEAD change / GC pressure):
    // running session remains tied to exact immutable CID and keeps pin alive.
    h.materializer.insert_error(
        cid.clone(),
        SessionError::ContentNotFound("replaced".into()),
    );
    assert_eq!(h.materializer.active_pins(), 1);

    h.manager
        .stop(SessionStopRequest {
            session_id: snap.process.session_id.clone(),
        })
        .await
        .expect("stop");
    h.events
        .wait_exited(&snap.process.session_id, Duration::from_secs(3))
        .await;

    // After confirmed exit, closure protection is released.
    assert_eq!(h.materializer.active_pins(), 0);
}

/// PV-05: Reject traversal, absolute paths, symlinks, reserved names, case & Unicode-folding collisions.
#[test]
fn pv05_unsafe_materialization_paths_and_collisions_rejected() {
    #[cfg(unix)]
    let tmp = tempfile::tempdir().unwrap();

    // Entry path rejections
    for bad_entry in [
        "/etc/passwd.mjs",
        "../escape.mjs",
        "a/../../escape.mjs",
        "C:\\evil.mjs",
        "CON.mjs",
        "nul.mjs",
        "dir/COM1.mjs",
        "bad\0name.mjs",
        "trailing-dot.mjs.",
        "not-mjs.js",
    ] {
        let err = validate_entry_path(bad_entry).unwrap_err();
        assert_eq!(
            err.code(),
            ErrorCode::SessionInvalidProgram,
            "expected invalidProgram for entry {bad_entry:?}"
        );
    }

    // Symlink entry rejection
    let symlink_entries = vec![
        ProgramEntry {
            rel_path: "index.mjs".into(),
            kind: ProgramEntryKind::File(b"export {}".to_vec()),
        },
        ProgramEntry {
            rel_path: "link.mjs".into(),
            kind: ProgramEntryKind::Symlink("/etc/passwd".into()),
        },
    ];
    assert_eq!(
        validate_program_entries("index.mjs", &symlink_entries)
            .unwrap_err()
            .code(),
        ErrorCode::SessionInvalidProgram
    );

    // Case-folding collision (a.mjs vs A.mjs)
    let case_collision = vec![
        ProgramEntry {
            rel_path: "index.mjs".into(),
            kind: ProgramEntryKind::File(b"1".to_vec()),
        },
        ProgramEntry {
            rel_path: "lib/foo.mjs".into(),
            kind: ProgramEntryKind::File(b"1".to_vec()),
        },
        ProgramEntry {
            rel_path: "lib/FOO.mjs".into(),
            kind: ProgramEntryKind::File(b"2".to_vec()),
        },
    ];
    assert_eq!(
        validate_program_entries("index.mjs", &case_collision)
            .unwrap_err()
            .code(),
        ErrorCode::SessionInvalidProgram
    );

    // Unicode NFC vs NFD collision ("caf\u{00e9}.mjs" vs "cafe\u{0301}.mjs")
    let unicode_collision = vec![
        ProgramEntry {
            rel_path: "index.mjs".into(),
            kind: ProgramEntryKind::File(b"1".to_vec()),
        },
        ProgramEntry {
            rel_path: "caf\u{00e9}.mjs".into(),
            kind: ProgramEntryKind::File(b"1".to_vec()),
        },
        ProgramEntry {
            rel_path: "cafe\u{0301}.mjs".into(),
            kind: ProgramEntryKind::File(b"2".to_vec()),
        },
    ];
    assert_eq!(
        validate_program_entries("index.mjs", &unicode_collision)
            .unwrap_err()
            .code(),
        ErrorCode::SessionInvalidProgram
    );

    for (left, right) in [("lib", "LIB"), ("café", "cafe\u{301}")] {
        let paths = [format!("{left}/index.mjs"), format!("{right}/dep.mjs")];
        let entries = paths.map(|rel_path| ProgramEntry {
            rel_path,
            kind: ProgramEntryKind::File(vec![]),
        });
        let err = validate_program_entries(&entries[0].rel_path, &entries).unwrap_err();
        assert_eq!(err.code(), ErrorCode::SessionInvalidProgram);
    }

    // Symlinked pre-existing base_dir must be rejected by materialize_readonly
    #[cfg(unix)]
    {
        let real_target = tmp.path().join("real");
        std::fs::create_dir_all(&real_target).unwrap();
        let link_base = tmp.path().join("symlink-base");
        std::os::unix::fs::symlink(&real_target, &link_base).unwrap();
        let valid_entries = vec![ProgramEntry {
            rel_path: "index.mjs".into(),
            kind: ProgramEntryKind::File(b"export {}".to_vec()),
        }];
        assert!(materialize_readonly(&link_base, "index.mjs", &valid_entries).is_err());
    }
}

#[test]
fn materialization_preserves_literal_hash_and_percent_but_rejects_device_names() {
    let tmp = tempfile::tempdir().unwrap();
    let entry = "main #1%.mjs";
    let mut entries: Vec<_> = [
        entry,
        "issue #37.md",
        "100% complete.txt",
        "C#/%20literal.txt",
        "C#/ literal.txt",
    ]
    .into_iter()
    .map(|rel_path| ProgramEntry {
        rel_path: rel_path.into(),
        kind: ProgramEntryKind::File(rel_path.as_bytes().to_vec()),
    })
    .collect();
    let workspace = materialize_readonly(tmp.path(), entry, &entries).unwrap();
    assert_eq!(workspace.entry_file(), workspace.root_dir().join(entry));
    for file in &entries {
        assert_eq!(
            std::fs::read(workspace.root_dir().join(&file.rel_path)).unwrap(),
            file.rel_path.as_bytes()
        );
    }
    workspace.cleanup().unwrap();

    for forbidden in ["C#/NUL.txt", "100%/con.md", "#1/COM1", "notes%/LPT9.txt"] {
        entries.push(ProgramEntry {
            rel_path: forbidden.into(),
            kind: ProgramEntryKind::File(vec![]),
        });
        assert_eq!(
            materialize_readonly(tmp.path(), entry, &entries)
                .unwrap_err()
                .code(),
            ErrorCode::SessionInvalidProgram
        );
        entries.pop();
        assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
    }
}

/// PV-06: Materialized Bundle content is read-only; attempts to modify/add/delete fail.
#[tokio::test]
async fn pv06_materialized_workspace_is_readonly() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv06.sock");
    let cid = make_cid("pv06-readonly");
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
        .expect("start");

    // Attempt to overwrite index.mjs and create a sibling file inside workspace
    for target in ["index.mjs", "injected.mjs"] {
        let cmd = serde_json::json!({ "op": "try_write", "path": target }).to_string();
        let reply = h
            .manager
            .request(SessionRequestParams {
                session_id: snap.process.session_id.clone(),
                payload: text_payload(&cmd),
                timeout_milliseconds: UInt::new(3000),
            })
            .await
            .expect("try_write request");
        let v: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
        assert_eq!(
            v["ok"],
            serde_json::json!(false),
            "workspace file {target} must be read-only"
        );
    }

    h.manager.shutdown_all().await;
    assert_eq!(h.workspace_entry_count(), 0);
}

/// PV-07: Caller-supplied env/cwd/runtime fields rejected (400); inherited secrets stripped; endpoint injected.
#[tokio::test]
async fn pv07_closed_request_and_clean_child_environment() {
    // Closed SessionStartRequest rejects env / cwd / nodePath overrides
    let cid = make_cid("pv07-env");
    for extra_json in [
        format!(r#"{{"appCid":"{cid}","argv":[],"env":{{"SECRET":"1"}}}}"#),
        format!(r#"{{"appCid":"{cid}","argv":[],"cwd":"/tmp"}}"#),
        format!(r#"{{"appCid":"{cid}","argv":[],"nodePath":"/usr/bin/node"}}"#),
    ] {
        let err = from_slice_strict::<SessionStartRequest>(extra_json.as_bytes()).unwrap_err();
        assert_eq!(err.code(), ErrorCode::ProtocolInvalidRequest);
        assert_eq!(err.http_status(), 400);
    }

    // Inherited environment secrets and NODE_OPTIONS are NOT exposed to the child
    let h = TestHarness::new("unix:///tmp/ipab-pv07-fixed.sock");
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
        .expect("start");

    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload(r#"{"op":"env_info"}"#),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .expect("env_info");
    let info: serde_json::Value = serde_json::from_slice(reply.data.as_slice()).unwrap();
    assert_eq!(info["endpoint"], "unix:///tmp/ipab-pv07-fixed.sock");
    let keys: Vec<String> = info["envKeys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    for key in ["PATH", "NODE_OPTIONS", "AWS_SECRET_ACCESS_KEY"] {
        assert!(!keys.iter().any(|k| k.eq_ignore_ascii_case(key)));
    }
    #[cfg(windows)]
    assert!(keys.iter().any(|k| k.eq_ignore_ascii_case("SystemRoot")));

    h.manager.shutdown_all().await;
}

/// PV-08: Untrusted launch -> 403 before materialization; unavailable trust -> 503 fail-closed.
#[tokio::test]
async fn pv08_untrusted_and_unavailable_trust_fail_closed_before_materialization() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv08.sock");
    let cid = make_cid("pv08-untrusted");
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    // Untrusted -> 403, no materialization attempted
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustUntrusted);
    assert_eq!(err.http_status(), 403);
    assert_eq!(h.materializer.total_pins(), 0);
    assert!(h.events.snapshot().is_empty());

    // Trust unavailable -> 503, fail-closed even if previously approved
    h.authorizer.approve(cid.clone()).await;
    h.authorizer.set_unavailable(true).await;
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustUnavailable);
    assert_eq!(err.http_status(), 503);
    assert_eq!(h.materializer.total_pins(), 0);
    assert!(h.events.snapshot().is_empty());
}

/// PV-09: Revocation during slow materialization aborts at final launch check with 403.
#[tokio::test]
async fn pv09_revocation_during_slow_materialization_aborts_before_spawn() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv09.sock");
    let cid = make_cid("pv09-revoked-mid-flight");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let gate = Arc::new(Notify::new());
    h.materializer.set_gate(Some(Arc::clone(&gate)));
    let entered = h.materializer.gate_entered();

    let mgr = &h.manager;
    let auth = Arc::clone(&h.authorizer);
    let cid_clone = cid.clone();

    let start_fut = mgr.start(SessionStartRequest {
        app_cid: cid.clone(),
        argv: vec![],
    });
    let revoke_fut = async move {
        entered.notified().await;
        auth.revoke(&cid_clone).await;
        gate.notify_one();
    };

    let (start_res, ()) = tokio::join!(start_fut, revoke_fut);
    let err = start_res.unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustUntrusted);
    assert_eq!(err.http_status(), 403);
    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
    assert!(h.events.snapshot().is_empty());
}

/// PV-10: Concurrent final launch and trust mutation admit one serialized order.
#[tokio::test]
async fn pv10_concurrent_final_launch_and_trust_mutation_serialized() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv10.sock");
    let cid = make_cid("pv10-race");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let mut handles = Vec::new();
    let mgr = Arc::new(h.manager);
    let auth = Arc::clone(&h.authorizer);

    for _ in 0..4 {
        let m = Arc::clone(&mgr);
        let c = cid.clone();
        handles.push(tokio::spawn(async move {
            m.start(SessionStartRequest {
                app_cid: c,
                argv: vec![],
            })
            .await
        }));
    }

    // Concurrently revoke via the serialized trust lock
    let c_rev = cid.clone();
    auth.mutate_serialized(move |set| {
        set.remove(&c_rev);
    })
    .await;

    for handle in handles {
        match handle.await.unwrap() {
            Ok(snap) => assert_eq!(snap.process.state, State::Running),
            Err(err) => assert_eq!(err.code(), ErrorCode::TrustUntrusted),
        }
    }

    // Any start strictly after revocation MUST be denied
    let post = mgr
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(post.code(), ErrorCode::TrustUntrusted);

    mgr.shutdown_all().await;
}

/// PV-11: Revocation after launch blocks future starts but does not kill running session.
#[tokio::test]
async fn pv11_post_launch_revocation_preserves_running_session_and_blocks_new() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv11.sock");
    let cid = make_cid("pv11-running");
    let other_cid = make_cid("pv11-other");
    h.authorizer.approve(cid.clone()).await;
    h.authorizer.approve(other_cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let snap = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid.clone(),
            argv: vec![],
        })
        .await
        .expect("start");

    // Revoke cid after launch
    h.authorizer.revoke(&cid).await;

    // Running session continues answering requests
    let reply = h
        .manager
        .request(SessionRequestParams {
            session_id: snap.process.session_id.clone(),
            payload: text_payload("still-alive"),
            timeout_milliseconds: UInt::new(3000),
        })
        .await
        .expect("running session unaffected by post-launch revocation");
    assert_eq!(reply.data.as_slice(), b"still-alive");

    // Subsequent start of revoked cid fails with 403
    let err = h
        .manager
        .start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustUntrusted);

    h.manager.shutdown_all().await;
}

/// PV-12: Cancellation during preparation releases closure pins and workspaces; completed launch not rolled back.
#[tokio::test]
async fn pv12_cancellation_during_preparation_cleans_up_resources() {
    let h = TestHarness::new("unix:///tmp/ipab-test-pv12.sock");
    let cid = make_cid("pv12-cancel");
    h.authorizer.approve(cid.clone()).await;
    h.materializer
        .insert_mjs(cid.clone(), "index.mjs", GENERAL_APP_MJS);

    let gate = Arc::new(Notify::new());
    h.materializer.set_gate(Some(Arc::clone(&gate)));
    let entered = h.materializer.gate_entered();

    {
        let start_fut = h.manager.start(SessionStartRequest {
            app_cid: cid,
            argv: vec![],
        });
        tokio::pin!(start_fut);

        tokio::select! {
            _ = &mut start_fut => panic!("start should remain blocked on gate"),
            _ = entered.notified() => {
                // Drop/cancel start_fut by exiting block without completing it
            }
        }
    }
    gate.notify_waiters();
    tokio::time::sleep(Duration::from_millis(50)).await;

    assert_eq!(h.materializer.active_pins(), 0);
    assert_eq!(h.workspace_entry_count(), 0);
    assert!(h.events.snapshot().is_empty());
}
