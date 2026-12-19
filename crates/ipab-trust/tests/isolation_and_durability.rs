//! Matrix Group F (F-1 through F-9): Physical Isolation, Durability & Fail-Closed Behavior.

mod common;

use std::fs;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use common::{
    app_cid, assert_safe_error_message, device_id, sign_approve, sign_revoke, sign_roster,
    TestKeyPair,
};
use ipab_protocol::{ErrorCode, TrustEvaluateRequest};
use ipab_trust::{TrustConfig, TrustStore, EMPTY_BARRIER_B64, TRUST_DB_FILENAME};
use tempfile::TempDir;

#[test]
fn f1_physical_and_dependency_isolation() {
    // 1. Crate manifest must never depend on sibling `ipab-store` or `ipab-session`.
    let cargo_toml = include_str!("../Cargo.toml");
    assert!(!cargo_toml.contains("ipab-store"));
    assert!(!cargo_toml.contains("ipab-session"));

    // 2. Trust DB resides inside its own isolated trust_dir, separate from content_dir.
    let root = TestKeyPair::from_seed_byte(1);
    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");
    let content_dir = tmp.path().join("content");
    fs::create_dir_all(&content_dir).unwrap();

    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();
    assert_eq!(store.trust_dir(), trust_dir.as_path());
    assert_eq!(store.db_path(), trust_dir.join(TRUST_DB_FILENAME));
    assert!(store.db_path().exists());
    assert!(fs::read_dir(&content_dir).unwrap().next().is_none());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&trust_dir).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        fs::set_permissions(&trust_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            store.inspect().unwrap_err().code(),
            ErrorCode::TrustUnavailable
        );
        drop(store);
        assert_eq!(
            TrustStore::open(TrustConfig::open_existing(&trust_dir, root.jwk))
                .unwrap_err()
                .code(),
            ErrorCode::TrustUnavailable
        );
    }
}

#[test]
#[cfg(unix)]
fn f6_missing_runtime_database_does_not_use_open_handle() {
    let dir = TempDir::new().unwrap();
    let root = TestKeyPair::from_seed_byte(80);
    let path = dir.path().join("trust");
    let store = TrustStore::open(TrustConfig::new(&path, root.jwk.clone())).unwrap();
    fs::rename(store.db_path(), dir.path().join("moved.sqlite3")).unwrap();
    assert_eq!(
        store.inspect().unwrap_err().code(),
        ErrorCode::TrustUnavailable
    );
    assert!(!store.db_path().exists());
}

#[test]
fn f6_external_changes_and_inconsistent_persisted_evidence_fail_closed() {
    let root = TestKeyPair::from_seed_byte(83);
    let hot = TestKeyPair::from_seed_byte(84);
    let id = device_id(1);
    let cid = app_cid(1);
    for change in [
        "UPDATE authority_state SET epoch = zeroblob(8)",
        "UPDATE decisions SET counter = zeroblob(8)",
        "UPDATE decisions SET signed_jws = signed_jws || 'A'",
        "DELETE FROM decisions",
    ] {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("trust");
        let store = TrustStore::open(TrustConfig::new(&path, root.jwk.clone())).unwrap();
        store
            .install_raw(&sign_roster(&root, 1, 1, &[(&id, &hot)]))
            .unwrap();
        store
            .apply_raw(&sign_approve(
                &hot,
                &root.key_id,
                1,
                &cid,
                None,
                1,
                EMPTY_BARRIER_B64,
            ))
            .unwrap();
        store.authorize_launch(&cid, &id).unwrap();
        rusqlite::Connection::open(store.db_path())
            .unwrap()
            .execute(change, [])
            .unwrap();
        assert_eq!(
            store.authorize_launch(&cid, &id).unwrap_err().code(),
            ErrorCode::TrustUnavailable
        );
        drop(store);
        assert_eq!(
            TrustStore::open(TrustConfig::open_existing(&path, root.jwk.clone()))
                .unwrap_err()
                .code(),
            ErrorCode::TrustUnavailable
        );
    }
}

#[test]
fn f5_failed_reset_rolls_back_evidence_and_requires_recovery() {
    let root = TestKeyPair::from_seed_byte(85);
    let hot = TestKeyPair::from_seed_byte(86);
    let id = device_id(1);
    let cid = app_cid(1);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("trust");
    let store = TrustStore::open(TrustConfig::new(&path, root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id, &hot)]))
        .unwrap();
    store
        .apply_raw(&sign_approve(
            &hot,
            &root.key_id,
            1,
            &cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    let before = store.revision().unwrap();
    let db = store.db_path().to_owned();
    drop(store);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TRIGGER stop_reset BEFORE UPDATE ON authority_state
         BEGIN SELECT RAISE(ABORT, 'write failure'); END;",
        )
        .unwrap();
    let cfg = TrustConfig::open_existing(&path, root.jwk.clone());
    let store = TrustStore::open(cfg.clone()).unwrap();
    assert_eq!(
        store
            .install_raw(&sign_roster(&root, 2, 2, &[]))
            .unwrap_err()
            .code(),
        ErrorCode::TrustUnavailable
    );
    assert_eq!(
        store.authorize_launch(&cid, &id).unwrap_err().code(),
        ErrorCode::TrustUnavailable
    );
    drop(store);
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch("DROP TRIGGER stop_reset")
        .unwrap();
    let store = TrustStore::open(cfg).unwrap();
    assert_eq!(store.revision().unwrap(), before);
    assert_eq!(store.authorize_launch(&cid, &id).unwrap().epoch.get(), 1);
}

#[test]
fn f7_failed_revocation_blocks_launch_until_recovery() {
    let root = TestKeyPair::from_seed_byte(87);
    let hot = TestKeyPair::from_seed_byte(88);
    let id = device_id(1);
    let cid = app_cid(1);
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("trust");
    let mut config = TrustConfig::new(&path, root.jwk.clone());
    config.max_general_bytes = Some(4096);
    config.revocation_reserve_bytes = 1;
    let store = TrustStore::open(config).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id, &hot)]))
        .unwrap();
    store
        .apply_raw(&sign_approve(
            &hot,
            &root.key_id,
            1,
            &cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    let before = store.revision().unwrap();
    let revoke = sign_revoke(&hot, &root.key_id, 1, &cid, None, 2);
    assert_eq!(
        store.apply_raw(&revoke).unwrap_err().code(),
        ErrorCode::TrustUnavailable
    );
    assert_eq!(
        store.authorize_launch(&cid, &id).unwrap_err().http_status(),
        503
    );
    drop(store);
    let store = TrustStore::open(TrustConfig::open_existing(&path, root.jwk)).unwrap();
    assert_eq!(store.revision().unwrap(), before);
    assert!(store.apply_raw(&revoke).unwrap().changed);
    assert_eq!(
        store.authorize_launch(&cid, &id).unwrap_err().http_status(),
        403
    );
}

#[test]
fn f2_content_noninterference() {
    let root = TestKeyPair::from_seed_byte(10);
    let dev_a = TestKeyPair::from_seed_byte(11);
    let id_a = device_id(1);
    let cid = app_cid(10);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");
    let content_dir = tmp.path().join("content");
    fs::create_dir_all(&content_dir).unwrap();

    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();
    let r11 = sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]);
    let approve = sign_approve(&dev_a, &root.key_id, 1, &cid, None, 1, EMPTY_BARRIER_B64);

    // Dropping valid signed credentials into a sibling content directory has zero effect on trust.
    fs::write(content_dir.join("roster.jws"), &r11).unwrap();
    fs::write(content_dir.join("approve.jws"), &approve).unwrap();
    assert_eq!(store.inspect().unwrap().generation.get(), 0);
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid.clone(),
                device_id: id_a.clone(),
            })
            .unwrap()
            .trusted
    );

    // Installing trust and then wiping/replacing the content directory leaves trust intact.
    store.install_raw(&r11).unwrap();
    store.apply_raw(&approve).unwrap();
    let rev_before = store.revision().unwrap();
    fs::remove_dir_all(&content_dir).unwrap();
    fs::create_dir_all(&content_dir).unwrap();

    assert_eq!(store.revision().unwrap(), rev_before);
    assert!(
        store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_a,
            })
            .unwrap()
            .trusted
    );
}

#[test]
fn f3_workbench_isolation() {
    let root1 = TestKeyPair::from_seed_byte(20);
    let root2 = TestKeyPair::from_seed_byte(21);
    let dev_a = TestKeyPair::from_seed_byte(22);
    let id_a = device_id(1);
    let cid = app_cid(20);

    let tmp = TempDir::new().unwrap();
    let s1 = TrustStore::open(TrustConfig::new(tmp.path().join("wb1"), root1.jwk.clone())).unwrap();
    let s2 = TrustStore::open(TrustConfig::new(tmp.path().join("wb2"), root2.jwk.clone())).unwrap();

    s1.install_raw(&sign_roster(&root1, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();
    s1.apply_raw(&sign_approve(
        &dev_a,
        &root1.key_id,
        1,
        &cid,
        None,
        1,
        EMPTY_BARRIER_B64,
    ))
    .unwrap();

    // wb2 is completely unaffected by wb1.
    assert_eq!(s2.inspect().unwrap().generation.get(), 0);
    assert!(
        !s2.evaluate(&TrustEvaluateRequest {
            app_cid: cid.clone(),
            device_id: id_a.clone(),
        })
        .unwrap()
        .trusted
    );

    // Corrupting wb1 does not affect wb2.
    let wb1_db = s1.db_path().to_path_buf();
    drop(s1);
    fs::write(&wb1_db, b"corrupted").unwrap();

    s2.install_raw(&sign_roster(&root2, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();
    assert_eq!(s2.inspect().unwrap().generation.get(), 1);
}

#[test]
fn f4_f5_restart_persistence_and_atomic_mutation_recovery() {
    let root = TestKeyPair::from_seed_byte(30);
    let dev_a = TestKeyPair::from_seed_byte(31);
    let dev_b = TestKeyPair::from_seed_byte(32);
    let id_a = device_id(1);
    let id_b = device_id(2);
    let cid = app_cid(30);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");

    let rev_before_restart = {
        let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();
        store
            .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
            .unwrap();
        store
            .apply_raw(&sign_approve(
                &dev_a,
                &root.key_id,
                1,
                &cid,
                None,
                1,
                EMPTY_BARRIER_B64,
            ))
            .unwrap();
        store
            .install_raw(&sign_roster(
                &root,
                2,
                1,
                &[(&id_a, &dev_a), (&id_b, &dev_b)],
            ))
            .unwrap();
        store
            .apply_raw(&sign_revoke(&dev_b, &root.key_id, 1, &cid, None, 1))
            .unwrap();

        // Rejected mutation must not leave partial state.
        let bad_reset = sign_roster(&root, 3, 2, &[(&id_a, &dev_a)]); // invalid: local_gen=2 is not < new_epoch=2
        assert_eq!(
            store.install_raw(&bad_reset).unwrap_err().code(),
            ErrorCode::TrustEpochConflict
        );

        store.revision().unwrap()
    };

    // Reopen and verify every bit of durable state survived without rollback.
    let reopened =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, root.jwk.clone())).unwrap();
    let auth = reopened.inspect().unwrap();
    assert_eq!(auth.root, root.key_id);
    assert_eq!(auth.generation.get(), 2);
    assert_eq!(auth.epoch.get(), 1);
    assert_eq!(reopened.revision().unwrap(), rev_before_restart);
    assert!(
        !reopened
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_a,
            })
            .unwrap()
            .trusted,
        "revocation must persist across restart"
    );
}

#[test]
fn f6_missing_corrupt_and_unreadable_state_fail_closed_503() {
    let root = TestKeyPair::from_seed_byte(40);
    let dev_a = TestKeyPair::from_seed_byte(41);
    let id_a = device_id(1);
    let cid = app_cid(40);

    let tmp = TempDir::new().unwrap();

    // 1. Missing previously initialized DB (`init_if_missing: false`) -> trust.unavailable (503).
    let missing_dir = tmp.path().join("missing-trust");
    let err_missing =
        TrustStore::open(TrustConfig::open_existing(&missing_dir, root.jwk.clone())).unwrap_err();
    assert_eq!(err_missing.code(), ErrorCode::TrustUnavailable);
    assert_eq!(err_missing.http_status(), 503);

    // 2. Corrupt/truncated DB fails closed with trust.unavailable (503) and never recreates empty DB.
    let corrupt_dir = tmp.path().join("corrupt-trust");
    let db_path = {
        let store = TrustStore::open(TrustConfig::new(&corrupt_dir, root.jwk.clone())).unwrap();
        store
            .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
            .unwrap();
        store
            .apply_raw(&sign_approve(
                &dev_a,
                &root.key_id,
                1,
                &cid,
                None,
                1,
                EMPTY_BARRIER_B64,
            ))
            .unwrap();
        store.db_path().to_path_buf()
    };

    fs::write(&db_path, b"not-a-valid-sqlite-database-header").unwrap();

    let err_corrupt =
        TrustStore::open(TrustConfig::new(&corrupt_dir, root.jwk.clone())).unwrap_err();
    assert_eq!(err_corrupt.code(), ErrorCode::TrustUnavailable);
    assert_eq!(err_corrupt.http_status(), 503);

    // 3. Unreadable root JWK file fails closed.
    let missing_root_file = tmp.path().join("no-such-root.jwk.json");
    let err_root = TrustConfig::from_root_jwk_file(tmp.path().join("t3"), &missing_root_file, true)
        .unwrap_err();
    assert_eq!(err_root.code(), ErrorCode::TrustUnavailable);
}

#[test]
fn f7_general_capacity_exhaustion_preserves_revocation_reserve() {
    let root = TestKeyPair::from_seed_byte(50);
    let dev_a = TestKeyPair::from_seed_byte(51);
    let id_a = device_id(1);
    let cid1 = app_cid(51);
    let cid2 = app_cid(52);

    let tmp = TempDir::new().unwrap();
    let mut cfg = TrustConfig::new(tmp.path().join("trust"), root.jwk.clone());
    // Tight general capacity that allows initial roster + 1 approval, then triggers storage.full
    // for further approvals while preserving revocation headroom!
    cfg.max_general_bytes = Some(4096);
    cfg.revocation_reserve_bytes = 64 * 1024;

    let store = TrustStore::open(cfg).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();
    store
        .apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &cid1,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();

    // Exhaust general capacity with approvals until storage.full (507) is returned.
    let mut hit_full = false;
    for i in 2..=100u64 {
        let extra_cid = app_cid(100 + i);
        match store.apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &extra_cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        )) {
            Ok(_) => {}
            Err(err) => {
                assert_eq!(err.code(), ErrorCode::StorageFull);
                assert_eq!(err.http_status(), 507);
                hit_full = true;
                break;
            }
        }
    }
    assert!(
        hit_full,
        "expected general approval quota to trigger storage.full"
    );

    // Even while general capacity is exhausted, a revocation MUST succeed using the reserved headroom
    // and immediately block launch for cid1!
    assert!(
        store
            .apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid1, None, 1))
            .expect("revocation must succeed using reserved headroom")
            .changed
    );
    assert_eq!(
        store.authorize_launch(&cid1, &id_a).unwrap_err().code(),
        ErrorCode::TrustUntrusted
    );

    // Another approval for cid2 still fails with storage.full (507).
    assert_eq!(
        store
            .apply_raw(&sign_approve(
                &dev_a,
                &root.key_id,
                1,
                &cid2,
                None,
                1,
                EMPTY_BARRIER_B64
            ))
            .unwrap_err()
            .code(),
        ErrorCode::StorageFull
    );
}

#[test]
fn f8_f9_clock_independence_and_safe_diagnostics_no_secret_or_path_leak() {
    let root = TestKeyPair::from_seed_byte(60);
    let dev_a = TestKeyPair::from_seed_byte(61);
    let id_a = device_id(1);
    let cid = app_cid(60);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("private-host-trust-dir-xyz");
    let dir_str = trust_dir.to_string_lossy().to_string();
    let root_x = URL_SAFE_NO_PAD.encode(root.jwk.x.as_slice());

    // Missing DB error must not leak host path or root key material.
    let err_missing =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, root.jwk.clone())).unwrap_err();
    assert_safe_error_message(&err_missing.message, &[&dir_str, &root_x]);

    // Initialize, approve, revoke, expand roster: logical revocation never expires.
    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();
    store
        .install_raw(&sign_roster(&root, 1, 1, &[(&id_a, &dev_a)]))
        .unwrap();
    store
        .apply_raw(&sign_approve(
            &dev_a,
            &root.key_id,
            1,
            &cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    store
        .apply_raw(&sign_revoke(&dev_a, &root.key_id, 1, &cid, None, 1))
        .unwrap();

    let dev_b = TestKeyPair::from_seed_byte(62);
    let id_b = device_id(2);
    store
        .install_raw(&sign_roster(
            &root,
            2,
            1,
            &[(&id_a, &dev_a), (&id_b, &dev_b)],
        ))
        .unwrap();
    assert!(
        !store
            .evaluate(&TrustEvaluateRequest {
                app_cid: cid,
                device_id: id_a,
            })
            .unwrap()
            .trusted,
        "revocation must remain effective indefinitely across expansion"
    );
}

#[test]
fn t01_t03_external_root_jwk_isolation_rejects_paths_inside_content_dir() {
    let root = TestKeyPair::from_seed_byte(70);
    let tmp = TempDir::new().unwrap();
    let content_dir = tmp.path().join("state").join("content");
    let trust_dir = tmp.path().join("state").join("trust");
    fs::create_dir_all(&content_dir).unwrap();

    let jwk_json = serde_json::to_vec(&root.jwk).unwrap();

    // 1. Root JWK inside content state dir MUST be rejected for physical isolation.
    let inside_content = content_dir.join("root.jwk.json");
    fs::write(&inside_content, &jwk_json).unwrap();
    let err_inside =
        TrustConfig::from_external_root_jwk_file(&trust_dir, &inside_content, &content_dir, true)
            .unwrap_err();
    assert_eq!(err_inside.code(), ErrorCode::TrustUnavailable);
    assert!(err_inside.message.contains("outside the content state"));

    // 2. Symlink outside content dir pointing INTO content dir MUST also be rejected.
    #[cfg(unix)]
    {
        let symlink_path = tmp.path().join("sneaky-link.jwk.json");
        std::os::unix::fs::symlink(&inside_content, &symlink_path).unwrap();
        let err_symlink =
            TrustConfig::from_external_root_jwk_file(&trust_dir, &symlink_path, &content_dir, true)
                .unwrap_err();
        assert_eq!(err_symlink.code(), ErrorCode::TrustUnavailable);
    }

    // 3. External root JWK outside content dir succeeds.
    let external_root = tmp.path().join("external-root.jwk.json");
    fs::write(&external_root, &jwk_json).unwrap();
    #[cfg(windows)]
    mark_readonly(&external_root);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert!(TrustConfig::from_external_root_jwk_file(
            &trust_dir,
            &external_root,
            &content_dir,
            true
        )
        .is_err());
        fs::set_permissions(&external_root, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let cfg =
        TrustConfig::from_external_root_jwk_file(&trust_dir, &external_root, &content_dir, true)
            .expect("external root JWK outside content dir must succeed");
    let store = TrustStore::open(cfg).unwrap();
    assert_eq!(store.root_key_id(), &root.key_id);
}

#[test]
fn t02_t05_readonly_external_root_jwk_strict_validation_and_immutability() {
    let root = TestKeyPair::from_seed_byte(71);
    let tmp = TempDir::new().unwrap();
    let content_dir = tmp.path().join("content");
    let trust_dir = tmp.path().join("trust");
    fs::create_dir_all(&content_dir).unwrap();

    // Reject private key material (`d` field) in root JWK file.
    let x_b64 = URL_SAFE_NO_PAD.encode(root.jwk.x.as_slice());
    let private_jwk = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x_b64}","d":"{x_b64}"}}"#);
    let priv_path = tmp.path().join("priv-root.jwk.json");
    fs::write(&priv_path, private_jwk).unwrap();
    #[cfg(windows)]
    mark_readonly(&priv_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&priv_path, fs::Permissions::from_mode(0o400)).unwrap();
    }
    assert_eq!(
        TrustConfig::from_external_root_jwk_file(&trust_dir, &priv_path, &content_dir, true)
            .unwrap_err()
            .code(),
        ErrorCode::TrustUnavailable
    );

    // Reject directory in place of root JWK file.
    assert_eq!(
        TrustConfig::from_external_root_jwk_file(&trust_dir, tmp.path(), &content_dir, true)
            .unwrap_err()
            .code(),
        ErrorCode::TrustUnavailable
    );

    // Accept read-only (0400 on Unix) external root JWK file and never mutate it across restarts.
    let ro_path = tmp.path().join("readonly-root.jwk.json");
    let original_bytes = serde_json::to_vec(&root.jwk).unwrap();
    fs::write(&ro_path, &original_bytes).unwrap();
    #[cfg(windows)]
    mark_readonly(&ro_path);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ro_path, fs::Permissions::from_mode(0o400)).unwrap();
    }

    {
        let cfg =
            TrustConfig::from_external_root_jwk_file(&trust_dir, &ro_path, &content_dir, true)
                .unwrap();
        let store = TrustStore::open(cfg).unwrap();
        assert_eq!(store.inspect().unwrap().root, root.key_id);
    }
    {
        let cfg =
            TrustConfig::from_external_root_jwk_file(&trust_dir, &ro_path, &content_dir, false)
                .unwrap();
        let store = TrustStore::open(cfg).unwrap();
        assert_eq!(store.inspect().unwrap().root, root.key_id);
    }
    assert_eq!(fs::read(&ro_path).unwrap(), original_bytes);
}

#[cfg(windows)]
fn mark_readonly(path: &std::path::Path) {
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn t04_explicit_init_vs_missing_and_corrupt_db_fail_closed_remediation() {
    let root = TestKeyPair::from_seed_byte(72);
    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");

    // Normal startup (`init_if_missing = false`) on a fresh directory fails closed without creating a DB.
    let err =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, root.jwk.clone())).unwrap_err();
    assert_eq!(err.code(), ErrorCode::TrustUnavailable);
    assert!(
        err.message.contains("first-time initialization") || err.message.contains("restore"),
        "expected actionable remediation in: {}",
        err.message
    );
    assert!(!trust_dir.join(ipab_trust::TRUST_DB_FILENAME).exists());

    // Explicit first-time init succeeds and starts with zero Roster / denies launches.
    let store = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap();
    let auth = store.inspect().unwrap();
    assert_eq!(auth.generation.get(), 0);
    assert_eq!(auth.epoch.get(), 0);
    assert_eq!(
        store
            .authorize_launch(&app_cid(72), &device_id(1))
            .unwrap_err()
            .code(),
        ErrorCode::TrustUntrusted
    );
    let db_path = store.db_path().to_path_buf();
    drop(store);

    // Corrupting the DB fails closed even if `init_if_missing = true` (reinit cannot reset damaged state).
    fs::write(&db_path, b"corrupt-bytes").unwrap();
    let err_corrupt = TrustStore::open(TrustConfig::new(&trust_dir, root.jwk.clone())).unwrap_err();
    assert_eq!(err_corrupt.code(), ErrorCode::TrustUnavailable);
}

#[test]
fn t07_offline_cold_root_rotation_paired_with_new_roster_epoch() {
    let old_root = TestKeyPair::from_seed_byte(80);
    let new_root = TestKeyPair::from_seed_byte(81);
    let old_dev = TestKeyPair::from_seed_byte(82);
    let new_dev = TestKeyPair::from_seed_byte(83);
    let id_old = device_id(1);
    let id_new = device_id(2);
    let cid = app_cid(80);

    let tmp = TempDir::new().unwrap();
    let trust_dir = tmp.path().join("trust");

    // 1. Initialize under old_root, install Roster (1, 1), and approve `cid`.
    {
        let store = TrustStore::open(TrustConfig::new(&trust_dir, old_root.jwk.clone())).unwrap();
        store
            .install_raw(&sign_roster(&old_root, 1, 1, &[(&id_old, &old_dev)]))
            .unwrap();
        store
            .apply_raw(&sign_approve(
                &old_dev,
                &old_root.key_id,
                1,
                &cid,
                None,
                1,
                EMPTY_BARRIER_B64,
            ))
            .unwrap();
        assert!(store.authorize_launch(&cid, &id_old).is_ok());
    }

    // 2. Partial rotation (replacing root file alone without rotating DB) MUST fail closed!
    let partial_err =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, new_root.jwk.clone())).unwrap_err();
    assert_eq!(partial_err.code(), ErrorCode::TrustUnavailable);

    // 3. Explicit offline rotation paired with stale epoch (2, 1) MUST be rejected.
    let bad_epoch_roster = sign_roster(&new_root, 2, 1, &[(&id_new, &new_dev)]);
    assert_eq!(
        TrustStore::rotate_root(&trust_dir, &new_root.jwk, &bad_epoch_roster)
            .unwrap_err()
            .code(),
        ErrorCode::TrustEpochConflict
    );

    // 4. Explicit offline rotation paired with strictly newer generation & epoch (2, 2) succeeds!
    let rotated_roster = sign_roster(&new_root, 2, 2, &[(&id_new, &new_dev)]);
    let auth = TrustStore::rotate_root(&trust_dir, &new_root.jwk, &rotated_roster).unwrap();
    assert_eq!(auth.root, new_root.key_id);
    assert_eq!(auth.generation.get(), 2);
    assert_eq!(auth.epoch.get(), 2);

    // 5. Old root can no longer open the rotated DB.
    assert_eq!(
        TrustStore::open(TrustConfig::open_existing(&trust_dir, old_root.jwk.clone()))
            .unwrap_err()
            .code(),
        ErrorCode::TrustUnavailable
    );

    // 6. Restart under new_root: prior approvals are purged, old-epoch decisions rejected,
    //    and only fresh valid approval under new_root epoch 2 authorizes launch.
    let reopened =
        TrustStore::open(TrustConfig::open_existing(&trust_dir, new_root.jwk.clone())).unwrap();
    assert_eq!(reopened.inspect().unwrap().root, new_root.key_id);
    assert_eq!(
        reopened.authorize_launch(&cid, &id_new).unwrap_err().code(),
        ErrorCode::TrustUntrusted
    );

    let old_epoch_decision = sign_approve(
        &old_dev,
        &old_root.key_id,
        1,
        &cid,
        None,
        2,
        EMPTY_BARRIER_B64,
    );
    assert!(reopened.apply_raw(&old_epoch_decision).is_err());

    reopened
        .apply_raw(&sign_approve(
            &new_dev,
            &new_root.key_id,
            2,
            &cid,
            None,
            1,
            EMPTY_BARRIER_B64,
        ))
        .unwrap();
    assert!(reopened.authorize_launch(&cid, &id_new).is_ok());
    reopened
        .install_raw(&sign_roster(&new_root, 4, 2, &[(&id_new, &new_dev)]))
        .unwrap();
    drop(reopened);
    let overlapping = sign_roster(&old_root, 5, 3, &[(&id_old, &old_dev)]);
    assert_eq!(
        TrustStore::rotate_root(&trust_dir, &old_root.jwk, &overlapping)
            .unwrap_err()
            .code(),
        ErrorCode::TrustEpochConflict
    );
    let unchanged = TrustStore::open(TrustConfig::open_existing(&trust_dir, new_root.jwk)).unwrap();
    assert!(unchanged.authorize_launch(&cid, &id_new).is_ok());
}
