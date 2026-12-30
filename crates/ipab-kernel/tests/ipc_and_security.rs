//! Phase 5 TDD Suite 1: State directory canonicalization, deterministic IPC endpoints,
//! directory/socket permission hardening, exclusive lock, peer UID auth, and multi-instance isolation.
//! Covers test-plan rows IPC-01–08, IPC-11–12.

#![cfg(unix)]

mod common;

#[cfg(unix)]
use std::os::unix::fs::{symlink, PermissionsExt};

use ipab_kernel::{
    canonicalize_state_dir, compute_state_hash, derive_endpoint, KernelConfig, KernelDaemon,
    KernelError,
};
use ipab_protocol::v2::{ContentCommitRequest, ContentCommitResponse};
use ipab_protocol::{Change, Condition, Empty, Path as IpabPath, Receipt};
use sha2::{Digest, Sha256};

#[tokio::test]
async fn ipc_07_reject_linked_lock_and_preserve_replaced_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    std::fs::create_dir(&state).unwrap();
    let lock = state.join("kernel.lock");
    symlink(state.join("another"), &lock).unwrap();
    assert!(KernelDaemon::start(KernelConfig::new(&state))
        .await
        .is_err());
    assert!(!state.join("another").exists());
    std::fs::remove_file(lock).unwrap();
    let daemon = KernelDaemon::start(KernelConfig::new(&state))
        .await
        .unwrap();
    let path = daemon.endpoint().path().to_owned();
    std::fs::remove_file(&path).unwrap();
    let replacement = std::os::unix::net::UnixListener::bind(&path).unwrap();
    daemon.shutdown().await.unwrap();
    assert!(path.exists());
    drop(replacement);
    let restarted = KernelDaemon::start(KernelConfig::new(&state))
        .await
        .unwrap();
    restarted.shutdown().await.unwrap();
    assert!(!path.exists());
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_01_02_05_deterministic_endpoint_and_canonicalization() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("workbench-a");
    std::fs::create_dir_all(&state_dir).expect("create state dir");

    // Non-existent directory must fail for client derivation (clients never create state_dir).
    let missing = tmp.path().join("does-not-exist");
    assert!(
        derive_endpoint(&missing).is_err(),
        "derive_endpoint must fail for missing state directory"
    );

    // Canonicalization & deterministic 32-hex-char stateHash.
    let canonical = canonicalize_state_dir(&state_dir).expect("canonicalize");
    let expected_hash = {
        let mut h = Sha256::new();
        h.update(canonical.to_str().unwrap().as_bytes());
        hex::encode(h.finalize())[..32].to_string()
    };
    assert_eq!(compute_state_hash(&canonical).unwrap(), expected_hash);

    // Symlink alias and dot-segment/trailing-slash path must derive the exact same endpoint.
    let alias = tmp.path().join("workbench-alias");
    symlink(&state_dir, &alias).expect("create symlink alias");
    let with_dots = state_dir.join(".").join("");

    let ep_direct = derive_endpoint(&state_dir).expect("direct endpoint");
    let ep_alias = derive_endpoint(&alias).expect("alias endpoint");
    let ep_dots = derive_endpoint(&with_dots).expect("dot-segment endpoint");
    assert_eq!(ep_direct, ep_alias);
    assert_eq!(ep_direct, ep_dots);

    // Verify platform path format and Unix sun_path byte bound (<= 104 macOS, <= 108 Linux).
    let sock_str = ep_direct.path().to_str().expect("UTF-8 socket path");
    assert!(
        sock_str.ends_with(&format!("{expected_hash}.sock")),
        "socket path should end with <stateHash>.sock, got {sock_str}"
    );
    #[cfg(target_os = "macos")]
    assert!(
        sock_str.len() < 104,
        "macOS UDS path + NUL exceeds 104 bytes: {sock_str}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        sock_str.len() < 108,
        "Linux UDS path + NUL exceeds 108 bytes: {sock_str}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_03_06_state_dir_and_socket_permissions_0700_0600() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("hardened-state");

    let running = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("start daemon");

    let state_mode = std::fs::metadata(running.state_dir())
        .expect("stat state dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(state_mode, 0o700, "state directory must be 0700");

    let sock_path = running.endpoint().path();
    let sock_parent_mode = std::fs::metadata(sock_path.parent().unwrap())
        .expect("stat socket parent dir")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        sock_parent_mode, 0o700,
        "private endpoint directory must be 0700"
    );

    let sock_mode = std::fs::metadata(sock_path)
        .expect("stat socket")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(sock_mode, 0o600, "Unix socket file must be 0600");

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_04_07_exclusive_lock_rejects_second_instance_and_alias() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("exclusive-wb");
    let alias = tmp.path().join("exclusive-alias");

    let running = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("first daemon starts");
    symlink(running.state_dir(), &alias).expect("create symlink alias");

    // Second instance on exact same path must fail with AlreadyLocked.
    let err1 = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .err()
        .expect("second instance must fail");
    assert!(
        matches!(err1, KernelError::AlreadyLocked(_)),
        "expected AlreadyLocked, got {err1:?}"
    );

    // Second instance via symlink alias must also fail with AlreadyLocked.
    let err2 = KernelDaemon::start(KernelConfig::new(&alias))
        .await
        .err()
        .expect("alias instance must fail");
    assert!(
        matches!(err2, KernelError::AlreadyLocked(_)),
        "expected AlreadyLocked via alias, got {err2:?}"
    );

    // First instance must remain healthy and responsive.
    let _: Empty = common::post_control(running.endpoint(), "/v2/kernel/ping", &Empty {}).await;

    running.shutdown().await.expect("shutdown first daemon");
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_08_unix_peer_uid_auth_accepts_same_uid() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let state_dir = tmp.path().join("peer-uid-wb");

    let running = KernelDaemon::start(KernelConfig::new(&state_dir))
        .await
        .expect("start daemon");

    let stream = tokio::net::UnixStream::connect(running.endpoint().path())
        .await
        .expect("connect UDS");
    let peer_uid = ipab_kernel::ipc::verify_unix_peer_uid(&stream).expect("verify peer UID");
    #[allow(unsafe_code)]
    let my_uid = unsafe { libc::geteuid() };
    assert_eq!(peer_uid, my_uid);
    drop(stream);

    // Authenticated request over UDS succeeds.
    let _: Empty = common::post_control(running.endpoint(), "/v2/kernel/ping", &Empty {}).await;

    running.shutdown().await.expect("shutdown");
}

#[cfg(unix)]
#[tokio::test]
async fn ipc_11_multi_instance_isolation() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let dir_a = tmp.path().join("deep/a/wb");
    let dir_b = tmp.path().join("deep/b/wb");

    let daemon_a = KernelDaemon::start(KernelConfig::new(&dir_a))
        .await
        .expect("start daemon A");
    let daemon_b = KernelDaemon::start(KernelConfig::new(&dir_b))
        .await
        .expect("start daemon B");

    assert_ne!(daemon_a.endpoint(), daemon_b.endpoint());
    assert_ne!(daemon_a.device_id(), daemon_b.device_id());
    assert_ne!(daemon_a.boot_id(), daemon_b.boot_id());

    let info_b_before: ipab_protocol::v2::RootSnapshot = common::post_control(
        daemon_b.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;

    // Upload & commit on A must not affect B's HEAD.
    let receipt: Receipt = common::post_raw(
        daemon_a.endpoint(),
        "/v2/content/file",
        "application/octet-stream",
        b"only-in-a",
    )
    .await
    .json();
    let commit_a: ContentCommitResponse = common::post_control(
        daemon_a.endpoint(),
        "/v2/content/commit",
        &ContentCommitRequest {
            root_id: "main".into(),
            expected_head: None,
            changes: vec![Change::Bind {
                path: IpabPath::parse("/a.txt").unwrap(),
                cid: receipt.cid,
                expect: Condition::Absent,
            }],
        },
    )
    .await;

    let info_b_after: ipab_protocol::v2::RootSnapshot = common::post_control(
        daemon_b.endpoint(),
        "/v2/root/inspect",
        &serde_json::json!({"rootId":"main"}),
    )
    .await;
    assert_eq!(info_b_before.head_cid, info_b_after.head_cid);
    assert_ne!(commit_a.head_cid, info_b_after.head_cid);

    // Shutting down A must leave B serving normally.
    daemon_a.shutdown().await.expect("shutdown A");
    let _: Empty = common::post_control(daemon_b.endpoint(), "/v2/kernel/ping", &Empty {}).await;
    daemon_b.shutdown().await.expect("shutdown B");
}
