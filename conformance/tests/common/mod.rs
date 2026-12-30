//! Pure black-box conformance harness for spawning the compiled `ipab-kernel` OS binary
//! and speaking raw HTTP/1.1 + SSE over the ABI §2.1 deterministic local IPC transport
//! (POSIX Unix Domain Socket on Unix; Windows Named Pipe on Windows).
//!
//! Zero imports from `ipab-store`, `ipab-trust`, `ipab-session`, or `ipab-kernel`.

#![allow(dead_code)]

use std::collections::HashMap;
use std::fs;
#[cfg(target_os = "linux")]
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use cid::Cid as RawCid;
use ed25519_dalek::{Signer, SigningKey};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, Target,
};
use ipab_protocol::{
    from_slice_strict, to_string_canonical, Bytes, Change, Cid, Condition, Failure, Id, Inspection,
    KeyId, Path as IpabPath, PublicJwk, Receipt, Signed,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use uuid::Uuid;

#[cfg(unix)]
pub type IpcStream = tokio::net::UnixStream;

#[cfg(windows)]
pub type IpcStream = tokio::net::windows::named_pipe::NamedPipeClient;

/// Connect to the platform-native local IPC endpoint (UDS on Unix, Named Pipe on Windows).
pub async fn connect_ipc(endpoint: &Path) -> std::io::Result<IpcStream> {
    #[cfg(unix)]
    {
        tokio::net::UnixStream::connect(endpoint).await
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
        use windows_sys::Win32::Storage::FileSystem::{
            SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
        };

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let mut opts = ClientOptions::new();
            opts.security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION);
            match opts.open(endpoint) {
                Ok(client) => {
                    windows_ipc::verify_server_user(&client)?;
                    return Ok(client);
                }
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                        && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Check whether an OS process with `pid` is currently alive (cross-platform).
pub fn is_pid_alive(pid: u32) -> bool {
    #[cfg(unix)]
    {
        #[allow(unsafe_code)]
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::{CloseHandle, STILL_ACTIVE};
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        #[allow(unsafe_code)]
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return false;
            }
            let mut exit_code: u32 = 0;
            let ok = GetExitCodeProcess(handle, &mut exit_code);
            CloseHandle(handle);
            ok != 0 && exit_code == STILL_ACTIVE as u32
        }
    }
}

/// Workspace root derived from `CARGO_MANIFEST_DIR` (`conformance/` -> workspace root).
pub fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("conformance crate has workspace parent")
        .to_path_buf()
}

/// RAII temporary directory located strictly under `<workspace>/target/conformance-state/`
/// (never `/tmp`), cleaned up automatically on drop.
pub struct WorkspaceTempDir {
    path: PathBuf,
}

impl WorkspaceTempDir {
    pub fn new(prefix: &str) -> Self {
        let base = workspace_root().join("target").join("conformance-state");
        fs::create_dir_all(&base).expect("create target/conformance-state");
        let unique = format!("{prefix}-{}", Uuid::new_v4().simple());
        let path = base.join(unique);
        fs::create_dir_all(&path).expect("create unique conformance test dir");
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for WorkspaceTempDir {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            let root = self.path.join("trust-root.jwk.json");
            if let Ok(metadata) = fs::symlink_metadata(&root) {
                if metadata.is_file() {
                    let mut permissions = metadata.permissions();
                    #[allow(clippy::permissions_set_readonly_false)]
                    permissions.set_readonly(false);
                    let _ = fs::set_permissions(root, permissions);
                }
            }
        }
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Independent ABI §2.1 endpoint derivation from an existing state directory
/// (Unix Domain Socket path on Unix; `\\.\pipe\ipab-<sidHash>-<stateHash>` on Windows).
pub fn derive_endpoint_path(state_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        let canon = fs::canonicalize(state_dir).expect("canonicalize existing state_dir");
        let s = canon.to_str().expect("UTF-8 canonical state_dir");
        let trimmed = if s.len() > 1 {
            s.trim_end_matches('/')
        } else {
            s
        };

        let mut hasher = Sha256::new();
        hasher.update(trimmed.as_bytes());
        let state_hash = &hex::encode(hasher.finalize())[..32];

        #[allow(unsafe_code)]
        let euid = unsafe { libc::geteuid() };

        #[cfg(target_os = "macos")]
        {
            PathBuf::from(format!("/private/tmp/ipab-{euid}/{state_hash}.sock"))
        }
        #[cfg(target_os = "linux")]
        {
            let run_user = PathBuf::from(format!("/run/user/{euid}"));
            let base = match fs::symlink_metadata(&run_user) {
                Ok(_) => run_user.join("ipab"),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    PathBuf::from(format!("/tmp/ipab-{euid}"))
                }
                Err(e) => panic!("failed to stat /run/user/{euid}: {e}"),
            };
            base.join(format!("{state_hash}.sock"))
        }
        #[cfg(all(unix, not(target_os = "macos"), not(target_os = "linux")))]
        {
            PathBuf::from(format!("/tmp/ipab-{euid}/{state_hash}.sock"))
        }
    }

    #[cfg(windows)]
    {
        windows_ipc::derive_named_pipe_path(state_dir)
    }
}

/// Backward-compatible alias for `derive_endpoint_path`.
pub fn derive_unix_socket_path(state_dir: &Path) -> PathBuf {
    derive_endpoint_path(state_dir)
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_ipc {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use sha2::{Digest, Sha256};
    use windows_sys::Win32::Foundation::{LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ,
        FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        VOLUME_NAME_GUID,
    };
    use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    fn canonicalize_state_dir(state_dir: &Path) -> String {
        let wide: Vec<u16> = state_dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let handle: HANDLE = unsafe {
            CreateFileW(
                wide.as_ptr(),
                FILE_GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                ptr::null_mut(),
            )
        };
        assert_ne!(
            handle, INVALID_HANDLE_VALUE,
            "failed to open Windows state_dir handle"
        );
        let directory = unsafe { OwnedHandle::from_raw_handle(handle) };
        let handle = directory.as_raw_handle();
        let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_GUID;
        let needed = unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, flags) };
        assert!(needed > 0, "GetFinalPathNameByHandleW size query failed");
        let mut buf = vec![0u16; needed as usize];
        let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, flags) };
        assert!(
            written > 0 && written < needed,
            "GetFinalPathNameByHandleW failed"
        );
        let s = OsString::from_wide(&buf[..written as usize])
            .into_string()
            .expect("Windows canonical path must be valid UTF-8");
        if s.ends_with('\\') && !s.ends_with("}\\") {
            s.trim_end_matches('\\').to_string()
        } else {
            s
        }
    }

    fn current_user_sid_hash() -> String {
        process_user_sid_hash(unsafe { GetCurrentProcess() })
    }

    pub fn verify_server_user(client: &impl AsRawHandle) -> std::io::Result<()> {
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if process.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(process) };
        if process_user_sid_hash(process.as_raw_handle()) != current_user_sid_hash() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "unexpected named pipe server SID",
            ));
        }
        Ok(())
    }

    fn process_user_sid_hash(process: HANDLE) -> String {
        let mut token: HANDLE = ptr::null_mut();
        let ok = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
        assert_ne!(ok, 0, "OpenProcessToken failed");
        let owned = unsafe { OwnedHandle::from_raw_handle(token) };
        let mut needed: u32 = 0;
        unsafe {
            GetTokenInformation(
                owned.as_raw_handle(),
                TokenUser,
                ptr::null_mut(),
                0,
                &mut needed,
            );
        }
        let mut buf = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        let ok = unsafe {
            GetTokenInformation(
                owned.as_raw_handle(),
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        assert_ne!(ok, 0, "GetTokenInformation(TokenUser) failed");
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        let mut sid_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid_ptr) };
        assert!(
            ok != 0 && !sid_ptr.is_null(),
            "ConvertSidToStringSidW failed"
        );
        let sid_str = unsafe {
            let mut len = 0usize;
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_ptr, len);
            let s = String::from_utf16(slice).expect("UTF-16 SID");
            LocalFree(sid_ptr.cast());
            s
        };
        hex::encode(Sha256::digest(sid_str.as_bytes()))
    }

    pub fn derive_named_pipe_path(state_dir: &Path) -> PathBuf {
        let canon = canonicalize_state_dir(state_dir);
        let state_hash = &hex::encode(Sha256::digest(canon.as_bytes()))[..32];
        let sid_hash = current_user_sid_hash();
        PathBuf::from(format!(r"\\.\pipe\ipab-{sid_hash}-{state_hash}"))
    }
}

/// Locate the compiled `ipab-kernel` binary without invoking `cargo` per test.
pub fn find_kernel_binary() -> PathBuf {
    if let Ok(explicit) = std::env::var("IPAB_KERNEL_BIN") {
        let p = PathBuf::from(explicit);
        assert!(
            p.is_file(),
            "IPAB_KERNEL_BIN does not exist: {}",
            p.display()
        );
        return p;
    }

    #[cfg(windows)]
    let bin_name = "ipab-kernel.exe";
    #[cfg(not(windows))]
    let bin_name = "ipab-kernel";

    if let Ok(exe) = std::env::current_exe() {
        // Test binaries live in `target/<profile>/deps/<bin>-<hash>`.
        if let Some(target_profile_dir) = exe.parent().and_then(|p| p.parent()) {
            let candidate = target_profile_dir.join(bin_name);
            if candidate.is_file() {
                return candidate;
            }
        }
    }

    let debug_candidate = workspace_root().join("target").join("debug").join(bin_name);
    if debug_candidate.is_file() {
        return debug_candidate;
    }

    panic!(
        "compiled `{bin_name}` binary not found; run `cargo build -p ipab-kernel` before running conformance tests"
    );
}

/// Locate the `node` binary on PATH for real `.mjs` Bundle execution tests.
pub fn find_node_binary() -> PathBuf {
    #[cfg(unix)]
    let cmd = "which";
    #[cfg(windows)]
    let cmd = "where";

    let output = Command::new(cmd)
        .arg("node")
        .output()
        .expect("locate `node` binary");
    assert!(
        output.status.success(),
        "`node` binary must be available on PATH for conformance tests"
    );
    let path_str = String::from_utf8_lossy(&output.stdout);
    let first_line = path_str
        .lines()
        .next()
        .expect("node binary path line")
        .trim();
    PathBuf::from(first_line)
}

/// Spawn options for an external `ipab-kernel` OS process.
#[derive(Debug, Clone)]
pub struct SpawnOptions {
    pub state_dir: PathBuf,
    pub trust_root: Option<PathBuf>,
    pub node_path: Option<PathBuf>,
}

impl SpawnOptions {
    pub fn new(state_dir: impl Into<PathBuf>) -> Self {
        Self {
            state_dir: state_dir.into(),
            trust_root: None,
            node_path: None,
        }
    }

    pub fn with_trust_root(mut self, path: impl Into<PathBuf>) -> Self {
        self.trust_root = Some(path.into());
        self
    }

    pub fn with_node_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.node_path = Some(path.into());
        self
    }
}

/// RAII handle for a real external `ipab-kernel` OS child process.
/// Guarantees cleanup on drop so zero orphan daemons survive test completion or panic.
pub struct DaemonProcess {
    child: Option<Child>,
    state_dir: PathBuf,
    socket_path: PathBuf,
}

impl DaemonProcess {
    /// Spawn `ipab-kernel` and wait until `POST /v2/kernel/ping` succeeds over the derived UDS.
    pub async fn spawn(opts: SpawnOptions) -> Self {
        let bin = find_kernel_binary();
        let mut cmd = Command::new(&bin);
        cmd.arg("--state-dir").arg(&opts.state_dir);
        if let Some(ref trust_root) = opts.trust_root {
            cmd.arg("--trust-root").arg(trust_root);
            if !opts.state_dir.join("trust.initialized").exists() {
                cmd.arg("--init-trust");
            }
        }
        if let Some(ref node_path) = opts.node_path {
            cmd.arg("--node-bin").arg(node_path);
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().unwrap_or_else(|e| {
            panic!("failed to spawn ipab-kernel at {}: {e}", bin.display());
        });

        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_secs(10);
        let mut probe_count: u32 = 0;
        let mut last_err = String::from("state_dir not yet created");
        let ping_req = b"POST /v2/kernel/ping HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";

        let socket_path = loop {
            if let Some(status) = child.try_wait().expect("poll ipab-kernel child") {
                let mut stderr_buf = String::new();
                if let Some(mut err) = child.stderr.take() {
                    use std::io::Read;
                    let _ = err.read_to_string(&mut stderr_buf);
                }
                panic!(
                    "ipab-kernel exited prematurely with {status} while starting for {}\nstderr:\n{stderr_buf}",
                    opts.state_dir.display()
                );
            }

            if tokio::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                let mut stderr_buf = String::new();
                if let Some(mut err) = child.stderr.take() {
                    use std::io::Read;
                    let _ = err.read_to_string(&mut stderr_buf);
                }
                panic!(
                    "timed out waiting for ipab-kernel readiness at {} (elapsed={:?}, probes={}, last_err={})\nstderr:\n{stderr_buf}",
                    opts.state_dir.display(),
                    start.elapsed(),
                    probe_count,
                    last_err
                );
            }

            if opts.state_dir.is_dir() {
                let endpoint = derive_endpoint_path(&opts.state_dir);
                #[cfg(unix)]
                let ready_to_probe = endpoint.exists();
                #[cfg(windows)]
                let ready_to_probe = true;

                if ready_to_probe {
                    probe_count += 1;
                    let probe_fut = async {
                        let mut stream = connect_ipc(&endpoint)
                            .await
                            .map_err(|e| format!("connect error: {e}"))?;
                        stream
                            .write_all(ping_req)
                            .await
                            .map_err(|e| format!("write error: {e}"))?;
                        stream
                            .flush()
                            .await
                            .map_err(|e| format!("flush error: {e}"))?;
                        let resp = try_read_http_response(&mut stream)
                            .await
                            .map_err(|e| format!("http read error: {e}"))?;
                        if resp.status == 200 {
                            Ok(())
                        } else {
                            Err(format!("unexpected HTTP status {}", resp.status))
                        }
                    };
                    match tokio::time::timeout_at(deadline, probe_fut).await {
                        Ok(Ok(())) => {
                            if tokio::time::Instant::now() <= deadline {
                                break endpoint;
                            }
                            last_err = format!(
                                "HTTP 200 received after 10s deadline (elapsed={:?})",
                                start.elapsed()
                            );
                        }
                        Ok(Err(err)) => last_err = err,
                        Err(_) => {
                            last_err = format!(
                                "probe timed out at 10s deadline (elapsed={:?})",
                                start.elapsed()
                            );
                        }
                    }
                } else {
                    last_err = format!("endpoint {} does not exist yet", endpoint.display());
                }
            }

            let wake_at = (tokio::time::Instant::now() + Duration::from_millis(25)).min(deadline);
            if wake_at > tokio::time::Instant::now() {
                tokio::time::sleep_until(wake_at).await;
            }
        };

        Self {
            child: Some(child),
            state_dir: opts.state_dir,
            socket_path,
        }
    }

    /// Spawn a competing `ipab-kernel` expected to fail on startup and return its exit status + stderr.
    pub fn spawn_expect_failure(opts: &SpawnOptions) -> (ExitStatus, String) {
        let bin = find_kernel_binary();
        let mut cmd = Command::new(&bin);
        cmd.arg("--state-dir").arg(&opts.state_dir);
        if let Some(ref trust_root) = opts.trust_root {
            cmd.arg("--trust-root").arg(trust_root);
        }
        if let Some(ref node_path) = opts.node_path {
            cmd.arg("--node-bin").arg(node_path);
        }
        let output = cmd
            .stdin(Stdio::null())
            .output()
            .expect("spawn competing ipab-kernel");
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        (output.status, stderr)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn pid(&self) -> u32 {
        self.child.as_ref().expect("child still active").id()
    }

    /// Gracefully shut down the daemon (`SIGTERM` on Unix; `TerminateProcess` on Windows,
    /// where `KILL_ON_JOB_CLOSE` immediately reaps all managed child processes).
    pub async fn graceful_shutdown(mut self) -> ExitStatus {
        let mut child = self.child.take().expect("child not already stopped");
        #[cfg(unix)]
        {
            let pid = child.id() as libc::pid_t;
            #[allow(unsafe_code)]
            unsafe {
                libc::kill(pid, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                if let Some(status) = child.try_wait().expect("wait after SIGTERM") {
                    return status;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    panic!("ipab-kernel pid {pid} did not exit within 10s after SIGTERM");
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
        #[cfg(windows)]
        {
            let _ = child.kill();
            child.wait().expect("reap terminated ipab-kernel")
        }
    }

    /// Abruptly terminate the daemon (`SIGKILL` on Unix; `TerminateProcess` on Windows).
    pub fn sigkill(mut self) -> ExitStatus {
        let mut child = self.child.take().expect("child not already stopped");
        child.kill().expect("kill ipab-kernel");
        child.wait().expect("reap killed ipab-kernel")
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if child.try_wait().ok().flatten().is_none() {
                #[cfg(unix)]
                {
                    let pid = child.id() as libc::pid_t;
                    #[allow(unsafe_code)]
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                    let deadline = Instant::now() + Duration::from_secs(3);
                    loop {
                        if child.try_wait().ok().flatten().is_some() {
                            break;
                        }
                        if Instant::now() >= deadline {
                            let _ = child.kill();
                            let _ = child.wait();
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                #[cfg(windows)]
                {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }
}

/// Raw HTTP/1.1 response parsed from a real local UDS stream.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == target)
            .map(|(_, v)| v.as_str())
    }

    pub fn json<T: DeserializeOwned>(&self) -> T {
        from_slice_strict(&self.body).unwrap_or_else(|e| {
            panic!(
                "failed to decode strict JSON (status {}): {:?}\nbody: {}",
                self.status,
                e,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    pub fn failure(&self) -> Failure {
        self.json()
    }
}

fn is_early_peer_close(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
    )
}

/// Write raw HTTP/1.1 bytes over an already-connected stream and read the complete response.
///
/// When the server rejects a large request early (e.g. 413 Payload Too Large or
/// 431 Request Header Fields Too Large) and closes the stream without draining
/// the remaining request bytes, `write_all`/`flush` can fail with a peer-close
/// error (on macOS UDS, notably `NotConnected` / `ENOTCONN` (57) in addition to
/// `BrokenPipe` / `ConnectionReset`). If the server already sent a valid HTTP
/// response before closing, we read and return it; otherwise we panic with both
/// the write and read errors.
pub async fn send_raw_http_over_stream<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    raw_request: &[u8],
) -> RawHttpResponse {
    let write_err = match stream.write_all(raw_request).await {
        Ok(()) => stream.flush().await.err(),
        Err(err) => Some(err),
    };
    if let Some(err) = write_err {
        if !is_early_peer_close(&err) {
            panic!("write raw HTTP request: {err:?}");
        }
        return try_read_http_response(stream)
            .await
            .unwrap_or_else(|read_err| {
                panic!(
                    "write raw HTTP request failed with early peer close ({err:?}) and no HTTP response was readable ({read_err})"
                )
            });
    }
    read_http_response(stream).await
}

/// Send raw HTTP/1.1 bytes over local IPC and read the complete response.
pub async fn send_raw_http(socket: &Path, raw_request: &[u8]) -> RawHttpResponse {
    let mut stream = connect_ipc(socket)
        .await
        .unwrap_or_else(|e| panic!("connect to IPC {}: {e}", socket.display()));
    send_raw_http_over_stream(&mut stream, raw_request).await
}

/// Send raw HTTP/1.1 bytes and tolerate either an HTTP error response or immediate connection close.
pub async fn try_send_raw_http(socket: &Path, raw_request: &[u8]) -> Option<RawHttpResponse> {
    let mut stream = connect_ipc(socket)
        .await
        .unwrap_or_else(|e| panic!("connect to IPC {}: {e}", socket.display()));
    let _ = stream.write_all(raw_request).await;
    let _ = stream.flush().await;
    try_read_http_response(&mut stream).await.ok()
}

pub async fn try_read_http_response<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<RawHttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut status_line))
        .await
        .map_err(|_| "timeout reading status line".to_string())?
        .map_err(|e| format!("io error reading status line: {e}"))?;
    if n == 0 {
        return Err("connection closed before status line".to_string());
    }

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("missing status code in {status_line:?}"))?
        .parse()
        .map_err(|e| format!("invalid status code: {e}"))?;

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let m = reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("io error reading header: {e}"))?;
        if m == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length: Option<usize> = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok());

    let mut body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            reader
                .read_line(&mut size_line)
                .await
                .map_err(|e| format!("io error reading chunk size: {e}"))?;
            let size_hex = size_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(size_hex, 16)
                .map_err(|e| format!("invalid chunk size {size_hex:?}: {e}"))?;
            if chunk_len == 0 {
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await;
                break;
            }
            let mut buf = vec![0u8; chunk_len];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("io error reading chunk body: {e}"))?;
            body.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .await
                .map_err(|e| format!("io error reading chunk CRLF: {e}"))?;
        }
    } else if let Some(len) = content_length {
        body.resize(len, 0);
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("io error reading exact body: {e}"))?;
    } else if !(100..200).contains(&status) {
        reader
            .read_to_end(&mut body)
            .await
            .map_err(|e| format!("io error reading body to EOF: {e}"))?;
    }

    Ok(RawHttpResponse {
        status,
        headers,
        body,
    })
}

pub async fn read_http_response<S: AsyncRead + Unpin>(stream: &mut S) -> RawHttpResponse {
    try_read_http_response(stream)
        .await
        .expect("read valid HTTP/1.1 response")
}

/// POST a raw body with an explicit `Content-Type` to `path`.
pub async fn post_raw(
    socket: &Path,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> RawHttpResponse {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    send_raw_http(socket, &req).await
}

/// POST a typed ABI control request and decode the 200 JSON response strictly.
pub async fn post_control<Req: Serialize, Resp: DeserializeOwned>(
    socket: &Path,
    path: &str,
    req: &Req,
) -> Resp {
    let body = to_string_canonical(req).expect("serialize request");
    let resp = post_raw(socket, path, "application/json", body.as_bytes()).await;
    assert_eq!(
        resp.status,
        200,
        "expected 200 for POST {path}, got {}: {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    resp.json()
}

/// GET `path_and_query` with optional extra headers.
pub async fn get_raw(
    socket: &Path,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> RawHttpResponse {
    let mut req = format!("GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    send_raw_http(socket, req.as_bytes()).await
}

/// Stream a deterministic `total_bytes` file via HTTP/1.1 chunked `POST /v2/content/file`
/// without buffering the entire payload in client memory, returning `(Receipt, expected_sha256_hex)`.
pub async fn post_chunked_deterministic_file(
    socket: &Path,
    total_bytes: u64,
    chunk_size: usize,
    seed: u64,
) -> (Receipt, String) {
    let mut stream = connect_ipc(socket)
        .await
        .expect("connect IPC for chunked upload");
    let headers = "POST /v2/content/file HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
    stream
        .write_all(headers.as_bytes())
        .await
        .expect("write chunked headers");

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; chunk_size];
    let mut sent: u64 = 0;

    while sent < total_bytes {
        let to_send = ((total_bytes - sent) as usize).min(chunk_size);
        for (i, byte) in buf[..to_send].iter_mut().enumerate() {
            let idx = sent + i as u64;
            *byte = ((idx.wrapping_mul(31).wrapping_add(seed)) % 251) as u8;
        }
        hasher.update(&buf[..to_send]);
        let size_hdr = format!("{to_send:x}\r\n");
        stream
            .write_all(size_hdr.as_bytes())
            .await
            .expect("write chunk size");
        stream
            .write_all(&buf[..to_send])
            .await
            .expect("write chunk payload");
        stream.write_all(b"\r\n").await.expect("write chunk CRLF");
        sent += to_send as u64;
    }

    stream
        .write_all(b"0\r\n\r\n")
        .await
        .expect("write terminating chunk");
    stream.flush().await.expect("flush chunked upload");

    let resp = read_http_response(&mut stream).await;
    assert_eq!(
        resp.status,
        200,
        "chunked upload failed with {}: {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    let receipt: Receipt = resp.json();
    let digest = hex::encode(hasher.finalize());
    (receipt, digest)
}

/// Download a file incrementally without retaining the full payload in memory,
/// returning `(status, total_bytes, sha256_hex)`.
pub async fn get_file_stream_digest(socket: &Path, path_and_query: &str) -> (u16, u64, String) {
    let mut stream = connect_ipc(socket)
        .await
        .expect("connect IPC for streaming download");
    let req =
        format!("GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .expect("write GET request");
    stream.flush().await.expect("flush GET request");

    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .await
        .expect("read status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse()
        .expect("numeric status");

    let mut content_length: Option<u64> = None;
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).await.expect("read header");
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok();
            }
        }
    }

    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = reader.read(&mut buf).await.expect("read stream chunk");
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }

    if let Some(expected_len) = content_length {
        assert_eq!(
            total, expected_len,
            "streaming download byte count must match Content-Length"
        );
    }

    (status, total, hex::encode(hasher.finalize()))
}

/// Parsed Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

/// Live SSE client reading chunked `text/event-stream` frames over local IPC.
pub struct SseClient {
    reader: BufReader<IpcStream>,
    chunked: bool,
    pending_buf: String,
}

impl SseClient {
    /// Connect to `GET /v2/events?<query>`. Returns `Err(RawHttpResponse)` if rejected before SSE.
    pub async fn connect(
        socket: &Path,
        query: &str,
        last_event_id: Option<&str>,
    ) -> Result<Self, RawHttpResponse> {
        let mut stream = connect_ipc(socket)
            .await
            .expect("connect to kernel IPC for SSE");
        let mut req = format!("GET /v2/events?{query} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some(id) = last_event_id {
            req.push_str(&format!("Last-Event-ID: {id}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write SSE GET");
        stream.flush().await.expect("flush SSE GET");

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .expect("read SSE status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("SSE status code")
            .parse()
            .expect("numeric SSE status code");

        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read SSE header");
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        if status != 200 {
            let content_length: usize = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                reader.read_exact(&mut body).await.expect("read error body");
            }
            return Err(RawHttpResponse {
                status,
                headers,
                body,
            });
        }

        let chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });

        Ok(Self {
            reader,
            chunked,
            pending_buf: String::new(),
        })
    }

    /// Read the next SSE event frame within `timeout`, returning `None` on EOF.
    pub async fn next_event(&mut self, timeout: Duration) -> Option<SseEvent> {
        tokio::time::timeout(timeout, self.read_event_inner())
            .await
            .expect("timed out waiting for SSE event")
    }

    /// Try reading the next SSE event; returns `Err(())` on timeout (useful to assert silence).
    pub async fn try_next_event(&mut self, timeout: Duration) -> Result<Option<SseEvent>, ()> {
        tokio::time::timeout(timeout, self.read_event_inner())
            .await
            .map_err(|_| ())
    }

    async fn read_event_inner(&mut self) -> Option<SseEvent> {
        loop {
            if let Some(pos) = self.pending_buf.find("\n\n") {
                let raw_frame = self.pending_buf[..pos].to_string();
                self.pending_buf.drain(..pos + 2);
                if let Some(ev) = parse_sse_frame(&raw_frame) {
                    return Some(ev);
                }
            }
            if self.chunked {
                let mut size_line = String::new();
                let n = self.reader.read_line(&mut size_line).await.ok()?;
                if n == 0 {
                    return None;
                }
                let hex_str = size_line.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex_str, 16).ok()?;
                if len == 0 {
                    return None;
                }
                let mut buf = vec![0u8; len];
                self.reader.read_exact(&mut buf).await.ok()?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf).await.ok()?;
                self.pending_buf
                    .push_str(&String::from_utf8_lossy(&buf).replace("\r\n", "\n"));
            } else {
                let mut line = String::new();
                let n = self.reader.read_line(&mut line).await.ok()?;
                if n == 0 {
                    return None;
                }
                self.pending_buf.push_str(&line.replace("\r\n", "\n"));
            }
        }
    }
}

fn parse_sse_frame(raw: &str) -> Option<SseEvent> {
    let mut id = None;
    let mut event = None;
    let mut data = None;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("id: ") {
            id = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("event: ") {
            event = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("data: ") {
            data = Some(v.to_string());
        }
    }
    Some(SseEvent {
        id,
        event: event?,
        data: data?,
    })
}

/// Compute RFC 7638 JWK thumbprint for an Ed25519 OKP public key (independent of `ipab-trust`).
pub fn jwk_thumbprint(jwk: &PublicJwk) -> KeyId {
    let canonical = format!(
        r#"{{"crv":"{}","kty":"{}","x":"{}"}}"#,
        jwk.crv,
        jwk.kty,
        jwk.x.to_base64url()
    );
    let digest = Sha256::digest(canonical.as_bytes());
    KeyId::parse(&URL_SAFE_NO_PAD.encode(digest)).expect("valid RFC 7638 KeyId")
}

/// Compute normative ABI §7 causal revocation barrier `B(G, L)` (base64url SHA-256 of JCS([G, L])).
pub fn compute_barrier(g: &[(&str, u64)], l: &[(&str, u64)]) -> String {
    let mut g_sorted: Vec<(&str, String)> = g.iter().map(|(k, c)| (*k, c.to_string())).collect();
    let mut l_sorted: Vec<(&str, String)> = l.iter().map(|(k, c)| (*k, c.to_string())).collect();
    g_sorted.sort_by(|a, b| a.0.cmp(b.0));
    l_sorted.sort_by(|a, b| a.0.cmp(b.0));

    let format_list = |items: &[(&str, String)]| -> String {
        let inner: Vec<String> = items
            .iter()
            .map(|(k, c)| format!(r#"["{k}","{c}"]"#))
            .collect();
        format!("[{}]", inner.join(","))
    };
    let jcs = format!("[{},{}]", format_list(&g_sorted), format_list(&l_sorted));
    URL_SAFE_NO_PAD.encode(Sha256::digest(jcs.as_bytes()))
}

/// Independent Ed25519 hot keypair.
#[derive(Clone)]
pub struct HotKey {
    pub sk: SigningKey,
    pub jwk: PublicJwk,
    pub kid: KeyId,
}

impl HotKey {
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let sk = SigningKey::from_bytes(&seed);
        let jwk = PublicJwk {
            kty: "OKP".to_string(),
            crv: "Ed25519".to_string(),
            x: Bytes::new(sk.verifying_key().to_bytes().to_vec()),
        };
        let kid = jwk_thumbprint(&jwk);
        Self { sk, jwk, kid }
    }

    pub fn from_byte(b: u8) -> Self {
        Self::from_seed([b; 32])
    }
}

/// Independent two-tier Ed25519 signing fixture (cold root + hot keys).
pub struct TestTrustFixture {
    pub root: HotKey,
    pub hot_a: HotKey,
    pub hot_b: HotKey,
    pub hot_c: HotKey,
}

impl TestTrustFixture {
    pub fn generate(seed_offset: u8) -> Self {
        Self {
            root: HotKey::from_byte(0x11u8.wrapping_add(seed_offset)),
            hot_a: HotKey::from_byte(0x22u8.wrapping_add(seed_offset)),
            hot_b: HotKey::from_byte(0x33u8.wrapping_add(seed_offset)),
            hot_c: HotKey::from_byte(0x44u8.wrapping_add(seed_offset)),
        }
    }

    /// Write the cold root public JWK to a JSON file for `--trust-root`.
    pub fn write_root_jwk_file(&self, dir: &Path) -> PathBuf {
        let path = dir.join("trust-root.jwk.json");
        let jwk_json = serde_json::json!({
            "kty": self.root.jwk.kty,
            "crv": self.root.jwk.crv,
            "x": self.root.jwk.x.to_base64url(),
        });
        fs::write(&path, serde_json::to_vec_pretty(&jwk_json).unwrap())
            .expect("write trust root JWK file");
        #[cfg(windows)]
        {
            let mut permissions = fs::metadata(&path).unwrap().permissions();
            permissions.set_readonly(true);
            fs::set_permissions(&path, permissions).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        path
    }

    pub fn sign_roster(
        &self,
        generation: u64,
        epoch: u64,
        members: &[(&Id, &PublicJwk)],
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.root.kid.as_str(),
            "typ": "ipab-roster-v1+jws"
        });
        let mut sorted: Vec<_> = members.to_vec();
        sorted.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let members_json: Vec<_> = sorted
            .into_iter()
            .map(|(did, jwk)| {
                serde_json::json!({
                    "deviceId": did.as_str(),
                    "key": {
                        "kty": jwk.kty,
                        "crv": jwk.crv,
                        "x": jwk.x.to_base64url(),
                    }
                })
            })
            .collect();
        let payload = serde_json::json!({
            "root": self.root.kid.as_str(),
            "generation": generation.to_string(),
            "epoch": epoch.to_string(),
            "members": members_json,
        });
        sign_compact_jws(&self.root.sk, &header, &payload)
    }

    pub fn sign_approve(
        &self,
        issuer: &HotKey,
        epoch: u64,
        app_cid: &Cid,
        device_id: Option<&Id>,
        counter: u64,
        barrier: &str,
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": issuer.kid.as_str(),
            "typ": "ipab-decision-v1+jws"
        });
        let payload = serde_json::json!({
            "root": self.root.kid.as_str(),
            "epoch": epoch.to_string(),
            "appCid": app_cid.as_str(),
            "deviceId": device_id.map(|d| d.as_str()),
            "action": "approve",
            "counter": counter.to_string(),
            "barrier": barrier,
        });
        sign_compact_jws(&issuer.sk, &header, &payload)
    }

    pub fn sign_revoke(
        &self,
        issuer: &HotKey,
        epoch: u64,
        app_cid: &Cid,
        device_id: Option<&Id>,
        counter: u64,
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": issuer.kid.as_str(),
            "typ": "ipab-decision-v1+jws"
        });
        let payload = serde_json::json!({
            "root": self.root.kid.as_str(),
            "epoch": epoch.to_string(),
            "appCid": app_cid.as_str(),
            "deviceId": device_id.map(|d| d.as_str()),
            "action": "revoke",
            "counter": counter.to_string(),
        });
        sign_compact_jws(&issuer.sk, &header, &payload)
    }
}

pub fn sign_compact_jws(
    sk: &SigningKey,
    header: &serde_json::Value,
    payload: &serde_json::Value,
) -> Signed {
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sk.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Signed::parse(&format!("{signing_input}.{s_b64}")).expect("valid compact JWS")
}

/// Upload a valid executable Node `.mjs` Bundle (`/.bundle.yaml`, `type.yaml`, `index.mjs`),
/// commit it at `mount_path`, and return the Bundle's immutable `Cid`.
pub async fn upload_and_commit_node_bundle(
    socket: &Path,
    mount_path: &str,
    script_source: &str,
) -> Cid {
    let manifest_yaml = b"version: 0\ntitle: Conformance App\ndescription: Phase 6 Black-Box Bundle\nentry: index.mjs\ntype: type.yaml\n";
    let type_yaml = b"version: 0\ncontentType: application/json\n";

    let manifest_receipt: Receipt = post_raw(
        socket,
        "/v2/content/file",
        "application/octet-stream",
        manifest_yaml,
    )
    .await
    .json();
    let type_receipt: Receipt = post_raw(
        socket,
        "/v2/content/file",
        "application/octet-stream",
        type_yaml,
    )
    .await
    .json();
    let script_receipt: Receipt = post_raw(
        socket,
        "/v2/content/file",
        "application/octet-stream",
        script_source.as_bytes(),
    )
    .await
    .json();

    let commit_req = ContentCommitRequest {
        root_id: "main".into(),
        expected_head: None,
        changes: vec![
            Change::Bind {
                path: IpabPath::parse(&format!("{mount_path}/.bundle.yaml")).unwrap(),
                cid: manifest_receipt.cid,
                expect: Condition::Any,
            },
            Change::Bind {
                path: IpabPath::parse(&format!("{mount_path}/type.yaml")).unwrap(),
                cid: type_receipt.cid,
                expect: Condition::Any,
            },
            Change::Bind {
                path: IpabPath::parse(&format!("{mount_path}/index.mjs")).unwrap(),
                cid: script_receipt.cid,
                expect: Condition::Any,
            },
        ],
    };

    let _: ContentCommitResponse = post_control(socket, "/v2/content/commit", &commit_req).await;

    let inspect_resp: Inspection = post_control(
        socket,
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse(mount_path).unwrap(),
            },
        },
    )
    .await;

    inspect_resp.cid
}

/// Independent CARv1 parser/verifier: checks varints, CIDv1 decoding, SHA-256 block digests,
/// and returns `(ordered_cids, cid_to_bytes_map)`.
pub fn verify_car_v1(car_bytes: &[u8]) -> (Vec<String>, HashMap<String, Vec<u8>>) {
    let mut pos = 0usize;
    let header_len = read_uvarint(car_bytes, &mut pos).expect("CARv1 header varint");
    assert!(
        header_len > 0 && header_len <= 4096,
        "CARv1 header length bounds"
    );
    assert!(
        pos + header_len <= car_bytes.len(),
        "CARv1 header truncated"
    );
    pos += header_len;

    let mut ordered = Vec::new();
    let mut blocks = HashMap::new();
    while pos < car_bytes.len() {
        let rec_len = read_uvarint(car_bytes, &mut pos).expect("CARv1 record varint");
        assert!(
            rec_len > 0 && pos + rec_len <= car_bytes.len(),
            "CARv1 record truncated"
        );
        let rec_end = pos + rec_len;
        let rec = &car_bytes[pos..rec_end];
        let mut cursor = std::io::Cursor::new(rec);
        let raw_cid = RawCid::read_bytes(&mut cursor).expect("valid CIDv1 in CARv1 record");
        let cid_len = cursor.position() as usize;
        let block_data = &rec[cid_len..];

        // Verify SHA-256 digest matches CID multihash!
        assert_eq!(raw_cid.hash().code(), 0x12, "CID must use sha2-256");
        let actual_digest = Sha256::digest(block_data);
        assert_eq!(
            actual_digest.as_slice(),
            raw_cid.hash().digest(),
            "CARv1 block digest mismatch for {raw_cid}"
        );

        let cid_str = raw_cid.to_string();
        ordered.push(cid_str.clone());
        blocks.insert(cid_str, block_data.to_vec());
        pos = rec_end;
    }

    (ordered, blocks)
}

fn read_uvarint(buf: &[u8], pos: &mut usize) -> Option<usize> {
    let mut val: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        val |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return usize::try_from(val).ok();
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}
