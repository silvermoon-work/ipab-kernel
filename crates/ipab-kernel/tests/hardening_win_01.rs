#![cfg(windows)]

use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader as StdBufReader, Read, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use ipab_kernel::ipc::StateDirLock;
use ipab_kernel::{
    canonicalize_state_dir, derive_endpoint, Endpoint, KernelConfig, KernelDaemon, KernelError,
    RunningKernel, TrustApplyFaultHook, TrustApplyFaultPoint, TrustInstallFaultHook,
    TrustInstallFaultPoint,
};
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, Target,
};
use ipab_protocol::{
    from_slice_strict, to_string_canonical, Authority, Bytes, Change, Cid, Condition, Empty,
    ErrorCode, Evidence, Failure, Id, Inspection, KeyId, Path as IpabPath, PublicJwk, Receipt,
    SessionIdRequest, SessionListResponse, SessionStartRequest, Signed, Snapshot, State,
    TrustApplyRequest, TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest,
    TrustInstallRequest, TrustListRequest, UInt, Verdict,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, ERROR_PIPE_BUSY, ERROR_SHARING_VIOLATION, FILETIME,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, GetFinalPathNameByHandleW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, OPEN_EXISTING, SECURITY_IDENTIFICATION, VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::TerminateProcess;

const NODE_APP_SCRIPT: &str = "setTimeout(() => process.exit(0), 15000);\n";
const NODE_OTHER_APP_SCRIPT: &str =
    "// control scope bundle\nsetTimeout(() => process.exit(0), 16000);\n";
const TERMINATE_EXIT_CODE: u32 = 0xDEAD_0001;
const CHILD_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const CHILD_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(60);

// ---------------------------------------------------------------------------
// Windows Restart Manager FFI for independent kernel.lock holder PID proof
// ---------------------------------------------------------------------------

const CCH_RM_SESSION_KEY: usize = 32;
const CCH_RM_MAX_APP_NAME: usize = 255;
const CCH_RM_MAX_SVC_NAME: usize = 63;

#[repr(C)]
#[derive(Clone, Copy)]
struct RmUniqueProcess {
    dw_process_id: u32,
    process_start_time: FILETIME,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct RmProcessInfo {
    process: RmUniqueProcess,
    str_app_name: [u16; CCH_RM_MAX_APP_NAME + 1],
    str_service_short_name: [u16; CCH_RM_MAX_SVC_NAME + 1],
    application_type: i32,
    app_status: u32,
    ts_session_id: u32,
    b_restartable: i32,
}

impl Default for RmProcessInfo {
    fn default() -> Self {
        Self {
            process: RmUniqueProcess {
                dw_process_id: 0,
                process_start_time: FILETIME {
                    dwLowDateTime: 0,
                    dwHighDateTime: 0,
                },
            },
            str_app_name: [0; CCH_RM_MAX_APP_NAME + 1],
            str_service_short_name: [0; CCH_RM_MAX_SVC_NAME + 1],
            application_type: 0,
            app_status: 0,
            ts_session_id: 0,
            b_restartable: 0,
        }
    }
}

#[link(name = "rstrtmgr")]
extern "system" {
    fn RmStartSession(
        p_session_handle: *mut u32,
        dw_session_flags: u32,
        str_session_key: *mut u16,
    ) -> u32;
    fn RmRegisterResources(
        dw_session_handle: u32,
        n_files: u32,
        rgs_file_names: *const *const u16,
        n_applications: u32,
        rg_applications: *const RmUniqueProcess,
        n_services: u32,
        rgs_service_names: *const *const u16,
    ) -> u32;
    fn RmGetList(
        dw_session_handle: u32,
        pn_proc_info_needed: *mut u32,
        pn_proc_info: *mut u32,
        rg_affected_apps: *mut RmProcessInfo,
        lpdw_reboot_reasons: *mut u32,
    ) -> u32;
    fn RmEndSession(dw_session_handle: u32) -> u32;
}

struct RmSessionGuard(u32);

impl Drop for RmSessionGuard {
    fn drop(&mut self) {
        #[allow(unsafe_code)]
        unsafe {
            let _ = RmEndSession(self.0);
        }
    }
}

/// Query Windows Restart Manager (`rstrtmgr.dll`) for the OS PIDs currently holding
/// an open handle on `path` (independent of Named Pipe ownership).
fn query_file_holder_pids_via_restart_manager(path: &Path) -> Vec<u32> {
    let canonical = fs::canonicalize(path).expect("canonicalize lock path for Restart Manager");
    let canonical_str = canonical.to_string_lossy();
    let win32_path = canonical_str
        .strip_prefix(r"\\?\")
        .unwrap_or(canonical_str.as_ref());
    let wide_path: Vec<u16> = std::ffi::OsStr::new(win32_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut session_handle: u32 = 0;
    let mut session_key = [0u16; CCH_RM_SESSION_KEY + 1];
    #[allow(unsafe_code)]
    let rc = unsafe { RmStartSession(&mut session_handle, 0, session_key.as_mut_ptr()) };
    assert_eq!(rc, 0, "RmStartSession failed with Win32 error {rc}");
    let _session = RmSessionGuard(session_handle);

    let file_ptr = wide_path.as_ptr();
    #[allow(unsafe_code)]
    let rc = unsafe {
        RmRegisterResources(
            session_handle,
            1,
            &file_ptr,
            0,
            std::ptr::null(),
            0,
            std::ptr::null(),
        )
    };
    assert_eq!(
        rc, 0,
        "RmRegisterResources failed for {win32_path} with Win32 error {rc}"
    );

    let mut proc_info_needed: u32 = 0;
    let mut proc_info_count: u32 = 4;
    let mut reboot_reasons: u32 = 0;
    let mut infos = vec![RmProcessInfo::default(); proc_info_count as usize];

    loop {
        #[allow(unsafe_code)]
        let rc = unsafe {
            RmGetList(
                session_handle,
                &mut proc_info_needed,
                &mut proc_info_count,
                infos.as_mut_ptr(),
                &mut reboot_reasons,
            )
        };
        if rc == 0 {
            return infos[..proc_info_count as usize]
                .iter()
                .map(|info| info.process.dw_process_id)
                .collect();
        }
        if rc == ERROR_MORE_DATA {
            proc_info_count = proc_info_needed.max(1);
            infos.resize(proc_info_count as usize, RmProcessInfo::default());
            continue;
        }
        panic!("RmGetList failed for {win32_path} with Win32 error {rc}");
    }
}

// ---------------------------------------------------------------------------
// RAII guards for child processes and read-only external root JWK files
// ---------------------------------------------------------------------------

fn wait_with_timeout(
    child: &mut Child,
    timeout: Duration,
) -> Result<std::process::ExitStatus, String> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "timed out after {}ms waiting for child PID {} to exit",
                        timeout.as_millis(),
                        child.id()
                    ));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => {
                return Err(format!("try_wait failed for child PID {}: {e}", child.id()));
            }
        }
    }
}

struct ChildGuard {
    child: Option<Child>,
    pid: u32,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        let pid = child.id();
        Self {
            child: Some(child),
            pid,
        }
    }

    fn pid(&self) -> u32 {
        self.pid
    }

    /// Terminate the owned child daemon via real Win32 `TerminateProcess` and
    /// wait with a bounded deadline for actual OS exit, retaining ownership
    /// inside `ChildGuard` until exit is confirmed.
    fn terminate_and_wait(&mut self, exit_code: u32) -> std::process::ExitStatus {
        let child = self.child.as_mut().expect("child already terminated");
        let handle = child.as_raw_handle();
        #[allow(unsafe_code)]
        let accepted = unsafe { TerminateProcess(handle, exit_code) };
        assert_ne!(
            accepted,
            0,
            "Win32 TerminateProcess failed for PID {}: {}",
            self.pid,
            std::io::Error::last_os_error()
        );
        let status = wait_with_timeout(child, CHILD_WAIT_TIMEOUT).unwrap_or_else(|err| {
            panic!(
                "bounded wait failed after TerminateProcess for PID {}: {err}",
                self.pid
            )
        });
        // Release ownership only after OS exit is confirmed.
        self.child = None;
        assert_eq!(
            status.code(),
            Some(exit_code as i32),
            "child PID {} must exit with TerminateProcess code {exit_code:#x}, got {status:?}",
            self.pid
        );
        status
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(ref mut child) = self.child {
            let handle = child.as_raw_handle();
            #[allow(unsafe_code)]
            let accepted = unsafe { TerminateProcess(handle, TERMINATE_EXIT_CODE) };
            if accepted == 0 {
                eprintln!(
                    "ChildGuard::drop: TerminateProcess failed for PID {}: {}",
                    self.pid,
                    std::io::Error::last_os_error()
                );
            }
            match wait_with_timeout(child, CHILD_WAIT_TIMEOUT) {
                Ok(_) => {
                    self.child = None;
                }
                Err(err) => {
                    eprintln!(
                        "ChildGuard::drop: cleanup wait failed for PID {}: {err}",
                        self.pid
                    );
                }
            }
        }
    }
}

struct ReadOnlyFileGuard {
    path: PathBuf,
}

impl ReadOnlyFileGuard {
    fn create(path: PathBuf, content: &[u8]) -> Self {
        fs::write(&path, content).expect("write external root JWK file");
        let mut perms = fs::metadata(&path)
            .expect("metadata for root JWK file")
            .permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path, perms).expect("set read-only on external root JWK file");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for ReadOnlyFileGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::metadata(&self.path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
                let _ = fs::set_permissions(&self.path, perms);
            }
        }
        let _ = fs::remove_file(&self.path);
    }
}

// ---------------------------------------------------------------------------
// Native Windows Named Pipe HTTP/1.1 & SSE client helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RawHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl RawHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == target)
            .map(|(_, v)| v.as_str())
    }

    fn json<T: DeserializeOwned>(&self) -> T {
        from_slice_strict(&self.body).unwrap_or_else(|e| {
            panic!(
                "failed to decode strict JSON (status {}): {:?}\nbody: {}",
                self.status,
                e,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    fn failure(&self) -> Failure {
        self.json()
    }
}

async fn connect_pipe(endpoint: &Endpoint) -> NamedPipeClient {
    let pipe_name = endpoint.pipe_name();
    for _ in 0..80 {
        match ClientOptions::new()
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(pipe_name)
        {
            Ok(client) => return client,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            Err(e) => panic!("failed to open Windows Named Pipe {pipe_name}: {e}"),
        }
    }
    panic!("timed out waiting for busy Windows Named Pipe {pipe_name}");
}

async fn pipe_server_pid(endpoint: &Endpoint) -> u32 {
    let client = connect_pipe(endpoint).await;
    let mut pid: u32 = 0;
    #[allow(unsafe_code)]
    let ok = unsafe { GetNamedPipeServerProcessId(client.as_raw_handle(), &mut pid) };
    assert_ne!(
        ok,
        0,
        "GetNamedPipeServerProcessId failed for {}: {}",
        endpoint.pipe_name(),
        std::io::Error::last_os_error()
    );
    pid
}

async fn read_http_response(stream: &mut NamedPipeClient) -> RawHttpResponse {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut status_line))
        .await
        .expect("timed out reading HTTP status line")
        .expect("read HTTP status line");
    assert!(n > 0, "server closed Named Pipe without HTTP status line");

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric HTTP status code");

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .expect("read HTTP header line");
        if line == "\r\n" || line == "\n" || line.is_empty() {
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
                .expect("read chunk size");
            let size_hex = size_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(size_hex, 16).expect("valid hex chunk size");
            if chunk_len == 0 {
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await;
                break;
            }
            let mut buf = vec![0u8; chunk_len];
            reader.read_exact(&mut buf).await.expect("read chunk bytes");
            body.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await.expect("read chunk CRLF");
        }
    } else if let Some(len) = content_length {
        body.resize(len, 0);
        reader.read_exact(&mut body).await.expect("read exact body");
    } else if !(100..200).contains(&status) {
        reader
            .read_to_end(&mut body)
            .await
            .expect("read body to EOF");
    }

    RawHttpResponse {
        status,
        headers,
        body,
    }
}

async fn send_raw_http(endpoint: &Endpoint, raw_request: &[u8]) -> RawHttpResponse {
    let mut stream = connect_pipe(endpoint).await;
    stream
        .write_all(raw_request)
        .await
        .expect("write raw HTTP request");
    stream.flush().await.expect("flush raw HTTP request");
    read_http_response(&mut stream).await
}

async fn post_raw(
    endpoint: &Endpoint,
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
    send_raw_http(endpoint, &req).await
}

async fn post_control<Req: Serialize, Resp: DeserializeOwned>(
    endpoint: &Endpoint,
    path: &str,
    req: &Req,
) -> Resp {
    let body = to_string_canonical(req).expect("serialize request");
    let resp = post_raw(endpoint, path, "application/json", body.as_bytes()).await;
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

async fn write_raw_control_request<Req: Serialize>(
    endpoint: &Endpoint,
    path: &str,
    req: &Req,
) -> NamedPipeClient {
    let body = to_string_canonical(req).expect("canonicalize control request");
    let mut raw = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    raw.extend_from_slice(body.as_bytes());

    let mut stream = connect_pipe(endpoint).await;
    stream
        .write_all(&raw)
        .await
        .expect("write raw control request");
    stream.flush().await.expect("flush raw control request");
    stream
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SseEvent {
    id: Option<String>,
    event: String,
    data: String,
}

struct SseClient {
    reader: BufReader<NamedPipeClient>,
    chunked: bool,
    pending_buf: String,
}

impl SseClient {
    async fn connect(
        endpoint: &Endpoint,
        query: &str,
        last_event_id: Option<&str>,
    ) -> Result<Self, RawHttpResponse> {
        let mut stream = connect_pipe(endpoint).await;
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

    async fn next_event(&mut self, timeout: Duration) -> Option<SseEvent> {
        tokio::time::timeout(timeout, self.read_event_inner())
            .await
            .expect("timed out waiting for SSE event")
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
                let hex = size_line.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex, 16).ok()?;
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

fn parse_cursor_seq(cursor: &str) -> (&str, u64) {
    let (boot, seq) = cursor
        .split_once(':')
        .unwrap_or_else(|| panic!("invalid cursor format: {cursor}"));
    (
        boot,
        seq.parse::<u64>()
            .unwrap_or_else(|e| panic!("invalid cursor seq in {cursor}: {e}")),
    )
}

fn find_node_binary() -> PathBuf {
    let output = Command::new("where.exe")
        .arg("node")
        .output()
        .expect("invoke `where.exe node`");
    assert!(
        output.status.success(),
        "`node` binary must be available on PATH for Windows WIN-01 tests"
    );
    let stdout = String::from_utf8(output.stdout).expect("UTF-8 node path");
    let first = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .expect("non-empty node path from `where.exe node`");
    PathBuf::from(first)
}

async fn upload_and_commit_node_bundle(
    endpoint: &Endpoint,
    mount_path: &str,
    script_source: &str,
) -> Cid {
    let manifest_yaml = b"version: 0\ntitle: WIN-01 Test App\ndescription: Native Windows Hardening Bundle\nentry: index.mjs\ntype: type.yaml\n";
    let type_yaml = b"version: 0\ncontentType: application/json\n";

    let manifest_receipt: Receipt = post_raw(
        endpoint,
        "/v2/content/file",
        "application/octet-stream",
        manifest_yaml,
    )
    .await
    .json();
    let type_receipt: Receipt = post_raw(
        endpoint,
        "/v2/content/file",
        "application/octet-stream",
        type_yaml,
    )
    .await
    .json();
    let script_receipt: Receipt = post_raw(
        endpoint,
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

    let _commit_resp: ContentCommitResponse =
        post_control(endpoint, "/v2/content/commit", &commit_req).await;

    let inspect_resp: Inspection = post_control(
        endpoint,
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

// ---------------------------------------------------------------------------
// Deterministic two-tier trust keys (cold root + local + issuer + removable)
// ---------------------------------------------------------------------------

struct WinTrustKeys {
    root_sk: SigningKey,
    root_jwk: PublicJwk,
    root_kid: KeyId,
    local_jwk: PublicJwk,
    issuer_sk: SigningKey,
    issuer_jwk: PublicJwk,
    issuer_kid: KeyId,
    issuer_device_id: Id,
    removable_jwk: PublicJwk,
    removable_device_id: Id,
}

impl WinTrustKeys {
    fn generate(seed: u8) -> Self {
        let root_sk = SigningKey::from_bytes(&[0x11u8.wrapping_add(seed); 32]);
        let local_sk = SigningKey::from_bytes(&[0x22u8.wrapping_add(seed); 32]);
        let issuer_sk = SigningKey::from_bytes(&[0x33u8.wrapping_add(seed); 32]);
        let removable_sk = SigningKey::from_bytes(&[0x44u8.wrapping_add(seed); 32]);

        let root_jwk = signing_key_to_jwk(&root_sk);
        let local_jwk = signing_key_to_jwk(&local_sk);
        let issuer_jwk = signing_key_to_jwk(&issuer_sk);
        let removable_jwk = signing_key_to_jwk(&removable_sk);

        let root_kid = ipab_trust::jwk_thumbprint(&root_jwk).expect("root thumbprint");
        let issuer_kid = ipab_trust::jwk_thumbprint(&issuer_jwk).expect("issuer thumbprint");

        let issuer_device_id = Id::parse(&format!("11111111-1111-4111-8111-{seed:012x}"))
            .expect("valid issuer device id");
        let removable_device_id = Id::parse(&format!("22222222-2222-4222-8222-{seed:012x}"))
            .expect("valid removable device id");

        Self {
            root_sk,
            root_jwk,
            root_kid,
            local_jwk,
            issuer_sk,
            issuer_jwk,
            issuer_kid,
            issuer_device_id,
            removable_jwk,
            removable_device_id,
        }
    }

    fn write_external_root_jwk(&self, path: PathBuf) -> ReadOnlyFileGuard {
        let json = to_string_canonical(&self.root_jwk).expect("canonicalize root JWK");
        ReadOnlyFileGuard::create(path, json.as_bytes())
    }

    fn sign_roster(&self, generation: u64, epoch: u64, members: &[(&Id, &PublicJwk)]) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.root_kid.as_str(),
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
            "root": self.root_kid.as_str(),
            "generation": generation.to_string(),
            "epoch": epoch.to_string(),
            "members": members_json,
        });
        sign_compact_jws(&self.root_sk, &header, &payload)
    }

    fn sign_approve(
        &self,
        epoch: u64,
        app_cid: &Cid,
        device_id: Option<&Id>,
        counter: u64,
        barrier: &str,
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.issuer_kid.as_str(),
            "typ": "ipab-decision-v1+jws"
        });
        let payload = serde_json::json!({
            "root": self.root_kid.as_str(),
            "epoch": epoch.to_string(),
            "appCid": app_cid.as_str(),
            "deviceId": device_id.map(|d| d.as_str()),
            "action": "approve",
            "counter": counter.to_string(),
            "barrier": barrier,
        });
        sign_compact_jws(&self.issuer_sk, &header, &payload)
    }

    fn sign_revoke(
        &self,
        epoch: u64,
        app_cid: &Cid,
        device_id: Option<&Id>,
        counter: u64,
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.issuer_kid.as_str(),
            "typ": "ipab-decision-v1+jws"
        });
        let payload = serde_json::json!({
            "root": self.root_kid.as_str(),
            "epoch": epoch.to_string(),
            "appCid": app_cid.as_str(),
            "deviceId": device_id.map(|d| d.as_str()),
            "action": "revoke",
            "counter": counter.to_string(),
        });
        sign_compact_jws(&self.issuer_sk, &header, &payload)
    }
}

fn signing_key_to_jwk(sk: &SigningKey) -> PublicJwk {
    let vk = sk.verifying_key();
    PublicJwk {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: Bytes::new(vk.to_bytes().to_vec()),
    }
}

fn sign_compact_jws(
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

// ---------------------------------------------------------------------------
// Control workbench (对照工作台) for cross-instance isolation evidence
// ---------------------------------------------------------------------------

struct ControlWorkbench {
    running: RunningKernel,
    _root_guard: ReadOnlyFileGuard,
    app_cid: Cid,
    local_device: Id,
    expected_authority: Authority,
    expected_records: Vec<Signed>,
    expected_revision: u64,
    expected_verdict: Verdict,
}

impl ControlWorkbench {
    async fn start(base_dir: &Path, seed: u8) -> Self {
        let keys = WinTrustKeys::generate(seed);
        let root_guard = keys.write_external_root_jwk(base_dir.join("control-root-jwk.json"));
        let mut cfg = KernelConfig::new(base_dir.join("control-wb"));
        cfg.trust_root_path = Some(root_guard.path().to_path_buf());
        cfg.init_trust_if_missing = true;
        cfg.node_path = Some(find_node_binary());
        let running = KernelDaemon::start(cfg)
            .await
            .expect("start control workbench");

        let local_device = running.device_id().clone();
        let app_cid = upload_and_commit_node_bundle(
            running.endpoint(),
            "/apps/control-workbench",
            NODE_APP_SCRIPT,
        )
        .await;

        let roster = keys.sign_roster(
            1,
            1,
            &[
                (&local_device, &keys.local_jwk),
                (&keys.issuer_device_id, &keys.issuer_jwk),
            ],
        );
        let expected_authority: Authority = post_control(
            running.endpoint(),
            "/v2/trust/install",
            &TrustInstallRequest { roster },
        )
        .await;
        let approve = keys.sign_approve(1, &app_cid, None, 1, ipab_trust::EMPTY_BARRIER_B64);
        let resp: TrustApplyResponse = post_control(
            running.endpoint(),
            "/v2/trust/apply",
            &TrustApplyRequest { decision: approve },
        )
        .await;
        assert!(resp.changed);

        let (_, expected_revision, expected_records) =
            list_all_trust_records(running.endpoint(), &app_cid, None).await;
        let expected_verdict: Verdict = post_control(
            running.endpoint(),
            "/v2/trust/evaluate",
            &TrustEvaluateRequest {
                app_cid: app_cid.clone(),
                device_id: local_device.clone(),
            },
        )
        .await;
        assert!(expected_verdict.trusted);

        Self {
            running,
            _root_guard: root_guard,
            app_cid,
            local_device,
            expected_authority,
            expected_records,
            expected_revision,
            expected_verdict,
        }
    }

    async fn assert_unchanged(&self) {
        let authority: Authority =
            post_control(self.running.endpoint(), "/v2/trust/inspect", &Empty {}).await;
        assert_eq!(
            authority, self.expected_authority,
            "control workbench authority must remain unchanged"
        );
        let (epoch, revision, records) =
            list_all_trust_records(self.running.endpoint(), &self.app_cid, None).await;
        assert_eq!(epoch, 1);
        assert_eq!(
            revision, self.expected_revision,
            "control workbench revision must remain unchanged"
        );
        assert_eq!(
            records, self.expected_records,
            "control workbench decision records must remain unchanged"
        );
        let verdict: Verdict = post_control(
            self.running.endpoint(),
            "/v2/trust/evaluate",
            &TrustEvaluateRequest {
                app_cid: self.app_cid.clone(),
                device_id: self.local_device.clone(),
            },
        )
        .await;
        assert_eq!(
            verdict, self.expected_verdict,
            "control workbench verdict must remain unchanged"
        );
    }

    async fn shutdown(self) {
        self.running
            .shutdown()
            .await
            .expect("shutdown control workbench");
    }
}

// ---------------------------------------------------------------------------
// Full paginated trust.list, physical isolation, and BR-2 lock helpers
// ---------------------------------------------------------------------------

async fn list_all_trust_records(
    endpoint: &Endpoint,
    app_cid: &Cid,
    device_id: Option<&Id>,
) -> (u64, u64, Vec<Signed>) {
    let mut all_records = Vec::new();
    let mut after: Option<KeyId> = None;
    let mut observed_epoch: Option<u64> = None;
    let mut observed_revision: Option<u64> = None;

    for _ in 0..32 {
        let req = TrustListRequest {
            app_cid: app_cid.clone(),
            device_id: device_id.cloned(),
            after: after.clone(),
            limit: UInt::new(1),
        };
        let page: Evidence = post_control(endpoint, "/v2/trust/list", &req).await;
        page.validate_for(&req)
            .expect("trust.list page must satisfy ABI structural invariants");

        if let Some(ep) = observed_epoch {
            assert_eq!(
                page.epoch.get(),
                ep,
                "epoch changed across trust.list pages"
            );
        } else {
            observed_epoch = Some(page.epoch.get());
        }
        if let Some(rev) = observed_revision {
            assert_eq!(
                page.revision.get(),
                rev,
                "revision changed across trust.list pages"
            );
        } else {
            observed_revision = Some(page.revision.get());
        }

        all_records.extend(page.records);
        match page.next {
            Some(next_cursor) => after = Some(next_cursor),
            None => break,
        }
    }

    // Cross-check full pagination against a single-page limit=16 query.
    let single_req = TrustListRequest {
        app_cid: app_cid.clone(),
        device_id: device_id.cloned(),
        after: None,
        limit: UInt::new(16),
    };
    let single: Evidence = post_control(endpoint, "/v2/trust/list", &single_req).await;
    single
        .validate_for(&single_req)
        .expect("single-page trust.list must be valid");
    assert_eq!(single.records, all_records);
    assert_eq!(single.epoch.get(), observed_epoch.unwrap());
    assert_eq!(single.revision.get(), observed_revision.unwrap());

    (
        observed_epoch.unwrap(),
        observed_revision.unwrap(),
        all_records,
    )
}

fn assert_no_reparse_point(path: &Path) {
    let meta = fs::symlink_metadata(path)
        .unwrap_or_else(|e| panic!("symlink_metadata failed for {}: {e}", path.display()));
    assert_eq!(
        meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT,
        0,
        "path {} must not be a Windows reparse point / symlink / junction",
        path.display()
    );
}

fn final_physical_path(path: &Path) -> PathBuf {
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    #[allow(unsafe_code)]
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        handle,
        INVALID_HANDLE_VALUE,
        "CreateFileW failed for {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );

    let mut buf = vec![0u16; 512];
    #[allow(unsafe_code)]
    let len = unsafe {
        let needed = GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED | VOLUME_NAME_GUID,
        );
        if needed as usize >= buf.len() {
            buf.resize(needed as usize + 1, 0);
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED | VOLUME_NAME_GUID,
            )
        } else {
            needed
        }
    };
    #[allow(unsafe_code)]
    unsafe {
        CloseHandle(handle);
    }
    assert!(
        len > 0,
        "GetFinalPathNameByHandleW failed for {}: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
    let resolved = String::from_utf16(&buf[..len as usize]).expect("UTF-16 physical path");
    PathBuf::from(resolved)
}

fn assert_physical_trust_isolation(canonical_state_dir: &Path, root_jwk_path: &Path) {
    let trust_dir = canonical_state_dir.join("trust");
    let trust_db = trust_dir.join("trust.sqlite3");
    let content_dir = canonical_state_dir.join("content");
    let marker = canonical_state_dir.join("trust.initialized");

    assert!(trust_dir.is_dir(), "isolated trust directory must exist");
    assert!(
        trust_db.is_file(),
        "isolated trust.sqlite3 database file must exist"
    );
    assert!(content_dir.is_dir(), "content directory must exist");
    assert!(marker.is_file(), "trust.initialized marker must exist");
    assert!(root_jwk_path.is_file(), "external root JWK file must exist");

    // Exclude Windows reparse-point / junction / symlink aliasing.
    assert_no_reparse_point(canonical_state_dir);
    assert_no_reparse_point(&trust_dir);
    assert_no_reparse_point(&trust_db);
    assert_no_reparse_point(&content_dir);
    assert_no_reparse_point(&marker);
    assert_no_reparse_point(root_jwk_path);

    // Verify normalized physical volume paths confirm trust.sqlite3 & root JWK are outside content.
    let final_trust_dir = final_physical_path(&trust_dir);
    let final_trust_db = final_physical_path(&trust_db);
    let final_content_dir = final_physical_path(&content_dir);
    let final_root_jwk = final_physical_path(root_jwk_path);

    assert!(
        final_trust_db.starts_with(&final_trust_dir),
        "trust.sqlite3 must physically reside inside trust directory"
    );
    assert!(
        !final_trust_dir.starts_with(&final_content_dir),
        "trust directory must physically reside outside content store"
    );
    assert!(
        !final_trust_db.starts_with(&final_content_dir),
        "trust.sqlite3 must physically reside outside content store"
    );
    assert!(
        !final_root_jwk.starts_with(&final_content_dir),
        "external root JWK file must physically reside outside content store"
    );
}

/// BR-2: Independent exclusive `kernel.lock` ownership (including Restart Manager
/// holder PID verification) & mutual exclusion proof, decoupled from Named Pipe occupation.
async fn assert_independent_kernel_lock_exclusivity(
    canonical_state_dir: &Path,
    state_dir: &Path,
    root_jwk_path: &Path,
    expected_pid: u32,
    endpoint: &Endpoint,
) {
    let lock_path = canonical_state_dir.join("kernel.lock");
    assert!(lock_path.is_file(), "kernel.lock must exist on disk");

    // 1. Independent Windows Restart Manager probe: prove the exact OS PID holding kernel.lock.
    let holder_pids = query_file_holder_pids_via_restart_manager(&lock_path);
    assert_eq!(
        holder_pids,
        vec![expected_pid],
        "Restart Manager must identify B1 PID {expected_pid} as the sole holder of kernel.lock, got: {holder_pids:?}"
    );

    // 2. Raw OS sharing probe on kernel.lock (zero interaction with Named Pipe).
    let raw_open = OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(0)
        .open(&lock_path);
    let raw_err = raw_open.expect_err("exclusive open on held kernel.lock must fail");
    assert_eq!(
        raw_err.raw_os_error(),
        Some(ERROR_SHARING_VIOLATION as i32),
        "kernel.lock contention must fail specifically with ERROR_SHARING_VIOLATION (32), got: {raw_err:?}"
    );

    // 3. Direct StateDirLock::acquire probe (also zero interaction with Named Pipe).
    let lock_err = StateDirLock::acquire(canonical_state_dir)
        .expect_err("StateDirLock::acquire must reject while daemon holds kernel.lock");
    assert!(
        matches!(lock_err, KernelError::AlreadyLocked(_)),
        "expected KernelError::AlreadyLocked, got: {lock_err:?}"
    );

    // 4. Confirm Named Pipe is owned by expected_pid and healthy.
    assert_eq!(
        pipe_server_pid(endpoint).await,
        expected_pid,
        "Named Pipe must be served by the active daemon PID"
    );
    let _ping: Empty = post_control(endpoint, "/v2/kernel/ping", &Empty {}).await;

    // 5. Confirm a second writer on the exact same state_dir is rejected with AlreadyLocked
    //    and cannot hijack the Named Pipe listener.
    let mut dup_cfg = KernelConfig::new(state_dir);
    dup_cfg.trust_root_path = Some(root_jwk_path.to_path_buf());
    dup_cfg.init_trust_if_missing = false;
    let dup_err = match KernelDaemon::start(dup_cfg).await {
        Ok(_) => panic!("second daemon on locked state_dir must be rejected"),
        Err(err) => err,
    };
    assert!(
        matches!(dup_err, KernelError::AlreadyLocked(_)),
        "second daemon must fail specifically with AlreadyLocked, got: {dup_err:?}"
    );
    assert_eq!(
        pipe_server_pid(endpoint).await,
        expected_pid,
        "rejected second writer must not hijack Named Pipe"
    );
    let _ping2: Empty = post_control(endpoint, "/v2/kernel/ping", &Empty {}).await;
}

async fn stop_and_await_session_exit(endpoint: &Endpoint, session_id: &Id) {
    let _stopped: Snapshot = post_control(
        endpoint,
        "/v2/session/stop",
        &SessionIdRequest {
            session_id: session_id.clone(),
        },
    )
    .await;

    // Default `SessionConfig::stop_grace` is 5s; allow 8s (160 × 50ms) so fast
    // `CREATE_NO_WINDOW` child spawns on high-resolution Windows timers do not
    // time out before the 5s grace deadline fires.
    for _ in 0..160 {
        let snap: Snapshot = post_control(
            endpoint,
            "/v2/session/inspect",
            &SessionIdRequest {
                session_id: session_id.clone(),
            },
        )
        .await;
        if matches!(snap.process.state, State::Exited { .. }) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "timed out waiting for session {} to exit",
        session_id.as_str()
    );
}

// ---------------------------------------------------------------------------
// Quiescent S0 pre-state & complete state oracles (S0, S1-AP, S1-IN)
// ---------------------------------------------------------------------------

struct QuiescentS0 {
    app_cid: Cid,
    other_app_cid: Cid,
    local_device: Id,
    s0_authority: Authority,
    s0_target_records: Vec<Signed>,
    s0_other_records: Vec<Signed>,
    s0_target_verdict: Verdict,
    s0_other_verdict: Verdict,
    revision: u64,
    old_boot_id: String,
    checkpoint_id: String,
    checkpoint_seq: u64,
    sse: SseClient,
}

impl QuiescentS0 {
    async fn assert_unpublished(&self, endpoint: &Endpoint) {
        let mut probe = SseClient::connect(endpoint, "topics=*&sessions=*&roots=*", None)
            .await
            .expect("SSE probe while paused");
        let ckpt = probe
            .next_event(Duration::from_secs(3))
            .await
            .expect("paused checkpoint");
        assert_eq!(ckpt.event, "events.checkpoint");
        assert_eq!(
            ckpt.id.as_ref(),
            Some(&self.checkpoint_id),
            "ring head must remain at C0 while paused before publish"
        );
    }

    async fn assert_unchanged_until_eof(&mut self) {
        while let Some(ev) = self.sse.next_event(Duration::from_secs(5)).await {
            assert_eq!(
                ev.event, "events.checkpoint",
                "unexpected non-checkpoint SSE frame before EOF: {ev:?}"
            );
            assert_eq!(
                ev.id.as_ref(),
                Some(&self.checkpoint_id),
                "cursor must not advance before EOF"
            );
        }
    }
}

async fn setup_quiescent_s0(
    endpoint: &Endpoint,
    boot_id: &str,
    keys: &WinTrustKeys,
    canonical_dir: &Path,
    root_jwk_path: &Path,
) -> QuiescentS0 {
    let info: ipab_protocol::v2::KernelInfo =
        post_control(endpoint, "/v2/kernel/inspect", &Empty {}).await;
    let local_device = info.device_id;

    let app_cid =
        upload_and_commit_node_bundle(endpoint, "/apps/win01-target", NODE_APP_SCRIPT).await;
    let other_app_cid =
        upload_and_commit_node_bundle(endpoint, "/apps/win01-other", NODE_OTHER_APP_SCRIPT).await;
    assert_ne!(
        app_cid, other_app_cid,
        "target and control bundles must have distinct content-addressed CIDs"
    );

    // S0 roster: generation=epoch=1 with [local_device, issuer_device, removable_device].
    let s0_roster = keys.sign_roster(
        1,
        1,
        &[
            (&local_device, &keys.local_jwk),
            (&keys.issuer_device_id, &keys.issuer_jwk),
            (&keys.removable_device_id, &keys.removable_jwk),
        ],
    );
    let s0_authority: Authority = post_control(
        endpoint,
        "/v2/trust/install",
        &TrustInstallRequest {
            roster: s0_roster.clone(),
        },
    )
    .await;
    assert_eq!(s0_authority.generation.get(), 1);
    assert_eq!(s0_authority.epoch.get(), 1);
    assert_eq!(s0_authority.roster.as_ref(), Some(&s0_roster));

    // Approve target app and control app in epoch 1 (signed by issuer hot key).
    let approve_target = keys.sign_approve(1, &app_cid, None, 1, ipab_trust::EMPTY_BARRIER_B64);
    let resp1: TrustApplyResponse = post_control(
        endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve_target.clone(),
        },
    )
    .await;
    assert!(resp1.changed);

    let approve_other =
        keys.sign_approve(1, &other_app_cid, None, 1, ipab_trust::EMPTY_BARRIER_B64);
    let resp2: TrustApplyResponse = post_control(
        endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: approve_other.clone(),
        },
    )
    .await;
    assert!(resp2.changed);

    let (ep_t, rev_t, s0_target_records) = list_all_trust_records(endpoint, &app_cid, None).await;
    let (ep_o, rev_o, s0_other_records) =
        list_all_trust_records(endpoint, &other_app_cid, None).await;
    assert_eq!(ep_t, 1);
    assert_eq!(ep_o, 1);
    assert_eq!(rev_t, 3, "expected S0 revision R=3 (install + 2 approves)");
    assert_eq!(rev_o, 3);
    assert_eq!(s0_target_records, vec![approve_target]);
    assert_eq!(s0_other_records, vec![approve_other]);

    let s0_target_verdict: Verdict = post_control(
        endpoint,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: local_device.clone(),
        },
    )
    .await;
    assert!(s0_target_verdict.trusted);
    assert_eq!(s0_target_verdict.epoch.get(), 1);
    assert_eq!(
        s0_target_verdict.barrier.to_base64url(),
        ipab_trust::EMPTY_BARRIER_B64
    );

    let s0_other_verdict: Verdict = post_control(
        endpoint,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: other_app_cid.clone(),
            device_id: local_device.clone(),
        },
    )
    .await;
    assert!(s0_other_verdict.trusted);

    // Confirm real Node app launch succeeds in S0, then cleanly stop & await exit.
    let started: Snapshot = post_control(
        endpoint,
        "/v2/session/start",
        &SessionStartRequest {
            app_cid: app_cid.clone(),
            argv: vec![],
        },
    )
    .await;
    assert_eq!(started.process.app_cid, app_cid);
    stop_and_await_session_exit(endpoint, &started.process.session_id).await;

    assert_physical_trust_isolation(canonical_dir, root_jwk_path);

    // All pre-state activity is now quiescent; capture SSE checkpoint C0 on boot B0.
    let mut sse = SseClient::connect(endpoint, "topics=*&sessions=*&roots=*", None)
        .await
        .expect("S0 SSE 200");
    let ckpt = sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("S0 initial SSE checkpoint");
    assert_eq!(ckpt.event, "events.checkpoint");
    let checkpoint_id = ckpt.id.expect("C0 cursor id");
    let (ckpt_boot, checkpoint_seq) = parse_cursor_seq(&checkpoint_id);
    assert_eq!(ckpt_boot, boot_id);

    QuiescentS0 {
        app_cid,
        other_app_cid,
        local_device,
        s0_authority,
        s0_target_records,
        s0_other_records,
        s0_target_verdict,
        s0_other_verdict,
        revision: rev_t,
        old_boot_id: boot_id.to_string(),
        checkpoint_id,
        checkpoint_seq,
        sse,
    }
}

/// Independently compute ABI §7.3 causal revocation barrier `B(G, []) = SHA-256(UTF8(JCS([G, []])))`
/// for a single global revocation `(issuer_kid, counter)`.
fn compute_expected_global_barrier(issuer_kid: &KeyId, counter: u64) -> Bytes {
    let jcs = to_string_canonical(&serde_json::json!([
        [[issuer_kid.as_str(), counter.to_string()]],
        []
    ]))
    .expect("canonicalize JCS([G, []])");
    let digest = Sha256::digest(jcs.as_bytes());
    Bytes::new(digest.to_vec())
}

enum ExpectedOracle {
    S0,
    S1Ap {
        revoke_jws: Signed,
        expected_barrier: Bytes,
    },
    S1In {
        new_roster_jws: Signed,
    },
}

async fn assert_trust_state_matches_oracle(
    endpoint: &Endpoint,
    pre: &QuiescentS0,
    oracle: &ExpectedOracle,
) {
    let authority: Authority = post_control(endpoint, "/v2/trust/inspect", &Empty {}).await;
    let (ep_t, rev_t, target_records) = list_all_trust_records(endpoint, &pre.app_cid, None).await;
    let (ep_o, rev_o, other_records) =
        list_all_trust_records(endpoint, &pre.other_app_cid, None).await;
    let target_verdict: Verdict = post_control(
        endpoint,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;
    let other_verdict: Verdict = post_control(
        endpoint,
        "/v2/trust/evaluate",
        &TrustEvaluateRequest {
            app_cid: pre.other_app_cid.clone(),
            device_id: pre.local_device.clone(),
        },
    )
    .await;

    match oracle {
        ExpectedOracle::S0 => {
            assert_eq!(authority, pre.s0_authority, "S0 authority must be intact");
            assert_eq!(ep_t, 1);
            assert_eq!(ep_o, 1);
            assert_eq!(rev_t, pre.revision, "S0 revision must remain R");
            assert_eq!(rev_o, pre.revision);
            assert_eq!(target_records, pre.s0_target_records);
            assert_eq!(other_records, pre.s0_other_records);
            assert_eq!(target_verdict, pre.s0_target_verdict);
            assert_eq!(other_verdict, pre.s0_other_verdict);
        }
        ExpectedOracle::S1Ap {
            revoke_jws,
            expected_barrier,
        } => {
            assert_eq!(
                authority, pre.s0_authority,
                "S1-AP must not modify the installed roster"
            );
            assert_eq!(ep_t, 1);
            assert_eq!(ep_o, 1);
            assert_eq!(rev_t, pre.revision + 1, "S1-AP revision must be R+1");
            assert_eq!(rev_o, pre.revision + 1);
            assert_eq!(
                target_records.len(),
                2,
                "S1-AP must retain original approval alongside new revocation"
            );
            assert_eq!(
                &target_records[0], revoke_jws,
                "S1-AP revoke record must precede approve for same issuer"
            );
            assert_eq!(
                &target_records[1], &pre.s0_target_records[0],
                "S1-AP must preserve exact original approval JWS"
            );
            assert_eq!(
                other_records, pre.s0_other_records,
                "S1-AP must not alter unrelated app scope"
            );
            assert!(!target_verdict.trusted, "S1-AP target must be untrusted");
            assert_eq!(target_verdict.epoch.get(), 1);
            assert_eq!(
                target_verdict.barrier, *expected_barrier,
                "S1-AP revocation barrier must match exact ABI §7.3 SHA-256(UTF8(JCS([G, []])))"
            );
            assert_eq!(
                target_verdict.barrier.to_base64url(),
                expected_barrier.to_base64url()
            );
            assert_eq!(
                other_verdict, pre.s0_other_verdict,
                "S1-AP must keep unrelated approved app trusted"
            );
        }
        ExpectedOracle::S1In { new_roster_jws } => {
            assert_eq!(authority.generation.get(), 2, "S1-IN generation must be 2");
            assert_eq!(authority.epoch.get(), 2, "S1-IN epoch must be 2");
            assert_eq!(
                authority.roster.as_ref(),
                Some(new_roster_jws),
                "S1-IN must persist exact shrunken roster JWS"
            );
            let parsed_roster =
                ipab_protocol::parse_roster_jws(new_roster_jws).expect("parse new roster");
            assert_eq!(
                parsed_roster.payload.members.len(),
                2,
                "S1-IN shrunken roster must contain exactly 2 retained members"
            );
            assert_eq!(ep_t, 2);
            assert_eq!(ep_o, 2);
            assert_eq!(rev_t, pre.revision + 1, "S1-IN revision must be R+1");
            assert_eq!(rev_o, pre.revision + 1);
            assert!(
                target_records.is_empty(),
                "S1-IN epoch 2 namespace must not resurrect epoch 1 target decisions"
            );
            assert!(
                other_records.is_empty(),
                "S1-IN epoch 2 namespace must not resurrect epoch 1 other decisions"
            );
            assert!(!target_verdict.trusted, "S1-IN target must be untrusted");
            assert_eq!(target_verdict.epoch.get(), 2);
            assert_eq!(
                target_verdict.barrier.to_base64url(),
                ipab_trust::EMPTY_BARRIER_B64,
                "S1-IN epoch 2 must start with empty barrier"
            );
            assert!(!other_verdict.trusted, "S1-IN other app must be untrusted");
            assert_eq!(other_verdict.epoch.get(), 2);
        }
    }
}

async fn assert_launch_matches_oracle(
    endpoint: &Endpoint,
    pre: &QuiescentS0,
    oracle: &ExpectedOracle,
) {
    match oracle {
        ExpectedOracle::S0 => {
            let started: Snapshot = post_control(
                endpoint,
                "/v2/session/start",
                &SessionStartRequest {
                    app_cid: pre.app_cid.clone(),
                    argv: vec![],
                },
            )
            .await;
            assert_eq!(started.process.app_cid, pre.app_cid);
            stop_and_await_session_exit(endpoint, &started.process.session_id).await;
        }
        ExpectedOracle::S1Ap { .. } | ExpectedOracle::S1In { .. } => {
            let start_body = to_string_canonical(&SessionStartRequest {
                app_cid: pre.app_cid.clone(),
                argv: vec![],
            })
            .unwrap();
            let resp = post_raw(
                endpoint,
                "/v2/session/start",
                "application/json",
                start_body.as_bytes(),
            )
            .await;
            assert_eq!(
                resp.status, 403,
                "untrusted app launch must fail with 403 trust.untrusted"
            );
            assert_eq!(resp.failure().error.code, ErrorCode::TrustUntrusted);

            let sessions: SessionListResponse =
                post_control(endpoint, "/v2/session/list", &Empty {}).await;
            assert!(
                sessions.processes.iter().all(|s| s.app_cid != pre.app_cid),
                "rejected launch must not create any managed session for target app"
            );
        }
    }
}

/// Execute all §5 common recovery assertions + Astra BR-1 & BR-2 + second clean restart.
#[allow(clippy::too_many_arguments)]
async fn verify_recovery_and_second_restart(
    state_dir: &Path,
    canonical_dir: &Path,
    root_jwk_path: &Path,
    old_endpoint: &Endpoint,
    old_pid: u32,
    pre: &QuiescentS0,
    oracle: &ExpectedOracle,
    control_wb: &ControlWorkbench,
) {
    // §5.2 Immediate first restart on the exact same state_dir without deleting kernel.lock.
    let mut cfg1 = KernelConfig::new(state_dir);
    cfg1.trust_root_path = Some(root_jwk_path.to_path_buf());
    cfg1.init_trust_if_missing = false;
    cfg1.node_path = Some(find_node_binary());
    cfg1.checkpoint_interval = Duration::from_millis(300);

    let b1 = KernelDaemon::start(cfg1)
        .await
        .expect("immediate restart on crashed state_dir must succeed");
    let b1_boot = b1.boot_id().to_string();
    let b1_pid = std::process::id();
    assert_ne!(b1_pid, old_pid, "restarted daemon must have a new PID");
    assert_ne!(
        b1_boot, pre.old_boot_id,
        "restarted daemon must have a fresh boot ID B1 != B0"
    );
    assert_eq!(
        b1.endpoint(),
        old_endpoint,
        "restarted daemon must bind the exact same deterministic Named Pipe endpoint"
    );

    // BR-2: Independent exclusive kernel.lock ownership & contention proof.
    assert_independent_kernel_lock_exclusivity(
        canonical_dir,
        state_dir,
        root_jwk_path,
        b1_pid,
        b1.endpoint(),
    )
    .await;

    // §5.4 + BR-1: Verify boot independence & paired cursor control BEFORE any business ops (seq=0).
    let mut fresh_sse = SseClient::connect(b1.endpoint(), "topics=*&sessions=*&roots=*", None)
        .await
        .expect("fresh B1 SSE 200");
    let fresh_ckpt = fresh_sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("B1 initial checkpoint");
    assert_eq!(fresh_ckpt.event, "events.checkpoint");
    let fresh_id = fresh_ckpt.id.expect("B1 initial cursor id");
    let (fresh_boot, fresh_seq) = parse_cursor_seq(&fresh_id);
    assert_eq!(fresh_boot, b1_boot);
    assert_eq!(
        fresh_seq, 0,
        "new boot B1 must start at business seq 0 with no cross-boot replay"
    );

    // Original C0 from B0 must be rejected with 409 events.invalidCursor before stream opens.
    let c0_err = SseClient::connect(
        b1.endpoint(),
        "topics=*&sessions=*&roots=*",
        Some(&pre.checkpoint_id),
    )
    .await
    .err()
    .expect("old boot cursor C0 must be rejected");
    assert_eq!(c0_err.status, 409);
    assert_eq!(c0_err.failure().error.code, ErrorCode::EventsInvalidCursor);

    // BR-1 paired control at seq=0: B0:0 -> 409 events.invalidCursor, B1:0 -> 200 OK.
    let b0_zero = format!("{}:0", pre.old_boot_id);
    let b1_zero = format!("{b1_boot}:0");
    let b0_zero_err =
        SseClient::connect(b1.endpoint(), "topics=*&sessions=*&roots=*", Some(&b0_zero))
            .await
            .err()
            .expect("paired control B0:0 must be rejected");
    assert_eq!(b0_zero_err.status, 409);
    assert_eq!(
        b0_zero_err.failure().error.code,
        ErrorCode::EventsInvalidCursor
    );

    let mut b1_zero_sse =
        SseClient::connect(b1.endpoint(), "topics=*&sessions=*&roots=*", Some(&b1_zero))
            .await
            .expect("paired control B1:0 must open SSE cleanly");
    let b1_zero_ckpt = b1_zero_sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("B1:0 checkpoint");
    assert_eq!(b1_zero_ckpt.event, "events.checkpoint");
    assert_eq!(b1_zero_ckpt.id.as_deref(), Some(b1_zero.as_str()));

    // §5.3 & §5.5: Reconcile full trust state first (no resend), verify physical isolation
    // and control workbench integrity, and verify read queries emit zero trust.changed.
    assert_physical_trust_isolation(canonical_dir, root_jwk_path);
    assert_trust_state_matches_oracle(b1.endpoint(), pre, oracle).await;
    control_wb.assert_unchanged().await;

    drop(fresh_sse);
    drop(b1_zero_sse);

    // Open a brand-new cursorless SSE subscription AFTER all BR-1 controls and read-only
    // trust queries to prove the live ring head watermark is still strictly B1:0.
    let mut post_query_sse = SseClient::connect(b1.endpoint(), "topics=*&sessions=*&roots=*", None)
        .await
        .expect("fresh post-query SSE 200");
    let post_query_ckpt = post_query_sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("initial checkpoint on fresh post-query SSE subscription");
    assert_eq!(
        post_query_ckpt.event, "events.checkpoint",
        "trust read queries on B1 must not emit fictitious trust.changed"
    );
    assert_eq!(
        post_query_ckpt.id.as_deref(),
        Some(b1_zero.as_str()),
        "live B1 ring head watermark must remain B1:0 after read-only trust reconciliation"
    );
    drop(post_query_sse);

    // §2.3: Real session.start verification.
    assert_launch_matches_oracle(b1.endpoint(), pre, oracle).await;

    // Clean shutdown of B1 and verify kernel.lock is immediately released.
    b1.shutdown().await.expect("shutdown B1");
    let probe_lock = StateDirLock::acquire(canonical_dir)
        .expect("kernel.lock must be immediately acquirable after B1 shutdown");
    drop(probe_lock);

    // §5.5: Second normal restart (B2) to rule out in-memory-only correctness.
    let mut cfg2 = KernelConfig::new(state_dir);
    cfg2.trust_root_path = Some(root_jwk_path.to_path_buf());
    cfg2.init_trust_if_missing = false;
    cfg2.node_path = Some(find_node_binary());
    let b2 = KernelDaemon::start(cfg2)
        .await
        .expect("second clean restart B2 must succeed");
    assert_ne!(b2.boot_id(), b1_boot);
    assert_ne!(b2.boot_id(), pre.old_boot_id);
    assert_eq!(b2.endpoint(), old_endpoint);

    assert_trust_state_matches_oracle(b2.endpoint(), pre, oracle).await;
    control_wb.assert_unchanged().await;

    b2.shutdown().await.expect("shutdown B2");
}

// ---------------------------------------------------------------------------
// Child daemon spawning & marker synchronization
// ---------------------------------------------------------------------------

struct SpawnedFaultChild {
    guard: ChildGuard,
    stdin: ChildStdin,
    stdout: StdBufReader<ChildStdout>,
}

fn spawn_fault_child(
    state_dir: &Path,
    root_jwk_path: &Path,
    op: &str,
    fault_point: &str,
    arm_on_call: usize,
    wait_for_resume: bool,
) -> SpawnedFaultChild {
    let exe = std::env::current_exe().expect("current test executable");
    let mut child = Command::new(exe)
        .args([
            "--ignored",
            "--exact",
            "win_01_child_daemon_runner",
            "--nocapture",
        ])
        .env("IPAB_WIN01_STATE_DIR", state_dir)
        .env("IPAB_WIN01_ROOT_JWK_PATH", root_jwk_path)
        .env("IPAB_WIN01_OP", op)
        .env("IPAB_WIN01_FAULT_POINT", fault_point)
        .env("IPAB_WIN01_ARM_ON_CALL", arm_on_call.to_string())
        .env(
            "IPAB_WIN01_WAIT_FOR_RESUME",
            if wait_for_resume { "1" } else { "0" },
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn Windows child daemon runner");

    let stdin = child.stdin.take().expect("child stdin pipe");
    let stdout = child.stdout.take().expect("child stdout pipe");
    SpawnedFaultChild {
        guard: ChildGuard::new(child),
        stdin,
        stdout: StdBufReader::new(stdout),
    }
}

async fn read_child_marker(
    reader: StdBufReader<ChildStdout>,
    prefix: &'static str,
) -> (StdBufReader<ChildStdout>, String) {
    tokio::time::timeout(
        Duration::from_secs(15),
        tokio::task::spawn_blocking(move || {
            let mut reader = reader;
            let mut line = String::new();
            loop {
                line.clear();
                let n = reader.read_line(&mut line).expect("read child stdout line");
                assert!(
                    n > 0,
                    "child daemon exited before emitting marker `{prefix}`"
                );
                let trimmed = line.trim();
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    return (reader, rest.trim().to_string());
                }
            }
        }),
    )
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for child marker `{prefix}`"))
    .expect("join child stdout reader")
}

async fn assert_f1_live_single_publish(
    pre: &mut QuiescentS0,
    expected_revision: u64,
    expected_epoch: u64,
    expected_generation: u64,
) {
    let mut observed = Vec::new();
    let mut post_event_checkpoint = None;

    for _ in 0..20 {
        let ev = pre
            .sse
            .next_event(Duration::from_secs(5))
            .await
            .expect("live B0 SSE stream must remain healthy");
        match ev.event.as_str() {
            "trust.changed" => {
                let id = ev.id.clone().expect("trust.changed cursor id");
                let (boot, seq) = parse_cursor_seq(&id);
                assert_eq!(boot, pre.old_boot_id);
                let payload: TrustChangedEvent =
                    serde_json::from_str(&ev.data).expect("decode trust.changed");
                observed.push((seq, payload));
            }
            "events.checkpoint" => {
                let id = ev.id.clone().expect("checkpoint cursor id");
                let (boot, seq) = parse_cursor_seq(&id);
                assert_eq!(boot, pre.old_boot_id);
                if observed.is_empty() {
                    assert_eq!(
                        seq, pre.checkpoint_seq,
                        "checkpoint must not overtake unpublished trust.changed"
                    );
                } else {
                    post_event_checkpoint = Some(seq);
                    break;
                }
            }
            other => panic!("unexpected SSE event during F1 live publish window: {other}"),
        }
    }

    assert_eq!(
        observed.len(),
        1,
        "F1 must publish trust.changed EXACTLY ONCE in live B0, got: {observed:?}"
    );
    let (ev_seq, tc) = &observed[0];
    assert_eq!(
        *ev_seq,
        pre.checkpoint_seq + 1,
        "trust.changed must occupy exact next sequence after C0"
    );
    assert_eq!(tc.revision.get(), expected_revision);
    assert_eq!(tc.epoch.get(), expected_epoch);
    assert_eq!(tc.generation.get(), expected_generation);
    assert_eq!(
        post_event_checkpoint,
        Some(pre.checkpoint_seq + 1),
        "subsequent B0 checkpoint must fence at the exact published sequence with zero duplicates"
    );
}

// ---------------------------------------------------------------------------
// WIN-01-AP-01..03 (trust.apply × F1 / F2 / F3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn win_01_ap_01_trust_apply_f1_caller_disconnect_live_publish_then_terminate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_wb = ControlWorkbench::start(tmp.path(), 101).await;

    let keys = WinTrustKeys::generate(1);
    let root_guard = keys.write_external_root_jwk(tmp.path().join("ap01-root-jwk.json"));
    let state_dir = tmp.path().join("wb-win01-ap-01");

    // 3rd trust.apply call = target revocation (after 2 S0 approvals).
    let mut child = spawn_fault_child(
        &state_dir,
        root_guard.path(),
        "apply",
        "after_commit_before_publish",
        3,
        true,
    );
    let (stdout, ready) = read_child_marker(child.stdout, "WIN01_READY ").await;
    let mut parts = ready.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id");
    let reported_pid: u32 = parts.next().expect("child pid").parse().expect("u32 pid");
    assert_eq!(reported_pid, child.guard.pid());

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive endpoint");
    assert_eq!(pipe_server_pid(&old_endpoint).await, child.guard.pid());

    let mut pre = setup_quiescent_s0(
        &old_endpoint,
        &old_boot_id,
        &keys,
        &canonical_dir,
        root_guard.path(),
    )
    .await;

    // Issue legal revocation (epoch=1, counter=1).
    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let caller_pipe = write_raw_control_request(
        &old_endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: revoke.clone(),
        },
    )
    .await;

    // Wait for exact AfterCommitBeforePublish boundary.
    let (_stdout, hit_info) = read_child_marker(stdout, "WIN01_FAULT_HIT ").await;
    assert_eq!(hit_info, "apply after_commit_before_publish 3");

    // F1: Close caller Named Pipe connection while paused before EventBus publish.
    drop(caller_pipe);
    pre.assert_unpublished(&old_endpoint).await;

    // Resume live B0 daemon so it completes EventBus publication.
    writeln!(child.stdin, "RESUME").expect("write RESUME to child stdin");
    child.stdin.flush().expect("flush RESUME");

    // Verify exact single publication in live B0 and live S1-AP state before TerminateProcess.
    let expected_rev = pre.revision + 1;
    assert_f1_live_single_publish(&mut pre, expected_rev, 1, 1).await;
    let oracle = ExpectedOracle::S1Ap {
        revoke_jws: revoke,
        expected_barrier: compute_expected_global_barrier(&keys.issuer_kid, 1),
    };
    assert_trust_state_matches_oracle(&old_endpoint, &pre, &oracle).await;

    // Now terminate the live B0 daemon via real Win32 TerminateProcess and verify recovery.
    let old_pid = child.guard.pid();
    child.guard.terminate_and_wait(TERMINATE_EXIT_CODE);

    verify_recovery_and_second_restart(
        &state_dir,
        &canonical_dir,
        root_guard.path(),
        &old_endpoint,
        old_pid,
        &pre,
        &oracle,
        &control_wb,
    )
    .await;

    control_wb.shutdown().await;
}

#[tokio::test]
async fn win_01_ap_02_trust_apply_f2_post_commit_terminate_before_publish() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_wb = ControlWorkbench::start(tmp.path(), 102).await;

    let keys = WinTrustKeys::generate(2);
    let root_guard = keys.write_external_root_jwk(tmp.path().join("ap02-root-jwk.json"));
    let state_dir = tmp.path().join("wb-win01-ap-02");

    let mut child = spawn_fault_child(
        &state_dir,
        root_guard.path(),
        "apply",
        "after_commit_before_publish",
        3,
        false,
    );
    let (stdout, ready) = read_child_marker(child.stdout, "WIN01_READY ").await;
    let mut parts = ready.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id");
    let reported_pid: u32 = parts.next().expect("child pid").parse().expect("u32 pid");
    assert_eq!(reported_pid, child.guard.pid());

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive endpoint");
    assert_eq!(pipe_server_pid(&old_endpoint).await, child.guard.pid());

    let mut pre = setup_quiescent_s0(
        &old_endpoint,
        &old_boot_id,
        &keys,
        &canonical_dir,
        root_guard.path(),
    )
    .await;

    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let _caller_pipe = write_raw_control_request(
        &old_endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest {
            decision: revoke.clone(),
        },
    )
    .await;

    let (_stdout, hit_info) = read_child_marker(stdout, "WIN01_FAULT_HIT ").await;
    assert_eq!(hit_info, "apply after_commit_before_publish 3");
    pre.assert_unpublished(&old_endpoint).await;

    // F2: Real Win32 TerminateProcess after durable commit, before publish & HTTP response.
    let old_pid = child.guard.pid();
    child.guard.terminate_and_wait(TERMINATE_EXIT_CODE);
    pre.assert_unchanged_until_eof().await;

    let oracle = ExpectedOracle::S1Ap {
        revoke_jws: revoke,
        expected_barrier: compute_expected_global_barrier(&keys.issuer_kid, 1),
    };
    verify_recovery_and_second_restart(
        &state_dir,
        &canonical_dir,
        root_guard.path(),
        &old_endpoint,
        old_pid,
        &pre,
        &oracle,
        &control_wb,
    )
    .await;

    control_wb.shutdown().await;
}

#[tokio::test]
async fn win_01_ap_03_trust_apply_f3_pre_commit_terminate_preserves_s0() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_wb = ControlWorkbench::start(tmp.path(), 103).await;

    let keys = WinTrustKeys::generate(3);
    let root_guard = keys.write_external_root_jwk(tmp.path().join("ap03-root-jwk.json"));
    let state_dir = tmp.path().join("wb-win01-ap-03");

    let mut child = spawn_fault_child(
        &state_dir,
        root_guard.path(),
        "apply",
        "before_commit",
        3,
        false,
    );
    let (stdout, ready) = read_child_marker(child.stdout, "WIN01_READY ").await;
    let mut parts = ready.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id");
    let reported_pid: u32 = parts.next().expect("child pid").parse().expect("u32 pid");
    assert_eq!(reported_pid, child.guard.pid());

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive endpoint");
    assert_eq!(pipe_server_pid(&old_endpoint).await, child.guard.pid());

    let mut pre = setup_quiescent_s0(
        &old_endpoint,
        &old_boot_id,
        &keys,
        &canonical_dir,
        root_guard.path(),
    )
    .await;

    let revoke = keys.sign_revoke(1, &pre.app_cid, None, 1);
    let _caller_pipe = write_raw_control_request(
        &old_endpoint,
        "/v2/trust/apply",
        &TrustApplyRequest { decision: revoke },
    )
    .await;

    let (_stdout, hit_info) = read_child_marker(stdout, "WIN01_FAULT_HIT ").await;
    assert_eq!(hit_info, "apply before_commit 3");
    pre.assert_unpublished(&old_endpoint).await;

    // Confirm a live periodic checkpoint while paused pre-commit shows zero trust.changed.
    let ckpt2 = pre
        .sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("periodic checkpoint while paused pre-commit");
    assert_eq!(ckpt2.event, "events.checkpoint");
    assert_eq!(ckpt2.id.as_ref(), Some(&pre.checkpoint_id));

    // F3: Real Win32 TerminateProcess before durable commit transaction begins.
    let old_pid = child.guard.pid();
    child.guard.terminate_and_wait(TERMINATE_EXIT_CODE);
    pre.assert_unchanged_until_eof().await;

    verify_recovery_and_second_restart(
        &state_dir,
        &canonical_dir,
        root_guard.path(),
        &old_endpoint,
        old_pid,
        &pre,
        &ExpectedOracle::S0,
        &control_wb,
    )
    .await;

    control_wb.shutdown().await;
}

// ---------------------------------------------------------------------------
// WIN-01-IN-01..03 (trust.install × F1 / F2 / F3)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn win_01_in_01_trust_install_f1_caller_disconnect_live_publish_then_terminate() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_wb = ControlWorkbench::start(tmp.path(), 104).await;

    let keys = WinTrustKeys::generate(4);
    let root_guard = keys.write_external_root_jwk(tmp.path().join("in01-root-jwk.json"));
    let state_dir = tmp.path().join("wb-win01-in-01");

    // 2nd trust.install call = shrunken generation=epoch=2 roster (after S0 install).
    let mut child = spawn_fault_child(
        &state_dir,
        root_guard.path(),
        "install",
        "after_commit_before_publish",
        2,
        true,
    );
    let (stdout, ready) = read_child_marker(child.stdout, "WIN01_READY ").await;
    let mut parts = ready.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id");
    let reported_pid: u32 = parts.next().expect("child pid").parse().expect("u32 pid");
    assert_eq!(reported_pid, child.guard.pid());

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive endpoint");
    assert_eq!(pipe_server_pid(&old_endpoint).await, child.guard.pid());

    let mut pre = setup_quiescent_s0(
        &old_endpoint,
        &old_boot_id,
        &keys,
        &canonical_dir,
        root_guard.path(),
    )
    .await;

    // Shrunken generation=epoch=2 roster: removes removable_device, keeps local + issuer.
    let s1_roster = keys.sign_roster(
        2,
        2,
        &[
            (&pre.local_device, &keys.local_jwk),
            (&keys.issuer_device_id, &keys.issuer_jwk),
        ],
    );
    let caller_pipe = write_raw_control_request(
        &old_endpoint,
        "/v2/trust/install",
        &TrustInstallRequest {
            roster: s1_roster.clone(),
        },
    )
    .await;

    let (_stdout, hit_info) = read_child_marker(stdout, "WIN01_FAULT_HIT ").await;
    assert_eq!(hit_info, "install after_commit_before_publish 2");

    // F1: Close caller Named Pipe while paused before EventBus publish.
    drop(caller_pipe);
    pre.assert_unpublished(&old_endpoint).await;

    writeln!(child.stdin, "RESUME").expect("write RESUME to child stdin");
    child.stdin.flush().expect("flush RESUME");

    let expected_rev = pre.revision + 1;
    assert_f1_live_single_publish(&mut pre, expected_rev, 2, 2).await;
    let oracle = ExpectedOracle::S1In {
        new_roster_jws: s1_roster,
    };
    assert_trust_state_matches_oracle(&old_endpoint, &pre, &oracle).await;

    let old_pid = child.guard.pid();
    child.guard.terminate_and_wait(TERMINATE_EXIT_CODE);

    verify_recovery_and_second_restart(
        &state_dir,
        &canonical_dir,
        root_guard.path(),
        &old_endpoint,
        old_pid,
        &pre,
        &oracle,
        &control_wb,
    )
    .await;

    control_wb.shutdown().await;
}

#[tokio::test]
async fn win_01_in_02_trust_install_f2_post_commit_terminate_before_publish() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_wb = ControlWorkbench::start(tmp.path(), 105).await;

    let keys = WinTrustKeys::generate(5);
    let root_guard = keys.write_external_root_jwk(tmp.path().join("in02-root-jwk.json"));
    let state_dir = tmp.path().join("wb-win01-in-02");

    let mut child = spawn_fault_child(
        &state_dir,
        root_guard.path(),
        "install",
        "after_commit_before_publish",
        2,
        false,
    );
    let (stdout, ready) = read_child_marker(child.stdout, "WIN01_READY ").await;
    let mut parts = ready.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id");
    let reported_pid: u32 = parts.next().expect("child pid").parse().expect("u32 pid");
    assert_eq!(reported_pid, child.guard.pid());

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive endpoint");
    assert_eq!(pipe_server_pid(&old_endpoint).await, child.guard.pid());

    let mut pre = setup_quiescent_s0(
        &old_endpoint,
        &old_boot_id,
        &keys,
        &canonical_dir,
        root_guard.path(),
    )
    .await;

    let s1_roster = keys.sign_roster(
        2,
        2,
        &[
            (&pre.local_device, &keys.local_jwk),
            (&keys.issuer_device_id, &keys.issuer_jwk),
        ],
    );
    let _caller_pipe = write_raw_control_request(
        &old_endpoint,
        "/v2/trust/install",
        &TrustInstallRequest {
            roster: s1_roster.clone(),
        },
    )
    .await;

    let (_stdout, hit_info) = read_child_marker(stdout, "WIN01_FAULT_HIT ").await;
    assert_eq!(hit_info, "install after_commit_before_publish 2");
    pre.assert_unpublished(&old_endpoint).await;

    let old_pid = child.guard.pid();
    child.guard.terminate_and_wait(TERMINATE_EXIT_CODE);
    pre.assert_unchanged_until_eof().await;

    let oracle = ExpectedOracle::S1In {
        new_roster_jws: s1_roster,
    };
    verify_recovery_and_second_restart(
        &state_dir,
        &canonical_dir,
        root_guard.path(),
        &old_endpoint,
        old_pid,
        &pre,
        &oracle,
        &control_wb,
    )
    .await;

    control_wb.shutdown().await;
}

#[tokio::test]
async fn win_01_in_03_trust_install_f3_pre_commit_terminate_preserves_s0() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let control_wb = ControlWorkbench::start(tmp.path(), 106).await;

    let keys = WinTrustKeys::generate(6);
    let root_guard = keys.write_external_root_jwk(tmp.path().join("in03-root-jwk.json"));
    let state_dir = tmp.path().join("wb-win01-in-03");

    let mut child = spawn_fault_child(
        &state_dir,
        root_guard.path(),
        "install",
        "before_commit",
        2,
        false,
    );
    let (stdout, ready) = read_child_marker(child.stdout, "WIN01_READY ").await;
    let mut parts = ready.split_whitespace();
    let old_boot_id = parts.next().expect("old boot_id").to_string();
    let _old_device_id = parts.next().expect("old device_id");
    let reported_pid: u32 = parts.next().expect("child pid").parse().expect("u32 pid");
    assert_eq!(reported_pid, child.guard.pid());

    let canonical_dir = canonicalize_state_dir(&state_dir).expect("canonicalize state_dir");
    let old_endpoint = derive_endpoint(&canonical_dir).expect("derive endpoint");
    assert_eq!(pipe_server_pid(&old_endpoint).await, child.guard.pid());

    let mut pre = setup_quiescent_s0(
        &old_endpoint,
        &old_boot_id,
        &keys,
        &canonical_dir,
        root_guard.path(),
    )
    .await;

    let s1_roster = keys.sign_roster(
        2,
        2,
        &[
            (&pre.local_device, &keys.local_jwk),
            (&keys.issuer_device_id, &keys.issuer_jwk),
        ],
    );
    let _caller_pipe = write_raw_control_request(
        &old_endpoint,
        "/v2/trust/install",
        &TrustInstallRequest { roster: s1_roster },
    )
    .await;

    let (_stdout, hit_info) = read_child_marker(stdout, "WIN01_FAULT_HIT ").await;
    assert_eq!(hit_info, "install before_commit 2");
    pre.assert_unpublished(&old_endpoint).await;

    let ckpt2 = pre
        .sse
        .next_event(Duration::from_secs(3))
        .await
        .expect("periodic checkpoint while paused pre-commit");
    assert_eq!(ckpt2.event, "events.checkpoint");
    assert_eq!(ckpt2.id.as_ref(), Some(&pre.checkpoint_id));

    let old_pid = child.guard.pid();
    child.guard.terminate_and_wait(TERMINATE_EXIT_CODE);
    pre.assert_unchanged_until_eof().await;

    verify_recovery_and_second_restart(
        &state_dir,
        &canonical_dir,
        root_guard.path(),
        &old_endpoint,
        old_pid,
        &pre,
        &ExpectedOracle::S0,
        &control_wb,
    )
    .await;

    control_wb.shutdown().await;
}

// ---------------------------------------------------------------------------
// Child daemon entrypoint spawned via `std::env::current_exe()`
// ---------------------------------------------------------------------------

#[ignore]
#[tokio::test]
async fn win_01_child_daemon_runner() {
    let state_dir = PathBuf::from(
        std::env::var("IPAB_WIN01_STATE_DIR").expect("IPAB_WIN01_STATE_DIR must be set"),
    );
    let root_jwk_path = PathBuf::from(
        std::env::var("IPAB_WIN01_ROOT_JWK_PATH").expect("IPAB_WIN01_ROOT_JWK_PATH must be set"),
    );
    let op = std::env::var("IPAB_WIN01_OP").expect("IPAB_WIN01_OP must be set");
    let fault_point_str =
        std::env::var("IPAB_WIN01_FAULT_POINT").expect("IPAB_WIN01_FAULT_POINT must be set");
    let arm_on_call: usize = std::env::var("IPAB_WIN01_ARM_ON_CALL")
        .expect("IPAB_WIN01_ARM_ON_CALL must be set")
        .parse()
        .expect("numeric arm_on_call");
    let wait_for_resume = std::env::var("IPAB_WIN01_WAIT_FOR_RESUME").as_deref() == Ok("1");

    let mut cfg = KernelConfig::new(state_dir);
    cfg.trust_root_path = Some(root_jwk_path);
    cfg.init_trust_if_missing = true;
    cfg.node_path = Some(find_node_binary());
    cfg.checkpoint_interval = Duration::from_millis(300);

    // Bounded self-destruct watchdog to guarantee zero orphan child processes even if
    // the parent test runner is abnormally killed.
    std::thread::spawn(|| {
        std::thread::sleep(CHILD_WATCHDOG_TIMEOUT);
        std::process::exit(0xDEAD_00FF_u32 as i32);
    });

    let pause_at_boundary = move |op_label: &'static str, pt_label: &'static str, n: usize| {
        {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "WIN01_FAULT_HIT {op_label} {pt_label} {n}");
            let _ = out.flush();
        }
        if wait_for_resume {
            let mut line = String::new();
            let _ = std::io::stdin().read_line(&mut line);
        } else {
            // Block on parent stdin EOF (closes immediately if parent dies) under the
            // 60s hard watchdog cap above, rather than an unbounded sleep loop.
            let mut buf = [0u8; 16];
            let _ = std::io::stdin().read(&mut buf);
            std::process::exit(0xDEAD_00FE_u32 as i32);
        }
    };

    match op.as_str() {
        "apply" => {
            let target = match fault_point_str.as_str() {
                "before_commit" => (TrustApplyFaultPoint::BeforeCommit, "before_commit"),
                "after_commit_before_publish" => (
                    TrustApplyFaultPoint::AfterCommitBeforePublish,
                    "after_commit_before_publish",
                ),
                other => panic!("unknown fault point: {other}"),
            };
            let calls = Arc::new(AtomicUsize::new(0));
            cfg.trust_apply_fault_hook = Some(TrustApplyFaultHook::new(move |point| {
                if point == target.0 {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == arm_on_call {
                        pause_at_boundary("apply", target.1, n);
                    }
                }
            }));
        }
        "install" => {
            let target = match fault_point_str.as_str() {
                "before_commit" => (TrustInstallFaultPoint::BeforeCommit, "before_commit"),
                "after_commit_before_publish" => (
                    TrustInstallFaultPoint::AfterCommitBeforePublish,
                    "after_commit_before_publish",
                ),
                other => panic!("unknown fault point: {other}"),
            };
            let calls = Arc::new(AtomicUsize::new(0));
            cfg.trust_install_fault_hook = Some(TrustInstallFaultHook::new(move |point| {
                if point == target.0 {
                    let n = calls.fetch_add(1, Ordering::SeqCst) + 1;
                    if n == arm_on_call {
                        pause_at_boundary("install", target.1, n);
                    }
                }
            }));
        }
        other => panic!("unknown IPAB_WIN01_OP: {other}"),
    }

    let running = KernelDaemon::start(cfg).await.expect("child daemon start");
    {
        let mut out = std::io::stdout().lock();
        writeln!(
            out,
            "WIN01_READY {} {} {}",
            running.boot_id(),
            running.device_id(),
            std::process::id()
        )
        .expect("write ready marker");
        out.flush().expect("flush ready marker");
    }

    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
