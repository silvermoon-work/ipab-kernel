//! Deterministic local IPC endpoint derivation, state-directory hardening,
//! exclusive instance locking, and mutual OS-peer authentication (ABI §2.1).

use std::fmt;
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::KernelError;

/// Platform-native local IPC endpoint derived deterministically from `--state-dir`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Endpoint {
    /// POSIX filesystem Unix Domain Socket (`AF_UNIX/SOCK_STREAM`).
    #[cfg(unix)]
    UnixSocket(PathBuf),
    /// Windows Named Pipe (`\\.\pipe\ipab-<sidHash>-<stateHash>`).
    #[cfg(windows)]
    NamedPipe(String),
}

impl Endpoint {
    /// Return the Unix socket path on Unix platforms.
    #[cfg(unix)]
    pub fn path(&self) -> &Path {
        match self {
            Endpoint::UnixSocket(p) => p.as_path(),
        }
    }

    /// Return the Windows Named Pipe path on Windows platforms.
    #[cfg(windows)]
    pub fn pipe_name(&self) -> &str {
        match self {
            Endpoint::NamedPipe(s) => s.as_str(),
        }
    }

    /// Canonical string representation of the endpoint (passed as `IPAB_KERNEL_ENDPOINT`).
    pub fn as_endpoint_string(&self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(unix)]
        match self {
            Endpoint::UnixSocket(p) => write!(f, "{}", p.display()),
        }
        #[cfg(windows)]
        match self {
            Endpoint::NamedPipe(s) => write!(f, "{s}"),
        }
    }
}

/// Canonicalize an existing state directory path per ABI §2.1.
///
/// - Unix: `realpath` (resolves symlinks and dot segments), removes trailing `/` unless root.
/// - Windows: `GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_GUID)`, removes
///   trailing `\` unless volume root.
/// - Fails if the path cannot be losslessly represented as UTF-8 or does not exist.
pub fn canonicalize_state_dir(state_dir: &Path) -> Result<PathBuf, KernelError> {
    #[cfg(unix)]
    {
        let meta = fs::metadata(state_dir).map_err(|e| {
            KernelError::Ipc(format!(
                "state directory does not exist or is inaccessible: {e}"
            ))
        })?;
        if !meta.is_dir() {
            return Err(KernelError::Ipc(
                "state directory path is not a directory".into(),
            ));
        }
        let canon = fs::canonicalize(state_dir).map_err(|e| {
            KernelError::Ipc(format!("failed to canonicalize state directory: {e}"))
        })?;
        let s = canon.to_str().ok_or_else(|| {
            KernelError::Ipc("canonical state directory path is not valid UTF-8".into())
        })?;
        let trimmed = if s.len() > 1 {
            s.trim_end_matches('/')
        } else {
            s
        };
        Ok(PathBuf::from(trimmed))
    }

    #[cfg(windows)]
    {
        windows_impl::canonicalize_state_dir_windows(state_dir)
    }
}

/// Compute `stateHash = lowerHex(SHA-256(UTF8(canonical(stateDir))))[0:32]` (128-bit prefix).
pub fn compute_state_hash(canonical_dir: &Path) -> Result<String, KernelError> {
    let s = canonical_dir.to_str().ok_or_else(|| {
        KernelError::Ipc("canonical state directory path is not valid UTF-8".into())
    })?;
    let mut hasher = Sha256::new();
    hasher.update(s.as_bytes());
    let digest = hex::encode(hasher.finalize());
    Ok(digest[..32].to_string())
}

/// Derive the deterministic platform IPC [`Endpoint`] for an existing state directory.
pub fn derive_endpoint(state_dir: &Path) -> Result<Endpoint, KernelError> {
    let canonical = canonicalize_state_dir(state_dir)?;
    let state_hash = compute_state_hash(&canonical)?;

    #[cfg(unix)]
    {
        #[allow(unsafe_code)]
        let euid = unsafe { libc::geteuid() };

        #[cfg(target_os = "macos")]
        let (sock_path, max_len) = (
            PathBuf::from(format!("/private/tmp/ipab-{euid}/{state_hash}.sock")),
            104usize,
        );

        #[cfg(target_os = "linux")]
        let (sock_path, max_len) = {
            let run_user = PathBuf::from(format!("/run/user/{euid}"));
            let base = match fs::symlink_metadata(&run_user) {
                Ok(_) => run_user.join("ipab"),
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    PathBuf::from(format!("/tmp/ipab-{euid}"))
                }
                Err(e) => {
                    return Err(KernelError::Ipc(format!(
                        "user runtime directory inaccessible: {e}"
                    )));
                }
            };
            (base.join(format!("{state_hash}.sock")), 108usize)
        };

        #[cfg(all(unix, not(target_os = "macos"), not(target_os = "linux")))]
        let (sock_path, max_len) = (
            PathBuf::from(format!("/tmp/ipab-{euid}/{state_hash}.sock")),
            104usize,
        );

        let sock_str = sock_path
            .to_str()
            .ok_or_else(|| KernelError::Ipc("socket path is not valid UTF-8".into()))?;
        if sock_str.len() + 1 > max_len {
            return Err(KernelError::Ipc(format!(
                "derived Unix socket path exceeds platform sun_path limit ({max_len} bytes)"
            )));
        }

        Ok(Endpoint::UnixSocket(sock_path))
    }

    #[cfg(windows)]
    {
        let sid_hash = windows_impl::current_user_sid_hash()?;
        Ok(Endpoint::NamedPipe(format!(
            r"\\.\pipe\ipab-{sid_hash}-{state_hash}"
        )))
    }
}

/// Securely create (if needed) and verify ownership/permissions (`0700` on Unix,
/// current-user non-inherited DACL on Windows) on the state directory.
pub fn harden_state_dir(state_dir: &Path) -> Result<PathBuf, KernelError> {
    if !state_dir.exists() {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(state_dir)?;
    }

    let canonical = canonicalize_state_dir(state_dir)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

        verify_no_symlink_ancestors(&canonical)?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&canonical)?;
        let meta = dir.metadata()?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err(KernelError::Ipc(
                "canonical state directory must be a real directory".into(),
            ));
        }

        #[allow(unsafe_code)]
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(KernelError::Ipc(
                "state directory is not owned by the current user".into(),
            ));
        }

        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            dir.set_permissions(fs::Permissions::from_mode(0o700))?;
        }
    }
    #[cfg(windows)]
    windows_impl::harden_directory(&canonical)?;

    Ok(canonical)
}

/// Exclusive in-directory lock held for the lifetime of the daemon instance.
#[derive(Debug)]
pub struct StateDirLock {
    lock_path: PathBuf,
    _file: File,
}

impl StateDirLock {
    /// Acquire the exclusive non-blocking lock file inside `canonical_state_dir`.
    pub fn acquire(canonical_state_dir: &Path) -> Result<Self, KernelError> {
        let lock_path = canonical_state_dir.join("kernel.lock");

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&lock_path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.nlink() != 1
                || metadata.uid() != fs::metadata(canonical_state_dir)?.uid()
            {
                return Err(KernelError::Ipc("invalid state directory lock".into()));
            }
            file.set_permissions(fs::Permissions::from_mode(0o600))?;

            #[allow(unsafe_code)]
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::WouldBlock {
                    return Err(KernelError::AlreadyLocked(format!(
                        "state directory is already owned by another daemon instance ({})",
                        canonical_state_dir.display()
                    )));
                }
                return Err(KernelError::Ipc(format!(
                    "failed to acquire state directory lock: {err}"
                )));
            }

            Ok(Self {
                lock_path,
                _file: file,
            })
        }

        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .share_mode(0)
                .open(&lock_path)
                .map_err(|e| {
                    if e.raw_os_error()
                        == Some(windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION as i32)
                    {
                        KernelError::AlreadyLocked(format!(
                            "state directory is already owned by another daemon instance ({})",
                            canonical_state_dir.display()
                        ))
                    } else {
                        KernelError::Io(e)
                    }
                })?;

            Ok(Self {
                lock_path,
                _file: file,
            })
        }
    }

    /// Path to the lock file inside the state directory.
    pub fn lock_path(&self) -> &Path {
        &self.lock_path
    }
}

#[cfg(unix)]
impl Drop for StateDirLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;

        // A concurrent fork can retain the open file description until exec,
        // so closing our descriptor alone need not release the flock in time.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::flock(self._file.as_raw_fd(), libc::LOCK_UN) };
        if rc != 0 {
            tracing::warn!(
                "failed to unlock state directory: {}",
                std::io::Error::last_os_error()
            );
        }
    }
}

#[cfg(all(test, unix))]
#[test]
fn lock_releases_even_while_a_duplicate_descriptor_survives() {
    let dir = tempfile::tempdir().unwrap();
    let lock = StateDirLock::acquire(dir.path()).unwrap();
    let inherited = lock._file.try_clone().unwrap();
    assert!(matches!(
        StateDirLock::acquire(dir.path()),
        Err(KernelError::AlreadyLocked(_))
    ));
    drop(lock);
    let _next = StateDirLock::acquire(dir.path()).unwrap();
    drop(inherited);
}

/// Bound local IPC listener (UDS on Unix, Named Pipe on Windows).
pub struct IpcListener {
    endpoint: Endpoint,
    #[cfg(unix)]
    listener: tokio::net::UnixListener,
    #[cfg(unix)]
    owned_socket: Option<(u64, u64)>,
    #[cfg(windows)]
    next_server: tokio::sync::Mutex<tokio::net::windows::named_pipe::NamedPipeServer>,
}

#[cfg(unix)]
fn verify_no_symlink_ancestors(path: &Path) -> Result<(), KernelError> {
    let mut current = PathBuf::new();
    for comp in path.components() {
        current.push(comp);
        if current == Path::new("/") {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(KernelError::Ipc(format!(
                        "symlink rejected in IPC endpoint path component: {}",
                        current.display()
                    )));
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => break,
            Err(e) => {
                return Err(KernelError::Ipc(format!(
                    "failed to inspect IPC path component: {e}"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn harden_unix_endpoint_dir(parent: &Path) -> Result<(), KernelError> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    verify_no_symlink_ancestors(parent)?;

    #[allow(unsafe_code)]
    let euid = unsafe { libc::geteuid() };

    // Verify shared temporary grandparent (e.g. /private/tmp or /tmp) is system-owned and sticky
    // unless inside /run/user/<euid> which is already user-owned 0700.
    if let Some(grandparent) = parent.parent() {
        let gp_meta = fs::symlink_metadata(grandparent)?;
        if !gp_meta.is_dir() || gp_meta.file_type().is_symlink() {
            return Err(KernelError::Ipc(
                "IPC endpoint grandparent is not a real directory".into(),
            ));
        }
        let gp_uid = gp_meta.uid();
        let gp_mode = gp_meta.permissions().mode();
        let is_user_run_dir = gp_uid == euid && (gp_mode & 0o077) == 0;
        let is_sticky_system_tmp = gp_uid == 0 && (gp_mode & 0o1000) != 0;
        if !is_user_run_dir && !is_sticky_system_tmp {
            return Err(KernelError::Ipc(
                "IPC endpoint parent directory fails ownership/sticky security check".into(),
            ));
        }
    }

    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new().mode(0o700).create(parent) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(KernelError::Io(e)),
    }

    let meta = fs::symlink_metadata(parent)?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(KernelError::Ipc(
            "private IPC endpoint directory is not a real directory".into(),
        ));
    }
    if meta.uid() != euid {
        return Err(KernelError::Ipc(
            "private IPC endpoint directory is owned by another user".into(),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    }

    Ok(())
}

impl IpcListener {
    /// Bind the hardened local IPC endpoint while holding `StateDirLock`.
    pub fn bind(endpoint: &Endpoint, lock: &StateDirLock) -> Result<Self, KernelError> {
        if derive_endpoint(lock.lock_path().parent().expect("lock parent"))? != *endpoint {
            return Err(KernelError::Ipc(
                "endpoint does not match state lock".into(),
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};

            let sock_path = endpoint.path();
            let parent = sock_path
                .parent()
                .ok_or_else(|| KernelError::Ipc("socket path has no parent directory".into()))?;
            harden_unix_endpoint_dir(parent)?;

            #[allow(unsafe_code)]
            let euid = unsafe { libc::geteuid() };

            // Check for an existing node at sock_path.
            match fs::symlink_metadata(sock_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                        return Err(KernelError::Ipc(
                            "endpoint path exists and is not a Unix domain socket".into(),
                        ));
                    }
                    if meta.uid() != euid {
                        return Err(KernelError::Ipc(
                            "endpoint socket is owned by another user".into(),
                        ));
                    }
                    // Probe whether a live listener is bound to this socket.
                    match std::os::unix::net::UnixStream::connect(sock_path) {
                        Ok(_) => {
                            return Err(KernelError::Ipc(
                                "IPC endpoint already has an active listener".into(),
                            ));
                        }
                        Err(e) if e.kind() == ErrorKind::ConnectionRefused => {
                            // Confirmed stale socket owned by us while holding StateDirLock.
                            fs::remove_file(sock_path)?;
                        }
                        Err(e) => {
                            return Err(KernelError::Ipc(format!(
                                "unable to confirm stale endpoint state: {e}"
                            )));
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(KernelError::Io(e)),
            }

            // Parent directory is already hardened to 0700 (current user only), so no other user
            // can traverse to the socket during bind -> chmod(0600).
            let listener = tokio::net::UnixListener::bind(sock_path)
                .map_err(|e| KernelError::Ipc(format!("failed to bind Unix socket: {e}")))?;
            fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600))?;
            let bound = fs::symlink_metadata(sock_path)?;

            Ok(Self {
                endpoint: endpoint.clone(),
                listener,
                owned_socket: Some((bound.dev(), bound.ino())),
            })
        }

        #[cfg(windows)]
        {
            let server = windows_impl::create_pipe_server(endpoint.pipe_name(), true)?;
            Ok(Self {
                endpoint: endpoint.clone(),
                next_server: tokio::sync::Mutex::new(server),
            })
        }
    }

    /// Return the bound endpoint.
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Accept the next authenticated Unix Domain Socket connection.
    #[cfg(unix)]
    pub async fn accept(&self) -> Result<tokio::net::UnixStream, KernelError> {
        let (stream, _addr) = self.listener.accept().await?;
        let peer_uid = verify_unix_peer_uid(&stream)?;
        #[allow(unsafe_code)]
        let my_uid = unsafe { libc::geteuid() };
        if peer_uid != my_uid {
            return Err(KernelError::Ipc(format!(
                "rejected IPC peer with mismatched UID {peer_uid} (expected {my_uid})"
            )));
        }
        Ok(stream)
    }

    /// Accept the next Windows Named Pipe connection and prepare the next listener instance.
    #[cfg(windows)]
    pub async fn accept(
        &self,
    ) -> Result<tokio::net::windows::named_pipe::NamedPipeServer, KernelError> {
        let mut guard = self.next_server.lock().await;
        guard.connect().await?;
        let next = windows_impl::create_pipe_server(self.endpoint.pipe_name(), false)?;
        let connected = std::mem::replace(&mut *guard, next);
        Ok(connected)
    }

    /// Explicitly clean up the owned socket node on graceful shutdown.
    pub fn cleanup(&mut self) {
        #[cfg(unix)]
        if let Some(identity) = self.owned_socket.take() {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if fs::symlink_metadata(self.endpoint.path()).is_ok_and(|meta| {
                meta.file_type().is_socket() && (meta.dev(), meta.ino()) == identity
            }) {
                let _ = fs::remove_file(self.endpoint.path());
            }
        }
    }
}

#[cfg(unix)]
impl Drop for IpcListener {
    fn drop(&mut self) {
        self.cleanup();
    }
}

/// Verify the peer effective UID of a connected Unix Domain Socket (`SO_PEERCRED` / `getpeereid`).
#[cfg(unix)]
pub fn verify_unix_peer_uid(stream: &tokio::net::UnixStream) -> Result<u32, KernelError> {
    let cred = stream
        .peer_cred()
        .map_err(|e| KernelError::Ipc(format!("failed to read Unix peer credentials: {e}")))?;
    Ok(cred.uid())
}

#[cfg(windows)]
pub(crate) use windows_impl::verify_pipe_peer;

#[cfg(windows)]
#[allow(unsafe_code)]
mod windows_impl {
    use std::ffi::OsString;
    use std::os::windows::ffi::{OsStrExt, OsStringExt};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::path::{Path, PathBuf};
    use std::ptr;

    use sha2::{Digest, Sha256};
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, RevertToSelf, SetKernelObjectSecurity, TokenUser,
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ,
        FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
        VOLUME_NAME_GUID, WRITE_DAC,
    };
    use windows_sys::Win32::System::Pipes::ImpersonateNamedPipeClient;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken,
    };

    use crate::KernelError;

    pub fn canonicalize_state_dir_windows(state_dir: &Path) -> Result<PathBuf, KernelError> {
        if !state_dir.is_dir() {
            return Err(KernelError::Ipc("state directory not accessible".into()));
        }
        let wide: Vec<u16> = state_dir
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        #[allow(unsafe_code)]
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
        if handle == INVALID_HANDLE_VALUE {
            return Err(KernelError::Ipc(
                "failed to open Windows state directory handle".into(),
            ));
        }

        let flags = FILE_NAME_NORMALIZED | VOLUME_NAME_GUID;
        #[allow(unsafe_code)]
        let needed = unsafe { GetFinalPathNameByHandleW(handle, ptr::null_mut(), 0, flags) };
        if needed == 0 {
            #[allow(unsafe_code)]
            unsafe {
                CloseHandle(handle);
            }
            return Err(KernelError::Ipc(
                "GetFinalPathNameByHandleW failed on state directory".into(),
            ));
        }

        let mut buf = vec![0u16; needed as usize];
        #[allow(unsafe_code)]
        let written = unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), needed, flags) };
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(handle);
        }
        if written == 0 || written >= needed {
            return Err(KernelError::Ipc(
                "GetFinalPathNameByHandleW returned invalid length".into(),
            ));
        }

        let os = OsString::from_wide(&buf[..written as usize]);
        let s = os
            .into_string()
            .map_err(|_| KernelError::Ipc("Windows canonical path is not valid UTF-8".into()))?;
        // Trim trailing backslash only if not a volume root like `\\?\Volume{...}\`.
        let trimmed = if s.ends_with('\\') && !s.ends_with("}\\") {
            s.trim_end_matches('\\')
        } else {
            s.as_str()
        };
        Ok(PathBuf::from(trimmed))
    }

    pub fn current_user_sid_hash() -> Result<String, KernelError> {
        Ok(hex::encode(Sha256::digest(current_user_sid()?.as_bytes())))
    }

    fn current_user_sid() -> Result<String, KernelError> {
        let mut token: HANDLE = ptr::null_mut();
        #[allow(unsafe_code)]
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if ok == 0 {
            return Err(KernelError::Ipc("OpenProcessToken failed".into()));
        }
        token_sid(unsafe { OwnedHandle::from_raw_handle(token) })
    }

    fn token_sid(handle: OwnedHandle) -> Result<String, KernelError> {
        let token = handle.as_raw_handle();
        let mut needed: u32 = 0;
        #[allow(unsafe_code)]
        unsafe {
            GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed);
        }
        let mut buf = vec![0usize; (needed as usize).div_ceil(std::mem::size_of::<usize>())];
        #[allow(unsafe_code)]
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenUser,
                buf.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if ok == 0 {
            return Err(KernelError::Ipc(
                "GetTokenInformation(TokenUser) failed".into(),
            ));
        }

        #[allow(unsafe_code)]
        let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
        sid_string(user.User.Sid)
    }

    fn sid_string(sid: *mut std::ffi::c_void) -> Result<String, KernelError> {
        let mut sid_ptr: *mut u16 = ptr::null_mut();
        let ok = unsafe { ConvertSidToStringSidW(sid, &mut sid_ptr) };
        if ok == 0 || sid_ptr.is_null() {
            return Err(KernelError::Ipc("ConvertSidToStringSidW failed".into()));
        }

        let mut len = 0usize;
        #[allow(unsafe_code)]
        unsafe {
            while *sid_ptr.add(len) != 0 {
                len += 1;
            }
            let slice = std::slice::from_raw_parts(sid_ptr, len);
            let sid_str = String::from_utf16(slice);
            LocalFree(sid_ptr.cast());
            sid_str.map_err(|_| KernelError::Ipc("SID string is not valid UTF-16".into()))
        }
    }

    pub(crate) fn verify_pipe_peer(pipe: &NamedPipeServer) -> bool {
        let mut token = ptr::null_mut();
        // Only capture the token while impersonating. No await, allocation, or early
        // return can leave a shared Tokio worker running under a client's identity.
        let opened = unsafe {
            if ImpersonateNamedPipeClient(pipe.as_raw_handle()) == 0 {
                return false;
            }
            let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token);
            if RevertToSelf() == 0 {
                std::process::abort();
            }
            opened
        };
        if opened == 0 {
            return false;
        }
        let peer = token_sid(unsafe { OwnedHandle::from_raw_handle(token) });
        matches!((peer, current_user_sid()), (Ok(peer), Ok(ours)) if peer == ours)
    }

    struct Descriptor(*mut std::ffi::c_void);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    fn private_descriptor(sid: &str, inheritance: &str) -> Result<Descriptor, KernelError> {
        let sddl: Vec<_> = format!("D:P(A;{inheritance};GA;;;{sid})\0")
            .encode_utf16()
            .collect();
        let mut sd = ptr::null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Descriptor(sd))
    }

    pub fn harden_directory(path: &Path) -> Result<(), KernelError> {
        let dir = std::fs::OpenOptions::new()
            .access_mode(FILE_GENERIC_READ | WRITE_DAC)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(path)?;
        let sid = current_user_sid()?;
        let mut owner = ptr::null_mut();
        let mut sd = ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                dir.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32).into());
        }
        let _original = Descriptor(sd);
        if owner.is_null() || sid_string(owner)? != sid {
            return Err(KernelError::Ipc(
                "state directory has a different owner".into(),
            ));
        }
        let private = private_descriptor(&sid, "OICI")?;
        if unsafe {
            SetKernelObjectSecurity(
                dir.as_raw_handle(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                private.0,
            )
        } == 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(())
    }

    pub fn create_pipe_server(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, KernelError> {
        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);
        let private = private_descriptor(&current_user_sid()?, "")?;
        let mut sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: private.0,
            bInheritHandle: 0,
        };
        #[allow(unsafe_code)]
        unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SECURITY_ATTRIBUTES).cast(),
            )
        }
        .map_err(|e| KernelError::Ipc(format!("failed to create Windows Named Pipe: {e}")))
    }
}
