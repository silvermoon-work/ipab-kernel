//! Cross-platform process-tree supervision (§5.1).
//!
//! - Unix: independent process group (`setpgid`) + exec-error pipe + `killpg(..., SIGKILL)`.
//! - Windows: non-breakaway `KILL_ON_JOB_CLOSE` Job Object + `TerminateJobObject`.

use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::time::Duration;

use ipab_protocol::{Exit, UInt};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};

use crate::error::SessionError;

/// Controlled environment variable carrying the local kernel instance endpoint.
pub const ENV_IPAB_ENDPOINT: &str = "IPAB_KERNEL_ENDPOINT";

/// Specification for spawning a supervised Node `.mjs` process.
#[derive(Debug, Clone)]
pub struct SpawnSpec {
    /// Installation-fixed absolute path to the Node runtime binary.
    pub node_path: PathBuf,
    /// Controlled absolute path to the materialized `.mjs` entry file.
    pub entry_path: PathBuf,
    /// Private read-only materialized workspace directory (used as cwd).
    pub workspace_dir: PathBuf,
    /// Caller-supplied literal application arguments (passed after `-- <entry>`).
    pub argv: Vec<String>,
    /// Local kernel instance endpoint injected into the child environment.
    pub instance_endpoint: String,
}

/// Cloneable handle capable of force-killing the supervised process tree
/// while another task is awaiting child exit.
#[derive(Debug, Clone)]
pub(crate) struct ProcessTreeKiller {
    #[cfg(unix)]
    pgid: Option<libc::pid_t>,
    #[cfg(windows)]
    job: Option<std::sync::Arc<WindowsJobObject>>,
}

impl ProcessTreeKiller {
    pub(crate) fn kill_tree(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        {
            if let Some(pgid) = self.pgid {
                // SAFETY: `pgid` is the child's own process group leader ID created via `setpgid(0, 0)`.
                #[allow(unsafe_code)]
                let rc = unsafe { libc::killpg(pgid, libc::SIGKILL) };
                if rc != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err);
                    }
                }
            }
            Ok(())
        }
        #[cfg(windows)]
        {
            if let Some(job) = &self.job {
                job.terminate()?;
            }
            Ok(())
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(())
        }
    }

    #[cfg(unix)]
    pub(crate) async fn wait_group_reaped(&self) {
        let Some(pgid) = self.pgid else {
            return;
        };
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        loop {
            // SAFETY: `killpg(pgid, 0)` only probes whether any member of the process group remains alive.
            #[allow(unsafe_code)]
            let rc = unsafe { libc::killpg(pgid, 0) };
            if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[cfg(windows)]
    pub(crate) async fn wait_group_reaped(&self) {
        let Some(job) = &self.job else {
            return;
        };
        let mut delay = Duration::from_millis(5);
        while !matches!(job.active_processes(), Ok(0)) {
            tokio::time::sleep(delay).await;
            let _ = job.terminate();
            delay = (delay * 2).min(Duration::from_millis(250));
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub(crate) async fn wait_group_reaped(&self) {}
}

#[cfg(windows)]
#[derive(Debug)]
struct WindowsJobObject {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

// SAFETY: A Windows Job Object HANDLE is kernel-managed and safe to share/send across threads.
#[cfg(windows)]
#[allow(unsafe_code)]
unsafe impl Send for WindowsJobObject {}

#[cfg(windows)]
#[allow(unsafe_code)]
unsafe impl Sync for WindowsJobObject {}

#[cfg(windows)]
impl WindowsJobObject {
    fn create() -> std::io::Result<Self> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::{
            CreateJobObjectW, JobObjectExtendedLimitInformation, SetInformationJobObject,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        };

        // SAFETY: Null security attributes and name create an anonymous Job Object.
        #[allow(unsafe_code)]
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }

        // SAFETY: Zero-initializing the Win32 POD struct is valid; we set ONLY
        // `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` (explicitly omitting `BREAKAWAY_OK`
        // and `SILENT_BREAKAWAY_OK` so descendants cannot escape containment).
        #[allow(unsafe_code)]
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        // SAFETY: `handle` is valid and `info` has the exact size for JobObjectExtendedLimitInformation.
        #[allow(unsafe_code)]
        let ok = unsafe {
            SetInformationJobObject(
                handle,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            #[allow(unsafe_code)]
            unsafe {
                CloseHandle(handle);
            }
            return Err(err);
        }

        Ok(Self { handle })
    }

    fn assign_process(
        &self,
        process_handle: windows_sys::Win32::Foundation::HANDLE,
    ) -> std::io::Result<()> {
        use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
        // SAFETY: Both `self.handle` and `process_handle` are valid OS handles.
        #[allow(unsafe_code)]
        let ok = unsafe { AssignProcessToJobObject(self.handle, process_handle) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn terminate(&self) -> std::io::Result<()> {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: `self.handle` is a valid Job Object handle owned by `Self`.
        #[allow(unsafe_code)]
        let ok = unsafe { TerminateJobObject(self.handle, 1) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    fn active_processes(&self) -> std::io::Result<u32> {
        use windows_sys::Win32::System::JobObjects::{
            JobObjectBasicAccountingInformation, QueryInformationJobObject,
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
        };
        // SAFETY: Zero-initialized POD struct populated by Win32 `QueryInformationJobObject`.
        #[allow(unsafe_code)]
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        #[allow(unsafe_code)]
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectBasicAccountingInformation,
                (&mut info as *mut JOBOBJECT_BASIC_ACCOUNTING_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(info.ActiveProcesses)
    }
}

#[cfg(windows)]
impl Drop for WindowsJobObject {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        // SAFETY: `self.handle` is owned exclusively by this `WindowsJobObject` and closed once on drop.
        #[allow(unsafe_code)]
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

/// Elevated Windows runners can give Node backup/restore privileges. Remove
/// them from the suspended child's token so libuv cannot enable them and
/// bypass the workspace DACL when opening files with backup semantics.
#[cfg(windows)]
#[allow(unsafe_code)]
fn restrict_child_file_privileges(
    process: windows_sys::Win32::Foundation::HANDLE,
) -> std::io::Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS};
    use windows_sys::Win32::Security::{
        AdjustTokenPrivileges, LookupPrivilegeValueW, SE_BACKUP_NAME, SE_PRIVILEGE_REMOVED,
        SE_RESTORE_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES,
    };
    use windows_sys::Win32::System::Threading::OpenProcessToken;

    // SAFETY: The child owns the live process handle. We own and close only
    // its newly opened token. TOKEN_PRIVILEGES has room for one entry.
    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(process, TOKEN_ADJUST_PRIVILEGES, &mut token) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        for name in [SE_BACKUP_NAME, SE_RESTORE_NAME] {
            let mut privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
            privileges.PrivilegeCount = 1;
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_REMOVED;
            if LookupPrivilegeValueW(std::ptr::null(), name, &mut privileges.Privileges[0].Luid)
                == 0
            {
                return Err(std::io::Error::last_os_error());
            }
            let ok = AdjustTokenPrivileges(
                token.as_raw_handle(),
                0,
                &privileges,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            // A normal non-admin token has neither privilege to begin with.
            let status = windows_sys::Win32::Foundation::GetLastError();
            if ok == 0 || !matches!(status, ERROR_SUCCESS | ERROR_NOT_ALL_ASSIGNED) {
                return Err(std::io::Error::from_raw_os_error(status as i32));
            }
        }
    }
    Ok(())
}

/// Resume the primary thread of a newly created `CREATE_SUSPENDED` Windows child process.
///
/// Tokio retains the process handle but not the primary thread handle. Refuse
/// ambiguous snapshots and verify ownership of the opened thread before resume.
#[cfg(windows)]
#[allow(unsafe_code)]
fn resume_suspended_process(pid: u32) -> std::io::Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessIdOfThread, OpenThread, ResumeThread, THREAD_QUERY_LIMITED_INFORMATION,
        THREAD_SUSPEND_RESUME,
    };

    // SAFETY: `TH32CS_SNAPTHREAD` snapshots system thread IDs; handle is closed before return.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }

    // SAFETY: `dwSize` is initialized to the exact struct size as required by Win32.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;

    let mut primary = None;

    // SAFETY: `snapshot` is valid and `entry.dwSize` is set.
    if unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    loop {
        if entry.th32OwnerProcessID == pid && primary.replace(entry.th32ThreadID).is_some() {
            return Err(std::io::Error::other("ambiguous primary thread"));
        }
        entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        if unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } == 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
                return Err(err);
            }
            break;
        }
    }
    let tid = primary.ok_or_else(|| std::io::Error::other("missing primary thread"))?;
    let thread = unsafe {
        OpenThread(
            THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
            0,
            tid,
        )
    };
    if thread.is_null() {
        return Err(std::io::Error::last_os_error());
    }
    let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
    if unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } != pid {
        return Err(std::io::Error::other("thread owner changed"));
    }
    match unsafe { ResumeThread(thread.as_raw_handle()) } {
        1 => Ok(()),
        u32::MAX => Err(std::io::Error::last_os_error()),
        _ => Err(std::io::Error::other(
            "unexpected primary thread suspend count",
        )),
    }
}

/// Synchronously terminate and reap a failed suspended Windows child process so no orphan remains.
#[cfg(windows)]
fn terminate_and_reap_windows_process(
    process_handle: windows_sys::Win32::Foundation::HANDLE,
) -> Result<(), SessionError> {
    use windows_sys::Win32::Foundation::WAIT_OBJECT_0;
    use windows_sys::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};
    // SAFETY: `process_handle` is owned by `child` and valid for termination + bounded wait.
    #[allow(unsafe_code)]
    unsafe {
        TerminateProcess(process_handle, 1);
        if WaitForSingleObject(process_handle, 5_000) != WAIT_OBJECT_0 {
            return Err(SessionError::StartFailed(
                "could not confirm suspended child termination".into(),
            ));
        }
    }
    Ok(())
}

/// Windows creation flags for supervised Node runtime child processes:
/// - `CREATE_SUSPENDED`: prevents any code execution or descendant spawn before
///   token restriction and Job Object containment are established (W01/W02).
/// - `CREATE_NO_WINDOW`: suppresses console / Windows Terminal window popups.
#[cfg(windows)]
const WINDOWS_SUPERVISED_CREATION_FLAGS: u32 = {
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};
    CREATE_SUSPENDED | CREATE_NO_WINDOW
};

/// Handle to a running supervised OS process tree.
#[derive(Debug)]
pub struct SupervisedProcess {
    child: Child,
    killer: ProcessTreeKiller,
}

impl SupervisedProcess {
    /// Spawn a supervised Node process tree using `spec`.
    ///
    /// Clears inherited environment/secrets, invokes `node -- <entry> ...argv`
    /// without a shell, and establishes process-group (Unix) or Job Object (Windows)
    /// containment before returning.
    pub fn spawn(spec: SpawnSpec) -> Result<Self, SessionError> {
        let mut cmd = Command::from(crate::runtime::node_command(&spec.node_path));
        cmd.arg("--")
            .arg(&spec.entry_path)
            .args(&spec.argv)
            .current_dir(&spec.workspace_dir)
            .env(ENV_IPAB_ENDPOINT, &spec.instance_endpoint)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            // Start suspended so zero application instructions or descendant spawns
            // can execute before Job Object containment is established (W01/W02),
            // and suppress console window creation (CREATE_NO_WINDOW).
            cmd.creation_flags(WINDOWS_SUPERVISED_CREATION_FLAGS)
                .kill_on_drop(true);
        }

        #[cfg(unix)]
        {
            // SAFETY: `setpgid(0, 0)` is async-signal-safe and places the child in its own
            // process group before `execve` runs. Rust's internal CLOEXEC exec-error pipe
            // propagates any `pre_exec` or `execve` failure back to `spawn()`.
            #[allow(unsafe_code)]
            unsafe {
                cmd.pre_exec(|| {
                    if libc::setpgid(0, 0) != 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
        }

        #[cfg(windows)]
        let job = std::sync::Arc::new(WindowsJobObject::create().map_err(|_| {
            SessionError::StartFailed("failed to create Windows Job Object for supervision".into())
        })?);

        #[cfg_attr(not(windows), allow(unused_mut))]
        let mut child = cmd.spawn().map_err(|err| {
            // Never include host paths (`node_path` or `workspace_dir`) in diagnostics (CR-09).
            SessionError::StartFailed(format!(
                "failed to spawn supervised node runtime ({:?})",
                err.kind()
            ))
        })?;

        #[cfg(unix)]
        let killer = ProcessTreeKiller {
            pgid: child.id().map(|id| id as libc::pid_t),
        };

        #[cfg(windows)]
        let killer = {
            let Some(raw) = child.raw_handle() else {
                let _ = child.start_kill();
                return Err(SessionError::StartFailed(
                    "missing process handle after suspended spawn".into(),
                ));
            };
            let proc_handle = raw as windows_sys::Win32::Foundation::HANDLE;
            if restrict_child_file_privileges(proc_handle).is_err() {
                terminate_and_reap_windows_process(proc_handle)?;
                return Err(SessionError::StartFailed(
                    "failed to restrict suspended child file privileges".into(),
                ));
            }
            if job.assign_process(proc_handle).is_err() {
                terminate_and_reap_windows_process(proc_handle)?;
                let _ = job.terminate();
                return Err(SessionError::StartFailed(
                    "failed to assign suspended child process to Job Object".into(),
                ));
            }
            let Some(pid) = child.id() else {
                terminate_and_reap_windows_process(proc_handle)?;
                let _ = job.terminate();
                return Err(SessionError::StartFailed(
                    "missing process id after Job Object assignment".into(),
                ));
            };
            if resume_suspended_process(pid).is_err() {
                let _ = job.terminate();
                terminate_and_reap_windows_process(proc_handle)?;
                return Err(SessionError::StartFailed(
                    "failed to resume suspended child process after Job Object assignment".into(),
                ));
            }
            ProcessTreeKiller { job: Some(job) }
        };

        #[cfg(not(any(unix, windows)))]
        let killer = ProcessTreeKiller {};

        Ok(Self { child, killer })
    }

    /// Cloneable handle for force-killing the process tree while `wait_exit` is pending.
    pub(crate) fn tree_killer(&self) -> ProcessTreeKiller {
        self.killer.clone()
    }

    /// OS process ID of the main supervised child process.
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Take the child `stdin` pipe.
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    /// Take the child `stdout` pipe.
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Take the child `stderr` pipe.
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Force-terminate the entire supervised process tree (SIGKILL group / TerminateJobObject).
    pub fn kill_tree(&self) -> std::io::Result<()> {
        self.killer.kill_tree()
    }

    /// Wait for the main child process to exit (without yet interpreting `forced_kill`).
    pub(crate) async fn wait_status(&mut self) -> std::io::Result<ExitStatus> {
        self.child.wait().await
    }

    /// Reap any surviving descendants in the supervised process tree and convert `status` to `Exit`.
    pub(crate) async fn finalize_exit(
        &self,
        status: std::io::Result<ExitStatus>,
        forced_kill: bool,
    ) -> Exit {
        let _ = self.killer.kill_tree();
        self.killer.wait_group_reaped().await;
        map_exit_status(status, forced_kill)
    }

    /// Await OS-confirmed termination of the main process and clean up any remaining tree members.
    pub async fn wait_exit(&mut self, forced_kill: bool) -> Exit {
        let status = self.child.wait().await;
        self.finalize_exit(status, forced_kill).await
    }
}

fn map_exit_status(status: std::io::Result<ExitStatus>, forced_kill: bool) -> Exit {
    if forced_kill {
        return Exit::Killed;
    }
    let Ok(status) = status else {
        return Exit::Unknown;
    };
    if let Some(code) = status.code() {
        if let Ok(u) = u32::try_from(code) {
            return Exit::Code { code: UInt::new(u) };
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            if let Ok(u) = u32::try_from(sig) {
                return Exit::Signal {
                    signal: UInt::new(u),
                };
            }
        }
    }
    Exit::Unknown
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};
    use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CREATE_SUSPENDED};

    #[test]
    fn windows_supervised_creation_flags_include_no_window_and_suspended() {
        assert_eq!(CREATE_NO_WINDOW, 0x0800_0000);
        assert_ne!(
            WINDOWS_SUPERVISED_CREATION_FLAGS & CREATE_NO_WINDOW,
            0,
            "supervised Windows child processes must set CREATE_NO_WINDOW"
        );
        assert_ne!(
            WINDOWS_SUPERVISED_CREATION_FLAGS & CREATE_SUSPENDED,
            0,
            "supervised Windows child processes must start CREATE_SUSPENDED for Job Object containment"
        );
        assert_eq!(
            WINDOWS_SUPERVISED_CREATION_FLAGS,
            CREATE_SUSPENDED | CREATE_NO_WINDOW
        );
    }

    #[tokio::test]
    async fn windows_supervised_spawn_preserves_pipes_and_job_kill_with_no_window() {
        let runtime = crate::runtime::discover_and_validate_node(
            &crate::runtime::NodeDiscoveryConfig::from_env(None, None),
        )
        .expect("Node >= 22 runtime required for Windows supervision regression test");

        let tmp = tempfile::tempdir().expect("create tempdir");
        let entry = tmp.path().join("index.mjs");
        std::fs::write(
            &entry,
            "process.stdout.write('ready:' + Boolean(process.stdout.isTTY) + '\\n');\n\
             setInterval(() => {}, 60000);\n",
        )
        .expect("write entry script");

        let mut proc = SupervisedProcess::spawn(SpawnSpec {
            node_path: runtime.path,
            entry_path: entry,
            workspace_dir: tmp.path().to_path_buf(),
            argv: vec![],
            instance_endpoint: r"\\.\pipe\ipab-test-no-window".to_string(),
        })
        .expect("spawn supervised Windows child process");

        let stdout = proc.take_stdout().expect("stdout pipe");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut line))
            .await
            .expect("timed out waiting for child stdout")
            .expect("read child stdout");
        assert_eq!(line, "ready:false\n");

        proc.kill_tree().expect("terminate Job Object");
        let exit = tokio::time::timeout(Duration::from_secs(5), proc.wait_exit(true))
            .await
            .expect("timed out waiting for child exit");
        assert_eq!(exit, Exit::Killed);
    }
}
