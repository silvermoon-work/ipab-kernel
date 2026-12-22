//! Deterministic local Node.js >= 22 LTS discovery and validation (Phase 6.5 / Decision #9).
//!
//! Precedence order (strictly binding for explicit overrides):
//! 1. Explicit CLI flag (`--node-bin`)
//! 2. Environment override (`IPAB_NODE_BIN`)
//! 3. Managed install path (`<state-dir>/runtime/node[.exe]`)
//! 4. `node` on `PATH`
//!
//! Never silently downloads or executes a remote runtime, and never silently
//! falls back past an invalid explicit override.

use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use thiserror::Error;

/// Minimum supported Node.js major version (Node.js 22 LTS baseline).
pub const MIN_NODE_MAJOR_VERSION: u64 = 22;

/// Environment variable for explicitly overriding the Node.js binary path.
pub const ENV_IPAB_NODE_BIN: &str = "IPAB_NODE_BIN";

/// Parsed Node.js semantic version (`v<major>.<minor>.<patch>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct NodeVersion {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
}

impl fmt::Display for NodeVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Source tier that supplied a candidate Node.js executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeDiscoverySource {
    CliOverride,
    EnvOverride,
    ManagedInstall,
    SystemPath,
}

impl fmt::Display for NodeDiscoverySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NodeDiscoverySource::CliOverride => write!(f, "--node-bin"),
            NodeDiscoverySource::EnvOverride => write!(f, "{ENV_IPAB_NODE_BIN}"),
            NodeDiscoverySource::ManagedInstall => write!(f, "managed runtime"),
            NodeDiscoverySource::SystemPath => write!(f, "PATH"),
        }
    }
}

/// Validated Node.js runtime ready for supervised `.mjs` App launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNodeRuntime {
    pub path: PathBuf,
    pub version: NodeVersion,
    pub source: NodeDiscoverySource,
}

/// Inputs for deterministic local Node.js runtime discovery.
#[derive(Debug, Clone, Default)]
pub struct NodeDiscoveryConfig {
    /// Highest-priority CLI override (`--node-bin`).
    pub cli_node_bin: Option<PathBuf>,
    /// Second-priority environment override (`IPAB_NODE_BIN`).
    pub env_node_bin: Option<PathBuf>,
    /// Third-priority managed runtime directory (e.g. `<state-dir>/runtime`).
    pub managed_dir: Option<PathBuf>,
    /// Fourth-priority `PATH` environment value.
    pub search_path: Option<OsString>,
}

impl NodeDiscoveryConfig {
    /// Build a discovery configuration from explicit CLI/managed settings and the current process environment.
    pub fn from_env(cli_node_bin: Option<PathBuf>, managed_dir: Option<PathBuf>) -> Self {
        let env_node_bin = std::env::var_os(ENV_IPAB_NODE_BIN).map(PathBuf::from);
        let search_path = std::env::var_os("PATH");
        Self {
            cli_node_bin,
            env_node_bin,
            managed_dir,
            search_path,
        }
    }
}

/// Fail-closed errors returned when no valid Node.js >= 22 LTS runtime can be resolved.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NodeRuntimeError {
    #[error(
        "no supported Node.js >= {min_major} LTS runtime found; install Node.js {min_major}+ LTS \
         or configure `--node-bin <PATH>` / `{ENV_IPAB_NODE_BIN}`"
    )]
    NotFound { min_major: u64 },

    #[error(
        "Node.js runtime from {origin} is not usable ({reason}); install Node.js >= \
         {MIN_NODE_MAJOR_VERSION} LTS or point `--node-bin` / `{ENV_IPAB_NODE_BIN}` to a valid executable"
    )]
    InvalidExecutable {
        origin: NodeDiscoverySource,
        reason: String,
    },

    #[error(
        "Node.js {found} from {origin} is unsupported (minimum required: v{min_major}.0.0 LTS); \
         upgrade to Node.js >= {min_major} LTS or configure `--node-bin` / `{ENV_IPAB_NODE_BIN}`"
    )]
    UnsupportedVersion {
        origin: NodeDiscoverySource,
        found: NodeVersion,
        min_major: u64,
    },

    #[error(
        "unable to parse Node.js version output from {origin}; verify the selected binary is \
         Node.js >= {MIN_NODE_MAJOR_VERSION} LTS"
    )]
    UnparseableVersion { origin: NodeDiscoverySource },
}

impl NodeRuntimeError {
    /// Wire-safe actionable remediation message (never embeds raw host filesystem paths).
    pub fn wire_message(&self) -> String {
        self.to_string()
    }
}

/// Platform-appropriate executable filename for the Node.js binary.
pub fn node_binary_filename() -> &'static str {
    #[cfg(windows)]
    {
        "node.exe"
    }
    #[cfg(not(windows))]
    {
        "node"
    }
}

/// Strictly parse `node --version` output of the form `v<major>.<minor>.<patch>`
/// with at most one LF or CRLF line ending.
pub fn parse_node_version(output: &str) -> Option<NodeVersion> {
    let line = output
        .strip_suffix("\r\n")
        .or_else(|| output.strip_suffix('\n'))
        .unwrap_or(output);
    let core = line.strip_prefix('v')?;
    let mut parts = core.split('.');
    let major_s = parts.next()?;
    let minor_s = parts.next()?;
    let patch_s = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_num = |s: &str| -> Option<u64> {
        if s.is_empty()
            || (s.len() > 1 && s.starts_with('0'))
            || !s.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        s.parse::<u64>().ok()
    };
    Some(NodeVersion {
        major: parse_num(major_s)?,
        minor: parse_num(minor_s)?,
        patch: parse_num(patch_s)?,
    })
}

fn check_executable_file(path: &Path, origin: NodeDiscoverySource) -> Result<(), NodeRuntimeError> {
    let meta = fs::metadata(path).map_err(|err| NodeRuntimeError::InvalidExecutable {
        origin,
        reason: format!("binary not accessible ({:?})", err.kind()),
    })?;
    if !meta.is_file() {
        return Err(NodeRuntimeError::InvalidExecutable {
            origin,
            reason: "path is not a regular file".into(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o111 == 0 {
            return Err(NodeRuntimeError::InvalidExecutable {
                origin,
                reason: "binary is not executable".into(),
            });
        }
    }
    Ok(())
}

/// Windows process creation flags for short-lived Node probes (`node --version`).
#[cfg(windows)]
const WINDOWS_NODE_CREATION_FLAGS: u32 = windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;

/// Keep the version probe and launched runtime on the same minimal OS environment.
pub(crate) fn node_command(path: &Path) -> Command {
    let mut cmd = Command::new(path);
    cmd.env_clear();
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        if let Some(root) = std::env::var_os("SystemRoot") {
            cmd.env("SystemRoot", root);
        }
        cmd.creation_flags(WINDOWS_NODE_CREATION_FLAGS);
    }
    cmd
}

/// Validate that `path` is an executable Node.js binary reporting version >= 22.
pub fn validate_node_binary(
    path: &Path,
    origin: NodeDiscoverySource,
) -> Result<ResolvedNodeRuntime, NodeRuntimeError> {
    if matches!(
        origin,
        NodeDiscoverySource::CliOverride | NodeDiscoverySource::EnvOverride
    ) && !path.is_absolute()
    {
        return Err(NodeRuntimeError::InvalidExecutable {
            origin,
            reason: "configure an absolute executable path".into(),
        });
    }
    let path = std::path::absolute(path).map_err(|_| NodeRuntimeError::InvalidExecutable {
        origin,
        reason: "cannot resolve executable path".into(),
    })?;
    check_executable_file(&path, origin)?;
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
    {
        return Err(NodeRuntimeError::InvalidExecutable {
            origin,
            reason: "expected a native .exe file".into(),
        });
    }

    let output = node_command(&path)
        .arg("--version")
        .output()
        .map_err(|err| NodeRuntimeError::InvalidExecutable {
            origin,
            reason: format!("version probe failed to execute ({:?})", err.kind()),
        })?;
    if !output.status.success() {
        return Err(NodeRuntimeError::InvalidExecutable {
            origin,
            reason: "version probe exited with non-zero status".into(),
        });
    }
    let stdout = String::from_utf8(output.stdout)
        .map_err(|_| NodeRuntimeError::UnparseableVersion { origin })?;
    let version =
        parse_node_version(&stdout).ok_or(NodeRuntimeError::UnparseableVersion { origin })?;
    if version.major < MIN_NODE_MAJOR_VERSION {
        return Err(NodeRuntimeError::UnsupportedVersion {
            origin,
            found: version,
            min_major: MIN_NODE_MAJOR_VERSION,
        });
    }
    Ok(ResolvedNodeRuntime {
        path,
        version,
        source: origin,
    })
}

/// Discover and validate the local Node.js >= 22 LTS runtime using deterministic precedence:
/// `--node-bin` -> `IPAB_NODE_BIN` -> managed install path -> `node` on `PATH`.
pub fn discover_and_validate_node(
    config: &NodeDiscoveryConfig,
) -> Result<ResolvedNodeRuntime, NodeRuntimeError> {
    // 1. Explicit CLI override is binding: never fall back past an invalid override.
    if let Some(ref cli_path) = config.cli_node_bin {
        return validate_node_binary(cli_path, NodeDiscoverySource::CliOverride);
    }

    // 2. Explicit environment override is binding: never fall back past an invalid override.
    if let Some(ref env_path) = config.env_node_bin {
        return validate_node_binary(env_path, NodeDiscoverySource::EnvOverride);
    }

    // 3. Managed install path (`<managed_dir>/node[.exe]`).
    if let Some(ref managed_dir) = config.managed_dir {
        let candidate = managed_dir.join(node_binary_filename());
        match fs::symlink_metadata(&candidate) {
            Ok(_) => return validate_node_binary(&candidate, NodeDiscoverySource::ManagedInstall),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(NodeRuntimeError::InvalidExecutable {
                    origin: NodeDiscoverySource::ManagedInstall,
                    reason: format!("managed runtime inaccessible ({:?})", err.kind()),
                });
            }
        }
    }

    // 4. `node` on `PATH` (without shell invocation).
    if let Some(ref path_env) = config.search_path {
        for dir in std::env::split_paths(path_env) {
            let candidate = dir.join(node_binary_filename());
            if !matches!(fs::symlink_metadata(&candidate), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            {
                return validate_node_binary(&candidate, NodeDiscoverySource::SystemPath);
            }
        }
    }

    Err(NodeRuntimeError::NotFound {
        min_major: MIN_NODE_MAJOR_VERSION,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_node_version_accepts_stable_releases() {
        assert_eq!(
            parse_node_version("v22.0.0\n"),
            Some(NodeVersion {
                major: 22,
                minor: 0,
                patch: 0
            })
        );
        assert_eq!(
            parse_node_version("v24.1.0\r\n"),
            Some(NodeVersion {
                major: 24,
                minor: 1,
                patch: 0
            })
        );
        assert_eq!(
            parse_node_version("v20.18.0"),
            Some(NodeVersion {
                major: 20,
                minor: 18,
                patch: 0
            })
        );
    }

    #[test]
    fn parse_node_version_rejects_malformed_and_misleading_outputs() {
        for bad in [
            "",
            "   ",
            "22.0.0",
            "v22",
            "v22.0",
            "v22.0.0.1",
            "node v22.0.0",
            "v22.0.0 extra",
            "v22.0.0-",
            "v22.0.0-rc.1",
            "v022.0.0",
            " v22.0.0",
            "v22.0.0\n\n",
            "v22.0.0 ",
            "v22.a.0",
            "garbage",
            "v-22.0.0",
        ] {
            assert_eq!(
                parse_node_version(bad),
                None,
                "expected parse_node_version({bad:?}) to fail"
            );
        }
    }

    #[cfg(unix)]
    fn write_mock_node(dir: &Path, name: &str, script_body: &str, executable: bool) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join(name);
        fs::write(&path, script_body).expect("write mock node script");
        let mode = if executable { 0o755 } else { 0o644 };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod mock node");
        path
    }

    #[cfg(unix)]
    #[test]
    fn discovery_precedence_cli_over_env_over_managed_over_path() {
        let tmp = tempfile::tempdir().unwrap();
        let cli_dir = tmp.path().join("cli");
        let env_dir = tmp.path().join("env");
        let managed_dir = tmp.path().join("managed");
        let path_dir = tmp.path().join("path");
        for d in [&cli_dir, &env_dir, &managed_dir, &path_dir] {
            fs::create_dir_all(d).unwrap();
        }

        let cli_bin = write_mock_node(&cli_dir, "node", "#!/bin/sh\necho v24.1.0\n", true);
        let env_bin = write_mock_node(&env_dir, "node", "#!/bin/sh\necho v23.5.0\n", true);
        let managed_bin = write_mock_node(&managed_dir, "node", "#!/bin/sh\necho v22.14.0\n", true);
        let path_bin = write_mock_node(&path_dir, "node", "#!/bin/sh\necho v22.0.0\n", true);

        // 1. CLI wins over all
        let res = discover_and_validate_node(&NodeDiscoveryConfig {
            cli_node_bin: Some(cli_bin.clone()),
            env_node_bin: Some(env_bin.clone()),
            managed_dir: Some(managed_dir.clone()),
            search_path: Some(path_dir.as_os_str().to_os_string()),
        })
        .unwrap();
        assert_eq!(res.source, NodeDiscoverySource::CliOverride);
        assert_eq!(res.path, cli_bin);
        assert_eq!(res.version.major, 24);

        // 2. Env wins when CLI is absent
        let res = discover_and_validate_node(&NodeDiscoveryConfig {
            cli_node_bin: None,
            env_node_bin: Some(env_bin.clone()),
            managed_dir: Some(managed_dir.clone()),
            search_path: Some(path_dir.as_os_str().to_os_string()),
        })
        .unwrap();
        assert_eq!(res.source, NodeDiscoverySource::EnvOverride);
        assert_eq!(res.path, env_bin);
        assert_eq!(res.version.major, 23);

        // 3. Managed wins when CLI and Env are absent
        let res = discover_and_validate_node(&NodeDiscoveryConfig {
            cli_node_bin: None,
            env_node_bin: None,
            managed_dir: Some(managed_dir.clone()),
            search_path: Some(path_dir.as_os_str().to_os_string()),
        })
        .unwrap();
        assert_eq!(res.source, NodeDiscoverySource::ManagedInstall);
        assert_eq!(res.path, managed_bin);
        assert_eq!(res.version.minor, 14);

        // 4. PATH wins when managed dir has no node binary
        let empty_managed = tmp.path().join("empty-managed");
        fs::create_dir_all(&empty_managed).unwrap();
        let res = discover_and_validate_node(&NodeDiscoveryConfig {
            cli_node_bin: None,
            env_node_bin: None,
            managed_dir: Some(empty_managed),
            search_path: Some(path_dir.as_os_str().to_os_string()),
        })
        .unwrap();
        assert_eq!(res.source, NodeDiscoverySource::SystemPath);
        assert_eq!(res.path, path_bin);
        assert_eq!(res.version.major, 22);
    }

    #[cfg(unix)]
    #[test]
    fn invalid_explicit_override_fails_closed_without_falling_back() {
        let tmp = tempfile::tempdir().unwrap();
        let valid_dir = tmp.path().join("valid");
        fs::create_dir_all(&valid_dir).unwrap();
        let valid_bin = write_mock_node(&valid_dir, "node", "#!/bin/sh\necho v22.0.0\n", true);

        let err = discover_and_validate_node(&NodeDiscoveryConfig {
            cli_node_bin: Some(tmp.path().join("does-not-exist")),
            env_node_bin: Some(valid_bin),
            managed_dir: None,
            search_path: Some(valid_dir.as_os_str().to_os_string()),
        })
        .unwrap_err();
        assert!(matches!(
            err,
            NodeRuntimeError::InvalidExecutable {
                origin: NodeDiscoverySource::CliOverride,
                ..
            }
        ));
        assert!(!err.wire_message().contains("does-not-exist"));
        let err = discover_and_validate_node(&NodeDiscoveryConfig {
            env_node_bin: Some(PathBuf::new()),
            managed_dir: Some(valid_dir),
            ..Default::default()
        })
        .unwrap_err();
        assert!(matches!(
            err,
            NodeRuntimeError::InvalidExecutable {
                origin: NodeDiscoverySource::EnvOverride,
                ..
            }
        ));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_node_below_22_non_executable_directory_and_garbage_version() {
        let tmp = tempfile::tempdir().unwrap();

        let v20 = write_mock_node(tmp.path(), "node20", "#!/bin/sh\necho v20.18.0\n", true);
        let err20 = validate_node_binary(&v20, NodeDiscoverySource::CliOverride).unwrap_err();
        assert!(matches!(
            err20,
            NodeRuntimeError::UnsupportedVersion {
                found: NodeVersion {
                    major: 20,
                    minor: 18,
                    patch: 0
                },
                min_major: 22,
                ..
            }
        ));

        let v18 = write_mock_node(tmp.path(), "node18", "#!/bin/sh\necho v18.20.0\n", true);
        assert!(matches!(
            validate_node_binary(&v18, NodeDiscoverySource::SystemPath),
            Err(NodeRuntimeError::UnsupportedVersion { .. })
        ));

        let garbage = write_mock_node(
            tmp.path(),
            "garbage",
            "#!/bin/sh\necho not-a-version\n",
            true,
        );
        assert!(matches!(
            validate_node_binary(&garbage, NodeDiscoverySource::CliOverride),
            Err(NodeRuntimeError::UnparseableVersion { .. })
        ));

        let non_exec = write_mock_node(tmp.path(), "noexec", "#!/bin/sh\necho v22.0.0\n", false);
        assert!(matches!(
            validate_node_binary(&non_exec, NodeDiscoverySource::CliOverride),
            Err(NodeRuntimeError::InvalidExecutable { .. })
        ));

        // Directory in place of binary
        assert!(matches!(
            validate_node_binary(tmp.path(), NodeDiscoverySource::CliOverride),
            Err(NodeRuntimeError::InvalidExecutable { .. })
        ));
    }

    #[test]
    fn missing_runtime_fails_closed_with_actionable_guidance() {
        let err = discover_and_validate_node(&NodeDiscoveryConfig {
            cli_node_bin: None,
            env_node_bin: None,
            managed_dir: None,
            search_path: Some(OsString::new()),
        })
        .unwrap_err();
        assert_eq!(err, NodeRuntimeError::NotFound { min_major: 22 });
        let msg = err.wire_message();
        assert!(msg.contains("Node.js >= 22"));
        assert!(msg.contains("--node-bin"));
        assert!(msg.contains(ENV_IPAB_NODE_BIN));
    }

    #[cfg(windows)]
    #[test]
    fn windows_node_command_uses_create_no_window() {
        assert_eq!(
            WINDOWS_NODE_CREATION_FLAGS, 0x0800_0000,
            "Windows node probes must set CREATE_NO_WINDOW (0x08000000)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn paths_with_spaces_are_executed_without_shell_interpretation() {
        let tmp = tempfile::tempdir().unwrap();
        let spaced = tmp.path().join("dir with spaces");
        fs::create_dir_all(&spaced).unwrap();
        let bin = write_mock_node(&spaced, "node", "#!/bin/sh\necho v22.5.1\n", true);
        let res = validate_node_binary(&bin, NodeDiscoverySource::CliOverride).unwrap();
        assert_eq!(res.path, bin);
        assert_eq!(
            res.version,
            NodeVersion {
                major: 22,
                minor: 5,
                patch: 1
            }
        );
    }
}
