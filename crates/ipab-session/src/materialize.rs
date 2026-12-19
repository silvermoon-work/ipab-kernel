//! Safe private read-only `.mjs` Bundle materialization (§5.1).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use ipab_protocol::{MAX_BUNDLE_PATH_UTF16_UNITS, MAX_PATH_SEGMENTS, MAX_PATH_SEGMENT_BYTES};
use unicode_normalization::UnicodeNormalization;

use crate::error::SessionError;
use crate::traits::{ProgramEntry, ProgramEntryKind};

/// RAII handle to a materialized read-only runtime workspace.
///
/// Dropping the workspace removes all materialized files and directories
/// (restoring write permissions as needed on read-only entries).
#[derive(Debug)]
pub struct MaterializedWorkspace {
    root_dir: PathBuf,
    entry_file: PathBuf,
    cleaned: bool,
}

impl MaterializedWorkspace {
    /// Root directory of the private materialized Bundle workspace.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }

    /// Absolute path to the validated `.mjs` entry file inside `root_dir`.
    pub fn entry_file(&self) -> &Path {
        &self.entry_file
    }

    /// Explicitly remove the materialized workspace and all its contents.
    pub fn cleanup(mut self) -> std::io::Result<()> {
        self.cleaned = true;
        remove_readonly_tree(&self.root_dir)
    }
}

impl Drop for MaterializedWorkspace {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            let _ = remove_readonly_tree(&self.root_dir);
        }
    }
}

/// Check if a filename stem (before the first `.`) is a Windows/OS reserved device name.
fn is_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Validate a Bundle-relative path and return its clean path segments.
fn validate_rel_path(rel_path: &str) -> Result<Vec<String>, SessionError> {
    if rel_path.is_empty() {
        return Err(SessionError::InvalidProgram(
            "program bundle path must not be empty".into(),
        ));
    }
    if rel_path.starts_with('/') || rel_path.ends_with('/') {
        return Err(SessionError::InvalidProgram(
            "program bundle path must be relative without leading/trailing slash".into(),
        ));
    }
    if rel_path.contains('\\') {
        return Err(SessionError::InvalidProgram(
            "program bundle path must not contain backslashes".into(),
        ));
    }
    if rel_path.encode_utf16().count() > MAX_BUNDLE_PATH_UTF16_UNITS {
        return Err(SessionError::InvalidProgram(
            "program bundle path exceeds 1024 UTF-16 code units".into(),
        ));
    }

    let mut segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(SessionError::InvalidProgram(
                "program bundle path contains forbidden or empty segment".into(),
            ));
        }
        if seg.len() > MAX_PATH_SEGMENT_BYTES {
            return Err(SessionError::InvalidProgram(
                "program bundle path segment exceeds 255 bytes".into(),
            ));
        }
        if seg.ends_with('.') || seg.ends_with(' ') {
            return Err(SessionError::InvalidProgram(
                "program bundle path segment must not end with dot or space".into(),
            ));
        }
        for ch in seg.chars() {
            if ch == '\0'
                || (ch as u32) < 0x20
                || ch == '\x7f'
                || matches!(ch, ':' | '*' | '?' | '"' | '<' | '>' | '|')
            {
                return Err(SessionError::InvalidProgram(
                    "program bundle path contains forbidden character".into(),
                ));
            }
        }
        if is_reserved_device_name(seg) {
            return Err(SessionError::InvalidProgram(
                "program bundle path contains OS reserved name".into(),
            ));
        }
        segments.push(seg.to_string());
    }

    if segments.len() > MAX_PATH_SEGMENTS {
        return Err(SessionError::InvalidProgram(
            "program bundle path exceeds maximum segment count".into(),
        ));
    }

    Ok(segments)
}

/// Normalize a path segment for cross-platform case-folding and Unicode NFC/NFD collision detection.
fn fold_segment(seg: &str) -> String {
    seg.nfc().collect::<String>().to_lowercase()
}

/// Validate a Bundle-relative `.mjs` entry path and return its normalized path segments.
///
/// Rejects non-`.mjs` entries, absolute paths, drive prefixes, `..`/`.` traversal,
/// NUL/control characters, and OS reserved names.
pub fn validate_entry_path(entry: &str) -> Result<Vec<String>, SessionError> {
    let segs = validate_rel_path(entry)?;
    let last = segs
        .last()
        .ok_or_else(|| SessionError::InvalidProgram("empty entry path".into()))?;
    if !last.ends_with(".mjs") || last == ".mjs" {
        return Err(SessionError::InvalidProgram(
            "executable bundle entry must be a .mjs file".into(),
        ));
    }
    Ok(segs)
}

/// Validate all Bundle entries before touching the filesystem.
///
/// Rejects symlinks/link-like entries, traversal/absolute paths, reserved names,
/// case-folding and Unicode NFC/NFD collisions, and missing or non-file entry targets.
pub fn validate_program_entries(
    entry_path: &str,
    entries: &[ProgramEntry],
) -> Result<(), SessionError> {
    let entry_segs = validate_entry_path(entry_path)?;
    let canonical_entry = entry_segs.join("/");

    // Each prefix must have one spelling, even for implicit directories.
    let mut seen_entries = HashMap::with_capacity(entries.len());
    let mut entry_found_as_file = false;

    for item in entries {
        if matches!(item.kind, ProgramEntryKind::Symlink(_)) {
            return Err(SessionError::InvalidProgram(
                "symlinks are forbidden in executable bundles".into(),
            ));
        }

        let segs = validate_rel_path(&item.rel_path)?;
        let is_dir = matches!(item.kind, ProgramEntryKind::Directory);

        let mut prefix = String::new();
        for (i, segment) in segs.iter().enumerate() {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(&fold_segment(segment));
            let explicit = i + 1 == segs.len();
            let directory = !explicit || is_dir;
            let (spelling, was_dir, declared) = seen_entries
                .entry(prefix.clone())
                .or_insert_with(|| (segment.clone(), directory, false));
            if spelling != segment || *was_dir != directory || (explicit && *declared) {
                return Err(SessionError::InvalidProgram(
                    "duplicate or conflicting path in bundle".into(),
                ));
            }
            *declared |= explicit;
        }

        if !is_dir && segs.join("/") == canonical_entry {
            entry_found_as_file = true;
        }
    }

    if !entry_found_as_file {
        return Err(SessionError::InvalidProgram(
            "bundle entry path is missing or not a regular file".into(),
        ));
    }

    Ok(())
}

/// Materialize a validated `.mjs` Bundle into a private read-only directory under `base_dir`.
///
/// Rejects unsafe or symlinked pre-existing paths and leaves no partial workspace on failure.
pub fn materialize_readonly(
    base_dir: &Path,
    entry_path: &str,
    entries: &[ProgramEntry],
) -> Result<MaterializedWorkspace, SessionError> {
    validate_program_entries(entry_path, entries)?;

    // Reject missing, non-directory, or symlinked base_dir without leaking host paths.
    let meta = fs::symlink_metadata(base_dir).map_err(|_| {
        SessionError::StorageFailure("workspace root directory is unavailable".into())
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SessionError::InvalidProgram(
            "workspace root must be a real directory, not a symlink".into(),
        ));
    }

    let root_name = format!("session-{}", uuid::Uuid::new_v4());
    let root_dir = base_dir.join(root_name);
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(&root_dir).map_err(|_| {
        SessionError::StorageFailure("failed to create private session workspace".into())
    })?;

    let workspace = MaterializedWorkspace {
        entry_file: root_dir.join(entry_path),
        root_dir,
        cleaned: false,
    };
    populate_and_lock(&workspace.root_dir, entries)?;

    Ok(workspace)
}

fn populate_and_lock(root_dir: &Path, entries: &[ProgramEntry]) -> Result<(), SessionError> {
    let mut created_dirs: Vec<PathBuf> = Vec::new();
    let mut created_files: Vec<PathBuf> = Vec::new();

    // First create explicit directories
    for item in entries {
        if matches!(item.kind, ProgramEntryKind::Directory) {
            let dir_path = join_validated(root_dir, &item.rel_path)?;
            create_dir_chain(root_dir, &dir_path, &mut created_dirs)?;
        }
    }

    // Next create regular files (and any implicit parent directories)
    for item in entries {
        if let ProgramEntryKind::File(bytes) = &item.kind {
            let file_path = join_validated(root_dir, &item.rel_path)?;
            if let Some(parent) = file_path.parent() {
                if parent != root_dir {
                    create_dir_chain(root_dir, parent, &mut created_dirs)?;
                }
            }
            fs::write(&file_path, bytes).map_err(|_| {
                SessionError::StorageFailure("failed to write materialized program file".into())
            })?;
            created_files.push(file_path);
        }
    }

    // Lock files read-only first
    for file in &created_files {
        set_readonly_file(file).map_err(|_| {
            SessionError::StorageFailure("failed to mark program file read-only".into())
        })?;
    }

    // Lock directories read-only deepest-first, then root_dir last
    created_dirs.sort_by_key(|a| std::cmp::Reverse(a.components().count()));
    created_dirs.dedup();
    for dir in &created_dirs {
        set_readonly_dir(dir).map_err(|_| {
            SessionError::StorageFailure("failed to mark program directory read-only".into())
        })?;
    }
    set_readonly_dir(root_dir).map_err(|e| {
        SessionError::StorageFailure(format!(
            "failed to mark session workspace read-only ({:?}, OS code {:?})",
            e.kind(),
            e.raw_os_error()
        ))
    })?;

    Ok(())
}

fn join_validated(root_dir: &Path, rel_path: &str) -> Result<PathBuf, SessionError> {
    let segs = validate_rel_path(rel_path)?;
    let mut path = root_dir.to_path_buf();
    for seg in segs {
        path.push(seg);
    }
    Ok(path)
}

fn create_dir_chain(
    root_dir: &Path,
    target: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<(), SessionError> {
    let rel = target
        .strip_prefix(root_dir)
        .map_err(|_| SessionError::InvalidProgram("workspace path escape detected".into()))?;
    let mut cur = root_dir.to_path_buf();
    for comp in rel.components() {
        cur.push(comp);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                    return Err(SessionError::InvalidProgram(
                        "unsafe non-directory or symlink encountered in workspace".into(),
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|_| {
                    SessionError::StorageFailure(
                        "failed to create materialized program directory".into(),
                    )
                })?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&cur, fs::Permissions::from_mode(0o700));
                }
                created_dirs.push(cur.clone());
            }
            Err(_) => {
                return Err(SessionError::StorageFailure(
                    "failed to inspect materialized program directory".into(),
                ));
            }
        }
    }
    Ok(())
}

fn set_readonly_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o444))
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
    }
}

fn set_readonly_dir(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o500))
    }
    #[cfg(windows)]
    {
        restrict_directory_creation(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

// FILE_ATTRIBUTE_READONLY does not prevent adding files to a Windows directory.
// Grant the owner read/traverse and cleanup rights, but no creation rights.
// Only files inherit full access, so their read-only attributes can be cleared.
#[cfg(windows)]
#[allow(unsafe_code)]
fn restrict_directory_creation(path: &Path) -> std::io::Result<()> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetSecurityDescriptorDacl, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, WRITE_DAC,
    };

    let dir = fs::OpenOptions::new()
        .access_mode(FILE_GENERIC_READ | WRITE_DAC)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    // Deny FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY to everyone. Owner gets
    // read, execute, delete, WRITE_DAC, and FILE_WRITE_ATTRIBUTES.
    let sddl: Vec<_> = "D:P(D;;0x00000006;;;WD)(A;;0x001701a9;;;OW)(A;OIIO;FA;;;OW)\0"
        .encode_utf16()
        .collect();
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: The SDDL is NUL-terminated. The descriptor is allocated by
    // Windows and owns the DACL until SetSecurityInfo returns on the open dir.
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut dacl = std::ptr::null_mut();
        let mut present = 0;
        let mut defaulted = 0;
        let ok = GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted);
        if ok == 0 || present == 0 || dacl.is_null() {
            LocalFree(descriptor);
            return Err(std::io::Error::other("invalid workspace DACL"));
        }
        let status = SetSecurityInfo(
            dir.as_raw_handle(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            dacl,
            std::ptr::null_mut(),
        );
        LocalFree(descriptor);
        if status != 0 {
            return Err(std::io::Error::from_raw_os_error(status as i32));
        }
    }
    // Test actual creation, not a directory handle with backup semantics.
    // A successful probe fails materialization and is removed by workspace Drop.
    let probe = path.join(uuid::Uuid::new_v4().to_string());
    match fs::File::create_new(&probe) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(()),
        Err(e) => Err(e),
        Ok(_) => Err(std::io::Error::other("workspace still writable")),
    }
}

/// Restore write permissions top-down and remove `root` and all its contents.
fn remove_readonly_tree(root: &Path) -> std::io::Result<()> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_dir() {
                restore_writable_recursive(root)?;
                fs::remove_dir_all(root)
            } else {
                restore_writable_file(root)?;
                fs::remove_file(root)
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn restore_writable_recursive(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    #[cfg(not(unix))]
    {
        let _ = restore_writable_file(dir);
    }

    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            restore_writable_recursive(&path)?;
        } else {
            let _ = restore_writable_file(&path);
        }
    }
    Ok(())
}

fn restore_writable_file(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        // Non-Unix only; clear Windows read-only attribute.
        perms.set_readonly(false);
        fs::set_permissions(path, perms)
    }
}
