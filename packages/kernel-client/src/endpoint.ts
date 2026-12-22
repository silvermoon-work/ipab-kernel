import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";

/**
 * Compute `stateHash = lowerHex(SHA-256(UTF8(canonicalDir)))[0:32]` (128-bit prefix),
 * matching `crates/ipab-kernel/src/ipc.rs::compute_state_hash` byte-for-byte.
 */
export function computeStateHash(canonicalDir: string): string {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(canonicalDir, "utf8"))
    .digest("hex")
    .slice(0, 32);
}

/**
 * Compute `sidHash = lowerHex(SHA-256(UTF8(userSid)))` (full 64-char SHA-256 hex),
 * matching `crates/ipab-kernel/src/ipc.rs::current_user_sid_hash` byte-for-byte.
 */
export function computeSidHash(userSid: string): string {
  return crypto
    .createHash("sha256")
    .update(Buffer.from(userSid, "utf8"))
    .digest("hex");
}

export interface UnixEndpointOptions {
  platform: string;
  euid: number;
  runUserExists: boolean;
}

/**
 * Pure deterministic Unix Domain Socket endpoint derivation matching `ipc.rs::derive_endpoint`.
 */
export function deriveUnixEndpoint(canonicalDir: string, options: UnixEndpointOptions): string {
  const stateHash = computeStateHash(canonicalDir);
  let sockPath: string;
  let maxLen: number;

  if (options.platform === "darwin") {
    sockPath = `/private/tmp/ipab-${options.euid}/${stateHash}.sock`;
    maxLen = 104;
  } else if (options.platform === "linux") {
    const base = options.runUserExists
      ? `/run/user/${options.euid}/ipab`
      : `/tmp/ipab-${options.euid}`;
    sockPath = `${base}/${stateHash}.sock`;
    maxLen = 108;
  } else {
    sockPath = `/tmp/ipab-${options.euid}/${stateHash}.sock`;
    maxLen = 104;
  }

  if (Buffer.byteLength(sockPath, "utf8") + 1 > maxLen) {
    throw new Error(
      `Derived Unix socket path exceeds platform sun_path limit (${maxLen} bytes): ${sockPath}`
    );
  }
  return sockPath;
}

/**
 * Pure deterministic Windows Named Pipe endpoint derivation matching `ipc.rs::derive_endpoint`.
 * Format: `\\.\pipe\ipab-<sidHash>-<stateHash>` where `sidHash` is full 64-char hex.
 */
export function deriveWindowsEndpoint(canonicalDir: string, userSid: string): string {
  const stateHash = computeStateHash(canonicalDir);
  const sidHash = computeSidHash(userSid);
  return `\\\\.\\pipe\\ipab-${sidHash}-${stateHash}`;
}

function queryWindowsCanonicalAndSid(stateDir: string): { canonical: string; sid: string } {
  // Uses Win32 GetFinalPathNameByHandleW(FILE_NAME_NORMALIZED | VOLUME_NAME_GUID)
  // and current process user SID to match Rust `crates/ipab-kernel/src/ipc.rs` byte-for-byte.
  const psScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false, $true)
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class IpabWin32 {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr CreateFileW(
        string lpFileName, uint dwDesiredAccess, uint dwShareMode,
        IntPtr lpSecurityAttributes, uint dwCreationDisposition,
        uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern uint GetFinalPathNameByHandleW(
        IntPtr hFile, StringBuilder lpszFilePath, uint cchFilePath, uint dwFlags);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);
}
"@
$dir = $env:IPAB_STATE_DIR_INPUT
# FILE_GENERIC_READ, as in Rust (0x80000000 is a negative Int32 in Windows PowerShell).
$h = [IpabWin32]::CreateFileW($dir, 0x120089, 7, [IntPtr]::Zero, 3, 0x02000000, [IntPtr]::Zero)
if ($h -eq [IntPtr](-1)) { throw "Failed to open Windows state directory handle" }
try {
    $flags = 0x1 # FILE_NAME_NORMALIZED (0x0) | VOLUME_NAME_GUID (0x1)
    $need = [IpabWin32]::GetFinalPathNameByHandleW($h, $null, 0, $flags)
    if ($need -eq 0) { throw "GetFinalPathNameByHandleW failed" }
    $sb = New-Object System.Text.StringBuilder ([int]$need)
    $written = [IpabWin32]::GetFinalPathNameByHandleW($h, $sb, $need, $flags)
    if ($written -eq 0 -or $written -ge $need) { throw "GetFinalPathNameByHandleW returned invalid length" }
    $canon = $sb.ToString(0, [int]$written)
    if ($canon.EndsWith('\\') -and -not $canon.EndsWith('}\\')) {
        $canon = $canon.TrimEnd('\\')
    }
    $sid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    [Console]::WriteLine($canon + "\`n" + $sid)
} finally {
    [void][IpabWin32]::CloseHandle($h)
}
`;
  const stdout = execFileSync(
    "powershell.exe",
    ["-NoProfile", "-NonInteractive", "-Command", psScript],
    {
      encoding: "utf8",
      windowsHide: true,
      env: { ...process.env, IPAB_STATE_DIR_INPUT: stateDir },
    }
  ).trim();
  const lines = stdout.split(/\r?\n/);
  const canonical = lines[0];
  const sid = lines[1];
  if (!canonical || !sid) {
    throw new Error("Failed to derive Windows canonical state directory and user SID");
  }
  return { canonical, sid };
}

/**
 * Canonicalize an existing state directory path per ABI §2.1.
 */
export function canonicalizeStateDir(stateDir: string): string {
  if (stateDir.includes("\0")) {
    throw new Error("State directory path must not contain NUL bytes");
  }
  let stat: fs.Stats;
  try {
    stat = fs.statSync(stateDir);
  } catch (err) {
    throw new Error(
      `State directory does not exist or is inaccessible: ${(err as Error).message}`
    );
  }
  if (!stat.isDirectory()) {
    throw new Error(`State directory path is not a directory: ${stateDir}`);
  }

  if (process.platform === "win32") {
    return queryWindowsCanonicalAndSid(stateDir).canonical;
  }

  const real = new TextDecoder("utf-8", { fatal: true }).decode(
    fs.realpathSync.native(stateDir, { encoding: "buffer" })
  );
  if (real.length > 1) {
    return real.replace(/\/+$/, "");
  }
  return real;
}

/**
 * Derive the deterministic local IPC endpoint (`socketPath`) for an existing state directory,
 * matching `crates/ipab-kernel/src/ipc.rs::derive_endpoint` byte-for-byte on Unix and Windows.
 */
export function deriveEndpoint(stateDir: string): string {
  if (process.platform === "win32") {
    if (!fs.statSync(stateDir).isDirectory()) {
      throw new Error(`State directory path is not a directory: ${stateDir}`);
    }
    const { canonical, sid } = queryWindowsCanonicalAndSid(stateDir);
    return deriveWindowsEndpoint(canonical, sid);
  }

  const canonical = canonicalizeStateDir(stateDir);
  if (typeof process.geteuid !== "function") {
    throw new Error("process.geteuid() is unavailable on this Unix platform");
  }
  const euid = process.geteuid();

  let runUserExists = false;
  if (process.platform === "linux") {
    const runUser = `/run/user/${euid}`;
    try {
      fs.lstatSync(runUser);
      runUserExists = true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        runUserExists = false;
      } else {
        throw new Error(`User runtime directory inaccessible (${runUser}): ${(err as Error).message}`);
      }
    }
  }

  return deriveUnixEndpoint(canonical, {
    platform: process.platform,
    euid,
    runUserExists,
  });
}
