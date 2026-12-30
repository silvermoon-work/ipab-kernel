//! IPAB 1.0.0 pure wire types, strict JSON validation, error codes, and route contracts.
//!
//! Layer 0 crate: zero I/O, zero async runtime, zero database, zero cryptographic signing.

pub mod content;
pub mod cursor;
pub mod error;
pub mod events;
pub mod json;
pub mod path;
pub mod primitives;
pub mod range;
pub mod routes;
pub mod session;
pub mod trust;
pub mod v2;

pub use content::*;
pub use cursor::*;
pub use error::*;
pub use events::*;
pub use json::*;
pub use path::*;
pub use primitives::*;
pub use range::*;
pub use routes::*;
pub use session::*;
pub use trust::*;

/// Fixed ABI version implemented by this workspace (§3).
pub const ABI_VERSION: &str = "1.0.0";

/// Maximum combined HTTP request line + headers size in bytes (§2.2).
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
/// Maximum JSON control request body size in bytes (§2.2).
pub const MAX_CONTROL_REQUEST_BYTES: usize = 2 * 1024 * 1024;
/// Maximum JSON success response body size in bytes (§2.2).
pub const MAX_JSON_SUCCESS_BYTES: usize = 4 * 1024 * 1024;
/// Maximum JSON error response body size in bytes (§2.2).
pub const MAX_ERROR_RESPONSE_BYTES: usize = 16 * 1024;

/// Maximum IEEE-754 safe integer magnitude (`2^53 - 1`) (§3).
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// Maximum `Path` length in UTF-8 bytes (§3).
pub const MAX_PATH_BYTES: usize = 4096;
/// Maximum number of segments in a `Path` (§3).
pub const MAX_PATH_SEGMENTS: usize = 256;
/// Maximum length of a single `Path` segment in UTF-8 bytes (§3).
pub const MAX_PATH_SEGMENT_BYTES: usize = 255;
/// Maximum length of a bundle-relative path in UTF-16 code units (§4.1).
pub const MAX_BUNDLE_PATH_UTF16_UNITS: usize = 1024;

/// Maximum `content.list` page size (§4.2).
pub const MAX_LIST_LIMIT: u32 = 1024;
/// Maximum `content.probe` CID batch size (§4.3).
pub const MAX_PROBE_CIDS: usize = 4096;
/// Maximum `content.commit` change batch size (§4.4).
pub const MAX_COMMIT_CHANGES: usize = 1024;

/// Maximum `session.start` `argv` item count (§5.1).
pub const MAX_ARGV_ITEMS: usize = 256;
/// Maximum `session.start` `argv` total UTF-8 byte length (§5.1).
pub const MAX_ARGV_UTF8_BYTES: usize = 8 * 1024;
/// Maximum `session.start` `argv` compact JSON array length (§5.1).
pub const MAX_ARGV_JSON_BYTES: usize = 9 * 1024;
/// Maximum decoded `Payload.data` length in bytes (§5.2).
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum child NDJSON frame length in bytes including trailing LF (§5.2).
pub const MAX_CHILD_FRAME_BYTES: usize = 128 * 1024;
/// Maximum `session.request` timeout in milliseconds (§5.2).
pub const MAX_REQUEST_TIMEOUT_MS: u32 = 120_000;
/// Maximum `session.readLogs` limit in bytes (§5.2).
pub const MAX_READ_LOGS_LIMIT: u32 = 262_144;
/// Maximum decoded `session.log` event slice size in bytes (§5.2).
pub const MAX_LOG_EVENT_BYTES: usize = 16 * 1024;
/// Default active session capacity (§5.1).
pub const DEFAULT_MAX_ACTIVE_SESSIONS: usize = 128;
/// Default exited session tombstone capacity (§5.1).
pub const DEFAULT_MAX_SESSION_TOMBSTONES: usize = 256;
/// Default tombstone retention window in seconds (§5.1).
pub const DEFAULT_TOMBSTONE_RETENTION_SECS: u64 = 60;

/// Maximum `topics` or `sessions` filter list entries (§6).
pub const MAX_FILTER_ENTRIES: usize = 128;

/// Maximum compact JWS length in bytes (§7.1).
pub const MAX_JWS_BYTES: usize = 64 * 1024;
/// Maximum `Roster.members` count (§7.1).
pub const MAX_ROSTER_MEMBERS: usize = 128;
/// Maximum `trust.list` issuers per page (§7.2).
pub const MAX_TRUST_LIST_ISSUERS: u32 = 16;

/// Maximum `Detail::Missing` reported CIDs (§8).
pub const MAX_MISSING_CIDS_DETAIL: usize = 64;

/// Normative HTTP header and media type constants (§2.2, §4.3).
pub const CACHE_CONTROL_NO_STORE: &str = "no-store";
pub const HEADER_IPAB_ROOT_CID: &str = "Ipab-Root-Cid";
pub const HEADER_IPAB_NODE_CID: &str = "Ipab-Node-Cid";
pub const MEDIA_TYPE_JSON: &str = "application/json";
pub const MEDIA_TYPE_OCTET_STREAM: &str = "application/octet-stream";
pub const MEDIA_TYPE_CAR_V1: &str = "application/vnd.ipld.car; version=1";
pub const MEDIA_TYPE_SSE: &str = "text/event-stream";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abi_version_is_v1() {
        assert_eq!(ABI_VERSION, "1.0.0");
    }
}
