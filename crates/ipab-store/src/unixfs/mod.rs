//! Deterministic UnixFS v1 & canonical DAG-PB encoding, decoding, and validation (ABI §4.1).

pub mod dir;
pub mod file;
pub mod proto;
pub mod validate;

/// Fixed file leaf chunk size in bytes (256 KiB, ABI §4.1).
pub const CHUNK_SIZE: usize = 262_144;

/// Maximum children per balanced UnixFS File node (ABI §4.1).
pub const MAX_CHILDREN_PER_NODE: usize = 174;

/// Flat directory encoded DAG-PB size threshold above which HAMTShard is used (256 KiB, ABI §4.1).
pub const HAMT_SPLIT_THRESHOLD_BYTES: usize = 262_144;

/// HAMTShard fanout (256 = 2^8, ABI §4.1).
pub const HAMT_FANOUT: usize = 256;

/// Standard UnixFS murmur3-x64-64 hashType code (`0x22`).
pub const HAMT_HASH_TYPE_MURMUR3_X64_64: u64 = 0x22;

/// Maximum allowed physical DAG depth (ABI §4.1).
pub const MAX_GRAPH_DEPTH: usize = 1024;
