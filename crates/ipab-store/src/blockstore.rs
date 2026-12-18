//! Immutable content-addressed block storage (`raw` and `dag-pb`, <= 2 MiB).

use ipab_protocol::Cid;
use multihash::Multihash;
use sha2::{Digest, Sha256};

use crate::error::StoreError;

/// IPLD multicodec for raw binary blocks (`0x55`).
pub const CODEC_RAW: u64 = 0x55;

/// IPLD multicodec for DAG-PB blocks (`0x70`).
pub const CODEC_DAG_PB: u64 = 0x70;

/// IPLD multicodec for DAG-CBOR (derived TIDs & CAR headers, `0x71`).
pub const CODEC_DAG_CBOR: u64 = 0x71;

/// Multihash code for SHA2-256 (`0x12`).
pub const MULTIHASH_SHA2_256: u64 = 0x12;

/// Maximum encoded block size in bytes (2 MiB, ABI §4.1).
pub const MAX_BLOCK_BYTES: usize = 2 * 1024 * 1024;

/// A verified or candidate content-addressed block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub cid: Cid,
    pub data: Vec<u8>,
}

/// Convert a validated ABI [`Cid`] into its binary CIDv1 byte representation.
pub fn cid_to_bytes(cid: &Cid) -> Vec<u8> {
    cid::Cid::try_from(cid.as_str())
        .expect("ipab_protocol::Cid is always valid CIDv1")
        .to_bytes()
}

/// Parse canonical binary CIDv1 bytes into a validated ABI [`Cid`].
pub fn cid_from_bytes(bytes: &[u8]) -> Result<Cid, StoreError> {
    let parsed =
        cid::Cid::try_from(bytes).map_err(|_| StoreError::invalid_graph("invalid binary CIDv1"))?;
    if parsed.version() != cid::Version::V1 {
        return Err(StoreError::invalid_graph("only CIDv1 is permitted"));
    }
    if parsed.hash().code() != MULTIHASH_SHA2_256 || parsed.hash().size() != 32 {
        return Err(StoreError::invalid_graph(
            "only sha2-256 (32-byte) multihash is permitted",
        ));
    }
    // Reject non-canonical binary encodings (e.g., overlong varints or trailing bytes).
    if parsed.to_bytes().as_slice() != bytes {
        return Err(StoreError::invalid_graph("non-canonical binary CIDv1"));
    }
    Cid::parse(&parsed.to_string()).map_err(|_| StoreError::invalid_graph("invalid CIDv1"))
}

/// Compute the canonical CIDv1 (`sha2-256`, base32 lowercase) for `codec` and `data`.
pub fn compute_cid(codec: u64, data: &[u8]) -> Cid {
    let digest = Sha256::digest(data);
    let mh = Multihash::<64>::wrap(MULTIHASH_SHA2_256, &digest)
        .expect("32-byte sha2-256 fits in Multihash<64>");
    let c = cid::Cid::new_v1(codec, mh);
    Cid::parse(&c.to_string()).expect("CIDv1 sha2-256 base32 is always a valid ABI Cid")
}

/// Verify that `data` fits within [`MAX_BLOCK_BYTES`], uses a permitted content codec
/// (`raw` or `dag-pb`), and its SHA-256 digest matches `cid`.
pub fn verify_content_block(cid: &Cid, data: &[u8]) -> Result<(), StoreError> {
    if data.len() > MAX_BLOCK_BYTES {
        return Err(StoreError::too_large(format!(
            "block size {} exceeds 2 MiB limit",
            data.len()
        )));
    }
    let codec = cid.codec();
    if codec != CODEC_RAW && codec != CODEC_DAG_PB {
        return Err(StoreError::invalid_graph(format!(
            "unsupported content block codec 0x{codec:x}"
        )));
    }
    let computed = compute_cid(codec, data);
    if &computed != cid {
        return Err(StoreError::digest_mismatch(format!(
            "block digest mismatch: expected {cid}, computed {computed}"
        )));
    }
    Ok(())
}
