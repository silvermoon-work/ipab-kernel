//! Streaming CARv1 framing, validation, export, and union-closure import (ABI §4.3).

use std::collections::BTreeMap;
use std::io::{Read, Write};

use ipab_protocol::Cid;
use ipld_core::ipld::Ipld;

use crate::blockstore::{cid_from_bytes, cid_to_bytes, Block, MAX_BLOCK_BYTES};
use crate::error::StoreError;
use crate::unixfs::proto::encode_varint;

/// Maximum CARv1 DAG-CBOR header size in bytes (4 KiB, ABI §4.3).
pub const MAX_CAR_HEADER_BYTES: usize = 4 * 1024;

/// Decoded CARv1 header (`{version: 1, roots: [Cid]}`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarHeader {
    pub version: u64,
    pub roots: Vec<Cid>,
}

/// Read a strictly shortest unsigned LEB128 varint from `reader`.
/// Returns `Ok(None)` ONLY on clean EOF at the first byte.
pub(crate) fn read_varint_strict<R: Read>(reader: &mut R) -> Result<Option<u64>, StoreError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let mut count: usize = 0;
    let mut byte = [0u8; 1];

    loop {
        let n = reader.read(&mut byte)?;
        if n == 0 {
            if count == 0 {
                return Ok(None);
            }
            return Err(StoreError::invalid_graph("truncated CAR varint"));
        }
        count += 1;
        let b = byte[0];

        if shift == 63 && b > 1 {
            return Err(StoreError::invalid_graph("CAR varint overflows u64"));
        }
        let low = (b & 0x7f) as u64;
        if (b & 0x80) == 0 && count > 1 && low == 0 {
            return Err(StoreError::invalid_graph("non-shortest CAR varint"));
        }

        result |= low << shift;
        if (b & 0x80) == 0 {
            return Ok(Some(result));
        }
        shift += 7;
        if shift >= 64 {
            return Err(StoreError::invalid_graph("CAR varint exceeds 10 bytes"));
        }
    }
}

fn read_exact_or_invalid<R: Read>(reader: &mut R, len: usize) -> Result<Vec<u8>, StoreError> {
    let mut buf = vec![0u8; len];
    let mut read = 0;
    while read < len {
        let n = reader.read(&mut buf[read..])?;
        if n == 0 {
            return Err(StoreError::invalid_graph("truncated CARv1 frame"));
        }
        read += n;
    }
    Ok(buf)
}

/// Encode a single-root CARv1 header as canonical DAG-CBOR `{roots: [root], version: 1}`.
pub(crate) fn encode_car_v1_header(root: &Cid) -> Result<Vec<u8>, StoreError> {
    let raw_cid = cid::Cid::try_from(root.as_str())
        .map_err(|_| StoreError::invalid_graph("invalid root CID"))?;
    let mut map = BTreeMap::new();
    map.insert("roots".to_string(), Ipld::List(vec![Ipld::Link(raw_cid)]));
    map.insert("version".to_string(), Ipld::Integer(1));
    serde_ipld_dagcbor::to_vec(&Ipld::Map(map))
        .map_err(|_| StoreError::invalid_graph("failed to encode CARv1 DAG-CBOR header"))
}

/// Encode a single-root CARv1 stream to `writer`.
pub fn write_car_v1<W: Write>(
    root: &Cid,
    blocks: &[(Cid, Vec<u8>)],
    mut writer: W,
) -> Result<(), StoreError> {
    let header_bytes = encode_car_v1_header(root)?;
    let mut prefix = Vec::with_capacity(10);
    encode_varint(header_bytes.len() as u64, &mut prefix);
    writer.write_all(&prefix)?;
    writer.write_all(&header_bytes)?;

    for (cid, data) in blocks {
        let cid_bytes = cid_to_bytes(cid);
        let section_len = (cid_bytes.len() as u64)
            .checked_add(data.len() as u64)
            .ok_or_else(|| StoreError::too_large("CAR section length overflow"))?;
        prefix.clear();
        encode_varint(section_len, &mut prefix);
        writer.write_all(&prefix)?;
        writer.write_all(&cid_bytes)?;
        writer.write_all(data)?;
    }

    Ok(())
}

/// Read and strictly validate a CARv1 header from `reader`.
pub fn read_car_v1_header<R: Read>(mut reader: R) -> Result<CarHeader, StoreError> {
    let Some(header_len) = read_varint_strict(&mut reader)? else {
        return Err(StoreError::invalid_graph("empty CARv1 stream"));
    };
    if header_len == 0 {
        return Err(StoreError::invalid_graph("empty CARv1 header"));
    }
    if header_len > MAX_CAR_HEADER_BYTES as u64 {
        return Err(StoreError::too_large(format!(
            "CARv1 header size {header_len} exceeds 4 KiB limit"
        )));
    }

    let header_bytes = read_exact_or_invalid(&mut reader, header_len as usize)?;
    let ipld: Ipld = serde_ipld_dagcbor::from_slice(&header_bytes)
        .map_err(|_| StoreError::invalid_graph("invalid DAG-CBOR in CARv1 header"))?;

    let Ipld::Map(map) = ipld else {
        return Err(StoreError::invalid_graph("CARv1 header must be a CBOR map"));
    };
    if map.len() != 2 {
        return Err(StoreError::invalid_graph(
            "CARv1 header must contain exactly 'version' and 'roots'",
        ));
    }
    let Some(Ipld::Integer(1)) = map.get("version") else {
        return Err(StoreError::invalid_graph("CARv1 header version must be 1"));
    };
    let Some(Ipld::List(raw_roots)) = map.get("roots") else {
        return Err(StoreError::invalid_graph(
            "CARv1 header 'roots' must be a list",
        ));
    };
    if raw_roots.len() != 1 {
        return Err(StoreError::invalid_graph(
            "CARv1 header must contain exactly one root CID",
        ));
    }
    let mut roots = Vec::with_capacity(1);
    for item in raw_roots {
        let Ipld::Link(c) = item else {
            return Err(StoreError::invalid_graph(
                "CARv1 header root must be an IPLD Link (CID)",
            ));
        };
        let validated = cid_from_bytes(&c.to_bytes())?;
        roots.push(validated);
    }

    if encode_car_v1_header(&roots[0])? != header_bytes {
        return Err(StoreError::invalid_graph("non-canonical CARv1 header"));
    }
    Ok(CarHeader { version: 1, roots })
}

/// Read the next single CARv1 block record from `reader`. Returns `Ok(None)` on clean EOF.
pub(crate) fn read_car_v1_next_block<R: Read>(reader: &mut R) -> Result<Option<Block>, StoreError> {
    let Some(section_len) = read_varint_strict(reader)? else {
        return Ok(None);
    };
    if section_len == 0 {
        return Err(StoreError::invalid_graph("empty CARv1 block section"));
    }

    // Validate upper bound BEFORE allocating to prevent OOM on adversarial varints.
    // A CIDv1 (sha2-256) is 36 bytes; allow small margin for varint inspection before exact check.
    const MAX_CID_V1_BYTES: u64 = 128;
    if section_len > (MAX_BLOCK_BYTES as u64) + MAX_CID_V1_BYTES {
        return Err(StoreError::too_large(format!(
            "CARv1 block section {section_len} exceeds 2 MiB block limit"
        )));
    }

    // Parse CIDv1 incrementally from a bounded Take reader of `section_len`.
    let mut section = reader.take(section_len);
    let version = read_varint_strict(&mut section)?
        .ok_or_else(|| StoreError::invalid_graph("truncated CID version in CARv1 record"))?;
    if version != 1 {
        return Err(StoreError::invalid_graph("CARv1 record CID must be CIDv1"));
    }
    let codec = read_varint_strict(&mut section)?
        .ok_or_else(|| StoreError::invalid_graph("truncated CID codec in CARv1 record"))?;
    let mh_code = read_varint_strict(&mut section)?
        .ok_or_else(|| StoreError::invalid_graph("truncated multihash code in CARv1 record"))?;
    let mh_len = read_varint_strict(&mut section)?
        .ok_or_else(|| StoreError::invalid_graph("truncated multihash len in CARv1 record"))?;
    if mh_code != 0x12 || mh_len != 32 {
        return Err(StoreError::invalid_graph(
            "CARv1 record CID must use sha2-256 (32-byte) multihash",
        ));
    }
    let digest = read_exact_or_invalid(&mut section, 32)?;

    let mut cid_bytes = Vec::with_capacity(40);
    encode_varint(version, &mut cid_bytes);
    encode_varint(codec, &mut cid_bytes);
    encode_varint(mh_code, &mut cid_bytes);
    encode_varint(mh_len, &mut cid_bytes);
    cid_bytes.extend_from_slice(&digest);
    let cid = cid_from_bytes(&cid_bytes)?;

    let block_len = section.limit();
    if block_len > MAX_BLOCK_BYTES as u64 {
        return Err(StoreError::too_large(format!(
            "CARv1 block payload {block_len} exceeds 2 MiB limit"
        )));
    }
    let data = read_exact_or_invalid(&mut section, block_len as usize)?;
    Ok(Some(Block { cid, data }))
}

/// Read a CARv1 stream into its validated header and raw block records.
pub fn read_car_v1_blocks<R: Read>(mut reader: R) -> Result<(CarHeader, Vec<Block>), StoreError> {
    let header = read_car_v1_header(&mut reader)?;
    let mut blocks = Vec::new();
    while let Some(block) = read_car_v1_next_block(&mut reader)? {
        blocks.push(block);
    }
    Ok((header, blocks))
}
