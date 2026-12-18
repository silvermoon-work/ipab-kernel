//! Deterministic UnixFS v1 flat Directory (UTF-8 sorted) and HAMTShard (256 KiB threshold,
//! fanout 256, murmur3-x64-64) encoder/decoder (ABI §4.1).

use std::collections::BTreeMap;

use ipab_protocol::{validate_path_segment, Cid};

use crate::blockstore::{cid_to_bytes, compute_cid, CODEC_DAG_PB, MAX_BLOCK_BYTES};
use crate::error::StoreError;
use crate::unixfs::proto::{
    encode_pb_node, encode_unixfs_data, PbLink, PbNode, UnixFsData, UnixFsType,
};
use crate::unixfs::{HAMT_FANOUT, HAMT_HASH_TYPE_MURMUR3_X64_64, HAMT_SPLIT_THRESHOLD_BYTES};

/// Encoded directory layout kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DirectoryLayout {
    Directory,
    HamtShard,
}

/// Input entry for deterministic directory encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntryInput {
    pub name: String,
    pub cid: Cid,
    pub tsize: u64,
}

/// Deterministic encoded UnixFS directory graph (flat or HAMTShard).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedDirectory {
    pub root_cid: Cid,
    pub root_bytes: Vec<u8>,
    pub tsize: u64,
    pub flat_block_bytes: usize,
    pub layout: DirectoryLayout,
    pub blocks: BTreeMap<Cid, Vec<u8>>,
}

#[inline]
fn fmix64(mut k: u64) -> u64 {
    k ^= k >> 33;
    k = k.wrapping_mul(0xff51_afd7_ed55_8ccd);
    k ^= k >> 33;
    k = k.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    k ^= k >> 33;
    k
}

/// Compute the 8-byte `murmur3-x64-64` prefix used by UnixFS HAMTShard over UTF-8 `name`.
pub fn murmur3_x64_64(name: &[u8]) -> [u8; 8] {
    const C1: u64 = 0x87c3_7b91_1142_53d5;
    const C2: u64 = 0x4cf5_ad43_2745_937f;

    let mut h1: u64 = 0;
    let mut h2: u64 = 0;

    let nblocks = name.len() / 16;
    for i in 0..nblocks {
        let base = i * 16;
        let mut k1 = u64::from_le_bytes(name[base..base + 8].try_into().unwrap());
        let mut k2 = u64::from_le_bytes(name[base + 8..base + 16].try_into().unwrap());

        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
        h1 = h1
            .rotate_left(27)
            .wrapping_add(h2)
            .wrapping_mul(5)
            .wrapping_add(0x52dc_e729);

        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
        h2 = h2
            .rotate_left(31)
            .wrapping_add(h1)
            .wrapping_mul(5)
            .wrapping_add(0x3849_5ab5);
    }

    let tail = &name[nblocks * 16..];
    let mut k1: u64 = 0;
    let mut k2: u64 = 0;
    for (idx, &b) in tail.iter().enumerate() {
        if idx < 8 {
            k1 |= (b as u64) << (idx * 8);
        } else {
            k2 |= (b as u64) << ((idx - 8) * 8);
        }
    }
    if tail.len() > 8 {
        k2 = k2.wrapping_mul(C2).rotate_left(33).wrapping_mul(C1);
        h2 ^= k2;
    }
    if !tail.is_empty() {
        k1 = k1.wrapping_mul(C1).rotate_left(31).wrapping_mul(C2);
        h1 ^= k1;
    }

    let len = name.len() as u64;
    h1 ^= len;
    h2 ^= len;
    h1 = h1.wrapping_add(h2);
    h2 = h2.wrapping_add(h1);
    h1 = fmix64(h1);
    h2 = fmix64(h2);
    h1 = h1.wrapping_add(h2);

    h1.to_be_bytes()
}

fn validate_and_sort_entries(entries: &[DirEntryInput]) -> Result<Vec<&DirEntryInput>, StoreError> {
    let mut sorted: Vec<&DirEntryInput> = Vec::with_capacity(entries.len());
    for entry in entries {
        validate_path_segment(&entry.name).map_err(|_| {
            StoreError::invalid_graph(format!("invalid directory segment: {}", entry.name))
        })?;
        sorted.push(entry);
    }
    sorted.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    for pair in sorted.windows(2) {
        if pair[0].name == pair[1].name {
            return Err(StoreError::invalid_graph(format!(
                "duplicate directory entry: {}",
                pair[0].name
            )));
        }
    }
    Ok(sorted)
}

fn build_flat_directory_bytes(sorted: &[&DirEntryInput]) -> Result<(Vec<u8>, u64), StoreError> {
    let mut links = Vec::with_capacity(sorted.len());
    let mut child_tsize_sum: u64 = 0;

    for entry in sorted {
        child_tsize_sum = child_tsize_sum
            .checked_add(entry.tsize)
            .ok_or_else(|| StoreError::invalid_graph("directory tsize u64 overflow"))?;
        links.push(PbLink {
            hash: cid_to_bytes(&entry.cid),
            name: Some(entry.name.clone()),
            tsize: Some(entry.tsize),
        });
    }

    let data = encode_unixfs_data(&UnixFsData {
        data_type: UnixFsType::Directory,
        data: None,
        filesize: None,
        blocksizes: Vec::new(),
        hash_type: None,
        fanout: None,
    })?;
    let bytes = encode_pb_node(&PbNode {
        links,
        data: Some(data),
    })?;
    let total_tsize = (bytes.len() as u64)
        .checked_add(child_tsize_sum)
        .ok_or_else(|| StoreError::invalid_graph("directory total tsize u64 overflow"))?;
    Ok((bytes, total_tsize))
}

/// Encode a minimal big-endian HAMT bitmap for the given occupied bucket indices (`0..256`).
pub(crate) fn encode_hamt_bitfield(occupied_buckets: &[u8]) -> Vec<u8> {
    let mut full = [0u8; 32];
    for &b in occupied_buckets {
        let byte_idx = 31 - (b as usize / 8);
        let bit_idx = b % 8;
        full[byte_idx] |= 1u8 << bit_idx;
    }
    let first_non_zero = full.iter().position(|&x| x != 0).unwrap_or(32);
    full[first_non_zero..].to_vec()
}

/// Decode a canonical minimal big-endian HAMT bitmap into ascending occupied bucket indices (`0..256`).
pub(crate) fn decode_hamt_bitfield_strict(bytes: &[u8]) -> Result<Vec<u8>, StoreError> {
    if bytes.is_empty() || bytes.len() > 32 {
        return Err(StoreError::invalid_graph(
            "HAMTShard bitfield must be 1..=32 bytes",
        ));
    }
    if bytes[0] == 0 {
        return Err(StoreError::invalid_graph(
            "HAMTShard bitfield must not have leading zero bytes",
        ));
    }
    let mut full = [0u8; 32];
    let offset = 32 - bytes.len();
    full[offset..].copy_from_slice(bytes);

    let mut buckets = Vec::new();
    for b in 0u16..256 {
        let byte_idx = 31 - (b as usize / 8);
        let bit_idx = (b % 8) as u8;
        if (full[byte_idx] & (1u8 << bit_idx)) != 0 {
            buckets.push(b as u8);
        }
    }
    Ok(buckets)
}

fn build_hamt_node(
    items: &[(&DirEntryInput, [u8; 8])],
    depth: usize,
    blocks: &mut BTreeMap<Cid, Vec<u8>>,
) -> Result<(Cid, Vec<u8>, u64), StoreError> {
    if depth >= 8 {
        return Err(StoreError::invalid_graph(
            "HAMTShard exceeded 8-byte murmur3-x64-64 hash depth",
        ));
    }

    let mut buckets: BTreeMap<u8, Vec<(&DirEntryInput, [u8; 8])>> = BTreeMap::new();
    for &(entry, hash) in items {
        buckets.entry(hash[depth]).or_default().push((entry, hash));
    }

    let occupied: Vec<u8> = buckets.keys().copied().collect();
    let bitfield = encode_hamt_bitfield(&occupied);

    let mut links = Vec::with_capacity(buckets.len());
    let mut child_tsize_sum: u64 = 0;

    for (bucket_idx, bucket_items) in buckets {
        if bucket_items.len() == 1 {
            let (entry, _) = bucket_items[0];
            child_tsize_sum = child_tsize_sum
                .checked_add(entry.tsize)
                .ok_or_else(|| StoreError::invalid_graph("HAMT leaf tsize u64 overflow"))?;
            links.push(PbLink {
                hash: cid_to_bytes(&entry.cid),
                name: Some(format!("{bucket_idx:02X}{}", entry.name)),
                tsize: Some(entry.tsize),
            });
        } else {
            let (sub_cid, _sub_bytes, sub_tsize) =
                build_hamt_node(&bucket_items, depth + 1, blocks)?;
            child_tsize_sum = child_tsize_sum
                .checked_add(sub_tsize)
                .ok_or_else(|| StoreError::invalid_graph("HAMT sub-shard tsize u64 overflow"))?;
            links.push(PbLink {
                hash: cid_to_bytes(&sub_cid),
                name: Some(format!("{bucket_idx:02X}")),
                tsize: Some(sub_tsize),
            });
        }
    }

    let data = encode_unixfs_data(&UnixFsData {
        data_type: UnixFsType::HamtShard,
        data: Some(bitfield),
        filesize: None,
        blocksizes: Vec::new(),
        hash_type: Some(HAMT_HASH_TYPE_MURMUR3_X64_64),
        fanout: Some(HAMT_FANOUT as u64),
    })?;
    let node_bytes = encode_pb_node(&PbNode {
        links,
        data: Some(data),
    })?;
    if node_bytes.len() > MAX_BLOCK_BYTES {
        return Err(StoreError::too_large("HAMTShard block exceeds 2 MiB limit"));
    }
    let node_cid = compute_cid(CODEC_DAG_PB, &node_bytes);
    let total_tsize = (node_bytes.len() as u64)
        .checked_add(child_tsize_sum)
        .ok_or_else(|| StoreError::invalid_graph("HAMT node tsize u64 overflow"))?;
    blocks.insert(node_cid.clone(), node_bytes.clone());
    Ok((node_cid, node_bytes, total_tsize))
}

/// Encode logical directory entries into a canonical flat `Directory` (<= 256 KiB)
/// or `HAMTShard` (> 256 KiB) DAG.
pub fn encode_directory(entries: &[DirEntryInput]) -> Result<EncodedDirectory, StoreError> {
    let sorted = validate_and_sort_entries(entries)?;
    let (flat_bytes, flat_tsize) = build_flat_directory_bytes(&sorted)?;
    let flat_block_bytes = flat_bytes.len();

    if flat_block_bytes <= HAMT_SPLIT_THRESHOLD_BYTES {
        let root_cid = compute_cid(CODEC_DAG_PB, &flat_bytes);
        let mut blocks = BTreeMap::new();
        blocks.insert(root_cid.clone(), flat_bytes.clone());
        return Ok(EncodedDirectory {
            root_cid,
            root_bytes: flat_bytes,
            tsize: flat_tsize,
            flat_block_bytes,
            layout: DirectoryLayout::Directory,
            blocks,
        });
    }

    let hashed: Vec<(&DirEntryInput, [u8; 8])> = sorted
        .iter()
        .map(|&e| (e, murmur3_x64_64(e.name.as_bytes())))
        .collect();
    let mut blocks = BTreeMap::new();
    let (root_cid, root_bytes, tsize) = build_hamt_node(&hashed, 0, &mut blocks)?;
    Ok(EncodedDirectory {
        root_cid,
        root_bytes,
        tsize,
        flat_block_bytes,
        layout: DirectoryLayout::HamtShard,
        blocks,
    })
}

/// Compute the exact flat `Directory` DAG-PB byte length for `entries`.
pub fn flat_directory_encoded_size(entries: &[DirEntryInput]) -> Result<usize, StoreError> {
    let sorted = validate_and_sort_entries(entries)?;
    let (flat_bytes, _) = build_flat_directory_bytes(&sorted)?;
    Ok(flat_bytes.len())
}
