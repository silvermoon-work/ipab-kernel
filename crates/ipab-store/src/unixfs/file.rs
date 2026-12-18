//! Deterministic UnixFS v1 file chunking (256 KiB raw leaves, 174-ary balanced tree)
//! and `blocksizes`-indexed Range reading (ABI §4.1, §4.3).

use std::collections::BTreeMap;
use std::io::Read;

use ipab_protocol::Cid;

use crate::blockstore::{cid_to_bytes, compute_cid, CODEC_DAG_PB, CODEC_RAW};
use crate::error::StoreError;
use crate::unixfs::proto::{
    encode_pb_node, encode_unixfs_data, PbLink, PbNode, UnixFsData, UnixFsType,
};
use crate::unixfs::{CHUNK_SIZE, MAX_CHILDREN_PER_NODE};

/// Deterministic encoded UnixFS file graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodedFileGraph {
    pub root_cid: Cid,
    pub root_bytes: Vec<u8>,
    pub tsize: u64,
    pub filesize: u64,
    pub blocks: BTreeMap<Cid, Vec<u8>>,
}

/// Child metadata for building UnixFS File parent nodes.
#[derive(Debug, Clone)]
pub(crate) struct FileChildMeta {
    pub cid: Cid,
    pub logical_size: u64,
    pub tsize: u64,
}

/// Read up to `CHUNK_SIZE` bytes from `reader`, returning `Ok(chunk)` (empty only on EOF).
pub(crate) fn read_exact_chunk<R: Read>(reader: &mut R) -> Result<Vec<u8>, StoreError> {
    let mut chunk = Vec::new();
    let mut buf = [0u8; 64 * 1024];
    while chunk.len() < CHUNK_SIZE {
        let want = (CHUNK_SIZE - chunk.len()).min(buf.len());
        let n = reader.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        chunk.extend_from_slice(&buf[..n]);
    }
    Ok(chunk)
}

/// Build a canonical UnixFS File DAG-PB node from a slice of child metadata (0..=174 children).
pub(crate) fn build_file_parent_node(
    children: &[FileChildMeta],
) -> Result<(Cid, Vec<u8>, FileChildMeta), StoreError> {
    let mut links = Vec::with_capacity(children.len());
    let mut blocksizes = Vec::with_capacity(children.len());
    let mut filesize: u64 = 0;
    let mut child_tsize_sum: u64 = 0;

    for child in children {
        filesize = filesize
            .checked_add(child.logical_size)
            .ok_or_else(|| StoreError::invalid_graph("file logical size u64 overflow"))?;
        child_tsize_sum = child_tsize_sum
            .checked_add(child.tsize)
            .ok_or_else(|| StoreError::invalid_graph("file tsize u64 overflow"))?;
        blocksizes.push(child.logical_size);
        links.push(PbLink {
            hash: cid_to_bytes(&child.cid),
            name: Some(String::new()),
            tsize: Some(child.tsize),
        });
    }

    let data = encode_unixfs_data(&UnixFsData {
        data_type: UnixFsType::File,
        data: None,
        filesize: Some(filesize),
        blocksizes,
        hash_type: None,
        fanout: None,
    })?;
    let node_bytes = encode_pb_node(&PbNode {
        links,
        data: Some(data),
    })?;
    let node_cid = compute_cid(CODEC_DAG_PB, &node_bytes);
    let node_tsize = (node_bytes.len() as u64)
        .checked_add(child_tsize_sum)
        .ok_or_else(|| StoreError::invalid_graph("file node tsize u64 overflow"))?;

    Ok((
        node_cid.clone(),
        node_bytes,
        FileChildMeta {
            cid: node_cid,
            logical_size: filesize,
            tsize: node_tsize,
        },
    ))
}

/// Encode an arbitrary byte stream into the canonical ABI §4.1 UnixFS v1 file DAG.
pub fn encode_file<R: Read>(mut reader: R) -> Result<EncodedFileGraph, StoreError> {
    let mut blocks = BTreeMap::new();
    let mut level: Vec<FileChildMeta> = Vec::new();

    loop {
        let chunk = read_exact_chunk(&mut reader)?;
        if chunk.is_empty() {
            break;
        }
        let len = chunk.len() as u64;
        let cid = compute_cid(CODEC_RAW, &chunk);
        blocks.insert(cid.clone(), chunk);
        level.push(FileChildMeta {
            cid,
            logical_size: len,
            tsize: len,
        });
    }

    if level.is_empty() {
        let (root_cid, root_bytes, meta) = build_file_parent_node(&[])?;
        blocks.insert(root_cid.clone(), root_bytes.clone());
        return Ok(EncodedFileGraph {
            root_cid,
            root_bytes,
            tsize: meta.tsize,
            filesize: 0,
            blocks,
        });
    }

    // Bottom-up grouping in chunks of 174, always wrapping at least one File layer
    // (including 1-child tail groups) until a single root remains.
    let mut root_bytes = Vec::new();
    loop {
        let mut next_level = Vec::with_capacity(level.len().div_ceil(MAX_CHILDREN_PER_NODE));
        for group in level.chunks(MAX_CHILDREN_PER_NODE) {
            let (cid, bytes, meta) = build_file_parent_node(group)?;
            if level.len() <= MAX_CHILDREN_PER_NODE {
                root_bytes = bytes.clone();
            }
            blocks.insert(cid, bytes);
            next_level.push(meta);
        }
        level = next_level;
        if level.len() == 1 {
            let root = level.pop().unwrap();
            return Ok(EncodedFileGraph {
                root_cid: root.cid,
                root_bytes,
                tsize: root.tsize,
                filesize: root.logical_size,
                blocks,
            });
        }
    }
}

/// Convenience wrapper to encode an in-memory byte slice as a canonical UnixFS v1 file DAG.
pub fn encode_file_bytes(bytes: &[u8]) -> Result<EncodedFileGraph, StoreError> {
    encode_file(bytes)
}
