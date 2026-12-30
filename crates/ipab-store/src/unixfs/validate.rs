//! Strict UnixFS v1 DAG graph validation: closure completeness, canonical layout,
//! cycle rejection, physical depth <= 1024, and U64 overflow checks (ABI §4.1).

use std::collections::{HashMap, HashSet};

use ipab_protocol::{validate_path_segment, Cid, Detail, ErrorCode, MAX_MISSING_CIDS_DETAIL};

use crate::blockstore::{cid_from_bytes, verify_content_block, CODEC_DAG_PB, CODEC_RAW};
use crate::error::StoreError;
use crate::unixfs::dir::{
    decode_hamt_bitfield_strict, flat_directory_encoded_size, murmur3_x64_64, DirEntryInput,
};
use crate::unixfs::proto::{decode_pb_node_strict, decode_unixfs_data_strict, UnixFsType};
use crate::unixfs::{
    CHUNK_SIZE, HAMT_FANOUT, HAMT_HASH_TYPE_MURMUR3_X64_64, HAMT_SPLIT_THRESHOLD_BYTES,
    MAX_CHILDREN_PER_NODE, MAX_GRAPH_DEPTH,
};

/// Summary produced after verifying a complete content closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedGraphSummary {
    pub root_cid: Cid,
    pub block_count: usize,
    pub tsize: u64,
    pub max_depth: usize,
}

#[derive(Debug, Clone)]
enum NodeKindMeta {
    Raw,
    File {
        logical_size: u64,
        /// Height above raw leaves: 0 for empty file, 1 for raw-leaf parent, 2 for parent-of-File, etc.
        file_height: usize,
        link_count: usize,
    },
    Directory,
    HamtShard,
    CollisionShard,
}

#[derive(Debug, Clone)]
struct NodeMeta {
    kind: NodeKindMeta,
    tsize: u64,
    /// Maximum distance (in edges) from this node to any descendant leaf.
    subtree_height: usize,
}

impl NodeMeta {
    fn check_logical_root(&self) -> Result<(), StoreError> {
        if matches!(
            self.kind,
            NodeKindMeta::File {
                file_height: 2..,
                link_count: 1,
                ..
            }
        ) {
            return Err(StoreError::invalid_graph("redundant singleton File root"));
        }
        Ok(())
    }
}

#[derive(Debug)]
enum FrameState {
    File {
        pb: crate::unixfs::proto::PbNode,
        unixfs: crate::unixfs::proto::UnixFsData,
        next_idx: usize,
        child_metas: Vec<NodeMeta>,
        any_missing: bool,
        max_child_height: usize,
    },
    FlatDir {
        pb: crate::unixfs::proto::PbNode,
        next_idx: usize,
        tsize_sum: u64,
        any_missing: bool,
        max_child_height: usize,
    },
    Hamt {
        pb: crate::unixfs::proto::PbNode,
        next_idx: usize,
        hamt_depth: usize,
        tsize_sum: u64,
        any_missing: bool,
        max_child_height: usize,
        logical_entries: Vec<DirEntryInput>,
    },
}

#[derive(Debug)]
struct Frame {
    cid: Cid,
    depth: usize,
    bytes_len: usize,
    state: FrameState,
}

#[derive(Debug)]
struct CompletedChild {
    meta: Option<NodeMeta>,
    hamt_entries: Vec<DirEntryInput>,
}

struct Validator<F> {
    get_block: F,
    visiting: HashSet<Cid>,
    validated: HashMap<Cid, NodeMeta>,
    missing: Vec<Cid>,
    missing_set: HashSet<Cid>,
}

impl<F> Validator<F>
where
    F: FnMut(&Cid) -> Result<Option<Vec<u8>>, StoreError>,
{
    fn new(get_block: F) -> Self {
        Self {
            get_block,
            visiting: HashSet::new(),
            validated: HashMap::new(),
            missing: Vec::new(),
            missing_set: HashSet::new(),
        }
    }

    fn record_missing(&mut self, cid: &Cid) {
        if self.missing.len() < MAX_MISSING_CIDS_DETAIL && self.missing_set.insert(cid.clone()) {
            self.missing.push(cid.clone());
        }
    }

    /// Open a node: returns `Ok(Left(CompletedChild))` if immediately resolved (missing, cached, raw, or empty file/dir),
    /// or `Ok(Right(Frame))` if it needs children visited.
    fn open_node(
        &mut self,
        cid: &Cid,
        depth: usize,
        expect_hamt_depth: Option<usize>,
    ) -> Result<Result<CompletedChild, Frame>, StoreError> {
        if !matches!(cid.codec(), CODEC_DAG_PB | CODEC_RAW) {
            return Err(StoreError::invalid_graph("invalid content codec"));
        }
        if depth > MAX_GRAPH_DEPTH {
            return Err(StoreError::too_large(format!(
                "graph physical depth exceeds maximum {MAX_GRAPH_DEPTH}"
            )));
        }

        if expect_hamt_depth.is_none() {
            if let Some(meta) = self
                .validated
                .get(cid)
                .filter(|m| !matches!(m.kind, NodeKindMeta::CollisionShard))
                .cloned()
            {
                if depth.saturating_add(meta.subtree_height) > MAX_GRAPH_DEPTH {
                    return Err(StoreError::too_large(format!(
                        "graph physical depth exceeds maximum {MAX_GRAPH_DEPTH}"
                    )));
                }
                return Ok(Ok(CompletedChild {
                    meta: Some(meta),
                    hamt_entries: Vec::new(),
                }));
            }
        }

        if !self.visiting.insert(cid.clone()) {
            return Err(StoreError::invalid_graph(format!(
                "cycle detected at CID {cid}"
            )));
        }

        let Some(bytes) = (self.get_block)(cid)? else {
            self.visiting.remove(cid);
            self.record_missing(cid);
            return Ok(Ok(CompletedChild {
                meta: None,
                hamt_entries: Vec::new(),
            }));
        };

        if let Err(e) = verify_content_block(cid, &bytes) {
            self.visiting.remove(cid);
            return Err(e);
        }

        if cid.codec() == CODEC_RAW {
            self.visiting.remove(cid);
            if expect_hamt_depth.is_some() {
                return Err(StoreError::invalid_graph(
                    "HAMTShard sub-shard must be DAG-PB",
                ));
            }
            let meta = NodeMeta {
                kind: NodeKindMeta::Raw,
                tsize: bytes.len() as u64,
                subtree_height: 0,
            };
            self.validated.insert(cid.clone(), meta.clone());
            return Ok(Ok(CompletedChild {
                meta: Some(meta),
                hamt_entries: Vec::new(),
            }));
        }

        debug_assert_eq!(cid.codec(), CODEC_DAG_PB);
        let pb = match decode_pb_node_strict(&bytes) {
            Ok(p) => p,
            Err(e) => {
                self.visiting.remove(cid);
                return Err(e);
            }
        };
        let raw_data = match pb.data.as_deref() {
            Some(d) => d,
            None => {
                self.visiting.remove(cid);
                return Err(StoreError::invalid_graph("DAG-PB node missing UnixFS Data"));
            }
        };
        let unixfs = match decode_unixfs_data_strict(raw_data) {
            Ok(u) => u,
            Err(e) => {
                self.visiting.remove(cid);
                return Err(e);
            }
        };

        if let Some(hd) = expect_hamt_depth {
            if unixfs.data_type != UnixFsType::HamtShard {
                self.visiting.remove(cid);
                return Err(StoreError::invalid_graph(
                    "HAMTShard 2-char bucket link must point to HAMTShard",
                ));
            }
            let frame = self.prepare_hamt_frame(cid, depth, bytes.len(), pb, unixfs, hd)?;
            return Ok(Err(frame));
        }

        match unixfs.data_type {
            UnixFsType::File => {
                if unixfs.data.is_some() || unixfs.hash_type.is_some() || unixfs.fanout.is_some() {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "UnixFS File node must not contain inline Data, hashType, or fanout",
                    ));
                }
                let Some(filesize) = unixfs.filesize else {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "UnixFS File node missing filesize",
                    ));
                };
                if unixfs.blocksizes.len() != pb.links.len() {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "UnixFS File blocksizes length must match links length",
                    ));
                }
                if pb.links.len() > MAX_CHILDREN_PER_NODE {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "UnixFS File node exceeds 174 children",
                    ));
                }
                if pb.links.is_empty() {
                    self.visiting.remove(cid);
                    if filesize != 0 {
                        return Err(StoreError::invalid_graph(
                            "empty UnixFS File node must have filesize 0",
                        ));
                    }
                    let meta = NodeMeta {
                        kind: NodeKindMeta::File {
                            logical_size: 0,
                            file_height: 0,
                            link_count: 0,
                        },
                        tsize: bytes.len() as u64,
                        subtree_height: 0,
                    };
                    self.validated.insert(cid.clone(), meta.clone());
                    return Ok(Ok(CompletedChild {
                        meta: Some(meta),
                        hamt_entries: Vec::new(),
                    }));
                }
                for link in &pb.links {
                    if link.name.as_deref() != Some("") {
                        self.visiting.remove(cid);
                        return Err(StoreError::invalid_graph(
                            "UnixFS File PBLink Name must be explicitly empty string",
                        ));
                    }
                }
                let cap = pb.links.len();
                Ok(Err(Frame {
                    cid: cid.clone(),
                    depth,
                    bytes_len: bytes.len(),
                    state: FrameState::File {
                        pb,
                        unixfs,
                        next_idx: 0,
                        child_metas: Vec::with_capacity(cap),
                        any_missing: false,
                        max_child_height: 0,
                    },
                }))
            }
            UnixFsType::Directory => {
                if unixfs.data.is_some()
                    || unixfs.filesize.is_some()
                    || !unixfs.blocksizes.is_empty()
                    || unixfs.hash_type.is_some()
                    || unixfs.fanout.is_some()
                {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "flat UnixFS Directory Data must contain only Type = Directory",
                    ));
                }
                if bytes.len() > HAMT_SPLIT_THRESHOLD_BYTES {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "flat UnixFS Directory exceeds 256 KiB threshold (must be HAMTShard)",
                    ));
                }
                // Pre-validate link names and strict UTF-8 sort order.
                let mut prev_name: Option<&str> = None;
                for link in &pb.links {
                    let Some(name) = link.name.as_deref() else {
                        self.visiting.remove(cid);
                        return Err(StoreError::invalid_graph("Directory PBLink missing Name"));
                    };
                    if validate_path_segment(name).is_err() {
                        self.visiting.remove(cid);
                        return Err(StoreError::invalid_graph("invalid Directory entry segment"));
                    }
                    if let Some(prev) = prev_name {
                        if name.as_bytes() <= prev.as_bytes() {
                            self.visiting.remove(cid);
                            return Err(StoreError::invalid_graph(
                                "Directory PBLinks must be strictly sorted in UTF-8 byte order",
                            ));
                        }
                    }
                    prev_name = Some(name);
                }
                if pb.links.is_empty() {
                    self.visiting.remove(cid);
                    let meta = NodeMeta {
                        kind: NodeKindMeta::Directory,
                        tsize: bytes.len() as u64,
                        subtree_height: 0,
                    };
                    self.validated.insert(cid.clone(), meta.clone());
                    return Ok(Ok(CompletedChild {
                        meta: Some(meta),
                        hamt_entries: Vec::new(),
                    }));
                }
                Ok(Err(Frame {
                    cid: cid.clone(),
                    depth,
                    bytes_len: bytes.len(),
                    state: FrameState::FlatDir {
                        pb,
                        next_idx: 0,
                        tsize_sum: 0,
                        any_missing: false,
                        max_child_height: 0,
                    },
                }))
            }
            UnixFsType::HamtShard => {
                let frame = self.prepare_hamt_frame(cid, depth, bytes.len(), pb, unixfs, 0)?;
                Ok(Err(frame))
            }
            _ => {
                self.visiting.remove(cid);
                Err(StoreError::invalid_graph(
                    "unsupported UnixFS node type (only File, Directory, HAMTShard allowed)",
                ))
            }
        }
    }

    fn prepare_hamt_frame(
        &mut self,
        cid: &Cid,
        depth: usize,
        bytes_len: usize,
        pb: crate::unixfs::proto::PbNode,
        unixfs: crate::unixfs::proto::UnixFsData,
        hamt_depth: usize,
    ) -> Result<Frame, StoreError> {
        if hamt_depth >= 8 {
            self.visiting.remove(cid);
            return Err(StoreError::invalid_graph("HAMTShard depth exceeds 8"));
        }
        if unixfs.filesize.is_some()
            || !unixfs.blocksizes.is_empty()
            || unixfs.hash_type != Some(HAMT_HASH_TYPE_MURMUR3_X64_64)
            || unixfs.fanout != Some(HAMT_FANOUT as u64)
        {
            self.visiting.remove(cid);
            return Err(StoreError::invalid_graph("invalid HAMTShard UnixFS Data"));
        }
        let Some(bitmap) = unixfs.data.as_deref() else {
            self.visiting.remove(cid);
            return Err(StoreError::invalid_graph("HAMTShard missing bitmap Data"));
        };
        let occupied = match decode_hamt_bitfield_strict(bitmap) {
            Ok(o) => o,
            Err(e) => {
                self.visiting.remove(cid);
                return Err(e);
            }
        };
        if occupied.len() != pb.links.len() {
            self.visiting.remove(cid);
            return Err(StoreError::invalid_graph(
                "HAMTShard link count does not match bitmap popcount",
            ));
        }
        for (&bucket_idx, link) in occupied.iter().zip(pb.links.iter()) {
            let Some(name) = link.name.as_deref() else {
                self.visiting.remove(cid);
                return Err(StoreError::invalid_graph("HAMTShard PBLink missing Name"));
            };
            let expected_prefix = format!("{bucket_idx:02X}");
            if !name.starts_with(&expected_prefix) {
                self.visiting.remove(cid);
                return Err(StoreError::invalid_graph(
                    "HAMTShard PBLink Name prefix does not match bitmap bucket",
                ));
            }
            if name.len() > 2 {
                let logical_name = &name[2..];
                if validate_path_segment(logical_name).is_err() {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph("invalid HAMTShard entry segment"));
                }
                if murmur3_x64_64(logical_name.as_bytes())[hamt_depth] != bucket_idx {
                    self.visiting.remove(cid);
                    return Err(StoreError::invalid_graph(
                        "HAMTShard leaf entry placed in wrong murmur3 bucket",
                    ));
                }
            }
        }
        Ok(Frame {
            cid: cid.clone(),
            depth,
            bytes_len,
            state: FrameState::Hamt {
                pb,
                next_idx: 0,
                hamt_depth,
                tsize_sum: 0,
                any_missing: false,
                max_child_height: 0,
                logical_entries: Vec::new(),
            },
        })
    }

    fn apply_child_to_parent(
        &mut self,
        parent: &mut Frame,
        completed: CompletedChild,
    ) -> Result<(), StoreError> {
        match &mut parent.state {
            FrameState::File {
                child_metas,
                any_missing,
                max_child_height,
                ..
            } => match completed.meta {
                Some(cm) => {
                    *max_child_height = (*max_child_height).max(cm.subtree_height);
                    child_metas.push(cm);
                }
                None => *any_missing = true,
            },
            FrameState::FlatDir {
                pb,
                next_idx,
                tsize_sum,
                any_missing,
                max_child_height,
            } => {
                let link = &pb.links[*next_idx - 1];
                match completed.meta {
                    Some(cm) => {
                        cm.check_logical_root()?;
                        let link_tsize = link
                            .tsize
                            .ok_or_else(|| StoreError::invalid_graph("missing PBLink Tsize"))?;
                        if link_tsize != cm.tsize {
                            return Err(StoreError::invalid_graph(
                                "Directory PBLink Tsize mismatch",
                            ));
                        }
                        *tsize_sum = tsize_sum.checked_add(cm.tsize).ok_or_else(|| {
                            StoreError::invalid_graph("Directory tsize u64 overflow")
                        })?;
                        *max_child_height = (*max_child_height).max(cm.subtree_height);
                    }
                    None => *any_missing = true,
                }
            }
            FrameState::Hamt {
                pb,
                next_idx,
                hamt_depth,
                tsize_sum,
                any_missing,
                max_child_height,
                logical_entries,
                ..
            } => {
                let link = &pb.links[*next_idx - 1];
                let name = link.name.as_deref().unwrap();
                let child_cid = cid_from_bytes(&link.hash)?;
                let link_tsize = link
                    .tsize
                    .ok_or_else(|| StoreError::invalid_graph("missing PBLink Tsize"))?;
                match completed.meta {
                    Some(cm) => {
                        if link_tsize != cm.tsize {
                            return Err(StoreError::invalid_graph(
                                "HAMTShard PBLink Tsize mismatch",
                            ));
                        }
                        *tsize_sum = tsize_sum.checked_add(cm.tsize).ok_or_else(|| {
                            StoreError::invalid_graph("HAMTShard tsize u64 overflow")
                        })?;
                        *max_child_height = (*max_child_height).max(cm.subtree_height);
                        if name.len() == 2 {
                            if completed.hamt_entries.len() < 2 {
                                return Err(StoreError::invalid_graph(
                                    "HAMTShard sub-shard must contain at least 2 entries",
                                ));
                            }
                            let bucket = u8::from_str_radix(name, 16)
                                .map_err(|_| StoreError::invalid_graph("invalid bucket"))?;
                            if completed.hamt_entries.iter().any(|entry| {
                                murmur3_x64_64(entry.name.as_bytes())[*hamt_depth] != bucket
                            }) {
                                return Err(StoreError::invalid_graph(
                                    "misplaced HAMT collision shard",
                                ));
                            }
                            logical_entries.extend(completed.hamt_entries);
                        } else {
                            cm.check_logical_root()?;
                            logical_entries.push(DirEntryInput {
                                name: name[2..].to_string(),
                                cid: child_cid,
                                tsize: cm.tsize,
                            });
                        }
                    }
                    None => *any_missing = true,
                }
            }
        }
        Ok(())
    }

    fn finish_frame(&mut self, frame: Frame) -> Result<CompletedChild, StoreError> {
        self.visiting.remove(&frame.cid);
        match frame.state {
            FrameState::File {
                pb,
                unixfs,
                child_metas,
                any_missing,
                max_child_height,
                ..
            } => {
                if any_missing {
                    return Ok(CompletedChild {
                        meta: None,
                        hamt_entries: Vec::new(),
                    });
                }
                let filesize = unixfs.filesize.unwrap();
                let mut expected_child_height: Option<usize> = None;
                let mut logical_sum: u64 = 0;
                let mut tsize_sum: u64 = 0;
                let last_idx = child_metas.len() - 1;

                for (i, (link, cm)) in pb.links.iter().zip(child_metas.iter()).enumerate() {
                    let link_tsize = link
                        .tsize
                        .ok_or_else(|| StoreError::invalid_graph("missing PBLink Tsize"))?;
                    if link_tsize != cm.tsize {
                        return Err(StoreError::invalid_graph(
                            "PBLink Tsize does not match child encoded DAG size",
                        ));
                    }
                    let bs = unixfs.blocksizes[i];
                    let (child_logical, child_fh) = match cm.kind {
                        NodeKindMeta::Raw => {
                            if cm.tsize == 0 || cm.tsize > CHUNK_SIZE as u64 {
                                return Err(StoreError::invalid_graph(
                                    "UnixFS File raw leaf size out of bounds (1..=262144)",
                                ));
                            }
                            if i < last_idx && cm.tsize != CHUNK_SIZE as u64 {
                                return Err(StoreError::invalid_graph(
                                    "non-final raw leaf in UnixFS File must be exactly 262144 bytes",
                                ));
                            }
                            (cm.tsize, 0usize)
                        }
                        NodeKindMeta::File {
                            logical_size,
                            file_height,
                            link_count,
                        } => {
                            if file_height == 0 || logical_size == 0 {
                                return Err(StoreError::invalid_graph(
                                    "UnixFS File interior child must be non-empty",
                                ));
                            }
                            if i < last_idx {
                                let expected_full = full_file_subtree_size(file_height)?;
                                if link_count != MAX_CHILDREN_PER_NODE
                                    || logical_size != expected_full
                                {
                                    return Err(StoreError::invalid_graph(
                                        "non-final interior File child is not full canonical subtree",
                                    ));
                                }
                            }
                            (logical_size, file_height)
                        }
                        _ => {
                            return Err(StoreError::invalid_graph(
                                "UnixFS File child must be Raw or File",
                            ));
                        }
                    };
                    if let Some(eh) = expected_child_height {
                        if eh != child_fh {
                            return Err(StoreError::invalid_graph(
                                "UnixFS File children must all have identical tree height",
                            ));
                        }
                    } else {
                        expected_child_height = Some(child_fh);
                    }
                    if bs != child_logical {
                        return Err(StoreError::invalid_graph(
                            "UnixFS File blocksize does not match child logical size",
                        ));
                    }
                    logical_sum = logical_sum.checked_add(bs).ok_or_else(|| {
                        StoreError::invalid_graph("UnixFS File filesize u64 overflow")
                    })?;
                    tsize_sum = tsize_sum.checked_add(cm.tsize).ok_or_else(|| {
                        StoreError::invalid_graph("UnixFS File tsize u64 overflow")
                    })?;
                }
                if logical_sum != filesize {
                    return Err(StoreError::invalid_graph(
                        "UnixFS File filesize does not equal sum of blocksizes",
                    ));
                }
                let total_tsize =
                    (frame.bytes_len as u64)
                        .checked_add(tsize_sum)
                        .ok_or_else(|| {
                            StoreError::invalid_graph("UnixFS File total tsize u64 overflow")
                        })?;
                let meta = NodeMeta {
                    kind: NodeKindMeta::File {
                        logical_size: filesize,
                        file_height: expected_child_height.unwrap_or(0) + 1,
                        link_count: pb.links.len(),
                    },
                    tsize: total_tsize,
                    subtree_height: max_child_height + 1,
                };
                self.validated.insert(frame.cid, meta.clone());
                Ok(CompletedChild {
                    meta: Some(meta),
                    hamt_entries: Vec::new(),
                })
            }
            FrameState::FlatDir {
                tsize_sum,
                any_missing,
                max_child_height,
                ..
            } => {
                if any_missing {
                    return Ok(CompletedChild {
                        meta: None,
                        hamt_entries: Vec::new(),
                    });
                }
                let total_tsize =
                    (frame.bytes_len as u64)
                        .checked_add(tsize_sum)
                        .ok_or_else(|| {
                            StoreError::invalid_graph("Directory total tsize u64 overflow")
                        })?;
                let meta = NodeMeta {
                    kind: NodeKindMeta::Directory,
                    tsize: total_tsize,
                    subtree_height: max_child_height + 1,
                };
                self.validated.insert(frame.cid, meta.clone());
                Ok(CompletedChild {
                    meta: Some(meta),
                    hamt_entries: Vec::new(),
                })
            }
            FrameState::Hamt {
                hamt_depth,
                tsize_sum,
                any_missing,
                max_child_height,
                logical_entries,
                ..
            } => {
                if any_missing {
                    return Ok(CompletedChild {
                        meta: None,
                        hamt_entries: Vec::new(),
                    });
                }
                if hamt_depth == 0 {
                    let flat_len = flat_directory_encoded_size(&logical_entries)?;
                    if flat_len <= HAMT_SPLIT_THRESHOLD_BYTES {
                        return Err(StoreError::invalid_graph(
                            "HAMTShard used for directory whose flat size is <= 256 KiB",
                        ));
                    }
                }
                let total_tsize =
                    (frame.bytes_len as u64)
                        .checked_add(tsize_sum)
                        .ok_or_else(|| {
                            StoreError::invalid_graph("HAMTShard total tsize u64 overflow")
                        })?;
                let meta = NodeMeta {
                    kind: if hamt_depth == 0 {
                        NodeKindMeta::HamtShard
                    } else {
                        NodeKindMeta::CollisionShard
                    },
                    tsize: total_tsize,
                    subtree_height: max_child_height + 1,
                };
                self.validated.insert(frame.cid, meta.clone());
                Ok(CompletedChild {
                    meta: Some(meta),
                    hamt_entries: if hamt_depth > 0 {
                        logical_entries
                    } else {
                        Vec::new()
                    },
                })
            }
        }
    }

    fn run(&mut self, root: &Cid) -> Result<Option<NodeMeta>, StoreError> {
        let mut stack: Vec<Frame> = Vec::new();
        match self.open_node(root, 0, None)? {
            Ok(done) => return Ok(done.meta),
            Err(frame) => stack.push(frame),
        }

        while let Some(top) = stack.last_mut() {
            let next_child = match &mut top.state {
                FrameState::File { pb, next_idx, .. } => {
                    if *next_idx < pb.links.len() {
                        let cid = cid_from_bytes(&pb.links[*next_idx].hash)?;
                        *next_idx += 1;
                        Some((cid, top.depth + 1, None))
                    } else {
                        None
                    }
                }
                FrameState::FlatDir { pb, next_idx, .. } => {
                    if *next_idx < pb.links.len() {
                        let cid = cid_from_bytes(&pb.links[*next_idx].hash)?;
                        *next_idx += 1;
                        Some((cid, top.depth + 1, None))
                    } else {
                        None
                    }
                }
                FrameState::Hamt {
                    pb,
                    next_idx,
                    hamt_depth,
                    ..
                } => {
                    if *next_idx < pb.links.len() {
                        let link = &pb.links[*next_idx];
                        let cid = cid_from_bytes(&link.hash)?;
                        let sub = if link.name.as_deref().is_some_and(|n| n.len() == 2) {
                            Some(*hamt_depth + 1)
                        } else {
                            None
                        };
                        *next_idx += 1;
                        Some((cid, top.depth + 1, sub))
                    } else {
                        None
                    }
                }
            };

            if let Some((child_cid, child_depth, expect_hamt)) = next_child {
                match self.open_node(&child_cid, child_depth, expect_hamt)? {
                    Ok(completed) => {
                        let parent = stack.last_mut().unwrap();
                        self.apply_child_to_parent(parent, completed)?;
                    }
                    Err(child_frame) => {
                        stack.push(child_frame);
                    }
                }
            } else {
                let finished = stack.pop().unwrap();
                let completed = self.finish_frame(finished)?;
                if let Some(parent) = stack.last_mut() {
                    self.apply_child_to_parent(parent, completed)?;
                } else {
                    return Ok(completed.meta);
                }
            }
        }

        Ok(None)
    }
}

fn full_file_subtree_size(file_height: usize) -> Result<u64, StoreError> {
    let mut size = CHUNK_SIZE as u64;
    for _ in 0..file_height {
        size = size
            .checked_mul(MAX_CHILDREN_PER_NODE as u64)
            .ok_or_else(|| StoreError::invalid_graph("file subtree size u64 overflow"))?;
    }
    Ok(size)
}

/// Validate the full reachable closure starting at `root` using `get_block`.
///
/// - Missing blocks return `409 content.incomplete` with up to 64 `Detail::Missing` CIDs.
/// - Digest mismatch returns `422 content.digestMismatch`.
/// - Cycles, unsupported codecs/layouts, or metadata mismatches return `422 content.invalidGraph`.
/// - Depth > 1024 or block > 2 MiB returns `413 protocol.tooLarge`.
pub fn validate_graph<F>(root: &Cid, get_block: F) -> Result<ValidatedGraphSummary, StoreError>
where
    F: FnMut(&Cid) -> Result<Option<Vec<u8>>, StoreError>,
{
    validate_with_kind(root, get_block).map(|(summary, _)| summary)
}

pub(crate) fn validate_directory<F>(root: &Cid, get_block: F) -> Result<(), StoreError>
where
    F: FnMut(&Cid) -> Result<Option<Vec<u8>>, StoreError>,
{
    if !validate_with_kind(root, get_block)?.1 {
        return Err(StoreError::wrong_kind("root must be a UnixFS directory"));
    }
    Ok(())
}

fn validate_with_kind<F>(
    root: &Cid,
    get_block: F,
) -> Result<(ValidatedGraphSummary, bool), StoreError>
where
    F: FnMut(&Cid) -> Result<Option<Vec<u8>>, StoreError>,
{
    let mut validator = Validator::new(get_block);
    let meta = validator.run(root)?;

    if !validator.missing.is_empty() || meta.is_none() {
        return Err(StoreError::with_detail(
            ErrorCode::ContentIncomplete,
            "content graph closure is incomplete",
            Detail::Missing {
                cids: validator.missing,
            },
        ));
    }

    let root_meta = meta.unwrap();
    root_meta.check_logical_root()?;
    let is_dir = matches!(
        root_meta.kind,
        NodeKindMeta::Directory | NodeKindMeta::HamtShard
    );
    Ok((
        ValidatedGraphSummary {
            root_cid: root.clone(),
            block_count: validator.validated.len(),
            tsize: root_meta.tsize,
            max_depth: root_meta.subtree_height,
        },
        is_dir,
    ))
}
