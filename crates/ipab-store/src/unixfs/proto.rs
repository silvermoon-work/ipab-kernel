//! Canonical DAG-PB & UnixFS v1 protobuf definitions and strict encoder/decoder (ABI §4.1).

use crate::error::StoreError;

/// DAG-PB `PBLink` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbLink {
    pub hash: Vec<u8>,
    pub name: Option<String>,
    pub tsize: Option<u64>,
}

/// DAG-PB `PBNode` message (canonical wire order: `Links` before `Data`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PbNode {
    pub links: Vec<PbLink>,
    pub data: Option<Vec<u8>>,
}

/// UnixFS v1 `Data.DataType` enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum UnixFsType {
    Raw = 0,
    Directory = 1,
    File = 2,
    Metadata = 3,
    Symlink = 4,
    HamtShard = 5,
}

/// UnixFS v1 `Data` payload (canonical ascending field order, unpacked `blocksizes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnixFsData {
    pub data_type: UnixFsType,
    pub data: Option<Vec<u8>>,
    pub filesize: Option<u64>,
    pub blocksizes: Vec<u64>,
    pub hash_type: Option<u64>,
    pub fanout: Option<u64>,
}

/// Encode an unsigned LEB128 varint in shortest form.
pub(crate) fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (value & 0x7f) as u8;
        value >>= 7;
        if value != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if value == 0 {
            break;
        }
    }
}

/// Decode a strictly shortest-form unsigned LEB128 varint from `buf` starting at `*pos`.
pub(crate) fn decode_varint_strict(buf: &[u8], pos: &mut usize) -> Result<u64, StoreError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    let start = *pos;

    loop {
        if *pos >= buf.len() {
            return Err(StoreError::invalid_graph("truncated varint"));
        }
        let byte = buf[*pos];
        *pos += 1;

        if shift == 63 && byte > 1 {
            return Err(StoreError::invalid_graph("varint overflows u64"));
        }

        let low = (byte & 0x7f) as u64;
        // Reject non-shortest varint: if this is a continuation byte (not the first) and is 0x00,
        // the value could have been encoded in fewer bytes.
        if (byte & 0x80) == 0 && (*pos - start) > 1 && low == 0 {
            return Err(StoreError::invalid_graph("non-shortest varint encoding"));
        }

        result |= low << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
        if shift >= 64 {
            return Err(StoreError::invalid_graph("varint too long"));
        }
    }
}

fn decode_bytes_field<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], StoreError> {
    let len = decode_varint_strict(buf, pos)?;
    let len = usize::try_from(len)
        .map_err(|_| StoreError::invalid_graph("length-delimited field exceeds usize"))?;
    let end = pos
        .checked_add(len)
        .ok_or_else(|| StoreError::invalid_graph("length-delimited field offset overflow"))?;
    if end > buf.len() {
        return Err(StoreError::invalid_graph(
            "truncated length-delimited protobuf field",
        ));
    }
    let slice = &buf[*pos..end];
    *pos = end;
    Ok(slice)
}

fn encode_pb_link(link: &PbLink, out: &mut Vec<u8>) -> Result<(), StoreError> {
    if link.hash.is_empty() {
        return Err(StoreError::invalid_graph("PBLink Hash must not be empty"));
    }
    let tsize = link
        .tsize
        .ok_or_else(|| StoreError::invalid_graph("PBLink Tsize is mandatory"))?;

    let mut inner = Vec::with_capacity(link.hash.len() + 16);
    // Field 1: Hash (wire type 2 -> tag 0x0a)
    inner.push(0x0a);
    encode_varint(link.hash.len() as u64, &mut inner);
    inner.extend_from_slice(&link.hash);

    // Field 2: Name (wire type 2 -> tag 0x12)
    if let Some(ref name) = link.name {
        inner.push(0x12);
        encode_varint(name.len() as u64, &mut inner);
        inner.extend_from_slice(name.as_bytes());
    }

    // Field 3: Tsize (wire type 0 -> tag 0x18)
    inner.push(0x18);
    encode_varint(tsize, &mut inner);

    // Outer PBNode.Links field 2 (wire type 2 -> tag 0x12)
    out.push(0x12);
    encode_varint(inner.len() as u64, out);
    out.extend_from_slice(&inner);
    Ok(())
}

fn decode_pb_link_strict(bytes: &[u8]) -> Result<PbLink, StoreError> {
    let mut pos = 0;
    let mut last_field: u64 = 0;
    let mut hash: Option<Vec<u8>> = None;
    let mut name: Option<String> = None;
    let mut tsize: Option<u64> = None;

    while pos < bytes.len() {
        let tag = decode_varint_strict(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;

        if field_num <= last_field {
            return Err(StoreError::invalid_graph(
                "non-canonical or duplicate PBLink field order",
            ));
        }
        last_field = field_num;

        match (field_num, wire_type) {
            (1, 2) => {
                let raw = decode_bytes_field(bytes, &mut pos)?;
                if raw.is_empty() {
                    return Err(StoreError::invalid_graph("empty PBLink Hash"));
                }
                hash = Some(raw.to_vec());
            }
            (2, 2) => {
                let raw = decode_bytes_field(bytes, &mut pos)?;
                let s = std::str::from_utf8(raw)
                    .map_err(|_| StoreError::invalid_graph("PBLink Name is not valid UTF-8"))?;
                name = Some(s.to_string());
            }
            (3, 0) => {
                let val = decode_varint_strict(bytes, &mut pos)?;
                tsize = Some(val);
            }
            _ => {
                return Err(StoreError::invalid_graph(
                    "unknown field or wire type in PBLink",
                ));
            }
        }
    }

    let hash = hash.ok_or_else(|| StoreError::invalid_graph("missing PBLink Hash"))?;
    let tsize = tsize.ok_or_else(|| StoreError::invalid_graph("missing mandatory PBLink Tsize"))?;
    Ok(PbLink {
        hash,
        name,
        tsize: Some(tsize),
    })
}

/// Encode a `PBNode` using canonical DAG-PB rules (links before data, shortest varints).
pub fn encode_pb_node(node: &PbNode) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();
    // Canonical DAG-PB wire order: Links (field 2) before Data (field 1).
    for link in &node.links {
        encode_pb_link(link, &mut out)?;
    }
    if let Some(ref data) = node.data {
        out.push(0x0a);
        encode_varint(data.len() as u64, &mut out);
        out.extend_from_slice(data);
    }
    Ok(out)
}

/// Strictly decode a `PBNode`, rejecting non-canonical field order, non-shortest varints,
/// unknown fields, or missing mandatory `Tsize`.
pub fn decode_pb_node_strict(bytes: &[u8]) -> Result<PbNode, StoreError> {
    let mut pos = 0;
    let mut links = Vec::new();
    let mut data: Option<Vec<u8>> = None;

    while pos < bytes.len() {
        let tag = decode_varint_strict(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;

        match (field_num, wire_type) {
            (2, 2) => {
                if data.is_some() {
                    return Err(StoreError::invalid_graph(
                        "non-canonical PBNode: Links must precede Data",
                    ));
                }
                let raw = decode_bytes_field(bytes, &mut pos)?;
                links.push(decode_pb_link_strict(raw)?);
            }
            (1, 2) => {
                if data.is_some() {
                    return Err(StoreError::invalid_graph("duplicate PBNode Data field"));
                }
                let raw = decode_bytes_field(bytes, &mut pos)?;
                data = Some(raw.to_vec());
            }
            _ => {
                return Err(StoreError::invalid_graph(
                    "unknown field or wire type in PBNode",
                ));
            }
        }
    }

    Ok(PbNode { links, data })
}

/// Encode a `UnixFsData` payload in canonical ascending field order with unpacked `blocksizes`.
pub fn encode_unixfs_data(data: &UnixFsData) -> Result<Vec<u8>, StoreError> {
    let mut out = Vec::new();

    // Field 1: Type (varint, tag 0x08)
    out.push(0x08);
    encode_varint(data.data_type as u64, &mut out);

    // Field 2: Data (bytes, tag 0x12)
    if let Some(ref payload) = data.data {
        out.push(0x12);
        encode_varint(payload.len() as u64, &mut out);
        out.extend_from_slice(payload);
    }

    // Field 3: filesize (varint, tag 0x18)
    if let Some(fs) = data.filesize {
        out.push(0x18);
        encode_varint(fs, &mut out);
    }

    // Field 4: blocksizes (repeated unpacked varint, tag 0x20)
    for &bs in &data.blocksizes {
        out.push(0x20);
        encode_varint(bs, &mut out);
    }

    // Field 5: hashType (varint, tag 0x28)
    if let Some(ht) = data.hash_type {
        out.push(0x28);
        encode_varint(ht, &mut out);
    }

    // Field 6: fanout (varint, tag 0x30)
    if let Some(fo) = data.fanout {
        out.push(0x30);
        encode_varint(fo, &mut out);
    }

    Ok(out)
}

/// Strictly decode a `UnixFsData` payload, rejecting packed `blocksizes`, mode/mtime,
/// out-of-order fields, non-shortest varints, or unknown fields.
pub fn decode_unixfs_data_strict(bytes: &[u8]) -> Result<UnixFsData, StoreError> {
    let mut pos = 0;
    let mut last_field: u64 = 0;
    let mut data_type: Option<UnixFsType> = None;
    let mut data: Option<Vec<u8>> = None;
    let mut filesize: Option<u64> = None;
    let mut blocksizes = Vec::new();
    let mut hash_type: Option<u64> = None;
    let mut fanout: Option<u64> = None;

    while pos < bytes.len() {
        let tag = decode_varint_strict(bytes, &mut pos)?;
        let field_num = tag >> 3;
        let wire_type = tag & 0x07;

        // Strictly ascending field order; only field 4 (unpacked blocksizes) may repeat.
        if field_num < last_field || (field_num == last_field && field_num != 4) {
            return Err(StoreError::invalid_graph(
                "non-canonical or duplicate UnixFS Data field order",
            ));
        }
        last_field = field_num;

        match (field_num, wire_type) {
            (1, 0) => {
                let raw = decode_varint_strict(bytes, &mut pos)?;
                let parsed = match raw {
                    0 => UnixFsType::Raw,
                    1 => UnixFsType::Directory,
                    2 => UnixFsType::File,
                    3 => UnixFsType::Metadata,
                    4 => UnixFsType::Symlink,
                    5 => UnixFsType::HamtShard,
                    _ => {
                        return Err(StoreError::invalid_graph("unknown UnixFS DataType"));
                    }
                };
                data_type = Some(parsed);
            }
            (2, 2) => {
                let raw = decode_bytes_field(bytes, &mut pos)?;
                data = Some(raw.to_vec());
            }
            (3, 0) => {
                filesize = Some(decode_varint_strict(bytes, &mut pos)?);
            }
            (4, 0) => {
                blocksizes.push(decode_varint_strict(bytes, &mut pos)?);
            }
            (5, 0) => {
                hash_type = Some(decode_varint_strict(bytes, &mut pos)?);
            }
            (6, 0) => {
                fanout = Some(decode_varint_strict(bytes, &mut pos)?);
            }
            _ => {
                return Err(StoreError::invalid_graph(
                    "unsupported or non-canonical UnixFS Data field",
                ));
            }
        }
    }

    let data_type =
        data_type.ok_or_else(|| StoreError::invalid_graph("missing UnixFS Data.Type"))?;
    Ok(UnixFsData {
        data_type,
        data,
        filesize,
        blocksizes,
        hash_type,
        fanout,
    })
}
