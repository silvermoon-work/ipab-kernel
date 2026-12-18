//! ABI §3 shared `Cursor`, `Head`, `Target`, and Kernel wire contracts.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ErrorCode, ProtocolError};
use crate::path::Path;
use crate::primitives::{is_canonical_lowercase_uuid, Cid, Empty, Id, SemVer, U64};

/// Authoritative publish sequence cursor `<boot UUID>:<U64>` (§3, §6).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Cursor {
    boot: String,
    sequence: U64,
}

impl Cursor {
    /// Parse a `<boot UUID>:<U64>` cursor string.
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        let (boot, seq) = s.split_once(':').ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::ProtocolInvalidRequest,
                "cursor must have format <boot UUID>:<U64>",
            )
        })?;
        let sequence = U64::parse(seq)?;
        Self::new(boot, sequence)
    }

    /// Construct a cursor from a validated lowercase canonical UUID and sequence number.
    pub fn new(boot: &str, sequence: U64) -> Result<Self, ProtocolError> {
        if !is_canonical_lowercase_uuid(boot) {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolInvalidRequest,
                "cursor boot ID must be a lowercase canonical UUID",
            ));
        }
        Ok(Self {
            boot: boot.to_string(),
            sequence,
        })
    }

    pub fn boot(&self) -> &str {
        &self.boot
    }

    pub fn sequence(&self) -> U64 {
        self.sequence
    }

    pub fn to_wire_string(&self) -> String {
        format!("{}:{}", self.boot, self.sequence)
    }
}

impl fmt::Display for Cursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_wire_string())
    }
}

impl Serialize for Cursor {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_wire_string())
    }
}

impl<'de> Deserialize<'de> for Cursor {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Cursor::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Content tree root + event cursor pair (§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    pub head_cid: Cid,
    pub cursor: Cursor,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HeadWire {
    head_cid: Cid,
    cursor: Cursor,
}

impl Serialize for Head {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        HeadWire {
            head_cid: self.head_cid.clone(),
            cursor: self.cursor.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Head {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: HeadWire = crate::json::object(deserializer)?;
        Ok(Self {
            head_cid: wire.head_cid,
            cursor: wire.cursor,
        })
    }
}

/// Snapshot/tree traversal target `{root: Cid|null, path: Path}` (§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub root: Option<Cid>,
    pub path: Path,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TargetWire {
    #[serde(default, with = "::serde_with::rust::double_option")]
    root: Option<Option<Cid>>,
    path: Path,
}

impl Serialize for Target {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TargetWire {
            root: Some(self.root.clone()),
            path: self.path.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TargetWire = crate::json::object(deserializer)?;
        let root = wire
            .root
            .ok_or_else(|| serde::de::Error::missing_field("root"))?;
        Ok(Self {
            root,
            path: wire.path,
        })
    }
}

/// Implementation identity inside `KernelInfo` (§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplementationInfo {
    pub name: String,
    pub version: SemVer,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ImplementationInfoWire {
    name: String,
    version: SemVer,
}

impl Serialize for ImplementationInfo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ImplementationInfoWire {
            name: self.name.clone(),
            version: self.version.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ImplementationInfo {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ImplementationInfoWire = crate::json::object(deserializer)?;
        Ok(Self {
            name: wire.name,
            version: wire.version,
        })
    }
}

/// Response payload for `kernel.inspect` (§3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelInfo {
    pub head_cid: Cid,
    pub cursor: Cursor,
    pub abi_version: SemVer,
    pub implementation: ImplementationInfo,
    pub device_id: Id,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct KernelInfoWire {
    head_cid: Cid,
    cursor: Cursor,
    abi_version: SemVer,
    implementation: ImplementationInfo,
    device_id: Id,
}

impl Serialize for KernelInfo {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        KernelInfoWire {
            head_cid: self.head_cid.clone(),
            cursor: self.cursor.clone(),
            abi_version: self.abi_version.clone(),
            implementation: self.implementation.clone(),
            device_id: self.device_id.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for KernelInfo {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: KernelInfoWire = crate::json::object(deserializer)?;
        if wire.abi_version.major() != 1 {
            return Err(serde::de::Error::custom(
                "abiVersion major version must be 1 for /v1",
            ));
        }
        Ok(Self {
            head_cid: wire.head_cid,
            cursor: wire.cursor,
            abi_version: wire.abi_version,
            implementation: wire.implementation,
            device_id: wire.device_id,
        })
    }
}

/// Request payload for `kernel.ping` (§3).
pub type KernelPingRequest = Empty;

/// Response payload for `kernel.ping` (§3).
pub type KernelPingResponse = Empty;

/// Request payload for `kernel.inspect` (§3).
pub type KernelInspectRequest = Empty;
