//! ABI §4.2–4.5 Content wire types and data-route header contracts.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cursor::{Cursor, Target};
use crate::error::{ErrorCode, ProtocolError};
use crate::path::{validate_bundle_path_set, validate_path_segment, BundleRelativePath, Path};
use crate::primitives::{Cid, Time, UInt, U64};
use crate::range::RangeResolution;
use crate::{MAX_COMMIT_CHANGES, MAX_LIST_LIMIT, MAX_PROBE_CIDS};

fn invalid_req(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

/// Normalized five-field ABI Bundle Manifest (§4.1, §4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub title: String,
    pub description: String,
    pub entry: BundleRelativePath,
    pub r#type: BundleRelativePath,
    pub preview: Option<BundleRelativePath>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ManifestWire {
    title: String,
    description: String,
    entry: BundleRelativePath,
    #[serde(rename = "type")]
    r#type: BundleRelativePath,
    #[serde(default, with = "::serde_with::rust::double_option")]
    preview: Option<Option<BundleRelativePath>>,
}

impl Manifest {
    /// Validate nonblank title and bundle-relative path collision/ancestor rules.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.title.trim().is_empty() {
            return Err(invalid_req("Manifest title must not be blank"));
        }
        if self
            .preview
            .as_ref()
            .is_some_and(|p| p.as_str().trim().is_empty())
        {
            return Err(invalid_req("Manifest preview must not be blank"));
        }
        validate_bundle_path_set(&self.entry, &self.r#type, self.preview.as_ref())
    }
}

impl Serialize for Manifest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ManifestWire {
            title: self.title.clone(),
            description: self.description.clone(),
            entry: self.entry.clone(),
            r#type: self.r#type.clone(),
            preview: Some(self.preview.clone()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Manifest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ManifestWire = crate::json::object(deserializer)?;
        let preview = wire
            .preview
            .ok_or_else(|| serde::de::Error::missing_field("preview"))?;
        Ok(Self {
            title: wire.title,
            description: wire.description,
            entry: wire.entry,
            r#type: wire.r#type,
            preview,
        })
    }
}

/// Discriminator for `Node` and `Entry.kind` (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    File,
    Block,
    Directory,
    Bundle,
}

impl NodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeKind::File => "file",
            NodeKind::Block => "block",
            NodeKind::Directory => "directory",
            NodeKind::Bundle => "bundle",
        }
    }
}

impl Serialize for NodeKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for NodeKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "file" => Ok(NodeKind::File),
            "block" => Ok(NodeKind::Block),
            "directory" => Ok(NodeKind::Directory),
            "bundle" => Ok(NodeKind::Bundle),
            _ => Err(serde::de::Error::custom(format!("unknown NodeKind: {s}"))),
        }
    }
}

/// Tagged union of inspected content nodes (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    File {
        size: U64,
    },
    Block {
        size: U64,
    },
    Directory {
        entries: U64,
        invalid_manifest: bool,
    },
    Bundle {
        entries: U64,
        tid: Cid,
        manifest_cid: Cid,
        manifest: Manifest,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum NodeWire {
    File {
        size: U64,
    },
    Block {
        codec: String,
        size: U64,
    },
    #[serde(rename_all = "camelCase")]
    Directory {
        entries: U64,
        invalid_manifest: bool,
    },
    #[serde(rename_all = "camelCase")]
    Bundle {
        entries: U64,
        tid: Cid,
        manifest_cid: Cid,
        manifest: Manifest,
    },
}

impl Node {
    pub fn kind(&self) -> NodeKind {
        match self {
            Node::File { .. } => NodeKind::File,
            Node::Block { .. } => NodeKind::Block,
            Node::Directory { .. } => NodeKind::Directory,
            Node::Bundle { .. } => NodeKind::Bundle,
        }
    }
}

impl Serialize for Node {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Node::File { size } => NodeWire::File { size: *size },
            Node::Block { size } => NodeWire::Block {
                codec: "raw".to_string(),
                size: *size,
            },
            Node::Directory {
                entries,
                invalid_manifest,
            } => NodeWire::Directory {
                entries: *entries,
                invalid_manifest: *invalid_manifest,
            },
            Node::Bundle {
                entries,
                tid,
                manifest_cid,
                manifest,
            } => NodeWire::Bundle {
                entries: *entries,
                tid: tid.clone(),
                manifest_cid: manifest_cid.clone(),
                manifest: manifest.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: NodeWire = crate::json::object(deserializer)?;
        match wire {
            NodeWire::File { size } => Ok(Node::File { size }),
            NodeWire::Block { codec, size } => {
                if codec != "raw" {
                    return Err(serde::de::Error::custom("Block node codec must be \"raw\""));
                }
                Ok(Node::Block { size })
            }
            NodeWire::Directory {
                entries,
                invalid_manifest,
            } => Ok(Node::Directory {
                entries,
                invalid_manifest,
            }),
            NodeWire::Bundle {
                entries,
                tid,
                manifest_cid,
                manifest,
            } => {
                if tid.codec() != 0x71 || manifest_cid.codec() != 0x70 {
                    return Err(serde::de::Error::custom(
                        "expected DAG-CBOR TID and DAG-PB manifest CID",
                    ));
                }
                manifest.validate().map_err(serde::de::Error::custom)?;
                Ok(Node::Bundle {
                    entries,
                    tid,
                    manifest_cid,
                    manifest,
                })
            }
        }
    }
}

/// Origin/endpoint CID pair (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub root_cid: Cid,
    pub cid: Cid,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ResolvedWire {
    root_cid: Cid,
    cid: Cid,
}

impl Serialize for Resolved {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ResolvedWire {
            root_cid: self.root_cid.clone(),
            cid: self.cid.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Resolved {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ResolvedWire = crate::json::object(deserializer)?;
        Ok(Self {
            root_cid: wire.root_cid,
            cid: wire.cid,
        })
    }
}

/// Response for `content.inspect` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inspection {
    pub root_cid: Cid,
    pub cid: Cid,
    pub node: Node,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InspectionWire {
    root_cid: Cid,
    cid: Cid,
    node: Node,
}

impl Serialize for Inspection {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        InspectionWire {
            root_cid: self.root_cid.clone(),
            cid: self.cid.clone(),
            node: self.node.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Inspection {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: InspectionWire = crate::json::object(deserializer)?;
        Ok(Self {
            root_cid: wire.root_cid,
            cid: wire.cid,
            node: wire.node,
        })
    }
}

/// Logical directory child entry (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub cid: Cid,
    pub kind: NodeKind,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EntryWire {
    name: String,
    cid: Cid,
    kind: NodeKind,
}

impl Serialize for Entry {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        EntryWire {
            name: self.name.clone(),
            cid: self.cid.clone(),
            kind: self.kind,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Entry {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: EntryWire = crate::json::object(deserializer)?;
        validate_path_segment(&wire.name).map_err(serde::de::Error::custom)?;
        Ok(Self {
            name: wire.name,
            cid: wire.cid,
            kind: wire.kind,
        })
    }
}

/// Paginated directory listing response for `content.list` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub root_cid: Cid,
    pub cid: Cid,
    pub entries: Vec<Entry>,
    pub next: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PageWire {
    root_cid: Cid,
    cid: Cid,
    entries: Vec<Entry>,
    #[serde(default, with = "::serde_with::rust::double_option")]
    next: Option<Option<String>>,
}

impl Page {
    /// Check request-dependent limits after decoding a page.
    pub fn validate_for(&self, request: &ContentListRequest) -> Result<(), ProtocolError> {
        request.validate()?;
        if self.entries.len() > request.limit.get() as usize
            || request.after.as_ref().is_some_and(|after| {
                self.entries
                    .first()
                    .is_some_and(|entry| &entry.name <= after)
            })
            || request
                .target
                .root
                .as_ref()
                .is_some_and(|root| root != &self.root_cid)
            || (request.target.path.is_root() && self.cid != self.root_cid)
        {
            return Err(invalid_req("page does not match content.list request"));
        }
        Ok(())
    }
}

impl Serialize for Page {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PageWire {
            root_cid: self.root_cid.clone(),
            cid: self.cid.clone(),
            entries: self.entries.clone(),
            next: Some(self.next.clone()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Page {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: PageWire = crate::json::object(deserializer)?;
        let next = wire
            .next
            .ok_or_else(|| serde::de::Error::missing_field("next"))?;
        if wire.entries.len() > MAX_LIST_LIMIT as usize
            || wire.entries.windows(2).any(|p| p[0].name >= p[1].name)
            || next
                .as_ref()
                .is_some_and(|name| Some(name) != wire.entries.last().map(|e| &e.name))
        {
            return Err(serde::de::Error::custom(
                "invalid page length, entry order or continuation",
            ));
        }
        Ok(Self {
            root_cid: wire.root_cid,
            cid: wire.cid,
            entries: wire.entries,
            next,
        })
    }
}

/// Upload receipt for `POST /v1/content/file` and `POST /v1/content/car` (§4.2, §4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub cid: Cid,
    pub protected_until: Time,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReceiptWire {
    cid: Cid,
    protected_until: Time,
}

impl Serialize for Receipt {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ReceiptWire {
            cid: self.cid.clone(),
            protected_until: self.protected_until.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Receipt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ReceiptWire = crate::json::object(deserializer)?;
        Ok(Self {
            cid: wire.cid,
            protected_until: wire.protected_until,
        })
    }
}

/// Presence state returned by `content.probe` (§4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Presence {
    Missing,
    Partial,
    Complete,
}

impl Serialize for Presence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let s = match self {
            Presence::Missing => "missing",
            Presence::Partial => "partial",
            Presence::Complete => "complete",
        };
        serializer.serialize_str(s)
    }
}

impl<'de> Deserialize<'de> for Presence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "missing" => Ok(Presence::Missing),
            "partial" => Ok(Presence::Partial),
            "complete" => Ok(Presence::Complete),
            _ => Err(serde::de::Error::custom(format!("unknown Presence: {s}"))),
        }
    }
}

/// Response for `content.probe` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Availability {
    pub states: Vec<Presence>,
    pub protected_until: Time,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AvailabilityWire {
    states: Vec<Presence>,
    protected_until: Time,
}

impl Availability {
    pub fn validate_for(&self, request: &ContentProbeRequest) -> Result<(), ProtocolError> {
        request.validate()?;
        if self.states.len() != request.cids.len() {
            return Err(invalid_req("expected one probe state per input CID"));
        }
        Ok(())
    }
}

impl Serialize for Availability {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AvailabilityWire {
            states: self.states.clone(),
            protected_until: self.protected_until.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Availability {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: AvailabilityWire = crate::json::object(deserializer)?;
        if !(1..=MAX_PROBE_CIDS).contains(&wire.states.len()) {
            return Err(serde::de::Error::custom("invalid probe result length"));
        }
        Ok(Self {
            states: wire.states,
            protected_until: wire.protected_until,
        })
    }
}

/// Compare-and-swap condition for `content.commit` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Condition {
    Any,
    Absent,
    Equal { cid: Cid },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum ConditionWire {
    Any {},
    Absent {},
    Equal { cid: Cid },
}

impl Serialize for Condition {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Condition::Any => ConditionWire::Any {},
            Condition::Absent => ConditionWire::Absent {},
            Condition::Equal { cid } => ConditionWire::Equal { cid: cid.clone() },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ConditionWire = crate::json::object(deserializer)?;
        Ok(match wire {
            ConditionWire::Any {} => Condition::Any,
            ConditionWire::Absent {} => Condition::Absent,
            ConditionWire::Equal { cid } => Condition::Equal { cid },
        })
    }
}

/// Single tree mutation in `content.commit` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Bind {
        path: Path,
        cid: Cid,
        expect: Condition,
    },
    Remove {
        path: Path,
        expect: Condition,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum ChangeWire {
    Bind {
        path: Path,
        cid: Cid,
        expect: Condition,
    },
    Remove {
        path: Path,
        expect: Condition,
    },
}

impl Change {
    pub fn path(&self) -> &Path {
        match self {
            Change::Bind { path, .. } | Change::Remove { path, .. } => path,
        }
    }
}

impl Serialize for Change {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Change::Bind { path, cid, expect } => ChangeWire::Bind {
                path: path.clone(),
                cid: cid.clone(),
                expect: expect.clone(),
            },
            Change::Remove { path, expect } => ChangeWire::Remove {
                path: path.clone(),
                expect: expect.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Change {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ChangeWire = crate::json::object(deserializer)?;
        Ok(match wire {
            ChangeWire::Bind { path, cid, expect } => Change::Bind { path, cid, expect },
            ChangeWire::Remove { path, expect } => Change::Remove { path, expect },
        })
    }
}

/// Request for `content.inspect` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentInspectRequest {
    pub target: Target,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContentInspectRequestWire {
    target: Target,
}

impl Serialize for ContentInspectRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentInspectRequestWire {
            target: self.target.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContentInspectRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ContentInspectRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            target: wire.target,
        })
    }
}

/// Request for `content.list` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentListRequest {
    pub target: Target,
    pub after: Option<String>,
    pub limit: UInt,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContentListRequestWire {
    target: Target,
    #[serde(default, with = "::serde_with::rust::double_option")]
    after: Option<Option<String>>,
    limit: UInt,
}

impl ContentListRequest {
    /// Validate contextual bounds (`limit` in `1..=1024`).
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let lim = self.limit.get();
        if lim == 0 || lim > MAX_LIST_LIMIT {
            return Err(invalid_req("content.list limit must be in 1..=1024"));
        }
        Ok(())
    }
}

impl Serialize for ContentListRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentListRequestWire {
            target: self.target.clone(),
            after: Some(self.after.clone()),
            limit: self.limit,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContentListRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ContentListRequestWire = crate::json::object(deserializer)?;
        let after = wire
            .after
            .ok_or_else(|| serde::de::Error::missing_field("after"))?;
        Ok(Self {
            target: wire.target,
            after,
            limit: wire.limit,
        })
    }
}

/// Request for `content.probe` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentProbeRequest {
    pub cids: Vec<Cid>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ContentProbeRequestWire {
    cids: Vec<Cid>,
}

impl ContentProbeRequest {
    /// Validate contextual bounds (`1..=4096` CIDs).
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.cids.len() > MAX_PROBE_CIDS {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "content.probe exceeds 4096 CIDs",
            ));
        }
        if self.cids.is_empty() {
            return Err(invalid_req(
                "content.probe cids must contain 1..=4096 items",
            ));
        }
        Ok(())
    }
}

impl Serialize for ContentProbeRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentProbeRequestWire {
            cids: self.cids.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContentProbeRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ContentProbeRequestWire = crate::json::object(deserializer)?;
        Ok(Self { cids: wire.cids })
    }
}

/// Request for `content.commit` (§4.2, §4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentCommitRequest {
    pub expected_head: Option<Cid>,
    pub changes: Vec<Change>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContentCommitRequestWire {
    #[serde(default, with = "::serde_with::rust::double_option")]
    expected_head: Option<Option<Cid>>,
    changes: Vec<Change>,
}

impl ContentCommitRequest {
    /// Validate `1..=1024` changes, no root `/`, no duplicate paths, no ancestor overlap.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        Self::validate_changes(&self.changes)
    }

    /// Validate a borrowed batch without cloning its changes.
    pub fn validate_changes(changes: &[Change]) -> Result<(), ProtocolError> {
        if changes.len() > MAX_COMMIT_CHANGES {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "content.commit exceeds 1024 changes",
            ));
        }
        if changes.is_empty() {
            return Err(invalid_req(
                "content.commit changes must contain 1..=1024 items",
            ));
        }
        for change in changes {
            if change.path().is_root() {
                return Err(invalid_req("content.commit change path cannot be '/'"));
            }
        }
        let mut sorted: Vec<&Path> = changes.iter().map(Change::path).collect();
        // Sort by segments so "/a!" cannot separate "/a" from "/a/b".
        sorted.sort_unstable_by(|a, b| a.as_str().split('/').cmp(b.as_str().split('/')));
        for pair in sorted.windows(2) {
            if pair[0] == pair[1] || pair[0].is_ancestor_of(pair[1]) {
                return Err(invalid_req(
                    "content.commit changes contain duplicate or overlapping paths",
                ));
            }
        }
        Ok(())
    }
}

impl Serialize for ContentCommitRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentCommitRequestWire {
            expected_head: Some(self.expected_head.clone()),
            changes: self.changes.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContentCommitRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ContentCommitRequestWire = crate::json::object(deserializer)?;
        let expected_head = wire
            .expected_head
            .ok_or_else(|| serde::de::Error::missing_field("expectedHead"))?;
        Ok(Self {
            expected_head,
            changes: wire.changes,
        })
    }
}

/// Response for `content.commit` (§4.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentCommitResponse {
    pub head_cid: Cid,
    pub cursor: Cursor,
    pub previous_head: Cid,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ContentCommitResponseWire {
    head_cid: Cid,
    cursor: Cursor,
    previous_head: Cid,
}

impl Serialize for ContentCommitResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ContentCommitResponseWire {
            head_cid: self.head_cid.clone(),
            cursor: self.cursor.clone(),
            previous_head: self.previous_head.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ContentCommitResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ContentCommitResponseWire = crate::json::object(deserializer)?;
        Ok(Self {
            head_cid: wire.head_cid,
            cursor: wire.cursor,
            previous_head: wire.previous_head,
        })
    }
}

/// Protocol-level response headers for `GET /v1/content/file` (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileDownloadHeaders {
    pub root_cid: Cid,
    pub node_cid: Cid,
    pub etag: String,
    pub accept_ranges: &'static str,
    pub content_length: u64,
    pub content_range: Option<String>,
}

impl FileDownloadHeaders {
    /// Build canonical download headers from origin/endpoint CIDs and a 200/206 `RangeResolution`.
    pub fn from_resolution(
        root_cid: Cid,
        node_cid: Cid,
        resolution: &RangeResolution,
    ) -> Result<Self, ProtocolError> {
        let content_length = resolution.content_length().ok_or_else(|| {
            ProtocolError::new(
                ErrorCode::ContentUnsatisfiedRange,
                "cannot build success download headers for 416 Unsatisfied range",
            )
        })?;
        let etag = format!("\"{}\"", node_cid.as_str());
        Ok(Self {
            root_cid,
            node_cid,
            etag,
            accept_ranges: "bytes",
            content_length,
            content_range: resolution.content_range_header(),
        })
    }
}

/// Protocol-level response headers for `GET /v1/content/car` (§4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarDownloadHeaders {
    pub root_cid: Cid,
    pub node_cid: Cid,
}
