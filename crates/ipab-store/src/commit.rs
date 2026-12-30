//! Per-root CAS `content.commit`, prefix-tree merge, crash-atomic HEAD switch,
//! and publication event hook (ABI §4.4).

use ipab_protocol::{Cid, Cursor};

/// Result of a `content.commit` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutcome {
    pub previous_head: Cid,
    pub head_cid: Cid,
    pub changed: bool,
    pub cursor: Cursor,
}

/// Published `content.headChanged` event payload with its authoritative cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadChangedEvent {
    pub root_id: String,
    pub previous_head: Cid,
    pub head_cid: Cid,
    pub cursor: Cursor,
}

/// Publication boundary hook used by `ipab-kernel` (and tests) to assign
/// authoritative `Cursor`s and publish `content.headChanged` exactly once
/// after durable HEAD switch.
pub trait EventPublisher: Send + Sync {
    /// Current authoritative cursor (used for snapshot reads and no-op commits).
    fn current_cursor(&self) -> Cursor;

    /// Publish a durable HEAD change and return the newly assigned cursor.
    fn publish_head_changed(&self, root_id: &str, previous_head: &Cid, head_cid: &Cid) -> Cursor;
}

#[cfg(feature = "fault-injection")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommitCheckpoint {
    Queued,
    Captured,
    Building,
    AfterBlockInstallBeforeHeadSwitch,
    AfterHeadSwitchBeforeResponse,
}

/// Deterministic fault/crash injection points for durability & recovery testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FaultPoint {
    #[default]
    None,
    /// Fail mid-way while writing an unverified partial block.
    DuringPartialBlockWrite,
    /// Fail to persist the renamed block's directory entry.
    DirectorySync,
    /// Fail after all candidate blocks are durably installed, before HEAD switch.
    AfterBlockInstallBeforeHeadSwitch,
    /// Fail after durable HEAD switch, simulating response loss before reply delivery.
    AfterHeadSwitchBeforeResponse,
    /// Fail after GC logical deletion commits, before external byte reclamation.
    BetweenGcLogicalDeleteAndUnlink,
    /// Simulate disk-full (`507 storage.full`) on block write.
    DiskFullOnBlockWrite,
    /// Simulate disk-full (`507 storage.full`) on metadata/staging write.
    DiskFullOnMetadataWrite,
}
