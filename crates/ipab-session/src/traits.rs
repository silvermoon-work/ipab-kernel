//! Trait-decoupled Layer 1 boundaries for `ipab-session`.
//!
//! `ipab-session` depends only on `ipab-protocol` among workspace crates.
//! `ipab-kernel` implements these traits in Phase 5 to wire `ipab-store`,
//! `ipab-trust`, and the authoritative SSE event publisher.

use std::future::Future;
use std::pin::Pin;

use ipab_protocol::{Cid, Cursor, Process, SessionLogEvent, SessionMessageEvent};

use crate::error::SessionError;

/// Boxed `Send` future alias used by boundary traits (Rust 1.85.0 MSRV compatible).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Opaque RAII guard that pins an immutable program closure against GC until
/// preparation fails or the supervised process tree has exited and been reaped.
pub type ClosureGuard = Box<dyn Send + Sync>;

/// Opaque RAII guard held across final launch trust verification and OS process
/// creation so concurrent `trust.apply` / `trust.install` cannot race with spawn.
pub type LaunchTrustGuard = Box<dyn Send>;

/// Kind of entry extracted from a Bundle for safe read-only materialization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProgramEntryKind {
    /// Regular file with immutable byte contents.
    File(Vec<u8>),
    /// Directory node.
    Directory,
    /// Symlink or link-like entry (always rejected by materialization).
    Symlink(String),
}

/// Single entry inside a prepared Bundle closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramEntry {
    /// Bundle-relative path (e.g. `index.mjs` or `lib/helper.mjs`).
    pub rel_path: String,
    pub kind: ProgramEntryKind,
}

/// Verified, GC-protected executable Bundle ready for read-only materialization.
pub struct PreparedProgram {
    pub app_cid: Cid,
    /// Bundle-relative `.mjs` entry path.
    pub entry_path: String,
    /// All entries in the Bundle closure to materialize.
    pub entries: Vec<ProgramEntry>,
    /// Closure pin guard kept alive until materialization fails or process tree exits.
    pub closure_guard: ClosureGuard,
}

/// Decoupled program-source boundary (implemented over `ipab-store` in `ipab-kernel`).
pub trait ProgramMaterializer: Send + Sync {
    /// Pin, verify, and load the immutable Bundle closure for `app_cid`.
    ///
    /// Must preserve specific content/storage ABI errors (`content.notFound`,
    /// `content.incomplete`, `content.invalidGraph`, `content.digestMismatch`,
    /// `storage.failure`, `storage.full`) and `session.invalidProgram`.
    fn prepare_program<'a>(
        &'a self,
        app_cid: &'a Cid,
    ) -> BoxFuture<'a, Result<PreparedProgram, SessionError>>;
}

/// Decoupled launch-authorization boundary (implemented over `ipab-trust` in `ipab-kernel`).
pub trait LaunchTrustAuthorizer: Send + Sync {
    /// Fast preliminary authorization check before materialization.
    ///
    /// Returns `Err(SessionError::Untrusted(_))` (403) on negative verdict or
    /// `Err(SessionError::TrustUnavailable(_))` (503) on unavailable/corrupt trust state.
    fn precheck<'a>(&'a self, app_cid: &'a Cid) -> BoxFuture<'a, Result<(), SessionError>>;

    /// Final serialized authorization check immediately before OS process creation.
    ///
    /// The returned `LaunchTrustGuard` MUST remain held until OS process creation
    /// finishes (success or failure), serializing launch against `trust.apply` / `trust.install`.
    fn authorize_launch<'a>(
        &'a self,
        app_cid: &'a Cid,
    ) -> BoxFuture<'a, Result<LaunchTrustGuard, SessionError>>;
}

/// Session-domain events emitted into the kernel's authoritative publish sequence (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    StateChanged(Process),
    Message(SessionMessageEvent),
    Log(SessionLogEvent),
}

/// Decoupled event-publisher boundary (implemented over the unified SSE ring in `ipab-kernel`).
pub trait SessionEventSink: Send + Sync {
    /// Append `event` to the authoritative publish sequence and return its `Cursor`.
    fn publish(&self, event: SessionEvent) -> Cursor;

    /// Return the current authoritative publish watermark for snapshot queries.
    fn current_cursor(&self) -> Cursor;
}
