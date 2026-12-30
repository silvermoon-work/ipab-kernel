//! Cross-subsystem wiring implementing `ipab-session` and `ipab-store` boundary traits
//! over `ContentStore`, `TrustStore`, and `EventBus` (ABI §§4, 5, 6, 7).

use std::sync::Arc;

use ipab_protocol::{
    Authority, Cid, ContentInspectRequest, ContentListRequest, Cursor, Detail, ErrorCode,
    EventPayload, Evidence, HeadChangedEvent, Id, Node, NodeKind, Path as IpabPath, Target,
    TrustApplyRequest, TrustApplyResponse, TrustChangedEvent, TrustEvaluateRequest,
    TrustInstallRequest, TrustListRequest, UInt, Verdict, MAX_LIST_LIMIT, U64,
};
use ipab_session::{
    validate_entry_path, BoxFuture, LaunchTrustAuthorizer, LaunchTrustGuard, PreparedProgram,
    ProgramEntry, ProgramEntryKind, ProgramMaterializer, SessionError, SessionEvent,
    SessionEventSink,
};
use ipab_store::commit::EventPublisher;
use ipab_store::error::StoreError;
use ipab_store::ContentStore;
use ipab_trust::{TrustError, TrustStore};
use tokio::sync::Mutex as AsyncMutex;

use crate::events::EventBus;

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustApplyFaultPoint {
    /// Immediately before `TrustGate::apply` blocks on the shared `TrustGate` serialization lock.
    BeforeAcquire,
    /// The first poll of the shared lock acquisition returned pending.
    Contended,
    /// Immediately before the durable `TrustStore::apply_with_outcome` SQLite transaction runs.
    BeforeCommit,
    /// Immediately after `TrustStore::apply_with_outcome` durably commits (`outcome.changed`),
    /// before `EventBus::publish` appends `trust.changed`.
    AfterCommitBeforePublish,
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone)]
pub struct TrustApplyFaultHook(Arc<dyn Fn(TrustApplyFaultPoint) + Send + Sync>);

#[cfg(feature = "fault-injection")]
impl TrustApplyFaultHook {
    pub fn new(f: impl Fn(TrustApplyFaultPoint) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub(crate) fn fire(&self, point: TrustApplyFaultPoint) {
        (self.0)(point);
    }
}

#[cfg(feature = "fault-injection")]
impl std::fmt::Debug for TrustApplyFaultHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustApplyFaultHook(..)")
    }
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustInstallFaultPoint {
    /// Immediately before `TrustGate::install` blocks on the shared `TrustGate` serialization lock.
    BeforeAcquire,
    /// The first poll of the shared lock acquisition returned pending.
    Contended,
    /// Immediately before the durable `TrustStore::install_with_outcome` SQLite transaction runs.
    BeforeCommit,
    /// Immediately after `TrustStore::install_with_outcome` durably commits (`outcome.changed`),
    /// before `EventBus::publish` appends `trust.changed`.
    AfterCommitBeforePublish,
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone)]
pub struct TrustInstallFaultHook(Arc<dyn Fn(TrustInstallFaultPoint) + Send + Sync>);

#[cfg(feature = "fault-injection")]
impl TrustInstallFaultHook {
    pub fn new(f: impl Fn(TrustInstallFaultPoint) + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub(crate) fn fire(&self, point: TrustInstallFaultPoint) {
        (self.0)(point);
    }
}

#[cfg(feature = "fault-injection")]
impl std::fmt::Debug for TrustInstallFaultHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustInstallFaultHook(..)")
    }
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustLaunchFaultPoint {
    /// Immediately before `TrustLaunchAuthorizer::authorize_launch` awaits the shared `TrustGate` lock.
    BeforeAcquire,
    /// The first poll of the shared lock acquisition returned pending.
    Contended,
    /// Immediately after `authorize_launch` succeeds while still holding the shared `TrustGate` lock,
    /// before returning `LaunchTrustGuard` to `SessionManager` for OS child creation.
    AfterAuthorizeHoldingLock,
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone)]
pub struct TrustLaunchFaultHook(
    Arc<dyn Fn(TrustLaunchFaultPoint) -> BoxFuture<'static, ()> + Send + Sync>,
);

#[cfg(feature = "fault-injection")]
impl TrustLaunchFaultHook {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(TrustLaunchFaultPoint) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        Self(Arc::new(move |point| Box::pin(f(point))))
    }

    pub(crate) async fn fire(&self, point: TrustLaunchFaultPoint) {
        (self.0)(point).await;
    }
}

#[cfg(feature = "fault-injection")]
impl std::fmt::Debug for TrustLaunchFaultHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustLaunchFaultHook(..)")
    }
}

// Observe the real acquisition, not a separate try_lock probe. Keep the same
// future queued while the test driver releases the winning operation.
#[cfg(feature = "fault-injection")]
async fn observe_contention<F: std::future::Future>(
    lock: F,
    on_pending: impl std::future::Future<Output = ()>,
) -> F::Output {
    use std::{future::Future, task::Poll};
    // Cooperative budget exhaustion must not look like lock contention.
    let mut lock = std::pin::pin!(tokio::task::unconstrained(lock));
    match std::future::poll_fn(|cx| Poll::Ready(lock.as_mut().poll(cx))).await {
        Poll::Ready(guard) => guard,
        Poll::Pending => {
            on_pending.await;
            lock.await
        }
    }
}

#[cfg(feature = "fault-injection")]
fn observe_blocking_lock<T>(
    lock: &AsyncMutex<T>,
    on_pending: impl FnOnce(),
) -> tokio::sync::MutexGuard<'_, T> {
    // The daemon runs writes on Tokio's blocking pool. Standalone callers may
    // have no runtime, in which case retain the normal blocking_lock path.
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle.block_on(observe_contention(lock.lock(), async move { on_pending() })),
        Err(_) => lock.blocking_lock(),
    }
}

/// Serialized, fail-closed gate around the isolated [`TrustStore`].
///
/// Serializes `trust.install`, `trust.apply`, and `session.start` final launch
/// authorization so no revoked or epoch-invalidated program can slip through.
/// When a trust write mutates state, `trust.changed` is synchronously published
/// onto the unified [`EventBus`] BEFORE releasing the shared serialization lock.
/// When the trust DB is corrupt/unreadable/missing, all trust operations fail closed
/// with `503 trust.unavailable` while leaving content and ping healthy.
pub struct TrustGate {
    store: Arc<AsyncMutex<Result<TrustStore, TrustError>>>,
    local_device_id: Id,
    events: Arc<EventBus>,
    #[cfg(feature = "fault-injection")]
    apply_fault_hook: Option<TrustApplyFaultHook>,
    #[cfg(feature = "fault-injection")]
    install_fault_hook: Option<TrustInstallFaultHook>,
    #[cfg(feature = "fault-injection")]
    launch_fault_hook: Option<TrustLaunchFaultHook>,
}

impl TrustGate {
    /// Wrap an opened [`TrustStore`] (or an initialization error that forces fail-closed 503).
    pub fn new(
        store: Result<TrustStore, TrustError>,
        local_device_id: Id,
        events: Arc<EventBus>,
    ) -> Self {
        Self {
            store: Arc::new(AsyncMutex::new(store)),
            local_device_id,
            events,
            #[cfg(feature = "fault-injection")]
            apply_fault_hook: None,
            #[cfg(feature = "fault-injection")]
            install_fault_hook: None,
            #[cfg(feature = "fault-injection")]
            launch_fault_hook: None,
        }
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn with_apply_fault_hook(mut self, hook: Option<TrustApplyFaultHook>) -> Self {
        self.apply_fault_hook = hook;
        self
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn with_install_fault_hook(mut self, hook: Option<TrustInstallFaultHook>) -> Self {
        self.install_fault_hook = hook;
        self
    }

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    pub fn with_launch_fault_hook(mut self, hook: Option<TrustLaunchFaultHook>) -> Self {
        self.launch_fault_hook = hook;
        self
    }

    pub fn inspect(&self) -> Result<Authority, TrustError> {
        let guard = self.store.blocking_lock();
        let store = guard.as_ref().map_err(Clone::clone)?;
        store.inspect()
    }

    pub fn install(&self, req: &TrustInstallRequest) -> Result<Authority, TrustError> {
        #[cfg(feature = "fault-injection")]
        let guard = if let Some(hook) = &self.install_fault_hook {
            hook.fire(TrustInstallFaultPoint::BeforeAcquire);
            observe_blocking_lock(&self.store, || hook.fire(TrustInstallFaultPoint::Contended))
        } else {
            self.store.blocking_lock()
        };
        #[cfg(not(feature = "fault-injection"))]
        let guard = self.store.blocking_lock();
        let store = guard.as_ref().map_err(Clone::clone)?;
        #[cfg(feature = "fault-injection")]
        if let Some(hook) = &self.install_fault_hook {
            hook.fire(TrustInstallFaultPoint::BeforeCommit);
        }
        let (authority, outcome) = store.install_with_outcome(req)?;
        if outcome.changed {
            #[cfg(feature = "fault-injection")]
            if let Some(hook) = &self.install_fault_hook {
                hook.fire(TrustInstallFaultPoint::AfterCommitBeforePublish);
            }
            self.events
                .publish(EventPayload::TrustChanged(TrustChangedEvent {
                    revision: U64::new(outcome.revision),
                    epoch: U64::new(outcome.epoch),
                    generation: U64::new(outcome.generation),
                }));
        }
        drop(guard);
        Ok(authority)
    }

    pub fn evaluate(&self, req: &TrustEvaluateRequest) -> Result<Verdict, TrustError> {
        let guard = self.store.blocking_lock();
        let store = guard.as_ref().map_err(Clone::clone)?;
        store.evaluate(req)
    }

    pub fn apply(&self, req: &TrustApplyRequest) -> Result<TrustApplyResponse, TrustError> {
        #[cfg(feature = "fault-injection")]
        let guard = if let Some(hook) = &self.apply_fault_hook {
            hook.fire(TrustApplyFaultPoint::BeforeAcquire);
            observe_blocking_lock(&self.store, || hook.fire(TrustApplyFaultPoint::Contended))
        } else {
            self.store.blocking_lock()
        };
        #[cfg(not(feature = "fault-injection"))]
        let guard = self.store.blocking_lock();
        let store = guard.as_ref().map_err(Clone::clone)?;
        #[cfg(feature = "fault-injection")]
        if let Some(hook) = &self.apply_fault_hook {
            hook.fire(TrustApplyFaultPoint::BeforeCommit);
        }
        let (resp, outcome) = store.apply_with_outcome(req)?;
        if outcome.changed {
            #[cfg(feature = "fault-injection")]
            if let Some(hook) = &self.apply_fault_hook {
                hook.fire(TrustApplyFaultPoint::AfterCommitBeforePublish);
            }
            self.events
                .publish(EventPayload::TrustChanged(TrustChangedEvent {
                    revision: U64::new(outcome.revision),
                    epoch: U64::new(outcome.epoch),
                    generation: U64::new(outcome.generation),
                }));
        }
        drop(guard);
        Ok(resp)
    }

    pub fn list(&self, req: &TrustListRequest) -> Result<Evidence, TrustError> {
        let guard = self.store.blocking_lock();
        let store = guard.as_ref().map_err(Clone::clone)?;
        store.list(req)
    }
}

fn map_trust_err_to_session(err: TrustError) -> SessionError {
    match err.code() {
        ErrorCode::TrustUntrusted => SessionError::Untrusted(err.message),
        _ => SessionError::TrustUnavailable(err.message),
    }
}

fn map_store_err_to_session(err: StoreError) -> SessionError {
    match err.code() {
        ErrorCode::ContentNotFound => SessionError::ContentNotFound(err.message),
        ErrorCode::ContentIncomplete => {
            let missing = match err.detail {
                Some(Detail::Missing { cids }) => cids,
                _ => Vec::new(),
            };
            SessionError::ContentIncomplete {
                message: err.message,
                missing,
            }
        }
        ErrorCode::ContentInvalidGraph => SessionError::ContentInvalidGraph(err.message),
        ErrorCode::ContentDigestMismatch => SessionError::ContentDigestMismatch(err.message),
        ErrorCode::StorageFull => SessionError::StorageFull(err.message),
        ErrorCode::StorageFailure => SessionError::StorageFailure(err.message),
        ErrorCode::ContentWrongKind => SessionError::InvalidProgram(err.message),
        _ => SessionError::Internal(err.message),
    }
}

fn collect_bundle_entries(
    store: &ContentStore,
    dir_cid: &Cid,
    prefix: &str,
    out: &mut Vec<ProgramEntry>,
) -> Result<(), SessionError> {
    let mut after: Option<String> = None;
    loop {
        let page = store
            .list(&ContentListRequest {
                target: Target {
                    root: Some(dir_cid.clone()),
                    path: IpabPath::parse("/").expect("root path"),
                },
                after: after.clone(),
                limit: UInt::new(MAX_LIST_LIMIT),
            })
            .map_err(map_store_err_to_session)?;

        for entry in page.entries {
            let rel_path = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            match entry.kind {
                NodeKind::Directory | NodeKind::Bundle => {
                    out.push(ProgramEntry {
                        rel_path: rel_path.clone(),
                        kind: ProgramEntryKind::Directory,
                    });
                    collect_bundle_entries(store, &entry.cid, &rel_path, out)?;
                }
                NodeKind::File | NodeKind::Block => {
                    let dl = store
                        .download_file(
                            &Target {
                                root: Some(entry.cid.clone()),
                                path: IpabPath::parse("/").expect("root path"),
                            },
                            None,
                        )
                        .map_err(map_store_err_to_session)?;
                    out.push(ProgramEntry {
                        rel_path,
                        kind: ProgramEntryKind::File(dl.data),
                    });
                }
            }
        }

        if let Some(next) = page.next {
            after = Some(next);
        } else {
            break;
        }
    }
    Ok(())
}

/// [`ProgramMaterializer`] backed by [`ContentStore`] with RAII GC closure pinning.
pub struct StoreProgramMaterializer {
    store: Arc<ContentStore>,
}

impl StoreProgramMaterializer {
    pub fn new(store: Arc<ContentStore>) -> Self {
        Self { store }
    }
}

impl ProgramMaterializer for StoreProgramMaterializer {
    fn prepare_program<'a>(
        &'a self,
        app_cid: &'a Cid,
    ) -> BoxFuture<'a, Result<PreparedProgram, SessionError>> {
        let store = Arc::clone(&self.store);
        let cid = app_cid.clone();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                // 1. Pin and verify the full immutable closure against GC.
                let pin = store.pin_closure(&cid).map_err(map_store_err_to_session)?;

                // 2. Inspect root node and require a valid Bundle.
                let insp = store
                    .inspect(&ContentInspectRequest {
                        target: Target {
                            root: Some(cid.clone()),
                            path: IpabPath::parse("/").expect("root path"),
                        },
                    })
                    .map_err(map_store_err_to_session)?;

                let entry_path = match insp.node {
                    Node::Bundle { manifest, .. } => manifest.entry.as_str().to_string(),
                    _ => {
                        return Err(SessionError::InvalidProgram(
                            "appCid does not resolve to a valid executable Bundle".into(),
                        ));
                    }
                };

                // 3. Enforce 1.0.0 executable profile (`.mjs` entry).
                validate_entry_path(&entry_path)?;

                // 4. Extract all Bundle closure entries while holding the GC pin.
                let mut entries = Vec::new();
                collect_bundle_entries(&store, &cid, "", &mut entries)?;

                Ok(PreparedProgram {
                    app_cid: cid,
                    entry_path,
                    entries,
                    closure_guard: Box::new(std::sync::Mutex::new(pin)),
                })
            })
            .await
            .map_err(|e| SessionError::Internal(format!("program preparation task failed: {e}")))?
        })
    }
}

/// [`LaunchTrustAuthorizer`] backed by [`TrustGate`], holding the serialization lock
/// across final launch authorization and OS process creation.
pub struct TrustLaunchAuthorizer {
    gate: Arc<TrustGate>,
}

impl TrustLaunchAuthorizer {
    pub fn new(gate: Arc<TrustGate>) -> Self {
        Self { gate }
    }
}

impl LaunchTrustAuthorizer for TrustLaunchAuthorizer {
    fn precheck<'a>(&'a self, app_cid: &'a Cid) -> BoxFuture<'a, Result<(), SessionError>> {
        let gate = Arc::clone(&self.gate);
        let cid = app_cid.clone();
        Box::pin(async move {
            let guard = gate.store.lock().await;
            let store = guard
                .as_ref()
                .map_err(|e| map_trust_err_to_session(e.clone()))?;
            store
                .authorize_launch(&cid, &gate.local_device_id)
                .map(|_| ())
                .map_err(map_trust_err_to_session)
        })
    }

    fn authorize_launch<'a>(
        &'a self,
        app_cid: &'a Cid,
    ) -> BoxFuture<'a, Result<LaunchTrustGuard, SessionError>> {
        let gate = Arc::clone(&self.gate);
        let cid = app_cid.clone();
        Box::pin(async move {
            #[cfg(feature = "fault-injection")]
            if let Some(hook) = &gate.launch_fault_hook {
                hook.fire(TrustLaunchFaultPoint::BeforeAcquire).await;
            }
            #[cfg(feature = "fault-injection")]
            let guard = observe_contention(Arc::clone(&gate.store).lock_owned(), async {
                if let Some(hook) = &gate.launch_fault_hook {
                    hook.fire(TrustLaunchFaultPoint::Contended).await;
                }
            })
            .await;
            #[cfg(not(feature = "fault-injection"))]
            let guard = Arc::clone(&gate.store).lock_owned().await;
            {
                let store = guard
                    .as_ref()
                    .map_err(|e| map_trust_err_to_session(e.clone()))?;
                store
                    .authorize_launch(&cid, &gate.local_device_id)
                    .map_err(map_trust_err_to_session)?;
            }
            #[cfg(feature = "fault-injection")]
            if let Some(hook) = &gate.launch_fault_hook {
                hook.fire(TrustLaunchFaultPoint::AfterAuthorizeHoldingLock)
                    .await;
            }
            Ok(Box::new(guard) as LaunchTrustGuard)
        })
    }
}

/// Adapter bridging [`EventBus`] to both `ipab-store`'s [`EventPublisher`]
/// and `ipab-session`'s [`SessionEventSink`].
pub struct EventBusSink {
    bus: Arc<EventBus>,
}

impl EventBusSink {
    pub fn new(bus: Arc<EventBus>) -> Self {
        Self { bus }
    }
}

impl EventPublisher for EventBusSink {
    fn current_cursor(&self) -> Cursor {
        self.bus.current_cursor()
    }

    fn publish_head_changed(&self, root_id: &str, previous_head: &Cid, head_cid: &Cid) -> Cursor {
        self.bus.publish_head_changed(
            root_id,
            HeadChangedEvent {
                previous_head: previous_head.clone(),
                head_cid: head_cid.clone(),
            },
        )
    }
}

impl SessionEventSink for EventBusSink {
    fn publish(&self, event: SessionEvent) -> Cursor {
        let payload = match event {
            SessionEvent::StateChanged(p) => EventPayload::SessionStateChanged(p),
            SessionEvent::Message(m) => EventPayload::SessionMessage(m),
            SessionEvent::Log(l) => EventPayload::SessionLog(l),
        };
        self.bus.publish(payload)
    }

    fn current_cursor(&self) -> Cursor {
        self.bus.current_cursor()
    }
}
