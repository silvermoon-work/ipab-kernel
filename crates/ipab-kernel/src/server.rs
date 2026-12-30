//! Per-plane concurrency budgets, shared runtime state, and graceful shutdown coordination (ABI §2.3).

use std::sync::Arc;

use ipab_protocol::Id;
use ipab_session::SessionManager;
use ipab_store::ContentStore;
use tokio::sync::Semaphore;

use crate::events::EventBus;
use crate::wiring::TrustGate;
use crate::KernelConfig;

/// Independent admission semaphores per ABI §2.3 traffic class.
pub struct PlaneBudgets {
    pub unclassified: Arc<Semaphore>,
    pub short_control: Arc<Semaphore>,
    pub slow_ops: Arc<Semaphore>,
    pub data_streams: Arc<Semaphore>,
    pub subscriptions: Arc<Semaphore>,
    /// Dedicated reserved probe execution slot for `kernel.ping`.
    pub ping_slot: Arc<Semaphore>,
}

impl PlaneBudgets {
    pub fn from_config(config: &KernelConfig) -> Self {
        Self {
            unclassified: Arc::new(Semaphore::new(config.max_unclassified_conns)),
            short_control: Arc::new(Semaphore::new(config.max_short_control)),
            slow_ops: Arc::new(Semaphore::new(config.max_slow_ops)),
            data_streams: Arc::new(Semaphore::new(config.max_data_streams)),
            subscriptions: Arc::new(Semaphore::new(config.max_subscriptions)),
            ping_slot: Arc::new(Semaphore::new(1)),
        }
    }
}

/// Shared daemon runtime state accessed by HTTP handlers and background tasks.
pub struct KernelRuntime {
    pub config: KernelConfig,
    pub device_id: Id,
    pub store: Arc<ContentStore>,
    pub trust: Arc<TrustGate>,
    pub sessions: Option<Arc<SessionManager>>,
    pub events: Arc<EventBus>,
    pub budgets: PlaneBudgets,
    pub(crate) gc: Arc<crate::gc::GcHandle>,
    pub(crate) workers: tokio::sync::watch::Sender<()>,
}

impl KernelRuntime {
    // Dropping a connection cannot cancel an already-running blocking worker.
    pub(crate) fn blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> tokio::task::JoinHandle<T> {
        let ticket = self.workers.subscribe();
        tokio::task::spawn_blocking(move || {
            let _ticket = ticket;
            work()
        })
    }

    /// Gracefully stop new admission and reap all supervised session trees.
    pub async fn shutdown(&self) {
        self.events.close();
        if let Some(sessions) = &self.sessions {
            sessions.shutdown_all().await;
        }
        self.workers.closed().await;
    }
}
