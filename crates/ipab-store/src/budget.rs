//! Global bounded block memory budget (§2.3: default 128 MiB).

use std::sync::{Arc, Condvar, Mutex};

/// Default global block memory budget (128 MiB, ABI §2.3).
pub const DEFAULT_BLOCK_BUDGET_BYTES: usize = 128 * 1024 * 1024;

/// Maximum per-stream I/O buffer size (256 KiB, ABI §2.3).
pub const STREAM_IO_BUFFER_BYTES: usize = 256 * 1024;

/// Bounded byte budget semaphore with blocking backpressure.
#[derive(Debug)]
pub struct BlockBudget {
    limit: usize,
    in_use: Mutex<usize>,
    notify: Condvar,
}

/// RAII guard returning reserved bytes to [`BlockBudget`] on drop.
#[derive(Debug)]
pub struct BudgetGuard {
    budget: Arc<BlockBudget>,
    bytes: usize,
}

impl BlockBudget {
    /// Create a new block budget with the given byte limit.
    pub fn new(limit: usize) -> Arc<Self> {
        Arc::new(Self {
            limit,
            in_use: Mutex::new(0),
            notify: Condvar::new(),
        })
    }

    /// Block until `bytes` can be reserved from the budget.
    ///
    /// Panics if a single reservation cannot fit; use `try_acquire` for arbitrary sizes.
    pub fn acquire(self: &Arc<Self>, bytes: usize) -> BudgetGuard {
        assert!(bytes <= self.limit, "reservation exceeds block budget");
        if bytes == 0 {
            return BudgetGuard {
                budget: Arc::clone(self),
                bytes: 0,
            };
        }
        let mut guard = self.in_use.lock().unwrap_or_else(|e| e.into_inner());
        while bytes > self.limit - *guard {
            guard = self.notify.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
        *guard += bytes;
        BudgetGuard {
            budget: Arc::clone(self),
            bytes,
        }
    }

    /// Attempt to reserve `bytes` immediately without blocking.
    pub fn try_acquire(self: &Arc<Self>, bytes: usize) -> Option<BudgetGuard> {
        if bytes == 0 {
            return Some(BudgetGuard {
                budget: Arc::clone(self),
                bytes: 0,
            });
        }
        let mut guard = self.in_use.lock().unwrap_or_else(|e| e.into_inner());
        if bytes <= self.limit - *guard {
            *guard += bytes;
            Some(BudgetGuard {
                budget: Arc::clone(self),
                bytes,
            })
        } else {
            None
        }
    }

    /// Total configured budget limit in bytes.
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Currently reserved bytes.
    pub fn in_use(&self) -> usize {
        *self.in_use.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Currently available bytes.
    pub fn available(&self) -> usize {
        let used = self.in_use();
        self.limit.saturating_sub(used)
    }
}

impl BudgetGuard {
    /// Number of bytes held by this guard.
    pub fn bytes(&self) -> usize {
        self.bytes
    }
}

impl Drop for BudgetGuard {
    fn drop(&mut self) {
        if self.bytes > 0 {
            let mut guard = self.budget.in_use.lock().unwrap_or_else(|e| e.into_inner());
            *guard = guard.saturating_sub(self.bytes);
            self.budget.notify.notify_all();
        }
    }
}
