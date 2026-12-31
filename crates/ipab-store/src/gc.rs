//! Write-barrier generational GC, active-operation pins, staging lifetimes,
//! and deterministic clock/interleaving test hooks (ABI §4.5).

use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipab_protocol::Time;

/// Default post-completion staging lifetime (1 hour, ABI §4.5).
pub const DEFAULT_STAGING_TTL: Duration = Duration::from_secs(3600);

/// Default swapped-out old-HEAD grace period (15 minutes, ABI §4.5).
pub const DEFAULT_OLD_HEAD_GRACE: Duration = Duration::from_secs(900);

/// Upper bound for explicitly configured GC timings (30 days, in milliseconds).
pub const MAX_GC_TIMING_MS: u64 = 2_592_000_000;

/// Explicit protection window, including shorter-than-production values for isolation tests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProtectionWindow(u64);

impl ProtectionWindow {
    pub fn from_millis(ms: u64) -> Option<Self> {
        (1..=MAX_GC_TIMING_MS).contains(&ms).then_some(Self(ms))
    }

    pub fn duration(self) -> Duration {
        Duration::from_millis(self.0)
    }
}

/// Default bounded GC sweep batch size.
pub const DEFAULT_SWEEP_BATCH_SIZE: usize = 64;

/// Format Unix epoch milliseconds as an ABI [`Time`] (`YYYY-MM-DDTHH:mm:ss.sssZ`).
pub(crate) fn format_utc_millis(utc_millis: i64) -> Time {
    let clamped = utc_millis.max(0);
    let total_secs = clamped / 1000;
    let millis = (clamped % 1000) as u32;
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400) as u32;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant's civil_from_days algorithm (days since 1970-01-01).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if m <= 2 { y + 1 } else { y };

    let formatted =
        format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}.{millis:03}Z");
    Time::parse(&formatted).expect("formatted UTC timestamp is always valid ABI Time")
}

/// Clock abstraction separating monotonic elapsed time from persistent UTC wall time.
pub trait Clock: Send + Sync {
    /// Current UTC wall-clock time in milliseconds since Unix epoch.
    fn now_utc_millis(&self) -> i64;

    /// Current monotonic clock reading in milliseconds.
    fn now_monotonic_millis(&self) -> u64;
}

/// Production wall/monotonic clock backed by `std::time`.
#[derive(Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_utc_millis(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }

    fn now_monotonic_millis(&self) -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }
}

/// Deterministic thread-safe clock for testing staging expiry, grace periods,
/// and forward/backward UTC wall-clock anomalies.
#[derive(Debug)]
pub struct ManualClock {
    utc_millis: AtomicI64,
    monotonic_millis: AtomicU64,
}

impl ManualClock {
    /// Create a manual clock initialized to `utc_millis` (ms since Unix epoch).
    pub fn new(utc_millis: i64) -> Self {
        Self {
            utc_millis: AtomicI64::new(utc_millis),
            monotonic_millis: AtomicU64::new(0),
        }
    }

    /// Advance both monotonic and UTC clocks by `delta`.
    pub fn advance(&self, delta: Duration) {
        let ms = delta.as_millis() as u64;
        self.monotonic_millis.fetch_add(ms, Ordering::SeqCst);
        self.utc_millis.fetch_add(ms as i64, Ordering::SeqCst);
    }

    /// Advance only the monotonic clock (simulates frozen wall clock).
    pub fn advance_monotonic(&self, delta: Duration) {
        self.monotonic_millis
            .fetch_add(delta.as_millis() as u64, Ordering::SeqCst);
    }

    /// Jump UTC wall clock forward without advancing monotonic time.
    pub fn jump_utc_forward(&self, delta: Duration) {
        self.utc_millis
            .fetch_add(delta.as_millis() as i64, Ordering::SeqCst);
    }

    /// Jump UTC wall clock backward without affecting monotonic time.
    pub fn jump_utc_backward(&self, delta: Duration) {
        self.utc_millis
            .fetch_sub(delta.as_millis() as i64, Ordering::SeqCst);
    }

    /// Format current UTC time as an ABI [`Time`] string (`YYYY-MM-DDTHH:mm:ss.sssZ`).
    pub fn now_time(&self) -> Time {
        format_utc_millis(self.now_utc_millis())
    }
}

impl Clock for ManualClock {
    fn now_utc_millis(&self) -> i64 {
        self.utc_millis.load(Ordering::SeqCst)
    }

    fn now_monotonic_millis(&self) -> u64 {
        self.monotonic_millis.load(Ordering::SeqCst)
    }
}

/// Summary report returned by a GC cycle.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GcReport {
    pub generation: u64,
    pub marked_blocks: usize,
    pub swept_blocks: usize,
    pub reclaimed_bytes: u64,
    pub skipped_new_blocks: usize,
}

/// Whether a controlled cycle finished or left work for a later safe retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GcCompletion {
    Complete,
    Frozen,
    Stopped,
}

/// Deterministic interleaving hooks for adversarial GC write-barrier tests (G-2, G-9, G-10).
pub trait GcHooks: Send + Sync {
    /// Invoked immediately after the GC generation snapshot is taken and mark starts.
    fn on_mark_started(&self, _generation: u64) {}

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    fn on_initial_mark(&self, _generation: u64, _marked: &std::collections::HashSet<String>) {}

    #[cfg(feature = "fault-injection")]
    #[doc(hidden)]
    fn on_barrier_drained(
        &self,
        _generation: u64,
        _roots: &[ipab_protocol::Cid],
        _marked: &std::collections::HashSet<String>,
    ) {
    }

    /// Invoked before each bounded sweep batch (`batch_index` starts at 0).
    fn on_before_sweep_batch(&self, _generation: u64, _batch_index: usize) {}

    /// Invoked after logical deletion commits, before external bytes are unlinked.
    fn on_after_logical_delete(&self, _generation: u64) {}
}

/// No-op default GC hooks.
#[derive(Debug, Default)]
pub struct NoopGcHooks;

impl GcHooks for NoopGcHooks {}

/// RAII active protection handle (snapshot read, export, commit candidate, or program closure).
/// Releases active protection when dropped.
pub struct ProtectionHandle {
    id: u64,
    on_drop: Option<Box<dyn FnOnce() + Send>>,
}

impl std::fmt::Debug for ProtectionHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProtectionHandle")
            .field("id", &self.id)
            .finish()
    }
}

impl ProtectionHandle {
    pub fn new(id: u64, on_drop: Box<dyn FnOnce() + Send>) -> Self {
        Self {
            id,
            on_drop: Some(on_drop),
        }
    }
}

impl Drop for ProtectionHandle {
    fn drop(&mut self) {
        if let Some(f) = self.on_drop.take() {
            f();
        }
    }
}
