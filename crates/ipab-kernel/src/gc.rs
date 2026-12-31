use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex, MutexGuard,
};
use std::time::Duration;

use ipab_store::gc::{GcCompletion, GcReport};
use tokio::sync::{oneshot, Notify, OwnedSemaphorePermit};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::server::KernelRuntime;

/// Validated running timer cadence; startup, pressure and retry scheduling are separate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GcInterval(u64);

impl GcInterval {
    pub const MIN_MS: u64 = 100;

    pub fn from_millis(ms: u64) -> Option<Self> {
        (Self::MIN_MS..=ipab_store::gc::MAX_GC_TIMING_MS)
            .contains(&ms)
            .then_some(Self(ms))
    }

    pub fn duration(self) -> Duration {
        Duration::from_millis(self.0)
    }

    fn next_tick(self, elapsed: Duration) -> Option<Duration> {
        let period = u128::from(self.0);
        let now = elapsed.as_millis();
        let next = now.checked_add(period - now % period)?;
        Some(Duration::from_millis(next.try_into().ok()?))
    }
}

impl Default for GcInterval {
    fn default() -> Self {
        Self(900_000)
    }
}
const PRESSURE_INTERVAL: Duration = Duration::from_secs(60);
const STARTUP: u8 = 1;
const TIMER: u8 = 2;
const PRESSURE: u8 = 4;
const RETRY: u8 = 8;
const MANUAL: u8 = 16;

fn sources(bits: u8) -> String {
    [
        (STARTUP, "startup"),
        (TIMER, "timer"),
        (PRESSURE, "pressure"),
        (RETRY, "retry"),
        (MANUAL, "manual"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (bits & bit != 0).then_some(name))
    .collect::<Vec<_>>()
    .join(",")
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum RunError {
    Busy,
    Storage,
    Internal,
}

type Reply = Result<GcReport, RunError>;

struct Manual {
    permit: OwnedSemaphorePermit,
    reply: oneshot::Sender<Reply>,
}

#[derive(Default)]
enum Flight {
    #[default]
    Idle,
    Reserved(Manual),
    Running,
}

#[derive(Default)]
struct State {
    flight: Flight,
    pending: u8,
}

#[derive(Default)]
pub(crate) struct GcHandle {
    state: Mutex<State>,
    wake: Notify,
    stopping: AtomicBool,
}

impl GcHandle {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn pressure(&self) {
        let mut state = self.state();
        if !self.stopping.load(Ordering::Acquire) {
            state.pending |= PRESSURE;
            self.wake.notify_one();
        }
    }

    pub(crate) fn busy(&self) -> bool {
        !matches!(self.state().flight, Flight::Idle)
    }

    pub(crate) fn manual(
        &self,
        permit: OwnedSemaphorePermit,
    ) -> Result<oneshot::Receiver<Reply>, RunError> {
        let mut state = self.state();
        if self.stopping.load(Ordering::Acquire) {
            return Err(RunError::Internal);
        }
        if !matches!(state.flight, Flight::Idle) {
            return Err(RunError::Busy);
        }
        let (reply, result) = oneshot::channel();
        state.flight = Flight::Reserved(Manual { permit, reply });
        self.wake.notify_one();
        Ok(result)
    }

    pub(crate) fn stop(&self) {
        let mut state = self.state();
        self.stopping.store(true, Ordering::Release);
        state.pending = 0;
        self.wake.notify_one();
    }
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Clone)]
pub struct GcTestHooks {
    pub elapsed: tokio::sync::watch::Receiver<Duration>,
    pub completed: tokio::sync::mpsc::UnboundedSender<GcTestRound>,
    pub store_hooks: Option<Arc<dyn ipab_store::gc::GcHooks>>,
    pub before_pressure_check: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(feature = "fault-injection")]
impl std::fmt::Debug for GcTestHooks {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fmt.debug_struct("GcTestHooks").finish_non_exhaustive()
    }
}

#[cfg(feature = "fault-injection")]
#[doc(hidden)]
#[derive(Debug)]
pub struct GcTestRound {
    pub sources: String,
    pub report: Option<GcReport>,
    pub outcome: &'static str,
    pub retry_after: Option<Duration>,
}

#[derive(Clone)]
struct Clock {
    start: Instant,
    #[cfg(feature = "fault-injection")]
    test: Option<tokio::sync::watch::Receiver<Duration>>,
}

impl Clock {
    fn elapsed(&self) -> Duration {
        #[cfg(feature = "fault-injection")]
        if let Some(test) = &self.test {
            return *test.borrow();
        }
        self.start.elapsed()
    }

    async fn wait(&mut self, deadline: Duration) {
        #[cfg(feature = "fault-injection")]
        if let Some(test) = &mut self.test {
            if test.wait_for(|elapsed| *elapsed >= deadline).await.is_err() {
                std::future::pending::<()>().await;
            }
            return;
        }
        // Also take &mut self in non-test builds so both clocks use the same call site.
        let Self { start, .. } = self;
        if let Some(at) = start.checked_add(deadline) {
            tokio::time::sleep_until(at).await;
        } else {
            tracing::error!("GC wake deadline cannot be represented");
            std::future::pending::<()>().await;
        }
    }
}

enum Outcome {
    Complete(GcReport),
    Skipped,
    Stopped(GcReport),
    Failed(&'static str, Option<GcReport>),
}

fn collect(
    runtime: &KernelRuntime,
    mut bits: u8,
    clock: &Clock,
) -> (u8, Option<Duration>, Outcome) {
    let manual = bits == MANUAL;
    if !manual && bits & RETRY == 0 && (bits & PRESSURE != 0 || bits & STARTUP != 0) {
        #[cfg(feature = "fault-injection")]
        if let Some(hook) = runtime
            .config
            .gc_test_hooks
            .as_ref()
            .and_then(|test| test.before_pressure_check.as_deref())
        {
            hook();
        }
        match runtime.store.storage_pressure() {
            Ok(true) => bits |= PRESSURE,
            Ok(false) => bits &= !PRESSURE,
            Err(error) => return (bits, None, Outcome::Failed(error.code().as_str(), None)),
        }
    }
    if bits == 0 {
        return (bits, None, Outcome::Skipped);
    }
    let stop = (!manual).then_some(&runtime.gc.stopping);
    #[cfg(feature = "fault-injection")]
    let hooks = runtime
        .config
        .gc_test_hooks
        .as_ref()
        .and_then(|test| test.store_hooks.as_deref());
    // Pressure cooldown starts after blocking admission and the usage recheck.
    let pressure_started = (bits & PRESSURE != 0).then(|| clock.elapsed());
    #[cfg(feature = "fault-injection")]
    let (report, result) = if let Some(hooks) = hooks {
        runtime.store.run_gc_controlled_with_hooks(stop, hooks)
    } else {
        runtime.store.run_gc_controlled(stop)
    };
    #[cfg(not(feature = "fault-injection"))]
    let (report, result) = runtime.store.run_gc_controlled(stop);
    let outcome = match result {
        Ok(GcCompletion::Complete) => Outcome::Complete(report),
        Ok(GcCompletion::Stopped) => Outcome::Stopped(report),
        Ok(GcCompletion::Frozen) => Outcome::Failed("clock.frozen", Some(report)),
        Err(error) => Outcome::Failed(error.code().as_str(), Some(report)),
    };
    (bits, pressure_started, outcome)
}

struct Cycle {
    worker: JoinHandle<(u8, Option<Duration>, Outcome)>,
    bits: u8,
    started_at: Instant,
    manual: Option<Manual>,
}

fn retry_delay(failures: u32) -> Duration {
    Duration::from_secs((60 << failures.saturating_sub(1).min(4)).min(900))
}

pub(crate) async fn schedule(runtime: Arc<KernelRuntime>) {
    let gc = &runtime.gc;
    let mut clock = Clock {
        start: Instant::now(),
        #[cfg(feature = "fault-injection")]
        test: runtime
            .config
            .gc_test_hooks
            .as_ref()
            .map(|test| test.elapsed.clone()),
    };
    let interval = runtime.config.gc_interval;
    let mut tick = Some(interval.duration());
    let mut pressure_at = Duration::ZERO;
    let mut failures = 0u32;
    let mut retry_at = Duration::ZERO;
    let mut active: Option<Cycle> = None;
    tokio::task::yield_now().await;
    {
        let mut state = gc.state();
        if !gc.stopping.load(Ordering::Acquire) {
            state.pending |= STARTUP;
        }
    }

    loop {
        let now = clock.elapsed();
        let mut deadline = tick;
        {
            let mut state = gc.state();
            let stopping = gc.stopping.load(Ordering::Acquire);
            if !stopping && tick.is_some_and(|at| now >= at) {
                state.pending |= TIMER;
                tick = interval.next_tick(now);
                if tick.is_none() {
                    tracing::error!("GC periodic deadline overflow; disabling the timer");
                }
                deadline = tick;
            }
            if active.is_none() {
                let mut manual = None;
                let mut bits = 0;
                if matches!(state.flight, Flight::Reserved(_)) {
                    if let Flight::Reserved(request) = std::mem::take(&mut state.flight) {
                        manual = Some(request);
                        bits = MANUAL;
                    }
                } else if stopping {
                    return;
                } else {
                    let mut eligible = state.pending;
                    if eligible & TIMER != 0 && now < retry_at {
                        deadline = None;
                    }
                    if now < pressure_at {
                        eligible &= !PRESSURE;
                        if state.pending & PRESSURE != 0 {
                            let at = pressure_at.max(retry_at);
                            deadline = Some(deadline.map_or(at, |old| old.min(at)));
                        }
                    }
                    if now >= retry_at {
                        bits = eligible;
                        state.pending &= !eligible;
                    } else if eligible != 0 {
                        deadline = Some(deadline.map_or(retry_at, |old| old.min(retry_at)));
                    }
                }
                if bits != 0 {
                    state.flight = Flight::Running;
                    let rt = Arc::clone(&runtime);
                    let worker_clock = clock.clone();
                    active = Some(Cycle {
                        worker: runtime.blocking(move || collect(&rt, bits, &worker_clock)),
                        bits,
                        started_at: Instant::now(),
                        manual,
                    });
                }
            }
        }
        tokio::select! {
            biased;
            result = async {
                match &mut active {
                    Some(cycle) => (&mut cycle.worker).await,
                    None => std::future::pending().await,
                }
            } => {
                let cycle = active.take().expect("only an active cycle can finish");
                let (bits, pressure_started, outcome) = result.unwrap_or((cycle.bits, None, Outcome::Failed("kernel.internalError", None)));
                if matches!(outcome, Outcome::Skipped) {
                    gc.state().flight = Flight::Idle;
                    continue;
                }
                if let Some(started) = pressure_started {
                    pressure_at = started + PRESSURE_INTERVAL;
                }
                let mut state = gc.state();
                let mut retry_after = None;
                if cycle.manual.is_none() && !gc.stopping.load(Ordering::Acquire) {
                    match outcome {
                        Outcome::Failed(..) => {
                            failures = failures.saturating_add(1);
                            let delay = retry_delay(failures);
                            retry_at = clock.elapsed() + delay;
                            retry_after = Some(delay);
                            state.pending |= bits | RETRY;
                        }
                        Outcome::Complete(_) => {
                            failures = 0;
                            retry_at = Duration::ZERO;
                        }
                        _ => {}
                    }
                }
                let reply = cycle.manual.map(|manual| {
                    drop(manual.permit);
                    manual.reply
                });
                state.flight = Flight::Idle;
                let pending = state.pending;
                drop(state);
                let sources = sources(bits);
                let (label, error, report) = match &outcome {
                    Outcome::Complete(report) => ("complete", None, Some(report)),
                    Outcome::Stopped(report) => ("stopped", None, Some(report)),
                    Outcome::Failed(error, report) => ("failed", Some(*error), report.as_ref()),
                    Outcome::Skipped => unreachable!(),
                };
                let generation = report.map(|r| r.generation).filter(|&g| g != 0);
                let swept = report.map(|r| r.swept_blocks);
                let bytes = report.map(|r| r.reclaimed_bytes);
                let elapsed_ms = cycle.started_at.elapsed().as_millis() as u64;
                let backlog = self::sources(pending);
                if let Some(error) = error {
                    tracing::warn!(%sources, ?generation, elapsed_ms, result = label, error, %backlog,
                        failures, retry_seconds = ?retry_after.map(|d| d.as_secs()), ?swept, ?bytes, "GC round");
                } else {
                    tracing::info!(%sources, ?generation, elapsed_ms, result = label, %backlog, failures,
                        marked = ?report.filter(|_| label == "complete").map(|r| r.marked_blocks),
                        skipped_new = ?report.filter(|_| label == "complete").map(|r| r.skipped_new_blocks),
                        ?swept, ?bytes, "GC round");
                }
                #[cfg(feature = "fault-injection")]
                if let Some(test) = &runtime.config.gc_test_hooks {
                    let _ = test.completed.send(GcTestRound {
                        sources,
                        report: report.cloned(),
                        outcome: label,
                        retry_after,
                    });
                }
                if let Some(reply) = reply {
                    let _ = reply.send(match outcome {
                        Outcome::Complete(report) => Ok(report),
                        Outcome::Failed("kernel.internalError", _) | Outcome::Stopped(_) => Err(RunError::Internal),
                        _ => Err(RunError::Storage),
                    });
                }
            }
            _ = gc.wake.notified() => {}
            _ = async {
                if let Some(at) = deadline {
                    clock.wait(at).await;
                }
            }, if deadline.is_some() && !gc.stopping.load(Ordering::Acquire) => {}
        }
    }
}
