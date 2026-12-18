//! Transparent NDJSON child stdin/stdout message channel (§5.2).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipab_protocol::{
    encode_down_frame, parse_up_frame, Down, ErrorCode, Id, Payload, ProtocolError,
    SessionMessageEvent, Up, MAX_CHILD_FRAME_BYTES, MAX_REQUEST_TIMEOUT_MS,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{oneshot, Notify};
use tokio::task::JoinHandle;

use crate::error::SessionError;
use crate::traits::{SessionEvent, SessionEventSink};

/// Configuration bounds for a session NDJSON channel (§5.2).
#[derive(Debug, Clone)]
pub struct ChannelConfig {
    /// Maximum write timeout for `session.notify` (default 5s).
    pub notify_write_timeout: Duration,
    /// Maximum concurrent `session.request` waiters on this session (default 32).
    pub max_waiters_per_session: usize,
    /// Maximum queued write bytes on this session (default 1 MiB), excluding reserved stop slot.
    pub max_write_queue_bytes: usize,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            notify_write_timeout: Duration::from_secs(5),
            max_waiters_per_session: 32,
            max_write_queue_bytes: 1024 * 1024,
        }
    }
}

/// Shared global waiter budget across all active sessions (default 256) (§5.2).
#[derive(Debug, Clone)]
pub struct GlobalWaiterBudget {
    max_waiters: usize,
    in_use: Arc<AtomicUsize>,
}

struct GlobalWaiterPermit {
    in_use: Arc<AtomicUsize>,
}

impl Drop for GlobalWaiterPermit {
    fn drop(&mut self) {
        self.in_use.fetch_sub(1, Ordering::SeqCst);
    }
}

impl GlobalWaiterBudget {
    pub fn new(max_waiters: usize) -> Self {
        Self {
            max_waiters,
            in_use: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn max_waiters(&self) -> usize {
        self.max_waiters
    }

    pub fn in_use(&self) -> usize {
        self.in_use.load(Ordering::SeqCst)
    }

    fn try_acquire(&self) -> Option<GlobalWaiterPermit> {
        let mut cur = self.in_use.load(Ordering::SeqCst);
        loop {
            if cur >= self.max_waiters {
                return None;
            }
            match self.in_use.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::SeqCst,
                Ordering::SeqCst,
            ) {
                Ok(_) => {
                    return Some(GlobalWaiterPermit {
                        in_use: Arc::clone(&self.in_use),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

struct QueuedFrame {
    bytes: Vec<u8>,
    done: oneshot::Sender<Result<(), SessionError>>,
}

struct WriteQueueState {
    queued_bytes: usize,
    queue: VecDeque<QueuedFrame>,
    stop_waiters: Option<Vec<oneshot::Sender<Result<(), SessionError>>>>,
    closed: Option<String>,
}

struct WaiterTable {
    pending: HashMap<Id, oneshot::Sender<Result<Payload, SessionError>>>,
    closed: Option<String>,
}

struct WaiterGuard {
    id: Id,
    waiters: Arc<Mutex<WaiterTable>>,
    _global_permit: GlobalWaiterPermit,
}

impl Drop for WaiterGuard {
    fn drop(&mut self) {
        if let Ok(mut tbl) = self.waiters.lock() {
            tbl.pending.remove(&self.id);
        }
    }
}

struct ChannelInner {
    config: ChannelConfig,
    global_budget: GlobalWaiterBudget,
    write_queue: Mutex<WriteQueueState>,
    write_notify: Notify,
    waiters: Arc<Mutex<WaiterTable>>,
    failure_tx: Mutex<Option<oneshot::Sender<String>>>,
}

impl ChannelInner {
    fn fail_all(&self, reason: &str, trigger_fatal: bool) {
        // Close write queue and fail all unsent data frames.
        let (unsent, stop_waiters) = {
            let mut wq = self.write_queue.lock().unwrap();
            if wq.closed.is_none() {
                wq.closed = Some(reason.to_string());
            }
            wq.queued_bytes = 0;
            let unsent: Vec<_> = wq.queue.drain(..).collect();
            let stops = wq.stop_waiters.take().unwrap_or_default();
            (unsent, stops)
        };
        for frame in unsent {
            let _ = frame
                .done
                .send(Err(SessionError::ChannelFailed(reason.to_string())));
        }
        for tx in stop_waiters {
            let _ = tx.send(Err(SessionError::ChannelFailed(reason.to_string())));
        }
        self.write_notify.notify_one();

        // Fail all pending request waiters.
        let pending = {
            let mut tbl = self.waiters.lock().unwrap();
            if tbl.closed.is_none() {
                tbl.closed = Some(reason.to_string());
            }
            std::mem::take(&mut tbl.pending)
        };
        for (_, tx) in pending {
            let _ = tx.send(Err(SessionError::ChannelFailed(reason.to_string())));
        }

        if trigger_fatal {
            if let Some(tx) = self.failure_tx.lock().unwrap().take() {
                let _ = tx.send(reason.to_string());
            }
        }
    }
}

/// Handle to a running session's transparent NDJSON stdin/stdout channel.
#[derive(Clone)]
pub struct ChannelHandle {
    inner: Arc<ChannelInner>,
}

impl std::fmt::Debug for ChannelHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelHandle").finish_non_exhaustive()
    }
}

impl ChannelHandle {
    /// Start the single-writer stdin task and NDJSON stdout reader task for `session_id`.
    pub fn start<W, R>(
        session_id: Id,
        stdin: W,
        stdout: R,
        config: ChannelConfig,
        global_budget: GlobalWaiterBudget,
        events: Arc<dyn SessionEventSink>,
    ) -> Self
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        let (handle, _reader_task) = Self::start_internal(
            session_id,
            stdin,
            stdout,
            config,
            global_budget,
            events,
            None,
        );
        handle
    }

    /// Internal constructor returning the stdout reader `JoinHandle` so `SessionManager`
    /// can drain stdout within `pipe_drain_timeout` and receive fatal protocol failure signals.
    pub(crate) fn start_managed<W, R>(
        session_id: Id,
        stdin: W,
        stdout: R,
        config: ChannelConfig,
        global_budget: GlobalWaiterBudget,
        events: Arc<dyn SessionEventSink>,
        failure_tx: oneshot::Sender<String>,
    ) -> (Self, JoinHandle<()>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        Self::start_internal(
            session_id,
            stdin,
            stdout,
            config,
            global_budget,
            events,
            Some(failure_tx),
        )
    }

    fn start_internal<W, R>(
        session_id: Id,
        stdin: W,
        stdout: R,
        config: ChannelConfig,
        global_budget: GlobalWaiterBudget,
        events: Arc<dyn SessionEventSink>,
        failure_tx: Option<oneshot::Sender<String>>,
    ) -> (Self, JoinHandle<()>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        let inner = Arc::new(ChannelInner {
            config,
            global_budget,
            write_queue: Mutex::new(WriteQueueState {
                queued_bytes: 0,
                queue: VecDeque::new(),
                stop_waiters: None,
                closed: None,
            }),
            write_notify: Notify::new(),
            waiters: Arc::new(Mutex::new(WaiterTable {
                pending: HashMap::new(),
                closed: None,
            })),
            failure_tx: Mutex::new(failure_tx),
        });

        let writer_inner = Arc::clone(&inner);
        tokio::spawn(async move {
            run_writer(stdin, writer_inner).await;
        });

        let reader_inner = Arc::clone(&inner);
        let reader_task = tokio::spawn(async move {
            run_reader(session_id, stdout, reader_inner, events).await;
        });

        (Self { inner }, reader_task)
    }

    /// Send a correlated `request` frame and await its matching `response` payload within `timeout`.
    pub async fn request(
        &self,
        payload: Payload,
        timeout: Duration,
    ) -> Result<Payload, SessionError> {
        payload.validate()?;
        if timeout.is_zero() || timeout > Duration::from_millis(u64::from(MAX_REQUEST_TIMEOUT_MS)) {
            return Err(SessionError::Protocol(ProtocolError::new(
                ErrorCode::ProtocolInvalidRequest,
                "timeoutMilliseconds must be in 1..=120000",
            )));
        }

        let global_permit = self
            .inner
            .global_budget
            .try_acquire()
            .ok_or_else(|| SessionError::Busy("global request waiter limit reached".into()))?;

        let req_id =
            Id::parse(&uuid::Uuid::new_v4().to_string()).expect("uuid v4 is always a valid ABI Id");
        let (resp_tx, resp_rx) = oneshot::channel();

        {
            let mut tbl = self.inner.waiters.lock().unwrap();
            if let Some(reason) = &tbl.closed {
                return Err(SessionError::ChannelFailed(reason.clone()));
            }
            if tbl.pending.len() >= self.inner.config.max_waiters_per_session {
                return Err(SessionError::Busy(
                    "per-session request waiter limit reached".into(),
                ));
            }
            tbl.pending.insert(req_id.clone(), resp_tx);
        }

        let _waiter_guard = WaiterGuard {
            id: req_id.clone(),
            waiters: Arc::clone(&self.inner.waiters),
            _global_permit: global_permit,
        };

        let bytes = encode_down_frame(&Down::Request {
            id: req_id,
            payload,
        })?;

        let deadline = tokio::time::Instant::now() + timeout;
        let write_rx = self.enqueue_data_frame(bytes)?;
        // A reader failure must settle even a request blocked on a partial write.
        let exchange = async {
            let write = async {
                write_rx.await.map_err(|_| {
                    SessionError::ChannelFailed("stdin writer terminated before frame write".into())
                })?
            };
            let response = async {
                resp_rx.await.map_err(|_| {
                    SessionError::ChannelFailed(
                        "session channel closed before response arrived".into(),
                    )
                })?
            };
            let ((), payload) = tokio::try_join!(write, response)?;
            Ok(payload)
        };
        tokio::time::timeout_at(deadline, exchange)
            .await
            .map_err(|_| SessionError::Timeout("session.request timed out".into()))?
    }

    /// Send a `notify` frame and return once the entire LF-terminated line is written.
    pub async fn notify(&self, payload: Payload) -> Result<(), SessionError> {
        payload.validate()?;
        let bytes = encode_down_frame(&Down::Notify { payload })?;
        let write_rx = self.enqueue_data_frame(bytes)?;
        match write_rx.await {
            Ok(res) => res,
            Err(_) => Err(SessionError::ChannelFailed(
                "stdin writer terminated before notify completed".into(),
            )),
        }
    }

    /// Send the reserved `{"kind":"stop"}\n` frame and close stdin.
    pub async fn send_stop(&self) -> Result<(), SessionError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut wq = self.inner.write_queue.lock().unwrap();
            if wq.closed.is_some() {
                return Ok(());
            }
            wq.stop_waiters.get_or_insert_with(Vec::new).push(tx);
        }
        self.inner.write_notify.notify_one();
        match rx.await {
            Ok(res) => res,
            Err(_) => Ok(()),
        }
    }

    /// Close the channel and fail all outstanding waiters with `session.channelFailed`.
    pub async fn close(&self, reason: &str) {
        self.inner.fail_all(reason, false);
    }

    fn enqueue_data_frame(
        &self,
        bytes: Vec<u8>,
    ) -> Result<oneshot::Receiver<Result<(), SessionError>>, SessionError> {
        let (tx, rx) = oneshot::channel();
        {
            let mut wq = self.inner.write_queue.lock().unwrap();
            if let Some(reason) = &wq.closed {
                return Err(SessionError::ChannelFailed(reason.clone()));
            }
            if wq.stop_waiters.is_some() {
                return Err(SessionError::ChannelFailed("channel is stopping".into()));
            }
            if wq.queued_bytes.saturating_add(bytes.len()) > self.inner.config.max_write_queue_bytes
            {
                return Err(SessionError::Busy(
                    "session stdin write queue is full".into(),
                ));
            }
            wq.queued_bytes += bytes.len();
            wq.queue.push_back(QueuedFrame { bytes, done: tx });
        }
        self.inner.write_notify.notify_one();
        Ok(rx)
    }
}

enum NextWrite {
    Data(QueuedFrame),
    Stop(
        Vec<oneshot::Sender<Result<(), SessionError>>>,
        Vec<QueuedFrame>,
    ),
    Closed,
}

async fn run_writer<W: AsyncWrite + Unpin>(mut stdin: W, inner: Arc<ChannelInner>) {
    let write_timeout = inner.config.notify_write_timeout;

    loop {
        let next = {
            let mut wq = inner.write_queue.lock().unwrap();
            if let Some(stops) = wq.stop_waiters.take() {
                // Reserved stop slot preempts remaining queued data frames.
                wq.queued_bytes = 0;
                let dropped: Vec<_> = wq.queue.drain(..).collect();
                wq.closed = Some("channel stopped".into());
                Some(NextWrite::Stop(stops, dropped))
            } else if wq.closed.is_some() {
                Some(NextWrite::Closed)
            } else if let Some(frame) = wq.queue.pop_front() {
                wq.queued_bytes = wq.queued_bytes.saturating_sub(frame.bytes.len());
                Some(NextWrite::Data(frame))
            } else {
                None
            }
        };

        let Some(action) = next else {
            inner.write_notify.notified().await;
            continue;
        };

        match action {
            NextWrite::Closed => {
                let _ = stdin.shutdown().await;
                return;
            }
            NextWrite::Stop(stops, dropped) => {
                for frame in dropped {
                    let _ = frame
                        .done
                        .send(Err(SessionError::ChannelFailed("channel stopping".into())));
                }
                let stop_bytes = encode_down_frame(&Down::Stop).expect("Stop frame always encodes");
                let write_res = tokio::time::timeout(write_timeout, async {
                    stdin.write_all(&stop_bytes).await?;
                    stdin.flush().await?;
                    stdin.shutdown().await
                })
                .await;
                let outcome = match write_res {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) | Err(_) => Err(SessionError::ChannelFailed(
                        "failed to write stop frame".into(),
                    )),
                };
                for tx in stops {
                    let _ = tx.send(outcome.clone());
                }
                return;
            }
            NextWrite::Data(frame) => {
                let write_res = tokio::time::timeout(write_timeout, async {
                    stdin.write_all(&frame.bytes).await?;
                    stdin.flush().await
                })
                .await;
                match write_res {
                    Ok(Ok(())) => {
                        let _ = frame.done.send(Ok(()));
                    }
                    Ok(Err(_)) => {
                        let _ = frame.done.send(Err(SessionError::ChannelFailed(
                            "child stdin write failed".into(),
                        )));
                        inner.fail_all("child stdin write failed", true);
                        return;
                    }
                    Err(_) => {
                        let _ = frame.done.send(Err(SessionError::ChannelFailed(
                            "child stdin write timed out".into(),
                        )));
                        inner.fail_all("child stdin write timed out", true);
                        return;
                    }
                }
            }
        }
    }
}

async fn run_reader<R: AsyncRead + Unpin>(
    session_id: Id,
    mut stdout: R,
    inner: Arc<ChannelInner>,
    events: Arc<dyn SessionEventSink>,
) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];

    loop {
        let n = match stdout.read(&mut tmp).await {
            Ok(0) => {
                if !buf.is_empty() {
                    inner.fail_all("incomplete NDJSON frame at child stdout EOF", true);
                } else {
                    inner.fail_all("child stdout closed", false);
                }
                return;
            }
            Ok(n) => n,
            Err(_) => {
                inner.fail_all("child stdout read error", true);
                return;
            }
        };

        buf.extend_from_slice(&tmp[..n]);

        loop {
            let Some(nl_pos) = buf.iter().position(|&b| b == b'\n') else {
                // Enforce frame limit BEFORE unbounded accumulation (CH-03, CH-04).
                if buf.len() >= MAX_CHILD_FRAME_BYTES {
                    inner.fail_all("child stdout frame exceeded 128 KiB limit", true);
                    return;
                }
                break;
            };

            let frame_len = nl_pos + 1;
            if frame_len > MAX_CHILD_FRAME_BYTES {
                inner.fail_all("child stdout frame exceeded 128 KiB limit", true);
                return;
            }

            let parsed = parse_up_frame(&buf[..frame_len]);
            buf.drain(..frame_len);

            match parsed {
                Ok(Up::Response { id, payload }) => {
                    let tx = inner.waiters.lock().unwrap().pending.remove(&id);
                    if let Some(tx) = tx {
                        let _ = tx.send(Ok(payload));
                    }
                    // Unmatched / duplicate / cancelled response IDs are silently discarded (CH-08).
                }
                Ok(Up::Message { payload }) => {
                    events.publish(SessionEvent::Message(SessionMessageEvent {
                        session_id: session_id.clone(),
                        payload,
                    }));
                }
                Err(_) => {
                    inner.fail_all("malformed NDJSON frame on child stdout", true);
                    return;
                }
            }
        }
    }
}
