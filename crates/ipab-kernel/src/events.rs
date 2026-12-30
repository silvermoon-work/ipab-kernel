//! Authoritative monotonic `<boot>:<seq>` event bus, bounded replay ring,
//! `Last-Event-ID` cursor validation, and SSE subscriber management (ABI §6).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipab_protocol::{
    evaluate_last_event_id, Cursor, Empty, EventName, EventPayload, EventSubscriptionQuery,
    Failure, Id, LastEventIdCheck, SseFrame, U64,
};
use tokio::sync::Notify;

/// Configuration for the bounded SSE replay ring and subscriber backpressure.
#[derive(Debug, Clone)]
pub struct EventRingConfig {
    pub max_bytes: usize,
    pub max_events: usize,
    pub max_age: Duration,
    pub checkpoint_interval: Duration,
    pub subscriber_max_pending_bytes: usize,
    pub subscriber_write_timeout: Duration,
}

impl Default for EventRingConfig {
    fn default() -> Self {
        Self {
            max_bytes: 32 * 1024 * 1024,
            max_events: 32_768,
            max_age: Duration::from_secs(120),
            checkpoint_interval: Duration::from_secs(15),
            subscriber_max_pending_bytes: 256 * 1024,
            subscriber_write_timeout: Duration::from_secs(60),
        }
    }
}

/// Single business event stored in the authoritative replay ring.
#[derive(Debug, Clone)]
pub struct PublishedEvent {
    pub root_id: Option<String>,
    pub cursor: Cursor,
    pub payload: EventPayload,
    pub frame: SseFrame,
}

struct RingEntry {
    seq: u64,
    published_at: Instant,
    byte_len: usize,
    event: PublishedEvent,
}

impl RingEntry {
    fn matches_legacy(&self, query: &EventSubscriptionQuery) -> bool {
        self.event.root_id.as_deref().is_none_or(|id| id == "main")
            && query.matches(
                self.event.frame.event,
                payload_session_id(&self.event.payload),
            )
    }
}

struct EventBusState {
    current_seq: u64,
    max_evicted_seq: u64,
    ring: VecDeque<RingEntry>,
    total_bytes: usize,
    closed: bool,
}

struct EventBusInner {
    boot_id: String,
    config: EventRingConfig,
    state: Mutex<EventBusState>,
    notify: Notify,
}

impl EventBusInner {
    fn evict_limits(&self, state: &mut EventBusState, now: Instant) {
        while let Some(front) = state.ring.front() {
            let expired = now.duration_since(front.published_at) >= self.config.max_age;
            let over_count = state.ring.len() > self.config.max_events;
            let over_bytes = state.total_bytes > self.config.max_bytes;
            if expired || over_count || over_bytes {
                if let Some(removed) = state.ring.pop_front() {
                    state.total_bytes = state.total_bytes.saturating_sub(removed.byte_len);
                    state.max_evicted_seq = state.max_evicted_seq.max(removed.seq);
                }
            } else {
                break;
            }
        }
    }

    fn make_cursor(&self, seq: u64) -> Cursor {
        Cursor::new(&self.boot_id, U64::new(seq)).expect("valid boot cursor")
    }

    fn checkpoint_frame(&self, seq: u64) -> SseFrame {
        SseFrame {
            id: self.make_cursor(seq),
            event: EventName::EventsCheckpoint,
            data: EventPayload::EventsCheckpoint(Empty {}),
        }
    }
}

fn payload_session_id(payload: &EventPayload) -> Option<&Id> {
    match payload {
        EventPayload::SessionStateChanged(p) => Some(&p.session_id),
        EventPayload::SessionMessage(m) => Some(&m.session_id),
        EventPayload::SessionLog(l) => Some(&l.session_id),
        EventPayload::ContentHeadChanged(_)
        | EventPayload::TrustChanged(_)
        | EventPayload::EventsCheckpoint(_) => None,
    }
}

/// Live SSE subscription handle yielding formatted frames (`events.checkpoint` + matched events).
pub struct EventSubscription {
    inner: Arc<EventBusInner>,
    query: EventSubscriptionQuery,
    cursor_seq: u64,
    initial_checkpoint_pending: bool,
    catchup_target: Option<u64>,
    last_checkpoint: Instant,
}

impl EventSubscription {
    /// Receive the next formatted SSE frame, or `None` if disconnected (slow subscriber / shutdown).
    pub async fn next_frame(&mut self) -> Option<SseFrame> {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let now = Instant::now();
                let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                self.inner.evict_limits(&mut state, now);

                if state.closed {
                    return None;
                }

                // Slow-subscriber detection: unread events were evicted from the ring.
                if self.cursor_seq < state.max_evicted_seq {
                    return None;
                }

                // Subscription, not the first socket write, fixes the initial watermark.
                if self.initial_checkpoint_pending
                    || now.duration_since(self.last_checkpoint)
                        >= self.inner.config.checkpoint_interval
                {
                    self.initial_checkpoint_pending = false;
                    self.last_checkpoint = now;
                    return Some(self.inner.checkpoint_frame(self.cursor_seq));
                }

                if let Some(target) = self.catchup_target {
                    if self.cursor_seq >= target {
                        self.catchup_target = None;
                        self.last_checkpoint = now;
                        return Some(self.inner.checkpoint_frame(self.cursor_seq));
                    }

                    for entry in &state.ring {
                        if entry.seq <= self.cursor_seq {
                            continue;
                        }
                        if entry.seq > target {
                            break;
                        }
                        self.cursor_seq = entry.seq;
                        if entry.matches_legacy(&self.query) {
                            return Some(entry.event.frame.clone());
                        }
                    }

                    // All events up to `target` were delivered or filtered out.
                    self.cursor_seq = self.cursor_seq.max(target);
                    self.catchup_target = None;
                    self.last_checkpoint = now;
                    return Some(self.inner.checkpoint_frame(self.cursor_seq));
                }

                // Live follow mode: deliver next matching event strictly after cursor_seq.
                for entry in &state.ring {
                    if entry.seq <= self.cursor_seq {
                        continue;
                    }
                    self.cursor_seq = entry.seq;
                    if entry.matches_legacy(&self.query) {
                        return Some(entry.event.frame.clone());
                    }
                }
            }

            let next_checkpoint = tokio::time::Instant::from_std(
                self.last_checkpoint + self.inner.config.checkpoint_interval,
            );

            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(next_checkpoint) => {}
            }
        }
    }
}

/// Single authoritative publication sequencer and bounded replay ring for a daemon boot.
pub struct EventBus {
    inner: Arc<EventBusInner>,
}

impl EventBus {
    /// Create a fresh [`EventBus`] with a newly generated lowercase UUIDv4 boot ID and sequence 0.
    pub fn new(config: EventRingConfig) -> Self {
        let boot_id = uuid::Uuid::new_v4().to_string();
        Self {
            inner: Arc::new(EventBusInner {
                boot_id,
                config,
                state: Mutex::new(EventBusState {
                    current_seq: 0,
                    max_evicted_seq: 0,
                    ring: VecDeque::new(),
                    total_bytes: 0,
                    closed: false,
                }),
                notify: Notify::new(),
            }),
        }
    }

    /// Per-boot UUIDv4 string.
    pub fn boot_id(&self) -> &str {
        &self.inner.boot_id
    }

    /// Current authoritative publication watermark `<boot>:<seq>`.
    pub fn current_cursor(&self) -> Cursor {
        let state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.make_cursor(state.current_seq)
    }

    /// Earliest resumable cursor (maximum evicted sequence, or `<boot>:0` before any eviction).
    pub fn earliest_cursor(&self) -> Cursor {
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.evict_limits(&mut state, Instant::now());
        self.inner.make_cursor(state.max_evicted_seq)
    }

    /// Atomically assign the next sequence number, append `payload` to the ring,
    /// notify subscribers, and return the assigned [`Cursor`].
    pub fn publish(&self, payload: EventPayload) -> Cursor {
        self.append(payload, None)
    }

    pub(crate) fn publish_head_changed(
        &self,
        root_id: &str,
        change: ipab_protocol::HeadChangedEvent,
    ) -> Cursor {
        self.append(
            EventPayload::ContentHeadChanged(change),
            Some(root_id.to_owned()),
        )
    }

    fn append(&self, payload: EventPayload, root_id: Option<String>) -> Cursor {
        let now = Instant::now();
        let cursor = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let next_seq = state.current_seq.saturating_add(1);
            state.current_seq = next_seq;
            let cursor = self.inner.make_cursor(next_seq);
            let frame = SseFrame {
                id: cursor.clone(),
                event: payload.event_name(),
                data: payload.clone(),
            };
            let byte_len = frame.format().map(|s| s.len()).unwrap_or(128)
                + root_id.as_ref().map_or(0, String::len);
            state.total_bytes = state.total_bytes.saturating_add(byte_len);
            state.ring.push_back(RingEntry {
                seq: next_seq,
                published_at: now,
                byte_len,
                event: PublishedEvent {
                    root_id,
                    cursor: cursor.clone(),
                    payload,
                    frame,
                },
            });
            self.inner.evict_limits(&mut state, now);
            cursor
        };
        self.inner.notify.notify_waiters();
        cursor
    }

    /// Close the event bus and wake all active subscribers for graceful shutdown.
    pub fn close(&self) {
        {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            state.closed = true;
        }
        self.inner.notify.notify_waiters();
    }

    /// Validate `last_event_id` against the current boot/ring bounds before opening SSE.
    ///
    /// Returns `Err(Failure)` (`409 events.invalidCursor` with `Detail::Cursor`, or
    /// `400 protocol.invalidRequest` for malformed syntax) prior to streaming.
    pub fn subscribe(
        &self,
        query: EventSubscriptionQuery,
        last_event_id: Option<&str>,
    ) -> Result<EventSubscription, Failure> {
        let now = Instant::now();
        let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
        self.inner.evict_limits(&mut state, now);

        let earliest = self.inner.make_cursor(state.max_evicted_seq);
        let current = self.inner.make_cursor(state.current_seq);

        let check = evaluate_last_event_id(last_event_id, &earliest, &current)
            .map_err(|e| e.into_failure())?;

        let (cursor_seq, initial_checkpoint_pending, catchup_target) = match check {
            LastEventIdCheck::FollowFromCurrent => (state.current_seq, true, None),
            LastEventIdCheck::ReplayFrom(c) => (c.sequence().get(), false, Some(state.current_seq)),
        };

        Ok(EventSubscription {
            inner: Arc::clone(&self.inner),
            query,
            cursor_seq,
            initial_checkpoint_pending,
            catchup_target,
            last_checkpoint: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wiring::EventBusSink;
    use ipab_protocol::{parse_event_subscription_query, Change, Condition, Path};
    use ipab_store::{ContentStore, RootCommit, StoreConfig};

    #[tokio::test]
    async fn private_switch_advances_watermark_but_is_not_replayed_to_legacy_sse() {
        let dir = tempfile::tempdir().unwrap();
        let bus = Arc::new(EventBus::new(EventRingConfig::default()));
        let mut config = StoreConfig::new(dir.path());
        config.event_publisher = Some(Arc::new(EventBusSink::new(bus.clone())));
        let store = ContentStore::open(config).unwrap();
        let private = store.root_create(None, None).unwrap().root;
        let raw = store.put_raw_block(b"shared").unwrap().cid;
        let changes = [Change::Bind {
            path: Path::parse("/name").unwrap(),
            cid: raw,
            expect: Condition::Absent,
        }];
        let query = parse_event_subscription_query("topics=*&sessions=*").unwrap();
        let initial = bus.current_cursor();
        let mut live = bus.subscribe(query.clone(), None).unwrap();
        assert_eq!(live.next_frame().await.unwrap().id, initial);
        let private_commit = store
            .commit_root(RootCommit {
                root_id: &private.root_id,
                expected_head: None,
                changes: &changes,
            })
            .unwrap();
        assert_eq!(bus.current_cursor(), private_commit.cursor);
        assert_eq!(
            bus.inner
                .state
                .lock()
                .unwrap()
                .ring
                .back()
                .unwrap()
                .event
                .root_id
                .as_deref(),
            Some(private.root_id.as_str())
        );
        let main = store
            .commit_root(RootCommit {
                root_id: "main",
                expected_head: None,
                changes: &changes,
            })
            .unwrap();
        let mut replay = bus.subscribe(query, Some(&initial.to_string())).unwrap();
        for subscriber in [&mut live, &mut replay] {
            let frame = tokio::time::timeout(Duration::from_secs(3), subscriber.next_frame())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(frame.id, main.cursor);
            assert_eq!(frame.event, EventName::ContentHeadChanged);
        }
    }
}
