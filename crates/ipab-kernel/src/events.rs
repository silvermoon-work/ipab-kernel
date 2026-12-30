//! Authoritative monotonic `<boot>:<seq>` event bus, bounded replay ring,
//! `Last-Event-ID` cursor validation, and SSE subscriber management (ABI §6).

use std::collections::{HashSet, VecDeque};
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use ipab_protocol::{
    evaluate_last_event_id, v2, Cid, Cursor, EventName, EventPayload, Failure, LastEventIdCheck,
    U64,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::Notify;
use tokio::time::Instant;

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
    pub id: Cursor,
    pub event: EventName,
    pub(crate) wire: Bytes,
}

impl PublishedEvent {
    fn new(id: Cursor, event: EventName, data: &str) -> Self {
        let wire = Bytes::from(format!(
            "id: {id}\nevent: {}\ndata: {data}\n\n",
            event.as_str()
        ));
        Self { id, event, wire }
    }
}

struct RingEntry {
    seq: u64,
    published_at: Instant,
    frame: PublishedEvent,
    subject: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(untagged)]
enum Filter {
    All(Wildcard),
    Set(HashSet<String>),
}

#[derive(Clone, Deserialize)]
enum Wildcard {
    #[serde(rename = "*")]
    All,
}

impl Filter {
    fn matches(&self, value: &str) -> bool {
        match self {
            Self::All(Wildcard::All) => true,
            Self::Set(values) => values.contains(value),
        }
    }
}

#[derive(Clone, Deserialize)]
pub struct EventQuery {
    topics: Filter,
    sessions: Filter,
    roots: Filter,
}

impl EventQuery {
    fn matches(&self, entry: &RingEntry) -> bool {
        let (domain, subject_filter) = match entry.frame.event {
            EventName::ContentHeadChanged => ("content.*", Some(&self.roots)),
            EventName::SessionStateChanged | EventName::SessionMessage | EventName::SessionLog => {
                ("session.*", Some(&self.sessions))
            }
            EventName::TrustChanged => ("trust.*", None),
            EventName::EventsCheckpoint => return true,
        };
        (self.topics.matches(entry.frame.event.as_str()) || self.topics.matches(domain))
            && subject_filter.is_none_or(|filter| {
                entry
                    .subject
                    .as_deref()
                    .is_some_and(|id| filter.matches(id))
            })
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
                    state.total_bytes -= removed.frame.wire.len();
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

    fn checkpoint_frame(&self, seq: u64) -> PublishedEvent {
        PublishedEvent::new(self.make_cursor(seq), EventName::EventsCheckpoint, "{}")
    }
}

/// Live SSE subscription handle yielding formatted frames (`events.checkpoint` + matched events).
pub struct EventSubscription {
    inner: Arc<EventBusInner>,
    query: EventQuery,
    cursor_seq: u64,
    initial_checkpoint_pending: bool,
    catchup_target: Option<u64>,
    last_checkpoint: Instant,
}

impl EventSubscription {
    /// Receive the next frame, `None` on shutdown, or an error when replay is no longer possible.
    pub async fn next_frame(&mut self) -> io::Result<Option<PublishedEvent>> {
        loop {
            let notified = self.inner.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();

            {
                let now = Instant::now();
                let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
                self.inner.evict_limits(&mut state, now);

                if state.closed {
                    return Ok(None);
                }

                // Slow-subscriber detection: unread events were evicted from the ring.
                if self.cursor_seq < state.max_evicted_seq {
                    return Err(io::Error::other(
                        "SSE subscriber fell behind the replay ring",
                    ));
                }

                // Subscription, not the first socket write, fixes the initial watermark.
                if self.initial_checkpoint_pending
                    || now.duration_since(self.last_checkpoint)
                        >= self.inner.config.checkpoint_interval
                {
                    self.initial_checkpoint_pending = false;
                    self.last_checkpoint = now;
                    return Ok(Some(self.inner.checkpoint_frame(self.cursor_seq)));
                }

                if let Some(target) = self.catchup_target {
                    if self.cursor_seq >= target {
                        self.catchup_target = None;
                        self.last_checkpoint = now;
                        return Ok(Some(self.inner.checkpoint_frame(self.cursor_seq)));
                    }

                    for entry in &state.ring {
                        if entry.seq <= self.cursor_seq {
                            continue;
                        }
                        if entry.seq > target {
                            break;
                        }
                        self.cursor_seq = entry.seq;
                        if self.query.matches(entry) {
                            return Ok(Some(entry.frame.clone()));
                        }
                    }

                    // All events up to `target` were delivered or filtered out.
                    self.cursor_seq = self.cursor_seq.max(target);
                    self.catchup_target = None;
                    self.last_checkpoint = now;
                    return Ok(Some(self.inner.checkpoint_frame(self.cursor_seq)));
                }

                // Live follow mode: deliver next matching event strictly after cursor_seq.
                for entry in &state.ring {
                    if entry.seq <= self.cursor_seq {
                        continue;
                    }
                    self.cursor_seq = entry.seq;
                    if self.query.matches(entry) {
                        return Ok(Some(entry.frame.clone()));
                    }
                }
            }

            let next_checkpoint = self.last_checkpoint + self.inner.config.checkpoint_interval;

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
        let event = payload.event_name();
        let data = match payload {
            EventPayload::SessionStateChanged(value) => serde_json::to_value(value),
            EventPayload::SessionMessage(value) => serde_json::to_value(value),
            EventPayload::SessionLog(value) => serde_json::to_value(value),
            EventPayload::TrustChanged(value) => serde_json::to_value(value),
            EventPayload::ContentHeadChanged(_) | EventPayload::EventsCheckpoint(_) => {
                tracing::error!(
                    event = event.as_str(),
                    "cannot publish SSE event without its v2 source"
                );
                return self.current_cursor();
            }
        };
        match data {
            Ok(data) => self.append(event, data),
            Err(error) => {
                tracing::error!(%error, event = event.as_str(), "cannot encode SSE event");
                self.current_cursor()
            }
        }
    }

    pub fn publish_head_changed(
        &self,
        root_id: &str,
        previous_head: &Cid,
        head_cid: &Cid,
    ) -> Cursor {
        self.append(
            EventName::ContentHeadChanged,
            json!({"rootId": root_id, "previousHead": previous_head, "headCid": head_cid}),
        )
    }

    fn append(&self, event: EventName, data: Value) -> Cursor {
        let subject = data["rootId"]
            .as_str()
            .or_else(|| data["sessionId"].as_str())
            .map(str::to_owned);
        let data = data.to_string();
        if v2::event(event.as_str(), data.as_bytes()).is_err() {
            tracing::error!(event = event.as_str(), "invalid v2 SSE publication");
            return self.current_cursor();
        }
        let cursor = {
            let mut state = self.inner.state.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            let next_seq = state.current_seq.saturating_add(1);
            state.current_seq = next_seq;
            let cursor = self.inner.make_cursor(next_seq);
            let frame = PublishedEvent::new(cursor.clone(), event, &data);
            state.total_bytes += frame.wire.len();
            state.ring.push_back(RingEntry {
                seq: next_seq,
                published_at: now,
                frame,
                subject,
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
        query: EventQuery,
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
    use ipab_protocol::{Change, Condition, Path};
    use ipab_store::{ContentStore, RootCommit, StoreConfig};

    #[tokio::test(start_paused = true)]
    async fn default_checkpoint_does_not_skip_matching_frames_while_publishing() {
        let bus = EventBus::new(EventRingConfig::default());
        let query = serde_json::from_value(json!({
            "topics":"*", "sessions":"*", "roots":["main"]
        }))
        .unwrap();
        let mut sub = bus.subscribe(query, None).unwrap();
        let initial = sub.next_frame().await.unwrap().unwrap();
        assert_eq!(initial.id, bus.current_cursor());
        assert_eq!(initial.event, EventName::EventsCheckpoint);
        let cid =
            Cid::parse("bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku").unwrap();
        let next =
            Cid::parse("bafybeiatqrf5qpcdvxj4bh574zy2fjx6u373pnxb3jhnus4mtodpg4w4f4").unwrap();
        let mut reversed = false;
        let mut publish = || {
            reversed = !reversed;
            let (before, after) = if reversed {
                (&cid, &next)
            } else {
                (&next, &cid)
            };
            bus.publish_head_changed("main", before, after)
        };
        for _ in 1..15 {
            tokio::time::advance(Duration::from_secs(1)).await;
            let committed = publish();
            let frame = sub.next_frame().await.unwrap().unwrap();
            assert_eq!(frame.event, EventName::ContentHeadChanged);
            assert_eq!(frame.id, committed);
        }
        tokio::time::advance(Duration::from_millis(999)).await;
        let last = publish();
        assert_eq!(sub.next_frame().await.unwrap().unwrap().id, last);
        let pending = publish();
        tokio::time::advance(Duration::from_millis(1)).await;
        let checkpoint = sub.next_frame().await.unwrap().unwrap();
        assert_eq!(checkpoint.event, EventName::EventsCheckpoint);
        assert_eq!(checkpoint.id, last);
        assert_eq!(
            checkpoint.wire,
            PublishedEvent::new(last, EventName::EventsCheckpoint, "{}").wire
        );
        assert_eq!(bus.current_cursor(), pending);
        let frame = sub.next_frame().await.unwrap().unwrap();
        assert_eq!(frame.event, EventName::ContentHeadChanged);
        assert_eq!(frame.id, pending);
    }

    #[tokio::test]
    async fn private_switch_advances_watermark_but_main_filter_excludes_it() {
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
        let query: EventQuery =
            serde_json::from_value(json!({"topics": "*", "sessions": "*", "roots": ["main"]}))
                .unwrap();
        let initial = bus.current_cursor();
        let mut live = bus.subscribe(query.clone(), None).unwrap();
        assert_eq!(live.next_frame().await.unwrap().unwrap().id, initial);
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
                .subject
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
                .unwrap()
                .unwrap();
            assert_eq!(frame.id, main.cursor);
            assert_eq!(frame.event, EventName::ContentHeadChanged);
        }
    }
}
