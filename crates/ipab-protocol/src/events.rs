//! ABI §6 Events wire types, SSE filters, and cursor/replay contract.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cursor::Cursor;
use crate::error::{Detail, ErrorCode, ProtocolError};
use crate::json::{from_slice_strict, to_string_canonical};
use crate::primitives::{Bytes, Cid, Empty, Id, U64};
use crate::session::{Payload, Process};
use crate::{MAX_FILTER_ENTRIES, MAX_LOG_EVENT_BYTES};

fn invalid_req(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

/// Closed set of six ABI §6 SSE event names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventName {
    ContentHeadChanged,
    SessionStateChanged,
    SessionMessage,
    SessionLog,
    TrustChanged,
    EventsCheckpoint,
}

impl EventName {
    pub const ALL: [EventName; 6] = [
        EventName::ContentHeadChanged,
        EventName::SessionStateChanged,
        EventName::SessionMessage,
        EventName::SessionLog,
        EventName::TrustChanged,
        EventName::EventsCheckpoint,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            EventName::ContentHeadChanged => "content.headChanged",
            EventName::SessionStateChanged => "session.stateChanged",
            EventName::SessionMessage => "session.message",
            EventName::SessionLog => "session.log",
            EventName::TrustChanged => "trust.changed",
            EventName::EventsCheckpoint => "events.checkpoint",
        }
    }

    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        match s {
            "content.headChanged" => Ok(EventName::ContentHeadChanged),
            "session.stateChanged" => Ok(EventName::SessionStateChanged),
            "session.message" => Ok(EventName::SessionMessage),
            "session.log" => Ok(EventName::SessionLog),
            "trust.changed" => Ok(EventName::TrustChanged),
            "events.checkpoint" => Ok(EventName::EventsCheckpoint),
            _ => Err(invalid_req("unknown event name")),
        }
    }

    pub fn domain(&self) -> EventDomain {
        match self {
            EventName::ContentHeadChanged => EventDomain::Content,
            EventName::SessionStateChanged | EventName::SessionMessage | EventName::SessionLog => {
                EventDomain::Session
            }
            EventName::TrustChanged => EventDomain::Trust,
            EventName::EventsCheckpoint => EventDomain::Events,
        }
    }
}

/// Event domains supported by wildcard `<domain>.*` filters (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EventDomain {
    Content,
    Session,
    Trust,
    Events,
}

/// Single matcher inside a `topics` filter list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TopicMatcher {
    Exact(EventName),
    Domain(EventDomain),
}

/// Parsed `topics` query filter (`*` or 1..=128 entries) (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TopicFilter {
    All,
    List(Vec<TopicMatcher>),
}

/// Parsed `sessions` query filter (`*` or 1..=128 session IDs) (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionFilter {
    All,
    List(Vec<Id>),
}

/// Parsed `GET /v1/events?topics=...&sessions=...` subscription query (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventSubscriptionQuery {
    pub topics: TopicFilter,
    pub sessions: SessionFilter,
}

impl EventSubscriptionQuery {
    /// Evaluate whether an event (with optional session ID for session-domain events) matches.
    /// `events.checkpoint` is unfiltered flow control and ALWAYS matches.
    pub fn matches(&self, event: EventName, session_id: Option<&Id>) -> bool {
        if event == EventName::EventsCheckpoint {
            return true;
        }
        let topic_ok = match &self.topics {
            TopicFilter::All => true,
            TopicFilter::List(list) => list.iter().any(|m| match m {
                TopicMatcher::Exact(e) => *e == event,
                TopicMatcher::Domain(d) => *d == event.domain(),
            }),
        };
        if !topic_ok {
            return false;
        }
        if event.domain() == EventDomain::Session {
            match &self.sessions {
                SessionFilter::All => true,
                SessionFilter::List(ids) => session_id.is_some_and(|sid| ids.contains(sid)),
            }
        } else {
            true
        }
    }
}

fn parse_topic_filter(raw: &str) -> Result<TopicFilter, ProtocolError> {
    if raw == "*" {
        return Ok(TopicFilter::All);
    }
    if raw.is_empty() {
        return Err(invalid_req("topics filter cannot be empty"));
    }
    let mut matchers = Vec::new();
    for item in raw.split(',') {
        if item.is_empty() || item == "*" {
            return Err(invalid_req("invalid entry in topics filter"));
        }
        if matchers.len() >= MAX_FILTER_ENTRIES {
            return Err(invalid_req("topics filter exceeds 128 entries"));
        }
        let matcher = match item {
            "content.*" => TopicMatcher::Domain(EventDomain::Content),
            "session.*" => TopicMatcher::Domain(EventDomain::Session),
            "trust.*" => TopicMatcher::Domain(EventDomain::Trust),
            "events.*" => TopicMatcher::Domain(EventDomain::Events),
            other => TopicMatcher::Exact(EventName::parse(other)?),
        };
        matchers.push(matcher);
    }
    Ok(TopicFilter::List(matchers))
}

fn parse_session_filter(raw: &str) -> Result<SessionFilter, ProtocolError> {
    if raw == "*" {
        return Ok(SessionFilter::All);
    }
    if raw.is_empty() {
        return Err(invalid_req("sessions filter cannot be empty"));
    }
    let mut ids = Vec::new();
    for item in raw.split(',') {
        if item.is_empty() || item == "*" {
            return Err(invalid_req("invalid entry in sessions filter"));
        }
        if ids.len() >= MAX_FILTER_ENTRIES {
            return Err(invalid_req("sessions filter exceeds 128 entries"));
        }
        ids.push(Id::parse(item)?);
    }
    Ok(SessionFilter::List(ids))
}

/// Parse `GET /v1/events` query string (`topics` and `sessions` both required, no extras/duplicates).
pub fn parse_event_subscription_query(
    query: &str,
) -> Result<EventSubscriptionQuery, ProtocolError> {
    if query.is_empty() {
        return Err(invalid_req("missing required events query parameters"));
    }
    let mut topics_raw: Option<&str> = None;
    let mut sessions_raw: Option<&str> = None;

    for pair in query.split('&') {
        let (key, val) = pair
            .split_once('=')
            .ok_or_else(|| invalid_req("malformed query parameter"))?;
        match key {
            "topics" => {
                if topics_raw.is_some() {
                    return Err(invalid_req("duplicate 'topics' query parameter"));
                }
                topics_raw = Some(val);
            }
            "sessions" => {
                if sessions_raw.is_some() {
                    return Err(invalid_req("duplicate 'sessions' query parameter"));
                }
                sessions_raw = Some(val);
            }
            _ => return Err(invalid_req("unknown query parameter")),
        }
    }

    let topics = parse_topic_filter(
        topics_raw.ok_or_else(|| invalid_req("missing 'topics' query parameter"))?,
    )?;
    let sessions = parse_session_filter(
        sessions_raw.ok_or_else(|| invalid_req("missing 'sessions' query parameter"))?,
    )?;

    Ok(EventSubscriptionQuery { topics, sessions })
}

/// Payload for `content.headChanged` (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadChangedEvent {
    pub previous_head: Cid,
    pub head_cid: Cid,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HeadChangedEventWire {
    previous_head: Cid,
    head_cid: Cid,
}

impl Serialize for HeadChangedEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        HeadChangedEventWire {
            previous_head: self.previous_head.clone(),
            head_cid: self.head_cid.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for HeadChangedEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: HeadChangedEventWire = crate::json::object(deserializer)?;
        Ok(Self {
            previous_head: wire.previous_head,
            head_cid: wire.head_cid,
        })
    }
}

/// Payload for `session.message` (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMessageEvent {
    pub session_id: Id,
    pub payload: Payload,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionMessageEventWire {
    session_id: Id,
    payload: Payload,
}

impl Serialize for SessionMessageEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionMessageEventWire {
            session_id: self.session_id.clone(),
            payload: self.payload.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionMessageEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionMessageEventWire = crate::json::object(deserializer)?;
        Ok(Self {
            session_id: wire.session_id,
            payload: wire.payload,
        })
    }
}

/// Payload for `session.log` (`data` decoded <= 16 KiB) (§5.2, §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLogEvent {
    pub session_id: Id,
    pub offset: U64,
    pub data: Bytes,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionLogEventWire {
    session_id: Id,
    offset: U64,
    data: Bytes,
}

impl SessionLogEvent {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.data.len() > MAX_LOG_EVENT_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "session.log event data exceeds 16 KiB",
            ));
        }
        Ok(())
    }
}

impl Serialize for SessionLogEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionLogEventWire {
            session_id: self.session_id.clone(),
            offset: self.offset,
            data: self.data.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionLogEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionLogEventWire = crate::json::object(deserializer)?;
        Ok(Self {
            session_id: wire.session_id,
            offset: wire.offset,
            data: wire.data,
        })
    }
}

/// Metadata-only payload for `trust.changed` (§6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustChangedEvent {
    pub revision: U64,
    pub epoch: U64,
    pub generation: U64,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TrustChangedEventWire {
    revision: U64,
    epoch: U64,
    generation: U64,
}

impl Serialize for TrustChangedEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TrustChangedEventWire {
            revision: self.revision,
            epoch: self.epoch,
            generation: self.generation,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TrustChangedEvent {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TrustChangedEventWire = crate::json::object(deserializer)?;
        Ok(Self {
            revision: wire.revision,
            epoch: wire.epoch,
            generation: wire.generation,
        })
    }
}

/// Typed SSE event data union (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventPayload {
    ContentHeadChanged(HeadChangedEvent),
    SessionStateChanged(Process),
    SessionMessage(SessionMessageEvent),
    SessionLog(SessionLogEvent),
    TrustChanged(TrustChangedEvent),
    EventsCheckpoint(Empty),
}

impl EventPayload {
    pub fn event_name(&self) -> EventName {
        match self {
            EventPayload::ContentHeadChanged(_) => EventName::ContentHeadChanged,
            EventPayload::SessionStateChanged(_) => EventName::SessionStateChanged,
            EventPayload::SessionMessage(_) => EventName::SessionMessage,
            EventPayload::SessionLog(_) => EventName::SessionLog,
            EventPayload::TrustChanged(_) => EventName::TrustChanged,
            EventPayload::EventsCheckpoint(_) => EventName::EventsCheckpoint,
        }
    }
}

/// Complete SSE frame (`id`, `event`, single-line JSON `data`, trailing blank line) (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseFrame {
    pub id: Cursor,
    pub event: EventName,
    pub data: EventPayload,
}

impl SseFrame {
    /// Format as wire SSE frame ending with blank line (`\n\n`).
    /// Rejects mismatched `event` / `data` variants.
    pub fn format(&self) -> Result<String, ProtocolError> {
        if self.data.event_name() != self.event {
            return Err(invalid_req(
                "SSE frame event name does not match data variant",
            ));
        }
        let json = match &self.data {
            EventPayload::ContentHeadChanged(v) => to_string_canonical(v)?,
            EventPayload::SessionStateChanged(v) => {
                crate::session::validate_argv(&v.argv)?;
                to_string_canonical(v)?
            }
            EventPayload::SessionMessage(v) => {
                v.payload.validate()?;
                to_string_canonical(v)?
            }
            EventPayload::SessionLog(v) => {
                v.validate()?;
                to_string_canonical(v)?
            }
            EventPayload::TrustChanged(v) => to_string_canonical(v)?,
            EventPayload::EventsCheckpoint(v) => to_string_canonical(v)?,
        };
        Ok(format!(
            "id: {}\nevent: {}\ndata: {}\n\n",
            self.id,
            self.event.as_str(),
            json
        ))
    }

    /// Strictly parse a single-line JSON `data` payload for the given `EventName`.
    pub fn parse_data(event: EventName, data_json: &[u8]) -> Result<EventPayload, ProtocolError> {
        if data_json.contains(&b'\n') || data_json.contains(&b'\r') {
            return Err(invalid_req("SSE data must be a single line"));
        }
        match event {
            EventName::ContentHeadChanged => Ok(EventPayload::ContentHeadChanged(
                from_slice_strict(data_json)?,
            )),
            EventName::SessionStateChanged => Ok(EventPayload::SessionStateChanged(
                from_slice_strict(data_json)?,
            )),
            EventName::SessionMessage => {
                let ev: SessionMessageEvent = from_slice_strict(data_json)?;
                ev.payload.validate()?;
                Ok(EventPayload::SessionMessage(ev))
            }
            EventName::SessionLog => {
                let ev: SessionLogEvent = from_slice_strict(data_json)?;
                ev.validate()?;
                Ok(EventPayload::SessionLog(ev))
            }
            EventName::TrustChanged => {
                Ok(EventPayload::TrustChanged(from_slice_strict(data_json)?))
            }
            EventName::EventsCheckpoint => Ok(EventPayload::EventsCheckpoint(from_slice_strict(
                data_json,
            )?)),
        }
    }
}

/// Result of validating an optional `Last-Event-ID` header against `(earliest, current)` (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LastEventIdCheck {
    /// No `Last-Event-ID` provided: emit current checkpoint then follow.
    FollowFromCurrent,
    /// Valid cursor within retention window: replay strictly greater sequences then follow.
    ReplayFrom(Cursor),
}

/// Evaluate an optional `Last-Event-ID` header against ring bounds `(earliest, current)`.
/// - Malformed cursor → `400 protocol.invalidRequest`
/// - Wrong boot, future (`> current`), or evicted (`< earliest`) → `409 events.invalidCursor` with `Detail::Cursor`
pub fn evaluate_last_event_id(
    last_event_id: Option<&str>,
    earliest: &Cursor,
    current: &Cursor,
) -> Result<LastEventIdCheck, ProtocolError> {
    let Some(raw) = last_event_id else {
        return Ok(LastEventIdCheck::FollowFromCurrent);
    };
    let cursor = Cursor::parse(raw)?;
    if cursor.boot() != current.boot()
        || cursor.sequence() < earliest.sequence()
        || cursor.sequence() > current.sequence()
    {
        return Err(ProtocolError::with_detail(
            ErrorCode::EventsInvalidCursor,
            "Last-Event-ID cursor is outside the current retention window",
            Detail::Cursor {
                earliest: earliest.clone(),
                current: current.clone(),
            },
        ));
    }
    Ok(LastEventIdCheck::ReplayFrom(cursor))
}
