//! ABI §5 Session wire types, argv limits, and child-process NDJSON envelopes.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::cursor::Cursor;
use crate::error::{ErrorCode, ProtocolError};
use crate::json::{from_slice_strict, to_string_canonical};
use crate::primitives::{Bytes, Cid, Empty, Id, Time, UInt, U64};
use crate::{
    MAX_ARGV_ITEMS, MAX_ARGV_JSON_BYTES, MAX_ARGV_UTF8_BYTES, MAX_CHILD_FRAME_BYTES,
    MAX_PAYLOAD_BYTES, MAX_READ_LOGS_LIMIT, MAX_REQUEST_TIMEOUT_MS,
};

fn invalid_req(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

/// Process exit reason union (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    Code { code: UInt },
    Signal { signal: UInt },
    Killed,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum ExitWire {
    Code { code: UInt },
    Signal { signal: UInt },
    Killed {},
    Unknown {},
}

impl Serialize for Exit {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Exit::Code { code } => ExitWire::Code { code: *code },
            Exit::Signal { signal } => ExitWire::Signal { signal: *signal },
            Exit::Killed => ExitWire::Killed {},
            Exit::Unknown => ExitWire::Unknown {},
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Exit {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ExitWire = crate::json::object(deserializer)?;
        Ok(match wire {
            ExitWire::Code { code } => Exit::Code { code },
            ExitWire::Signal { signal } => Exit::Signal { signal },
            ExitWire::Killed {} => Exit::Killed,
            ExitWire::Unknown {} => Exit::Unknown,
        })
    }
}

/// Process lifecycle state union (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Running,
    Stopping,
    Exited { ended_at: Time, exit: Exit },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum StateWire {
    Running {},
    Stopping {},
    #[serde(rename_all = "camelCase")]
    Exited {
        ended_at: Time,
        exit: Exit,
    },
}

impl Serialize for State {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            State::Running => StateWire::Running {},
            State::Stopping => StateWire::Stopping {},
            State::Exited { ended_at, exit } => StateWire::Exited {
                ended_at: ended_at.clone(),
                exit: exit.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: StateWire = crate::json::object(deserializer)?;
        Ok(match wire {
            StateWire::Running {} => State::Running,
            StateWire::Stopping {} => State::Stopping,
            StateWire::Exited { ended_at, exit } => State::Exited { ended_at, exit },
        })
    }
}

/// Managed process record (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Process {
    pub session_id: Id,
    pub app_cid: Cid,
    pub argv: Vec<String>,
    pub started_at: Time,
    pub state: State,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcessWire {
    session_id: Id,
    app_cid: Cid,
    argv: Vec<String>,
    started_at: Time,
    state: State,
}

impl Serialize for Process {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        ProcessWire {
            session_id: self.session_id.clone(),
            app_cid: self.app_cid.clone(),
            argv: self.argv.clone(),
            started_at: self.started_at.clone(),
            state: self.state.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Process {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: ProcessWire = crate::json::object(deserializer)?;
        validate_argv(&wire.argv).map_err(serde::de::Error::custom)?;
        Ok(Self {
            session_id: wire.session_id,
            app_cid: wire.app_cid,
            argv: wire.argv,
            started_at: wire.started_at,
            state: wire.state,
        })
    }
}

/// Process snapshot paired with authoritative event cursor (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub process: Process,
    pub cursor: Cursor,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SnapshotWire {
    process: Process,
    cursor: Cursor,
}

impl Serialize for Snapshot {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SnapshotWire {
            process: self.process.clone(),
            cursor: self.cursor.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Snapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SnapshotWire = crate::json::object(deserializer)?;
        Ok(Self {
            process: wire.process,
            cursor: wire.cursor,
        })
    }
}

/// Opaque binary message payload (`data` decoded <= 64 KiB) (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    pub data: Bytes,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PayloadWire {
    data: Bytes,
}

impl Payload {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.data.len() > MAX_PAYLOAD_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "Payload data exceeds 64 KiB limit",
            ));
        }
        Ok(())
    }
}

impl Serialize for Payload {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PayloadWire {
            data: self.data.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Payload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: PayloadWire = crate::json::object(deserializer)?;
        Ok(Self { data: wire.data })
    }
}

/// Binary stderr log ring window (§5, §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogWindow {
    pub first: U64,
    pub next: U64,
    pub end: U64,
    pub data: Bytes,
    pub cursor: Cursor,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct LogWindowWire {
    first: U64,
    next: U64,
    end: U64,
    data: Bytes,
    cursor: Cursor,
}

impl LogWindow {
    /// Validate `first <= next <= end` and data length consistency.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.first > self.next || self.next > self.end {
            return Err(invalid_req("LogWindow requires first <= next <= end"));
        }
        if self.end.get() - self.first.get() > u64::from(MAX_READ_LOGS_LIMIT) {
            return Err(invalid_req("LogWindow exceeds the 256 KiB log ring"));
        }
        let span = self.next.get() - self.first.get();
        if (self.data.len() as u64) > span {
            return Err(invalid_req("LogWindow data length exceeds next - first"));
        }
        Ok(())
    }

    /// Check the window against the requested offset, including retention gaps.
    pub fn validate_for(&self, request: &SessionReadLogsRequest) -> Result<(), ProtocolError> {
        request.validate()?;
        self.validate()?;
        let start = request.offset.unwrap_or(self.first).max(self.first);
        if start > self.end {
            return Err(ProtocolError::new(
                ErrorCode::SessionInvalidOffset,
                "log offset exceeds end",
            ));
        }
        if self.next.get().checked_sub(start.get()) != Some(self.data.len() as u64)
            || self.data.len() > request.limit.get() as usize
        {
            return Err(invalid_req(
                "log data does not match requested offset or limit",
            ));
        }
        Ok(())
    }
}

impl Serialize for LogWindow {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        LogWindowWire {
            first: self.first,
            next: self.next,
            end: self.end,
            data: self.data.clone(),
            cursor: self.cursor.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for LogWindow {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: LogWindowWire = crate::json::object(deserializer)?;
        Ok(Self {
            first: wire.first,
            next: wire.next,
            end: wire.end,
            data: wire.data,
            cursor: wire.cursor,
        })
    }
}

/// Kernel → Child stdin NDJSON envelope (§5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Down {
    Request { id: Id, payload: Payload },
    Notify { payload: Payload },
    Stop,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum DownWire {
    Request { id: Id, payload: Payload },
    Notify { payload: Payload },
    Stop {},
}

impl Serialize for Down {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Down::Request { id, payload } => DownWire::Request {
                id: id.clone(),
                payload: payload.clone(),
            },
            Down::Notify { payload } => DownWire::Notify {
                payload: payload.clone(),
            },
            Down::Stop => DownWire::Stop {},
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Down {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: DownWire = crate::json::object(deserializer)?;
        Ok(match wire {
            DownWire::Request { id, payload } => Down::Request { id, payload },
            DownWire::Notify { payload } => Down::Notify { payload },
            DownWire::Stop {} => Down::Stop,
        })
    }
}

/// Child → Kernel stdout NDJSON envelope (§5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Up {
    Response { id: Id, payload: Payload },
    Message { payload: Payload },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
enum UpWire {
    Response { id: Id, payload: Payload },
    Message { payload: Payload },
}

impl Serialize for Up {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Up::Response { id, payload } => UpWire::Response {
                id: id.clone(),
                payload: payload.clone(),
            },
            Up::Message { payload } => UpWire::Message {
                payload: payload.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Up {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: UpWire = crate::json::object(deserializer)?;
        Ok(match wire {
            UpWire::Response { id, payload } => Up::Response { id, payload },
            UpWire::Message { payload } => Up::Message { payload },
        })
    }
}

/// Request for `session.start` (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionStartRequest {
    pub app_cid: Cid,
    pub argv: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionStartRequestWire {
    app_cid: Cid,
    argv: Vec<String>,
}

impl SessionStartRequest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        validate_argv(&self.argv)
    }
}

impl Serialize for SessionStartRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionStartRequestWire {
            app_cid: self.app_cid.clone(),
            argv: self.argv.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionStartRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionStartRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            app_cid: wire.app_cid,
            argv: wire.argv,
        })
    }
}

/// Request for `session.inspect`, `session.stop`, `session.kill` (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionIdRequest {
    pub session_id: Id,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionIdRequestWire {
    session_id: Id,
}

impl Serialize for SessionIdRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionIdRequestWire {
            session_id: self.session_id.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionIdRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionIdRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            session_id: wire.session_id,
        })
    }
}

pub type SessionInspectRequest = SessionIdRequest;
pub type SessionStopRequest = SessionIdRequest;
pub type SessionKillRequest = SessionIdRequest;
pub type SessionListRequest = Empty;

/// Response for `session.list` (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionListResponse {
    pub processes: Vec<Process>,
    pub cursor: Cursor,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SessionListResponseWire {
    processes: Vec<Process>,
    cursor: Cursor,
}

impl Serialize for SessionListResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionListResponseWire {
            processes: self.processes.clone(),
            cursor: self.cursor.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionListResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionListResponseWire = crate::json::object(deserializer)?;
        if wire
            .processes
            .windows(2)
            .any(|p| (&p[0].started_at, &p[0].session_id) >= (&p[1].started_at, &p[1].session_id))
        {
            return Err(serde::de::Error::custom(
                "processes must be ordered by start time then ID",
            ));
        }
        Ok(Self {
            processes: wire.processes,
            cursor: wire.cursor,
        })
    }
}

/// Request for `session.request` (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRequestParams {
    pub session_id: Id,
    pub payload: Payload,
    pub timeout_milliseconds: UInt,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionRequestParamsWire {
    session_id: Id,
    payload: Payload,
    timeout_milliseconds: UInt,
}

impl SessionRequestParams {
    /// Validate payload bound and `timeout_milliseconds` in `1..=120000`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.payload.validate()?;
        let t = self.timeout_milliseconds.get();
        if t == 0 || t > MAX_REQUEST_TIMEOUT_MS {
            return Err(invalid_req("timeoutMilliseconds must be in 1..=120000"));
        }
        Ok(())
    }
}

impl Serialize for SessionRequestParams {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionRequestParamsWire {
            session_id: self.session_id.clone(),
            payload: self.payload.clone(),
            timeout_milliseconds: self.timeout_milliseconds,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionRequestParams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionRequestParamsWire = crate::json::object(deserializer)?;
        Ok(Self {
            session_id: wire.session_id,
            payload: wire.payload,
            timeout_milliseconds: wire.timeout_milliseconds,
        })
    }
}

/// Request for `session.notify` (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionNotifyRequest {
    pub session_id: Id,
    pub payload: Payload,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionNotifyRequestWire {
    session_id: Id,
    payload: Payload,
}

impl SessionNotifyRequest {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        self.payload.validate()
    }
}

impl Serialize for SessionNotifyRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionNotifyRequestWire {
            session_id: self.session_id.clone(),
            payload: self.payload.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionNotifyRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionNotifyRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            session_id: wire.session_id,
            payload: wire.payload,
        })
    }
}

/// Request for `session.readLogs` (§5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionReadLogsRequest {
    pub session_id: Id,
    pub offset: Option<U64>,
    pub limit: UInt,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionReadLogsRequestWire {
    session_id: Id,
    #[serde(default, with = "::serde_with::rust::double_option")]
    offset: Option<Option<U64>>,
    limit: UInt,
}

impl SessionReadLogsRequest {
    /// Validate `limit` in `1..=262144`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let lim = self.limit.get();
        if lim == 0 || lim > MAX_READ_LOGS_LIMIT {
            return Err(invalid_req("session.readLogs limit must be in 1..=262144"));
        }
        Ok(())
    }
}

impl Serialize for SessionReadLogsRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        SessionReadLogsRequestWire {
            session_id: self.session_id.clone(),
            offset: Some(self.offset),
            limit: self.limit,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SessionReadLogsRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: SessionReadLogsRequestWire = crate::json::object(deserializer)?;
        let offset = wire
            .offset
            .ok_or_else(|| serde::de::Error::missing_field("offset"))?;
        Ok(Self {
            session_id: wire.session_id,
            offset,
            limit: wire.limit,
        })
    }
}

/// Validate `argv` against §5.1 limits (<=256 items, no NUL, <=8 KiB UTF-8, <=9 KiB compact JSON).
pub fn validate_argv(argv: &[String]) -> Result<(), ProtocolError> {
    if argv.len() > MAX_ARGV_ITEMS {
        return Err(ProtocolError::new(
            ErrorCode::ProtocolTooLarge,
            "argv exceeds 256 items",
        ));
    }
    let mut total_utf8 = 0usize;
    for arg in argv {
        if arg.contains('\0') {
            return Err(invalid_req("argv item must not contain NUL byte"));
        }
        total_utf8 = total_utf8.saturating_add(arg.len());
        if total_utf8 > MAX_ARGV_UTF8_BYTES {
            return Err(ProtocolError::new(
                ErrorCode::ProtocolTooLarge,
                "argv exceeds 8 KiB UTF-8 bytes",
            ));
        }
    }
    let compact = to_string_canonical(&argv)?;
    if compact.len() > MAX_ARGV_JSON_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::ProtocolTooLarge,
            "argv compact JSON exceeds 9 KiB",
        ));
    }
    Ok(())
}

fn strip_ndjson_frame(frame: &[u8]) -> Result<&[u8], ProtocolError> {
    if frame.len() > MAX_CHILD_FRAME_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::ProtocolTooLarge,
            "child NDJSON frame exceeds 128 KiB",
        ));
    }
    let body = frame
        .strip_suffix(b"\n")
        .ok_or_else(|| invalid_req("child NDJSON frame must end with LF"))?;
    if body.contains(&b'\n') {
        return Err(invalid_req("child NDJSON frame must be a single line"));
    }
    Ok(body)
}

/// Parse a single NDJSON `Down` frame (UTF-8 JSON object + trailing LF, <=128 KiB incl. LF).
pub fn parse_down_frame(frame: &[u8]) -> Result<Down, ProtocolError> {
    let body = strip_ndjson_frame(frame)?;
    let down: Down = from_slice_strict(body)?;
    match &down {
        Down::Request { payload, .. } | Down::Notify { payload } => payload.validate()?,
        Down::Stop => {}
    }
    Ok(down)
}

/// Parse a single NDJSON `Up` frame (UTF-8 JSON object + trailing LF, <=128 KiB incl. LF).
pub fn parse_up_frame(frame: &[u8]) -> Result<Up, ProtocolError> {
    let body = strip_ndjson_frame(frame)?;
    let up: Up = from_slice_strict(body)?;
    match &up {
        Up::Response { payload, .. } | Up::Message { payload } => payload.validate()?,
    }
    Ok(up)
}

/// Encode a `Down` message as a single-line NDJSON frame ending in LF (<=128 KiB).
pub fn encode_down_frame(down: &Down) -> Result<Vec<u8>, ProtocolError> {
    match down {
        Down::Request { payload, .. } | Down::Notify { payload } => payload.validate()?,
        Down::Stop => {}
    }
    let mut out = to_string_canonical(down)?.into_bytes();
    out.push(b'\n');
    if out.len() > MAX_CHILD_FRAME_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::ProtocolTooLarge,
            "encoded Down frame exceeds 128 KiB",
        ));
    }
    Ok(out)
}

/// Encode an `Up` message as a single-line NDJSON frame ending in LF (<=128 KiB).
pub fn encode_up_frame(up: &Up) -> Result<Vec<u8>, ProtocolError> {
    match up {
        Up::Response { payload, .. } | Up::Message { payload } => payload.validate()?,
    }
    let mut out = to_string_canonical(up)?.into_bytes();
    out.push(b'\n');
    if out.len() > MAX_CHILD_FRAME_BYTES {
        return Err(ProtocolError::new(
            ErrorCode::ProtocolTooLarge,
            "encoded Up frame exceeds 128 KiB",
        ));
    }
    Ok(out)
}
