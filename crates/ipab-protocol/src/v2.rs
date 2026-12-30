//! ABI 2.0.0 wire types and validation.

use crate::*;
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::{json, Map, Value};

pub const ABI_VERSION: &str = "2.0.0";
pub const MAX_ROOTS: usize = 1024;
pub const MAX_ROOT_WAITERS: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootError {
    pub status: u16,
    pub code: &'static str,
}

pub const ROOT_NOT_FOUND: RootError = error(404, "root.notFound");
pub const ROOT_IMMUTABLE: RootError = error(409, "root.immutable");
pub const ROOT_LIMIT: RootError = error(429, "root.limit");
pub const ROOT_BUSY: RootError = error(429, "root.busy");
pub const GC_DISABLED: RootError = error(403, "gc.disabled");
pub const GC_BUSY: RootError = error(409, "gc.busy");
const NEW_ERRORS: [RootError; 6] = [
    ROOT_NOT_FOUND,
    ROOT_IMMUTABLE,
    ROOT_LIMIT,
    ROOT_BUSY,
    GC_DISABLED,
    GC_BUSY,
];

const fn error(status: u16, code: &'static str) -> RootError {
    RootError { status, code }
}

const INVALID: RootError = error(400, "protocol.invalidRequest");
const TOO_LARGE: RootError = error(413, "protocol.tooLarge");

#[derive(Debug, PartialEq, Eq)]
pub struct Route {
    pub operation: &'static str,
    pub allow: &'static str,
}

#[derive(Debug, PartialEq, Eq)]
pub struct RouteRejection {
    pub error: RootError,
    pub allow: Option<&'static str>,
}

const CONTROLS: &[&str] = &[
    "kernel.ping",
    "kernel.inspect",
    "root.create",
    "root.inspect",
    "root.list",
    "root.renew",
    "root.delete",
    "content.inspect",
    "content.list",
    "content.commit",
    "content.probe",
    "gc.run",
    "session.start",
    "session.inspect",
    "session.list",
    "session.stop",
    "session.kill",
    "session.request",
    "session.notify",
    "session.readLogs",
    "trust.inspect",
    "trust.install",
    "trust.evaluate",
    "trust.apply",
    "trust.list",
];

pub fn route(method: &str, target: &str) -> Result<Route, RouteRejection> {
    let path = target.split_once('?').map_or(target, |(path, _)| path);
    let (operation, allow) = match path {
        "/v2/events" => ("events", "GET"),
        "/v2/content/file" => (
            if method == "POST" {
                "content.uploadFile"
            } else {
                "content.file"
            },
            "GET, POST",
        ),
        "/v2/content/car" => (
            if method == "POST" {
                "content.uploadCar"
            } else {
                "content.car"
            },
            "GET, POST",
        ),
        _ => {
            let operation = path
                .strip_prefix("/v2/")
                .and_then(|path| path.split_once('/'))
                .and_then(|(domain, action)| {
                    CONTROLS
                        .iter()
                        .copied()
                        .find(|name| name.split_once('.') == Some((domain, action)))
                })
                .ok_or(RouteRejection {
                    error: error(404, "protocol.unknownRoute"),
                    allow: None,
                })?;
            (operation, "POST")
        }
    };
    if !allow.split(", ").any(|allowed| allowed == method) {
        return Err(RouteRejection {
            error: error(405, "protocol.wrongMethod"),
            allow: Some(allow),
        });
    }
    Ok(Route { operation, allow })
}

fn object(value: &Value, fields: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|o| o.len() == fields.len() && fields.iter().all(|k| o.contains_key(*k)))
}

fn typed<T: DeserializeOwned>(value: &Value) -> bool {
    T::deserialize(value).is_ok()
}

pub fn root_id(value: &str) -> bool {
    value == "main" || Id::parse(value).is_ok()
}

fn valid_root_id(value: &Value) -> bool {
    value.as_str().is_some_and(root_id)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum Target {
    Root {
        #[serde(rename = "rootId", deserialize_with = "deserialize_root_id")]
        root_id: String,
        path: Path,
    },
    Cid {
        #[serde(deserialize_with = "deserialize_content_cid")]
        cid: Cid,
        path: Path,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct KernelInfo {
    pub abi_version: SemVer,
    pub implementation: ImplementationInfo,
    pub device_id: Id,
    pub cursor: Cursor,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RootSnapshot {
    pub root_id: String,
    pub head_cid: Cid,
    pub expires_at: Option<Time>,
    pub cursor: Cursor,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContentCommitRequest {
    pub root_id: String,
    pub expected_head: Option<Cid>,
    pub changes: Vec<Change>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContentCommitResponse {
    pub root_id: String,
    pub previous_head: Cid,
    pub head_cid: Cid,
    pub cursor: Cursor,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeadChangedEvent {
    pub root_id: String,
    pub previous_head: Cid,
    pub head_cid: Cid,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentInspectRequest {
    pub target: Target,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentListRequest {
    pub target: Target,
    pub after: Option<String>,
    pub limit: UInt,
}

fn deserialize_root_id<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if root_id(&value) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("invalid rootId"))
    }
}

fn deserialize_content_cid<'de, D: Deserializer<'de>>(d: D) -> Result<Cid, D::Error> {
    let value = Cid::deserialize(d)?;
    if matches!(value.codec(), 0x55 | 0x70) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("expected a content CID"))
    }
}

fn cid(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|s| Cid::parse(s).ok())
        .is_some_and(|cid| matches!(cid.codec(), 0x55 | 0x70))
}

fn cursor(value: &Value) -> bool {
    value
        .as_str()
        .and_then(|s| s.split_once(':'))
        .is_some_and(|(boot, seq)| Id::parse(boot).is_ok() && U64::parse(seq).is_ok())
}

fn ttl(value: &Value) -> bool {
    uint(value, 1000, 900000)
}

fn uint(value: &Value, min: u64, max: u64) -> bool {
    value
        .as_f64()
        .is_some_and(|n| n.fract() == 0.0 && n >= min as f64 && n <= max as f64)
}

fn nullable(value: &Value, check: fn(&Value) -> bool) -> bool {
    value.is_null() || check(value)
}

fn root(value: &Value, snapshot: bool) -> bool {
    let fields = if snapshot {
        &["rootId", "headCid", "expiresAt", "cursor"][..]
    } else {
        &["rootId", "headCid", "expiresAt"][..]
    };
    object(value, fields)
        && valid_root_id(&value["rootId"])
        && cid(&value["headCid"])
        && nullable(&value["expiresAt"], typed::<Time>)
        && (value["rootId"] != "main" || value["expiresAt"].is_null())
        && (!snapshot || cursor(&value["cursor"]))
}

fn head_change(value: &Value, response: bool) -> bool {
    let fields = if response {
        &["rootId", "previousHead", "headCid", "cursor"][..]
    } else {
        &["rootId", "previousHead", "headCid"][..]
    };
    object(value, fields)
        && valid_root_id(&value["rootId"])
        && cid(&value["previousHead"])
        && cid(&value["headCid"])
        && if response {
            cursor(&value["cursor"])
        } else {
            value["previousHead"] != value["headCid"]
        }
}

pub fn target(value: &Value) -> bool {
    typed::<Target>(value)
}

fn decode_component(raw: &str) -> Option<String> {
    let mut decoded = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(b) = bytes.next() {
        decoded.push(match b {
            b'%' => {
                ((bytes.next()? as char).to_digit(16)? * 16
                    + (bytes.next()? as char).to_digit(16)?) as u8
            }
            // RFC 3986 query: pchar plus '/' and '?'.
            b if b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(&b) => b,
            _ => return None,
        });
    }
    String::from_utf8(decoded).ok()
}

fn query(raw: &str) -> Option<Value> {
    let mut out = Map::new();
    for pair in raw.split('&') {
        let (key, value) = pair.split_once('=')?;
        let key = decode_component(key)?;
        let value = decode_component(value)?;
        if value.is_empty() || out.insert(key, Value::String(value)).is_some() {
            return None;
        }
    }
    Some(Value::Object(out))
}

fn topic(value: &str) -> bool {
    EventName::parse(value).is_ok()
        || matches!(value, "content.*" | "session.*" | "trust.*" | "events.*")
}

fn filter_list(raw: &Value, check: fn(&str) -> bool) -> Option<Value> {
    let raw = raw.as_str()?;
    if raw == "*" {
        return Some(json!("*"));
    }
    let items: Vec<_> = raw.split(',').collect();
    (items.len() <= 128 && items.iter().all(|item| check(item))).then(|| json!(items))
}

fn subscription(raw: &Value) -> Option<Value> {
    if !object(raw, &["topics", "sessions", "roots"]) {
        return None;
    }
    Some(json!({
        "topics": filter_list(&raw["topics"], topic)?,
        "sessions": filter_list(&raw["sessions"], |s| Id::parse(s).is_ok())?,
        "roots": filter_list(&raw["roots"], root_id)?,
    }))
}

fn read_json(bytes: &[u8], limit: usize) -> Result<Value, RootError> {
    if bytes.len() > limit {
        return Err(TOO_LARGE);
    }
    from_slice_strict(bytes).map_err(|_| INVALID)
}

#[derive(Debug, PartialEq)]
pub struct Request {
    pub operation: &'static str,
    pub params: Value,
}

pub fn request(
    method: &str,
    raw_target: &str,
    body: Option<&[u8]>,
) -> Result<Request, RouteRejection> {
    let operation = route(method, raw_target)?.operation;
    let params = request_params(operation, raw_target, body)
        .map_err(|error| RouteRejection { error, allow: None })?;
    Ok(Request { operation, params })
}

fn request_params(
    operation: &str,
    raw_target: &str,
    body: Option<&[u8]>,
) -> Result<Value, RootError> {
    if raw_target.contains('#') {
        return Err(INVALID);
    }
    let raw_query = raw_target.split_once('?').map(|(_, query)| query);
    if matches!(operation, "content.file" | "content.car" | "events") && body.is_none() {
        let params = query(raw_query.ok_or(INVALID)?).ok_or(INVALID)?;
        return if operation == "events" {
            subscription(&params).ok_or(INVALID)
        } else if target(&params) {
            Ok(params)
        } else {
            Err(INVALID)
        };
    }
    if raw_query.is_some() {
        return Err(INVALID);
    }
    if matches!(operation, "content.uploadFile" | "content.uploadCar") && body.is_none() {
        return Ok(json!({}));
    }
    let v = read_json(body.ok_or(INVALID)?, MAX_CONTROL_REQUEST_BYTES)?;
    let valid = match operation {
        "kernel.ping" | "kernel.inspect" | "root.list" | "gc.run" | "session.list"
        | "trust.inspect" => object(&v, &[]),
        "root.create" => {
            object(&v, &["initialCid", "ttlMs"])
                && nullable(&v["initialCid"], cid)
                && nullable(&v["ttlMs"], ttl)
        }
        "root.inspect" | "root.delete" => object(&v, &["rootId"]) && valid_root_id(&v["rootId"]),
        "root.renew" => {
            object(&v, &["rootId", "ttlMs"]) && valid_root_id(&v["rootId"]) && ttl(&v["ttlMs"])
        }
        "content.inspect" => object(&v, &["target"]) && target(&v["target"]),
        "content.list" => {
            object(&v, &["target", "after", "limit"])
                && target(&v["target"])
                && nullable(&v["after"], |v| {
                    v.as_str().is_some_and(|s| validate_path_segment(s).is_ok())
                })
                && uint(&v["limit"], 1, 1024)
        }
        "content.commit" => {
            if !object(&v, &["rootId", "expectedHead", "changes"])
                || !valid_root_id(&v["rootId"])
                || !nullable(&v["expectedHead"], cid)
            {
                return Err(INVALID);
            }
            let changes = v["changes"].as_array().ok_or(INVALID)?;
            let changes = changes
                .iter()
                .map(|change| {
                    if (change["kind"] == "bind" && !cid(&change["cid"]))
                        || (change["expect"]["kind"] == "equal" && !cid(&change["expect"]["cid"]))
                    {
                        return Err(INVALID);
                    }
                    Change::deserialize(change).map_err(|_| INVALID)
                })
                .collect::<Result<Vec<_>, _>>()?;
            let commit = crate::ContentCommitRequest {
                expected_head: None,
                changes,
            };
            commit.validate().map_err(|err| {
                if err.http_status() == 413 {
                    TOO_LARGE
                } else {
                    INVALID
                }
            })?;
            true
        }
        "content.probe" => {
            let cids = v["cids"].as_array().ok_or(INVALID)?;
            if cids.len() > 4096 {
                return Err(TOO_LARGE);
            }
            object(&v, &["cids"]) && !cids.is_empty() && cids.iter().all(cid)
        }
        "session.start" => SessionStartRequest::deserialize(&v)
            .is_ok_and(|request| cid(&v["appCid"]) && request.validate().is_ok()),
        "session.inspect" | "session.stop" | "session.kill" => typed::<SessionIdRequest>(&v),
        "session.request" => {
            SessionRequestParams::deserialize(&v).is_ok_and(|request| request.validate().is_ok())
        }
        "session.notify" => {
            SessionNotifyRequest::deserialize(&v).is_ok_and(|request| request.validate().is_ok())
        }
        "session.readLogs" => {
            SessionReadLogsRequest::deserialize(&v).is_ok_and(|request| request.validate().is_ok())
        }
        "trust.install" => typed::<TrustInstallRequest>(&v),
        "trust.evaluate" => cid(&v["appCid"]) && typed::<TrustEvaluateRequest>(&v),
        "trust.apply" => typed::<TrustApplyRequest>(&v),
        "trust.list" => TrustListRequest::deserialize(&v)
            .is_ok_and(|request| cid(&v["appCid"]) && request.validate().is_ok()),
        _ => false,
    };
    valid.then_some(v).ok_or(INVALID)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidEnvelope;

pub fn success(operation: &str, body: &[u8]) -> Result<Value, InvalidEnvelope> {
    let v = read_json(body, MAX_JSON_SUCCESS_BYTES).map_err(|_| InvalidEnvelope)?;
    let valid = match operation {
        "kernel.ping" | "root.delete" | "session.notify" => object(&v, &[]),
        "kernel.inspect" => {
            object(&v, &["abiVersion", "implementation", "deviceId", "cursor"])
                && v["abiVersion"] == ABI_VERSION
                && typed::<Id>(&v["deviceId"])
                && cursor(&v["cursor"])
                && object(&v["implementation"], &["name", "version"])
                && v["implementation"]["name"].is_string()
                && typed::<SemVer>(&v["implementation"]["version"])
        }
        "root.inspect" => root(&v, true),
        "root.create" => root(&v, true) && v["rootId"] != "main",
        "root.renew" => root(&v, true) && v["rootId"] != "main" && !v["expiresAt"].is_null(),
        "root.list" => {
            object(&v, &["roots", "cursor"])
                && cursor(&v["cursor"])
                && v["roots"].as_array().is_some_and(|roots| {
                    !roots.is_empty()
                        && roots.len() <= MAX_ROOTS
                        && roots.iter().all(|r| root(r, false))
                        && roots.iter().any(|r| r["rootId"] == "main")
                        && roots
                            .windows(2)
                            .all(|p| p[0]["rootId"].as_str() < p[1]["rootId"].as_str())
                })
        }
        "content.commit" => head_change(&v, true),
        "gc.run" => {
            let fields = [
                "generation",
                "markedBlocks",
                "sweptBlocks",
                "reclaimedBytes",
                "skippedNewBlocks",
            ];
            object(&v, &fields) && fields.iter().all(|key| typed::<U64>(&v[*key]))
        }
        "content.inspect" => typed::<Inspection>(&v),
        "content.list" => typed::<Page>(&v),
        "content.probe" => typed::<Availability>(&v),
        "content.uploadFile" | "content.uploadCar" => typed::<Receipt>(&v),
        "session.start" | "session.inspect" | "session.stop" | "session.kill" => {
            typed::<Snapshot>(&v)
        }
        "session.list" => typed::<SessionListResponse>(&v),
        "session.request" => {
            Payload::deserialize(&v).is_ok_and(|payload| payload.validate().is_ok())
        }
        "session.readLogs" => typed::<LogWindow>(&v),
        "trust.inspect" | "trust.install" => typed::<Authority>(&v),
        "trust.evaluate" => typed::<Verdict>(&v),
        "trust.apply" => typed::<TrustApplyResponse>(&v),
        "trust.list" => typed::<Evidence>(&v),
        _ => false,
    };
    valid.then_some(v).ok_or(InvalidEnvelope)
}

pub fn failure(status: u16, body: &[u8]) -> Result<Value, InvalidEnvelope> {
    let v = read_json(body, MAX_ERROR_RESPONSE_BYTES).map_err(|_| InvalidEnvelope)?;
    let e = &v["error"];
    if !object(&v, &["error"])
        || !object(e, &["code", "message", "detail"])
        || !e["message"].is_string()
    {
        return Err(InvalidEnvelope);
    }
    let code = e["code"].as_str().ok_or(InvalidEnvelope)?;
    let valid = if let Some(new) = NEW_ERRORS.iter().find(|e| e.code == code) {
        status == new.status && e["detail"].is_null()
    } else {
        ErrorCode::parse(code).is_ok_and(|code| code.http_status() == status)
            && Failure::deserialize(&v).is_ok_and(|failure| failure.validate().is_ok())
    };
    valid.then_some(v).ok_or(InvalidEnvelope)
}

pub fn event(name: &str, body: &[u8]) -> Result<Value, InvalidEnvelope> {
    let v = read_json(body, MAX_JSON_SUCCESS_BYTES).map_err(|_| InvalidEnvelope)?;
    let valid = if name == "content.headChanged" {
        head_change(&v, false)
    } else {
        EventName::parse(name).is_ok_and(|event| SseFrame::parse_data(event, body).is_ok())
    };
    valid.then_some(v).ok_or(InvalidEnvelope)
}

pub fn delivers(params: &Value, name: &str, data: &Value) -> bool {
    fn matches(filter: &Value, value: &Value) -> bool {
        filter == "*" || filter.as_array().is_some_and(|items| items.contains(value))
    }
    if name == "events.checkpoint" {
        return true;
    }
    let Some((domain, _)) = name.split_once('.') else {
        return false;
    };
    (matches(&params["topics"], &json!(name))
        || matches(&params["topics"], &json!(format!("{domain}.*"))))
        && (domain != "session" || matches(&params["sessions"], &data["sessionId"]))
        && (name != "content.headChanged" || matches(&params["roots"], &data["rootId"]))
}
