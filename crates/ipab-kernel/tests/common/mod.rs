#![allow(dead_code)]

use std::path::PathBuf;
use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signer, SigningKey};
use ipab_kernel::ipc::Endpoint;
use ipab_protocol::v2::{
    ContentCommitRequest, ContentCommitResponse, ContentInspectRequest, Target,
};
use ipab_protocol::{
    from_slice_strict, to_string_canonical, Bytes, Change, Cid, Condition, Failure, Id, Inspection,
    KeyId, Path as IpabPath, PublicJwk, Receipt, Signed,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;

/// Raw HTTP/1.1 response parsed from a real local IPC stream.
#[derive(Debug, Clone)]
pub struct RawHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawHttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let target = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| k.to_ascii_lowercase() == target)
            .map(|(_, v)| v.as_str())
    }

    pub fn json<T: DeserializeOwned>(&self) -> T {
        from_slice_strict(&self.body).unwrap_or_else(|e| {
            panic!(
                "failed to decode strict JSON (status {}): {:?}\nbody: {}",
                self.status,
                e,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    pub fn failure(&self) -> Failure {
        self.json()
    }
}

#[cfg(unix)]
fn is_early_peer_close(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
    )
}

/// Send raw HTTP/1.1 bytes over a real Unix Domain Socket and read the full response.
///
/// Tolerates peer-close write errors (including macOS `ENOTCONN` / 57) when the
/// server rejected a large request early (e.g. 413/431) and closed the socket
/// after queuing the HTTP error response.
#[cfg(unix)]
pub async fn send_raw_http(endpoint: &Endpoint, raw_request: &[u8]) -> RawHttpResponse {
    let mut stream = UnixStream::connect(endpoint.path())
        .await
        .expect("connect to kernel UDS");
    let write_err = match stream.write_all(raw_request).await {
        Ok(()) => stream.flush().await.err(),
        Err(err) => Some(err),
    };
    if let Some(err) = write_err {
        if !is_early_peer_close(&err) {
            panic!("write raw HTTP request: {err:?}");
        }
        return try_read_http_response(&mut stream)
            .await
            .unwrap_or_else(|read_err| {
                panic!(
                    "write raw HTTP request failed with early peer close ({err:?}) and no HTTP response was readable ({read_err})"
                )
            });
    }

    read_http_response(&mut stream).await
}

/// Send raw HTTP/1.1 bytes and allow either a parsed error response or connection close.
#[cfg(unix)]
pub async fn try_send_raw_http(endpoint: &Endpoint, raw_request: &[u8]) -> Option<RawHttpResponse> {
    let mut stream = UnixStream::connect(endpoint.path())
        .await
        .expect("connect to kernel UDS");
    let _ = stream.write_all(raw_request).await;
    let _ = stream.flush().await;

    let mut reader = BufReader::new(&mut stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut status_line))
        .await
        .ok()?
        .ok()?;
    if n == 0 {
        return None;
    }
    let status: u16 = status_line.split_whitespace().nth(1)?.parse().ok()?;
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let m = reader.read_line(&mut line).await.ok()?;
        if m == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let content_length: usize = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        let _ = reader.read_exact(&mut body).await;
    }
    Some(RawHttpResponse {
        status,
        headers,
        body,
    })
}

#[cfg(unix)]
pub async fn try_read_http_response(stream: &mut UnixStream) -> Result<RawHttpResponse, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(15), reader.read_line(&mut status_line))
        .await
        .map_err(|_| "timed out reading HTTP status line".to_string())?
        .map_err(|e| format!("read HTTP status line: {e}"))?;
    if n == 0 {
        return Err("server closed connection without HTTP status line".to_string());
    }

    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("missing HTTP status code in {status_line:?}"))?
        .parse()
        .map_err(|e| format!("invalid HTTP status code: {e}"))?;

    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .await
            .map_err(|e| format!("read HTTP header line: {e}"))?;
        if line == "\r\n" || line == "\n" || line.is_empty() {
            break;
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = trimmed.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let is_chunked = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
    });
    let content_length: Option<usize> = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, v)| v.parse().ok());

    let mut body = Vec::new();
    if is_chunked {
        loop {
            let mut size_line = String::new();
            reader
                .read_line(&mut size_line)
                .await
                .map_err(|e| format!("read chunk size: {e}"))?;
            let size_hex = size_line.trim().split(';').next().unwrap_or("");
            let chunk_len = usize::from_str_radix(size_hex, 16)
                .map_err(|e| format!("invalid hex chunk size {size_hex:?}: {e}"))?;
            if chunk_len == 0 {
                let mut trailing = String::new();
                let _ = reader.read_line(&mut trailing).await;
                break;
            }
            let mut buf = vec![0u8; chunk_len];
            reader
                .read_exact(&mut buf)
                .await
                .map_err(|e| format!("read chunk bytes: {e}"))?;
            body.extend_from_slice(&buf);
            let mut crlf = [0u8; 2];
            reader
                .read_exact(&mut crlf)
                .await
                .map_err(|e| format!("read chunk CRLF: {e}"))?;
        }
    } else if let Some(len) = content_length {
        body.resize(len, 0);
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| format!("read exact body: {e}"))?;
    } else if !(100..200).contains(&status) {
        reader
            .read_to_end(&mut body)
            .await
            .map_err(|e| format!("read body to EOF: {e}"))?;
    }

    Ok(RawHttpResponse {
        status,
        headers,
        body,
    })
}

#[cfg(unix)]
pub async fn read_http_response(stream: &mut UnixStream) -> RawHttpResponse {
    try_read_http_response(stream)
        .await
        .expect("read valid HTTP/1.1 response")
}

/// POST a raw body with an explicit `Content-Type` to `path`.
#[cfg(unix)]
pub async fn post_raw(
    endpoint: &Endpoint,
    path: &str,
    content_type: &str,
    body: &[u8],
) -> RawHttpResponse {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    req.extend_from_slice(body);
    send_raw_http(endpoint, &req).await
}

/// POST a typed ABI control request and decode the 200 JSON response strictly.
#[cfg(unix)]
pub async fn post_control<Req: Serialize, Resp: DeserializeOwned>(
    endpoint: &Endpoint,
    path: &str,
    req: &Req,
) -> Resp {
    let body = to_string_canonical(req).expect("serialize request");
    let resp = post_raw(endpoint, path, "application/json", body.as_bytes()).await;
    assert_eq!(
        resp.status,
        200,
        "expected 200 for POST {path}, got {}: {}",
        resp.status,
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(resp.header("cache-control"), Some("no-store"));
    resp.json()
}

/// GET `path_and_query` with optional extra headers.
#[cfg(unix)]
pub async fn get_raw(
    endpoint: &Endpoint,
    path_and_query: &str,
    extra_headers: &[(&str, &str)],
) -> RawHttpResponse {
    let mut req = format!("GET {path_and_query} HTTP/1.1\r\nHost: localhost\r\n");
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("Connection: close\r\n\r\n");
    send_raw_http(endpoint, req.as_bytes()).await
}

/// Parsed Server-Sent Event frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub id: Option<String>,
    pub event: String,
    pub data: String,
}

/// Live SSE client reading chunked `text/event-stream` frames over a real UDS.
#[cfg(unix)]
pub struct SseClient {
    reader: BufReader<UnixStream>,
    chunked: bool,
    pending_buf: String,
}

#[cfg(unix)]
impl SseClient {
    /// Connect to `GET /v2/events?...`. Returns `Err(RawHttpResponse)` if server rejects before SSE.
    pub async fn connect(
        endpoint: &Endpoint,
        query: &str,
        last_event_id: Option<&str>,
    ) -> Result<Self, RawHttpResponse> {
        let mut stream = UnixStream::connect(endpoint.path())
            .await
            .expect("connect to kernel UDS for SSE");
        let mut req = format!("GET /v2/events?{query} HTTP/1.1\r\nHost: localhost\r\n");
        if let Some(id) = last_event_id {
            req.push_str(&format!("Last-Event-ID: {id}\r\n"));
        }
        req.push_str("\r\n");
        stream
            .write_all(req.as_bytes())
            .await
            .expect("write SSE GET");
        stream.flush().await.expect("flush SSE GET");

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader
            .read_line(&mut status_line)
            .await
            .expect("read SSE status line");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .expect("SSE status code")
            .parse()
            .expect("numeric SSE status code");

        let mut headers = Vec::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).await.expect("read SSE header");
            if line == "\r\n" || line == "\n" || line.is_empty() {
                break;
            }
            let trimmed = line.trim_end_matches(['\r', '\n']);
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        if status != 200 {
            let content_length: usize = headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.parse().ok())
                .unwrap_or(0);
            let mut body = vec![0u8; content_length];
            if content_length > 0 {
                reader.read_exact(&mut body).await.expect("read error body");
            }
            return Err(RawHttpResponse {
                status,
                headers,
                body,
            });
        }

        let chunked = headers.iter().any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
        });

        Ok(Self {
            reader,
            chunked,
            pending_buf: String::new(),
        })
    }

    /// Read the next SSE event frame within `timeout`, returning `None` on clean/forced EOF.
    pub async fn next_event(&mut self, timeout: Duration) -> Option<SseEvent> {
        tokio::time::timeout(timeout, self.read_event_inner())
            .await
            .expect("timed out waiting for SSE event")
    }

    async fn read_event_inner(&mut self) -> Option<SseEvent> {
        loop {
            if let Some(pos) = self.pending_buf.find("\n\n") {
                let raw_frame = self.pending_buf[..pos].to_string();
                self.pending_buf.drain(..pos + 2);
                if let Some(ev) = parse_sse_frame(&raw_frame) {
                    return Some(ev);
                }
            }
            if self.chunked {
                let mut size_line = String::new();
                let n = self.reader.read_line(&mut size_line).await.ok()?;
                if n == 0 {
                    return None;
                }
                let hex = size_line.trim().split(';').next().unwrap_or("");
                let len = usize::from_str_radix(hex, 16).ok()?;
                if len == 0 {
                    return None;
                }
                let mut buf = vec![0u8; len];
                self.reader.read_exact(&mut buf).await.ok()?;
                let mut crlf = [0u8; 2];
                self.reader.read_exact(&mut crlf).await.ok()?;
                self.pending_buf
                    .push_str(&String::from_utf8_lossy(&buf).replace("\r\n", "\n"));
            } else {
                let mut line = String::new();
                let n = self.reader.read_line(&mut line).await.ok()?;
                if n == 0 {
                    return None;
                }
                self.pending_buf.push_str(&line.replace("\r\n", "\n"));
            }
        }
    }
}

fn parse_sse_frame(raw: &str) -> Option<SseEvent> {
    let mut id = None;
    let mut event = None;
    let mut data = None;
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("id: ") {
            id = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("event: ") {
            event = Some(v.to_string());
        } else if let Some(v) = line.strip_prefix("data: ") {
            data = Some(v.to_string());
        }
    }
    Some(SseEvent {
        id,
        event: event?,
        data: data?,
    })
}

/// Deterministic Ed25519 keypair + JWS signing helpers for real two-tier trust tests.
pub struct TestTrustKeys {
    pub root_sk: SigningKey,
    pub root_jwk: PublicJwk,
    pub root_kid: KeyId,
    pub device_sk: SigningKey,
    pub device_jwk: PublicJwk,
    pub device_kid: KeyId,
}

impl TestTrustKeys {
    pub fn generate(seed_offset: u8) -> Self {
        let root_sk = SigningKey::from_bytes(&[0x11u8.wrapping_add(seed_offset); 32]);
        let device_sk = SigningKey::from_bytes(&[0x22u8.wrapping_add(seed_offset); 32]);
        let root_jwk = signing_key_to_jwk(&root_sk);
        let device_jwk = signing_key_to_jwk(&device_sk);
        let root_kid = ipab_trust::jwk_thumbprint(&root_jwk).expect("root thumbprint");
        let device_kid = ipab_trust::jwk_thumbprint(&device_jwk).expect("device thumbprint");
        Self {
            root_sk,
            root_jwk,
            root_kid,
            device_sk,
            device_jwk,
            device_kid,
        }
    }

    pub fn sign_roster(
        &self,
        generation: u64,
        epoch: u64,
        members: &[(&Id, &PublicJwk)],
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.root_kid.as_str(),
            "typ": "ipab-roster-v1+jws"
        });
        let mut sorted: Vec<_> = members.to_vec();
        sorted.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        let members_json: Vec<_> = sorted
            .into_iter()
            .map(|(did, jwk)| {
                serde_json::json!({
                    "deviceId": did.as_str(),
                    "key": {
                        "kty": jwk.kty,
                        "crv": jwk.crv,
                        "x": jwk.x.to_base64url(),
                    }
                })
            })
            .collect();
        let payload = serde_json::json!({
            "root": self.root_kid.as_str(),
            "generation": generation.to_string(),
            "epoch": epoch.to_string(),
            "members": members_json,
        });
        sign_compact_jws(&self.root_sk, &header, &payload)
    }

    pub fn sign_approve(
        &self,
        epoch: u64,
        app_cid: &Cid,
        device_id: Option<&Id>,
        counter: u64,
        barrier: &str,
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.device_kid.as_str(),
            "typ": "ipab-decision-v1+jws"
        });
        let payload = serde_json::json!({
            "root": self.root_kid.as_str(),
            "epoch": epoch.to_string(),
            "appCid": app_cid.as_str(),
            "deviceId": device_id.map(|d| d.as_str()),
            "action": "approve",
            "counter": counter.to_string(),
            "barrier": barrier,
        });
        sign_compact_jws(&self.device_sk, &header, &payload)
    }

    pub fn sign_revoke(
        &self,
        epoch: u64,
        app_cid: &Cid,
        device_id: Option<&Id>,
        counter: u64,
    ) -> Signed {
        let header = serde_json::json!({
            "alg": "EdDSA",
            "kid": self.device_kid.as_str(),
            "typ": "ipab-decision-v1+jws"
        });
        let payload = serde_json::json!({
            "root": self.root_kid.as_str(),
            "epoch": epoch.to_string(),
            "appCid": app_cid.as_str(),
            "deviceId": device_id.map(|d| d.as_str()),
            "action": "revoke",
            "counter": counter.to_string(),
        });
        sign_compact_jws(&self.device_sk, &header, &payload)
    }
}

fn signing_key_to_jwk(sk: &SigningKey) -> PublicJwk {
    let vk = sk.verifying_key();
    PublicJwk {
        kty: "OKP".to_string(),
        crv: "Ed25519".to_string(),
        x: Bytes::new(vk.to_bytes().to_vec()),
    }
}

fn sign_compact_jws(
    sk: &SigningKey,
    header: &serde_json::Value,
    payload: &serde_json::Value,
) -> Signed {
    let h_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let p_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = sk.sign(signing_input.as_bytes());
    let s_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Signed::parse(&format!("{signing_input}.{s_b64}")).expect("valid compact JWS")
}

/// Locate the `node` binary on PATH for real `.mjs` Bundle execution tests.
pub fn find_node_binary() -> PathBuf {
    let output = std::process::Command::new("which")
        .arg("node")
        .output()
        .expect("invoke `which node`");
    assert!(
        output.status.success(),
        "`node` binary must be available on PATH for Phase 5 integration tests"
    );
    let path_str = String::from_utf8(output.stdout).expect("UTF-8 node path");
    PathBuf::from(path_str.trim())
}

/// Upload a valid executable Node `.mjs` Bundle (`/.bundle.yaml`, `type.yaml`, `index.mjs`),
/// commit it at `mount_path` (e.g. `"/apps/echo"`), and return the Bundle's immutable `Cid`.
#[cfg(unix)]
pub async fn upload_and_commit_node_bundle(
    endpoint: &Endpoint,
    mount_path: &str,
    script_source: &str,
) -> Cid {
    let manifest_yaml = b"version: 0\ntitle: Echo Test App\ndescription: Phase 5 E2E Bundle\nentry: index.mjs\ntype: type.yaml\n";
    let type_yaml = b"version: 0\ncontentType: application/json\n";

    let manifest_receipt: Receipt = post_raw(
        endpoint,
        "/v2/content/file",
        "application/octet-stream",
        manifest_yaml,
    )
    .await
    .json();
    let type_receipt: Receipt = post_raw(
        endpoint,
        "/v2/content/file",
        "application/octet-stream",
        type_yaml,
    )
    .await
    .json();
    let script_receipt: Receipt = post_raw(
        endpoint,
        "/v2/content/file",
        "application/octet-stream",
        script_source.as_bytes(),
    )
    .await
    .json();

    let commit_req = ContentCommitRequest {
        root_id: "main".into(),
        expected_head: None,
        changes: vec![
            Change::Bind {
                path: IpabPath::parse(&format!("{mount_path}/.bundle.yaml")).unwrap(),
                cid: manifest_receipt.cid,
                expect: Condition::Any,
            },
            Change::Bind {
                path: IpabPath::parse(&format!("{mount_path}/type.yaml")).unwrap(),
                cid: type_receipt.cid,
                expect: Condition::Any,
            },
            Change::Bind {
                path: IpabPath::parse(&format!("{mount_path}/index.mjs")).unwrap(),
                cid: script_receipt.cid,
                expect: Condition::Any,
            },
        ],
    };

    let _commit_resp: ContentCommitResponse =
        post_control(endpoint, "/v2/content/commit", &commit_req).await;

    let inspect_resp: Inspection = post_control(
        endpoint,
        "/v2/content/inspect",
        &ContentInspectRequest {
            target: Target::Root {
                root_id: "main".into(),
                path: IpabPath::parse(mount_path).unwrap(),
            },
        },
    )
    .await;

    inspect_resp.cid
}
