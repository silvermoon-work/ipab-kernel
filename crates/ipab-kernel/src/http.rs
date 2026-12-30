//! Strict local HTTP/1.1 subset server, framing/limit enforcement, and route dispatch (ABI §2.2).

use std::convert::Infallible;
use std::future::Future;
use std::io::{self, Read, Write};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{
    ACCEPT_RANGES, ALLOW, CACHE_CONTROL, CONNECTION, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    ETAG, HOST, RANGE, TRANSFER_ENCODING,
};
use http::{HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use ipab_protocol::U64;
use ipab_protocol::{
    parse_range_header, resolve_range, to_string_canonical, v2, Cid, ContentProbeRequest, Empty,
    ErrorCode, Failure, ImplementationInfo, Node, Path as IpabPath, RangeResolution, SemVer,
    SessionInspectRequest, SessionKillRequest, SessionListRequest, SessionNotifyRequest,
    SessionReadLogsRequest, SessionRequestParams, SessionStartRequest, SessionStopRequest,
    TrustApplyRequest, TrustEvaluateRequest, TrustInstallRequest, TrustListRequest,
    CACHE_CONTROL_NO_STORE, HEADER_IPAB_NODE_CID, HEADER_IPAB_ROOT_CID, MAX_CONTROL_REQUEST_BYTES,
    MAX_HEADER_BYTES, MAX_JSON_SUCCESS_BYTES, MEDIA_TYPE_CAR_V1, MEDIA_TYPE_JSON,
    MEDIA_TYPE_OCTET_STREAM, MEDIA_TYPE_SSE,
};
use ipab_store::{RootCommit, RootOpError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::{mpsc, oneshot};

use crate::server::KernelRuntime;

const STREAM_CHUNK_BYTES: usize = 256 * 1024;
const STREAM_CHANNEL_DEPTH: usize = 1;

/// Unified response body supporting both buffered responses and bounded async streams.
enum KernelBody {
    Full(Option<Bytes>),
    Stream {
        rx: mpsc::Receiver<Result<Bytes, io::Error>>,
        _permit: Option<tokio::sync::OwnedSemaphorePermit>,
        aborted: Option<Arc<AtomicBool>>,
    },
}

impl KernelBody {
    fn full(bytes: Vec<u8>) -> Self {
        if bytes.is_empty() {
            Self::Full(None)
        } else {
            Self::Full(Some(Bytes::from(bytes)))
        }
    }

    fn stream(
        rx: mpsc::Receiver<Result<Bytes, io::Error>>,
        permit: Option<tokio::sync::OwnedSemaphorePermit>,
    ) -> Self {
        Self::Stream {
            rx,
            _permit: permit,
            aborted: None,
        }
    }
}

impl Body for KernelBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match &mut *self {
            KernelBody::Full(opt) => match opt.take() {
                Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                None => Poll::Ready(None),
            },
            KernelBody::Stream { rx, aborted, .. } => match rx.poll_recv(cx) {
                Poll::Ready(Some(Ok(b))) => Poll::Ready(Some(Ok(Frame::data(b)))),
                Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
                Poll::Ready(None)
                    if aborted
                        .take()
                        .is_some_and(|flag| flag.load(Ordering::Acquire)) =>
                {
                    Poll::Ready(Some(Err(io::Error::other("SSE write stalled"))))
                }
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
        }
    }
}

/// Replay pre-read raw header bytes before delegating to the underlying IPC stream.
struct PrebufferedStream<S> {
    prefix: Bytes,
    inner: tokio::io::Take<S>,
    reusable: Arc<AtomicBool>,
    flushed: Option<oneshot::Sender<()>>,
    write_timeout: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S: AsyncRead + Unpin> AsyncRead for PrebufferedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if self.inner.limit() == 0 {
            // Do not let Hyper consume the next request before its raw precheck.
            return Poll::Pending;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PrebufferedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(self.inner.get_mut()).poll_write(cx, buf) {
            Poll::Pending => {
                let timeout = self.write_timeout;
                let timer = self
                    .stalled
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                timer
                    .as_mut()
                    .poll(cx)
                    .map(|_| Err(io::ErrorKind::TimedOut.into()))
            }
            ready => {
                self.stalled = None;
                ready
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(self.inner.get_mut()).poll_flush(cx);
        if matches!(result, Poll::Ready(Ok(()))) && self.reusable.load(Ordering::Acquire) {
            if let Some(tx) = self.flushed.take() {
                let _ = tx.send(());
            }
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
    }
}

/// Blocking `std::io::Read` adapter fed by a bounded async `mpsc::Receiver`.
struct ChannelReader {
    rx: mpsc::Receiver<Result<Bytes, io::Error>>,
    current: Bytes,
    finished: bool,
}

impl ChannelReader {
    fn new(rx: mpsc::Receiver<Result<Bytes, io::Error>>) -> Self {
        Self {
            rx,
            current: Bytes::new(),
            finished: false,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() || self.finished {
            return Ok(0);
        }
        while self.current.is_empty() {
            match self.rx.blocking_recv() {
                Some(Ok(chunk)) if chunk.is_empty() => {
                    self.finished = true;
                    return Ok(0);
                }
                Some(Ok(chunk)) => self.current = chunk,
                Some(Err(e)) => return Err(e),
                None => return Err(io::ErrorKind::UnexpectedEof.into()),
            }
        }
        let n = self.current.len().min(buf.len());
        buf[..n].copy_from_slice(&self.current.split_to(n));
        Ok(n)
    }
}

/// Blocking `std::io::Write` adapter sending bounded chunks into an async `mpsc::Sender`.
struct ChannelWriter {
    tx: mpsc::Sender<Result<Bytes, io::Error>>,
    buf: BytesMut,
    #[cfg(feature = "fault-injection")]
    download_hook: Option<crate::DownloadBufferHook>,
}

impl ChannelWriter {
    fn new(tx: mpsc::Sender<Result<Bytes, io::Error>>) -> Self {
        Self {
            tx,
            buf: BytesMut::with_capacity(STREAM_CHUNK_BYTES),
            #[cfg(feature = "fault-injection")]
            download_hook: None,
        }
    }

    fn for_download(tx: mpsc::Sender<Result<Bytes, io::Error>>, _runtime: &KernelRuntime) -> Self {
        let writer = Self::new(tx);
        #[cfg(feature = "fault-injection")]
        let writer = Self {
            download_hook: _runtime.config.download_buffer_hook.clone(),
            ..writer
        };
        writer
    }

    fn flush_chunk(&mut self) -> io::Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let chunk = self.buf.split().freeze();
        #[cfg(feature = "fault-injection")]
        let chunk_len = chunk.len();
        #[cfg(feature = "fault-injection")]
        let observe = |sent| {
            if let Some(hook) = &self.download_hook {
                (hook.0)(chunk_len, self.tx.max_capacity() - self.tx.capacity(), sent);
            }
        };
        #[cfg(feature = "fault-injection")]
        observe(false);
        let result = self
            .tx
            .blocking_send(Ok(chunk))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "downstream client closed"));
        #[cfg(feature = "fault-injection")]
        if result.is_ok() {
            observe(true);
        }
        result
    }
}

impl Write for ChannelWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let mut remaining = data;
        while !remaining.is_empty() {
            let space = STREAM_CHUNK_BYTES.saturating_sub(self.buf.len());
            if space == 0 {
                self.flush_chunk()?;
                continue;
            }
            let take = remaining.len().min(space);
            self.buf.extend_from_slice(&remaining[..take]);
            remaining = &remaining[take..];
            if self.buf.len() >= STREAM_CHUNK_BYTES {
                self.flush_chunk()?;
            }
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_chunk()
    }
}

/// Build an ABI §8 JSON error response with `Cache-Control: no-store` and optional `Allow` header.
pub fn build_error_response(
    status: StatusCode,
    failure: &Failure,
    allow: Option<&str>,
) -> Response<Vec<u8>> {
    error_envelope(status, failure, allow)
}

fn error_envelope(
    status: StatusCode,
    error: &impl Serialize,
    allow: Option<&str>,
) -> Response<Vec<u8>> {
    let encoded = to_string_canonical(error)
        .ok()
        .filter(|s| s.len() <= ipab_protocol::MAX_ERROR_RESPONSE_BYTES);
    let (status, body) = match encoded {
        Some(body) => (status, body.into_bytes()),
        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            br#"{"error":{"code":"kernel.internalError","message":"failed to encode error","detail":null}}"#.to_vec(),
        ),
    };

    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .header(CONTENT_LENGTH, body.len().to_string());

    if let Some(allow_val) = allow {
        builder = builder.header(ALLOW, allow_val);
    }

    builder.body(body).expect("valid error HTTP response")
}

fn root_failure(error: RootOpError) -> Response<KernelBody> {
    match error {
        RootOpError::Store(error) => failure_response(error.into_failure(), None, None, false),
        RootOpError::Root(error) => {
            let message = match error {
                v2::ROOT_NOT_FOUND => "root does not exist or has expired",
                v2::ROOT_IMMUTABLE => "root does not support this lifecycle operation",
                v2::ROOT_LIMIT => "live root limit reached",
                v2::ROOT_BUSY => "root write queue is full",
                _ => error.code,
            };
            let body = json!({"error": {"code": error.code, "message": message, "detail": null}});
            let status = StatusCode::from_u16(error.status).expect("static root error status");
            error_envelope(status, &body, None).map(KernelBody::full)
        }
    }
}

fn invalid_request(message: &'static str) -> Failure {
    Failure::new(ErrorCode::ProtocolInvalidRequest, message, None)
}

fn route_failure(error: &v2::RouteRejection) -> Failure {
    let (code, message) = match error.error.status {
        404 => (ErrorCode::ProtocolUnknownRoute, "unknown HTTP route"),
        405 => (
            ErrorCode::ProtocolWrongMethod,
            "HTTP method is not allowed for this route",
        ),
        413 => (ErrorCode::ProtocolTooLarge, "request exceeds an ABI limit"),
        _ => (
            ErrorCode::ProtocolInvalidRequest,
            "request does not conform to ABI 2.0.0",
        ),
    };
    Failure::new(code, message, None)
}

fn failure_response(
    failure: Failure,
    allow: Option<&str>,
    extra_header: Option<(HeaderName, String)>,
    close_conn: bool,
) -> Response<KernelBody> {
    let status = StatusCode::from_u16(failure.error.code.http_status())
        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let raw = build_error_response(status, &failure, allow);
    let (mut parts, body) = raw.into_parts();
    if let Some((name, val)) = extra_header {
        if let Ok(hv) = HeaderValue::from_str(&val) {
            parts.headers.insert(name, hv);
        }
    }
    if close_conn {
        parts
            .headers
            .insert(CONNECTION, HeaderValue::from_static("close"));
    }
    Response::from_parts(parts, KernelBody::full(body))
}

fn json_ok_response<T: Serialize>(value: &T, close_conn: bool) -> Response<KernelBody> {
    let encoded = match to_string_canonical(value) {
        Ok(s) => s.into_bytes(),
        Err(err) => {
            return failure_response(err.into_failure(), None, None, close_conn);
        }
    };
    if encoded.len() > MAX_JSON_SUCCESS_BYTES {
        return failure_response(
            Failure::new(
                ErrorCode::KernelInternalError,
                "JSON response exceeds 4 MiB ABI limit",
                None,
            ),
            None,
            None,
            close_conn,
        );
    }
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, MEDIA_TYPE_JSON)
        .header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .header(CONTENT_LENGTH, encoded.len().to_string());
    if close_conn {
        builder = builder.header(CONNECTION, "close");
    }
    builder
        .body(KernelBody::full(encoded))
        .expect("valid JSON response")
}

async fn write_raw_error<S: AsyncWrite + Unpin>(
    stream: &mut S,
    failure: &Failure,
    allow: Option<&str>,
) {
    let resp = build_error_response(
        StatusCode::from_u16(failure.error.code.http_status()).expect("static error status"),
        failure,
        allow,
    );
    let status = resp.status();
    let reason = status.canonical_reason().unwrap_or("Error");
    let mut wire = format!(
        "HTTP/1.1 {} {reason}\r\nContent-Type: {MEDIA_TYPE_JSON}\r\nCache-Control: {CACHE_CONTROL_NO_STORE}\r\nContent-Length: {}\r\nConnection: close\r\n",
        status.as_u16(),
        resp.body().len()
    );
    if let Some(a) = allow {
        wire.push_str(&format!("Allow: {a}\r\n"));
    }
    wire.push_str("\r\n");
    let _ = stream.write_all(wire.as_bytes()).await;
    let _ = stream.write_all(resp.body()).await;
    let _ = stream.flush().await;
}

/// Pre-read and strictly validate each HTTP/1.1 request line & headers against ABI §2.2
/// before handing the byte stream to `hyper` (enforcing exact 431/408/400 JSON error envelopes).
enum PrecheckResult {
    Ok(Bytes, u64),
    Closed,
    Error(Failure),
}

async fn precheck_headers<S: AsyncRead + Unpin>(
    stream: &mut S,
    deadline: tokio::time::Instant,
    first: u8,
) -> PrecheckResult {
    let mut buf = Vec::with_capacity(1024);
    buf.push(first);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let read_res = tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await;
        match read_res {
            Ok(Ok(0)) => {
                return PrecheckResult::Error(Failure::new(
                    ErrorCode::ProtocolInvalidRequest,
                    "truncated HTTP request headers",
                    None,
                ));
            }
            Ok(Ok(n)) => {
                let start = buf.len().saturating_sub(3);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = find_header_terminator(&buf[start..]) {
                    break start + pos;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return PrecheckResult::Error(Failure::new(
                        ErrorCode::ProtocolHeadersTooLarge,
                        "HTTP request line and headers exceed 32 KiB limit",
                        None,
                    ));
                }
            }
            Ok(Err(_)) => return PrecheckResult::Closed,
            Err(_) => {
                return PrecheckResult::Error(Failure::new(
                    ErrorCode::ProtocolTimeout,
                    "timed out reading HTTP request headers",
                    None,
                ));
            }
        }
    };

    if header_end > MAX_HEADER_BYTES {
        return PrecheckResult::Error(Failure::new(
            ErrorCode::ProtocolHeadersTooLarge,
            "HTTP request line and headers exceed 32 KiB limit",
            None,
        ));
    }

    let body_len = match validate_raw_header_block(&buf[..header_end]) {
        Ok(len) => len,
        Err(failure) => return PrecheckResult::Error(failure),
    };
    let Some(remaining) = body_len.checked_sub((buf.len() - header_end) as u64) else {
        return PrecheckResult::Error(Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "HTTP pipelining is not supported",
            None,
        ));
    };
    PrecheckResult::Ok(Bytes::from(buf), remaining)
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

fn validate_raw_header_block(header_block: &[u8]) -> Result<u64, Failure> {
    let text = std::str::from_utf8(header_block).map_err(|_| {
        Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "HTTP headers must be valid UTF-8/ASCII",
            None,
        )
    })?;

    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or_else(|| {
        Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "malformed HTTP request line",
            None,
        )
    })?;
    let target = parts.next().ok_or_else(|| {
        Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "missing HTTP request target",
            None,
        )
    })?;
    let version = parts.next().ok_or_else(|| {
        Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "missing HTTP version",
            None,
        )
    })?;
    if parts.next().is_some()
        || version != "HTTP/1.1"
        || !target.starts_with('/')
        || http::Method::from_bytes(method.as_bytes()).is_err()
    {
        return Err(Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "only HTTP/1.1 origin-form requests are supported",
            None,
        ));
    }
    let mut cl_count = 0usize;
    let mut body_len = 0;
    let mut te_count = 0usize;
    let mut host_count = 0usize;

    for line in lines {
        if line.is_empty() {
            break;
        }
        // Reject obs-fold (folded headers).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "folded HTTP headers are not supported",
                None,
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "malformed HTTP header line",
                None,
            ));
        };
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "host" => {
                host_count += 1;
                if host_count != 1 || val.trim().is_empty() {
                    return Err(invalid_request("expected one non-empty Host header"));
                }
            }
            "content-length" => {
                cl_count += 1;
                if cl_count > 1 {
                    return Err(Failure::new(
                        ErrorCode::ProtocolInvalidRequest,
                        "duplicate Content-Length header is forbidden",
                        None,
                    ));
                }
                let Ok(len) = val.trim().parse::<u64>() else {
                    return Err(Failure::new(
                        ErrorCode::ProtocolInvalidRequest,
                        "invalid Content-Length header value",
                        None,
                    ));
                };
                if !val.trim().bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Failure::new(
                        ErrorCode::ProtocolInvalidRequest,
                        "invalid Content-Length",
                        None,
                    ));
                }
                body_len = len;
            }
            "transfer-encoding" => {
                te_count += 1;
                if te_count > 1 || !val.trim().eq_ignore_ascii_case("chunked") {
                    return Err(Failure::new(
                        ErrorCode::ProtocolInvalidRequest,
                        "only single Transfer-Encoding: chunked is supported",
                        None,
                    ));
                }
            }
            "upgrade" | "trailer" => {
                return Err(Failure::new(
                    ErrorCode::ProtocolInvalidRequest,
                    "HTTP Upgrade and Trailer headers are not supported",
                    None,
                ));
            }
            _ => {}
        }
    }

    if cl_count > 0 && te_count > 0 {
        return Err(Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "Content-Length and Transfer-Encoding cannot both be present",
            None,
        ));
    }
    if host_count != 1 {
        return Err(invalid_request("expected one non-empty Host header"));
    }

    Ok(if te_count > 0 { u64::MAX } else { body_len })
}

/// Serve a single authenticated local byte stream using the strict ABI §2.2 HTTP/1.1 subset.
pub async fn serve_connection<S>(mut stream: S, runtime: Arc<KernelRuntime>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    serve_authenticated(&mut stream, runtime, |_| true).await;
}

pub(crate) async fn serve_authenticated<S>(
    stream: &mut S,
    runtime: Arc<KernelRuntime>,
    authenticate: impl FnOnce(&S) -> bool,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut authenticate = Some(authenticate);
    loop {
        let unclassified_permit =
            match Arc::clone(&runtime.budgets.unclassified).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    let f = Failure::new(
                        ErrorCode::KernelBusy,
                        "unclassified connection budget saturated",
                        None,
                    );
                    #[cfg(unix)]
                    write_raw_error(stream, &f, None).await;
                    #[cfg(windows)]
                    let _ = f;
                    return;
                }
            };

        let wait = if authenticate.is_some() {
            runtime.config.header_read_timeout
        } else {
            runtime.config.idle_control_timeout
        };
        let started = tokio::time::Instant::now();
        let first = match tokio::time::timeout(wait, stream.read_u8()).await {
            Ok(Ok(first)) => first,
            Err(_) if authenticate.is_some() && cfg!(unix) => {
                let timeout = Failure::new(
                    ErrorCode::ProtocolTimeout,
                    "timed out waiting for headers",
                    None,
                );
                write_raw_error(stream, &timeout, None).await;
                return;
            }
            _ => return,
        };
        let deadline = if authenticate.is_some() {
            started
        } else {
            tokio::time::Instant::now()
        } + runtime.config.header_read_timeout;
        if let Some(check) = authenticate.take() {
            if !check(stream) {
                return;
            }
        }
        let (prefix, remaining) = match precheck_headers(stream, deadline, first).await {
            PrecheckResult::Ok(bytes, remaining) => (bytes, remaining),
            PrecheckResult::Closed => return,
            PrecheckResult::Error(f) => {
                write_raw_error(stream, &f, None).await;
                return;
            }
        };

        // Release unclassified permit once initial headers are read and ready for classification.
        drop(unclassified_permit);

        // Inspect the exact, prechecked origin-form target before Hyper can normalize it.
        let line = prefix
            .split(|b| *b == b'\r')
            .next()
            .expect("prechecked request line");
        let line = std::str::from_utf8(line).expect("prechecked UTF-8 request line");
        let mut parts = line.split(' ');
        let method = parts.next().expect("prechecked method");
        let target = parts.next().expect("prechecked target");
        let route = match v2::route(method, target) {
            Ok(route) => route,
            Err(error) => {
                write_raw_error(stream, &route_failure(&error), error.allow).await;
                return;
            }
        };
        if target.contains('#') {
            write_raw_error(
                stream,
                &invalid_request("HTTP request target contains a fragment"),
                None,
            )
            .await;
            return;
        }
        let target = target.to_owned();

        let (flushed, done) = oneshot::channel();
        let reusable = Arc::new(AtomicBool::new(false));
        let write_timeout = if route.operation == "events" {
            runtime.config.subscriber_write_timeout
        } else {
            runtime.config.stream_stall_timeout
        };
        let io = TokioIo::new(PrebufferedStream {
            prefix,
            inner: (&mut *stream).take(remaining),
            reusable: reusable.clone(),
            flushed: Some(flushed),
            write_timeout,
            stalled: None,
        });

        let runtime = runtime.clone();
        let service = service_fn(move |req: Request<Incoming>| {
            let rt = Arc::clone(&runtime);
            let reusable = reusable.clone();
            let target = target.clone();
            let operation = route.operation;
            let control = route.allow == "POST";
            async move {
                let close = req.headers().get_all(CONNECTION).iter().any(|value| {
                    value
                        .to_str()
                        .unwrap_or("")
                        .split(',')
                        .any(|v| v.trim().eq_ignore_ascii_case("close"))
                });
                let mut response = handle_request(req, rt, operation, &target).await;
                if control && !close && response.status().is_success() {
                    reusable.store(true, Ordering::Release);
                } else {
                    response
                        .headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("close"));
                }
                Ok::<_, Infallible>(response)
            }
        });

        let conn = http1::Builder::new()
            .keep_alive(true)
            .max_buf_size(MAX_HEADER_BYTES + 8192)
            .serve_connection(io, service);

        tokio::select! {
            result = conn => {
                if let Err(err) = result {
                    tracing::debug!(error = %err, "HTTP/1.1 connection terminated");
                }
                return;
            }
            result = done => if result.is_err() { return; },
        }
    }
}

fn check_content_type(headers: &http::HeaderMap, expected: &str) -> Result<(), Failure> {
    let mut vals = headers.get_all(CONTENT_TYPE).iter();
    let Some(first) = vals.next() else {
        return Err(Failure::new(
            ErrorCode::ProtocolUnsupportedMedia,
            "missing Content-Type header",
            None,
        ));
    };
    if vals.next().is_some() {
        return Err(Failure::new(
            ErrorCode::ProtocolUnsupportedMedia,
            "duplicate Content-Type header",
            None,
        ));
    }
    let raw = first.to_str().map_err(|_| {
        Failure::new(
            ErrorCode::ProtocolUnsupportedMedia,
            "invalid Content-Type header encoding",
            None,
        )
    })?;
    let trimmed = raw.trim();

    let ok = match expected {
        MEDIA_TYPE_JSON => {
            let mut parts = trimmed.split(';').map(str::trim);
            let mime = parts.next().unwrap_or("");
            let param = parts.next();
            let extra = parts.next();
            mime.eq_ignore_ascii_case("application/json")
                && extra.is_none()
                && match param {
                    None => true,
                    Some(p) => {
                        let p_norm: String = p.chars().filter(|c| !c.is_whitespace()).collect();
                        p_norm.eq_ignore_ascii_case("charset=utf-8")
                            || p_norm.eq_ignore_ascii_case("charset=\"utf-8\"")
                    }
                }
        }
        MEDIA_TYPE_OCTET_STREAM => trimmed.eq_ignore_ascii_case("application/octet-stream"),
        MEDIA_TYPE_CAR_V1 => {
            let mut parts = trimmed.split(';').map(str::trim);
            let mime = parts.next().unwrap_or("");
            let param = parts.next().unwrap_or("");
            let extra = parts.next();
            let p_norm: String = param.chars().filter(|c| !c.is_whitespace()).collect();
            mime.eq_ignore_ascii_case("application/vnd.ipld.car")
                && p_norm.eq_ignore_ascii_case("version=1")
                && extra.is_none()
        }
        _ => false,
    };

    if !ok {
        return Err(Failure::new(
            ErrorCode::ProtocolUnsupportedMedia,
            format!("unsupported Content-Type; expected {expected}"),
            None,
        ));
    }
    Ok(())
}

async fn handle_request(
    req: Request<Incoming>,
    runtime: Arc<KernelRuntime>,
    operation: &'static str,
    target: &str,
) -> Response<KernelBody> {
    // Verify Host header presence (RFC 9112 §3.2) and origin-form URI.
    if req.headers().get_all(HOST).iter().count() != 1
        || req.headers()[HOST].is_empty()
        || req.uri().scheme().is_some()
        || req.uri().authority().is_some()
        || !req.uri().path().starts_with('/')
    {
        return failure_response(
            Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "request must use HTTP/1.1 origin-form with Host header",
                None,
            ),
            None,
            None,
            true,
        );
    }

    // Reject duplicate Content-Length or CL+TE on keep-alive subsequent requests too.
    let cl_count = req.headers().get_all(CONTENT_LENGTH).iter().count();
    let te_count = req.headers().get_all(TRANSFER_ENCODING).iter().count();
    if cl_count > 1 || te_count > 1 || (cl_count > 0 && te_count > 0) {
        return failure_response(
            Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "ambiguous HTTP framing headers",
                None,
            ),
            None,
            None,
            true,
        );
    }

    if req.headers().contains_key(http::header::CONTENT_ENCODING) {
        return failure_response(
            Failure::new(
                ErrorCode::ProtocolUnsupportedMedia,
                "Content-Encoding is not supported",
                None,
            ),
            None,
            None,
            true,
        );
    }
    if req.method() == http::Method::GET {
        if let Err(f) = validate_bodyless_get(req.headers()) {
            return failure_response(f, None, None, true);
        }
    } else {
        if target.contains('?') {
            return failure_response(invalid_request("unexpected query"), None, None, true);
        }
        let media = match operation {
            "content.uploadFile" => MEDIA_TYPE_OCTET_STREAM,
            "content.uploadCar" => MEDIA_TYPE_CAR_V1,
            _ => MEDIA_TYPE_JSON,
        };
        if let Err(f) = check_content_type(req.headers(), media) {
            return failure_response(f, None, None, true);
        }
    }

    let is_control = req.method() == http::Method::POST
        && !matches!(operation, "content.uploadFile" | "content.uploadCar");
    if is_control {
        return handle_control(operation, req, runtime, target).await;
    }
    let params = match v2::request(req.method().as_str(), target, None) {
        Ok(request) => request.params,
        Err(error) => return failure_response(route_failure(&error), error.allow, None, true),
    };
    match operation {
        "content.uploadFile" | "content.uploadCar" => {
            handle_upload(req, runtime, operation == "content.uploadCar").await
        }
        "content.file" => handle_file_download(req, runtime, params).await,
        "content.car" => handle_car_download(runtime, params).await,
        "events" => handle_events(req, runtime, params).await,
        _ => unreachable!("v2 non-control route"),
    }
}

async fn read_bounded_control_body(
    req: Request<Incoming>,
    limit: usize,
) -> Result<Vec<u8>, Failure> {
    if req.headers().contains_key(TRANSFER_ENCODING) {
        return Err(Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "Transfer-Encoding: chunked is not allowed for JSON control requests",
            None,
        ));
    }
    let Some(cl_val) = req.headers().get(CONTENT_LENGTH) else {
        return Err(Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "JSON control requests must declare Content-Length",
            None,
        ));
    };
    let declared_len: usize = cl_val
        .to_str()
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| {
            Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "invalid Content-Length header",
                None,
            )
        })?;
    if declared_len > limit {
        // Drain a bounded amount of excess body without buffering so synchronous UDS clients
        // finish writing and cleanly receive the 413 JSON response instead of EPIPE.
        let mut body = req.into_body();
        let mut drained = 0usize;
        let max_drain = limit.saturating_add(1024 * 1024);
        while drained < max_drain {
            match tokio::time::timeout(Duration::from_millis(200), body.frame()).await {
                Ok(Some(Ok(frame))) => {
                    if let Some(d) = frame.data_ref() {
                        drained = drained.saturating_add(d.len());
                    }
                }
                _ => break,
            }
        }
        return Err(Failure::new(
            ErrorCode::ProtocolTooLarge,
            "control request body exceeds 2 MiB limit",
            None,
        ));
    }

    let mut body = req.into_body();
    let mut out = Vec::with_capacity(declared_len.min(64 * 1024));
    while let Some(frame_res) = body.frame().await {
        let frame = frame_res.map_err(|_| {
            Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "failed reading control request body",
                None,
            )
        })?;
        if let Some(data) = frame.data_ref() {
            if out.len().saturating_add(data.len()) > limit {
                return Err(Failure::new(
                    ErrorCode::ProtocolTooLarge,
                    "control request body exceeds 2 MiB limit",
                    None,
                ));
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

macro_rules! params_as {
    ($params:expr) => {
        match serde_json::from_value($params) {
            Ok(value) => value,
            Err(_) => {
                return failure_response(
                    invalid_request("invalid request parameters"),
                    None,
                    None,
                    true,
                )
            }
        }
    };
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootCreate {
    initial_cid: Option<Cid>,
    ttl_ms: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootId {
    root_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RootRenew {
    root_id: String,
    ttl_ms: u64,
}

fn root_snapshot(snapshot: ipab_store::roots::RootSnapshot) -> v2::RootSnapshot {
    v2::RootSnapshot {
        root_id: snapshot.root.root_id,
        head_cid: snapshot.root.head_cid,
        expires_at: snapshot.root.expires_at,
        cursor: snapshot.cursor,
    }
}

async fn root_work<T: Serialize + Send + 'static>(
    runtime: &KernelRuntime,
    work: impl FnOnce() -> Result<T, RootOpError> + Send + 'static,
) -> Response<KernelBody> {
    match runtime.blocking(work).await {
        Ok(Ok(value)) => json_ok_response(&value, false),
        Ok(Err(error)) => root_failure(error),
        Err(_) => failure_response(
            Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
            None,
            None,
            true,
        ),
    }
}

fn gc_rejection(error: v2::RootError, message: &'static str) -> Response<KernelBody> {
    let body = json!({"error": {"code": error.code, "message": message, "detail": null}});
    let status = StatusCode::from_u16(error.status).expect("static GC error status");
    error_envelope(status, &body, None).map(KernelBody::full)
}

fn gc_busy() -> Response<KernelBody> {
    gc_rejection(v2::GC_BUSY, "a GC round is already in progress")
}

fn gc_internal() -> Response<KernelBody> {
    failure_response(
        Failure::new(
            ErrorCode::KernelInternalError,
            "GC worker unavailable",
            None,
        ),
        None,
        None,
        true,
    )
}

fn gc_report(report: ipab_store::gc::GcReport) -> Response<KernelBody> {
    let (Ok(marked), Ok(swept), Ok(skipped)) = (
        u64::try_from(report.marked_blocks),
        u64::try_from(report.swept_blocks),
        u64::try_from(report.skipped_new_blocks),
    ) else {
        return gc_internal();
    };
    json_ok_response(
        &json!({
            "generation": U64::new(report.generation),
            "markedBlocks": U64::new(marked),
            "sweptBlocks": U64::new(swept),
            "reclaimedBytes": U64::new(report.reclaimed_bytes),
            "skippedNewBlocks": U64::new(skipped),
        }),
        false,
    )
}

async fn handle_control(
    ctrl: &str,
    req: Request<Incoming>,
    runtime: Arc<KernelRuntime>,
    target: &str,
) -> Response<KernelBody> {
    let manual_gc = ctrl == "gc.run";
    if manual_gc {
        if !runtime.config.allow_manual_gc {
            return gc_rejection(v2::GC_DISABLED, "manual GC requires --allow-manual-gc");
        }
        if runtime.gc.busy() {
            return gc_busy();
        }
    }
    // Acquire per-class concurrency permit (ping has a dedicated reserved probe slot).
    let permit = match ctrl {
        "kernel.ping" => match Arc::clone(&runtime.budgets.short_control).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => match Arc::clone(&runtime.budgets.ping_slot).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    return failure_response(
                        Failure::new(ErrorCode::KernelBusy, "probe slot saturated", None),
                        None,
                        None,
                        false,
                    );
                }
            },
        },
        "root.create" | "root.renew" | "root.delete" | "content.commit" | "session.start"
        | "session.request" | "trust.install" | "trust.apply" | "gc.run" => {
            match Arc::clone(&runtime.budgets.slow_ops).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    if manual_gc && runtime.gc.busy() {
                        return gc_busy();
                    }
                    return failure_response(
                        Failure::new(
                            ErrorCode::KernelBusy,
                            "slow operation budget saturated",
                            None,
                        ),
                        None,
                        None,
                        false,
                    );
                }
            }
        }
        _ => match Arc::clone(&runtime.budgets.short_control).try_acquire_owned() {
            Ok(p) => p,
            Err(_) => {
                return failure_response(
                    Failure::new(
                        ErrorCode::KernelBusy,
                        "short control budget saturated",
                        None,
                    ),
                    None,
                    None,
                    false,
                );
            }
        },
    };

    let body = match tokio::time::timeout(
        runtime.config.header_read_timeout,
        read_bounded_control_body(req, MAX_CONTROL_REQUEST_BYTES),
    )
    .await
    {
        Ok(Ok(b)) => b,
        Ok(Err(f)) => return failure_response(f, None, None, true),
        Err(_) => {
            return failure_response(
                Failure::new(
                    ErrorCode::ProtocolTimeout,
                    "control body read timed out",
                    None,
                ),
                None,
                None,
                true,
            )
        }
    };

    let params = match v2::request("POST", target, Some(&body)) {
        Ok(request) => request.params,
        Err(error) => return failure_response(route_failure(&error), error.allow, None, true),
    };
    match ctrl {
        "gc.run" => match runtime.gc.manual(permit) {
            Ok(result) => match result.await {
                Ok(Ok(report)) => gc_report(report),
                Ok(Err(crate::gc::RunError::Storage)) => failure_response(
                    Failure::new(
                        ErrorCode::StorageFailure,
                        "GC could not safely complete",
                        None,
                    ),
                    None,
                    None,
                    true,
                ),
                _ => gc_internal(),
            },
            Err(crate::gc::RunError::Busy) => gc_busy(),
            Err(_) => gc_internal(),
        },
        "kernel.ping" => json_ok_response(&Empty {}, false),
        "kernel.inspect" => json_ok_response(
            &v2::KernelInfo {
                abi_version: SemVer::parse(v2::ABI_VERSION).expect("valid ABI version"),
                implementation: ImplementationInfo {
                    name: "ipab-kernel".to_owned(),
                    version: SemVer::parse(env!("CARGO_PKG_VERSION")).expect("valid crate version"),
                },
                device_id: runtime.device_id.clone(),
                cursor: runtime.events.current_cursor(),
            },
            false,
        ),
        "root.create" => {
            let parsed: RootCreate = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                store
                    .root_create(parsed.initial_cid.as_ref(), parsed.ttl_ms)
                    .map(root_snapshot)
            })
            .await
        }
        "root.inspect" => {
            let parsed: RootId = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                store.root_inspect(&parsed.root_id).map(root_snapshot)
            })
            .await
        }
        "root.list" => {
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                let list = store.root_list()?;
                let roots: Vec<_> = list.roots.into_iter().map(|root| json!({
                    "rootId": root.root_id, "headCid": root.head_cid, "expiresAt": root.expires_at,
                })).collect();
                Ok(json!({"roots": roots, "cursor": list.cursor}))
            })
            .await
        }
        "root.renew" => {
            let parsed: RootRenew = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                store
                    .root_renew(&parsed.root_id, parsed.ttl_ms)
                    .map(root_snapshot)
            })
            .await
        }
        "root.delete" => {
            let parsed: RootId = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                store.root_delete(&parsed.root_id).map(|()| Empty {})
            })
            .await
        }
        "content.inspect" => {
            let parsed: v2::ContentInspectRequest = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || store.inspect_target(&parsed.target)).await
        }
        "content.list" => {
            let parsed: v2::ContentListRequest = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                store.list_target(&parsed.target, parsed.after.as_deref(), parsed.limit)
            })
            .await
        }
        "content.probe" => {
            let parsed: ContentProbeRequest = params_as!(params);
            let store = Arc::clone(&runtime.store);
            match runtime.blocking(move || store.probe(&parsed)).await {
                Ok(Ok(resp)) => json_ok_response(&resp, false),
                Ok(Err(e)) => failure_response(e.into_failure(), None, None, false),
                Err(_) => failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
                    None,
                    None,
                    false,
                ),
            }
        }
        "content.commit" => {
            let parsed: v2::ContentCommitRequest = params_as!(params);
            let store = Arc::clone(&runtime.store);
            root_work(&runtime, move || {
                let outcome = store.commit_root(RootCommit {
                    root_id: &parsed.root_id,
                    expected_head: parsed.expected_head.as_ref(),
                    changes: &parsed.changes,
                })?;
                Ok(v2::ContentCommitResponse {
                    root_id: outcome.root_id,
                    previous_head: outcome.previous_head,
                    head_cid: outcome.head_cid,
                    cursor: outcome.cursor,
                })
            })
            .await
        }
        "session.start" => {
            let parsed: SessionStartRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(
                        ErrorCode::SessionStartFailed,
                        "session manager is not configured",
                        None,
                    ),
                    None,
                    None,
                    false,
                );
            };
            match sessions.start(parsed).await {
                Ok(snap) => json_ok_response(&snap, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.inspect" => {
            let parsed: SessionInspectRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::SessionNotFound, "session not found", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.inspect(parsed).await {
                Ok(snap) => json_ok_response(&snap, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.list" => {
            let parsed: SessionListRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "no session manager", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.list(parsed).await {
                Ok(resp) => json_ok_response(&resp, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.stop" => {
            let parsed: SessionStopRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::SessionNotFound, "session not found", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.stop(parsed).await {
                Ok(snap) => json_ok_response(&snap, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.kill" => {
            let parsed: SessionKillRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::SessionNotFound, "session not found", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.kill(parsed).await {
                Ok(snap) => json_ok_response(&snap, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.request" => {
            let parsed: SessionRequestParams = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::SessionNotFound, "session not found", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.request(parsed).await {
                Ok(payload) => json_ok_response(&payload, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.notify" => {
            let parsed: SessionNotifyRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::SessionNotFound, "session not found", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.notify(parsed).await {
                Ok(empty) => json_ok_response(&empty, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "session.readLogs" => {
            let parsed: SessionReadLogsRequest = params_as!(params);
            let Some(sessions) = &runtime.sessions else {
                return failure_response(
                    Failure::new(ErrorCode::SessionNotFound, "session not found", None),
                    None,
                    None,
                    false,
                );
            };
            match sessions.read_logs(parsed).await {
                Ok(win) => json_ok_response(&win, false),
                Err(e) => failure_response(e.into_failure(), None, None, false),
            }
        }
        "trust.inspect" => {
            let trust = Arc::clone(&runtime.trust);
            match runtime.blocking(move || trust.inspect()).await {
                Ok(Ok(auth)) => json_ok_response(&auth, false),
                Ok(Err(e)) => failure_response(e.into_failure(), None, None, false),
                Err(_) => failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
                    None,
                    None,
                    false,
                ),
            }
        }
        "trust.install" => {
            let parsed: TrustInstallRequest = params_as!(params);
            let trust = Arc::clone(&runtime.trust);
            match runtime.blocking(move || trust.install(&parsed)).await {
                Ok(Ok(auth)) => json_ok_response(&auth, false),
                Ok(Err(e)) => failure_response(e.into_failure(), None, None, false),
                Err(_) => failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
                    None,
                    None,
                    false,
                ),
            }
        }
        "trust.evaluate" => {
            let parsed: TrustEvaluateRequest = params_as!(params);
            let trust = Arc::clone(&runtime.trust);
            match runtime.blocking(move || trust.evaluate(&parsed)).await {
                Ok(Ok(verdict)) => json_ok_response(&verdict, false),
                Ok(Err(e)) => failure_response(e.into_failure(), None, None, false),
                Err(_) => failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
                    None,
                    None,
                    false,
                ),
            }
        }
        "trust.apply" => {
            let parsed: TrustApplyRequest = params_as!(params);
            let trust = Arc::clone(&runtime.trust);
            match runtime.blocking(move || trust.apply(&parsed)).await {
                Ok(Ok(resp)) => json_ok_response(&resp, false),
                Ok(Err(e)) => failure_response(e.into_failure(), None, None, false),
                Err(_) => failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
                    None,
                    None,
                    false,
                ),
            }
        }
        "trust.list" => {
            let parsed: TrustListRequest = params_as!(params);
            let trust = Arc::clone(&runtime.trust);
            match runtime.blocking(move || trust.list(&parsed)).await {
                Ok(Ok(ev)) => json_ok_response(&ev, false),
                Ok(Err(e)) => failure_response(e.into_failure(), None, None, false),
                Err(_) => failure_response(
                    Failure::new(ErrorCode::KernelInternalError, "worker join failed", None),
                    None,
                    None,
                    false,
                ),
            }
        }
        _ => unreachable!("v2 control route"),
    }
}

async fn handle_upload(
    req: Request<Incoming>,
    runtime: Arc<KernelRuntime>,
    is_car: bool,
) -> Response<KernelBody> {
    let _permit = match Arc::clone(&runtime.budgets.data_streams).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return failure_response(
                Failure::new(ErrorCode::KernelBusy, "data stream budget saturated", None),
                None,
                None,
                true,
            );
        }
    };

    if !req.headers().contains_key(CONTENT_LENGTH) && !req.headers().contains_key(TRANSFER_ENCODING)
    {
        return failure_response(
            Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "upload requires Content-Length or Transfer-Encoding: chunked",
                None,
            ),
            None,
            None,
            true,
        );
    }

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(STREAM_CHANNEL_DEPTH);
    let store = Arc::clone(&runtime.store);
    let stall_timeout = runtime.config.stream_stall_timeout;

    let worker = runtime.blocking(move || {
        let reader = ChannelReader::new(rx);
        if is_car {
            store.upload_car(reader)
        } else {
            store.upload_file(reader)
        }
    });

    // Stream request body frames into bounded ChannelReader with I/O progress stall timeout.
    let mut body = req.into_body();
    let mut pump_error: Option<Failure> = None;
    loop {
        match tokio::time::timeout(stall_timeout, body.frame()).await {
            Ok(Some(Ok(frame))) => {
                if frame.is_trailers() {
                    pump_error = Some(Failure::new(
                        ErrorCode::ProtocolInvalidRequest,
                        "upload trailers are not supported",
                        None,
                    ));
                    break;
                }
                if let Some(data) = frame.data_ref() {
                    if !data.is_empty() && tx.send(Ok(data.clone())).await.is_err() {
                        break;
                    }
                }
            }
            Ok(Some(Err(_))) => {
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated upload stream",
                    )))
                    .await;
                pump_error = Some(Failure::new(
                    ErrorCode::ProtocolInvalidRequest,
                    "truncated or malformed upload body",
                    None,
                ));
                break;
            }
            Ok(None) => {
                // Only a fully framed upload is EOF. Cancellation drops the channel instead.
                let _ = tx.send(Ok(Bytes::new())).await;
                break;
            }
            Err(_) => {
                let _ = tx
                    .send(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "upload stream stalled",
                    )))
                    .await;
                pump_error = Some(Failure::new(
                    ErrorCode::ProtocolTimeout,
                    "upload stream stalled without I/O progress",
                    None,
                ));
                break;
            }
        }
    }
    drop(tx);

    match worker.await {
        Ok(Ok(receipt)) => {
            if let Some(f) = pump_error {
                failure_response(f, None, None, true)
            } else {
                json_ok_response(&receipt, true)
            }
        }
        Ok(Err(store_err)) => {
            if let Some(f) = pump_error {
                failure_response(f, None, None, true)
            } else {
                failure_response(store_err.into_failure(), None, None, true)
            }
        }
        Err(_) => failure_response(
            Failure::new(ErrorCode::KernelInternalError, "upload worker failed", None),
            None,
            None,
            true,
        ),
    }
}

fn validate_bodyless_get(headers: &http::HeaderMap) -> Result<(), Failure> {
    if headers.contains_key(TRANSFER_ENCODING) {
        return Err(Failure::new(
            ErrorCode::ProtocolInvalidRequest,
            "GET requests must not include Transfer-Encoding",
            None,
        ));
    }
    if let Some(cl) = headers.get(CONTENT_LENGTH) {
        let len: u64 = cl
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(1);
        if len != 0 {
            return Err(Failure::new(
                ErrorCode::ProtocolInvalidRequest,
                "GET requests must not carry a request body",
                None,
            ));
        }
    }
    Ok(())
}

async fn handle_file_download(
    req: Request<Incoming>,
    runtime: Arc<KernelRuntime>,
    params: Value,
) -> Response<KernelBody> {
    let permit = match Arc::clone(&runtime.budgets.data_streams).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return failure_response(
                Failure::new(ErrorCode::KernelBusy, "data stream budget saturated", None),
                None,
                None,
                true,
            );
        }
    };

    let target: v2::Target = params_as!(params);

    let mut range_vals = req.headers().get_all(RANGE).iter();
    let range = match (range_vals.next(), range_vals.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return failure_response(
                Failure::new(
                    ErrorCode::ProtocolInvalidRange,
                    "duplicate Range header is not supported",
                    None,
                ),
                None,
                None,
                true,
            );
        }
        (Some(val), None) => {
            let s = match val.to_str() {
                Ok(s) => s,
                Err(_) => {
                    return failure_response(
                        Failure::new(
                            ErrorCode::ProtocolInvalidRange,
                            "invalid Range header encoding",
                            None,
                        ),
                        None,
                        None,
                        true,
                    );
                }
            };
            match parse_range_header(s) {
                Ok(r) => Some(r),
                Err(e) => return failure_response(e.into_failure(), None, None, true),
            }
        }
    };

    // Pin snapshot & inspect target metadata before sending success headers.
    let store = Arc::clone(&runtime.store);
    let range_clone = range.clone();
    let prepared = runtime
        .blocking(move || {
            let captured = store.capture(&target)?;
            let insp = store.inspect_target(&v2::Target::Cid {
                cid: captured.cid().clone(),
                path: IpabPath::parse("/").expect("root path"),
            })?;
            let total_len = match insp.node {
                Node::File { size } | Node::Block { size, .. } => size.get(),
                Node::Directory { .. } | Node::Bundle { .. } => {
                    return Err(ipab_store::error::StoreError::wrong_kind(
                        "target is a directory or bundle, not a file or raw block",
                    )
                    .into());
                }
            };
            let resolution = resolve_range(range_clone.as_ref(), total_len);
            Ok((captured, resolution))
        })
        .await;

    let (captured, resolution) = match prepared {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return root_failure(e),
        Err(_) => {
            return failure_response(
                Failure::new(
                    ErrorCode::KernelInternalError,
                    "download worker failed",
                    None,
                ),
                None,
                None,
                true,
            );
        }
    };

    if let RangeResolution::Unsatisfied { total_length } = resolution {
        return failure_response(
            Failure::new(
                ErrorCode::ContentUnsatisfiedRange,
                format!("requested range is not satisfiable for file length {total_length}"),
                None,
            ),
            None,
            Some((CONTENT_RANGE, format!("bytes */{total_length}"))),
            true,
        );
    }

    let status = StatusCode::from_u16(resolution.http_status()).unwrap_or(StatusCode::OK);
    let content_len = resolution.content_length().unwrap_or(0);
    let content_range = resolution.content_range_header();
    let root_cid = captured.root_cid().clone();
    let node_cid = captured.cid().clone();
    let etag = format!("\"{}\"", node_cid.as_str());

    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(STREAM_CHANNEL_DEPTH);
    let mut writer = ChannelWriter::for_download(tx.clone(), &runtime);
    runtime.blocking(move || {
        let res = captured.download_to_writer(range.as_ref(), &mut writer);
        match res {
            Ok(_) => {
                let _ = writer.flush();
            }
            Err(_) => {
                let _ = tx.blocking_send(Err(io::Error::other("mid-stream file download failure")));
            }
        }
    });

    let mut builder = Response::builder()
        .status(status)
        .header(CONTENT_TYPE, MEDIA_TYPE_OCTET_STREAM)
        .header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .header(ACCEPT_RANGES, "bytes")
        .header(ETAG, etag)
        .header(CONTENT_LENGTH, content_len.to_string())
        .header(HEADER_IPAB_ROOT_CID, root_cid.as_str())
        .header(HEADER_IPAB_NODE_CID, node_cid.as_str())
        .header(CONNECTION, "close");

    if let Some(cr) = content_range {
        builder = builder.header(CONTENT_RANGE, cr);
    }

    builder
        .body(KernelBody::stream(rx, Some(permit)))
        .expect("valid file download response")
}

async fn handle_car_download(runtime: Arc<KernelRuntime>, params: Value) -> Response<KernelBody> {
    let permit = match Arc::clone(&runtime.budgets.data_streams).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return failure_response(
                Failure::new(ErrorCode::KernelBusy, "data stream budget saturated", None),
                None,
                None,
                true,
            );
        }
    };

    let target: v2::Target = params_as!(params);

    let store = Arc::clone(&runtime.store);
    let captured = match runtime.blocking(move || store.capture(&target)).await {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => return root_failure(e),
        Err(_) => {
            return failure_response(
                Failure::new(ErrorCode::KernelInternalError, "CAR worker failed", None),
                None,
                None,
                true,
            );
        }
    };

    let root_cid = captured.root_cid().clone();
    let node_cid = captured.cid().clone();
    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(STREAM_CHANNEL_DEPTH);
    let mut writer = ChannelWriter::for_download(tx.clone(), &runtime);
    runtime.blocking(move || {
        let res = captured.export_to_writer(&mut writer);
        match res {
            Ok(_) => {
                let _ = writer.flush();
            }
            Err(_) => {
                let _ = tx.blocking_send(Err(io::Error::other("mid-stream CAR export failure")));
            }
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, MEDIA_TYPE_CAR_V1)
        .header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .header(HEADER_IPAB_ROOT_CID, root_cid.as_str())
        .header(HEADER_IPAB_NODE_CID, node_cid.as_str())
        .header(CONNECTION, "close")
        .body(KernelBody::stream(rx, Some(permit)))
        .expect("valid CAR download response")
}

async fn handle_events(
    req: Request<Incoming>,
    runtime: Arc<KernelRuntime>,
    params: Value,
) -> Response<KernelBody> {
    let permit = match Arc::clone(&runtime.budgets.subscriptions).try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            return failure_response(
                Failure::new(
                    ErrorCode::KernelBusy,
                    "SSE subscription budget saturated",
                    None,
                ),
                None,
                None,
                true,
            );
        }
    };

    let query = params_as!(params);

    let last_event_id_header = HeaderName::from_static("last-event-id");
    let mut id_vals = req.headers().get_all(&last_event_id_header).iter();
    let last_event_id = match (id_vals.next(), id_vals.next()) {
        (None, _) => None,
        (Some(_), Some(_)) => {
            return failure_response(
                Failure::new(
                    ErrorCode::ProtocolInvalidRequest,
                    "duplicate Last-Event-ID header",
                    None,
                ),
                None,
                None,
                true,
            );
        }
        (Some(v), None) => match v.to_str() {
            Ok(s) => Some(s),
            Err(_) => {
                return failure_response(
                    Failure::new(
                        ErrorCode::ProtocolInvalidRequest,
                        "invalid Last-Event-ID header encoding",
                        None,
                    ),
                    None,
                    None,
                    true,
                );
            }
        },
    };

    // Validate Last-Event-ID strictly BEFORE opening the SSE stream (409 events.invalidCursor / 400).
    let mut subscription = match runtime.events.subscribe(query, last_event_id) {
        Ok(sub) => sub,
        Err(failure) => return failure_response(failure, None, None, true),
    };

    let max_pending_bytes = runtime.config.subscriber_max_pending_bytes;
    let write_timeout = runtime.config.subscriber_write_timeout;
    let (tx, rx) = mpsc::channel::<Result<Bytes, io::Error>>(1);
    let aborted = Arc::new(AtomicBool::new(false));
    let stalled = aborted.clone();

    tokio::spawn(async move {
        loop {
            // Reserve the only slot before reading from the shared ring.
            let slot = match tokio::time::timeout(write_timeout, tx.reserve()).await {
                Ok(Ok(slot)) => slot,
                Ok(Err(_)) => return,
                Err(_) => {
                    stalled.store(true, Ordering::Release);
                    return;
                }
            };
            let frame = tokio::select! {
                _ = tx.closed() => return,
                frame = subscription.next_frame() => frame,
            };
            let chunk = match frame {
                Ok(Some(frame)) => frame.wire,
                Ok(None) => return,
                Err(err) => {
                    slot.send(Err(err));
                    return;
                }
            };
            if chunk.len() > max_pending_bytes {
                slot.send(Err(io::Error::other("SSE pending byte limit exceeded")));
                return;
            }
            slot.send(Ok(chunk));
        }
    });

    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, MEDIA_TYPE_SSE)
        .header(CACHE_CONTROL, CACHE_CONTROL_NO_STORE)
        .header(CONNECTION, "close")
        .body(KernelBody::Stream {
            rx,
            _permit: Some(permit),
            aborted: Some(aborted),
        })
        .expect("valid SSE response")
}
