//! Bounded in-memory binary `stderr` ring buffer with monotonic `U64` offsets (§5.2).

use std::collections::VecDeque;

use ipab_protocol::{
    Bytes, Cursor, ErrorCode, LogWindow, ProtocolError, UInt, MAX_LOG_EVENT_BYTES,
    MAX_READ_LOGS_LIMIT, U64,
};

use crate::error::SessionError;

/// Bounded in-memory binary ring buffer for a single session's `stderr`.
///
/// Tracks absolute monotonic byte offsets `first` (earliest retained byte) and
/// `end` (exclusive tail offset). Truncation on `read` is signaled normatively
/// by `window.first > requested_offset` — there is no `truncated` field.
#[derive(Debug, Clone)]
pub struct LogRing {
    capacity: usize,
    chunk_limit: usize,
    first: u64,
    end: u64,
    buf: VecDeque<u8>,
}

impl LogRing {
    /// Create a new empty ring buffer with default ABI capacity (256 KiB) and event slice cap (16 KiB).
    pub fn new() -> Self {
        Self::with_capacity(MAX_READ_LOGS_LIMIT as usize, MAX_LOG_EVENT_BYTES)
    }

    /// Create a new empty ring buffer with custom capacity and event chunk size.
    pub fn with_capacity(capacity: usize, chunk_limit: usize) -> Self {
        Self::with_initial_offset(capacity, chunk_limit, 0)
    }

    /// Create an empty ring buffer starting at an arbitrary `initial_offset`.
    ///
    /// Useful for testing exact `U64` offset arithmetic across 32-bit, `2^53 - 1`,
    /// and `u64::MAX` boundaries without writing exabytes of data.
    pub fn with_initial_offset(capacity: usize, chunk_limit: usize, initial_offset: u64) -> Self {
        Self {
            capacity,
            chunk_limit: chunk_limit.clamp(1, MAX_LOG_EVENT_BYTES),
            first: initial_offset,
            end: initial_offset,
            buf: VecDeque::new(),
        }
    }

    /// Earliest retained byte offset (`first`).
    pub fn first(&self) -> U64 {
        U64::new(self.first)
    }

    /// Exclusive end byte offset (`end`).
    pub fn end(&self) -> U64 {
        U64::new(self.end)
    }

    /// Ring capacity in bytes.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Maximum bytes per `session.log` event slice.
    pub fn chunk_limit(&self) -> usize {
        self.chunk_limit
    }

    /// Append raw binary `stderr` bytes and return `(offset, slice)` chunks
    /// (each at most `chunk_limit` bytes) suitable for `session.log` publication.
    pub fn append(&mut self, bytes: &[u8]) -> Vec<(U64, Bytes)> {
        // Only publish bytes whose exclusive end can be represented on the wire.
        let remaining = usize::try_from(u64::MAX - self.end).unwrap_or(usize::MAX);
        let bytes = &bytes[..bytes.len().min(remaining)];
        if bytes.is_empty() {
            return Vec::new();
        }

        let mut chunks = Vec::with_capacity(bytes.len().div_ceil(self.chunk_limit));
        let mut cur_offset = self.end;
        for slice in bytes.chunks(self.chunk_limit) {
            chunks.push((U64::new(cur_offset), Bytes::new(slice.to_vec())));
            cur_offset = cur_offset.saturating_add(slice.len() as u64);
        }

        self.end = self.end.saturating_add(bytes.len() as u64);

        if self.capacity == 0 {
            self.buf.clear();
            self.first = self.end;
        } else if bytes.len() >= self.capacity {
            self.buf.clear();
            let tail = &bytes[bytes.len() - self.capacity..];
            self.buf.extend(tail);
            self.first = self.end - self.capacity as u64;
        } else {
            let new_len = self.buf.len() + bytes.len();
            if new_len > self.capacity {
                let drop_n = new_len - self.capacity;
                self.buf.drain(..drop_n);
                self.first = self.first.saturating_add(drop_n as u64);
            }
            self.buf.extend(bytes);
        }

        chunks
    }

    /// Read a `LogWindow` starting at `offset` (or `first` if `None`), up to `limit` bytes.
    ///
    /// - `limit` outside `1..=262144` -> `protocol.invalidRequest` (400)
    /// - `offset > end` -> `session.invalidOffset` (422)
    /// - `offset < first` -> clamped to `first` (caller observes `window.first > offset`)
    pub fn read(
        &self,
        offset: Option<U64>,
        limit: UInt,
        cursor: Cursor,
    ) -> Result<LogWindow, SessionError> {
        let lim = limit.get();
        if lim == 0 || lim > MAX_READ_LOGS_LIMIT {
            return Err(SessionError::Protocol(ProtocolError::new(
                ErrorCode::ProtocolInvalidRequest,
                "session.readLogs limit must be in 1..=262144",
            )));
        }

        let effective_start = match offset {
            Some(req) => {
                let req_val = req.get();
                if req_val > self.end {
                    return Err(SessionError::InvalidOffset(
                        "requested log offset exceeds end".into(),
                    ));
                }
                req_val.max(self.first)
            }
            None => self.first,
        };

        let start_idx = (effective_start - self.first) as usize;
        let available = self.buf.len().saturating_sub(start_idx);
        let take = available.min(lim as usize);

        let mut data = Vec::with_capacity(take);
        if take > 0 {
            let (s1, s2) = self.buf.as_slices();
            if start_idx < s1.len() {
                let from_s1 = (s1.len() - start_idx).min(take);
                data.extend_from_slice(&s1[start_idx..start_idx + from_s1]);
                let remaining = take - from_s1;
                if remaining > 0 {
                    data.extend_from_slice(&s2[..remaining]);
                }
            } else {
                let s2_start = start_idx - s1.len();
                data.extend_from_slice(&s2[s2_start..s2_start + take]);
            }
        }

        let next = effective_start + data.len() as u64;
        Ok(LogWindow {
            first: U64::new(self.first),
            next: U64::new(next),
            end: U64::new(self.end),
            data: Bytes::new(data),
            cursor,
        })
    }
}

impl Default for LogRing {
    fn default() -> Self {
        Self::new()
    }
}
