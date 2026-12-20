//! Phase 6 Black-Box Conformance Suite for the IPAB 0.3.0 Local Microkernel (`ipab-kernel`).
//!
//! This crate intentionally depends ONLY on `ipab-protocol` (wire types) and NEVER imports
//! `ipab-store`, `ipab-trust`, `ipab-session`, or `ipab-kernel` internals. All acceptance tests
//! under `conformance/tests/` spawn the compiled `ipab-kernel` OS binary as an external child
//! process and communicate exclusively over the deterministic local IPC endpoint (HTTP/1.1 + SSE).
