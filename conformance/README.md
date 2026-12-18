# Protocol Conformance Suite

Black-box conformance tests covering all 5 acceptance suites defined in `spec/kernel-abi-1.0.md` (§9):

1. Cross-platform IPC hardening (same-user connect, cross-user reject, stale socket cleanup, truncated stream rejection, 10 GiB bounded-memory transfer).
2. Deterministic UnixFS/HAMT CIDs, CARv1 import/export edge cases, and HTTP `Range` 206 / `416` behavior.
3. Multi-writer CAS (`expectedHead` & per-path `Condition`), GC write-barrier protection during long uploads and conflict retries, and crash recovery.
4. Concurrent `session.request` out-of-order replies, process-tree cleanup on `stop`/`kill`, binary `stderr` ring offsets, and `Cursor` SSE replay/gap reconciliation.
5. Offline Trust convergence under arbitrary delivery orderings (`generation` expansion vs `epoch` reset, global/targeted approvals & revocations, and `barrier` anti-replay).
