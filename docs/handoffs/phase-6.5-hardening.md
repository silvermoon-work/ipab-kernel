# Phase 6.5 hardening — QA handoff

Reviewed against Phase 7 test plan §§2–3, decisions 6–9 and ABI 1.0.

- Windows: assign the suspended process to a kill-on-close Job before resuming its sole verified thread. Fail ambiguous snapshots, check failed-launch cleanup and wait for zero active processes before publishing exit. Named-pipe tests match kernel endpoint derivation, check server SID and use identification SQOS with bounded busy retries.
- Trust: fresh installations require `--init-trust --trust-root <PATH>`; omit `--init-trust` on restart. Use an external public JWK (Unix `0400`; Windows read-only with restricted ACL). Restore missing existing state rather than initializing it. Stop the daemon for `TrustStore::rotate_root`, replace the external JWK before restart, and require a different root and `local generation < new epoch <= new generation`. Old approvals are cleared.
- Node: absolute `--node-bin` → `IPAB_NODE_BIN` → managed runtime → `PATH`. Invalid selections fail launch without fallback or download. Require stable `vMAJOR.MINOR.PATCH` output, major ≥22.
- Windows sessions: retain volume-GUID paths for pipe identity but use DOS paths for Node's working directory and ESM entry. The probe and child inherit only `SystemRoot`; only the child receives `IPAB_KERNEL_ENDPOINT`. Workspace directory ACLs block file and directory creation, while file read-only attributes are cleared before removal. Remove backup and restore privileges from the suspended child token before Node can enable them.
- CI: Node 22, daemon build before workspace tests, separate Rust 1.85.0 check.

**Passed locally** (macOS arm64, Node 26): format, workspace Clippy with warnings denied, daemon build and workspace tests, Rust 1.85.0 all-targets check. Conformance suites 1–7 passed 4/4/3/2/4/3/2 tests respectively. Windows GNU x64 check and Clippy passed for protocol, session and conformance (all targets).

**Not release sign-off:** obtain native Windows x64/arm64 evidence for Job failure paths, descendant cleanup, normal shutdown and all seven pipe suites. Windows harness shutdown uses forced termination, not graceful shutdown. Verify restricted ACLs separately (root loader checks the read-only attribute, not DACLs). Privileged peer scenarios and opt-in 10 GiB stress remain unverified.

## QA Acceptance

Independent QA verification on 2026-12-19 (macOS arm64, Node v26.15.0):

- Passed `cargo fmt --all -- --check`.
- Passed `cargo clippy --workspace --all-targets -- -D warnings`.
- Passed `cargo build -p ipab-kernel && cargo test --workspace`: **331 passed, 0 failed, 1 ignored** (opt-in 10 GiB stress). Conformance suites 1–7: **4/4/3/2/4/3/2 passed**.
- Passed `cargo +1.85.0 check --workspace --all-targets`.
- Passed `cargo check -p ipab-protocol -p ipab-session -p ipab-conformance --all-targets --target x86_64-pc-windows-gnu`.
- Confirmed CI sets up Node 22, builds the daemon before workspace tests, and pins the MSRV job to Rust 1.85.0.

**Accepted for the requested Phase 6.5 implementation gates.** This is not native Windows runtime or release acceptance; the outstanding Windows, ACL, privileged-peer and stress evidence listed above remains required.
