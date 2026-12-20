# Phase 7 — distribution and TypeScript client

**Review snapshot:** uncommitted changes over `ab694c6`, 2026-12-19. Not 0.3.0 release acceptance.

- Root npm workspace/lockfile, strict TS configuration and `packages/`: launcher, six exact `0.1.0` optional native packages and zero-runtime-dependency SDK. Reviewed 19 control routes and 35 status mappings. Fixed Windows directory access/UTF-8 and read-only trust fixture, CLI signal exit, JSON and response validation, range metadata, SSE watermarks and body cancellation.
- `.github/workflows/ci.yml` and `.github/workflows/publish-npm.yaml`: require seven non-empty native suites; preflight versions, smoke-test six packed native targets, verify archive inventory and SHA256SUMS, then publish platform tarballs → launcher → SDK with OIDC provenance. No OS signing.

## Local evidence — macOS arm64, Node 26.15.0, npm 10.9.7, Rust 1.100.1

- `npm run build && npm run typecheck && npm test`: 21 unit and 5 real-daemon tests passed, including a real Node Bundle and non-ASCII state path.
- `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo +1.85.0 check --workspace --all-targets`: passed.
- `cargo build -p ipab-kernel && cargo test --workspace --color never`: 331 passed, 1 ignored (10 GiB stress); suites 1–7: 4/4/3/2/4/3/2.
- Parsed both workflows, checked Bash syntax and runner labels. Locally packed/extracted macOS arm64 debug binary, launcher and SDK; binary matched byte-for-byte, launcher reported `ipab-kernel 0.1.0`, SDK import succeeded. No remote publication.

## Release blockers

Require native Node 22 CI including Windows pipe parity, six release builds, clean consumer installation, and actual published checksums/provenance. Configure npm trusted publishing for all eight packages. SDK endpoint naming does not authenticate OS peers: C05 UID/SID checks, pipe identification/backoff and ownership checks remain open. CAR download exposes bytes without independent closure verification. Full wire boundary coverage and [§7 carry-forward evidence](../test-plans/phase-7-distribution-and-client.md#7-exit-criteria-for-030-release-acceptance), including stress and different-user IPC, remain outstanding.

## QA Acceptance

**Accepted for Phase 7 implementation commit** by the independent QA Acceptance Sub-Agent (`gpt-6.1-sol`), 2026-12-19, on macOS arm64 with Node 26.15.0, npm 10.9.7 and Rust 1.100.1.

- Independently reran all requested gates: Rust formatting, warning-free workspace/all-target Clippy, kernel build, workspace tests and Rust 1.85.0 workspace/all-target check; TypeScript build, typecheck and tests. All passed: **331 Rust tests**, **1 ignored** (10 GiB stress), **21 TypeScript unit tests** and **5 real-daemon E2E tests**; zero failures.
- Independently asserted all seven distribution manifests plus the SDK use exact `0.1.0`, with no install/publish lifecycle scripts; six platform manifests have exact `os`/`cpu`/`libc` metadata and no scripts. Launcher optional dependencies pin all six versions exactly; root workspace and lockfile versions agree.
- Parsed both workflow YAML files and checked Bash syntax. Release workflow has the exact six native targets, generates and verifies `SHA256SUMS`, and publishes six platform packages → `@ipab/kernel` → `@ipab/kernel-client`, with `--provenance` and `id-token: write`; no OS code signing.

This accepts the local implementation and release workflow configuration, **not 0.3.0 release readiness**. The release blockers above remain open; remote native execution, npm publication and published provenance were not performed.
