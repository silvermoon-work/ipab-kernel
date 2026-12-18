# ADR-0003: Enforce the minimum compiler in CI

**Status:** Accepted by owner.

Floating stable can accept code or dependencies that fail on the
[declared minimum](0001-msrv-policy.md). Run a separate Ubuntu `msrv` job
in [CI](../../.github/workflows/ci.yml) on every pull request and main push.
Pin Rust **1.85.0** and run `cargo check --workspace --all-targets`.

This checks test, example and benchmark targets as well as normal code on
Linux without duplicating the full matrix. It does not prove linking, runtime
behavior or other OS-specific builds on the minimum compiler. Keep formatting,
Clippy with warnings denied, and tests on stable Linux, macOS and Windows.
Reproduce locally with `cargo +1.85.0 check --workspace --all-targets`.
