# ADR-0001: Workspace minimum supported Rust version

**Status:** Accepted by owner.

The [dependency review](../research/crate-selection.md) found that fresh
resolution of the older CID stack depends on a yanked `core2` release.
Rust 1.81 admits the newer CID stack but still limits parser and CLI choices.

Set `workspace.package.rust-version = "1.85"` for all five crates. Retain
edition 2021 and resolver 2: changing language semantics is not required.
Update development machines with `rustup update stable`; verify `rustc --version`
is at least 1.85. Stable is the development toolchain, not the minimum.

Review direct and transitive upgrades against the committed lockfile and
[pinned CI check](0003-ci-msrv-gate.md). Select compatible versions rather
than silently raising the floor. Future increases require a new decision and
a matching CI change.
