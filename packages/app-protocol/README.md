# @ipab/app-protocol

Zero-dependency TypeScript types, Kernel ABI 1.0.0 §5.1–§5.2 constants, strict
single-line NDJSON codecs, base64url `Payload` helpers, environment/`argv`
validators, and minimal callback/port interfaces for the **Kernel ↔ App
child-process stdin/stdout protocol**.

Node.js `>=22.20.0` is required. This package has **zero runtime dependencies**
and performs no process, stream, timer, or network I/O.

## Scope & Ownership

- **What this package provides**:
  - Wire types aligned with Kernel ABI 1.0.0 (`Id`, `BytesBase64Url`, `Payload`,
    `Down` / `DownFrame`, `Up` / `UpFrame`).
  - Normative ABI 1.0.0 §5.1–§5.2 limits (`128 KiB` frame, `64 KiB` decoded
    payload, `5 s` stop grace window, request/notify timeouts, waiter/queue
    bounds, `argv` bounds) and `KERNEL_ENDPOINT_ENV` (`IPAB_KERNEL_ENDPOINT`).
  - Strict single-line UTF-8 NDJSON frame codecs (`parseDownFrame`,
    `parseUpFrame`, `encodeDownFrame`, `encodeUpFrame`), canonical unpadded
    base64url byte helpers (`encodePayloadBytes`, `decodePayloadBytes`), type
    guards (`isId`, `isPayload`, `isDownFrame`, `isUpFrame`), environment and
    `argv` validators (`readKernelEndpoint`, `validateArgv`), and
    `AppProtocolError`.
  - Minimal decoupled handler/port interfaces (`AppPortHandlers`, `AppPort`) for
    SDK runtimes such as `@ipab/app-sdk`.
- **What this package intentionally excludes**:
  - Upper-layer application protocols (MCP tools, Open Target, drafts, UI
    bridges) belong in higher-layer SDKs (`mcp-apps-sdk`, `open-sdk`).
  - L1 Host APIs belong in `@ipab/host-client`.
  - Client → Kernel HTTP/IPC transport belongs in `@ipab/kernel-client`.
- **Ownership**: Maintained in `silvermoon-work/ipab-kernel` under
  `packages/app-protocol`, independently of the Rust microkernel and
  `@ipab/kernel-client`.

## Environment & `argv` Contract (ABI 1.0.0 §5.1)

- **Kernel-injected environment**: The Kernel clears the child environment and
  injects `IPAB_KERNEL_ENDPOINT` (`KERNEL_ENDPOINT_ENV`). Callers cannot
  override Kernel-injected environment variables. `readKernelEndpoint(env)`
  reads only the explicit `env` argument verbatim for
  `new KernelClient({ endpoint })` without falling back to `process.env`.
- **`argv` bounds & visibility**: `validateArgv(argv)` enforces a dense string
  array with `<= 256` items, `<= 8_192` UTF-8 bytes total, no NUL bytes, valid
  Unicode, and `<= 9_216` bytes compact JSON. `argv` is **visible to
  same-instance clients** and **must not carry secrets**.
