import type { Readable } from "node:stream";

// ── Shared Primitives (ABI §3) ────────────────────────────────────────────────

export type Cid = string;
export type Id = string;
export type RootId = "main" | Id;
export type U64 = string;
export type Time = string;
export type BytesBase64Url = string;
export type Path = string;
export type Cursor = string;
export type KeyId = string;
export type SignedJws = string;
export type SemVer = string;
export type Empty = Record<string, never>;

// ── Kernel Domain (ABI §3) ────────────────────────────────────────────────────

export interface ImplementationInfo {
  name: string;
  version: SemVer;
}

export interface KernelInfo {
  cursor: Cursor;
  abiVersion: "2.0.0";
  implementation: ImplementationInfo;
  deviceId: Id;
}

export interface Root {
  rootId: RootId;
  headCid: Cid;
  expiresAt: Time | null;
}

export interface RootSnapshot extends Root {
  cursor: Cursor;
}

export interface RootListResponse {
  roots: Root[];
  cursor: Cursor;
}

export interface RootCreateRequest {
  initialCid: Cid | null;
  ttlMs: number | null;
}

export interface RootIdRequest { rootId: RootId }
export interface RootRenewRequest extends RootIdRequest { ttlMs: number }

export type Target =
  | { rootId: RootId; path: Path; cid?: never }
  | { cid: Cid; path: Path; rootId?: never };

export interface GcReport {
  generation: U64;
  markedBlocks: U64;
  sweptBlocks: U64;
  reclaimedBytes: U64;
  skippedNewBlocks: U64;
}
// ── Content Domain (ABI §4) ───────────────────────────────────────────────────

export interface Manifest {
  title: string;
  description: string;
  entry: string;
  type: string;
  preview: string | null;
}

export type NodeKind = "file" | "block" | "directory" | "bundle";

export type Node =
  | { kind: "file"; size: U64 }
  | { kind: "block"; codec: "raw"; size: U64 }
  | { kind: "directory"; entries: U64; invalidManifest: boolean }
  | {
      kind: "bundle";
      entries: U64;
      tid: Cid;
      manifestCid: Cid;
      manifest: Manifest;
    };

export interface Inspection {
  rootCid: Cid;
  cid: Cid;
  node: Node;
}

export interface Entry {
  name: string;
  cid: Cid;
  kind: NodeKind;
}

export interface Page {
  rootCid: Cid;
  cid: Cid;
  entries: Entry[];
  next: string | null;
}

export interface Receipt {
  cid: Cid;
  protectedUntil: Time;
}

export type Presence = "missing" | "partial" | "complete";

export interface Availability {
  states: Presence[];
  protectedUntil: Time;
}

export type Condition =
  | { kind: "any" }
  | { kind: "absent" }
  | { kind: "equal"; cid: Cid };

export type Change =
  | { kind: "bind"; path: Path; cid: Cid; expect: Condition }
  | { kind: "remove"; path: Path; expect: Condition };

export interface ContentInspectRequest {
  target: Target;
}

export interface ContentListRequest {
  target: Target;
  after: string | null;
  limit: number;
}

export interface ContentProbeRequest {
  cids: Cid[];
}

export interface ContentCommitRequest {
  rootId: RootId;
  expectedHead: Cid | null;
  changes: Change[];
}

export interface ContentCommitResponse {
  rootId: RootId;
  headCid: Cid;
  cursor: Cursor;
  previousHead: Cid;
}

// ── Data Plane (ABI §4.3) ─────────────────────────────────────────────────────

export type ByteRange =
  | { start: number | bigint; end?: number | bigint }
  | { suffix: number | bigint };

export interface DownloadFileOptions {
  target: Target;
  range?: ByteRange | string;
  signal?: AbortSignal;
}

export interface DownloadFileResult {
  status: 200 | 206;
  rootCid: Cid;
  nodeCid: Cid;
  etag: string;
  acceptRanges: string;
  contentLength: number;
  contentRange: string | null;
  stream: Readable;
}

export interface DownloadCarOptions {
  target: Target;
  signal?: AbortSignal;
}

export interface DownloadCarResult {
  rootCid: Cid;
  nodeCid: Cid;
  stream: Readable;
}

// ── Session Domain (ABI §5) ───────────────────────────────────────────────────

export type Exit =
  | { kind: "code"; code: number }
  | { kind: "signal"; signal: number }
  | { kind: "killed" }
  | { kind: "unknown" };

export type State =
  | { kind: "running" }
  | { kind: "stopping" }
  | { kind: "exited"; endedAt: Time; exit: Exit };

export interface Process {
  sessionId: Id;
  appCid: Cid;
  argv: string[];
  startedAt: Time;
  state: State;
}

export interface Snapshot {
  process: Process;
  cursor: Cursor;
}

export interface Payload {
  data: BytesBase64Url;
}

export interface LogWindow {
  first: U64;
  next: U64;
  end: U64;
  data: BytesBase64Url;
  cursor: Cursor;
}

export interface SessionStartRequest {
  appCid: Cid;
  argv: string[];
}

export interface SessionIdRequest {
  sessionId: Id;
}

export interface SessionListResponse {
  processes: Process[];
  cursor: Cursor;
}

export interface SessionRequestParams {
  sessionId: Id;
  payload: Payload;
  timeoutMilliseconds: number;
}

export interface SessionNotifyRequest {
  sessionId: Id;
  payload: Payload;
}

export interface SessionReadLogsRequest {
  sessionId: Id;
  offset: U64 | null;
  limit: number;
}

// ── Trust Domain (ABI §7) ─────────────────────────────────────────────────────

export interface PublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  x: BytesBase64Url;
}

export interface Header {
  alg: "EdDSA";
  kid: KeyId;
  typ: "ipab-roster-v1+jws" | "ipab-decision-v1+jws";
}

export interface Member {
  deviceId: Id;
  key: PublicJwk;
}

export interface Roster {
  root: KeyId;
  generation: U64;
  epoch: U64;
  members: Member[];
}

export type Decision =
  | {
      root: KeyId;
      epoch: U64;
      appCid: Cid;
      deviceId: Id | null;
      action: "revoke";
      counter: U64;
    }
  | {
      root: KeyId;
      epoch: U64;
      appCid: Cid;
      deviceId: Id | null;
      action: "approve";
      counter: U64;
      barrier: BytesBase64Url;
    };

export interface Authority {
  root: KeyId;
  generation: U64;
  epoch: U64;
  roster: SignedJws | null;
}

export interface Verdict {
  trusted: boolean;
  epoch: U64;
  barrier: BytesBase64Url;
}

export interface Evidence {
  epoch: U64;
  records: SignedJws[];
  next: KeyId | null;
  revision: U64;
}

export interface TrustInstallRequest {
  roster: SignedJws;
}

export interface TrustEvaluateRequest {
  appCid: Cid;
  deviceId: Id;
}

export interface TrustApplyRequest {
  decision: SignedJws;
}

export interface TrustApplyResponse {
  changed: boolean;
}

export interface TrustListRequest {
  appCid: Cid;
  deviceId: Id | null;
  after: KeyId | null;
  limit: number;
}

// ── Events Domain (ABI §6) ────────────────────────────────────────────────────

export type EventName =
  | "content.headChanged"
  | "session.stateChanged"
  | "session.message"
  | "session.log"
  | "trust.changed"
  | "events.checkpoint";

export interface HeadChangedEvent {
  rootId: RootId;
  previousHead: Cid;
  headCid: Cid;
}

export interface SessionMessageEvent {
  sessionId: Id;
  payload: Payload;
}

export interface SessionLogEvent {
  sessionId: Id;
  offset: U64;
  data: BytesBase64Url;
}

export interface TrustChangedEvent {
  revision: U64;
  epoch: U64;
  generation: U64;
}

export type KernelSseEvent =
  | { id: Cursor; event: "content.headChanged"; data: HeadChangedEvent }
  | { id: Cursor; event: "session.stateChanged"; data: Process }
  | { id: Cursor; event: "session.message"; data: SessionMessageEvent }
  | { id: Cursor; event: "session.log"; data: SessionLogEvent }
  | { id: Cursor; event: "trust.changed"; data: TrustChangedEvent }
  | { id: Cursor; event: "events.checkpoint"; data: Empty };

export interface SubscribeEventsOptions {
  topics: readonly string[];
  sessions: readonly string[];
  roots: readonly string[];
  lastEventId?: Cursor;
  signal?: AbortSignal;
}

export interface ControlOperations {
  "kernel.ping": [Empty, Empty];
  "kernel.inspect": [Empty, KernelInfo];
  "root.create": [RootCreateRequest, RootSnapshot];
  "root.inspect": [RootIdRequest, RootSnapshot];
  "root.list": [Empty, RootListResponse];
  "root.renew": [RootRenewRequest, RootSnapshot];
  "root.delete": [RootIdRequest, Empty];
  "content.inspect": [ContentInspectRequest, Inspection];
  "content.list": [ContentListRequest, Page];
  "content.commit": [ContentCommitRequest, ContentCommitResponse];
  "content.probe": [ContentProbeRequest, Availability];
  "gc.run": [Empty, GcReport];
  "session.start": [SessionStartRequest, Snapshot];
  "session.inspect": [SessionIdRequest, Snapshot];
  "session.list": [Empty, SessionListResponse];
  "session.stop": [SessionIdRequest, Snapshot];
  "session.kill": [SessionIdRequest, Snapshot];
  "session.request": [SessionRequestParams, Payload];
  "session.notify": [SessionNotifyRequest, Empty];
  "session.readLogs": [SessionReadLogsRequest, LogWindow];
  "trust.inspect": [Empty, Authority];
  "trust.install": [TrustInstallRequest, Authority];
  "trust.evaluate": [TrustEvaluateRequest, Verdict];
  "trust.apply": [TrustApplyRequest, TrustApplyResponse];
  "trust.list": [TrustListRequest, Evidence];
}
