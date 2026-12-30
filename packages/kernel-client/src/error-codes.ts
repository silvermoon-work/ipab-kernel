export const ROOT_GC_ERRORS = {
  "root.notFound": 404,
  "root.immutable": 409,
  "root.limit": 429,
  "root.busy": 429,
  "gc.disabled": 403,
  "gc.busy": 409,
} as const;

export const ERROR_CODE_HTTP_STATUS = Object.freeze({
  "protocol.invalidRequest": 400,
  "protocol.invalidRange": 400,
  "trust.invalidSignature": 403,
  "trust.untrusted": 403,
  "protocol.unknownRoute": 404,
  "content.notFound": 404,
  "session.notFound": 404,
  "protocol.wrongMethod": 405,
  "protocol.timeout": 408,
  "content.headConflict": 409,
  "content.pathConflict": 409,
  "content.incomplete": 409,
  "session.notRunning": 409,
  "events.invalidCursor": 409,
  "trust.generationConflict": 409,
  "trust.epochConflict": 409,
  "trust.counterConflict": 409,
  "protocol.tooLarge": 413,
  "protocol.unsupportedMedia": 415,
  "content.unsatisfiedRange": 416,
  "content.wrongKind": 422,
  "content.invalidGraph": 422,
  "content.digestMismatch": 422,
  "session.invalidProgram": 422,
  "session.invalidOffset": 422,
  "trust.invalidCredential": 422,
  "protocol.headersTooLarge": 431,
  "kernel.internalError": 500,
  "storage.failure": 500,
  "session.startFailed": 502,
  "session.channelFailed": 502,
  "kernel.busy": 503,
  "trust.unavailable": 503,
  "session.timeout": 504,
  "storage.full": 507,
  ...ROOT_GC_ERRORS,
});

export type ErrorCode = keyof typeof ERROR_CODE_HTTP_STATUS;
export const isErrorCode = (code: unknown): code is ErrorCode =>
  typeof code === "string" && Object.hasOwn(ERROR_CODE_HTTP_STATUS, code);
export const ERROR_CODES: readonly ErrorCode[] = Object.freeze(
  Object.keys(ERROR_CODE_HTTP_STATUS).filter(isErrorCode)
);
