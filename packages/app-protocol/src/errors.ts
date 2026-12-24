export type AppProtocolErrorCode =
  | "FRAME_TOO_LARGE"
  | "INVALID_LINE"
  | "INVALID_UTF8"
  | "INVALID_JSON"
  | "DUPLICATE_KEY"
  | "INVALID_SHAPE"
  | "INVALID_KIND"
  | "INVALID_ID"
  | "INVALID_BASE64URL"
  | "PAYLOAD_TOO_LARGE"
  | "MISSING_ENDPOINT"
  | "INVALID_ENDPOINT"
  | "INVALID_ARGV"
  | "ARGV_TOO_MANY"
  | "ARGV_TOO_LARGE"
  | "ARGV_JSON_TOO_LARGE";

const ERROR_MESSAGES: Readonly<Record<AppProtocolErrorCode, string>> = {
  FRAME_TOO_LARGE: "Frame exceeds maximum allowed byte length.",
  INVALID_LINE: "Frame must be a single non-empty LF-terminated NDJSON line.",
  INVALID_UTF8: "Frame contains invalid UTF-8 or a leading BOM.",
  INVALID_JSON: "Frame contains invalid JSON or a lone surrogate.",
  DUPLICATE_KEY: "Frame JSON object contains duplicate keys.",
  INVALID_SHAPE: "Value does not match the expected protocol object shape.",
  INVALID_KIND: "Frame kind is unknown or invalid for this direction.",
  INVALID_ID: "Frame id must be a canonical lowercase UUIDv4.",
  INVALID_BASE64URL:
    "Payload data must be canonical unpadded RFC 4648 base64url.",
  PAYLOAD_TOO_LARGE: "Decoded payload exceeds maximum allowed byte length.",
  MISSING_ENDPOINT: "Kernel endpoint environment variable is missing.",
  INVALID_ENDPOINT: "Kernel endpoint environment variable is invalid.",
  INVALID_ARGV: "Session argv must be a dense array of valid strings.",
  ARGV_TOO_MANY: "Session argv exceeds maximum item count.",
  ARGV_TOO_LARGE: "Session argv exceeds maximum UTF-8 byte length.",
  ARGV_JSON_TOO_LARGE: "Session argv exceeds maximum compact JSON byte length.",
};

export class AppProtocolError extends Error {
  readonly code: AppProtocolErrorCode;

  constructor(code: AppProtocolErrorCode) {
    super(ERROR_MESSAGES[code]);
    this.name = "AppProtocolError";
    this.code = code;
  }
}
