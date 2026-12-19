//! Offline two-tier Ed25519 JWK/JWS trust verifier (`Roster` generation/epoch + causal `barrier`).

pub mod barrier;
pub mod db;
pub mod decision;
pub mod error;
pub mod jcs;
pub mod jws;
pub mod roster;

use std::path::{Path, PathBuf};

pub use ipab_protocol::ABI_VERSION;

pub use barrier::{
    barrier_jcs, compute_barrier, compute_barrier_with_jcs, RevocationEntry, EMPTY_BARRIER_B64,
};
pub use db::{TrustDb, TRUST_DB_FILENAME};
pub use decision::{compare_decision_counter, validate_decision_against_roster, DecisionOutcome};
pub use error::{TrustError, TrustResult};
pub use jcs::{canonicalize_json, canonicalize_json_digest};
pub use jws::{
    jwk_thumbprint, parse_and_verify_roster_jws, parse_decision_jws_raw, parse_public_jwk_strict,
    validate_public_jwk, verify_decision_jws, verify_ed25519,
};
pub use roster::{validate_roster_transition, RosterTransition};

use ipab_protocol::{
    Authority, Cid, Evidence, Id, KeyId, PublicJwk, TrustApplyRequest, TrustApplyResponse,
    TrustEvaluateRequest, TrustInstallRequest, TrustListRequest, Verdict, U64,
};

/// Internal write-path metadata captured atomically from the same durable SQLite transaction
/// as a `trust.install` or `trust.apply` operation (ABI §6 & §7).
///
/// Not exposed in any public HTTP/JSON-RPC response body; used by `ipab-kernel` to
/// synchronously publish `trust.changed` under the shared `TrustGate` serialization lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrustWriteOutcome {
    pub changed: bool,
    pub revision: u64,
    pub epoch: u64,
    pub generation: u64,
}

/// Default reserved write headroom for revocations (1 MiB).
pub const DEFAULT_REVOCATION_RESERVE_BYTES: u64 = 1024 * 1024;

/// Configuration for opening an isolated [`TrustStore`].
#[derive(Debug, Clone)]
pub struct TrustConfig {
    /// Physically isolated directory for trust state (must be outside content store).
    pub trust_dir: PathBuf,
    /// Configured read-only cold owner root public JWK.
    pub root_jwk: PublicJwk,
    /// Whether explicit first-time initialization is permitted when no trust DB exists yet.
    /// When `false`, a missing database fails closed with `trust.unavailable` (503).
    pub init_if_missing: bool,
    /// Optional general write capacity cap in bytes (excluding revocation reserve) for quota enforcement.
    pub max_general_bytes: Option<u64>,
    /// Reserved capacity headroom in bytes dedicated to durable revocation writes.
    pub revocation_reserve_bytes: u64,
}

impl TrustConfig {
    /// Create a configuration for explicit first initialization or reopening an existing trust store.
    pub fn new(trust_dir: impl Into<PathBuf>, root_jwk: PublicJwk) -> Self {
        Self {
            trust_dir: trust_dir.into(),
            root_jwk,
            init_if_missing: true,
            max_general_bytes: None,
            revocation_reserve_bytes: DEFAULT_REVOCATION_RESERVE_BYTES,
        }
    }

    /// Create a configuration that requires an existing initialized trust database (fails closed if missing).
    pub fn open_existing(trust_dir: impl Into<PathBuf>, root_jwk: PublicJwk) -> Self {
        Self {
            trust_dir: trust_dir.into(),
            root_jwk,
            init_if_missing: false,
            max_general_bytes: None,
            revocation_reserve_bytes: DEFAULT_REVOCATION_RESERVE_BYTES,
        }
    }

    /// Load the read-only cold owner root public JWK from a file path.
    pub fn from_root_jwk_file(
        trust_dir: impl Into<PathBuf>,
        root_jwk_path: impl AsRef<Path>,
        init_if_missing: bool,
    ) -> TrustResult<Self> {
        let root_path = root_jwk_path.as_ref();
        let meta = std::fs::metadata(root_path).map_err(|_| {
            TrustError::unavailable(
                "configured trust root public JWK file is missing or unreadable; \
                 provision a read-only external Ed25519 public JWK via --trust-root <PATH>",
            )
        })?;
        if !meta.is_file() {
            return Err(TrustError::unavailable(
                "configured trust root path must be a regular read-only public JWK file",
            ));
        }
        #[cfg(windows)]
        if !meta.permissions().readonly() {
            return Err(TrustError::unavailable(
                "trust root must be a read-only public JWK file with restricted user permissions",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.mode() & 0o777 != 0o400 || meta.nlink() != 1 {
                return Err(TrustError::unavailable(
                    "trust root must be a private read-only file (chmod 0400) without hard links",
                ));
            }
        }
        let bytes = std::fs::read(root_path).map_err(|_| {
            TrustError::unavailable(
                "unable to read configured trust root public JWK file; verify file permissions",
            )
        })?;
        let root_jwk = parse_public_jwk_strict(&bytes).map_err(|_| {
            TrustError::unavailable(
                "configured trust root public JWK file is invalid or corrupt; \
                 provide a valid Ed25519 public JWK (kty=OKP, crv=Ed25519, 32-byte x, no private key)",
            )
        })?;
        Ok(Self {
            trust_dir: trust_dir.into(),
            root_jwk,
            init_if_missing,
            max_general_bytes: None,
            revocation_reserve_bytes: DEFAULT_REVOCATION_RESERVE_BYTES,
        })
    }

    /// Load the read-only cold owner root public JWK from an external file path,
    /// enforcing physical isolation outside `forbidden_content_dir`.
    pub fn from_external_root_jwk_file(
        trust_dir: impl Into<PathBuf>,
        root_jwk_path: impl AsRef<Path>,
        forbidden_content_dir: impl AsRef<Path>,
        init_if_missing: bool,
    ) -> TrustResult<Self> {
        let root_path = root_jwk_path.as_ref();
        let canon_root = std::fs::canonicalize(root_path).map_err(|_| {
            TrustError::unavailable(
                "configured trust root public JWK file is missing or unreadable; \
                 provision a read-only external Ed25519 public JWK via --trust-root <PATH>",
            )
        })?;
        let forbidden = forbidden_content_dir.as_ref();
        let canon_forbidden = std::fs::canonicalize(forbidden)
            .map_err(|_| TrustError::unavailable("cannot verify content state isolation"))?;
        if canon_root.starts_with(canon_forbidden) {
            return Err(TrustError::unavailable(
                "trust root public JWK file must reside outside the content state directory \
                 for physical isolation",
            ));
        }
        Self::from_root_jwk_file(trust_dir, &canon_root, init_if_missing)
    }
}

/// Clean boundary trait for trust operations consumed by `ipab-session` and `ipab-kernel`.
pub trait TrustAuthority: Send + Sync {
    /// `trust.inspect` (§7.2).
    fn inspect(&self) -> TrustResult<Authority>;

    /// `trust.install` (§7.2) with protocol-parsed `Signed` credential.
    fn install(&self, request: &TrustInstallRequest) -> TrustResult<Authority>;

    /// `trust.install` (§7.2) accepting a raw JWS string for full credential validation.
    fn install_raw(&self, raw_jws: &str) -> TrustResult<Authority>;

    /// `trust.evaluate` (§7.2).
    fn evaluate(&self, request: &TrustEvaluateRequest) -> TrustResult<Verdict>;

    /// `trust.apply` (§7.2) with protocol-parsed `Signed` credential.
    fn apply(&self, request: &TrustApplyRequest) -> TrustResult<TrustApplyResponse>;

    /// `trust.apply` (§7.2) accepting a raw JWS string for full credential validation.
    fn apply_raw(&self, raw_jws: &str) -> TrustResult<TrustApplyResponse>;

    /// `trust.list` (§7.2).
    fn list(&self, request: &TrustListRequest) -> TrustResult<Evidence>;

    /// Launch-time final trust verification for the local device (§7.2, D-12).
    ///
    /// Returns `Ok(Verdict)` only when `trusted == true`; returns `Err(TrustError)` with
    /// `ErrorCode::TrustUntrusted` (403) when untrusted, or `ErrorCode::TrustUnavailable` (503)
    /// if trust state cannot be reliably read.
    fn authorize_launch(&self, app_cid: &Cid, local_device_id: &Id) -> TrustResult<Verdict>;
}

/// Physically isolated, fail-closed offline two-tier trust store (§7).
#[derive(Debug)]
pub struct TrustStore {
    config: TrustConfig,
    root_id: KeyId,
    db: TrustDb,
}

impl TrustStore {
    /// Open (or explicitly initialize) the isolated trust store.
    pub fn open(config: TrustConfig) -> TrustResult<Self> {
        let root_id = jwk_thumbprint(&config.root_jwk)?;
        let db = TrustDb::open(&config.trust_dir, config.init_if_missing)?;
        db.ensure_root(&root_id, &config.root_jwk)?;
        Ok(Self {
            config,
            root_id,
            db,
        })
    }

    /// Perform an explicit offline cold-root rotation on an existing isolated trust database,
    /// pairing the replacement Ed25519 public root JWK with a new signed `Roster` epoch (T07).
    pub fn rotate_root(
        trust_dir: impl AsRef<Path>,
        new_root_jwk: &PublicJwk,
        new_roster_jws: &str,
    ) -> TrustResult<Authority> {
        let new_root_id = jwk_thumbprint(new_root_jwk)?;
        let parsed = parse_and_verify_roster_jws(new_roster_jws, new_root_jwk, &new_root_id)?;
        let db = TrustDb::open(trust_dir.as_ref(), false)?;
        db.rotate_root(&parsed, &new_root_id)
    }

    /// Path to the physically isolated trust directory.
    pub fn trust_dir(&self) -> &Path {
        &self.config.trust_dir
    }

    /// Path to the isolated trust SQLite database file.
    pub fn db_path(&self) -> &Path {
        self.db.db_path()
    }

    /// RFC 7638 thumbprint (`KeyId`) of the configured cold owner root.
    pub fn root_key_id(&self) -> &KeyId {
        &self.root_id
    }

    /// Current persistent local revision counter.
    pub fn revision(&self) -> TrustResult<U64> {
        self.db.revision()
    }

    /// `trust.inspect` (§7.2).
    pub fn inspect(&self) -> TrustResult<Authority> {
        <Self as TrustAuthority>::inspect(self)
    }

    /// `trust.install` (§7.2).
    pub fn install(&self, request: &TrustInstallRequest) -> TrustResult<Authority> {
        <Self as TrustAuthority>::install(self, request)
    }

    /// `trust.install` (§7.2) from a raw compact JWS string.
    pub fn install_raw(&self, raw_jws: &str) -> TrustResult<Authority> {
        <Self as TrustAuthority>::install_raw(self, raw_jws)
    }

    /// Internal write path for `trust.install` returning both the public `Authority`
    /// and atomic transaction metadata (`TrustWriteOutcome`) for `trust.changed` publication.
    pub fn install_with_outcome(
        &self,
        request: &TrustInstallRequest,
    ) -> TrustResult<(Authority, TrustWriteOutcome)> {
        self.install_raw_with_outcome(request.roster.as_str())
    }

    /// Internal write path for raw `trust.install` returning both the public `Authority`
    /// and atomic transaction metadata (`TrustWriteOutcome`).
    pub fn install_raw_with_outcome(
        &self,
        raw_jws: &str,
    ) -> TrustResult<(Authority, TrustWriteOutcome)> {
        let parsed = parse_and_verify_roster_jws(raw_jws, &self.config.root_jwk, &self.root_id)?;
        self.db.install_with_outcome(&parsed, &self.root_id)
    }

    /// `trust.evaluate` (§7.2).
    pub fn evaluate(&self, request: &TrustEvaluateRequest) -> TrustResult<Verdict> {
        <Self as TrustAuthority>::evaluate(self, request)
    }

    /// `trust.apply` (§7.2).
    pub fn apply(&self, request: &TrustApplyRequest) -> TrustResult<TrustApplyResponse> {
        <Self as TrustAuthority>::apply(self, request)
    }

    /// `trust.apply` (§7.2) from a raw compact JWS string.
    pub fn apply_raw(&self, raw_jws: &str) -> TrustResult<TrustApplyResponse> {
        <Self as TrustAuthority>::apply_raw(self, raw_jws)
    }

    /// Internal write path for `trust.apply` returning both the public `TrustApplyResponse`
    /// and atomic transaction metadata (`TrustWriteOutcome`) for `trust.changed` publication.
    pub fn apply_with_outcome(
        &self,
        request: &TrustApplyRequest,
    ) -> TrustResult<(TrustApplyResponse, TrustWriteOutcome)> {
        self.apply_raw_with_outcome(request.decision.as_str())
    }

    /// Internal write path for raw `trust.apply` returning both the public `TrustApplyResponse`
    /// and atomic transaction metadata (`TrustWriteOutcome`).
    pub fn apply_raw_with_outcome(
        &self,
        raw_jws: &str,
    ) -> TrustResult<(TrustApplyResponse, TrustWriteOutcome)> {
        let parsed = parse_decision_jws_raw(raw_jws)?;
        self.db.apply_with_outcome(
            &parsed,
            &self.root_id,
            self.config.max_general_bytes,
            self.config.revocation_reserve_bytes,
        )
    }

    /// `trust.list` (§7.2).
    pub fn list(&self, request: &TrustListRequest) -> TrustResult<Evidence> {
        <Self as TrustAuthority>::list(self, request)
    }

    /// Launch-time final trust verification for the local device (§7.2, D-12).
    pub fn authorize_launch(&self, app_cid: &Cid, local_device_id: &Id) -> TrustResult<Verdict> {
        <Self as TrustAuthority>::authorize_launch(self, app_cid, local_device_id)
    }
}

impl TrustAuthority for TrustStore {
    fn inspect(&self) -> TrustResult<Authority> {
        self.db.inspect()
    }

    fn install(&self, request: &TrustInstallRequest) -> TrustResult<Authority> {
        self.install_raw(request.roster.as_str())
    }

    fn install_raw(&self, raw_jws: &str) -> TrustResult<Authority> {
        self.install_raw_with_outcome(raw_jws).map(|(auth, _)| auth)
    }

    fn evaluate(&self, request: &TrustEvaluateRequest) -> TrustResult<Verdict> {
        self.db.evaluate(request)
    }

    fn apply(&self, request: &TrustApplyRequest) -> TrustResult<TrustApplyResponse> {
        self.apply_raw(request.decision.as_str())
    }

    fn apply_raw(&self, raw_jws: &str) -> TrustResult<TrustApplyResponse> {
        self.apply_raw_with_outcome(raw_jws).map(|(resp, _)| resp)
    }

    fn list(&self, request: &TrustListRequest) -> TrustResult<Evidence> {
        self.db.list(request)
    }

    fn authorize_launch(&self, app_cid: &Cid, local_device_id: &Id) -> TrustResult<Verdict> {
        let verdict = self.evaluate(&TrustEvaluateRequest {
            app_cid: app_cid.clone(),
            device_id: local_device_id.clone(),
        })?;
        if verdict.trusted {
            Ok(verdict)
        } else {
            Err(TrustError::untrusted(
                "application is not trusted for the local device",
            ))
        }
    }
}
