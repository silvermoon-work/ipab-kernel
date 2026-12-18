//! ABI §7 Trust wire types and JWS Compact structural parser.

use std::collections::HashSet;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{ErrorCode, ProtocolError};
use crate::json::from_slice_strict;
use crate::primitives::{Bytes, Cid, Empty, Id, UInt, U64};
use crate::{MAX_JWS_BYTES, MAX_ROSTER_MEMBERS, MAX_TRUST_LIST_ISSUERS};

fn invalid_cred(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::TrustInvalidCredential, msg)
}

fn invalid_req(msg: impl Into<String>) -> ProtocolError {
    ProtocolError::new(ErrorCode::ProtocolInvalidRequest, msg)
}

/// RFC 7638 SHA-256 JWK thumbprint encoded as canonical unpadded base64url (32 decoded bytes) (§7).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId(String);

impl KeyId {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        let decoded = Bytes::from_base64url(s)?;
        if decoded.len() != 32 {
            return Err(invalid_req("KeyId must decode to exactly 32 bytes"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn decode_bytes(&self) -> Result<[u8; 32], ProtocolError> {
        let decoded = Bytes::from_base64url(&self.0)?;
        decoded
            .as_slice()
            .try_into()
            .map_err(|_| invalid_req("KeyId must decode to 32 bytes"))
    }
}

impl Serialize for KeyId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for KeyId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        KeyId::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn split_jws_compact(s: &str) -> Result<(&str, &str, &str), ProtocolError> {
    if s.len() > MAX_JWS_BYTES {
        return Err(invalid_cred("compact JWS exceeds 64 KiB"));
    }
    let mut parts = s.split('.');
    let h = parts
        .next()
        .ok_or_else(|| invalid_cred("missing JWS header"))?;
    let p = parts
        .next()
        .ok_or_else(|| invalid_cred("missing JWS payload"))?;
    let sig = parts
        .next()
        .ok_or_else(|| invalid_cred("missing JWS signature"))?;
    if parts.next().is_some() {
        return Err(invalid_cred("compact JWS must have exactly 3 segments"));
    }
    if h.is_empty() || p.is_empty() || sig.is_empty() {
        return Err(invalid_cred("compact JWS segments must be non-empty"));
    }
    Ok((h, p, sig))
}

/// Compact JWS string (`<= 64 KiB`, three nonempty canonical unpadded base64url segments, 64-byte sig) (§7).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signed(String);

impl Signed {
    pub fn parse(s: &str) -> Result<Self, ProtocolError> {
        let (h, p, sig) = split_jws_compact(s)?;
        Bytes::from_base64url(h).map_err(|e| invalid_cred(e.message))?;
        Bytes::from_base64url(p).map_err(|e| invalid_cred(e.message))?;
        let sig_bytes = Bytes::from_base64url(sig).map_err(|e| invalid_cred(e.message))?;
        if sig_bytes.len() != 64 {
            return Err(invalid_cred("Ed25519 JWS signature must be 64 bytes"));
        }
        Ok(Self(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Signed {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Signed {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Signed::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// Closed Ed25519 public JWK `{kty:"OKP", crv:"Ed25519", x:Bytes(32)}` (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: Bytes,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicJwkWire {
    kty: String,
    crv: String,
    x: Bytes,
}

impl PublicJwk {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.kty != "OKP" || self.crv != "Ed25519" || self.x.len() != 32 {
            return Err(invalid_cred(
                "PublicJwk must have kty=\"OKP\", crv=\"Ed25519\", and 32-byte x",
            ));
        }
        Ok(())
    }
}

impl Serialize for PublicJwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        PublicJwkWire {
            kty: self.kty.clone(),
            crv: self.crv.clone(),
            x: self.x.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PublicJwk {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: PublicJwkWire = crate::json::object(deserializer)?;
        Ok(Self {
            kty: wire.kty,
            crv: wire.crv,
            x: wire.x,
        })
    }
}

/// Allowed JWS `typ` values (§7.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JwsTyp {
    Roster,
    Decision,
}

impl JwsTyp {
    pub fn as_str(&self) -> &'static str {
        match self {
            JwsTyp::Roster => "ipab-roster-v1+jws",
            JwsTyp::Decision => "ipab-decision-v1+jws",
        }
    }
}

impl Serialize for JwsTyp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for JwsTyp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "ipab-roster-v1+jws" => Ok(JwsTyp::Roster),
            "ipab-decision-v1+jws" => Ok(JwsTyp::Decision),
            _ => Err(serde::de::Error::custom(format!("invalid JWS typ: {s}"))),
        }
    }
}

/// Closed JWS protected header `{alg:"EdDSA", kid:KeyId, typ:...}` (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    pub alg: String,
    pub kid: KeyId,
    pub typ: JwsTyp,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct HeaderWire {
    alg: String,
    kid: KeyId,
    typ: JwsTyp,
}

impl Serialize for Header {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        HeaderWire {
            alg: self.alg.clone(),
            kid: self.kid.clone(),
            typ: self.typ,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Header {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: HeaderWire = crate::json::object(deserializer)?;
        if wire.alg != "EdDSA" {
            return Err(serde::de::Error::custom("JWS header alg must be \"EdDSA\""));
        }
        Ok(Self {
            alg: wire.alg,
            kid: wire.kid,
            typ: wire.typ,
        })
    }
}

/// Roster device membership entry (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub device_id: Id,
    pub key: PublicJwk,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct MemberWire {
    device_id: Id,
    key: PublicJwk,
}

impl Serialize for Member {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        MemberWire {
            device_id: self.device_id.clone(),
            key: self.key.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Member {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: MemberWire = crate::json::object(deserializer)?;
        Ok(Self {
            device_id: wire.device_id,
            key: wire.key,
        })
    }
}

/// Signed Roster payload (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    pub root: KeyId,
    pub generation: U64,
    pub epoch: U64,
    pub members: Vec<Member>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RosterWire {
    root: KeyId,
    generation: U64,
    epoch: U64,
    members: Vec<Member>,
}

impl Roster {
    /// Validate `1 <= epoch <= generation`, `<= 128` members, ASCII `deviceId` ordering,
    /// unique `deviceId`s and unique public keys.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.epoch.get() < 1 || self.epoch > self.generation {
            return Err(invalid_cred("Roster requires 1 <= epoch <= generation"));
        }
        if self.members.len() > MAX_ROSTER_MEMBERS {
            return Err(invalid_cred("Roster exceeds 128 members"));
        }
        let mut seen_keys = HashSet::with_capacity(self.members.len());
        let mut prev_id: Option<&str> = None;
        for m in &self.members {
            m.key.validate()?;
            let id = m.device_id.as_str();
            if let Some(prev) = prev_id {
                if id <= prev {
                    return Err(invalid_cred(
                        "Roster members must be in strict ASCII ascending deviceId order",
                    ));
                }
            }
            prev_id = Some(id);
            if !seen_keys.insert(m.key.x.as_slice()) {
                return Err(invalid_cred("Roster contains duplicate member public keys"));
            }
        }
        Ok(())
    }
}

impl Serialize for Roster {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        RosterWire {
            root: self.root.clone(),
            generation: self.generation,
            epoch: self.epoch,
            members: self.members.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Roster {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: RosterWire = crate::json::object(deserializer)?;
        Ok(Self {
            root: wire.root,
            generation: wire.generation,
            epoch: wire.epoch,
            members: wire.members,
        })
    }
}

/// Decision action variants (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionAction {
    Revoke { counter: U64 },
    Approve { counter: U64, barrier: Bytes },
}

/// Signed Decision payload (`Subject & (Revoke | Approve)`) (§7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decision {
    pub root: KeyId,
    pub epoch: U64,
    pub app_cid: Cid,
    pub device_id: Option<Id>,
    pub action: DecisionAction,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "camelCase", deny_unknown_fields)]
enum DecisionWire {
    #[serde(rename_all = "camelCase")]
    Revoke {
        root: KeyId,
        epoch: U64,
        app_cid: Cid,
        #[serde(default, with = "::serde_with::rust::double_option")]
        device_id: Option<Option<Id>>,
        counter: U64,
    },
    #[serde(rename_all = "camelCase")]
    Approve {
        root: KeyId,
        epoch: U64,
        app_cid: Cid,
        #[serde(default, with = "::serde_with::rust::double_option")]
        device_id: Option<Option<Id>>,
        counter: U64,
        barrier: Bytes,
    },
}

impl Decision {
    /// Validate positive counter (`>= 1`), positive epoch (`>= 1`), and 32-byte approval barrier.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.epoch.get() < 1 {
            return Err(invalid_cred("Decision epoch must be >= 1"));
        }
        match &self.action {
            DecisionAction::Revoke { counter } => {
                if counter.get() < 1 {
                    return Err(invalid_cred("Decision counter must be >= 1"));
                }
            }
            DecisionAction::Approve { counter, barrier } => {
                if counter.get() < 1 {
                    return Err(invalid_cred("Decision counter must be >= 1"));
                }
                if barrier.len() != 32 {
                    return Err(invalid_cred("Decision approval barrier must be 32 bytes"));
                }
            }
        }
        Ok(())
    }
}

impl Serialize for Decision {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match &self.action {
            DecisionAction::Revoke { counter } => DecisionWire::Revoke {
                root: self.root.clone(),
                epoch: self.epoch,
                app_cid: self.app_cid.clone(),
                device_id: Some(self.device_id.clone()),
                counter: *counter,
            },
            DecisionAction::Approve { counter, barrier } => DecisionWire::Approve {
                root: self.root.clone(),
                epoch: self.epoch,
                app_cid: self.app_cid.clone(),
                device_id: Some(self.device_id.clone()),
                counter: *counter,
                barrier: barrier.clone(),
            },
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Decision {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: DecisionWire = crate::json::object(deserializer)?;
        Ok(match wire {
            DecisionWire::Revoke {
                root,
                epoch,
                app_cid,
                device_id,
                counter,
            } => Decision {
                root,
                epoch,
                app_cid,
                device_id: device_id.ok_or_else(|| serde::de::Error::missing_field("deviceId"))?,
                action: DecisionAction::Revoke { counter },
            },
            DecisionWire::Approve {
                root,
                epoch,
                app_cid,
                device_id,
                counter,
                barrier,
            } => Decision {
                root,
                epoch,
                app_cid,
                device_id: device_id.ok_or_else(|| serde::de::Error::missing_field("deviceId"))?,
                action: DecisionAction::Approve { counter, barrier },
            },
        })
    }
}

/// Structurally parsed JWS preserving original ASCII signing input and compact text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedJws<T> {
    pub header: Header,
    pub payload: T,
    pub signature: Bytes,
    pub signing_input: String,
    pub compact: Signed,
}

fn parse_jws_parts(signed: &Signed) -> Result<(Header, Bytes, Bytes, String), ProtocolError> {
    let (h_b64, p_b64, sig_b64) = split_jws_compact(signed.as_str())?;
    let h_bytes = Bytes::from_base64url(h_b64).map_err(|e| invalid_cred(e.message))?;
    let p_bytes = Bytes::from_base64url(p_b64).map_err(|e| invalid_cred(e.message))?;
    let sig = Bytes::from_base64url(sig_b64).map_err(|e| invalid_cred(e.message))?;
    if sig.len() != 64 {
        return Err(invalid_cred("JWS signature must be 64 bytes"));
    }
    let header: Header =
        from_slice_strict(h_bytes.as_slice()).map_err(|e| invalid_cred(e.message))?;
    let signing_input = format!("{h_b64}.{p_b64}");
    Ok((header, p_bytes, sig, signing_input))
}

/// Parse and structurally validate a Roster JWS (does NOT verify cryptographic signature).
pub fn parse_roster_jws(signed: &Signed) -> Result<ParsedJws<Roster>, ProtocolError> {
    let (header, p_bytes, signature, signing_input) = parse_jws_parts(signed)?;
    if header.typ != JwsTyp::Roster {
        return Err(invalid_cred("expected Roster JWS typ"));
    }
    let payload: Roster =
        from_slice_strict(p_bytes.as_slice()).map_err(|e| invalid_cred(e.message))?;
    if header.kid != payload.root {
        return Err(invalid_cred("Roster header kid must match payload root"));
    }
    payload.validate()?;
    Ok(ParsedJws {
        header,
        payload,
        signature,
        signing_input,
        compact: signed.clone(),
    })
}

/// Parse and structurally validate a Decision JWS (does NOT verify cryptographic signature).
pub fn parse_decision_jws(signed: &Signed) -> Result<ParsedJws<Decision>, ProtocolError> {
    let (header, p_bytes, signature, signing_input) = parse_jws_parts(signed)?;
    if header.typ != JwsTyp::Decision {
        return Err(invalid_cred("expected Decision JWS typ"));
    }
    let payload: Decision =
        from_slice_strict(p_bytes.as_slice()).map_err(|e| invalid_cred(e.message))?;
    payload.validate()?;
    Ok(ParsedJws {
        header,
        payload,
        signature,
        signing_input,
        compact: signed.clone(),
    })
}

/// Response for `trust.inspect` and `trust.install` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    pub root: KeyId,
    pub generation: U64,
    pub epoch: U64,
    pub roster: Option<Signed>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AuthorityWire {
    root: KeyId,
    generation: U64,
    epoch: U64,
    #[serde(default, with = "::serde_with::rust::double_option")]
    roster: Option<Option<Signed>>,
}

impl Authority {
    /// Validate structural invariants (no-roster `("0","0",null)` or installed roster consistency).
    pub fn validate(&self) -> Result<(), ProtocolError> {
        match &self.roster {
            None => {
                if self.generation != U64::ZERO || self.epoch != U64::ZERO {
                    return Err(invalid_cred(
                        "Authority without roster must have generation=0 and epoch=0",
                    ));
                }
                Ok(())
            }
            Some(signed) => {
                let parsed = parse_roster_jws(signed)?;
                if parsed.payload.root != self.root
                    || parsed.payload.generation != self.generation
                    || parsed.payload.epoch != self.epoch
                {
                    return Err(invalid_cred(
                        "Authority fields do not match embedded Roster payload",
                    ));
                }
                Ok(())
            }
        }
    }
}

impl Serialize for Authority {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        AuthorityWire {
            root: self.root.clone(),
            generation: self.generation,
            epoch: self.epoch,
            roster: Some(self.roster.clone()),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Authority {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: AuthorityWire = crate::json::object(deserializer)?;
        let roster = wire
            .roster
            .ok_or_else(|| serde::de::Error::missing_field("roster"))?;
        Ok(Self {
            root: wire.root,
            generation: wire.generation,
            epoch: wire.epoch,
            roster,
        })
    }
}

/// Response for `trust.evaluate` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    pub trusted: bool,
    pub epoch: U64,
    pub barrier: Bytes,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct VerdictWire {
    trusted: bool,
    epoch: U64,
    barrier: Bytes,
}

impl Verdict {
    pub fn validate(&self) -> Result<(), ProtocolError> {
        if self.barrier.len() != 32 {
            return Err(invalid_req("Verdict barrier must be 32 bytes"));
        }
        Ok(())
    }
}

impl Serialize for Verdict {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        VerdictWire {
            trusted: self.trusted,
            epoch: self.epoch,
            barrier: self.barrier.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Verdict {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: VerdictWire = crate::json::object(deserializer)?;
        Ok(Self {
            trusted: wire.trusted,
            epoch: wire.epoch,
            barrier: wire.barrier,
        })
    }
}

/// Response for `trust.list` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evidence {
    pub epoch: U64,
    pub records: Vec<Signed>,
    pub next: Option<KeyId>,
    pub revision: U64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EvidenceWire {
    epoch: U64,
    records: Vec<Signed>,
    #[serde(default, with = "::serde_with::rust::double_option")]
    next: Option<Option<KeyId>>,
    revision: U64,
}

impl Evidence {
    /// Check page scope and issuer order without verifying signatures or consulting a roster.
    pub fn validate_for(&self, request: &TrustListRequest) -> Result<(), ProtocolError> {
        request.validate()?;
        let mut previous = request.after.clone();
        let mut previous_revoke = false;
        let mut issuers = 0;
        for signed in &self.records {
            let parsed = parse_decision_jws(signed)?;
            let issuer = parsed.header.kid;
            let decision = parsed.payload;
            if decision.epoch != self.epoch
                || decision.app_cid != request.app_cid
                || decision.device_id != request.device_id
            {
                return Err(invalid_cred(
                    "Evidence decision outside requested scope or epoch",
                ));
            }
            let revoke = matches!(decision.action, DecisionAction::Revoke { .. });
            match previous.as_ref().map(|key| key.cmp(&issuer)) {
                None | Some(std::cmp::Ordering::Less) => issuers += 1,
                Some(std::cmp::Ordering::Equal) if previous_revoke && !revoke => {}
                _ => return Err(invalid_cred("invalid Evidence issuer or action order")),
            }
            if issuers > request.limit.get() {
                return Err(invalid_cred("Evidence exceeds requested issuer count"));
            }
            previous = Some(issuer);
            previous_revoke = revoke;
        }
        if self.next.is_some() && (issuers == 0 || self.next != previous) {
            return Err(invalid_cred("Evidence next must identify the last issuer"));
        }
        Ok(())
    }
}

impl Serialize for Evidence {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        EvidenceWire {
            epoch: self.epoch,
            records: self.records.clone(),
            next: Some(self.next.clone()),
            revision: self.revision,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Evidence {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: EvidenceWire = crate::json::object(deserializer)?;
        let next = wire
            .next
            .ok_or_else(|| serde::de::Error::missing_field("next"))?;
        Ok(Self {
            epoch: wire.epoch,
            records: wire.records,
            next,
            revision: wire.revision,
        })
    }
}

pub type TrustInspectRequest = Empty;

/// Request for `trust.install` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustInstallRequest {
    pub roster: Signed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustInstallRequestWire {
    roster: Signed,
}

impl Serialize for TrustInstallRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TrustInstallRequestWire {
            roster: self.roster.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TrustInstallRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TrustInstallRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            roster: wire.roster,
        })
    }
}

/// Request for `trust.evaluate` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustEvaluateRequest {
    pub app_cid: Cid,
    pub device_id: Id,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TrustEvaluateRequestWire {
    app_cid: Cid,
    device_id: Id,
}

impl Serialize for TrustEvaluateRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TrustEvaluateRequestWire {
            app_cid: self.app_cid.clone(),
            device_id: self.device_id.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TrustEvaluateRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TrustEvaluateRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            app_cid: wire.app_cid,
            device_id: wire.device_id,
        })
    }
}

/// Request for `trust.apply` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustApplyRequest {
    pub decision: Signed,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustApplyRequestWire {
    decision: Signed,
}

impl Serialize for TrustApplyRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TrustApplyRequestWire {
            decision: self.decision.clone(),
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TrustApplyRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TrustApplyRequestWire = crate::json::object(deserializer)?;
        Ok(Self {
            decision: wire.decision,
        })
    }
}

/// Response for `trust.apply` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustApplyResponse {
    pub changed: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TrustApplyResponseWire {
    changed: bool,
}

impl Serialize for TrustApplyResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TrustApplyResponseWire {
            changed: self.changed,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TrustApplyResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TrustApplyResponseWire = crate::json::object(deserializer)?;
        Ok(Self {
            changed: wire.changed,
        })
    }
}

/// Request for `trust.list` (§7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustListRequest {
    pub app_cid: Cid,
    pub device_id: Option<Id>,
    pub after: Option<KeyId>,
    pub limit: UInt,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TrustListRequestWire {
    app_cid: Cid,
    #[serde(default, with = "::serde_with::rust::double_option")]
    device_id: Option<Option<Id>>,
    #[serde(default, with = "::serde_with::rust::double_option")]
    after: Option<Option<KeyId>>,
    limit: UInt,
}

impl TrustListRequest {
    /// Validate `limit` in `1..=16`.
    pub fn validate(&self) -> Result<(), ProtocolError> {
        let lim = self.limit.get();
        if lim == 0 || lim > MAX_TRUST_LIST_ISSUERS {
            return Err(invalid_req("trust.list limit must be in 1..=16"));
        }
        Ok(())
    }
}

impl Serialize for TrustListRequest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        TrustListRequestWire {
            app_cid: self.app_cid.clone(),
            device_id: Some(self.device_id.clone()),
            after: Some(self.after.clone()),
            limit: self.limit,
        }
        .serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for TrustListRequest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let wire: TrustListRequestWire = crate::json::object(deserializer)?;
        let device_id = wire
            .device_id
            .ok_or_else(|| serde::de::Error::missing_field("deviceId"))?;
        let after = wire
            .after
            .ok_or_else(|| serde::de::Error::missing_field("after"))?;
        Ok(Self {
            app_cid: wire.app_cid,
            device_id,
            after,
            limit: wire.limit,
        })
    }
}
