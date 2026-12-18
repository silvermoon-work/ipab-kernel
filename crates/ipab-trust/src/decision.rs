//! Per-device Decision validation and monotonic counter rules (§7.3).

use ipab_protocol::{Decision, DecisionAction, KeyId, ParsedJws, PublicJwk, Roster, U64};

use crate::error::{TrustError, TrustResult};
use crate::jws::jwk_thumbprint;

/// Outcome of comparing an incoming Decision against any existing stored record for the same slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionOutcome {
    /// Incoming counter is strictly higher (or no record exists); persist and advance revision.
    Apply,
    /// Incoming counter is lower, or identical counter with identical semantic payload (idempotent no-op).
    NoOp,
}

/// Validate a parsed Decision against the currently installed Roster and return the issuer's hot key.
pub fn validate_decision_against_roster(
    parsed: &ParsedJws<Decision>,
    roster: &Roster,
    configured_root: &KeyId,
) -> TrustResult<PublicJwk> {
    parsed
        .payload
        .validate()
        .map_err(|_| TrustError::invalid_credential("invalid Decision payload"))?;

    if parsed.payload.root != *configured_root {
        return Err(TrustError::invalid_signature(
            "Decision root does not match configured root",
        ));
    }

    if parsed.payload.epoch != roster.epoch {
        return Err(TrustError::epoch_conflict(
            "Decision epoch does not match current authority epoch",
            roster.generation,
            roster.epoch,
        ));
    }

    if let Some(target_device) = &parsed.payload.device_id {
        if !roster.members.iter().any(|m| m.device_id == *target_device) {
            return Err(TrustError::invalid_credential(
                "Decision target device is not a member of the current Roster",
            ));
        }
    }

    for member in &roster.members {
        if jwk_thumbprint(&member.key)? == parsed.header.kid {
            return Ok(member.key.clone());
        }
    }

    Err(TrustError::invalid_signature(
        "Decision issuer is not a member of the current Roster",
    ))
}

fn decision_counter(decision: &Decision) -> U64 {
    match &decision.action {
        DecisionAction::Revoke { counter } => *counter,
        DecisionAction::Approve { counter, .. } => *counter,
    }
}

/// Compare an incoming Decision counter against an existing stored record in the same slot.
pub fn compare_decision_counter(
    existing: Option<(U64, &Decision)>,
    incoming: &Decision,
) -> TrustResult<DecisionOutcome> {
    let incoming_counter = decision_counter(incoming);
    let Some((existing_counter, existing_decision)) = existing else {
        return Ok(DecisionOutcome::Apply);
    };

    match incoming_counter.cmp(&existing_counter) {
        std::cmp::Ordering::Greater => Ok(DecisionOutcome::Apply),
        std::cmp::Ordering::Less => Ok(DecisionOutcome::NoOp),
        std::cmp::Ordering::Equal => {
            if incoming == existing_decision {
                Ok(DecisionOutcome::NoOp)
            } else {
                Err(TrustError::counter_conflict(
                    "conflicting Decision payload at existing counter",
                ))
            }
        }
    }
}
