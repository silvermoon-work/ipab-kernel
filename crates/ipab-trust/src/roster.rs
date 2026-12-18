//! Roster lifecycle validation: `(generation, epoch)` monotonicity, pure expansion, and epoch reset (§7.1).

use std::collections::HashMap;

use ipab_protocol::{KeyId, Roster, MAX_ROSTER_MEMBERS};

use crate::error::{TrustError, TrustResult};
use crate::jws::{jwk_thumbprint, validate_public_jwk};

/// Outcome of validating a candidate Roster against the currently installed Roster.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RosterTransition {
    /// Identical payload at the same generation (idempotent no-op).
    Idempotent,
    /// Pure expansion: `generation` advanced while `epoch` stayed identical and every old `(deviceId, key)` pair is preserved.
    Expansion,
    /// Epoch reset: `local_generation < next.epoch <= next.generation`; closes all previous-epoch evidence.
    EpochReset,
}

/// Validate a candidate Roster transition against local authority state.
pub fn validate_roster_transition(
    current: Option<&Roster>,
    next: &Roster,
    configured_root: &KeyId,
) -> TrustResult<RosterTransition> {
    if next.members.len() > MAX_ROSTER_MEMBERS {
        return Err(TrustError::too_large(
            "Roster exceeds maximum of 128 members",
        ));
    }
    next.validate()
        .map_err(|_| TrustError::invalid_credential("invalid Roster payload"))?;
    for member in &next.members {
        validate_public_jwk(&member.key)?;
        if jwk_thumbprint(&member.key)? == *configured_root {
            return Err(TrustError::invalid_credential(
                "Roster members must not include the cold root key",
            ));
        }
    }
    if next.root != *configured_root {
        return Err(TrustError::invalid_signature(
            "Roster root does not match configured root",
        ));
    }

    let Some(curr) = current else {
        return Ok(RosterTransition::EpochReset);
    };

    if next.generation < curr.generation {
        return Err(TrustError::generation_conflict(
            "Roster generation is older than installed generation",
            curr.generation,
            curr.epoch,
        ));
    }

    if next.generation == curr.generation {
        if next == curr {
            return Ok(RosterTransition::Idempotent);
        }
        return Err(TrustError::generation_conflict(
            "conflicting Roster payload at installed generation",
            curr.generation,
            curr.epoch,
        ));
    }

    // next.generation > curr.generation
    if next.epoch == curr.epoch {
        let next_map: HashMap<&str, &[u8]> = next
            .members
            .iter()
            .map(|m| (m.device_id.as_str(), m.key.x.as_slice()))
            .collect();
        for old_member in &curr.members {
            if next_map.get(old_member.device_id.as_str()) != Some(&old_member.key.x.as_slice()) {
                return Err(TrustError::epoch_conflict(
                    "same-epoch Roster must preserve all existing device-key bindings",
                    curr.generation,
                    curr.epoch,
                ));
            }
        }
        return Ok(RosterTransition::Expansion);
    }

    if next.epoch > curr.generation {
        Ok(RosterTransition::EpochReset)
    } else {
        Err(TrustError::epoch_conflict(
            "epoch reset requires new epoch greater than current generation",
            curr.generation,
            curr.epoch,
        ))
    }
}
