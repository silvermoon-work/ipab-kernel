//! Incremental `content.probe` availability reporting with atomic protection (ABI §4.3, §4.5).

use ipab_protocol::{Availability, ContentProbeRequest};

use crate::error::StoreError;

/// Validate a `content.probe` request before executing against storage.
pub fn validate_probe_request(req: &ContentProbeRequest) -> Result<(), StoreError> {
    req.validate().map_err(StoreError::from)
}

/// Placeholder helper type for probe execution results.
pub type ProbeResult = Result<Availability, StoreError>;
