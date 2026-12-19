//! Wire-field checks for the v2 handlers: the fixed-width identity fields and the batch
//! cursor. Errors are [`FpError`] — the transport boundary maps them to a `Status` (see
//! `crate::error`).

use fp_types::dedup::LoaderContext;

use crate::error::FpError;

/// A REQUIRED fixed-width wire field: absent (empty) or any length but `N` is an
/// `INVALID_ARGUMENT` naming the field.
///
/// The identity inputs (`attester`, `enclave_pk`, the signatures, `seal_id`) go through here:
/// every one of them enters bytes that are **signed** — by the enclave, then by the committee for
/// a seal — or verifies them, so a
/// missing or mis-sized value must be named at the front door rather than truncated into a
/// signature over something nobody meant, or hashed into a message that then fails to
/// authenticate for no visible reason.
pub(crate) fn fixed<const N: usize>(bytes: &[u8], name: &str) -> Result<[u8; N], FpError> {
    bytes
        .try_into()
        .map_err(|_| FpError::InvalidArgument(format!("{name} must be {N} bytes")))
}

/// A required fixed 32-byte wire field.
pub(crate) fn fixed32(bytes: &[u8], name: &str) -> Result<[u8; 32], FpError> {
    fixed::<32>(bytes, name)
}

/// The batch cursor, required (v2 dedup/seal): 32 bytes ⇒ the context, else invalid.
pub(crate) fn require_loader_context(bytes: &[u8]) -> Result<LoaderContext, FpError> {
    if bytes.is_empty() {
        return Err(FpError::InvalidArgument("loader_context required".into()));
    }
    Ok(LoaderContext::new(fixed32(bytes, "loader_context")?))
}
