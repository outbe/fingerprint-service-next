//! Wire ↔ OPRF conversions shared by the v1 (compute-only) and v2 (dedup+seal)
//! services. The two proto packages generate *distinct* `TransactionFingerprintData`
//! / `Direction` / `Fingerprint` types, so these helpers work on the primitive
//! fields (and the shared `common.v1.Money`) to stay version-agnostic. Errors are
//! [`FpError`] — the transport boundary maps them to a `Status` (see `crate::error`).

use pilota::{Bytes, FastStr};

use fp_canonical::{canonical_with_policy, Calendar, Direction, SchemePolicy};
use fp_types::dedup::LoaderContext;

use crate::error::FpError;
use crate::net::pso::transaction_fingerprinting::common::v1 as common;

/// Map the shared fingerprint fields to `(key_epoch, canonical(tx))`. The committee
/// key is selected by the tx's **genesis-relative** settlement epoch
/// ([`Calendar::epoch_of`], saturating to epoch 0 for pre-genesis settlements — the
/// launch-window backlog); the settlement instant (Unix seconds) enters the preimage at
/// full precision. `calendar` is the deployment calendar (`dedup.genesis_secs` +
/// `dedup.epoch_len_secs`), the same on every node. Enforces the
/// deployment's accepted financial-institution identifier schemes (spec-0001 §7 #2) — see
/// `fingerprint.financial_institution_id_schemes`.
pub(crate) fn preimage_from(
    schemes: &SchemePolicy,
    calendar: &Calendar,
    bank_identifier: &str,
    amount: Option<&common::Money>,
    settlement_date: u64,
    direction_raw: i32,
) -> Result<(u32, Vec<u8>), FpError> {
    let amount = amount.ok_or_else(|| FpError::InvalidArgument("amount missing".into()))?;
    let ccy = u16::try_from(amount.currency.inner())
        .ok()
        .filter(|c| *c != 0)
        .ok_or_else(|| FpError::InvalidArgument("currency unspecified or out of range".into()))?;
    let direction = Direction::from_u8(
        u8::try_from(direction_raw)
            .map_err(|_| FpError::InvalidArgument("direction out of range".into()))?,
    )
    .map_err(|e| FpError::InvalidArgument(e.to_string()))?;
    // `settlement_date` is UTC Unix seconds (full precision, in the preimage); 0
    // (proto default) means unset → pending, not yet fingerprintable (§5).
    if settlement_date == 0 {
        return Err(FpError::InvalidArgument(
            "settlement_date missing (pending)".into(),
        ));
    }
    let preimage = canonical_with_policy(
        schemes,
        bank_identifier,
        ccy,
        amount.units,
        amount.atto,
        direction,
        settlement_date,
    )
    .map_err(|e| FpError::InvalidArgument(format!("not fingerprintable: {e}")))?;
    Ok((calendar.epoch_of(settlement_date), preimage))
}

/// `F` (32-byte BE field element) → the wire `Fingerprint` parts: raw bytes + the
/// Base58 compact form (matching the deployed service's compact encoding). The
/// caller builds its version's `Fingerprint` struct from the pair.
pub(crate) fn fingerprint_parts(be: [u8; 32]) -> (Bytes, FastStr) {
    (
        Bytes::copy_from_slice(&be),
        FastStr::new(bs58::encode(be).into_string()),
    )
}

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
