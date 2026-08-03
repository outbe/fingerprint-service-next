//! The DKG wire helpers — **UNCHANGED BYTES**: the one-prefix-byte envelope and the log
//! digest are wire contracts (see the code-smell ledger's settled-decisions list). The typed
//! `DkgFrame` commonware-codec enum is Phase 3 of the refactoring plan, not built here.
//! (The protocol has no named tag consts — the `b'P'/b'V'/b'A'/b'L'/b'Q'/b'R'` prefix bytes
//! are written inline at their use sites, exactly as before the move.)

use bytes::Bytes;
use commonware_cryptography::{Hasher, Sha256};

/// SHA-256 of `bytes` as a fixed 32-byte array — the stable identity of a
/// `SignedDealerLog` that the agreement compares across nodes.
pub(super) fn digest32(bytes: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(bytes);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

// ----- wire framing: one prefix byte + the codec-encoded payload -----

pub(super) fn frame(tag: u8, payload: &[u8]) -> Bytes {
    let mut b = Vec::with_capacity(1 + payload.len());
    b.push(tag);
    b.extend_from_slice(payload);
    Bytes::from(b)
}
