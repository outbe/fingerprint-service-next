//! The single source of **production** randomness for the whole workspace.
//!
//! Every production draw — not only the security-critical ones — goes through
//! [`csprng`] (or [`try_csprng`]), so there is exactly one place to audit.
//!
//! # The invariant this exists to protect
//!
//! These draws MUST be backed by a cryptographically secure, OS-seeded generator
//! with fresh entropy per call:
//!
//! 1. The random linear-combination coefficients in [`FpSuite::verify_batch`] and
//!    its callers `verify_shard_batch` / `verify_combined_batch`. Their
//!    unpredictability **is** the soundness argument for batched verification: the
//!    prover commits to the points *before* `r` is drawn (soundness error ≈ 2⁻¹²⁸).
//!    A seeded, fixed, predictable or cross-call-reused `r` lets a malicious gateway
//!    or node forge a batch that verifies.
//! 2. The OPRF blinding scalar `rho` — it hides the transaction from the committee.
//! 3. Any key generation.
//!
//! Never use `StdRng::seed_from_u64`, a constant seed, or a test RNG at those sites.
//! Deterministic seeded RNGs in **tests** are correct and expected.
//!
//! # Why ChaCha20-seeded-from-`SysRng`, and not `SysRng` itself
//!
//! 1. **No panic adapter at every call site.** commonware's RNG bounds are
//!    `rand_core::CryptoRng`, which is `TryCryptoRng<Error = Infallible>`.
//!    [`SysRng`] is *fallible* (its `TryRng::Error` is a real `getrandom::Error`),
//!    so it does **not** satisfy `CryptoRng` and can only be passed to commonware
//!    wrapped in an `UnwrapErr` that panics on entropy failure. `ChaCha20Rng` is
//!    `TryCryptoRng<Error = Infallible>` and therefore satisfies `CryptoRng`
//!    directly, so the fallibility is handled **once**, here, at seeding time.
//! 2. **Cost on the hot path.** `verify_batch` draws one coefficient *per point*
//!    and batches reach 1000 points. Wrapping `SysRng` means a syscall per draw;
//!    ChaCha20 is one syscall to seed plus a fast userspace stream. Same security
//!    property, far cheaper.
//!
//! # Mint fresh, do not store
//!
//! Prefer calling [`csprng`] per operation over holding one in a struct: a fresh
//! OS seed per call keeps the "fresh entropy per call" half of the invariant
//! obviously true and needs no `&mut self`. Where a call site genuinely cannot
//! (e.g. an RNG owned by a long-lived actor loop), say so at that site.
//!
//! [`FpSuite::verify_batch`]: crate::FpSuite::verify_batch
//! [`SysRng`]: rand::rngs::SysRng

use rand::rngs::{SysError, SysRng};
use rand_core::SeedableRng;

pub use rand_chacha::ChaCha20Rng;
/// Re-exported so every crate writes its RNG bounds against the *same* trait —
/// the one commonware 2026.7 takes (it replaced the 0.6-era `CryptoRngCore`).
pub use rand_core::CryptoRng;

/// An OS-seeded ChaCha20 CSPRNG — the single source of production randomness.
///
/// Satisfies commonware's `rand_core::CryptoRng` bound directly (both by value and
/// as `&mut`), so it can be handed to `Scalar::random`, `verify_batch`, the DKG, and
/// key generation without an adapter. See the [module docs](self) for the invariant
/// it protects and why it is ChaCha20 rather than [`SysRng`] itself.
///
/// # Panics
///
/// Panics if the OS entropy source fails. That is unrecoverable for anything that
/// needs randomness; use [`try_csprng`] where the failure can be propagated usefully.
pub fn csprng() -> ChaCha20Rng {
    try_csprng().expect("OS entropy")
}

/// Fallible [`csprng`] — for call sites that can propagate an entropy failure
/// instead of aborting.
pub fn try_csprng() -> Result<ChaCha20Rng, SysError> {
    ChaCha20Rng::try_from_rng(&mut SysRng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::Rng;

    /// Fresh entropy per call: two generators minted back-to-back must not agree.
    #[test]
    fn each_call_is_independently_seeded() {
        let mut a = csprng();
        let mut b = csprng();
        assert_ne!(a.next_u64(), b.next_u64());
    }
}
