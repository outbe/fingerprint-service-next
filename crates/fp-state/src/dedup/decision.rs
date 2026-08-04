//! Pure dedup decisions — the rules of the state machine, lifted out of the I/O path.
//!
//! Each function here is a **pure function of already-read state**: no freezer handles, no
//! awaits, no clocks. `DedupState::apply_*` performs the reads (and, on acceptance, the
//! writes); the *verdicts* live here so they are table-testable without a storage runtime
//! and reusable by the sealing work (the phase-2/3 checks and Phase 7's sum binding slot in
//! beside [`seal_count_binding`]).
//!
//! Determinism note: these decisions ARE the divergence surface — every honest node computes
//! them from identical replicated state, so an `Err` is a deterministic rejection (a value),
//! never a local fault.

use super::context::LoaderContext;
use super::error::DedupError;
use super::state::ClaimStatus;
use super::value::DedupValue;

/// The per-entry claim verdict (`FR-7` + the post-seal freeze): given what the authoritative
/// store holds for this `(fs_epoch, F)` — `existing` — and whether the claiming cursor is
/// already SEALED, decide the entry's fate.
///
/// * `None`, ctx unsealed → [`ClaimStatus::Claimed`] (a first claim; the caller records it).
/// * `None`, ctx **sealed** → [`DedupError::ClaimAfterSeal`]: a sealed batch's claim set is
///   immutable, so a brand-new first-claim under it is frozen (the caller rejects the whole
///   batch before any mutation).
/// * `Some(v)` with `v.ctx == ctx` → [`ClaimStatus::Idempotent`] (a replay; no state change),
///   sealed or not — it adds nothing to the sealed pool, so a full replay of a sealed batch
///   passes as harmless no-ops.
/// * `Some(v)` otherwise → [`ClaimStatus::Duplicate`] reporting the **winning** cursor, sealed
///   or not — the `F` is held by another batch; excluded, not frozen.
pub fn claim_decision(
    existing: Option<DedupValue>,
    ctx: LoaderContext,
    ctx_sealed: bool,
) -> Result<ClaimStatus, DedupError> {
    match existing {
        None if ctx_sealed => Err(DedupError::ClaimAfterSeal { ctx }),
        None => Ok(ClaimStatus::Claimed),
        Some(v) if v.ctx == ctx => Ok(ClaimStatus::Idempotent),
        Some(v) => Ok(ClaimStatus::Duplicate { winning_ctx: v.ctx }),
    }
}

/// The `Seal` count binding (`FR-3` weak form, the settled check 3 / `PL-255`):
/// `declared == n_claims(ctx, fs_epoch)` for the cursor's **single** live
/// `(ctx, fs_epoch)` pool — never ctx alone, and **never the cross-epoch sum**.
///
/// `live_pools` yields the cursor's finalized first-claim count per live fs-epoch bucket
/// (only buckets that hold ≥1 first-claim for this ctx — a live pool is always ≥ 1, since
/// only `Claimed` outcomes populate one).
///
/// `Seal` carries no `fs_epoch` on the wire in I0, so the epoch is not named; the binding
/// requires there to be EXACTLY one live pool and `declared` to equal it. It **fails
/// closed** on every ambiguity:
///
/// * zero pools (sealed before any claim, every record lost to another batch, or the pool
///   evicted) — `counted == 0`;
/// * two or more live pools (a malformed cross-epoch batch): rejected for ANY `declared`,
///   because matching *some* pool among several would let a seal substitute a foreign
///   epoch's count for its own, and matching the sum would inflate it;
/// * a single pool whose size differs from `declared`.
///
/// The `counted` carried by the rejection is the cursor's total first-claims across every
/// live pool — a **diagnostic**, never the compared value. Phase 3's `ProposeSeal` names the
/// epoch (`worldwide_day` under `bdp_sig`) and supersedes this with the exact per-epoch
/// lookup.
pub fn seal_count_binding(
    ctx: LoaderContext,
    declared: u64,
    live_pools: impl IntoIterator<Item = u64>,
) -> Result<(), DedupError> {
    let mut pools: u32 = 0;
    let mut pool: u64 = 0;
    let mut total: u64 = 0;
    for p in live_pools {
        pools += 1;
        pool = p;
        total = total.saturating_add(p);
    }
    if pools != 1 || pool != declared {
        return Err(DedupError::SealCountMismatch { ctx, declared, counted: total });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }

    fn held_by(n: u8) -> Option<DedupValue> {
        Some(DedupValue::claimed(ctx(n), 7))
    }

    /// One row of the claim table: (existing, claiming ctx, ctx sealed, expected, why).
    type ClaimRow<'a> = (Option<DedupValue>, u8, bool, Result<ClaimStatus, DedupError>, &'a str);

    /// The claim decision table: every `(existing, sealed)` cell, including the post-seal
    /// freeze and that Idempotent/Duplicate are NOT frozen under a sealed cursor.
    #[test]
    fn claim_decision_table() {
        let table: &[ClaimRow] = &[
            (None, 7, false, Ok(ClaimStatus::Claimed), "fresh claim: F unseen, cursor unsealed"),
            (
                held_by(7),
                7,
                false,
                Ok(ClaimStatus::Idempotent),
                "idempotent re-claim: same ctx already holds F (replay-safe, no state change)",
            ),
            (
                held_by(3),
                7,
                false,
                Ok(ClaimStatus::Duplicate { winning_ctx: ctx(3) }),
                "duplicate: another cursor holds F — the WINNING context is reported",
            ),
            (
                None,
                7,
                true,
                Err(DedupError::ClaimAfterSeal { ctx: ctx(7) }),
                "claim-after-seal: a brand-new F under a SEALED cursor is frozen",
            ),
            (
                held_by(7),
                7,
                true,
                Ok(ClaimStatus::Idempotent),
                "re-claim of the sealed batch's own record stays allowed (adds nothing to the pool)",
            ),
            (
                held_by(3),
                7,
                true,
                Ok(ClaimStatus::Duplicate { winning_ctx: ctx(3) }),
                "a loser under a sealed ctx is excluded as a Duplicate, not frozen",
            ),
        ];
        for (existing, claiming, sealed, expected, why) in table {
            assert_eq!(
                &claim_decision(*existing, ctx(*claiming), *sealed),
                expected,
                "{why}"
            );
        }
    }

    /// The seal count-binding table (`PL-255`): binds to exactly one live pool; fails closed
    /// on zero pools, on a mismatched single pool, and on a multi-pool cursor for EVERY
    /// declared count — the cross-epoch sum, either single pool, and zero alike.
    #[test]
    fn seal_count_binding_table() {
        let c = ctx(7);
        let mismatch = |declared: u64, counted: u64| {
            Err(DedupError::SealCountMismatch { ctx: c, declared, counted })
        };
        // One row: (live pools, declared, expected, why).
        type SealRow<'a> = (&'a [u64], u64, Result<(), DedupError>, &'a str);
        let table: &[SealRow] = &[
            (&[3], 3, Ok(()), "declared count matches the single live pool"),
            (&[3], 5, mismatch(5, 3), "single pool, wrong count: fails closed"),
            (&[3], 0, mismatch(0, 3), "a zero-count seal can never match a live pool (pools are ≥1)"),
            (&[], 3, mismatch(3, 0), "no live pool (pre-claim / all-lost / evicted): fails closed"),
            (&[], 0, mismatch(0, 0), "no pool + zero declared is still rejected, not vacuously bound"),
            (&[2, 4], 6, mismatch(6, 6), "multi-pool: the CROSS-EPOCH SUM is never accepted (PL-255)"),
            (&[2, 4], 2, mismatch(2, 6), "multi-pool: the first single pool is a foreign-epoch substitution"),
            (&[2, 4], 4, mismatch(4, 6), "multi-pool: the other single pool is rejected identically"),
            (&[2, 4], 0, mismatch(0, 6), "multi-pool: zero is rejected too — no declared count binds"),
            (&[1, 1, 1], 3, mismatch(3, 3), "three pools: the sum still never binds"),
        ];
        for (pools, declared, expected, why) in table {
            assert_eq!(
                &seal_count_binding(c, *declared, pools.iter().copied()),
                expected,
                "{why}"
            );
        }
    }

    /// The diagnostic `counted` saturates rather than wraps on absurd pool sums (the binding
    /// itself already failed closed on the multi-pool shape).
    #[test]
    fn seal_count_binding_diagnostic_saturates() {
        let err = seal_count_binding(ctx(7), 1, [u64::MAX, 2]).unwrap_err();
        assert_eq!(
            err,
            DedupError::SealCountMismatch { ctx: ctx(7), declared: 1, counted: u64::MAX },
            "the cross-pool diagnostic saturates instead of wrapping"
        );
    }
}
