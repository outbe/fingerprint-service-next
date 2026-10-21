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

/// The per-entry claim verdict (`FR-7` + the post-confirmation freeze): given what the
/// authoritative store holds for this `(fs_epoch, F)` — `existing` — and whether the claiming
/// cursor's pool is already CONFIRMED, decide the entry's fate. "Confirmed" is a pool whose head
/// is `SealState::Confirmed`; a `Proposed` attempt (what a `Seal` request cuts) passes
/// `ctx_confirmed = false`.
///
/// * `None`, pool open → [`ClaimStatus::Claimed`] (a first claim; the caller records it).
/// * `None`, pool **confirmed** → [`DedupError::ClaimAfterConfirm`]: a confirmed batch's claim
///   set is immutable, so a brand-new first-claim under it is frozen (the caller rejects the
///   whole batch before any mutation).
/// * `Some(v)` with `v.ctx == ctx` → [`ClaimStatus::Idempotent`] (a replay; no state change),
///   confirmed or not — it adds nothing to the pool, so a full replay of a confirmed batch
///   passes as harmless no-ops.
/// * `Some(v)` otherwise → [`ClaimStatus::Duplicate`] reporting the **winning** cursor,
///   confirmed or not — the `F` is held by another batch; excluded, not frozen.
pub fn claim_decision(
    existing: Option<DedupValue>,
    ctx: LoaderContext,
    ctx_confirmed: bool,
) -> Result<ClaimStatus, DedupError> {
    match existing {
        None if ctx_confirmed => Err(DedupError::ClaimAfterConfirm { ctx }),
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
/// epoch (`worldwide_day` under the request signature) and supersedes this with the exact
/// per-epoch lookup.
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
        return Err(DedupError::SealCountMismatch {
            ctx,
            declared,
            counted: total,
        });
    }
    Ok(())
}

/// The per-`(ctx, fs_epoch)` **pool sum** — the read model the Phase-7 sum binding (and the
/// applier's `PoolSum` ingress read) is served from: the pool's order-independent accumulator
/// digest (`Σ leaf(F, ctx)` over the cursor's finalized first-claims in one fs-epoch bucket),
/// its first-claim count, and the honesty flag saying whether the digest was recovered
/// trustworthily (from the same atomic commit as the bucket's `BucketMeta`) or built live.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PoolSum {
    /// The fs-epoch bucket holding the pool.
    pub fs_epoch: u32,
    /// The pool's finalized first-claim count (only `Claimed` outcomes populate it).
    pub count: u64,
    /// The pool accumulator's root as canonical 32 bytes.
    pub sum: [u8; 32],
    /// Whether the digest is trustworthy: built live in this process, or restored from a
    /// decomposition the bucket's committed `BucketMeta` vouches for. `false` only for a
    /// bucket recovered from pre-Phase-7 durable state (or a failed recovery cross-check).
    pub sound: bool,
}

/// One live claim bucket as [`seal_sum_binding`] sees it — pure, already-read state (the
/// storage owner assembles these; the verdict below is a pure function of them).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BucketSums {
    /// The bucket's fs-epoch.
    pub fs_epoch: u32,
    /// Whether the bucket's per-ctx pool table is trustworthy (see [`PoolSum::sound`]).
    /// `false` means pool membership in this bucket is UNKNOWABLE — the sealing cursor might
    /// hold invisible pre-restart claims here.
    pub pools_sound: bool,
    /// The sealing cursor's pool in this bucket, if it holds one: `(count, sum)`.
    pub pool: Option<(u64, [u8; 32])>,
    /// The field-sum of EVERY per-ctx pool accumulator in the bucket (the pool decomposition,
    /// re-folded — `SumAccumulator::merge` over all pools).
    pub pools_root: [u8; 32],
    /// The bucket accumulator's root — the server's indexed truth, folded claim-by-claim and
    /// committed atomically with the claims themselves.
    pub bucket_root: [u8; 32],
}

/// The `Seal` **sum binding** (Phase 7, beside [`seal_count_binding`]/`PL-255`): the seal's
/// `(ctx, fs_epoch)` pool accumulator must be **sound** and **consistent with the bucket's
/// indexed claims** before a `SealRecord` is cut. Fail-closed, per-(ctx, fs_epoch), never a
/// cross-epoch aggregate. Rules, in order over the cursor's live claim buckets:
///
/// 1. **Any unsound bucket refuses** ([`DedupError::SealPoolUnsound`]) — while a live bucket's
///    pool table was not recovered trustworthily, the cursor's pool membership there is
///    unknowable (it might hold invisible pre-restart first-claims), so no new seal can bind.
///    Checked before the pool-shape rule so the honest "cannot know" refusal is never masked
///    as a benign zero-pool count mismatch. Fresh genesis makes this arm test-only.
/// 2. **Exactly one live pool**, exactly as `PL-255`: zero or multiple visible pools reject
///    with the IDENTICAL [`DedupError::SealCountMismatch`] the count binding produces (same
///    `declared`, same cross-pool `counted` diagnostic), so the observable multi-pool /
///    pre-claim behavior is unchanged by this binding running first.
/// 3. **Decomposition consistency**: the single pool's bucket must satisfy
///    `Σ(field) pool sums == bucket accumulator root` — every claim leaf lands in exactly one
///    pool, so the union of pool accumulators re-folds to the bucket accumulator (the
///    committed indexed truth). Mismatch is [`DedupError::SealSumMismatch`].
///
/// What is deliberately NOT compared: the seal's own `cfold`/`total_c`. Those are opaque
/// BDP-attested commitments over `C`, which the FS never holds (`SEC-2`/`T-9` — see
/// [`SealRecord`](super::value::SealRecord)), so no server-side recomputation can exist; the
/// protocol-level fold check (`f_fold`, sealing phases 2–3) slots in beside this when the
/// external sealing protocol defines it. The count-vs-declared equality also stays
/// [`seal_count_binding`]'s job — the two bindings are independent checks over the same pool.
pub fn seal_sum_binding(
    ctx: LoaderContext,
    declared: u64,
    live_buckets: impl IntoIterator<Item = BucketSums>,
) -> Result<(), DedupError> {
    let mut pools: u32 = 0;
    let mut counted: u64 = 0;
    let mut bound: Option<BucketSums> = None;
    for b in live_buckets {
        if !b.pools_sound {
            return Err(DedupError::SealPoolUnsound {
                ctx,
                fs_epoch: b.fs_epoch,
            });
        }
        if let Some((count, _)) = b.pool {
            pools += 1;
            counted = counted.saturating_add(count);
            bound = Some(b);
        }
    }
    match bound {
        Some(b) if pools == 1 => {
            if b.pools_root != b.bucket_root {
                return Err(DedupError::SealSumMismatch {
                    ctx,
                    fs_epoch: b.fs_epoch,
                    pools_root: b.pools_root,
                    bucket_root: b.bucket_root,
                });
            }
            Ok(())
        }
        _ => Err(DedupError::SealCountMismatch {
            ctx,
            declared,
            counted,
        }),
    }
}

/// The `Seal` **fold binding** (the settled check 4): the batch's declared `f_fold` must equal
/// the FS's own fold over the cursor's consensus-finalized first-claims.
///
/// This is the one aggregate on a seal the FS can *recompute*. `cfold` and `total_c` range over
/// `C`, which the FS does not hold, so they can only ever be echoed; `f_fold` ranges over the
/// `(F, ctx)` pairs the FS finalized itself, and the pool accumulator that Phase 7 already
/// maintains **is** that fold — no extra per-claim state, no new construction.
///
/// What it establishes: the seal's declared contents are exactly the records the batch won.
/// A proposal that omits a record, adds one, or substitutes one it lost to another batch folds
/// to a different value and is refused. Only `Claimed` outcomes populate a pool, so duplicate
/// losers and idempotent re-claims contribute nothing by construction.
///
/// What it does NOT establish: anything about amounts. The FS is amount-blind — it cannot check
/// what a record is worth, only which records the batch holds. Binding the settled *value* to
/// this verified set is the enclave quote's job, downstream.
///
/// Runs AFTER [`seal_sum_binding`] has established that there is exactly one live pool whose
/// bucket decomposition re-folds to the committed truth — so by here the accumulator being
/// compared is vouched for, rather than a value the store merely happens to hold.
pub fn seal_fold_binding(
    ctx: LoaderContext,
    declared: [u8; 32],
    pool_fold: [u8; 32],
) -> Result<(), DedupError> {
    if declared != pool_fold {
        return Err(DedupError::SealFoldMismatch {
            ctx,
            declared,
            computed: pool_fold,
        });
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
    type ClaimRow<'a> = (
        Option<DedupValue>,
        u8,
        bool,
        Result<ClaimStatus, DedupError>,
        &'a str,
    );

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
                Err(DedupError::ClaimAfterConfirm { ctx: ctx(7) }),
                "claim-after-confirm: a brand-new F under a CONFIRMED cursor is frozen",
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
            Err(DedupError::SealCountMismatch {
                ctx: c,
                declared,
                counted,
            })
        };
        // One row: (live pools, declared, expected, why).
        type SealRow<'a> = (&'a [u64], u64, Result<(), DedupError>, &'a str);
        let table: &[SealRow] = &[
            (
                &[3],
                3,
                Ok(()),
                "declared count matches the single live pool",
            ),
            (
                &[3],
                5,
                mismatch(5, 3),
                "single pool, wrong count: fails closed",
            ),
            (
                &[3],
                0,
                mismatch(0, 3),
                "a zero-count seal can never match a live pool (pools are ≥1)",
            ),
            (
                &[],
                3,
                mismatch(3, 0),
                "no live pool (pre-claim / all-lost / evicted): fails closed",
            ),
            (
                &[],
                0,
                mismatch(0, 0),
                "no pool + zero declared is still rejected, not vacuously bound",
            ),
            (
                &[2, 4],
                6,
                mismatch(6, 6),
                "multi-pool: the CROSS-EPOCH SUM is never accepted (PL-255)",
            ),
            (
                &[2, 4],
                2,
                mismatch(2, 6),
                "multi-pool: the first single pool is a foreign-epoch substitution",
            ),
            (
                &[2, 4],
                4,
                mismatch(4, 6),
                "multi-pool: the other single pool is rejected identically",
            ),
            (
                &[2, 4],
                0,
                mismatch(0, 6),
                "multi-pool: zero is rejected too — no declared count binds",
            ),
            (
                &[1, 1, 1],
                3,
                mismatch(3, 3),
                "three pools: the sum still never binds",
            ),
        ];
        for (pools, declared, expected, why) in table {
            assert_eq!(
                &seal_count_binding(c, *declared, pools.iter().copied()),
                expected,
                "{why}"
            );
        }
    }

    /// A sound bucket where the sealing cursor holds a pool of `count`, with a CONSISTENT
    /// decomposition (`pools_root == bucket_root`).
    fn sound_bucket(fs_epoch: u32, count: u64, root: u8) -> BucketSums {
        BucketSums {
            fs_epoch,
            pools_sound: true,
            pool: Some((count, [root; 32])),
            pools_root: [root; 32],
            bucket_root: [root; 32],
        }
    }

    /// A sound bucket in which the sealing cursor holds NO pool.
    fn sound_foreign_bucket(fs_epoch: u32, root: u8) -> BucketSums {
        BucketSums {
            fs_epoch,
            pools_sound: true,
            pool: None,
            pools_root: [root; 32],
            bucket_root: [root; 32],
        }
    }

    /// The seal sum-binding table (Phase 7): binds the single live pool's bucket to a
    /// consistent pool decomposition; fails closed on an unsound bucket (even one the cursor
    /// holds no visible pool in), on the multi-/zero-pool shapes (identically to `PL-255`),
    /// and on a decomposition that does not re-fold to the bucket accumulator.
    #[test]
    fn seal_sum_binding_table() {
        let c = ctx(7);
        let count_mismatch = |declared: u64, counted: u64| {
            Err(DedupError::SealCountMismatch {
                ctx: c,
                declared,
                counted,
            })
        };
        // One row: (live buckets, declared, expected, why).
        type Row<'a> = (Vec<BucketSums>, u64, Result<(), DedupError>, &'a str);
        let table: Vec<Row> = vec![
            (
                vec![sound_bucket(3, 4, 0xAA)],
                4,
                Ok(()),
                "match: one sound pool whose bucket decomposition re-folds to the bucket root",
            ),
            (
                vec![sound_foreign_bucket(2, 0x11), sound_bucket(3, 4, 0xAA)],
                4,
                Ok(()),
                "foreign sound buckets (no pool for this cursor) do not disturb the binding",
            ),
            (
                vec![BucketSums {
                    pools_root: [0xBB; 32],
                    ..sound_bucket(3, 4, 0xAA)
                }],
                4,
                Err(DedupError::SealSumMismatch {
                    ctx: c,
                    fs_epoch: 3,
                    pools_root: [0xBB; 32],
                    bucket_root: [0xAA; 32],
                }),
                "mismatch: the pool decomposition does not re-fold to the bucket accumulator",
            ),
            (
                vec![sound_bucket(3, 2, 0xAA), sound_bucket(4, 4, 0xCC)],
                6,
                count_mismatch(6, 6),
                "multi-pool: fails closed for the cross-epoch sum, identically to PL-255",
            ),
            (
                vec![sound_bucket(3, 2, 0xAA), sound_bucket(4, 4, 0xCC)],
                2,
                count_mismatch(2, 6),
                "multi-pool: a single-pool substitution is rejected identically",
            ),
            (
                vec![sound_foreign_bucket(3, 0x11)],
                1,
                count_mismatch(1, 0),
                "zero visible pools: fails closed (pre-claim / all-lost / evicted)",
            ),
            (
                vec![],
                1,
                count_mismatch(1, 0),
                "no live bucket at all: fails closed",
            ),
            (
                vec![BucketSums {
                    pools_sound: false,
                    pool: None,
                    ..sound_foreign_bucket(2, 0x11)
                }],
                1,
                Err(DedupError::SealPoolUnsound {
                    ctx: c,
                    fs_epoch: 2,
                }),
                "unsound recovery arm: refused even though the cursor holds no VISIBLE pool — \
                 membership in the unsound bucket is unknowable",
            ),
            (
                vec![
                    BucketSums {
                        pools_sound: false,
                        pool: None,
                        ..sound_foreign_bucket(2, 0x11)
                    },
                    sound_bucket(3, 4, 0xAA),
                ],
                4,
                Err(DedupError::SealPoolUnsound {
                    ctx: c,
                    fs_epoch: 2,
                }),
                "an unsound bucket refuses even when a sound single pool would otherwise bind \
                 (the cursor might hold invisible claims in the unsound bucket)",
            ),
            (
                vec![BucketSums {
                    pools_sound: false,
                    pools_root: [0xBB; 32],
                    ..sound_bucket(3, 4, 0xAA)
                }],
                4,
                Err(DedupError::SealPoolUnsound {
                    ctx: c,
                    fs_epoch: 3,
                }),
                "unsound precedes the consistency check: never validate garbage",
            ),
        ];
        for (buckets, declared, expected, why) in table {
            assert_eq!(&seal_sum_binding(c, declared, buckets), &expected, "{why}");
        }
    }

    /// The fold binding (check 4): the declared fold must equal the pool's own. Trivial by
    /// construction — the substance is in *what* the caller passes as `pool_fold`, which the
    /// state-level tests cover — so this pins the contract and the diagnostic, nothing more.
    #[test]
    fn seal_fold_binding_table() {
        let c = ctx(7);
        assert_eq!(
            seal_fold_binding(c, [0xF0; 32], [0xF0; 32]),
            Ok(()),
            "an exact match binds"
        );
        assert_eq!(
            seal_fold_binding(c, [0xF1; 32], [0xF0; 32]),
            Err(DedupError::SealFoldMismatch {
                ctx: c,
                declared: [0xF1; 32],
                computed: [0xF0; 32]
            }),
            "a different fold means a different record set"
        );
        // The all-zero fold is not special HERE: "absent" is decided by the activation gate in
        // the apply, not by this decision. Once the binding is on, declaring nothing is declaring
        // the wrong value — which is what makes the gate the honest place for the rollout.
        assert!(
            seal_fold_binding(c, [0; 32], [0xF0; 32]).is_err(),
            "an undeclared fold does not pass an active binding"
        );
    }

    /// The diagnostic `counted` saturates rather than wraps on absurd pool sums (the binding
    /// itself already failed closed on the multi-pool shape).
    #[test]
    fn seal_count_binding_diagnostic_saturates() {
        let err = seal_count_binding(ctx(7), 1, [u64::MAX, 2]).unwrap_err();
        assert_eq!(
            err,
            DedupError::SealCountMismatch {
                ctx: ctx(7),
                declared: 1,
                counted: u64::MAX
            },
            "the cross-pool diagnostic saturates instead of wrapping"
        );
    }
}
