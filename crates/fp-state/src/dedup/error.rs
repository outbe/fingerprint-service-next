//! Dedup state-machine errors — the typed **divergence signals**.
//!
//! Each variant carries the identifying key of a way canonical state could fork,
//! mirroring `crate::management::CommitteeError::{SplitBrain, DkgAgreementConflict}`.
//! Because `apply` is deterministic, every honest node produces the *identical*
//! rejection for the same ordered log; a node that instead accepted a conflicting
//! input (or computed a different root) is the detectably-Byzantine one (`SEC-3`,
//! `FR-12`, `T-5`). These are rejections, not crashes — a rejected command leaves
//! state unchanged and the log continues.

use super::context::LoaderContext;
use fp_types::dedup::ClaimRefusal;

/// A rejected dedup mutation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DedupError {
    /// A `ClaimBatch` targeted an fs-epoch bucket already past its retention window
    /// at this height (the key is dead; the bucket is evicted). Rejected whole —
    /// a duplicate claim, by contrast, is a normal per-entry *outcome*
    /// ([`super::state::ClaimStatus::Duplicate`]), not this error.
    #[error("fs_epoch {fs_epoch}: claim rejected — bucket expired at day {current_day}")]
    ClaimEpochExpired {
        /// The expired bucket.
        fs_epoch: u32,
        /// The consensus current day at the claim's height.
        current_day: u64,
    },

    /// A claim into an fs-epoch too far in the future (`docs/consensus-time.md` §7): with
    /// the consensus clock trustworthy, `fs_epoch` is bounded by the applying block's own
    /// epoch plus [`FUTURE_EPOCH_SLACK`](super::state::FUTURE_EPOCH_SLACK) — a settlement
    /// is fingerprinted after it settles, so an honest batch can never be dated past the
    /// next epoch. Unbounded, a future-dated claim would open a bucket that outlives its
    /// seal bucket. Rejected whole, like [`Self::ClaimEpochExpired`].
    #[error("fs_epoch {fs_epoch}: claim rejected — future-dated past epoch {max_epoch} (day {current_day})")]
    ClaimEpochFuture {
        /// The future-dated bucket.
        fs_epoch: u32,
        /// The highest fs-epoch a claim may name on this day (`epoch_of(day) + slack`).
        max_epoch: u32,
        /// The consensus current day at the claim's block.
        current_day: u64,
    },

    /// A `Seal` for `ctx` conflicts with what the pool already holds: the same `seal_id`
    /// with a different `count`/`f_fold` or attester (an attempt is immutable once proposed),
    /// an attester other than the one the pool's first attempt named, or — once an attempt
    /// is `SealState::Confirmed` — a new attempt or a replay of any other. Re-sealing an attempt
    /// with identical values is a silent idempotent no-op (`FR-5`), and a fresh `seal_id`
    /// over an open pool is a new attempt, not a conflict. Rejected identically on every node
    /// (a divergence signal).
    #[error("loader_context {ctx:?}: seal conflicts with a prior seal for the same batch")]
    SealConflict {
        /// The batch cursor whose seal conflicts.
        ctx: LoaderContext,
    },

    /// A `Certify` named an attempt (`ctx`, pool, `seal_id`) that was never proposed. There is
    /// no record to attach the committee's statement to, and no handle message it could have
    /// been made over: the message binds the record's count, fold and pool epoch.
    /// Deterministic on every node — the same ordered log yields the same seal store — so it is
    /// a rejection, not a fault.
    #[error("loader_context {ctx:?}: certify rejected — the batch is not sealed")]
    CertifyUnsealed {
        /// The unsealed cursor a certificate named.
        ctx: LoaderContext,
    },

    /// A `Certify` carried a `group_key` that is not the one replicated state knows for its
    /// pool epoch (or named an epoch the finalized directory has no record of). Refused
    /// **before** the signature is checked: a signature verifies against whatever key is
    /// offered with it, so accepting a caller's key would let any party mint a certificate
    /// under a key of its own and have every replica store it as the committee's.
    #[error("loader_context {ctx:?}: certify rejected — group_key is not the committee's for epoch {fs_epoch}")]
    CertifyKeyMismatch {
        /// The cursor being certified.
        ctx: LoaderContext,
        /// The attempt's pool epoch, whose attestation key signs the certificate.
        fs_epoch: u32,
    },

    /// A `Certify`'s signature did not verify under the epoch's group key over the handle
    /// message rebuilt from the record. Every replica rebuilds the same bytes from the same
    /// finalized record and runs the same pairing, so this is a deterministic rejection — and
    /// it is the check that makes the stored certificate mean something: state never holds a
    /// signature it has not verified.
    #[error("loader_context {ctx:?}: certify rejected — signature does not verify under epoch {fs_epoch}'s key")]
    CertifyInvalidSignature {
        /// The cursor being certified.
        ctx: LoaderContext,
        /// The attempt's pool epoch, whose attestation key signs the certificate.
        fs_epoch: u32,
    },

    /// A **new** first-claim was attempted under a `ctx` whose pool is already confirmed — the
    /// post-confirmation claim freeze (this was `ClaimAfterSeal` while a seal request froze the
    /// pool by itself). Only an attempt in `SealState::Confirmed`
    /// freezes; a `Proposed` one (what a `Seal` request cuts) leaves the pool open. A confirmed
    /// batch's claim set is immutable, so growing it is refused; the whole `ClaimBatch` is
    /// rejected (leaving state unchanged). Idempotent re-claims (the `F` is already claimed
    /// under this ctx) and `Duplicate`s (the `F` is held by another cursor) are **not** new
    /// claims — they add nothing to the pool and are allowed, so a full replay of a confirmed
    /// batch is a harmless no-op.
    #[error("loader_context {ctx:?}: new claim rejected — the batch is already confirmed")]
    ClaimAfterConfirm {
        /// The sealed batch cursor a new claim targeted.
        ctx: LoaderContext,
    },

    /// A new `Seal` named a pool whose epoch is past its retention (`e_end + W`) on the
    /// applying block's day. The pool's claim bucket is evicted and the epoch's keys are erased,
    /// so nothing could bind the seal and no certificate could be made under the pool's own
    /// attestation key: a pool the service can no longer claim into cannot be sealed either.
    /// A replay of an attempt proposed while the pool was live stays an idempotent no-op.
    #[error("fs_epoch {fs_epoch}: seal rejected — the pool's epoch expired at day {current_day}")]
    SealEpochExpired {
        /// The expired pool epoch.
        fs_epoch: u32,
        /// The consensus current day at the seal's block.
        current_day: u64,
    },

    /// A new `Seal` that does not bind to exactly one finalized first-claim pool of
    /// `declared` records — the count binding, `FR-3`'s weak form (settled check 3:
    /// `count == n_claims(ctx, fs_epoch)`). Accepted only when the cursor occupies
    /// exactly one live `(ctx, fs_epoch)` pool whose size equals `declared`; rejected
    /// when it has none (sealed before any claim, every record lost to another batch,
    /// or the pool has evicted → `counted == 0`), when it spans two or more live
    /// epoch pools (a cross-epoch batch is malformed — `Seal` names no epoch, so the
    /// binding fails closed rather than substitute a foreign epoch's count), or when
    /// the single pool's size differs from `declared`. Only a `Claimed` outcome
    /// populates a pool (`Idempotent` re-claims and `Duplicate` losers do not), so a
    /// live pool is always ≥1 and the rule subsumes FR-3's claimed/clean and nonzero
    /// checks. `counted` is the cursor's total live first-claims across every epoch
    /// pool — a diagnostic, not the compared value (the binding is against a single
    /// pool, never the sum).
    #[error("loader_context {ctx:?}: seal declares {declared} records but no single fs-epoch pool matches ({counted} first-claims live under this batch across epoch pools)")]
    SealCountMismatch {
        /// The batch cursor being sealed.
        ctx: LoaderContext,
        /// The record count the seal declared.
        declared: u64,
        /// The cursor's total live finalized first-claims across all epoch buckets.
        counted: u64,
    },

    /// A new `Seal` refused because a live claim bucket's per-`(ctx, fs_epoch)` pool table was
    /// **not recovered trustworthily** (the Phase-7 `acc_sound`-style honesty arm): the bucket
    /// holds claims but no durable pool decomposition vouched for by its committed `BucketMeta`
    /// (a pre-Phase-7 store, or a decomposition that failed the recovery cross-check and was
    /// dropped). While ANY live bucket is in that state, pool membership is unknowable — the
    /// cursor might hold invisible pre-restart claims there — so the sum binding fails closed
    /// rather than validate garbage. Deterministic: soundness is a pure function of the
    /// replicated durable state every honest node restarted from; a node that never restarted
    /// mid-epoch simply never has an unsound bucket. Fresh genesis makes this arm test-only.
    #[error("loader_context {ctx:?}: seal refused — fs_epoch {fs_epoch}'s pool accumulators were not recovered trustworthily")]
    SealPoolUnsound {
        /// The batch cursor being sealed.
        ctx: LoaderContext,
        /// The live bucket whose pool table is unsound.
        fs_epoch: u32,
    },

    /// A new `Seal` whose `(ctx, fs_epoch)` pool fails the **sum binding** (Phase 7, beside
    /// `PL-255`'s count binding): the bucket's per-pool accumulator decomposition does not
    /// re-fold to the bucket accumulator — the server's indexed truth, committed atomically
    /// with the claims themselves. The seal's own `cfold`/`total_c` are deliberately NOT the
    /// compared values: they are opaque BDP commitments over `C`, which the FS never holds
    /// (`SEC-2`), so the binding is server-side consistency of the pool sum with the indexed
    /// claim set. Fail-closed and deterministic on every node.
    #[error("loader_context {ctx:?}: seal refused — fs_epoch {fs_epoch}'s pool sums fold to {pools_root:02x?} but the bucket accumulator is {bucket_root:02x?}")]
    SealSumMismatch {
        /// The batch cursor being sealed.
        ctx: LoaderContext,
        /// The bucket holding the cursor's single live pool.
        fs_epoch: u32,
        /// The field-sum of every per-ctx pool accumulator in the bucket.
        pools_root: [u8; 32],
        /// The bucket accumulator's root (the committed indexed truth).
        bucket_root: [u8; 32],
    },

    /// A new `Seal` whose declared `f_fold` does not equal the FS's own fold over the cursor's
    /// consensus-finalized first-claims — the settled check 4. The folds differ iff the record
    /// sets do, so this is what a seal that omits, adds, or substitutes a record fails on.
    ///
    /// Unlike `cfold`/`total_c` — which range over `C`, the FS holds none of, and so can only be
    /// echoed — `f_fold` ranges over the `(F, ctx)` pairs the FS finalized itself, which is why
    /// it is the one declared aggregate a server-side recomputation can refute. Deterministic on
    /// every node: both sides are folds over the same ordered claim log. Says nothing about
    /// amounts; the FS is amount-blind by design.
    #[error("loader_context {ctx:?}: seal refused — declared f_fold {declared:02x?} but the cursor's finalized claims fold to {computed:02x?}")]
    SealFoldMismatch {
        /// The batch cursor being sealed.
        ctx: LoaderContext,
        /// The fold the seal declared.
        declared: [u8; 32],
        /// The fold the FS computed over the cursor's pool.
        computed: [u8; 32],
    },

    /// An explicit `Evict` was ordered for a bucket that is not yet past its
    /// retention window at the current height — refused so eviction stays
    /// height-deterministic (`ST-6`, `NFR-5`).
    #[error("fs_epoch {fs_epoch}: evict rejected — bucket not expired at this height")]
    EvictNotExpired {
        /// The bucket the premature evict targeted.
        fs_epoch: u32,
    },
}

impl DedupError {
    /// The refused epoch and the claim refusal this rejection is, if it is one:
    /// [`Self::ClaimEpochExpired`] and [`Self::ClaimEpochFuture`] refuse a page's claims into one
    /// epoch on the applying block's day, which the front door answers per record rather than
    /// as a failed page.
    pub fn claim_refusal(&self) -> Option<(u32, ClaimRefusal)> {
        match *self {
            Self::ClaimEpochExpired { fs_epoch, .. } => {
                Some((fs_epoch, ClaimRefusal::EpochExpired))
            }
            Self::ClaimEpochFuture { fs_epoch, .. } => Some((fs_epoch, ClaimRefusal::EpochAhead)),
            _ => None,
        }
    }
}
