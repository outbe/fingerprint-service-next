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

    /// A `Seal` for `ctx` conflicts with a prior seal recorded for the same batch
    /// (different `cfold`/`total_c`/`count`). Re-sealing with identical values is a
    /// silent idempotent no-op (`FR-5`); only a *different* seal is a conflict, and
    /// it is rejected identically on every node (a divergence signal).
    #[error("loader_context {ctx:?}: seal conflicts with a prior seal for the same batch")]
    SealConflict {
        /// The batch cursor whose seal conflicts.
        ctx: LoaderContext,
    },

    /// A **new** first-claim was attempted under a `ctx` that is already `SEALED` — the
    /// post-seal claim freeze (`ClaimAfterSeal`). A sealed batch's claim set is immutable,
    /// so growing it post-seal is refused; the whole `ClaimBatch` is rejected (leaving
    /// state unchanged). Idempotent re-claims (the `F` is already claimed under this ctx)
    /// and `Duplicate`s (the `F` is held by another cursor) are **not** new claims — they
    /// add nothing to the sealed pool and are allowed, so a full replay of a sealed batch
    /// is a harmless no-op.
    #[error("loader_context {ctx:?}: new claim rejected — the batch is already sealed")]
    ClaimAfterSeal {
        /// The sealed batch cursor a new claim targeted.
        ctx: LoaderContext,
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

    /// An explicit `Evict` was ordered for a bucket that is not yet past its
    /// retention window at the current height — refused so eviction stays
    /// height-deterministic (`ST-6`, `NFR-5`).
    #[error("fs_epoch {fs_epoch}: evict rejected — bucket not expired at this height")]
    EvictNotExpired {
        /// The bucket the premature evict targeted.
        fs_epoch: u32,
    },
}
