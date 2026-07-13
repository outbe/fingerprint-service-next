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

    /// An explicit `Evict` was ordered for a bucket that is not yet past its
    /// retention window at the current height — refused so eviction stays
    /// height-deterministic (`ST-6`, `NFR-5`).
    #[error("fs_epoch {fs_epoch}: evict rejected — bucket not expired at this height")]
    EvictNotExpired {
        /// The bucket the premature evict targeted.
        fs_epoch: u32,
    },
}
