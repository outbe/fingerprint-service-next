//! Epoch lifecycle status — the shared vocabulary between the directory (which
//! publishes it) and the nodes (which gate evaluation on it). A pure enum, not a
//! role, so it lives in core where every tier can agree on it (spec-0004 §6).

/// Lifecycle status of an epoch key. Only [`Live`](EpochStatus::Live) epochs may
/// be evaluated; the directory derives this from the current day and the epoch's
/// window, and nodes refuse anything else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpochStatus {
    /// DKG not yet finalized, or the epoch has not opened — defer (evaluating a
    /// non-open epoch would fork `F`).
    Pending,
    /// Open and usable: `day ∈ [opens_day, expires_day]` (i.e. `[e_start,
    /// e_end + W]`).
    Live,
    /// Past `expires_day` (`e_end + W`); the key is dead — shares are erased
    /// (S4) and the directory entry is a tombstone for clean `EXPIRED` replies.
    Expired,
}
