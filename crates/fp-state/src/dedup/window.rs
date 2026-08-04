//! Height-deterministic time & retention arithmetic (`ST-6`/`NFR-3`/`NFR-5`).
//!
//! Eviction and epoch-liveness must be a pure function of **consensus height**,
//! never wall-clock — a wall-clock read would fork the state root across nodes.
//! A [`TimeAnchor`] (genesis instant + fixed block interval, both consensus
//! parameters fixed at genesis) maps a finalized block height to a UTC day index
//! deterministically, so every node computes the same "current day" at height `H`
//! and therefore evicts the same bucket at the same height.

use fp_canonical::{EPOCH_LEN_DAYS, WINDOW_DAYS};

/// Seconds per UTC day.
pub(crate) const SECS_PER_DAY: u64 = 86_400;

/// Maps FS finalized block height → UTC day, deterministically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimeAnchor {
    /// UTC seconds at genesis (height 0).
    pub genesis_secs: u64,
    /// Fixed seconds per block (the FS Simplex cadence).
    pub block_interval_secs: u64,
}

impl TimeAnchor {
    /// Construct an anchor.
    pub const fn new(genesis_secs: u64, block_interval_secs: u64) -> Self {
        Self { genesis_secs, block_interval_secs }
    }

    /// Consensus "now" in UTC seconds at `height` (saturating; monotonic in height).
    pub const fn current_secs(&self, height: u64) -> u64 {
        self.genesis_secs.saturating_add(height.saturating_mul(self.block_interval_secs))
    }

    /// Consensus "now" as a UTC day index at `height`.
    pub const fn current_day(&self, height: u64) -> u64 {
        self.current_secs(height) / SECS_PER_DAY
    }
}

/// The last day bucket `fs_epoch` is retained: `e_end + W = 7e + 6 + 21 = 7e + 27`.
///
/// Equal by construction to `crate::management::canonical_window(fs_epoch).1` (the
/// `expires_day`) — both derive from `fp_canonical`'s `EPOCH_LEN_DAYS`/`WINDOW_DAYS`, the
/// single window-arithmetic home, and the agreement is pinned by the
/// `expiry_agrees_with_the_directorys_canonical_window` cross-check test below.
const fn bucket_expires_day(fs_epoch: u32) -> u64 {
    let l = EPOCH_LEN_DAYS as u64;
    let w = WINDOW_DAYS as u64;
    (fs_epoch as u64) * l + (l - 1) + w
}

/// Whether `fs_epoch` is past its retention window at `current_day` — the evict /
/// refuse-claim predicate (`ST-6`). Precise: a bucket is live through exactly
/// `bucket_expires_day` inclusive, dropped the first day after.
pub(crate) const fn is_expired(fs_epoch: u32, current_day: u64) -> bool {
    current_day > bucket_expires_day(fs_epoch)
}

/// The fs-epoch a UTC `day` falls in (`⌊day / L⌋`) — used to partition
/// seal records into evictable buckets by their apply day.
pub(crate) const fn epoch_of_day(day: u64) -> u32 {
    (day / EPOCH_LEN_DAYS as u64) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_is_e_end_plus_w() {
        // Epoch 0 spans days 0..=6; retained through day 6+21 = 27.
        assert_eq!(bucket_expires_day(0), 27);
        assert!(!is_expired(0, 27));
        assert!(is_expired(0, 28));
        // Epoch 1 spans 7..=13; retained through 13+21 = 34.
        assert_eq!(bucket_expires_day(1), 34);
    }

    #[test]
    fn anchor_maps_height_to_day_deterministically() {
        // genesis at day 100 (secs), 1s blocks.
        let a = TimeAnchor::new(100 * SECS_PER_DAY, 1);
        assert_eq!(a.current_day(0), 100);
        assert_eq!(a.current_day(SECS_PER_DAY), 101); // one day of blocks later
    }

    #[test]
    fn epoch_of_day_is_floor_div_l() {
        assert_eq!(epoch_of_day(0), 0);
        assert_eq!(epoch_of_day(6), 0);
        assert_eq!(epoch_of_day(7), 1);
    }

    /// The two window computations that MUST agree — this module's retention expiry and the
    /// management directory's `canonical_window` — checked over a representative epoch grid.
    /// Both derive from `fp_canonical`'s `EPOCH_LEN_DAYS`/`WINDOW_DAYS` (the single home); this
    /// table is what makes drift a test failure instead of a comment's promise: a bucket that
    /// outlives (or dies before) its directory record would silently desynchronize eviction
    /// from key expiry.
    #[test]
    fn expiry_agrees_with_the_directorys_canonical_window() {
        use crate::management::canonical_window;
        // Epochs across the whole u32 range the day arithmetic must stay exact over:
        // genesis, small, the spec-0002 V1 epoch, year-scale, and the extreme end.
        let epochs: &[u32] = &[0, 1, 2, 51, 52, 2907, 2908, 10_000, 1_000_000, u32::MAX - 1, u32::MAX];
        for &e in epochs {
            let (opens, expires) = canonical_window(e);
            assert_eq!(
                bucket_expires_day(e),
                expires,
                "epoch {e}: retention expiry must equal the directory's expires_day"
            );
            // And the day the bucket opens maps back into the same epoch (the two files also
            // agree on where an epoch STARTS, not just where it ends).
            assert_eq!(epoch_of_day(opens), e, "epoch {e}: opens_day maps back");
            // The boundary semantics stay inclusive-through-expiry on both sides.
            assert!(!is_expired(e, expires), "epoch {e}: live through expires_day inclusive");
            assert!(is_expired(e, expires + 1), "epoch {e}: dropped the day after");
        }
    }
}
