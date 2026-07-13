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
/// Matches `crate::management::canonical_window(fs_epoch).1` (the `expires_day`); both
/// derive from the single `fp_canonical` `EPOCH_LEN_DAYS`/`WINDOW_DAYS` constants,
/// so they cannot drift.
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
}
