//! Day-deterministic retention arithmetic (`ST-6`/`NFR-3`/`NFR-5`).
//!
//! Eviction and epoch-liveness must be a pure function of the **finalized chain**,
//! never a node's wall clock — a wall-clock read would fork the state root across
//! nodes. The "current day" is the genesis-relative day of the applying block's
//! consensus timestamp (`docs/consensus-time.md`): the applier computes it once per
//! block via [`fp_canonical::Calendar::day_of`] and threads it into every apply/evict
//! call here, so this module never owns a clock. The timestamp is quorum-verified
//! monotone non-decreasing, so the day these predicates see never regresses and a
//! dropped bucket can never re-open.

use fp_canonical::{EPOCH_LEN_DAYS, WINDOW_DAYS};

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

/// The fs-epoch a genesis-relative `day` falls in (`⌊day / L⌋`) — used to
/// partition seal records into evictable buckets by their apply day.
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
        let epochs: &[u32] = &[
            0,
            1,
            2,
            51,
            52,
            2907,
            2908,
            10_000,
            1_000_000,
            u32::MAX - 1,
            u32::MAX,
        ];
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
            assert!(
                !is_expired(e, expires),
                "epoch {e}: live through expires_day inclusive"
            );
            assert!(
                is_expired(e, expires + 1),
                "epoch {e}: dropped the day after"
            );
        }
    }
}
