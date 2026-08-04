//! Pure trigger math for the keyring driver: every fn here is a deterministic function of
//! finalized height / consensus day (never wall clock), so all nodes pick identical rounds
//! in an identical order. Kept free of I/O so the trigger rules are table-testable.
//!
//! This includes the D5 **boot-round** math (§6.1 boot-round unification): the in-window
//! boot set ([`in_window_epochs`]) and the fresh-vs-recovered partition
//! ([`partition_boot_epochs`]) that decide which gen-0 ceremonies the driver still owes.

use std::collections::{BTreeMap, BTreeSet};

use fp_state::dedup::TimeAnchor;
use fp_state::management::{canonical_window, EPOCH_LEN_DAYS};

/// The first finalized height whose consensus day reaches `day` (0 if genesis is already
/// past it) — the deterministic inverse of [`TimeAnchor::current_day`], used to give a
/// rolled-over epoch the SAME reshare-cadence origin on every node.
pub(crate) fn first_height_of_day(anchor: &TimeAnchor, day: u64) -> u64 {
    let target_secs = day.saturating_mul(86_400);
    let from_genesis = target_secs.saturating_sub(anchor.genesis_secs);
    from_genesis.div_ceil(anchor.block_interval_secs.max(1))
}

/// The rollover-window predicate: whether consensus `day` has entered the lead window for
/// `next_epoch`'s fresh-key DKG (`lead` days before its `opens_day`). `lead == 0` is the
/// kill switch — the window never opens.
pub(crate) fn rollover_due(day: u64, next_epoch: u32, lead: u64) -> bool {
    lead > 0 && day >= canonical_window(next_epoch).0.saturating_sub(lead)
}

/// The reshare-due computation for one chain: `(height - origin) / R` is the due generation
/// — returns the NEXT generation (`generation + 1`) when the chain's origin-relative
/// boundary has passed, advanced one at a time so a missed/lossy ping never skips a
/// generation. `None` while the current generation is still within its cadence window.
pub(crate) fn reshare_due(height: u64, origin_height: u64, generation: u32, r: u64) -> Option<u32> {
    ((height.saturating_sub(origin_height)) / r > generation as u64).then_some(generation + 1)
}

/// The initial rollover cursor: `max(every boot chain) + 1`, floored by `next_epoch_floor`
/// (see [`KeyringParams::next_epoch_floor`](super::driver::KeyringParams::next_epoch_floor)
/// — a restart where a recovered-but-shareless epoch sits above every chain in `initial`
/// must still start the cursor past it).
pub(crate) fn next_epoch_cursor<V>(next_epoch_floor: u32, initial: &BTreeMap<u32, V>) -> u32 {
    next_epoch_floor.max(initial.keys().next_back().map_or(0, |&e| e + 1))
}

/// The D5 boot-set boundary math: `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}` with
/// `L = 7`, `W = 21` — window edges are INCLUSIVE on both sides, and the set clamps (never
/// underflows) near epoch 0.
pub fn in_window_epochs(genesis_day: u64) -> Vec<u32> {
    let newest = (genesis_day / EPOCH_LEN_DAYS) as u32;
    (newest.saturating_sub(3)..=newest)
        .filter(|&e| {
            let (opens, expires) = canonical_window(e);
            opens <= genesis_day && genesis_day <= expires
        })
        .collect()
}

/// The D5-vs-restart decision (pure, unit-testable): split `boot_epochs` into (a) epochs to
/// freshly DKG this run, and (b) epochs a PRIOR run already finalized (present in
/// `recovered_epochs`) — the restart gap owned by P2 sealed-share persistence / P6 reshare
/// re-admission. Re-DKG-ing (b) would be rejected by the directory's SplitBrain guard (a
/// fresh DKG draws a fresh random `k_e`, and the recovered record already pins the old one);
/// this decides NOT to attempt it in the first place, so the boot log names the gap plainly
/// instead of a generic rejection deep in consensus apply.
pub fn partition_boot_epochs(boot_epochs: &[u32], recovered_epochs: &BTreeSet<u32>) -> (Vec<u32>, Vec<u32>) {
    let mut to_dkg = Vec::new();
    let mut already_finalized = Vec::new();
    for &e in boot_epochs {
        if recovered_epochs.contains(&e) {
            already_finalized.push(e);
        } else {
            to_dkg.push(e);
        }
    }
    (to_dkg, already_finalized)
}

#[cfg(test)]
mod tests {
    use super::{in_window_epochs, partition_boot_epochs};
    use std::collections::BTreeSet;

    /// The D5 boot-set boundary math: `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}`
    /// with `L = 7`, `W = 21` — window edges are INCLUSIVE on both sides, and the set
    /// clamps (never underflows) near epoch 0.
    #[test]
    fn in_window_epochs_covers_the_d5_boundaries() {
        // Mid-window: day 25 sits inside epoch 3's week (21..=27); epochs 0..=3 all open.
        assert_eq!(in_window_epochs(25), vec![0, 1, 2, 3]);
        // Exactly on expires_day(0) = 27: epoch 0 is STILL in-window on its last day.
        assert_eq!(in_window_epochs(27), vec![0, 1, 2, 3]);
        // Exactly on opens_day(4) = 28: epoch 4 enters, epoch 0 fell out the day before.
        assert_eq!(in_window_epochs(28), vec![1, 2, 3, 4]);
        // Near epoch 0 the set clamps instead of underflowing (saturating_sub):
        assert_eq!(in_window_epochs(0), vec![0], "genesis day 0 → only epoch 0 exists");
        assert_eq!(in_window_epochs(6), vec![0], "all of week 0 → still only epoch 0");
        assert_eq!(in_window_epochs(7), vec![0, 1], "opens_day(1) → epoch 1 enters");
        assert_eq!(in_window_epochs(20), vec![0, 1, 2], "week 2, clamp still short of 4");
        // Steady state (the production shape): always exactly the last 4 weeks.
        assert_eq!(in_window_epochs(20354), vec![2904, 2905, 2906, 2907]);
    }

    /// The D5-vs-restart partition: an epoch present in the recovered directory is NEVER a
    /// DKG target (it would be rejected as a split brain, or worse fork if it somehow
    /// wasn't) — a fresh deployment (nothing recovered) DKGs everything; a restart DKGs only
    /// what no prior run ever finalized.
    #[test]
    fn partition_boot_epochs_never_redkgs_a_recovered_epoch() {
        let boot = vec![2904u32, 2905, 2906, 2907];

        // Fresh deployment: nothing recovered ⇒ everything goes to DKG.
        let (to_dkg, done) = partition_boot_epochs(&boot, &BTreeSet::new());
        assert_eq!(to_dkg, boot);
        assert!(done.is_empty());

        // A restart shortly after boot: 2904/2905 were finalized by the prior run
        // (recovered), 2906/2907 were not yet reached — only those go to DKG.
        let recovered = BTreeSet::from([2904u32, 2905]);
        let (to_dkg, done) = partition_boot_epochs(&boot, &recovered);
        assert_eq!(to_dkg, vec![2906, 2907]);
        assert_eq!(done, vec![2904, 2905]);

        // A restart long after full service: every boot epoch already recovered ⇒ NOTHING
        // goes to DKG (the empty-`to_dkg` case `next_epoch_floor` exists to make safe).
        let recovered: BTreeSet<u32> = boot.iter().copied().collect();
        let (to_dkg, done) = partition_boot_epochs(&boot, &recovered);
        assert!(to_dkg.is_empty());
        assert_eq!(done, boot);
    }
}
