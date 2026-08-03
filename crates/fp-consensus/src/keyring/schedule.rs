//! Pure trigger math for the keyring driver: every fn here is a deterministic function of
//! finalized height / consensus day (never wall clock), so all nodes pick identical rounds
//! in an identical order. Kept free of I/O so the trigger rules are table-testable.

use std::collections::BTreeMap;

use fp_state::dedup::TimeAnchor;
use fp_state::management::canonical_window;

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
