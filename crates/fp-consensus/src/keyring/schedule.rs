//! Pure trigger math for the keyring driver: every fn here is a deterministic function of
//! finalized height / consensus day (never wall clock), so all nodes pick identical rounds
//! in an identical order. Kept free of I/O so the trigger rules are table-testable.
//!
//! This includes the D5 **boot-round** math (§6.1 boot-round unification): the in-window
//! boot set ([`in_window_epochs`]) and the fresh-vs-recovered partition
//! ([`partition_boot_epochs`]) that decide which gen-0 ceremonies the driver still owes.

use std::collections::{BTreeMap, BTreeSet};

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

/// The D5 boot-set boundary math: `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}` with
/// `L = 7`, `W = 21` — window edges are INCLUSIVE on both sides, and the set clamps (never
/// underflows) near epoch 0.
pub fn in_window_epochs(genesis_day: u64) -> Vec<u32> {
    let newest = (genesis_day / fp_canonical::EPOCH_LEN_DAYS as u64) as u32;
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
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    /// The D5 boot-set boundary table: `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}`
    /// with `L = 7`, `W = 21` (`opens = 7e`, `expires = 7e + 27`) — window edges are
    /// INCLUSIVE on both sides, exact 7-day boundaries flip membership on the boundary day
    /// itself, and the set clamps (never underflows) near epoch 0.
    #[test]
    fn in_window_epochs_covers_the_d5_boundaries() {
        let cases: &[(u64, &[u32], &str)] = &[
            // ── genesis / clamp region ─────────────────────────────────────────────────
            (0, &[0], "genesis day 0 → only epoch 0 exists"),
            (6, &[0], "all of week 0 → still only epoch 0"),
            (7, &[0, 1], "opens_day(1): exact 7-day boundary admits epoch 1"),
            (13, &[0, 1], "last day before opens_day(2)"),
            (14, &[0, 1, 2], "opens_day(2): exact 7-day boundary admits epoch 2"),
            (20, &[0, 1, 2], "week 2, clamp still short of 4"),
            (21, &[0, 1, 2, 3], "opens_day(3): the first full 4-epoch set"),
            // ── window tail around epoch 0's expiry ────────────────────────────────────
            (25, &[0, 1, 2, 3], "mid-window inside epoch 3's week"),
            (27, &[0, 1, 2, 3], "expires_day(0) = 27: epoch 0 in-window through its last day"),
            (28, &[1, 2, 3, 4], "opens_day(4) = 28: epoch 4 enters, epoch 0 fell out the day before"),
            // ── steady state (the production shape): always exactly the last 4 weeks ──
            (20349, &[2904, 2905, 2906, 2907], "opens_day(2907): newest epoch enters"),
            (20354, &[2904, 2905, 2906, 2907], "steady state mid-week"),
            (20355, &[2904, 2905, 2906, 2907], "window tail: expires_day(2904), still in"),
            (20356, &[2905, 2906, 2907, 2908], "opens_day(2908): 2908 enters, 2904 fell out"),
        ];
        for &(day, want, note) in cases {
            assert_eq!(in_window_epochs(day), want, "day {day}: {note}");
        }
    }

    /// The D5-vs-restart partition table: an epoch present in the recovered directory is
    /// NEVER a DKG target (it would be rejected as a split brain, or worse fork if it
    /// somehow wasn't) — a fresh deployment (nothing recovered) DKGs everything; a restart
    /// DKGs only what no prior run ever finalized; recovered epochs outside the boot set
    /// are ignored.
    #[test]
    fn partition_boot_epochs_never_redkgs_a_recovered_epoch() {
        /// (boot_epochs, recovered, want_to_dkg, want_already_finalized, note)
        type Case<'a> = (&'a [u32], &'a [u32], &'a [u32], &'a [u32], &'a str);
        let boot = [2904u32, 2905, 2906, 2907];
        let cases: &[Case] = &[
            // (boot_epochs, recovered, want_to_dkg, want_already_finalized, note)
            (&boot, &[], &boot, &[], "fresh deployment: nothing recovered → everything DKGs"),
            (
                &boot,
                &[2904, 2905],
                &[2906, 2907],
                &[2904, 2905],
                "restart shortly after boot: only the never-finalized tail DKGs",
            ),
            (
                &boot,
                &boot,
                &[],
                &boot,
                "restart after full service: NOTHING DKGs (the empty-to_dkg case next_epoch_floor makes safe)",
            ),
            (
                &boot,
                &[1, 2903, 2904],
                &[2905, 2906, 2907],
                &[2904],
                "recovered epochs OUTSIDE the boot window are ignored, not resurrected",
            ),
            (&[], &[2904], &[], &[], "empty boot set → both halves empty"),
        ];
        for &(boot_epochs, recovered, want_dkg, want_done, note) in cases {
            let recovered: BTreeSet<u32> = recovered.iter().copied().collect();
            let (to_dkg, done) = partition_boot_epochs(boot_epochs, &recovered);
            assert_eq!(to_dkg, want_dkg, "{note}");
            assert_eq!(done, want_done, "{note}");
        }
    }

    /// The rollover-window predicate table: the window opens exactly `lead` days before
    /// `opens_day(next_epoch)` (inclusive), stays open forever after (the cursor, not the
    /// predicate, advances past it), `lead == 0` is the kill switch, and the lead clamps
    /// (never underflows) near epoch 0. With `next_epoch = 4`: `opens_day = 28`, so
    /// `lead = 7` opens the window on day 21.
    #[test]
    fn rollover_due_boundary_table() {
        let cases: &[(u64, u32, u64, bool, &str)] = &[
            // (day, next_epoch, lead, want, note)
            (20, 4, 7, false, "one day before the lead window opens"),
            (21, 4, 7, true, "due exactly at the window boundary (opens_day − lead)"),
            (27, 4, 7, true, "inside the lead window"),
            (28, 4, 7, true, "on opens_day itself"),
            (10_000, 4, 7, true, "far after: the predicate stays true (the cursor moves on)"),
            (6, 1, 1, true, "lead 1: due the day before opens_day(1) = 7"),
            (5, 1, 1, false, "lead 1: not due two days before"),
            (u64::MAX, 4, 0, false, "lead 0 is the kill switch — the window NEVER opens"),
            (0, 0, 7, true, "epoch 0 clamps: opens_day 0 − lead saturates to day 0"),
            (0, 1, 30, true, "oversized lead clamps to day 0 instead of underflowing"),
        ];
        for &(day, next_epoch, lead, want, note) in cases {
            assert_eq!(rollover_due(day, next_epoch, lead), want, "day {day}, e{next_epoch}, lead {lead}: {note}");
        }
    }

    /// The reshare-due table over `(height − origin) / R > generation`: due exactly at the
    /// origin-relative boundary, not one block before, advanced ONE generation at a time no
    /// matter how far past (a missed/lossy ping never skips a generation), and origin
    /// offsets shift the whole cadence (heights below the origin saturate to not-due).
    /// `R > 0` is the caller's guard (`driver.rs` skips the check entirely when `r == 0`).
    #[test]
    fn reshare_due_boundary_table() {
        const R: u64 = 100;
        let cases: &[(u64, u64, u32, Option<u32>, &str)] = &[
            // (height, origin_height, generation, want, note)
            (99, 0, 0, None, "one block before the gen-1 boundary"),
            (100, 0, 0, Some(1), "due exactly at the boundary (origin + R)"),
            (101, 0, 0, Some(1), "just past the boundary"),
            (550, 0, 0, Some(1), "far after: still gen+1 only — one generation at a time"),
            (550, 0, 5, None, "gen 5 current, within its cadence window"),
            (599, 0, 5, None, "one block before the gen-6 boundary"),
            (600, 0, 5, Some(6), "gen-6 boundary exactly"),
            (1099, 1000, 0, None, "anchor offset: one block before origin + R"),
            (1100, 1000, 0, Some(1), "anchor offset: due exactly at origin + R"),
            (500, 1000, 0, None, "height below the origin saturates to not-due"),
            (0, 0, 0, None, "genesis itself is never due"),
        ];
        for &(height, origin, generation, want, note) in cases {
            assert_eq!(reshare_due(height, origin, generation, R), want, "h {height}, origin {origin}, gen {generation}: {note}");
        }
    }

    /// The initial-cursor rule table: `max(next_epoch_floor, max(initial) + 1)` — a fresh
    /// boot starts at 0, recovered chains push the cursor past their newest epoch, and a
    /// recovered-but-shareless epoch above every chain (the floor) still wins.
    #[test]
    fn next_epoch_cursor_floor_table() {
        let chains: BTreeMap<u32, ()> = [2904u32, 2905, 2906, 2907].into_iter().map(|e| (e, ())).collect();
        let empty: BTreeMap<u32, ()> = BTreeMap::new();
        let cases: &[(u32, &BTreeMap<u32, ()>, u32, &str)] = &[
            // (next_epoch_floor, initial, want, note)
            (0, &empty, 0, "fresh boot: no chains, no floor → cursor 0"),
            (5, &empty, 5, "recovered floor with no chains → the floor alone drives the cursor"),
            (0, &chains, 2908, "chains only → max(initial) + 1"),
            (2905, &chains, 2908, "floor below the chains → chains win"),
            (2908, &chains, 2908, "floor exactly max + 1 → same cursor"),
            (2910, &chains, 2910, "post-boot floor past max in-window → the floor wins"),
        ];
        for &(floor, initial, want, note) in cases {
            assert_eq!(next_epoch_cursor(floor, initial), want, "floor {floor}: {note}");
        }
    }

    /// The deterministic day→height inverse table: `first_height_of_day` is the FIRST height
    /// whose consensus day reaches the target (`div_ceil`), clamps to 0 when genesis already
    /// passed the day, and guards a zero block interval. Where genesis has not passed the
    /// day, the inverse property `current_day(h) ≥ day > current_day(h − 1)` is asserted.
    #[test]
    fn first_height_of_day_inverse_table() {
        let cases: &[(u64, u64, u64, u64, &str)] = &[
            // (genesis_secs, block_interval_secs, day, want, note)
            (0, 1, 0, 0, "day 0 at genesis → height 0"),
            (0, 1, 1, 86_400, "1 s cadence → one height per second"),
            (0, 2, 1, 43_200, "2 s cadence → half the heights"),
            (0, 7, 1, 12_343, "div_ceil: 86400/7 rounds UP to the first height AT the day"),
            (200_000, 1, 1, 0, "genesis already past day 1 → height 0"),
            (200_000, 1, 2, 0, "genesis already past day 2 → height 0"),
            (200_000, 1, 3, 59_200, "offset genesis: (3·86400 − 200000) heights"),
            (0, 0, 1, 86_400, "zero interval guarded by max(1)"),
        ];
        for &(genesis_secs, interval, day, want, note) in cases {
            let anchor = TimeAnchor::new(genesis_secs, interval);
            let h = first_height_of_day(&anchor, day);
            assert_eq!(h, want, "genesis {genesis_secs}, interval {interval}, day {day}: {note}");
            if interval > 0 {
                assert!(anchor.current_day(h) >= day, "{note}: height {h} must have reached day {day}");
                if h > 0 {
                    assert!(anchor.current_day(h - 1) < day, "{note}: height {} must NOT yet reach day {day}", h - 1);
                }
            }
        }
    }
}
