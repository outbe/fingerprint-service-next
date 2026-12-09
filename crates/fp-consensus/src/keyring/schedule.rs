//! Pure trigger math for the keyring driver: every fn here is a deterministic function of
//! finalized height / consensus day (never wall clock), so all nodes pick identical rounds
//! in an identical order. Kept free of I/O so the trigger rules are table-testable.
//!
//! This includes the D5 **boot-round** math (§6.1 boot-round unification): the in-window
//! boot set ([`boot_epochs`]) and the fresh-vs-recovered partition
//! ([`partition_boot_epochs`]) that decide which gen-0 ceremonies the driver still owes.

use std::collections::{BTreeMap, BTreeSet};

use fp_state::management::canonical_window;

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

/// Whether a fresh-key round is **dead**: either lane's finalized agreement pins fewer dealer
/// logs than the finalize `floor` (`None` = nothing pinned yet, alive).
///
/// Finalize needs `floor` valid logs out of the pinned set, so a smaller pin can never yield
/// a key on any node, and a pin is forever (S6): the round id is burned for good, whoever
/// pinned it. The verdict is a pure function of finalized state and a public constant, so
/// every node reaches the same one; and a dead round never comes back to life, so nodes that
/// read at slightly different heights still converge on the same next generation.
pub(crate) fn fresh_round_dead(
    oprf_pinned: Option<usize>,
    att_pinned: Option<usize>,
    floor: usize,
) -> bool {
    [oprf_pinned, att_pinned]
        .into_iter()
        .flatten()
        .any(|pinned| pinned < floor)
}

/// The initial rollover cursor: `max(every boot chain) + 1`, floored by `next_epoch_floor`
/// (see [`KeyringParams::next_epoch_floor`](super::driver::KeyringParams::next_epoch_floor)
/// — a restart where a recovered-but-shareless epoch sits above every chain in `initial`
/// must still start the cursor past it).
pub(crate) fn next_epoch_cursor<V>(next_epoch_floor: u32, initial: &BTreeMap<u32, V>) -> u32 {
    next_epoch_floor.max(initial.keys().next_back().map_or(0, |&e| e + 1))
}

/// The gen-0 boot set. With genesis-relative time, genesis IS day 0 and epoch 0 is the
/// only epoch whose window contains it (`opens_day(e) = 7e > 0` for every later epoch),
/// so a cold boot owes exactly one ceremony: epoch 0. Settlements dated before genesis
/// (the launch-window backlog) saturate into epoch 0 too (`fp_canonical::epoch_of`), so
/// no backfill epochs exist. Kept as a function (not a bare literal) so the boot-set
/// shape stays a schedule fact with its own doc + test anchor.
pub fn boot_epochs() -> Vec<u32> {
    vec![0]
}

/// The D5-vs-restart decision (pure, unit-testable): split `boot_epochs` into (a) epochs to
/// freshly DKG this run, and (b) epochs a PRIOR run already finalized (present in
/// `recovered_epochs`) — the restart gap owned by P2 sealed-share persistence / P6 reshare
/// re-admission. Re-DKG-ing (b) would be rejected by the directory's SplitBrain guard (a
/// fresh DKG draws a fresh random `k_e`, and the recovered record already pins the old one);
/// this decides NOT to attempt it in the first place, so the boot log names the gap plainly
/// instead of a generic rejection deep in consensus apply.
pub fn partition_boot_epochs(
    boot_epochs: &[u32],
    recovered_epochs: &BTreeSet<u32>,
) -> (Vec<u32>, Vec<u32>) {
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

    /// The boot set is exactly `[0]`: with genesis-relative time, genesis is day 0 and
    /// only epoch 0's canonical window (`[0, 27]`) contains it — every later epoch opens
    /// at `7e > 0`. The old Unix-anchored 4-epoch D5 backfill is gone by construction
    /// (pre-genesis settlements saturate into epoch 0 instead).
    #[test]
    fn boot_set_is_epoch_zero_alone() {
        assert_eq!(boot_epochs(), vec![0]);
        let (opens, expires) = canonical_window(0);
        assert_eq!(opens, 0, "epoch 0 opens at genesis (day 0)");
        assert_eq!(
            expires, 27,
            "epoch 0 is retained through day 27 (L − 1 + W)"
        );
        for e in 1..=4u32 {
            assert!(
                canonical_window(e).0 > 0,
                "epoch {e} opens after genesis — never a boot round"
            );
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
        let boot = [0u32];
        let cases: &[Case] = &[
            // (boot_epochs, recovered, want_to_dkg, want_already_finalized, note)
            (&boot, &[], &boot, &[], "fresh deployment: nothing recovered → epoch 0 DKGs"),
            (
                &boot,
                &boot,
                &[],
                &boot,
                "restart after service: NOTHING DKGs (the empty-to_dkg case next_epoch_floor makes safe)",
            ),
            (
                &boot,
                &[1, 2, 3],
                &boot,
                &[],
                "recovered rolled-over epochs OUTSIDE the boot set are ignored, not resurrected",
            ),
            (&[], &[0], &[], &[], "empty boot set → both halves empty"),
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
            (
                21,
                4,
                7,
                true,
                "due exactly at the window boundary (opens_day − lead)",
            ),
            (27, 4, 7, true, "inside the lead window"),
            (28, 4, 7, true, "on opens_day itself"),
            (
                10_000,
                4,
                7,
                true,
                "far after: the predicate stays true (the cursor moves on)",
            ),
            (6, 1, 1, true, "lead 1: due the day before opens_day(1) = 7"),
            (5, 1, 1, false, "lead 1: not due two days before"),
            (
                u64::MAX,
                4,
                0,
                false,
                "lead 0 is the kill switch — the window NEVER opens",
            ),
            (
                0,
                0,
                7,
                true,
                "epoch 0 clamps: opens_day 0 − lead saturates to day 0",
            ),
            (
                0,
                1,
                30,
                true,
                "oversized lead clamps to day 0 instead of underflowing",
            ),
        ];
        for &(day, next_epoch, lead, want, note) in cases {
            assert_eq!(
                rollover_due(day, next_epoch, lead),
                want,
                "day {day}, e{next_epoch}, lead {lead}: {note}"
            );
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
            (
                100,
                0,
                0,
                Some(1),
                "due exactly at the boundary (origin + R)",
            ),
            (101, 0, 0, Some(1), "just past the boundary"),
            (
                550,
                0,
                0,
                Some(1),
                "far after: still gen+1 only — one generation at a time",
            ),
            (550, 0, 5, None, "gen 5 current, within its cadence window"),
            (599, 0, 5, None, "one block before the gen-6 boundary"),
            (600, 0, 5, Some(6), "gen-6 boundary exactly"),
            (
                1099,
                1000,
                0,
                None,
                "anchor offset: one block before origin + R",
            ),
            (
                1100,
                1000,
                0,
                Some(1),
                "anchor offset: due exactly at origin + R",
            ),
            (
                500,
                1000,
                0,
                None,
                "height below the origin saturates to not-due",
            ),
            (0, 0, 0, None, "genesis itself is never due"),
        ];
        for &(height, origin, generation, want, note) in cases {
            assert_eq!(
                reshare_due(height, origin, generation, R),
                want,
                "h {height}, origin {origin}, gen {generation}: {note}"
            );
        }
    }

    /// The dead-round table (n = 4, floor = quorum = 3): a round is dead iff EITHER lane is
    /// pinned below the floor; nothing pinned, or a pin at/above the floor, is alive.
    #[test]
    fn fresh_round_dead_table() {
        const FLOOR: usize = 3;
        let cases: &[(Option<usize>, Option<usize>, bool, &str)] = &[
            // (oprf_pinned, att_pinned, want_dead, note)
            (None, None, false, "nothing pinned yet: alive"),
            (Some(3), Some(3), false, "both lanes at the floor: alive"),
            (Some(4), Some(4), false, "full committee pinned: alive"),
            (
                Some(2),
                Some(2),
                true,
                "a fast pair pinned its 2 logs: 2 of 3 on both lanes",
            ),
            (
                Some(2),
                None,
                true,
                "OPRF lane below the floor alone kills the round",
            ),
            (
                None,
                Some(1),
                true,
                "attestation lane below the floor alone kills the round",
            ),
            (
                Some(4),
                Some(2),
                true,
                "a full OPRF pin cannot save a dead attestation lane",
            ),
            (Some(0), None, true, "an empty pin is dead"),
        ];
        for &(oprf, att, want, note) in cases {
            assert_eq!(fresh_round_dead(oprf, att, FLOOR), want, "{note}");
        }
    }

    /// The finalize floor the driver uses is the ceremony's: for a fresh-key round it is the
    /// dealer quorum of the committee (`ceremony.rs`'s `required_commitments` with no
    /// previous sharing) — 3 of 4 under the suite's fault model.
    #[test]
    fn fresh_key_floor_is_the_dealer_quorum() {
        use commonware_utils::Faults as _;
        use fp_core::FpSuite;
        type F = <fp_core::PsoFpV1 as FpSuite>::Faults;
        assert_eq!(F::quorum(4u32), 3);
        assert_eq!(F::quorum(7u32), 5);
    }

    /// The initial-cursor rule table: `max(next_epoch_floor, max(initial) + 1)` — a fresh
    /// boot starts at 0, recovered chains push the cursor past their newest epoch, and a
    /// recovered-but-shareless epoch above every chain (the floor) still wins.
    #[test]
    fn next_epoch_cursor_floor_table() {
        let chains: BTreeMap<u32, ()> = [4u32, 5, 6, 7].into_iter().map(|e| (e, ())).collect();
        let empty: BTreeMap<u32, ()> = BTreeMap::new();
        let cases: &[(u32, &BTreeMap<u32, ()>, u32, &str)] = &[
            // (next_epoch_floor, initial, want, note)
            (0, &empty, 0, "fresh boot: no chains, no floor → cursor 0"),
            (
                5,
                &empty,
                5,
                "recovered floor with no chains → the floor alone drives the cursor",
            ),
            (0, &chains, 8, "chains only → max(initial) + 1"),
            (5, &chains, 8, "floor below the chains → chains win"),
            (8, &chains, 8, "floor exactly max + 1 → same cursor"),
            (
                10,
                &chains,
                10,
                "post-boot floor past max in-window → the floor wins",
            ),
        ];
        for &(floor, initial, want, note) in cases {
            assert_eq!(
                next_epoch_cursor(floor, initial),
                want,
                "floor {floor}: {note}"
            );
        }
    }
}
