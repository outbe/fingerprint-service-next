//! The light node's directory-sync **decision logic** — pure functions over the held
//! `(epoch → latest installed generation)` map, split from the `node-light` actor so the
//! rules are unit-testable without a network.
//!
//! A light node runs no consensus and must stay **clock-free**: everything it knows about
//! the committee's keyring arrives through `GetEpoch` fetches. Three rules keep its gateway
//! in step with the committee:
//!
//! 1. **Probe** every held epoch (a reshare may have bumped its generation — the
//!    pre-existing no-refresh-after-reshare gap) plus `max_held + 1` (epochs are dense, so
//!    a rollover always appears as exactly the next number).
//! 2. **Install** a fetched record that is news: a brand-new epoch, or a newer generation
//!    of a held one.
//! 3. **Retire** epoch `e` once `e + 4` is held: `expires_day(e) = 7e + 27 <
//!    7(e + 4) = opens_day(e + 4)`, so the moment the committee serves `e + 4`, `e` is
//!    provably past its window — no clock needed.

use std::collections::BTreeMap;

/// The epochs one sync round probes: every held epoch plus the next one (rule 1).
pub fn sync_targets(held: &BTreeMap<u32, u32>) -> Vec<u32> {
    let mut targets: Vec<u32> = held.keys().copied().collect();
    if let Some(&max) = held.keys().next_back() {
        targets.push(max + 1);
    }
    targets
}

/// Whether a fetched `(epoch, generation)` record is news that must be installed into the
/// gateway (rule 2): a new epoch, or a strictly newer generation of a held one.
pub fn should_install(held: &BTreeMap<u32, u32>, epoch: u32, generation: u32) -> bool {
    held.get(&epoch).is_none_or(|&g| generation > g)
}

/// The held epochs to retire this round (rule 3): every `e` with `e + 4` also held.
pub fn retirees(held: &BTreeMap<u32, u32>) -> Vec<u32> {
    held.keys().copied().filter(|e| held.contains_key(&(e + 4))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One rollover cycle through the rules: probe held ∪ {max+1}, install the new epoch,
    /// and retire the tail exactly when its `e + 4` appears (clock-free expiry).
    #[test]
    fn rollover_cycle_probes_installs_and_retires() {
        // The steady in-window set after a D5 boot at epoch 3.
        let mut held = BTreeMap::from([(0u32, 0u32), (1, 0), (2, 0), (3, 0)]);
        assert_eq!(sync_targets(&held), vec![0, 1, 2, 3, 4], "probe held plus the next epoch");
        assert!(retirees(&held).is_empty(), "nothing to retire while e+4 is absent");

        // Epoch 4 appears (a rollover): install it; NOW epoch 0 is provably expired
        // (opens_day(4) = 28 > expires_day(0) = 27).
        assert!(should_install(&held, 4, 0), "a brand-new epoch is news");
        held.insert(4, 0);
        assert_eq!(retirees(&held), vec![0], "e retires exactly when e+4 is held");
        held.remove(&0);
        assert_eq!(sync_targets(&held), vec![1, 2, 3, 4, 5], "the probe window slides");
    }

    /// Generation bumps: a newer generation of a held epoch is news (the reshare-refresh
    /// fix); the same or an older one is not (fetch replies are not monotonic under
    /// retries, so a stale record must never regress the install).
    #[test]
    fn newer_generation_is_news_stale_is_not() {
        let held = BTreeMap::from([(3u32, 1u32)]);
        assert!(should_install(&held, 3, 2), "generation 2 > held 1");
        assert!(!should_install(&held, 3, 1), "same generation is not news");
        assert!(!should_install(&held, 3, 0), "an older generation must never regress");
    }

    /// An empty held map (nothing fetched yet) probes nothing and retires nothing — the
    /// boot probe seeds the map before the sync actor runs.
    #[test]
    fn empty_held_is_inert() {
        let held = BTreeMap::new();
        assert!(sync_targets(&held).is_empty());
        assert!(retirees(&held).is_empty());
    }
}
