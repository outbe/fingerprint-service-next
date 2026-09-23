//! The light node's directory-sync **decision logic** — pure functions over the held
//! `(epoch → latest installed generation)` map, split from the `node-light` boot flow so
//! the rules are unit-testable without a network — plus the light node's two boot steps
//! ([`fetch_until`], the required initial fetch with its retry policy, and [`boot_probe`],
//! the best-effort in-window probe), which live here for the same reason: the engine
//! (`fp_bin::engine`) runs the EXACT code the tests drive.
//!
//! A light node runs no consensus and must stay **clock-free**: everything it knows about
//! the committee's keyring arrives through `GetEpoch` fetches. Three rules keep its Evaluate
//! actor's pinned views in step with the committee:
//!
//! 1. **Probe** every held epoch (a reshare may have bumped its generation — the
//!    pre-existing no-refresh-after-reshare gap) plus `max_held + 1` (a rollover always
//!    appears as exactly the next number, since epochs are dense).
//! 2. **Install** a fetched record that is news: a brand-new epoch, or a newer generation
//!    of a held one.
//! 3. **Retire** epoch `e` once `e + 4` is held: `expires_day(e) = 7e + 27 <
//!    7(e + 4) = opens_day(e + 4)`, so the moment the committee serves `e + 4`, `e` is
//!    provably past its window — no clock needed.

use std::collections::BTreeMap;
use std::time::Duration;

use commonware_runtime::Clock;
use fp_p2p::{DirectoryClient, EvalMailbox, FetchedEpoch};
use fp_state::management::canonical_window;

/// How long a light node sleeps between initial-fetch attempts ([`fetch_until`]).
const FETCH_RETRY_PAUSE: Duration = Duration::from_millis(500);

/// The REQUIRED initial directory fetch: retry up to `attempts` times, spaced
/// [`FETCH_RETRY_PAUSE`] apart, and return the fetched record or `None` if the committee
/// never served the epoch within the budget.
///
/// The retry loop is also the light node's mesh-formation absorber (there is no warmup
/// sleep): an `Err` from a fetch is a transport that is not ready yet (links still
/// forming), an `Ok(None)` a committee that has not finalized the epoch yet — both mean
/// "try again shortly".
pub async fn fetch_until<E: Clock>(
    ctx: &E,
    client: &DirectoryClient,
    epoch: u32,
    attempts: usize,
) -> Option<FetchedEpoch> {
    let (opens_day, _) = canonical_window(epoch);
    for _ in 0..attempts {
        match client.fetch(epoch, opens_day).await {
            Ok(Some(f)) => return Some(f),
            // `Ok(None)` = epoch not finalized on the server yet; `Err` = transport not ready.
            _ => ctx.sleep(FETCH_RETRY_PAUSE).await,
        }
    }
    None
}

/// The best-effort boot-probe targets besides the (required, already-fetched) bootstrap
/// epoch: the window shape's `epoch-3..epoch` — clamped at epoch 0, so the genesis-relative
/// bootstrap epoch 0 probes nothing extra (no epoch precedes it). A light node has no
/// consensus height, so it cannot derive the served set itself; the directory-sync actor
/// walks forward from what this probe (and the bootstrap fetch) installed.
pub fn boot_probe_targets(epoch: u32) -> Vec<u32> {
    (epoch.saturating_sub(3)..epoch).collect()
}

/// The boot probe: install whatever the committee already serves for the rest of the
/// in-window set ([`boot_probe_targets`]) into the Evaluate actor's pinned views, and
/// return the held `(epoch → generation)` map — seeded with the already-fetched config
/// epoch — that [`run_directory_sync`] takes over from. A miss (not finalized, or a
/// transport hiccup) is silently skipped: the sync actor re-probes on its own cadence.
pub async fn boot_probe(
    client: &DirectoryClient,
    mailbox: &EvalMailbox,
    epoch: u32,
    generation: u32,
) -> BTreeMap<u32, u32> {
    let mut held = BTreeMap::from([(epoch, generation)]);
    for e in boot_probe_targets(epoch) {
        if let Ok(Some(f)) = client.fetch(e, canonical_window(e).0).await {
            mailbox.install_view(e, f.generation, f.sharing, f.att_sharing);
            held.insert(e, f.generation);
        }
    }
    held
}

/// The epochs one sync round probes: every held epoch plus the next one (rule 1).
pub fn sync_targets(held: &BTreeMap<u32, u32>) -> Vec<u32> {
    let mut targets: Vec<u32> = held.keys().copied().collect();
    if let Some(&max) = held.keys().next_back() {
        targets.push(max + 1);
    }
    targets
}

/// Whether a fetched `(epoch, generation)` record is news that must be installed into the
/// Evaluate actor's pinned views (rule 2): a new epoch, or a strictly newer generation of a
/// held one.
pub fn should_install(held: &BTreeMap<u32, u32>, epoch: u32, generation: u32) -> bool {
    held.get(&epoch).is_none_or(|&g| generation > g)
}

/// The held epochs to retire this round (rule 3): every `e` with `e + 4` also held.
pub fn retirees(held: &BTreeMap<u32, u32>) -> Vec<u32> {
    held.keys()
        .copied()
        .filter(|e| held.contains_key(&(e + 4)))
        .collect()
}

/// The directory-sync ACTOR: every `period`, apply the three rules through the fetch
/// client and the Evaluate actor's mailbox. Owns the `held` map (seeded by the boot probe)
/// and communicates only over the client/mailbox handles — no locks. Runs until the process
/// ends (spawn it detached). Lives here, not in the binary, so the deterministic-runtime
/// integration test (`bin/tests/light_node.rs`) drives the EXACT actor the binary runs.
pub async fn run_directory_sync<E: Clock>(
    ctx: E,
    client: DirectoryClient,
    mailbox: EvalMailbox,
    mut held: BTreeMap<u32, u32>,
    period: Duration,
) {
    loop {
        ctx.sleep(period).await;
        for e in sync_targets(&held) {
            match client.fetch(e, canonical_window(e).0).await {
                Ok(Some(f)) => {
                    if should_install(&held, e, f.generation) {
                        tracing::info!(
                            epoch = e,
                            generation = f.generation,
                            "directory sync: installing"
                        );
                        // `install_view` reuses the Evaluate actor's stored `members` — every
                        // epoch shares the SAME committee, only the key material differs — so
                        // no member list needs to be threaded through here.
                        mailbox.install_view(e, f.generation, f.sharing, f.att_sharing);
                        held.insert(e, f.generation);
                    }
                }
                // Routine for the `max+1` probe: it answers Unknown until a rollover lands.
                Ok(None) => tracing::debug!(
                    epoch = e,
                    "directory sync: epoch not finalized on the server"
                ),
                // A transport hiccup is non-fatal (re-probed next round) but must be
                // OBSERVABLE — a permanently failing fetch means this light node silently
                // stops tracking reshares/rollovers.
                Err(err) => {
                    tracing::warn!(epoch = e, %err, "directory sync: fetch failed; re-probing next round")
                }
            }
        }
        for e in retirees(&held) {
            tracing::info!(epoch = e, "directory sync: retiring expired epoch");
            mailbox.retire_epoch(e);
            held.remove(&e);
        }
    }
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
        assert_eq!(
            sync_targets(&held),
            vec![0, 1, 2, 3, 4],
            "probe held plus the next epoch"
        );
        assert!(
            retirees(&held).is_empty(),
            "nothing to retire while e+4 is absent"
        );

        // Epoch 4 appears (a rollover): install it; NOW epoch 0 is provably expired
        // (opens_day(4) = 28 > expires_day(0) = 27).
        assert!(should_install(&held, 4, 0), "a brand-new epoch is news");
        held.insert(4, 0);
        assert_eq!(
            retirees(&held),
            vec![0],
            "e retires exactly when e+4 is held"
        );
        held.remove(&0);
        assert_eq!(
            sync_targets(&held),
            vec![1, 2, 3, 4, 5],
            "the probe window slides"
        );
    }

    /// Generation bumps: a newer generation of a held epoch is news (the reshare-refresh
    /// fix); the same or an older one is not (fetch replies are not monotonic under
    /// retries, so a stale record must never regress the install).
    #[test]
    fn newer_generation_is_news_stale_is_not() {
        let held = BTreeMap::from([(3u32, 1u32)]);
        assert!(should_install(&held, 3, 2), "generation 2 > held 1");
        assert!(!should_install(&held, 3, 1), "same generation is not news");
        assert!(
            !should_install(&held, 3, 0),
            "an older generation must never regress"
        );
    }

    /// An empty held map (nothing fetched yet) probes nothing and retires nothing — the
    /// boot probe seeds the map before the sync actor runs.
    #[test]
    fn empty_held_is_inert() {
        let held = BTreeMap::new();
        assert!(sync_targets(&held).is_empty());
        assert!(retirees(&held).is_empty());
    }

    /// The boot-probe target rule: the rest of the D5 window shape (`epoch-3..epoch`),
    /// clamped at epoch 0 — never the config epoch itself (already fetched, required).
    #[test]
    fn boot_probe_targets_are_the_window_tail_clamped_at_zero() {
        assert_eq!(
            boot_probe_targets(0),
            Vec::<u32>::new(),
            "epoch 0 has no past window"
        );
        assert_eq!(
            boot_probe_targets(2),
            vec![0, 1],
            "clamped, not underflowed"
        );
        assert_eq!(boot_probe_targets(3), vec![0, 1, 2]);
        assert_eq!(
            boot_probe_targets(2907),
            vec![2904, 2905, 2906],
            "steady state: 3 past weeks"
        );
    }

    /// The two boot fns end-to-end on the deterministic runtime + simulated p2p, against a
    /// real `DirectoryServer` — the EXACT code the engine's `run_light` runs:
    /// [`fetch_until`] retries until the required epoch is served (and gives up cleanly on
    /// an epoch the committee never finalizes), and [`boot_probe`] installs exactly the
    /// served subset of the window tail into the held map (a miss is skipped, re-probed
    /// later by the sync actor).
    #[test]
    fn fetch_until_and_boot_probe_cover_the_served_window() {
        use std::num::{NonZeroU32, NonZeroUsize};

        use commonware_cryptography::Signer as _;
        use commonware_math::algebra::Random as _;
        use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
        use commonware_runtime::{deterministic, Quota, Runner, Spawner, Supervisor};

        use fp_core::ed25519;
        use fp_node::FpNode;
        use fp_p2p::{DirectoryServer, EvalActor, EvalConfig};
        use fp_state::management::dkg::LocalCommittee;
        use fp_state::management::EpochDirectory;
        use fp_types::Suite;

        const DIR_CH: u64 = 2;
        const EVAL_CH: u64 = 1;

        let executor = deterministic::Runner::timed(Duration::from_secs(120));
        executor.start(|mut context| async move {
            // One locally-dealt key reused for every finalized epoch (key distinctness is
            // not under test here) over a 4-key committee.
            let n = 4usize;
            let dealt = LocalCommittee::<Suite>::generate(&mut context, b"light-boot", n)
                .unwrap()
                .dealt_key();
            let node_pks: Vec<ed25519::PublicKey> = (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
                .collect();

            // Two peers: the directory server and the light node.
            let dir_pk = ed25519::PrivateKey::random(&mut context).public_key();
            let light_pk = ed25519::PrivateKey::random(&mut context).public_key();
            let peers = vec![dir_pk.clone(), light_pk.clone()];
            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                    max_peers_per_set: commonware_utils::NZUsize!(64),
                },
                peers.clone(),
            )
            .await;
            network.start();
            let quota = Quota::per_second(NonZeroU32::MAX);
            let link = Link {
                latency: Duration::from_millis(5),
                jitter: Duration::from_millis(1),
                success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
            };
            for a in &peers {
                for b in &peers {
                    if a != b {
                        oracle
                            .add_link(a.clone(), b.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            // The committee serves epochs 1..=3 — epoch 0 is deliberately NOT finalized, so
            // the probe of the window tail {0, 1, 2} has exactly one miss.
            let members: Vec<(u32, String, ed25519::PublicKey)> = node_pks
                .iter()
                .cloned()
                .zip(dealt.shares.iter())
                .map(|(pk, s)| (s.index.get(), format!("node-{}", s.index.get()), pk))
                .collect();
            let mut dir = EpochDirectory::<Suite>::new();
            for e in 1..=3u32 {
                let (opens, expires) = canonical_window(e);
                assert!(dir
                    .finalize_epoch(
                        e,
                        0,
                        &dealt.sharing,
                        &dealt.att_sharing,
                        &members,
                        opens,
                        expires
                    )
                    .unwrap()
                    .is_yes());
            }
            let (srv_tx, srv_rx) = oracle
                .control(dir_pk.clone())
                .register(DIR_CH, quota)
                .await
                .unwrap();
            context
                .child("dir")
                .spawn(move |_| DirectoryServer::serve_static(srv_tx, srv_rx, dir));

            // The light node's client + (empty-ring) Evaluate actor, as `run_light` builds them.
            let (dir_tx, dir_rx) = oracle
                .control(light_pk.clone())
                .register(DIR_CH, quota)
                .await
                .unwrap();
            let client = DirectoryClient::start(
                context.child("dir_client"),
                dir_pk.clone(),
                Duration::from_secs(5),
                dir_tx,
                dir_rx,
            );
            let (ev_tx, ev_rx) = oracle
                .control(light_pk.clone())
                .register(EVAL_CH, quota)
                .await
                .unwrap();
            let (mailbox, _combine, _erased_rx) = EvalActor::start(
                context.child("light_eval"),
                EvalConfig {
                    sender: ev_tx,
                    receiver: ev_rx,
                    me: light_pk,
                    node: FpNode::<Suite>::new(),
                    epoch: 3,
                    sharing: dealt.sharing.clone(),
                    att_sharing: dealt.att_sharing.clone(),
                    members: node_pks
                        .iter()
                        .cloned()
                        .zip(dealt.shares.iter().map(|s| s.index.get()))
                        .collect(),
                    need: 3,
                    timeout: Duration::from_secs(2),
                    active_generations: 3,
                    // A light host holds no seal state and answers no `"H"`.
                    seals: None,
                },
            );

            // The required fetch succeeds within its budget…
            let fetched = fetch_until(&context, &client, 3, 20)
                .await
                .expect("epoch 3 is served");
            assert_eq!((fetched.epoch, fetched.generation), (3, 0));
            // …and gives up cleanly (None, no panic/hang) on an epoch never finalized.
            assert!(
                fetch_until(&context, &client, 7, 3).await.is_none(),
                "an unserved epoch must exhaust its attempts and return None"
            );

            // The probe holds exactly the served subset: {1, 2, 3} — the unfinalized 0 is
            // skipped, left to the sync actor's re-probes.
            let held = boot_probe(&client, &mailbox, 3, fetched.generation).await;
            assert_eq!(held, BTreeMap::from([(1u32, 0u32), (2, 0), (3, 0)]));
        });
    }
}
