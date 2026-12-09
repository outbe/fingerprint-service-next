//! Live N-node **epoch-rollover** test, on the deterministic runtime + simulated p2p —
//! modeled 1:1 on `reshare_live.rs`, with a **compressed** [`Calendar`] (12-second days, so
//! a settlement week crosses in under two simulated minutes) driving every trigger from the
//! finalized blocks' consensus timestamps — the deterministic runtime owns the clock the
//! leaders stamp from, and block rate is deliberately NOT load-bearing for the calendar
//! (`docs/consensus-time.md` §8).
//!
//! It stands up a faithful slice of `node-full` for every node — the always-on unified FS
//! engine, the cold boot (the single gen-0 DKG for epoch 0 — with genesis-relative time,
//! genesis IS day 0 and epoch 0 is the only epoch alive at it), the merged Evaluate actor
//! ([`EvalActor`]) with its control mailbox, the multi-epoch lifecycle bridge (whole-map
//! verdicts + view retire + `DestructionAck` submission), and the [`KeyringDriver`].
//! Exactly as in production there is **one p2p identity per host**: node 0 is both a
//! share-holding committee member AND the host whose front door computes the fingerprints.
//! Then it asserts, in order:
//!
//!   1. **Genesis**: epoch 0 serves from the very first deployment, with one PK_0 every
//!      node agrees on — and a settlement dated 20 days before genesis (the launch-window
//!      backlog) saturates into epoch 0 (`fp_canonical::epoch_of`), so it fingerprints
//!      under the same key rather than needing backfill epochs;
//!   2. **Rollover**: epoch 1 finalizes with a fresh, distinct `PK_e` BEFORE its
//!      `opens_day` = 7 (the 2-day lead) and is `Pending` — not servable — until then;
//!   3. **Boundary**: past `opens_day(1)`, epochs 0 and 1 serve concurrently and epoch 0's
//!      fingerprint is byte-stable across the roll;
//!   4. **Expiry (S4)**: past `expires_day(0)` = 27, evaluating epoch 0 is rejected
//!      (`UnknownEpoch` once retired), the four nodes' DestructionAcks reach quorum →
//!      `is_destroyed`, and node 0's own actor answers `UnknownEpoch`;
//!   5. **Reshare of epoch 1**: generation 1 of the rolled-over epoch preserves its `PK_e`
//!      (rollover keys join the normal proactive-reshare cadence).
//!
//! Two further [`Scenario`]s run the same network up to the boundary and the first reshare:
//!
//! * **A dead first attempt**: before the drivers start, `key_round(1, 0)` is pinned through
//!   consensus to a 2-log set on both lanes — below the finalize floor of 3, the exact state
//!   a committee is left in when two fast members pin before two lagging ones produce their
//!   logs. No node can ever finalize that round, so the drivers must read that from finalized
//!   state and roll epoch 1 at generation 1 instead, with one key every node agrees on.
//! * **A lagging pair**: the keyring DKG frames between nodes 1 and 3 are dropped (consensus
//!   keeps running between them), so the pair lags the rest of every ceremony by two phases.
//!   The fast pair must learn the set the lagging pair pins instead of pinning its own short
//!   one, so generation 0 completes on all four nodes.

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::{Duration, SystemTime};

use commonware_codec::Encode;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_cryptography::ed25519;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
mod common;

use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_p2p::{LimitedSender, Recipients};
use commonware_runtime::{deterministic, Clock, Quota, Runner, Spawner, Supervisor};
use commonware_utils::ordered::Set;
use futures::StreamExt as _;

use fp_canonical::Calendar;
use fp_consensus::keyring::{KeyringDkgChannel, KeyringDriver, KeyringParams};
use fp_consensus::{FsEngine, FsEngineConfig, FsMailbox};
use fp_core::{EpochStatus, FpSuite, PsoFpV1};
use fp_node::FpNode;
use fp_p2p::{Ceremony, DirectGateway, DkgShare, EvalActor, EvalConfig, OprfError};
use fp_state::dedup::{ClaimCheck, ClaimRefusal, DedupConfig};
use fp_state::fs::{FsCommand, FsState, MgmtRestore};
use fp_state::management::canonical_window;
use fp_state::management::LocalAgreement;

type Suite = PsoFpV1;

const N: usize = 4; // committee size; N3f1 quorum(4) = 3

/// An absolute production genesis instant — used ONLY in the pure settlement-timestamp →
/// epoch assertion (`fp_canonical::epoch_of` under the production calendar). The *running*
/// network's calendar is `CAL` below: the deterministic clock starts at Unix epoch 0, so
/// its genesis is 0.
const GENESIS_UNIX_SECS: u64 = 1_758_628_800;
/// The compressed calendar: 12-second days on the deterministic clock, so day 28 (epoch 0
/// expires) arrives at 336 s of simulated time — comfortably inside the budget — while the
/// 2-day rollover lead window still spans ~24 s of block production. Blocks land at their
/// own pace (~0.7–1 s simulated, the idle heartbeat); the calendar no longer cares.
const DAY_SECS: u64 = 12;
const CAL: Calendar = Calendar::new(0, DAY_SECS);

/// The epoch open at genesis (always 0 under genesis-relative time) and its rollover
/// successor.
const EPOCH_CUR: u32 = 0;
const EPOCH_NEXT: u32 = 1;
/// Rollover lead (production default): epoch 1 (opens day 7) is due from day 5 = 60 s in.
const LEAD_DAYS: u64 = 2;
/// Per-epoch reshare cadence in blocks — far enough out that the rollover + boundary legs
/// run first, near enough that epoch 1's generation 1 (origin ≈ the day-5 trigger height)
/// arrives well inside the simulated-time budget.
const R: u64 = 200;

const PHASE_TIMEOUT: Duration = Duration::from_secs(1);
const AGREE_TIMEOUT: Duration = Duration::from_secs(20);
const CROSSOVER_GRACE: Duration = Duration::from_secs(1);
const COMBINE_TIMEOUT: Duration = Duration::from_secs(3);

// p2p channel ids (arbitrary but consistent across peers).
const CH_EVAL: u64 = 0;
const CH_VOTE: u64 = 1;
const CH_CERT: u64 = 2;
const CH_RES: u64 = 3;
const CH_BACKFILL: u64 = 4;
const CH_BROADCAST: u64 = 5;
const CH_DKG: u64 = 6;
const CH_KEYRING: u64 = 7;

const PROBE: &[u8] = b"PSO-FP-v1 rollover probe";

/// Which variant of the rollover network to run (see the module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scenario {
    /// The canonical acceptance bar: boot, roll, boundary, expiry, reshare.
    Clean,
    /// `key_round(1, 0)` is pinned below the finalize floor before the drivers start.
    DeadFirstAttempt,
    /// The keyring DKG frames between nodes 1 and 3 are dropped.
    LaggingPair,
}

/// The node pair whose keyring DKG frames are dropped in [`Scenario::LaggingPair`].
const LAGGING_PAIR: (usize, usize) = (1, 3);

/// The canonical rollover acceptance bar (see the module doc for the asserted sequence).
#[test]
fn live_epoch_rollover_boots_rolls_and_expires() {
    run(Scenario::Clean);
}

/// A rollover round pinned below the finalize floor is left behind: epoch 1 rolls at
/// generation 1, on every node, with one key — no new genesis, no state surgery.
#[test]
fn live_rollover_moves_off_a_round_pinned_below_the_floor() {
    run(Scenario::DeadFirstAttempt);
}

/// A lagging pair cannot make the fast pair pin a short set: generation 0 completes.
#[test]
fn live_rollover_lagging_pair_completes_generation_zero() {
    run(Scenario::LaggingPair);
}

fn run(scenario: Scenario) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("commonware_consensus=warn,fp_consensus=debug,warn")
        .with_test_writer()
        .try_init();
    let executor = deterministic::Runner::timed(Duration::from_secs(1800));
    executor.start(|context| rollover_scenario(context, scenario));
}

/// A DKG sender that silently drops every frame addressed to `blocked` (`None`: a plain
/// pass-through) — a peer pair whose link is down for DKG traffic only.
#[derive(Clone)]
struct Severed<S> {
    inner: S,
    blocked: Option<ed25519::PublicKey>,
    /// Every peer, to expand [`Recipients::All`].
    peers: Vec<ed25519::PublicKey>,
}

impl<S: LimitedSender<PublicKey = ed25519::PublicKey>> LimitedSender for Severed<S> {
    type PublicKey = ed25519::PublicKey;
    type Checked<'a>
        = S::Checked<'a>
    where
        Self: 'a;

    fn check(
        &mut self,
        recipients: Recipients<ed25519::PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let Some(blocked) = self.blocked.clone() else {
            return self.inner.check(recipients);
        };
        let kept: Vec<ed25519::PublicKey> = match recipients {
            Recipients::All => self
                .peers
                .iter()
                .filter(|p| **p != blocked)
                .cloned()
                .collect(),
            Recipients::Some(list) => list.into_iter().filter(|p| *p != blocked).collect(),
            Recipients::One(p) => [p].into_iter().filter(|p| *p != blocked).collect(),
        };
        self.inner.check(Recipients::Some(kept))
    }
}

async fn rollover_scenario(mut context: deterministic::Context, scenario: Scenario) {
    let namespace = b"pso-fp-rollover-live".to_vec();

    // ---- identities: N peers, ONE per host (no separate gateway identity: node 0's own
    // Evaluate actor is the front door, exactly as in `node-full`) ----
    let node_keys: Vec<ed25519::PrivateKey> = (0..N)
        .map(|_| ed25519::PrivateKey::random(&mut context))
        .collect();
    let node_pks: Vec<ed25519::PublicKey> = node_keys.iter().map(|k| k.public_key()).collect();
    let node_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(node_pks.iter().cloned());

    let all_peers = node_pks.clone();

    let (network, oracle) = Network::new_with_peers(
        context.child("net"),
        NetConfig {
            max_size: 1 << 20,
            disconnect_on_block: true,
            tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
            max_peers_per_set: commonware_utils::NZUsize!(64),
        },
        all_peers.clone(),
    )
    .await;
    network.start();

    // Finite: the engines preallocate queues of the channel capacity the simulated network
    // reports (`max_peers_per_set x burst`), so an unbounded burst is an unbounded allocation.
    let quota = Quota::per_second(NonZeroU32::new(1_024).unwrap());
    // The Simplex certificate scheme MUST be over the SAME identities as the p2p peers.
    let schemes: Vec<_> = (0..N)
        .map(|i| {
            ed_scheme::Scheme::signer(&namespace, node_set.clone(), node_keys[i].clone()).unwrap()
        })
        .collect();

    // ---- per node: register ALL channels up front (receivers are single-use). The FS
    // engines are built AFTER the boot DKGs so their consensus traffic can't race the DKGs'
    // deadline-bounded phases. ----
    let mut evals = Vec::with_capacity(N);
    let mut votes = Vec::with_capacity(N);
    let mut certs = Vec::with_capacity(N);
    let mut ress = Vec::with_capacity(N);
    let mut backfills = Vec::with_capacity(N);
    let mut broadcasts = Vec::with_capacity(N);
    let mut dkgs = Vec::with_capacity(N);
    let mut keyrings = Vec::with_capacity(N);
    for pk in &node_pks {
        let c = oracle.control(pk.clone());
        evals.push(Some(c.register(CH_EVAL, quota).await.unwrap()));
        votes.push(Some(c.register(CH_VOTE, quota).await.unwrap()));
        certs.push(Some(c.register(CH_CERT, quota).await.unwrap()));
        ress.push(Some(c.register(CH_RES, quota).await.unwrap()));
        backfills.push(Some(c.register(CH_BACKFILL, quota).await.unwrap()));
        broadcasts.push(Some(c.register(CH_BROADCAST, quota).await.unwrap()));
        dkgs.push(Some(c.register(CH_DKG, quota).await.unwrap()));
        keyrings.push(Some(c.register(CH_KEYRING, quota).await.unwrap()));
    }

    // ---- links: all-to-all, reliable ----
    let link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
    };
    for a in &all_peers {
        for b in &all_peers {
            if a != b {
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }

    // Mesh warmup (peer discovery for the DKG sends).
    context.sleep(Duration::from_secs(3)).await;

    // ---- cold boot: the single gen-0 DKG for epoch 0 (genesis-relative time — no
    // backfill epochs exist), over the ONE registered DKG channel per node (the
    // KeyringDkgChannel hands each round a fresh receiver — a Ceremony consumes one per
    // round). LocalAgreement: reliable honest net, no engines yet — exactly
    // reshare_live's gen-0 idiom. ----
    let boot_epochs: Vec<u32> = vec![0];
    let dkg_ns = namespace.clone();
    let mut boot_handles = Vec::with_capacity(N);
    for (idx, key) in node_keys.iter().enumerate() {
        let (dtx, drx) = dkgs[idx].take().unwrap();
        let (k, dset, nsc, epochs) = (
            key.clone(),
            node_set.clone(),
            dkg_ns.clone(),
            boot_epochs.clone(),
        );
        boot_handles.push(context.child("boot_dkg").with_attribute("node", idx).spawn(
            move |c| async move {
                let mut channel = KeyringDkgChannel::new(&c, dtx, drx, ());
                let mut shares: BTreeMap<u32, DkgShare> = BTreeMap::new();
                for e in epochs {
                    // Pre-install the round's (tagged) inbox, then settle — deals are one-shot,
                    // and a peer still lingering in the previous round's serve-grace must not
                    // miss them (the driver's run_round does the same).
                    let (tx, rx) = channel.round(fp_types::key_round(e, 0));
                    c.sleep(PHASE_TIMEOUT).await;
                    let share = Ceremony {
                        sender: tx,
                        receiver: rx,
                        context: c.child("dkg"),
                        my_key: k.clone(),
                        dealer_set: dset.clone(),
                        player_set: dset.clone(),
                        prior_share: None,
                        prior_att_share: None,
                        round: fp_types::key_round(e, 0),
                        namespace: nsc.clone(),
                        previous: None,
                        previous_att: None,
                        phase_timeout: PHASE_TIMEOUT,
                        agreement: LocalAgreement,
                        store: common::MemShareStore::default(),
                        keep: 2,
                        min_acks: 0,
                    }
                    .run()
                    .await
                    .expect("boot DKG round ok");
                    shares.insert(e, share);
                }
                shares
            },
        ));
    }
    let mut node_shares: Vec<BTreeMap<u32, DkgShare>> = Vec::with_capacity(N);
    for h in boot_handles {
        node_shares.push(h.await.expect("boot DKG task joined"));
    }

    // Genesis assertion (part 1): every node agrees on epoch 0's PK_e.
    let boot_pks: BTreeMap<u32, _> = boot_epochs
        .iter()
        .map(|&e| (e, *node_shares[0][&e].sharing.public()))
        .collect();
    let boot_att_pks: BTreeMap<u32, _> = boot_epochs
        .iter()
        .map(|&e| (e, *node_shares[0][&e].att_sharing.public()))
        .collect();
    for &e in &boot_epochs {
        for s in &node_shares {
            assert_eq!(
                *s[&e].sharing.public(),
                boot_pks[&e],
                "epoch {e}: nodes disagree on PK_e"
            );
        }
    }

    // ---- now start the always-on unified FS engines (one per node) ----
    let mut fs_handles: Vec<FsMailbox<Suite>> = Vec::with_capacity(N);
    let mut engine_handles = Vec::with_capacity(N);
    for (idx, pk) in node_pks.iter().enumerate() {
        let state = FsState::<Suite, _>::open_with_keep_generations(
            context.child("state").with_attribute("node", idx),
            DedupConfig::new(format!("ro{idx}")),
            3, // active_generations (default; aligned with the node rings + Evaluate actors below)
            CAL,
        )
        .await
        .unwrap();
        let engine = FsEngine::new(
            context.child("node").with_attribute("node", idx),
            schemes[idx].clone(),
            state,
            oracle.manager(),
            oracle.control(pk.clone()),
            FsEngineConfig::new(
                pk.clone(),
                CAL,
                MgmtRestore::Restore,
                NonZeroU64::new(1_000_000).unwrap(),
                format!("ro{idx}"),
            ),
            backfills[idx].take().unwrap(),
        )
        .await
        .expect("assemble the FS engine (store recovery included)");
        let (handle, handles) = engine.start(
            votes[idx].take().unwrap(),
            certs[idx].take().unwrap(),
            ress[idx].take().unwrap(),
            broadcasts[idx].take().unwrap(),
        );
        fs_handles.push(handle);
        engine_handles.push(handles); // held to the end (Handle has no Drop; never aborted)
    }

    // The claim-refusal read judges the day of the last applied block, so before any block
    // has applied it says so — never "claimable", not even for the live epoch. (One read only:
    // the engines are running, so a later one may already see the first block applied.)
    assert_eq!(
        fs_handles[0].claim_refusal(EPOCH_CUR).await,
        ClaimCheck::NoAppliedDay,
        "no block applied yet: no day to judge by"
    );

    // Consensus mesh warmup so the engines finalize blocks (and emit height pings).
    context.sleep(Duration::from_secs(5)).await;

    // On a day of epoch 0, the read answers by the claim rule: the live epoch and one epoch
    // of slack are claimable, the one after is ahead of the clock.
    assert!(current_day(&fs_handles[0]).await < canonical_window(EPOCH_NEXT).0);
    assert_eq!(
        fs_handles[0].claim_refusal(EPOCH_CUR).await,
        ClaimCheck::Claimable
    );
    assert_eq!(
        fs_handles[0].claim_refusal(EPOCH_NEXT).await,
        ClaimCheck::Claimable,
        "one epoch of slack"
    );
    assert_eq!(
        fs_handles[0].claim_refusal(EPOCH_NEXT + 1).await,
        ClaimCheck::Refused(ClaimRefusal::EpochAhead)
    );

    // Deterministic membership (share index = sorted position in node_set — mirrors node-full).
    let finalize_members: Vec<(u32, String, ed25519::PublicKey)> = node_set
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, pk)| (i as u32, format!("node-{i}"), pk))
        .collect();
    let members: Vec<(ed25519::PublicKey, u32)> = node_set
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, pk)| (pk, i as u32))
        .collect();

    // ---- per node: the ONE merged Evaluate actor, share ring installed with EVERY boot
    // epoch Pending — the D5 steady state — + its mailbox. Node 0's `CombineHandle` is kept:
    // it is the front door that computes every `F` below, and it is ALSO seeded with every
    // OTHER boot epoch's view via `install_view` (only the gatherer's own actor ever needs a
    // view — a peer answers `"Q"` off its share ring alone, `views` is never consulted there),
    // exactly how the keyring driver later feeds a rolled-over epoch into a running actor. ----
    let mut mailboxes = Vec::with_capacity(N);
    // Every node's combine handle is kept: node 0's fronts the fingerprint computations
    // below, and each node's keyring driver signs the successor epoch's entry through its own.
    let mut combines = Vec::with_capacity(N);
    for (idx, shares) in node_shares.iter().enumerate() {
        let (etx, erx) = evals[idx].take().unwrap();
        let mut node = FpNode::<Suite>::new(); // default ring = 3 generations
        for (&e, s) in shares {
            node.install_epoch(e, 0, s.share.clone(), EpochStatus::Pending);
            node.install_att_share(e, 0, s.att_share.clone());
        }
        let (mailbox, combine, mut erased_rx) = EvalActor::start(
            context.child("eval").with_attribute("node", idx),
            EvalConfig {
                sender: etx,
                receiver: erx,
                me: node_pks[idx].clone(),
                node,
                epoch: EPOCH_CUR,
                sharing: shares[&EPOCH_CUR].sharing.clone(),
                att_sharing: shares[&EPOCH_CUR].att_sharing.clone(),
                members: members.clone(),
                need: N,
                timeout: COMBINE_TIMEOUT,
                active_generations: 3, // default; aligned with the FS directory above
                // No seal state in this gate (no `"H"` is answered); the directory read is
                // what a `"N"` — the successor-entry certification — is answered from.
                seals: Some(std::sync::Arc::new(common::DirEntries(
                    fs_handles[idx].clone(),
                ))),
            },
        );
        if idx == 0 {
            for &e in &boot_epochs {
                if e != EPOCH_CUR {
                    mailbox.install_view(
                        e,
                        0,
                        shares[&e].sharing.clone(),
                        shares[&e].att_sharing.clone(),
                    );
                }
            }
        }
        combines.push(combine);
        // DestructionAck submitter (S4): every erased share is confirmed through consensus.
        let ack_handle = fs_handles[idx].clone();
        context
            .child("acks")
            .with_attribute("node", idx)
            .spawn(move |_| async move {
                while let Some((epoch, node_id)) = erased_rx.next().await {
                    ack_handle.submit(FsCommand::DestructionAck { epoch, node_id });
                }
            });
        mailboxes.push(mailbox);
    }
    let backend = DirectGateway::new(combines[0].fork("frontdoor"));

    // Record every boot epoch's gen-0 directory THROUGH consensus (node 0 submits; the
    // command-id dedup makes extra submissions harmless).
    for &e in &boot_epochs {
        let (opens_day, expires_day) = canonical_window(e);
        fs_handles[0].submit(FsCommand::Finalize {
            epoch: e,
            generation: 0,
            opens_day,
            expires_day,
            sharing: node_shares[0][&e].sharing.clone(),
            att_sharing: node_shares[0][&e].att_sharing.clone(),
            members: finalize_members.clone(),
        });
    }

    // ---- per node: the multi-epoch lifecycle bridge — whole-map verdicts promote the past
    // epochs directly Live (D5) and, past a window's `expires_day`, retire the epoch's view
    // (`EvalMailbox::retire_epoch`, once per epoch) so a combine round fails fast with
    // `UnknownEpoch` — mirrors `node-full`'s bridge exactly, one instance per host. ----
    for idx in 0..N {
        let bridge_handle = fs_handles[idx].clone();
        let bridge_mailbox = mailboxes[idx].clone();
        context
            .child("bridge")
            .with_attribute("node", idx)
            .spawn(move |_| async move {
                let Some(mut pings) = bridge_handle.subscribe().await else {
                    return;
                };
                let mut retired = std::collections::BTreeSet::new();
                while let Some((_h, now_secs)) = pings.recv().await {
                    let day = CAL.day_of(now_secs);
                    let Some(verdicts) = bridge_handle.epoch_statuses(day).await else {
                        break;
                    };
                    if verdicts.is_empty() {
                        continue;
                    }
                    for (&e, &status) in &verdicts {
                        if status == EpochStatus::Expired && retired.insert(e) {
                            bridge_mailbox.retire_epoch(e);
                        }
                    }
                    bridge_mailbox.apply_statuses(verdicts);
                }
            });
    }

    // ---- Genesis (part 2): epoch 0 SERVES from the very first deployment — and a
    // settlement dated 20 days before genesis (inside the 21-day acceptance window at
    // launch) saturates into epoch 0, so the launch backlog needs no backfill epochs. ----
    assert_eq!(
        fp_canonical::epoch_of(GENESIS_UNIX_SECS - 20 * 86_400, GENESIS_UNIX_SECS),
        0,
        "a 20-day-old settlement at launch is an epoch-0 claim (saturating)"
    );
    let mut f_at: BTreeMap<u32, Vec<ark_bn254::Fr>> = BTreeMap::new();
    for &e in &boot_epochs {
        let f = compute_fingerprint(&context, &backend, e)
            .await
            .unwrap_or_else(|| panic!("epoch {e} must serve at genesis"));
        f_at.insert(e, f);
    }

    // ---- Scenario::DeadFirstAttempt: the stuck state, recreated through consensus ----
    // Generation 0 of epoch 1's rollover is pinned, on both lanes, to a 2-log set — below the
    // finalize floor of 3, so no node can ever finalize it. The digests are never fetched:
    // the drivers must decide from the pinned set's size alone.
    let dead_round = fp_types::key_round(EPOCH_NEXT, 0);
    if scenario == Scenario::DeadFirstAttempt {
        let short: Vec<(ed25519::PublicKey, [u8; 32])> = node_pks[..2]
            .iter()
            .map(|pk| (pk.clone(), [0xAB; 32]))
            .collect();
        for round in [dead_round, fp_types::att_round(dead_round)] {
            fs_handles[0].submit(FsCommand::AgreeQualifiedLogs {
                round,
                qualified: short.clone(),
            });
        }
        assert!(
            wait_for(&context, || async {
                fs_handles[0].dkg_qualified(dead_round).await.is_some()
                    && fs_handles[0]
                        .dkg_qualified(fp_types::att_round(dead_round))
                        .await
                        .is_some()
            })
            .await,
            "the below-floor pin never applied"
        );
        assert!(
            current_day(&fs_handles[0]).await < canonical_window(EPOCH_NEXT).0 - LEAD_DAYS,
            "the pin must land before the rollover window opens"
        );
    }

    // ---- start the keyring drivers (each drives its OWN host's mailbox) ----
    for idx in 0..N {
        let (ktx, krx) = keyrings[idx].take().unwrap();
        let blocked = match (scenario, idx) {
            (Scenario::LaggingPair, i) if i == LAGGING_PAIR.0 => {
                Some(node_pks[LAGGING_PAIR.1].clone())
            }
            (Scenario::LaggingPair, i) if i == LAGGING_PAIR.1 => {
                Some(node_pks[LAGGING_PAIR.0].clone())
            }
            _ => None,
        };
        let ktx = Severed {
            inner: ktx,
            blocked,
            peers: node_pks.clone(),
        };
        let handle = fs_handles[idx].clone();
        let mailbox = mailboxes[idx].clone();
        let params = KeyringParams {
            my_key: node_keys[idx].clone(),
            node_set: node_set.clone(),
            namespace: namespace.clone(),
            phase_timeout: PHASE_TIMEOUT,
            agreement_timeout: AGREE_TIMEOUT,
            crossover_grace: CROSSOVER_GRACE,
            reshare_interval_blocks: R,
            rollover_lead_days: LEAD_DAYS,
            calendar: CAL,
            finalize_members: finalize_members.clone(),
            next_epoch_floor: 0, // nothing recovered — a fresh scenario
        };
        let initial = std::mem::take(&mut node_shares[idx])
            .into_iter()
            .map(|(e, s)| (e, common::to_round_output(s)))
            .collect::<BTreeMap<_, _>>();
        let signer = common::EntrySigner(DirectGateway::new(combines[idx].fork("entry_signer")));
        context
            .child("keyring")
            .with_attribute("node", idx)
            .spawn(move |c| async move {
                let dkg = common::CeremonyRound {
                    ctx: c.child("dkg_round"),
                    store: common::MemShareStore::default(),
                    keep: 2,
                };
                KeyringDriver {
                    ctx: c,
                    fs_handle: handle,
                    keyring_sender: ktx,
                    keyring_receiver: krx,
                    sink: common::EvalSink(mailbox),
                    dkg,
                    params,
                    initial,
                    // The D5 gen-0 ceremonies above ran externally (LocalAgreement, before the
                    // engines) — this scenario exercises the rollover/reshare/expiry paths.
                    boot: None,
                    stray: (), // no durable transcripts to serve in this harness
                    signer,
                }
                .run()
                .await
            });
    }

    // ---- Rollover: epoch 1 finalizes (lead = 2 days → due from day 5) with a fresh,
    // DISTINCT PK_e, and is Pending until its opens_day (7). ----
    let (opens_next, _) = canonical_window(EPOCH_NEXT);
    let day_at_finalize = wait_for_epoch_finalized(&context, &fs_handles[0], EPOCH_NEXT)
        .await
        .expect("epoch 1 never finalized (rollover did not run)");
    assert!(
        day_at_finalize < opens_next,
        "rollover must land BEFORE opens_day({EPOCH_NEXT}) = {opens_next}; landed on day {day_at_finalize}"
    );
    // The generation epoch 1 rolled at: 1 when generation 0 was pinned below the floor.
    let first_gen: u32 = if scenario == Scenario::DeadFirstAttempt {
        1
    } else {
        0
    };
    let dir = fs_handles[0].directory().await.expect("directory");
    let g0 = dir
        .get_generation(EPOCH_NEXT, first_gen, opens_next)
        .unwrap_or_else(|| panic!("epoch 1 record at generation {first_gen}"));
    let pk_next = g0.pk_e;
    for (idx, handle) in fs_handles.iter().enumerate() {
        assert!(
            wait_for(&context, || async {
                handle
                    .directory()
                    .await
                    .is_some_and(|d| d.latest_generation(EPOCH_NEXT) == Some(first_gen))
            })
            .await,
            "node {idx}: epoch 1 must roll at generation {first_gen}"
        );
    }
    if first_gen > 0 {
        assert!(
            dir.get_generation(EPOCH_NEXT, 0, opens_next).is_none(),
            "the dead generation 0 must never reach the directory"
        );
    }
    // Whatever the scenario, every pinned set of the generation that rolled reaches the
    // finalize floor on both lanes; a dead generation 0 keeps its short pin (S6).
    let rolled = fp_types::key_round(EPOCH_NEXT, first_gen);
    for round in [rolled, fp_types::att_round(rolled)] {
        let pinned = fs_handles[0]
            .dkg_qualified(round)
            .await
            .expect("rolled round pinned");
        assert!(
            pinned.len() >= 3,
            "round {round} pinned below the floor: {}",
            pinned.len()
        );
    }
    if scenario == Scenario::DeadFirstAttempt {
        assert_eq!(
            fs_handles[0]
                .dkg_qualified(dead_round)
                .await
                .map(|s| s.len()),
            Some(2),
            "the dead round's pin is forever"
        );
    }
    for &e in &boot_epochs {
        assert_ne!(
            pk_next.encode(),
            boot_pks[&e].encode(),
            "epoch 1 must have a FRESH key (not epoch {e}'s)"
        );
    }
    // ---- Self-certifying directory: epoch 1's canonical entry chains to epoch 0's, and the
    // epoch-0 committee's threshold signature over it lands in the directory (the drivers'
    // `"N"` rounds + `CertifyEpoch`), verifiable under PK_0 by anyone holding the chain. ----
    assert!(
        wait_for(&context, || async {
            fs_handles[0]
                .directory()
                .await
                .is_some_and(|d| d.entry(EPOCH_NEXT).is_some_and(|r| r.sig_prev.is_some()))
        })
        .await,
        "epoch 1's entry never got the epoch-0 committee's signature"
    );
    let dir = fs_handles[0].directory().await.expect("directory");
    let e0 = dir.entry(0).expect("epoch 0 entry");
    let e1 = dir.entry(EPOCH_NEXT).expect("epoch 1 entry");
    assert_eq!(
        e1.entry.prev_hash,
        e0.entry.digest(),
        "entry(1) chains to entry(0)"
    );
    assert!(e0.sig_prev.is_none(), "epoch 0 has no predecessor");
    assert!(
        PsoFpV1::verify_handle(
            &boot_att_pks[&0],
            &e1.entry.digest(),
            &e1.sig_prev.expect("signed")
        ),
        "the signature verifies under PK_att(0) over entry(1)'s digest"
    );
    assert!(
        !PsoFpV1::verify_handle(
            &boot_pks[&0],
            &e1.entry.digest(),
            &e1.sig_prev.expect("signed")
        ),
        "and not under epoch 0's OPRF key"
    );
    assert_eq!(
        e1.entry.pk_att,
        fp_core::epoch_entry::g2_to_eip2537(&PsoFpV1::compress_key(&g0.pk_att).try_into().unwrap())
            .unwrap(),
        "entry(1) names epoch 1's attestation key"
    );

    // Pending before opens_day: the directory verdict says so for every pre-open day, and
    // the data plane refuses to serve it (nodes hold it Pending → no shard answers).
    assert_eq!(
        fs_handles[0].epoch_status(EPOCH_NEXT, opens_next - 1).await,
        Some(EpochStatus::Pending)
    );
    assert_eq!(
        fs_handles[0].epoch_status(EPOCH_NEXT, opens_next).await,
        Some(EpochStatus::Live)
    );
    if current_day(&fs_handles[0]).await < opens_next {
        assert!(
            backend
                .fingerprint_batch(EPOCH_NEXT, vec![PROBE.to_vec()])
                .await
                .is_err(),
            "epoch 1 must NOT serve before its opens_day"
        );
    }

    // ---- Boundary: past opens_day(1) = 7 — epochs 0 and 1 serve concurrently; epoch 0's
    // fingerprint is byte-stable across the roll. ----
    wait_for_day(&context, &fs_handles[0], opens_next).await;
    let f_next = compute_fingerprint(&context, &backend, EPOCH_NEXT)
        .await
        .expect("epoch 1 must serve from its opens_day");
    assert_ne!(
        f_next, f_at[&EPOCH_CUR],
        "fresh key ⇒ different fingerprint for the probe"
    );
    let f_cur = compute_fingerprint(&context, &backend, EPOCH_CUR)
        .await
        .expect("epoch 0 must keep serving across the roll");
    assert_eq!(
        f_cur, f_at[&EPOCH_CUR],
        "epoch 0's fingerprint drifted across the rollover"
    );
    if scenario != Scenario::Clean {
        // The rolled-over epoch joins the reshare cadence from the generation it rolled at.
        assert_reshared(&context, &fs_handles[0], first_gen, &pk_next, opens_next).await;
        return;
    }

    // ---- Expiry (S4): past expires_day(0) = 27, the verdicts erase every node's epoch-0
    // share, the four DestructionAcks reach quorum(4) = 3 → is_destroyed, and node 0's own
    // retired actor answers UnknownEpoch. ----
    assert!(
        wait_for(&context, || fs_handles[0].is_destroyed(0)).await,
        "epoch 0 never reached DestructionAck quorum"
    );
    assert!(
        wait_for(&context, || async {
            matches!(
                backend.fingerprint_batch(0, vec![PROBE.to_vec()]).await,
                Err(OprfError::UnknownEpoch(0))
            )
        })
        .await,
        "expired epoch 0 must be retired from node 0's actor (UnknownEpoch)"
    );
    // The directory keeps a public tombstone (clean EXPIRED replies, not amnesia).
    let past_expiry = canonical_window(0).1 + 1; // day 28
    assert_eq!(
        fs_handles[0].epoch_status(0, past_expiry).await,
        Some(EpochStatus::Expired)
    );
    // The claim-refusal read moved with the applied blocks: epoch 0 is now past its retention,
    // while the applied day's own epoch and its slack stay claimable.
    wait_for_day(&context, &fs_handles[0], past_expiry).await;
    let applied_epoch =
        (current_day(&fs_handles[0]).await / u64::from(fp_canonical::EPOCH_LEN_DAYS)) as u32;
    assert_eq!(
        fs_handles[0].claim_refusal(0).await,
        ClaimCheck::Refused(ClaimRefusal::EpochExpired)
    );
    assert_eq!(
        fs_handles[0].claim_refusal(applied_epoch).await,
        ClaimCheck::Claimable
    );
    assert_eq!(
        fs_handles[0].claim_refusal(applied_epoch + 1).await,
        ClaimCheck::Claimable
    );
    assert_eq!(
        fs_handles[0].claim_refusal(applied_epoch + 2).await,
        ClaimCheck::Refused(ClaimRefusal::EpochAhead)
    );

    // ---- Reshare of e+1: generation 1 of the rolled-over epoch preserves its PK_e. ----
    assert_reshared(&context, &fs_handles[0], first_gen, &pk_next, opens_next).await;
}

/// Wait for the first reshare of the rolled-over epoch — generation `first_gen + 1` — and
/// check it preserves the epoch's `PK_e`.
async fn assert_reshared<E: Clock>(
    ctx: &E,
    handle: &FsMailbox<Suite>,
    first_gen: u32,
    pk_next: &impl Encode,
    opens_next: u64,
) {
    let next_gen = first_gen + 1;
    assert!(
        wait_for(ctx, || async {
            handle
                .directory()
                .await
                .is_some_and(|d| d.latest_generation(EPOCH_NEXT) >= Some(next_gen))
        })
        .await,
        "epoch 1 never resharded to generation {next_gen}"
    );
    let dir = handle.directory().await.expect("directory");
    let resharded = dir
        .get_generation(EPOCH_NEXT, next_gen, opens_next)
        .unwrap_or_else(|| panic!("epoch 1 gen-{next_gen} record"));
    assert_eq!(
        resharded.pk_e.encode(),
        pk_next.encode(),
        "reshare of epoch 1 CHANGED PK_e — k_e not preserved"
    );
}

/// Compute the fingerprint for [`PROBE`] under `epoch` via node 0's front door, retrying
/// across boot/crossover churn. `None` if it never succeeds within the budget.
async fn compute_fingerprint<S, E>(
    ctx: &E,
    backend: &DirectGateway<S, E>,
    epoch: u32,
) -> Option<Vec<ark_bn254::Fr>>
where
    S: commonware_p2p::Sender<PublicKey = ed25519::PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    for _ in 0..60 {
        if let Ok(f) = backend.fingerprint_batch(epoch, vec![PROBE.to_vec()]).await {
            return Some(f);
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    None
}

/// The consensus "today" as of the latest applied block's timestamp.
async fn current_day(handle: &FsMailbox<Suite>) -> u64 {
    let mut pings = handle.subscribe().await.expect("fs plane live");
    let (_, now_secs) = pings.recv().await.expect("an applied-block ping");
    CAL.day_of(now_secs)
}

/// Poll the directory until `epoch` is finalized; returns the consensus day the finalize
/// was first OBSERVED on (an upper bound on its landing day — tight enough here, where a
/// poll happens every 500 ms of simulated time and a day is 12 s of it).
async fn wait_for_epoch_finalized<E: Clock>(
    ctx: &E,
    handle: &FsMailbox<Suite>,
    epoch: u32,
) -> Option<u64> {
    for _ in 0..2400 {
        let day = current_day(handle).await;
        if handle.epoch_status(epoch, day).await.is_some() {
            return Some(day);
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    None
}

/// Sleep-poll until the consensus day reaches `day`.
async fn wait_for_day<E: Clock>(ctx: &E, handle: &FsMailbox<Suite>, day: u64) {
    for _ in 0..2400 {
        if current_day(handle).await >= day {
            return;
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    panic!("consensus day never reached {day}");
}

/// Sleep-poll until `probe` yields true (bounded); returns whether it ever did.
async fn wait_for<E, F, Fut>(ctx: &E, mut probe: F) -> bool
where
    E: Clock,
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..2400 {
        if probe().await {
            return true;
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    false
}
