//! Live N-node **epoch-rollover** test, on the deterministic runtime + simulated p2p —
//! modeled 1:1 on `reshare_live.rs`, with a **compressed** [`TimeAnchor`] (1 h of consensus
//! time per block, so a settlement week crosses in a couple dozen blocks) driving every
//! trigger from finalized height only — no wall clock anywhere.
//!
//! It stands up a faithful slice of `node-full` for every node — the always-on unified FS
//! engine, the D5 cold boot (one serialized gen-0 DKG per in-window epoch), the merged
//! Evaluate actor ([`EvalActor`]) with its control mailbox, the multi-epoch lifecycle bridge
//! (whole-map verdicts + view retire + `DestructionAck` submission), and the
//! [`KeyringDriver`]. Exactly as in production there is **one p2p identity per host**:
//! node 0 is both a share-holding committee member AND the host whose front door computes the
//! fingerprints. Then it asserts, in order:
//!
//!   1. **Genesis (D5)**: all 4 in-window epochs (e−3..e) serve concurrently, each with a
//!      DISTINCT `PK_e` — a settlement dated 20 days before genesis (epoch e−3) fingerprints
//!      successfully from the very first deployment;
//!   2. **Rollover**: e+1 finalizes with a fresh, distinct `PK_e` BEFORE its `opens_day`
//!      (the 2-day lead) and is `Pending` — not servable — until then;
//!   3. **Boundary**: past `opens_day(e+1)`, e and e+1 serve concurrently and e's
//!      fingerprint is byte-stable across the roll;
//!   4. **Expiry (S4)**: past `expires_day(e−3)`, evaluating e−3 is rejected
//!      (`UnknownEpoch` once retired), the four nodes' DestructionAcks reach quorum →
//!      `is_destroyed`, and node 0's own actor answers `UnknownEpoch`;
//!   5. **Reshare of e+1**: generation 1 of the rolled-over epoch preserves its `PK_e`
//!      (rollover keys join the normal proactive-reshare cadence).

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use commonware_codec::Encode;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_cryptography::ed25519;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
mod common;

use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_runtime::{deterministic, Clock, Quota, Runner, Spawner, Supervisor};
use commonware_utils::ordered::Set;
use futures::StreamExt as _;

use fp_consensus::keyring::{KeyringDkgChannel, KeyringDriver, KeyringParams};
use fp_consensus::{FsEngine, FsEngineConfig, FsMailbox};
use fp_core::{EpochStatus, PsoFpV1};
use fp_node::FpNode;
use fp_p2p::{Ceremony, DirectGateway, DkgShare, EvalActor, EvalConfig, OprfError};
use fp_state::management::LocalAgreement;
use fp_state::dedup::{DedupConfig, TimeAnchor};
use fp_state::fs::{FsCommand, FsState, MgmtRestore};
use fp_state::management::canonical_window;

type Suite = PsoFpV1;

const N: usize = 4; // committee size; N3f1 quorum(4) = 3

/// Genesis sits on day 25 — inside epoch 3's week (days 21..=27), with epochs 0..=3 all
/// in-window (`expires_day(0) = 27 ≥ 25`): the D5 cold-boot set is {0, 1, 2, 3}.
const GENESIS_DAY: u64 = 25;
const GENESIS_SECS: u64 = GENESIS_DAY * 86_400;
/// The compressed anchor: 1 h of consensus time per block → 24 blocks per day, so day 28
/// (epoch 4 opens, epoch 0 expires) arrives at height 72 — under a minute of simulated
/// time, while leaving boot + the genesis assertions comfortably inside epoch 0's window.
const BLOCK_INTERVAL_SECS: u64 = 3_600;
const ANCHOR: TimeAnchor = TimeAnchor::new(GENESIS_SECS, BLOCK_INTERVAL_SECS);

/// The current epoch at genesis and its rollover successor.
const EPOCH_CUR: u32 = 3;
const EPOCH_NEXT: u32 = 4;
/// Rollover lead (production default): epoch 4 (opens day 28) is due from day 26 = height 24.
const LEAD_DAYS: u64 = 2;
/// Per-epoch reshare cadence in blocks — far enough out that the rollover + expiry legs run
/// first, near enough that epoch 4's generation 1 arrives within the budget.
const R: u64 = 40;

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

/// The canonical rollover acceptance bar (see the module doc for the asserted sequence).
#[test]
fn live_epoch_rollover_boots_rolls_and_expires() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("commonware_consensus=warn,fp_consensus=debug,warn")
        .with_test_writer()
        .try_init();
    let executor = deterministic::Runner::timed(Duration::from_secs(1800));
    executor.start(rollover_scenario);
}

async fn rollover_scenario(mut context: deterministic::Context) {
    let namespace = b"pso-fp-rollover-live".to_vec();

    // ---- identities: N peers, ONE per host (no separate gateway identity: node 0's own
    // Evaluate actor is the front door, exactly as in `node-full`) ----
    let node_keys: Vec<ed25519::PrivateKey> =
        (0..N).map(|_| ed25519::PrivateKey::random(&mut context)).collect();
    let node_pks: Vec<ed25519::PublicKey> = node_keys.iter().map(|k| k.public_key()).collect();
    let node_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(node_pks.iter().cloned());

    let all_peers = node_pks.clone();

    let (network, oracle) = Network::new_with_peers(
        context.child("net"),
        NetConfig {
            max_size: 1 << 20,
            disconnect_on_block: true,
            tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
        },
        all_peers.clone(),
    )
    .await;
    network.start();

    let quota = Quota::per_second(NonZeroU32::MAX);
    // The Simplex certificate scheme MUST be over the SAME identities as the p2p peers.
    let schemes: Vec<_> = (0..N)
        .map(|i| ed_scheme::Scheme::signer(&namespace, node_set.clone(), node_keys[i].clone()).unwrap())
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
    let link = Link { latency: Duration::from_millis(10), jitter: Duration::from_millis(1), success_rate: 1.0 };
    for a in &all_peers {
        for b in &all_peers {
            if a != b {
                oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
            }
        }
    }

    // Mesh warmup (peer discovery for the DKG sends).
    context.sleep(Duration::from_secs(3)).await;

    // ---- D5 cold boot: one serialized gen-0 DKG per in-window epoch {0, 1, 2, 3}, over the
    // ONE registered DKG channel per node (the KeyringDkgChannel hands each round a fresh
    // receiver — a Ceremony consumes one per round). Every node runs the same epochs in the
    // same ascending order, so the rounds line up. LocalAgreement: reliable honest net, no
    // engines yet — exactly reshare_live's gen-0 idiom. ----
    let boot_epochs: Vec<u32> = vec![0, 1, 2, 3];
    let dkg_ns = namespace.clone();
    let mut boot_handles = Vec::with_capacity(N);
    for (idx, key) in node_keys.iter().enumerate() {
        let (dtx, drx) = dkgs[idx].take().unwrap();
        let (k, dset, nsc, epochs) = (key.clone(), node_set.clone(), dkg_ns.clone(), boot_epochs.clone());
        boot_handles.push(context.child("boot_dkg").with_attribute("node", idx).spawn(move |c| async move {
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
                    round: fp_types::key_round(e, 0),
                    namespace: nsc.clone(),
                    previous: None,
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
        }));
    }
    let mut node_shares: Vec<BTreeMap<u32, DkgShare>> = Vec::with_capacity(N);
    for h in boot_handles {
        node_shares.push(h.await.expect("boot DKG task joined"));
    }

    // Genesis assertion (D5, part 1): every in-window epoch has its own key — the four
    // PK_e are pairwise DISTINCT (a fresh random k_e per week), and all nodes agree per epoch.
    let boot_pks: BTreeMap<u32, _> =
        boot_epochs.iter().map(|&e| (e, *node_shares[0][&e].sharing.public())).collect();
    for &e in &boot_epochs {
        for s in &node_shares {
            assert_eq!(*s[&e].sharing.public(), boot_pks[&e], "epoch {e}: nodes disagree on PK_e");
        }
    }
    for &a in &boot_epochs {
        for &b in &boot_epochs {
            if a != b {
                assert_ne!(boot_pks[&a].encode(), boot_pks[&b].encode(), "epochs {a}/{b} must have distinct PK_e");
            }
        }
    }

    // ---- now start the always-on unified FS engines (one per node) ----
    let mut fs_handles: Vec<FsMailbox<Suite>> = Vec::with_capacity(N);
    let mut engine_handles = Vec::with_capacity(N);
    for (idx, pk) in node_pks.iter().enumerate() {
        let state = FsState::<Suite, _>::open_with_keep_generations(
            context.child("state").with_attribute("node", idx),
            DedupConfig::new(ANCHOR, format!("ro{idx}")),
            3, // active_generations (default; aligned with the node rings + Evaluate actors below)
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

    // Consensus mesh warmup so the engines finalize blocks (and emit height pings).
    context.sleep(Duration::from_secs(5)).await;

    // Deterministic membership (share index = sorted position in node_set — mirrors node-full).
    let finalize_members: Vec<(u32, String, ed25519::PublicKey)> = node_set
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, pk)| (i as u32, format!("node-{i}"), pk))
        .collect();
    let members: Vec<(ed25519::PublicKey, u32)> =
        node_set.iter().cloned().enumerate().map(|(i, pk)| (pk, i as u32)).collect();

    // ---- per node: the ONE merged Evaluate actor, share ring installed with EVERY boot
    // epoch Pending — the D5 steady state — + its mailbox. Node 0's `CombineHandle` is kept:
    // it is the front door that computes every `F` below, and it is ALSO seeded with every
    // OTHER boot epoch's view via `install_view` (only the gatherer's own actor ever needs a
    // view — a peer answers `"Q"` off its share ring alone, `views` is never consulted there),
    // exactly how the keyring driver later feeds a rolled-over epoch into a running actor. ----
    let mut mailboxes = Vec::with_capacity(N);
    let mut node0_combine = None;
    for (idx, shares) in node_shares.iter().enumerate() {
        let (etx, erx) = evals[idx].take().unwrap();
        let mut node = FpNode::<Suite>::new(); // default ring = 3 generations
        for (&e, s) in shares {
            node.install_epoch(e, 0, s.share.clone(), EpochStatus::Pending);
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
                members: members.clone(),
                need: N,
                timeout: COMBINE_TIMEOUT,
                active_generations: 3, // default; aligned with the FS directory above
            },
        );
        if idx == 0 {
            for &e in &boot_epochs {
                if e != EPOCH_CUR {
                    mailbox.install_view(e, 0, shares[&e].sharing.clone());
                }
            }
            node0_combine = Some(combine);
        }
        // DestructionAck submitter (S4): every erased share is confirmed through consensus.
        let ack_handle = fs_handles[idx].clone();
        context.child("acks").with_attribute("node", idx).spawn(move |_| async move {
            while let Some((epoch, node_id)) = erased_rx.next().await {
                ack_handle.submit(FsCommand::DestructionAck { epoch, node_id });
            }
        });
        mailboxes.push(mailbox);
    }
    let backend = DirectGateway::new(node0_combine.expect("node 0 combine handle"));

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
        context.child("bridge").with_attribute("node", idx).spawn(move |_| async move {
            let Some(mut pings) = bridge_handle.subscribe().await else { return };
            let mut retired = std::collections::BTreeSet::new();
            while let Some(h) = pings.recv().await {
                let day = ANCHOR.current_day(h);
                let Some(verdicts) = bridge_handle.epoch_statuses(day).await else { break };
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

    // ---- Genesis (D5, part 2): all four in-window epochs SERVE — including a settlement
    // dated 20 days before genesis, which lands in epoch 0 (day 5 → ⌊5/7⌋ = 0). ----
    let settlement_day = GENESIS_DAY - 20;
    assert_eq!((settlement_day * 86_400) / 604_800, 0, "a 20-day-old settlement is an epoch-0 claim");
    let mut f_at: BTreeMap<u32, Vec<ark_bn254::Fr>> = BTreeMap::new();
    for &e in &boot_epochs {
        let f = compute_fingerprint(&context, &backend, e)
            .await
            .unwrap_or_else(|| panic!("epoch {e} must serve at genesis (D5)"));
        f_at.insert(e, f);
    }
    assert_ne!(f_at[&0], f_at[&EPOCH_CUR], "distinct keys ⇒ distinct fingerprints for one probe");

    // ---- start the keyring drivers (each drives its OWN host's mailbox) ----
    for idx in 0..N {
        let (ktx, krx) = keyrings[idx].take().unwrap();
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
            anchor: ANCHOR,
            finalize_members: finalize_members.clone(),
            next_epoch_floor: 0, // nothing recovered — a fresh scenario
        };
        let initial = std::mem::take(&mut node_shares[idx])
            .into_iter()
            .map(|(e, s)| (e, common::to_round_output(s)))
            .collect::<BTreeMap<_, _>>();
        context.child("keyring").with_attribute("node", idx).spawn(move |c| async move {
            let dkg = common::CeremonyRound { ctx: c.child("dkg_round"), store: common::MemShareStore::default(), keep: 2 };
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
            }
            .run()
            .await
        });
    }

    // ---- Rollover: epoch 4 finalizes (lead = 2 days → due from day 26) with a fresh,
    // DISTINCT PK_e, and is Pending until its opens_day (28). ----
    let (opens_next, _) = canonical_window(EPOCH_NEXT);
    let day_at_finalize = wait_for_epoch_finalized(&context, &fs_handles[0], EPOCH_NEXT)
        .await
        .expect("epoch 4 never finalized (rollover did not run)");
    assert!(
        day_at_finalize < opens_next,
        "rollover must land BEFORE opens_day({EPOCH_NEXT}) = {opens_next}; landed on day {day_at_finalize}"
    );
    let dir = fs_handles[0].directory().await.expect("directory");
    let g0 = dir.get_generation(EPOCH_NEXT, 0, opens_next).expect("epoch 4 gen-0 record");
    let pk_next = g0.pk_e;
    for &e in &boot_epochs {
        assert_ne!(pk_next.encode(), boot_pks[&e].encode(), "epoch 4 must have a FRESH key (not epoch {e}'s)");
    }
    // Pending before opens_day: the directory verdict says so for every pre-open day, and
    // the data plane refuses to serve it (nodes hold it Pending → no shard answers).
    assert_eq!(fs_handles[0].epoch_status(EPOCH_NEXT, opens_next - 1).await, Some(EpochStatus::Pending));
    assert_eq!(fs_handles[0].epoch_status(EPOCH_NEXT, opens_next).await, Some(EpochStatus::Live));
    if current_day(&fs_handles[0]).await < opens_next {
        assert!(
            backend.fingerprint_batch(EPOCH_NEXT, vec![PROBE.to_vec()]).await.is_err(),
            "epoch 4 must NOT serve before its opens_day"
        );
    }

    // ---- Boundary: past opens_day(4) — e and e+1 serve concurrently; e's fingerprint is
    // byte-stable across the roll. (Day 28 is also expires_day(0)+1 — the expiry leg below.) ----
    wait_for_day(&context, &fs_handles[0], opens_next).await;
    let f_next = compute_fingerprint(&context, &backend, EPOCH_NEXT)
        .await
        .expect("epoch 4 must serve from its opens_day");
    assert_ne!(f_next, f_at[&EPOCH_CUR], "fresh key ⇒ different fingerprint for the probe");
    let f_cur = compute_fingerprint(&context, &backend, EPOCH_CUR)
        .await
        .expect("epoch 3 must keep serving across the roll");
    assert_eq!(f_cur, f_at[&EPOCH_CUR], "epoch 3's fingerprint drifted across the rollover");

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
    assert_eq!(fs_handles[0].epoch_status(0, opens_next).await, Some(EpochStatus::Expired));

    // ---- Reshare of e+1: generation 1 of the rolled-over epoch preserves its PK_e. ----
    assert!(
        wait_for(&context, || async {
            fs_handles[0]
                .directory()
                .await
                .is_some_and(|d| d.latest_generation(EPOCH_NEXT) >= Some(1))
        })
        .await,
        "epoch 4 never resharded to generation 1"
    );
    let dir = fs_handles[0].directory().await.expect("directory");
    let g1 = dir.get_generation(EPOCH_NEXT, 1, opens_next).expect("epoch 4 gen-1 record");
    assert_eq!(g1.pk_e.encode(), pk_next.encode(), "reshare of epoch 4 CHANGED PK_e — k_e not preserved");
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

/// The consensus "today" as of the latest applied height.
async fn current_day(handle: &FsMailbox<Suite>) -> u64 {
    let mut pings = handle.subscribe().await.expect("fs plane live");
    let h = pings.recv().await.expect("a height ping");
    ANCHOR.current_day(h)
}

/// Poll the directory until `epoch` is finalized; returns the consensus day the finalize
/// was first OBSERVED on (an upper bound on its landing day — tight enough here, where a
/// poll happens every 500 ms of simulated time and a day is ~17 s of block production).
async fn wait_for_epoch_finalized<E: Clock>(ctx: &E, handle: &FsMailbox<Suite>, epoch: u32) -> Option<u64> {
    for _ in 0..400 {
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
    for _ in 0..400 {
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
    for _ in 0..400 {
        if probe().await {
            return true;
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    false
}
