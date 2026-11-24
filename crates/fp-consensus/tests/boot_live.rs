//! Live N-node **gen-0 boot-round** tests (§6.1 boot-round unification / the §1.8 cold-boot
//! race), on the deterministic runtime + simulated p2p — modeled on `reshare_live.rs`'s
//! harness, but with the FS engines running **from genesis, before any ceremony** (the §6.1
//! ordering) and the gen-0 DKGs driven by the [`KeyringDriver`]'s boot half
//! ([`BootParams`]) instead of an external serialized loop.
//!
//! Two scenarios:
//!
//! 1. **Happy path** (`live_boot_rounds_complete_cold_boot`): all links up, engines from
//!    genesis, drivers with boot params — the boot set (always exactly epoch 0 under
//!    genesis-relative time: genesis is day 0, and pre-genesis settlements saturate into
//!    epoch 0 rather than needing backfill epochs) completes its gen-0 ceremony on the
//!    first attempt, lands in every node's consensus directory, and serves: a `need = N`
//!    gather through node 0's front door succeeds, proving every node's share ring AND
//!    pinned view were installed through the driver's mailbox path.
//!
//! 2. **The §1.8 trace** (`live_boot_survives_cold_mesh_and_retries`): the committee links
//!    are only partially up (nodes {0, 1, 2} meshed — a consensus quorum — while node 3's
//!    links are withheld past the first ceremony attempts), so every node's first gen-0
//!    attempt FAILS — nodes 0-2 gather only 3 of 4 dealer logs and the full-committee boot
//!    gate refuses to propose (a partial proposal would pin `key_round(epoch, 0)` forever
//!    and strand node 3 shareless); node 3 gathers only its own. The test asserts, in
//!    order: (a) **no driver task exits** (each driver signals an exit channel that must
//!    stay empty — the old behavior was a fail-deadly `distributed DKG failed` → node
//!    exit); (b) **the FS log keeps finalizing during the failure window** (applied-height
//!    pings keep advancing on the linked quorum — consensus is unaffected by ceremony
//!    failures) while the epoch stays absent from the directory; (c) **after node 3's
//!    links heal, a height-anchored retry completes**: the gen-0 directory entry appears
//!    on every node and a `need = N` gather proves all four nodes (including the late
//!    joiner) installed the generation. No operator tuning, no `mesh_warmup_secs`.

mod common;

use std::collections::BTreeMap;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use commonware_codec::Encode;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{Dealer, Info, Reveal};
use commonware_cryptography::bls12381::primitives::sharing::Mode;
use commonware_cryptography::ed25519;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network, Oracle};
use commonware_p2p::{Recipients, Sender as _};
use commonware_runtime::{deterministic, Clock, Quota, Runner, Spawner, Supervisor};
use commonware_utils::ordered::Set;
use futures::channel::mpsc as fmpsc;

use fp_canonical::Calendar;
use fp_consensus::keyring::{BootParams, KeyringDriver, KeyringParams};
use fp_consensus::{FsEngine, FsEngineConfig, FsMailbox};
use fp_core::{EpochStatus, PsoFpV1};
use fp_node::FpNode;
use fp_p2p::{DirectGateway, EvalActor, EvalConfig, EvalMailbox};
use fp_state::dedup::DedupConfig;
use fp_state::fs::{FsState, MgmtRestore};
use fp_state::management::dkg::LocalCommittee;

type Suite = PsoFpV1;

const N: usize = 4; // committee size; N3f1 quorum(4) = 3, but a gen-0 boot needs all 4

const PHASE_TIMEOUT: Duration = Duration::from_secs(1);
/// Recurring agreement bound — inert here (no rollover/reshare in these scenarios).
const AGREE_TIMEOUT: Duration = Duration::from_secs(20);
/// Boot agreement bound — generous, the old `boot_agreement_timeout` role.
const BOOT_AGREE_TIMEOUT: Duration = Duration::from_secs(30);
const CROSSOVER_GRACE: Duration = Duration::from_secs(1);
const COMBINE_TIMEOUT: Duration = Duration::from_secs(3);

// p2p channel ids (arbitrary but consistent across peers). ONE DKG channel — the 0+10
// merge: boot AND recurring rounds ride the driver's single `KeyringDkgChannel`.
const CH_EVAL: u64 = 0;
const CH_VOTE: u64 = 1;
const CH_CERT: u64 = 2;
const CH_RES: u64 = 3;
const CH_BACKFILL: u64 = 4;
const CH_BROADCAST: u64 = 5;
const CH_KEYRING: u64 = 6;

/// A seed epoch far outside any in-window set: the Evaluate actor's `EvalConfig` needs SOME
/// seed `(epoch, sharing)` at construction, but at a §6.1 cold boot no real sharing exists
/// yet — every real epoch arrives through the driver's `install_generation`/`install_view`
/// path. The placeholder epoch is never Live, never gathered, never finalized.
const SEED_PLACEHOLDER_EPOCH: u32 = 1_000_000;

const PROBE: &[u8] = b"PSO-FP-v1 boot-round probe";

/// The happy path: a fully-linked cold boot where the driver-owned gen-0 rounds complete
/// for every in-window epoch — no external boot loop, no `mesh_warmup_secs`.
#[test]
fn live_boot_rounds_complete_cold_boot() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("commonware_consensus=warn,fp_consensus=debug,warn")
        .with_test_writer()
        .try_init();
    let executor = deterministic::Runner::timed(Duration::from_secs(1800));
    executor.start(|context| boot_scenario(context, /* delay node 3's links */ false, false));
}

/// The §1.8 cold-boot race as a deterministic scenario: first attempt fails fail-safe on a
/// half-connected committee, the log keeps finalizing, a later height-anchored attempt
/// completes once links heal. A boot-path exit on ceremony failure is the regression this
/// guards against.
#[test]
fn live_boot_survives_cold_mesh_and_retries() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("commonware_consensus=warn,fp_consensus=debug,warn")
        .with_test_writer()
        .try_init();
    let executor = deterministic::Runner::timed(Duration::from_secs(1800));
    executor.start(|context| boot_scenario(context, /* delay node 3's links */ true, false));
}

/// The 0+10-merge isolation case: while the committee is mid-boot-round on THE one DKG
/// channel, a committee member keeps injecting **well-formed frames tagged for a round
/// nobody is running** — a hand-dealt `DealerPub`/`DealerPriv` pair for
/// `key_round(999, 7)`, hand-encoded to the byte-frozen `tag(u8) ‖ payload` frame layout
/// behind the 8-byte round tag. Deals are UNSIGNED and round-unbound for fresh rounds
/// (verified in `keyring/channel.rs`'s module doc), so absent the reader's round-tag
/// filter these frames would be mis-acked, mark the dealer done, and drop its REAL deal —
/// stalling the full-coverage boot gate forever. The assertion is simply the happy path:
/// every boot round still completes and serves.
#[test]
fn live_boot_ignores_wrong_round_frames() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("commonware_consensus=warn,fp_consensus=debug,warn")
        .with_test_writer()
        .try_init();
    let executor = deterministic::Runner::timed(Duration::from_secs(1800));
    executor
        .start(|context| boot_scenario(context, false, /* inject wrong-round frames */ true));
}

/// The shared scenario. `delay_last_links = false`: all links up front.
/// `delay_last_links = true`: node 3's links withheld through a failure window, then
/// healed. `inject_wrong_round = true`: node 1 floods the (single, merged) DKG channel
/// with valid-looking frames tagged for a foreign round throughout the boot window. In
/// every variant the boot set is exactly `{0}` — genesis-relative time makes epoch 0 the
/// only epoch alive at genesis.
async fn boot_scenario(
    mut context: deterministic::Context,
    delay_last_links: bool,
    inject_wrong_round: bool,
) {
    let namespace = if delay_last_links {
        b"pso-fp-boot-live-retry".to_vec()
    } else if inject_wrong_round {
        b"pso-fp-boot-live-inject".to_vec()
    } else {
        b"pso-fp-boot-live".to_vec()
    };
    // Genesis is day 0 and the boot set is exactly {0}. The production calendar at
    // genesis 0: the deterministic clock starts at Unix epoch 0 and the run spans seconds
    // of simulated time, so the consensus day — and with it every window verdict — is
    // stable at 0 for the whole run (no rollover/expiry interference; those legs live in
    // rollover_live.rs).
    let calendar = Calendar::production(0);
    let boot_epochs: Vec<u32> = vec![0];

    // ---- identities: N peers, ONE per host (node 0's own Evaluate actor is the front
    // door, exactly as in `node-full`) ----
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
    let schemes: Vec<_> = (0..N)
        .map(|i| {
            ed_scheme::Scheme::signer(&namespace, node_set.clone(), node_keys[i].clone()).unwrap()
        })
        .collect();

    // ---- per node: register ALL channels up front (receivers are single-use) ----
    let mut evals = Vec::with_capacity(N);
    let mut votes = Vec::with_capacity(N);
    let mut certs = Vec::with_capacity(N);
    let mut ress = Vec::with_capacity(N);
    let mut backfills = Vec::with_capacity(N);
    let mut broadcasts = Vec::with_capacity(N);
    let mut keyrings = Vec::with_capacity(N);
    for pk in &node_pks {
        let c = oracle.control(pk.clone());
        evals.push(Some(c.register(CH_EVAL, quota).await.unwrap()));
        votes.push(Some(c.register(CH_VOTE, quota).await.unwrap()));
        certs.push(Some(c.register(CH_CERT, quota).await.unwrap()));
        ress.push(Some(c.register(CH_RES, quota).await.unwrap()));
        backfills.push(Some(c.register(CH_BACKFILL, quota).await.unwrap()));
        broadcasts.push(Some(c.register(CH_BROADCAST, quota).await.unwrap()));
        keyrings.push(Some(c.register(CH_KEYRING, quota).await.unwrap()));
    }

    // ---- links: all-to-all among {0, 1, 2}; node 3's links only if not delayed. In the
    // delayed scenario {0, 1, 2} is a consensus quorum (N3f1 quorum(4) = 3) but NOT a full
    // DKG committee — exactly the §1.8 half-connected cold boot. ----
    let link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
    };
    let linked = if delay_last_links { N - 1 } else { N };
    for a in 0..linked {
        for b in 0..linked {
            if a != b {
                oracle
                    .add_link(all_peers[a].clone(), all_peers[b].clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }

    // ---- the always-on unified FS engines, from genesis and BEFORE any ceremony (§6.1:
    // Simplex tolerates a cold mesh natively — consensus liveness, not a warmup timer, is
    // the readiness signal) ----
    let mut fs_handles: Vec<FsMailbox<Suite>> = Vec::with_capacity(N);
    let mut engine_handles = Vec::with_capacity(N);
    for (idx, pk) in node_pks.iter().enumerate() {
        let state = FsState::<Suite, _>::open_with_keep_generations(
            context.child("state").with_attribute("node", idx),
            DedupConfig::new(format!("bo{idx}")),
            3, // active_generations (default; aligned with the node rings + actors below)
            Calendar::production(0),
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
                Calendar::production(0),
                MgmtRestore::Restore,
                NonZeroU64::new(1_000_000).unwrap(),
                format!("bo{idx}"),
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
        engine_handles.push(handles); // held to the end (never aborted)
    }

    // Consensus warmup: the linked quorum starts finalizing (and emitting height pings).
    context.sleep(Duration::from_secs(5)).await;

    // Deterministic membership (share index = sorted position in node_set — mirrors
    // node-full, where bin now constructs `finalize_members` directly from the resolved
    // mesh instead of receiving it back from a boot loop).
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

    // A placeholder seed view (see [`SEED_PLACEHOLDER_EPOCH`]): locally dealt, test-support
    // only, never Live/gathered — every REAL epoch reaches the actors via the driver.
    let placeholder = LocalCommittee::<Suite>::generate(&mut context, b"boot-live-placeholder", N)
        .expect("local placeholder dealing")
        .dealt_key();
    let placeholder_sharing = placeholder.sharing;
    let placeholder_att_sharing = placeholder.att_sharing;

    // ---- per node: the ONE merged Evaluate actor with an EMPTY share ring (nothing exists
    // before the boot rounds), + the lifecycle bridge that promotes epochs from directory
    // verdicts — the exact `node-full` steady-state shape. ----
    let mut mailboxes: Vec<EvalMailbox> = Vec::with_capacity(N);
    let mut node0_combine = None;
    for idx in 0..N {
        let (etx, erx) = evals[idx].take().unwrap();
        let (mailbox, combine, _erased_rx) = EvalActor::start(
            context.child("eval").with_attribute("node", idx),
            EvalConfig {
                sender: etx,
                receiver: erx,
                me: node_pks[idx].clone(),
                node: FpNode::<Suite>::new(), // empty ring: gen-0 arrives via the driver
                epoch: SEED_PLACEHOLDER_EPOCH,
                sharing: placeholder_sharing.clone(),
                att_sharing: placeholder_att_sharing.clone(),
                members: members.clone(),
                need: N,
                timeout: COMBINE_TIMEOUT,
                active_generations: 3,
                // These live-consensus gates exercise the OPRF/keyring paths, not sealing.
                seals: None,
            },
        );
        if idx == 0 {
            node0_combine = Some(combine);
        }
        // The lifecycle bridge (verdict feed): Pending → Live at window open.
        let bridge_handle = fs_handles[idx].clone();
        let bridge_mailbox = mailbox.clone();
        context
            .child("bridge")
            .with_attribute("node", idx)
            .spawn(move |_| async move {
                let Some(mut pings) = bridge_handle.subscribe().await else {
                    return;
                };
                while let Some((_h, now_secs)) = pings.recv().await {
                    let day = calendar.day_of(now_secs);
                    let Some(verdicts) = bridge_handle.epoch_statuses(day).await else {
                        break;
                    };
                    if verdicts.is_empty() {
                        continue;
                    }
                    bridge_mailbox.apply_statuses(verdicts);
                }
            });
        mailboxes.push(mailbox);
    }
    let backend = DirectGateway::new(node0_combine.expect("node 0 combine handle"));

    // ---- the keyring drivers, each OWNING its host's gen-0 boot rounds (BootParams:
    // genesis day + the generous boot agreement bound — NO channel of its own since the
    // 0+10 merge; boot and recurring rounds share the ONE keyring channel). Rollover +
    // reshare stay inert (kill switches) — these scenarios exercise exactly the boot half.
    // Each driver signals `exit_tx` if it ever returns: assertion (a) is that it never
    // does. ----
    let (exit_tx, mut exit_rx) = fmpsc::unbounded::<usize>();
    let mut injector_tx = None;
    for idx in 0..N {
        let (ktx, krx) = keyrings[idx].take().unwrap();
        if idx == 1 && inject_wrong_round {
            // The injector shares node 1's REAL, authenticated keyring sender: its frames
            // arrive exactly like a committee member's cross-round traffic would.
            injector_tx = Some(ktx.clone());
        }
        let handle = fs_handles[idx].clone();
        let mailbox = mailboxes[idx].clone();
        let params = KeyringParams {
            my_key: node_keys[idx].clone(),
            node_set: node_set.clone(),
            namespace: namespace.clone(),
            phase_timeout: PHASE_TIMEOUT,
            agreement_timeout: AGREE_TIMEOUT,
            crossover_grace: CROSSOVER_GRACE,
            reshare_interval_blocks: 0, // kill switch — boot-only scenario
            rollover_lead_days: 0,      // kill switch — boot-only scenario
            calendar,
            finalize_members: finalize_members.clone(),
            next_epoch_floor: 0, // nothing recovered — a fresh deployment
        };
        let exit = exit_tx.clone();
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
                    initial: BTreeMap::new(), // no pre-run ceremonies: the driver births every chain
                    boot: Some(BootParams {
                        agreement_timeout: BOOT_AGREE_TIMEOUT,
                    }),
                    stray: (),  // no durable transcripts to serve in this harness
                    signer: (), // successor certification is exercised by the rollover gate
                }
                .run()
                .await;
                let _ = exit.unbounded_send(idx);
            });
    }

    // ---- the wrong-round injector (isolation case): node 1 deals a WELL-FORMED gen-0
    // round for `key_round(999, 7)` — a round nobody is running — and floods the shared
    // DKG channel with its `P`/`V` frames (hand-encoded to the byte-frozen
    // `tag(u8) ‖ payload` layout behind the 8-byte round tag) for the whole boot window.
    // The ceremony CANNOT reject these (deals are unsigned and, for a fresh round, only
    // degree/consistency-checked); only the channel reader's round-tag filter keeps them
    // out of the live rounds' inboxes. ----
    if let Some(mut tx) = injector_tx.take() {
        type Faults = <Suite as fp_core::FpSuite>::Faults;
        type Var = <Suite as fp_core::FpSuite>::Variant;
        let wrong_round = fp_types::key_round(999, 7);
        let info = Info::<Var, ed25519::PublicKey>::new::<Faults>(
            &namespace,
            wrong_round,
            None,
            Mode::NonZeroCounter,
            Reveal::V1,
            node_set.clone(),
            node_set.clone(),
        )
        .expect("wrong-round info");
        let (_dealer, pub_msg, priv_msgs) = Dealer::<Var, ed25519::PrivateKey>::start::<Faults>(
            fp_core::csprng(),
            info,
            node_keys[1].clone(),
            None,
        )
        .expect("wrong-round dealer start");
        let victim = node_pks[0].clone();
        let mut pub_frame = wrong_round.to_be_bytes().to_vec();
        pub_frame.push(b'P');
        pub_frame.extend_from_slice(pub_msg.encode().as_ref());
        let mut priv_frame = None;
        for (player_pk, priv_msg) in priv_msgs {
            if player_pk == victim {
                let mut f = wrong_round.to_be_bytes().to_vec();
                f.push(b'V');
                f.extend_from_slice(priv_msg.encode().as_ref());
                priv_frame = Some(f);
            }
        }
        let priv_frame = priv_frame.expect("victim's priv msg dealt");
        context.child("injector").spawn(move |c| async move {
            // ~60 s of simulated time at 200 ms cadence — spans every boot round.
            for _ in 0..300 {
                tx.send(Recipients::All, pub_frame.clone(), false);
                tx.send(Recipients::One(victim.clone()), priv_frame.clone(), false);
                c.sleep(Duration::from_millis(200)).await;
            }
        });
    }

    if delay_last_links {
        // ---- the failure window: first attempts fail fail-safe while consensus runs ----
        //
        // (b) The FS log keeps finalizing: applied heights keep advancing on the linked
        // quorum while the gen-0 attempts fail (consensus needs 2f+1 = 3; the boot DKG
        // needs all n = 4).
        let mut pings = fs_handles[0].subscribe().await.expect("fs plane live");
        let h1 = pings
            .recv()
            .await
            .expect("the linked quorum finalizes heights");
        // Long enough for several failed boot attempts (a failed round is bounded by its
        // phase deadlines: settle + ack + log + gather ≈ 4 × PHASE_TIMEOUT).
        context.sleep(Duration::from_secs(30)).await;
        let mut h2 = h1;
        while h2 <= h1 {
            h2 = pings
                .recv()
                .await
                .expect("heights must keep advancing through the failure window");
        }
        // The failed attempts left nothing behind: no directory entry (and, per the boot
        // gate, no pinned partial agreement — that is what keeps the retry viable).
        assert_eq!(
            fs_handles[0].epoch_status(0, 0).await,
            None,
            "epoch 0 must NOT be finalized while the committee is half-connected"
        );
        // (a) No driver exited (the old fail-deadly behavior was a boot-DKG error → exit).
        assert!(
            exit_rx.try_recv().is_err(),
            "a keyring driver exited during the failure window (boot must be fail-safe)"
        );

        // ---- heal: node 3's links come up; a later height-anchored attempt must converge ----
        heal_last_node(&oracle, &all_peers, &link).await;
        tracing::info!("links healed — node 3 joins the mesh");
    }

    // ---- every boot epoch lands in EVERY node's consensus directory ----
    for &e in &boot_epochs {
        for (idx, fs) in fs_handles.iter().enumerate() {
            assert!(
                wait_for(&context, || async { fs.epoch_status(e, 0).await.is_some() }).await,
                "node {idx} never saw epoch {e}'s gen-0 Finalize in its directory"
            );
        }
    }
    // Distinct fresh keys: one random k_e per epoch (D5).
    let dir = fs_handles[0].directory().await.expect("directory");
    let mut pks = Vec::new();
    for &e in &boot_epochs {
        let rec = dir.get_generation(e, 0, 0).expect("gen-0 record");
        pks.push(rec.pk_e);
    }
    for a in 0..pks.len() {
        for b in (a + 1)..pks.len() {
            assert_ne!(
                pks[a].encode(),
                pks[b].encode(),
                "epochs must have distinct PK_e"
            );
        }
    }

    // ---- every node installed the generation: a `need = N` gather through node 0's front
    // door succeeds per epoch only if ALL FOUR share rings hold the gen-0 share and node
    // 0's actor pinned the view (node 0's own shard is contributed in-process). In the
    // retry scenario this includes node 3 — the late joiner converged without any restart. ----
    for &e in &boot_epochs {
        let f = compute_fingerprint(&context, &backend, e)
            .await
            .unwrap_or_else(|| panic!("epoch {e} must serve after its boot round (all N Live)"));
        assert!(!f.is_empty());
    }
    // All epochs Live (window already open at genesis — D5).
    for &e in &boot_epochs {
        assert_eq!(
            fs_handles[0].epoch_status(e, 0).await,
            Some(EpochStatus::Live)
        );
    }

    // (a) closing check: every driver is STILL running (boot half retired, recurring half
    // idle — the driver never exits while the FS plane lives).
    assert!(
        exit_rx.try_recv().is_err(),
        "a keyring driver exited after boot completed"
    );
    drop(exit_tx);
}

/// Bring up node `N-1`'s links to everyone (both directions) — the "links heal" step.
async fn heal_last_node(
    oracle: &Oracle<ed25519::PublicKey, deterministic::Context>,
    peers: &[ed25519::PublicKey],
    link: &Link,
) {
    let last = &peers[N - 1];
    for other in peers.iter().take(N - 1) {
        oracle
            .add_link(last.clone(), other.clone(), link.clone())
            .await
            .unwrap();
        oracle
            .add_link(other.clone(), last.clone(), link.clone())
            .await
            .unwrap();
    }
}

/// Compute the fingerprint for [`PROBE`] under `epoch` via node 0's front door, retrying
/// across boot churn (shares install node by node; a gather needs all N). `None` if it
/// never succeeds within the budget.
async fn compute_fingerprint<S, E>(
    ctx: &E,
    backend: &DirectGateway<S, E>,
    epoch: u32,
) -> Option<Vec<ark_bn254::Fr>>
where
    S: commonware_p2p::Sender<PublicKey = ed25519::PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    for _ in 0..120 {
        if let Ok(f) = backend.fingerprint_batch(epoch, vec![PROBE.to_vec()]).await {
            return Some(f);
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    None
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
