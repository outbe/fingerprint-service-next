//! Live N-node **proactive-reshare** test (Stage 5, the finale), on the deterministic runtime
//! + simulated p2p — the reliable acceptance bar (the co-located e2e is thermally saturated).
//!
//! It stands up a faithful slice of `node-full` for every node — the always-on unified FS
//! engine, a real generation-0 distributed DKG, the merged Evaluate actor ([`EvalActor`]) with
//! its control mailbox, and the [`KeyringDriver`] (whose ROLLOVER half stays inert here —
//! `rollover_lead_days: 0`, the kill switch — so this scenario exercises exactly the reshare
//! path). Exactly as in production there is **one p2p identity per host**: node 0 is both a
//! share-holding committee member AND the host whose front door computes the fingerprints.
//! Then it:
//!
//!   1. reaches gen-0 Live and computes a reference fingerprint `F0`;
//!   2. starts the reshare drivers and drives the cluster past the `R`-block boundary;
//!   3. asserts the directory advances to **generation 1** with the **same `PK_e`** as gen 0,
//!      that **every** node installs the gen-1 share (a `need = N` gather succeeds only if all
//!      N nodes answer with a gen-1 shard), and that the SAME input yields `F1 == F0` — `F` is
//!      generation-invariant, the whole point of a reshare;
//!   4. drives `keep + 1` reshares and asserts only the **last `keep`** generations are retained,
//!      and that `F` is still `F0` (invariant across many share refreshes).
//!
//! The `need = N` gather folds TWO assertions into the fingerprint compute. First, "every node
//! installed": a successful gather means all N share rings hold the pinned (latest) generation.
//! Second — and this is the strongest assertion in the repo for the one-identity merge — **the
//! in-process self-shard counted**: the gatherer IS node 0, a p2p frame addressed to oneself is
//! silently discarded, so at `need = N` only 3 of the 4 shards can possibly arrive over the
//! wire. Every `F` below is therefore also a proof that node 0 produced and admitted its own
//! shard in-process, across every reshare generation.
//!
//! The scenario is parameterized by `keep = active_generations`, the **single** retention window
//! threaded through all THREE consumers exactly as `node-full` does: the node share-ring
//! (`FpNode::with_generations_retained`), the FS directory (`FsState::open_with_keep_generations`),
//! and the Evaluate actor's pinned-view window (`EvalActor::start`'s `active_generations`). Run at the
//! default `keep = 3` AND at a non-default `keep = 2` — proving the crossover holds and the
//! directory retains exactly `keep` generations when `N ≠ 3`, end-to-end.

use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
mod common;

use commonware_cryptography::ed25519;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_runtime::{deterministic, Clock, Quota, Runner, Spawner, Supervisor};
use commonware_utils::ordered::Set;

use fp_canonical::Calendar;
use fp_consensus::keyring::{KeyringDriver, KeyringParams};
use fp_consensus::{FsEngine, FsEngineConfig};
use fp_core::{EpochStatus, PsoFpV1};
use fp_node::FpNode;
use fp_p2p::{Ceremony, DirectGateway, DkgShare, EvalActor, EvalConfig};
use fp_state::dedup::DedupConfig;
use fp_state::fs::{FsCommand, FsState, MgmtRestore};
use fp_state::management::canonical_window;
use fp_state::management::LocalAgreement;

type Suite = PsoFpV1;

const N: usize = 4; // committee size; N3f1 quorum(4) = 3
const EPOCH: u32 = 0;
/// Reshare cadence in blocks. Small enough to reach several generations quickly, but spaced
/// enough that each generation is observable before the retention window prunes it.
const R: u64 = 20;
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
const CH_RESHARE: u64 = 7;

const PROBE: &[u8] = b"PSO-FP-v1 reshare invariance probe";

/// The canonical acceptance bar: proactive reshare preserves `k_e`/`PK_e` and the fingerprint,
/// with all three retention windows at the DEFAULT `active_generations = 3`.
#[test]
fn live_reshare_preserves_key_and_fingerprint() {
    run_reshare_scenario(b"pso-fp-reshare-live".to_vec(), 3);
}

/// The same scenario at a NON-DEFAULT `active_generations = 2`: the single `N` threaded through
/// the node ring, the FS directory, and the gateway. Proves the crossover still holds with the
/// tighter buffer AND that the directory retains **exactly** `N = 2` generations when `N ≠ 3` —
/// the end-to-end "three aligned retention windows" proof for a non-default `N`.
#[test]
fn live_reshare_retains_non_default_n() {
    run_reshare_scenario(b"pso-fp-reshare-live-n2".to_vec(), 2);
}

/// Drive the full reshare scenario with the retention window `keep = active_generations`.
fn run_reshare_scenario(namespace: Vec<u8>, keep: u32) {
    let _ = tracing_subscriber::fmt()
        .with_env_filter("commonware_consensus=warn,fp_consensus=debug,warn")
        .with_test_writer()
        .try_init();
    let executor = deterministic::Runner::timed(Duration::from_secs(1200));
    executor.start(move |context| reshare_scenario(context, namespace, keep));
}

async fn reshare_scenario(mut context: deterministic::Context, namespace: Vec<u8>, keep: u32) {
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
    // The Simplex certificate scheme MUST be over the SAME identities as the p2p peers
    // (`node_keys`), so votes route correctly — build each node's scheme from its real key +
    // the node set (as node-full does), NOT from a fresh fixture (whose keys wouldn't match
    // the network peers, silently stalling consensus).
    let schemes: Vec<_> = (0..N)
        .map(|i| {
            ed_scheme::Scheme::signer(&namespace, node_set.clone(), node_keys[i].clone()).unwrap()
        })
        .collect();

    // ---- per node: register ALL channels up front (receivers are single-use, not `Clone`,
    // so each is held in an `Option` and moved out when its consumer takes it). The FS
    // engines are built AFTER the gen-0 DKG so their consensus traffic can't race the DKG's
    // deadline-bounded phases (the gen-0 birth precedes the always-on plane). ----
    let mut evals = Vec::with_capacity(N);
    let mut votes = Vec::with_capacity(N);
    let mut certs = Vec::with_capacity(N);
    let mut ress = Vec::with_capacity(N);
    let mut backfills = Vec::with_capacity(N);
    let mut broadcasts = Vec::with_capacity(N);
    let mut dkgs = Vec::with_capacity(N);
    let mut reshares = Vec::with_capacity(N);
    for pk in &node_pks {
        let c = oracle.control(pk.clone());
        evals.push(Some(c.register(CH_EVAL, quota).await.unwrap()));
        votes.push(Some(c.register(CH_VOTE, quota).await.unwrap()));
        certs.push(Some(c.register(CH_CERT, quota).await.unwrap()));
        ress.push(Some(c.register(CH_RES, quota).await.unwrap()));
        backfills.push(Some(c.register(CH_BACKFILL, quota).await.unwrap()));
        broadcasts.push(Some(c.register(CH_BROADCAST, quota).await.unwrap()));
        dkgs.push(Some(c.register(CH_DKG, quota).await.unwrap()));
        reshares.push(Some(c.register(CH_RESHARE, quota).await.unwrap()));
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

    // ---- generation-0 distributed DKG (LocalAgreement; reliable honest net; no engines yet) ----
    let dkg_ns = namespace.clone();
    let mut dkg_handles = Vec::with_capacity(N);
    for (idx, key) in node_keys.iter().enumerate() {
        let (dtx, drx) = dkgs[idx].take().unwrap();
        let (k, dset, pset, nsc) = (
            key.clone(),
            node_set.clone(),
            node_set.clone(),
            dkg_ns.clone(),
        );
        dkg_handles.push(
            context
                .child("dkg")
                .with_attribute("node", idx)
                .spawn(move |c| {
                    Ceremony {
                        sender: dtx,
                        receiver: drx,
                        context: c,
                        my_key: k,
                        dealer_set: dset,
                        player_set: pset,
                        prior_share: None,
                        prior_att_share: None,
                        round: 0,
                        namespace: nsc,
                        previous: None,
                        previous_att: None,
                        phase_timeout: PHASE_TIMEOUT,
                        agreement: LocalAgreement,
                        store: common::MemShareStore::default(),
                        keep: 2,
                        min_acks: 0,
                    }
                    .run()
                }),
        );
    }
    let mut shares: Vec<DkgShare> = Vec::with_capacity(N);
    for h in dkg_handles {
        shares.push(
            h.await
                .expect("gen-0 DKG task joined")
                .expect("gen-0 DKG ok"),
        );
    }

    // ---- now start the always-on unified FS engines (one per node) ----
    let mut fs_handles = Vec::with_capacity(N);
    let mut engine_handles = Vec::with_capacity(N);
    for (idx, pk) in node_pks.iter().enumerate() {
        // Directory retention window = `keep` (the FS-directory third of the aligned windows).
        let state = FsState::<Suite, _>::open_with_keep_generations(
            context.child("state").with_attribute("node", idx),
            DedupConfig::new(format!("rs{idx}")),
            keep as usize,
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
                format!("rs{idx}"),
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

    // Consensus mesh warmup (peer discovery for the buffered broadcast + resolver) so the
    // engines actually finalize blocks (and thus emit the applied-height pings the reshare
    // driver triggers on).
    context.sleep(Duration::from_secs(5)).await;
    let pk_e = *shares[0].sharing.public();
    for s in &shares {
        assert_eq!(*s.sharing.public(), pk_e, "gen-0 nodes disagree on PK_e");
    }
    let gen0_sharing = shares[0].sharing.clone();
    let gen0_att_sharing = shares[0].att_sharing.clone();

    // Deterministic membership (share index = sorted position in node_set — mirrors node-full).
    let (opens_day, expires_day) = canonical_window(EPOCH);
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

    // ---- per node: the ONE merged Evaluate actor (share installed Live) + its mailbox.
    // Node 0's `CombineHandle` is kept: it is the front door that computes every `F` below,
    // and it belongs to a host that is ALSO a share-holding committee member. ----
    let mut mailboxes = Vec::with_capacity(N);
    let mut node0_combine = None;
    for (idx, share) in shares.iter().enumerate() {
        let (etx, erx) = evals[idx].take().unwrap();
        // Node share-ring retention window = `keep` (the node-ring third of the aligned windows).
        let mut node = FpNode::<Suite>::with_generations_retained(keep as usize);
        node.install_epoch(EPOCH, 0, share.share.clone(), EpochStatus::Live);
        node.install_att_share(EPOCH, 0, share.att_share.clone());
        // Actor pinned-generation window = `keep` (the third of the aligned windows). The
        // erased-share feed is unused here (no expiry) — its receiver is dropped, sends ignored.
        let (mailbox, combine, _erased_rx) = EvalActor::start(
            context.child("eval").with_attribute("node", idx),
            EvalConfig {
                sender: etx,
                receiver: erx,
                me: node_pks[idx].clone(),
                node,
                epoch: EPOCH,
                sharing: gen0_sharing.clone(),
                att_sharing: gen0_att_sharing.clone(),
                members: members.clone(),
                need: N,
                timeout: COMBINE_TIMEOUT,
                active_generations: keep as usize,
                // These live-consensus gates exercise the OPRF/keyring paths, not sealing.
                seals: None,
            },
        );
        mailboxes.push(mailbox);
        if idx == 0 {
            node0_combine = Some(combine);
        }
    }
    let backend = DirectGateway::new(node0_combine.expect("node 0 combine handle"));

    // Record the gen-0 directory THROUGH consensus (node 0 submits; every node applies it).
    fs_handles[0].submit(FsCommand::Finalize {
        epoch: EPOCH,
        generation: 0,
        opens_day,
        expires_day,
        sharing: gen0_sharing.clone(),
        att_sharing: gen0_att_sharing.clone(),
        members: finalize_members.clone(),
    });

    // ---- F0: reference fingerprint over the gen-0 committee (drivers not started yet).
    // `need = N` with node 0 as the gatherer ⇒ 3 shards over the wire + node 0's own,
    // in-process. ----
    context.sleep(Duration::from_secs(1)).await;
    let f0 = compute_fingerprint(&context, &backend)
        .await
        .expect("F0 must compute over the gen-0 committee (all N Live)");

    // ---- start the keyring drivers: each drives its OWN host's mailbox (one identity per
    // host ⇒ one control surface, for both the ring install and the pin roll). Rollover is
    // configured at the production default lead (2 days) but stays INERT: with the anchor at
    // `(genesis 0, 1 s blocks)`, epoch 1's trigger day would be height ~432000 — far beyond
    // this run — so the scenario exercises exactly the reshare path. ----
    for (idx, share) in shares.into_iter().enumerate() {
        let (rtx, rrx) = reshares[idx].take().unwrap();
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
            rollover_lead_days: 0, // kill switch — this scenario is reshare-only
            calendar: Calendar::production(0),
            finalize_members: finalize_members.clone(),
            next_epoch_floor: 0, // nothing recovered — a fresh scenario
        };
        let initial = std::collections::BTreeMap::from([(EPOCH, common::to_round_output(share))]);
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
                    keyring_sender: rtx,
                    keyring_receiver: rrx,
                    sink: common::EvalSink(mailbox),
                    dkg,
                    params,
                    initial,
                    // The gen-0 ceremonies above ran externally (LocalAgreement, before the
                    // engines) — this scenario exercises exactly the reshare path.
                    boot: None,
                    stray: (),  // no durable transcripts to serve in this harness
                    signer: (), // successor certification is exercised by the rollover gate
                }
                .run()
                .await
            });
    }

    // ---- generation 1: the directory advances to gen-1 with the SAME PK_e ----
    assert!(
        wait_for_generation(&context, &fs_handles[0], 1).await,
        "directory never advanced to generation 1"
    );
    let dir = fs_handles[0].directory().await.expect("directory");
    let g1 = dir
        .get_generation(EPOCH, 1, opens_day)
        .expect("gen-1 record present");
    assert_eq!(
        g1.pk_e, pk_e,
        "reshare CHANGED PK_e — k_e was not preserved across the bump"
    );

    // ---- F1 == F0: F is generation-invariant. The need=N gather (pinned to the latest
    // generation) takes a shard from EVERY node, so a successful compute also proves every
    // node installed the reshared share AND that node 0's own in-process shard counted — and
    // computing DURING the reshare churn (the drivers keep resharing) shows no OPRF outage
    // across the crossover. ----
    let f1 = compute_fingerprint(&context, &backend)
        .await
        .expect("F1 must compute after the reshare (all N nodes serve the new generation)");
    assert_eq!(
        f1, f0,
        "fingerprint changed across a reshare — F is not generation-invariant"
    );

    // ---- retention: after > keep generations, only the last keep are retained ----
    assert!(
        wait_for_generation(&context, &fs_handles[0], keep + 1).await,
        "directory never advanced past N generations"
    );
    let dir = fs_handles[0].directory().await.expect("directory"); // one consistent snapshot
    let latest = dir.latest_generation(EPOCH).expect("a latest generation");
    let gens = dir.list_generations(EPOCH);
    assert_eq!(
        gens.len() as u32,
        keep,
        "retained {} generations, expected exactly N = {keep}",
        gens.len()
    );
    let expected: Vec<u32> = ((latest + 1 - keep)..=latest).collect();
    assert_eq!(
        gens, expected,
        "retention window is not the last N generations (latest = {latest})"
    );
    // Every retained generation carries the SAME PK_e (all are shares of the one k_e).
    for g in &gens {
        let rec = dir
            .get_generation(EPOCH, *g, opens_day)
            .expect("retained gen record");
        assert_eq!(rec.pk_e, pk_e, "generation {g} has a different PK_e");
    }
    // Still the same fingerprint after many share refreshes — the need=N gather across the
    // crossover also proves every node ring (window = `keep`) still holds the pinned generation.
    let f_late = compute_fingerprint(&context, &backend)
        .await
        .expect("F must still compute after N+1 reshares");
    assert_eq!(f_late, f0, "fingerprint drifted across many reshares");
}

/// Compute the fingerprint for [`PROBE`] via node 0's front door, retrying across the reshare
/// crossover (a host may briefly pin a generation not yet held by all N nodes → gather times
/// out; a client retries). `None` if it never succeeds within the budget.
async fn compute_fingerprint<S, E>(
    ctx: &E,
    backend: &DirectGateway<S, E>,
) -> Option<Vec<ark_bn254::Fr>>
where
    S: commonware_p2p::Sender<PublicKey = ed25519::PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    for _ in 0..60 {
        if let Ok(f) = backend.fingerprint_batch(EPOCH, vec![PROBE.to_vec()]).await {
            return Some(f);
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    None
}

/// Poll the directory until its latest finalized generation reaches `target` (or the budget runs
/// out). Sleeps between polls so the deterministic runtime advances virtual time (letting the
/// engines produce blocks and the drivers run their reshare rounds).
async fn wait_for_generation<E>(
    ctx: &E,
    handle: &fp_consensus::FsMailbox<Suite>,
    target: u32,
) -> bool
where
    E: Clock,
{
    for _ in 0..400 {
        if let Some(dir) = handle.directory().await {
            if dir.latest_generation(EPOCH).is_some_and(|g| g >= target) {
                return true;
            }
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    false
}
