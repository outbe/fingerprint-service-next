//! In-process wiring test for the **light node** (`node-light`): a storage-less node that
//! fetches the epoch directory from a directory server and aggregates over the **remote**
//! committee, exactly as the binary does — but on one deterministic runtime + a simulated p2p
//! network, so it is fast and reproducible (no OS processes).
//!
//! Topology (all over commonware-p2p, matching the binary's channels — Evaluate `1`, GetEpoch
//! directory `2`). Every host — the light node included — runs the SAME merged Evaluate actor
//! over its ONE identity:
//!
//! ```text
//!   gRPC FingerprintService  ──direct──▶  DirectGateway/CombineHandle  ──"Q"/"S" (ch1)──▶  N committee nodes (EvalActor)
//!                                                     ▲
//!                                                     └── the light node also does DirectoryClient.fetch("G"/"F", ch2) ──▶ DirectoryServer
//! ```
//!
//! The light node builds its half ENTIRELY from the fetched directory record (PK_e, the
//! committee's ed25519 p2p keys + share indices, and the finalized public `Sharing`) — it runs
//! no DKG/consensus/storage. The `F` it returns must equal a direct reference OPRF, proving the
//! new directory fields (ed25519 keys + sharing) are exactly what a light node needs.
//!
//! It is also the cheapest end-to-end proof of the **share-less** mode of the merged actor: the
//! light node's actor is built with an empty [`FpNode`], so it is not a committee member,
//! contributes no in-process shard, and needs all `t` shards to arrive over the wire.

use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_runtime::{deterministic, Quota, Runner, Spawner, Supervisor};
use pilota::FastStr;
use volo_grpc::Request;

use fp_canonical::{canonical, epoch_of, Direction};
use fp_core::{ed25519, fr_to_be32, EpochStatus, FpSuite, PsoFpV1};
use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as common;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
// The generated service trait (brings `compute_single_fingerprint` into scope).
use fp_bin::light_sync;
use fp_bin::oprf_adapter::OprfBackendAdapter;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintService as _;
use fp_grpc::ComputeService;
use fp_node::FpNode;
use fp_p2p::{
    directory_refresh_channel, DirectGateway, DirectoryClient, DirectoryServer, EvalActor,
    EvalConfig, OprfError,
};
use fp_state::management::dkg::LocalCommittee;
use fp_state::management::{canonical_window, EpochDirectory};

type Suite = PsoFpV1;

// p2p channels — same ids the binary uses.
const EVAL_CH: u64 = 1;
const DIR_CH: u64 = 2;

/// The light node fetches the directory, builds its Evaluate actor from it, and answers
/// a `compute_single_fingerprint` whose `F` matches a direct reference OPRF.
#[test]
fn light_node_fetches_directory_and_serves_fingerprint() {
    let n = 4usize; // 3f+1, f=1
    const SECS: u64 = 700_000; // settlement instant whose key epoch is 1 (genesis 0)
    let epoch = epoch_of(SECS, 0);
    assert_eq!(epoch, 1);

    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(move |mut context| async move {
        // ----- committee key (a local DKG; the light node never sees the shares) -----
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"light-dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let pk_e = *dealt.sharing.public();

        // ----- p2p identities: n committee nodes + 1 directory server + 1 light node -----
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let dir_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let light_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = node_pks.clone();
        peers.push(dir_pk.clone());
        peers.push(light_pk.clone());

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

        // ----- the directory server: finalize the epoch with the committee's REAL p2p keys +
        // share indices + the public sharing, then serve GetEpoch (ch2). -----
        let (opens, expires) = canonical_window(epoch);
        let mut dir = EpochDirectory::<Suite>::new();
        let dir_members: Vec<(u32, String, ed25519::PublicKey)> = node_pks
            .iter()
            .cloned()
            .zip(dealt.shares.iter())
            .map(|(pk, s)| (s.index.get(), format!("node-{}.fp:9000", s.index.get()), pk))
            .collect();
        assert!(dir
            .finalize_epoch(
                epoch,
                0,
                &dealt.sharing,
                &dealt.att_sharing,
                &dir_members,
                opens,
                expires
            )
            .unwrap()
            .is_yes());
        let (dir_tx, dir_rx) = oracle
            .control(dir_pk.clone())
            .register(DIR_CH, quota)
            .await
            .unwrap();
        context
            .child("dir")
            .spawn(move |_| DirectoryServer::serve_static(dir_tx, dir_rx, dir));

        // ----- the committee nodes (Evaluate, ch1), each holding its own share, installed Live.
        // Each runs the merged actor over its ONE identity, exactly as `node-full` does; here
        // only its `"Q"`-answering half is exercised. -----
        let committee: Vec<(ed25519::PublicKey, u32)> = node_pks
            .iter()
            .cloned()
            .zip(dealt.shares.iter())
            .map(|(pk, s)| (pk, s.index.get()))
            .collect();
        let mut node_mailboxes = Vec::with_capacity(n);
        for (i, pk) in node_pks.iter().enumerate() {
            let (tx, rx) = oracle
                .control(pk.clone())
                .register(EVAL_CH, quota)
                .await
                .unwrap();
            let mut node = FpNode::<Suite>::new();
            node.install_epoch(epoch, 0, dealt.shares[i].clone(), EpochStatus::Live);
            // No expiry in THIS test (added by a later one below) — the erased feed is
            // unused, its returned receiver dropped.
            let (mailbox, _combine, _erased_rx) = EvalActor::start(
                context.child("node"),
                EvalConfig {
                    sender: tx,
                    receiver: rx,
                    me: pk.clone(),
                    node,
                    epoch,
                    sharing: dealt.sharing.clone(),
                    att_sharing: dealt.att_sharing.clone(),
                    members: committee.clone(),
                    need,
                    timeout: Duration::from_secs(5),
                    active_generations: 1,
                    seals: None, // no seal state in this gate; no `"H"` is answered
                },
            );
            node_mailboxes.push(mailbox); // held for the test's lifetime
        }

        // ----- the light node's two channels: Evaluate (to the nodes) + directory (to the server). -----
        let (light_ev_tx, light_ev_rx) = oracle
            .control(light_pk.clone())
            .register(EVAL_CH, quota)
            .await
            .unwrap();
        let (light_dir_tx, light_dir_rx) = oracle
            .control(light_pk.clone())
            .register(DIR_CH, quota)
            .await
            .unwrap();

        let link = Link {
            latency: Duration::from_millis(10),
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

        // ===== the light node: fetch the directory, then build its Evaluate actor from it =====
        let client = DirectoryClient::start(
            context.child("dir_client"),
            dir_pk.clone(),
            Duration::from_secs(10),
            light_dir_tx,
            light_dir_rx,
        );
        let fetched = client
            .fetch(epoch, opens + 1)
            .await
            .expect("directory reachable")
            .expect("epoch finalized");

        // The directory carried exactly what a light node needs: PK_e, the committee's p2p keys
        // (for routing), and the public sharing (to combine).
        assert_eq!(fetched.members.len(), n);
        assert_eq!(fetched.pk_e, pk_e, "PK_e from the directory");
        let fetched_need = fetched.sharing.required() as usize;
        assert_eq!(fetched_need, need);

        // Start the light node's actor over the REMOTE committee from the fetched record — no
        // local key material at all (`FpNode::new()` is the empty ring), so every one of the
        // `fetched_need` shards must arrive over the wire.
        let members: Vec<(ed25519::PublicKey, u32)> = fetched
            .members
            .iter()
            .map(|m| (m.p2p_key.clone(), m.node_id))
            .collect();
        let (_light_mailbox, combine, _light_erased_rx) = EvalActor::start(
            context.child("light_eval"),
            EvalConfig {
                sender: light_ev_tx,
                receiver: light_ev_rx,
                me: light_pk.clone(),
                node: FpNode::<Suite>::new(),
                epoch,
                sharing: fetched.sharing.clone(),
                att_sharing: fetched.att_sharing.clone(),
                members,
                need: fetched_need,
                timeout: Duration::from_secs(5),
                active_generations: 1,
                seals: None, // no seal state in this gate; no `"H"` is answered
            },
        );
        let backend = DirectGateway::new(combine);
        let service = ComputeService::new(OprfBackendAdapter::new(backend));

        // ----- a `dbc` transaction settling in epoch 1 -----
        let data = pb::TransactionFingerprintData {
            bank_identifier: FastStr::new("dbc:GB:NWBK"),
            amount: Some(common::Money {
                currency: common::Currency::CURRENCY_GBP,
                units: 12,
                atto: 340_000_000_000_000_000,
                _unknown_fields: Default::default(),
            }),
            settlement_date: SECS,
            direction: pb::Direction::DIRECTION_DEBIT,
            _unknown_fields: Default::default(),
        };

        // Reference F: canonical → P → combine `need` real shards → finalize.
        let preimage = canonical(
            "dbc:GB:NWBK",
            826,
            12,
            340_000_000_000_000_000,
            Direction::Debit,
            SECS,
        )
        .unwrap();
        let p = Suite::h1(&preimage);
        let parts: Vec<_> = dealt
            .shares
            .iter()
            .take(need)
            .map(|s| Suite::node_eval(s, &p))
            .collect();
        let f_ref =
            fr_to_be32(&Suite::finalize(&Suite::combine(&dealt.sharing, &parts).unwrap()).unwrap());

        // ----- gRPC call → light node → directory-derived Evaluate actor → p2p committee → F -----
        let resp = service
            .compute_single_fingerprint(Request::new(pb::ComputeSingleFingerprintRequest {
                transaction_data: Some(data),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("light-node compute_single_fingerprint");
        let fp = resp.into_inner().fingerprint.expect("fingerprint present");

        let got: &[u8] = fp.fingerprint.as_ref();
        assert_eq!(
            got,
            &f_ref[..],
            "light-node F (via fetched directory) != reference OPRF"
        );
    });
}

/// The directory-sync actor end-to-end (`fp_bin::light_sync::run_directory_sync` — the exact
/// body `node-light` spawns), on the deterministic runtime + simulated p2p: the committee's
/// directory rolls epoch 4 in, and the actor (1) INSTALLS it into the light node's Evaluate
/// actor (a fingerprint for it starts computing) and (2) RETIRES epoch 0 — the clock-free
/// expiry rule, `e` retires once `e + 4` is held — so its computes flip to `UnknownEpoch`.
#[test]
fn light_directory_sync_installs_rollover_and_retires_expired() {
    let n = 4usize; // 3f+1, f=1
    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(move |mut context| async move {
        // ----- five independent committee keys: epochs 0..=3 (the boot set) + 4 (the
        // rollover target). The light node never sees the shares. -----
        let dealt: Vec<_> = (0..=4u32)
            .map(|_| {
                LocalCommittee::<Suite>::generate(&mut context, b"sync-dkg", n)
                    .unwrap()
                    .dealt_key()
            })
            .collect();
        let need = dealt[0].sharing.required() as usize;

        // ----- p2p identities: n committee nodes + 1 directory server + 1 light node -----
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let dir_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let light_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = node_pks.clone();
        peers.push(dir_pk.clone());
        peers.push(light_pk.clone());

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

        // ----- the committee nodes (Evaluate, ch1): every node holds ALL FIVE epochs' shares
        // Live — the committee is ahead of the light node, which is the point. Each runs the
        // merged actor over its ONE identity, seeded with epoch 0's view (the only one this
        // test's light node ever gathers THROUGH these hosts — epoch 4's view arrives on the
        // light node's own actor via the sync actor, not here). -----
        let committee: Vec<(ed25519::PublicKey, u32)> = node_pks
            .iter()
            .cloned()
            .zip(dealt[0].shares.iter())
            .map(|(pk, s)| (pk, s.index.get()))
            .collect();
        let mut node_mailboxes = Vec::with_capacity(n);
        for (i, pk) in node_pks.iter().enumerate() {
            let (tx, rx) = oracle
                .control(pk.clone())
                .register(EVAL_CH, quota)
                .await
                .unwrap();
            let mut node = FpNode::<Suite>::new();
            for (e, d) in dealt.iter().enumerate() {
                node.install_epoch(e as u32, 0, d.shares[i].clone(), EpochStatus::Live);
            }
            let (mailbox, _combine, _erased_rx) = EvalActor::start(
                context.child("node"),
                EvalConfig {
                    sender: tx,
                    receiver: rx,
                    me: pk.clone(),
                    node,
                    epoch: 0,
                    sharing: dealt[0].sharing.clone(),
                    att_sharing: dealt[0].att_sharing.clone(),
                    members: committee.clone(),
                    need,
                    timeout: Duration::from_secs(5),
                    active_generations: 1,
                    seals: None, // no seal state in this gate; no `"H"` is answered
                },
            );
            node_mailboxes.push(mailbox); // held for the test's lifetime
        }

        // ----- the directory server: epochs 0..=3 finalized initially, served through the
        // REFRESHING server; the test holds the refresher and rolls epoch 4 in later. -----
        let members_of = |e: usize| -> Vec<(u32, String, ed25519::PublicKey)> {
            node_pks
                .iter()
                .cloned()
                .zip(dealt[e].shares.iter())
                .map(|(pk, s)| (s.index.get(), format!("node-{}", s.index.get()), pk))
                .collect()
        };
        let mut dir = EpochDirectory::<Suite>::new();
        for (e, d) in dealt.iter().enumerate().take(4) {
            let (opens, expires) = canonical_window(e as u32);
            let _ = dir
                .finalize_epoch(
                    e as u32,
                    0,
                    &d.sharing,
                    &d.att_sharing,
                    &members_of(e),
                    opens,
                    expires,
                )
                .unwrap();
        }
        // The rolled-forward picture: the same directory plus epoch 4.
        let mut dir_rolled = dir.clone();
        let (o4, x4) = canonical_window(4);
        let _ = dir_rolled
            .finalize_epoch(
                4,
                0,
                &dealt[4].sharing,
                &dealt[4].att_sharing,
                &members_of(4),
                o4,
                x4,
            )
            .unwrap();

        let (srv_tx, srv_rx) = oracle
            .control(dir_pk.clone())
            .register(DIR_CH, quota)
            .await
            .unwrap();
        let (mut refresh_tx, refresh_rx) = directory_refresh_channel();
        DirectoryServer::start(context.child("dir"), srv_tx, srv_rx, dir, refresh_rx);

        // ----- the light node's channels + links -----
        let (light_ev_tx, light_ev_rx) = oracle
            .control(light_pk.clone())
            .register(EVAL_CH, quota)
            .await
            .unwrap();
        let (light_dir_tx, light_dir_rx) = oracle
            .control(light_pk.clone())
            .register(DIR_CH, quota)
            .await
            .unwrap();
        let link = Link {
            latency: Duration::from_millis(10),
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

        // ----- the light node's own Evaluate actor, exactly as boot leaves it: epoch 3 seeds
        // it, the other boot epochs ride `install_view`, held = {0..=3 → gen 0}. `FpNode::new()`
        // (empty ring): the light node is not a committee member for any epoch. -----
        let gw_members = |e: usize| -> Vec<(ed25519::PublicKey, u32)> {
            node_pks
                .iter()
                .cloned()
                .zip(dealt[e].shares.iter().map(|s| s.index.get()))
                .collect()
        };
        let (mailbox, combine, _light_erased_rx) = EvalActor::start(
            context.child("light_eval"),
            EvalConfig {
                sender: light_ev_tx,
                receiver: light_ev_rx,
                me: light_pk.clone(),
                node: FpNode::<Suite>::new(),
                epoch: 3,
                sharing: dealt[3].sharing.clone(),
                att_sharing: dealt[3].att_sharing.clone(),
                members: gw_members(3),
                need,
                timeout: Duration::from_secs(5),
                active_generations: 3,
                seals: None, // no seal state in this gate; no `"H"` is answered
            },
        );
        for (e, d) in dealt.iter().enumerate().take(3) {
            mailbox.install_view(e as u32, 0, d.sharing.clone(), d.att_sharing.clone());
        }
        let backend = DirectGateway::new(combine);
        let held: std::collections::BTreeMap<u32, u32> = (0..=3u32).map(|e| (e, 0)).collect();

        // ----- the ACTOR under test — the same body `node-light` spawns -----
        let client = DirectoryClient::start(
            context.child("dir_client"),
            dir_pk.clone(),
            Duration::from_secs(5),
            light_dir_tx,
            light_dir_rx,
        );
        context.child("dir_sync").spawn({
            let (client, mailbox) = (client.clone(), mailbox.clone());
            move |c| {
                light_sync::run_directory_sync(c, client, mailbox, held, Duration::from_millis(500))
            }
        });

        // Baseline: the boot set serves; epoch 4 is unknown to the light node's actor.
        let probe = || vec![b"PSO-FP-v1 light sync probe".to_vec()];
        for e in [0u32, 3] {
            assert!(
                probe_until(&context, &backend, e, |r| r.is_ok()).await,
                "epoch {e} must serve from the boot install"
            );
        }
        assert!(
            matches!(
                backend.fingerprint_batch(4, probe()).await,
                Err(OprfError::UnknownEpoch(4))
            ),
            "epoch 4 must be unknown before the directory rolls it in"
        );

        // ----- roll the directory forward: the server now answers for epoch 4 -----
        assert!(refresh_tx.refresh(dir_rolled), "refresh accepted");

        // The actor INSTALLS the new epoch (its computes start succeeding)…
        assert!(
            probe_until(&context, &backend, 4, |r| r.is_ok()).await,
            "the sync actor never installed rolled-in epoch 4"
        );
        // …and RETIRES epoch 0 (4 = 0 + 4 held ⇒ provably past its window): UnknownEpoch.
        assert!(
            probe_until(&context, &backend, 0, |r| matches!(
                r,
                Err(OprfError::UnknownEpoch(0))
            ))
            .await,
            "the sync actor never retired expired epoch 0"
        );
        // The rest of the window is untouched.
        assert!(
            probe_until(&context, &backend, 3, |r| r.is_ok()).await,
            "epoch 3 must keep serving across the sync"
        );
    });
}

/// Poll `fingerprint_batch(epoch, probe)` until `accept` matches its (value-erased) result
/// or the budget runs out — the sync actor works on its own cadence, so assertions poll.
/// The Ok payload is dropped (`map(|_| ())`): these assertions are about WHETHER an epoch
/// serves, never about the fingerprint value.
async fn probe_until<S, E, F>(ctx: &E, backend: &DirectGateway<S, E>, epoch: u32, accept: F) -> bool
where
    S: commonware_p2p::Sender<PublicKey = ed25519::PublicKey>,
    E: Spawner + commonware_runtime::Clock + Send + Sync + 'static,
    F: Fn(&Result<(), OprfError>) -> bool,
{
    for _ in 0..60 {
        let r = backend
            .fingerprint_batch(epoch, vec![b"PSO-FP-v1 light sync probe".to_vec()])
            .await
            .map(|_| ());
        if accept(&r) {
            return true;
        }
        ctx.sleep(Duration::from_millis(500)).await;
    }
    false
}
