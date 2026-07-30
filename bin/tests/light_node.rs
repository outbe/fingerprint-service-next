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
//!   gRPC FingerprintService  ──direct──▶  DirectGateway/CombineHandle  ──"Q"/"S" (ch1)──▶  N committee nodes (eval_spawn)
//!                                                     ▲
//!                                                     └── the light node also does DirectoryClient.fetch("G"/"F", ch2) ──▶ directory_serve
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
use fp_core::{ed25519, fr_to_be32, EpochStatus, FpSuite, PsoFpV1, N3f1};
use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as common;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
// The generated service trait (brings `compute_single_fingerprint` into scope).
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintService as _;
use fp_grpc::ComputeService;
use fp_node::FpNode;
use fp_p2p::{directory_serve, eval_spawn, DirectGateway, DirectoryClient};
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
    const SECS: u64 = 700_000; // settlement instant whose key epoch is 1
    let epoch = epoch_of(SECS);
    assert_eq!(epoch, 1);

    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(move |mut context| async move {
        // ----- committee key (a local DKG; the light node never sees the shares) -----
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"light-dkg", n).unwrap().dealt_key();
        let need = dealt.sharing.required::<N3f1>() as usize;
        let pk_e = *dealt.sharing.public();

        // ----- p2p identities: n committee nodes + 1 directory server + 1 light node -----
        let node_pks: Vec<ed25519::PublicKey> =
            (0..n).map(|_| ed25519::PrivateKey::random(&mut context).public_key()).collect();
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
        assert!(dir.finalize_epoch(epoch, 0, &dealt.sharing, &dir_members, opens, expires).unwrap().is_yes());
        let (dir_tx, dir_rx) = oracle.control(dir_pk.clone()).register(DIR_CH, quota).await.unwrap();
        context.child("dir").spawn(move |_| directory_serve(dir_tx, dir_rx, dir));

        // ----- the committee nodes (Evaluate, ch1), each holding its own share, installed Live.
        // Each runs the merged actor over its ONE identity, exactly as `node-full` does; here
        // only its `"Q"`-answering half is exercised. -----
        let committee: Vec<(ed25519::PublicKey, u32)> =
            node_pks.iter().cloned().zip(dealt.shares.iter()).map(|(pk, s)| (pk, s.index.get())).collect();
        let mut node_mailboxes = Vec::with_capacity(n);
        for (i, pk) in node_pks.iter().enumerate() {
            let (tx, rx) = oracle.control(pk.clone()).register(EVAL_CH, quota).await.unwrap();
            let mut node = FpNode::<Suite>::new();
            node.install_epoch(epoch, 0, dealt.shares[i].clone(), EpochStatus::Live);
            let (mailbox, _combine) = eval_spawn(
                context.child("node"),
                tx,
                rx,
                pk.clone(),
                node,
                dealt.sharing.clone(),
                committee.clone(),
                need,
                Duration::from_secs(5),
                1, // active generations
            );
            node_mailboxes.push(mailbox); // held for the test's lifetime
        }

        // ----- the light node's two channels: Evaluate (to the nodes) + directory (to the server). -----
        let (light_ev_tx, light_ev_rx) = oracle.control(light_pk.clone()).register(EVAL_CH, quota).await.unwrap();
        let (light_dir_tx, light_dir_rx) = oracle.control(light_pk.clone()).register(DIR_CH, quota).await.unwrap();

        let link = Link { latency: Duration::from_millis(10), jitter: Duration::from_millis(1), success_rate: 1.0 };
        for a in &peers {
            for b in &peers {
                if a != b {
                    oracle.add_link(a.clone(), b.clone(), link.clone()).await.unwrap();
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
        let fetched_need = fetched.sharing.required::<N3f1>() as usize;
        assert_eq!(fetched_need, need);

        // Start the light node's actor over the REMOTE committee from the fetched record — no
        // local key material at all (`FpNode::new()` is the empty ring), so every one of the
        // `fetched_need` shards must arrive over the wire.
        let members: Vec<(ed25519::PublicKey, u32)> =
            fetched.members.iter().map(|m| (m.p2p_key.clone(), m.node_id)).collect();
        let (_light_mailbox, combine) = eval_spawn(
            context.child("light_eval"),
            light_ev_tx,
            light_ev_rx,
            light_pk.clone(),
            FpNode::<Suite>::new(),
            fetched.sharing.clone(),
            members,
            fetched_need,
            Duration::from_secs(5),
            1, // active generations
        );
        let backend = DirectGateway::new(epoch, fetched.pk_e, combine);
        let service = ComputeService::new(backend);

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
        let preimage =
            canonical("dbc:GB:NWBK", 826, 12, 340_000_000_000_000_000, Direction::Debit, SECS).unwrap();
        let p = Suite::h1(&preimage);
        let parts: Vec<_> = dealt.shares.iter().take(need).map(|s| Suite::node_eval(s, &p)).collect();
        let f_ref = fr_to_be32(&Suite::finalize(&Suite::combine(&dealt.sharing, &parts).unwrap()).unwrap());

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
        assert_eq!(got, &f_ref[..], "light-node F (via fetched directory) != reference OPRF");
    });
}
