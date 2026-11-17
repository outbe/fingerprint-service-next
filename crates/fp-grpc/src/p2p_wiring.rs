//! One-process wiring of the full topology: the gRPC `FingerprintService` →
//! `GatewayClient` → the committee's **merged Evaluate actors** (`EvalActor`), all over
//! commonware-p2p on one deterministic runtime. The client sends a remote `"C"` to host 0,
//! which gathers the round — contributing its own shard in-process — and answers `"R"`. The
//! service's async handler awaits that round trip; the resulting `F` matches a direct
//! in-process reference.
//!
//! This is the **only remaining coverage of the `"C"`/`"R"` wire path from a gRPC front door**,
//! so it stays a remote-`"C"` test: it must not be converted to the in-process
//! `CombineHandle`.
#![cfg(test)]

use std::num::{NonZeroU32, NonZeroUsize};
use std::time::Duration;

use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_runtime::{deterministic, Quota, Runner, Supervisor};
use pilota::FastStr;
use volo_grpc::Request;

use fp_canonical::{canonical, epoch_of, Direction};
use fp_core::{ed25519, EpochStatus, FpSuite, PsoFpV1};
use fp_node::FpNode;
use fp_p2p::{EvalActor, EvalConfig, GatewayClient};
use fp_state::management::dkg::LocalCommittee;

use crate::net::pso::transaction_fingerprinting::common::v1 as common;
use crate::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
// The generated v1 service trait (brings `compute_*` into scope) + our compute-only struct.
use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintService as _;
use crate::oprf_backend::{HandleCertificate, OprfBackend, OprfBackendError};
use crate::ComputeService;
use fp_core::fr_to_be32;

type Suite = PsoFpV1;

/// Test adapter: bridge fp-p2p's remote committee client onto the crate-local
/// [`OprfBackend`] seam — the same adaptation the binary performs at wiring time
/// (fp-p2p is a dev-dependency only; the trait is local and the impl lives here,
/// so no orphan-rule friction). Error classes map exactly as the production
/// adapter must: `UnknownEpoch` → `UnknownEpoch`, `Transport` → `Unavailable`,
/// everything else → `Failed`.
struct P2pOprf(GatewayClient);

impl OprfBackend for P2pOprf {
    async fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<ark_bn254::Fr>, OprfBackendError> {
        self.0
            .fingerprint_batch(epoch, preimages)
            .await
            .map_err(|e| match e {
                fp_p2p::OprfError::UnknownEpoch(epoch) => OprfBackendError::UnknownEpoch { epoch },
                fp_p2p::OprfError::Transport(msg) => OprfBackendError::Unavailable(msg),
                other => OprfBackendError::Failed(other.to_string()),
            })
    }

    async fn evaluate_blinded(
        &self,
        epoch: u32,
        blinded: Vec<fp_core::Point<fp_core::PsoFpV1>>,
    ) -> Result<Vec<fp_core::Point<fp_core::PsoFpV1>>, OprfBackendError> {
        self.0.evaluate(epoch, blinded).await.map_err(|e| match e {
            fp_p2p::OprfError::UnknownEpoch(epoch) => OprfBackendError::UnknownEpoch { epoch },
            fp_p2p::OprfError::Transport(msg) => OprfBackendError::Unavailable(msg),
            other => OprfBackendError::Failed(other.to_string()),
        })
    }

    /// The remote-`"C"` client is compute-only: a front door with no committee share of its
    /// own gathers OPRF rounds through a serving host but has no seal path (sealing needs the
    /// FS engine, which such a host does not run). This test adapter says so rather than
    /// pretending; the production adapter over `DirectGateway` signs for real.
    async fn sign_seal_handle(
        &self,
        _ctx: [u8; 32],
        _pool_epoch: u32,
        _seal_id: [u8; 32],
        _message: Vec<u8>,
    ) -> Result<HandleCertificate, OprfBackendError> {
        Err(OprfBackendError::Failed(
            "the remote gateway client does not sign seal handles".into(),
        ))
    }
}

#[test]
fn grpc_front_door_over_p2p_committee() {
    let n = 4usize; // 3f+1, f=1
                    // A settlement instant whose genesis-relative key epoch is 1 (genesis 0:
                    // ⌊(700000 − 0)/604800⌋ = 1).
    const SECS: u64 = 700_000;
    let epoch = epoch_of(SECS, 0);
    assert_eq!(epoch, 1);

    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(move |mut context| async move {
        // ----- committee key -----
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let pk_e = *dealt.sharing.public();

        // ----- p2p identities: n hosts (ONE identity each) + 1 client (the front door) -----
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let client_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = node_pks.clone();
        peers.push(client_pk.clone());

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
        let (client_tx, client_rx) = oracle
            .control(client_pk.clone())
            .register(0, quota)
            .await
            .unwrap();

        // The committee: one merged Evaluate actor per host, on its ONE p2p identity. Host 0
        // additionally serves the client's remote `"C"` — it is the aggregator AND a share
        // holder, so its own shard comes from the in-process path, not the wire.
        let g_members: Vec<(ed25519::PublicKey, u32)> = node_pks
            .iter()
            .cloned()
            .zip(dealt.shares.iter().map(|s| s.index.get()))
            .collect();
        for (i, pk) in node_pks.iter().enumerate() {
            let (tx, rx) = oracle.control(pk.clone()).register(0, quota).await.unwrap();
            let mut node = FpNode::<Suite>::new();
            node.install_epoch(epoch, 0, dealt.shares[i].clone(), EpochStatus::Live);
            // Pure-OPRF wiring test: the epoch is installed Live directly, so the lifecycle
            // mailbox is left idle (both handles are dropped immediately — the actor must keep
            // serving with its control channel closed). The erased-share feed is likewise
            // unused (the returned receiver is dropped with the rest, sends ignored).
            drop(EvalActor::start(
                context.child("host"),
                EvalConfig {
                    sender: tx,
                    receiver: rx,
                    me: pk.clone(),
                    node,
                    epoch,
                    sharing: dealt.sharing.clone(),
                    att_sharing: dealt.att_sharing.clone(),
                    members: g_members.clone(),
                    need,
                    timeout: Duration::from_secs(5),
                    active_generations: 1, // single-generation test committee
                    // Pure-OPRF wiring: these hosts hold no seal state and answer no `"H"`.
                    seals: None,
                },
            ));
        }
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

        // ----- the front door: client → host 0's merged actor → the committee -----
        let client = GatewayClient::start(
            context.child("client"),
            epoch,
            pk_e,
            node_pks[0].clone(),
            Duration::from_secs(10),
            client_tx,
            client_rx,
        );
        let service = ComputeService::new(P2pOprf(client));

        // A `dbc` transaction settling in epoch 1.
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

        // Reference F: canonical → P → combine the committee's shards (rho=1) → finalize.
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

        // ----- gRPC call → drives the p2p committee → F -----
        let resp = service
            .compute_single_fingerprint(Request::new(pb::ComputeSingleFingerprintRequest {
                transaction_data: Some(data),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("compute_single over p2p");
        let fp = resp.into_inner().fingerprint.expect("fingerprint present");

        let got: &[u8] = fp.fingerprint.as_ref();
        assert_eq!(got, &f_ref[..], "front-door-over-p2p F != reference OPRF");
    });
}
