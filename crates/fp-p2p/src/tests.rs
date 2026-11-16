//! Distributed `Evaluate`/`Combine` over the simulated network, on the merged topology:
//! **ONE p2p identity per host**, each running the single Evaluate actor that answers `"Q"`,
//! routes `"S"`, serves a remote `"C"` and gathers its own rounds — contributing its own shard
//! **in-process**, because a self-addressed p2p send is silently discarded. Covers the happy
//! path (F matches a direct reference), Byzantine robustness (a host returning bad shards is
//! dropped by the gatherer's per-shard verify, not poisoning the round), and liveness (a
//! sub-quorum of answerers makes the round report failure rather than wedging).
#![cfg(test)]

use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    Dealer, DealerPrivMsg, DealerPubMsg, Info, Player, Reveal, SignedDealerLog,
};
use commonware_cryptography::bls12381::primitives::sharing::Mode;
use commonware_cryptography::ed25519;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{deterministic, Clock, Quota, Runner, Spawner, Supervisor};
use num_traits::ToPrimitive;

use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_utils::ordered::Set;
use commonware_utils::{N3f1, Participant};
use futures::FutureExt as _;

use fp_core::{csprng, EpochStatus, FpSuite, Point, PsoFpV1, Scalar, Share};
use fp_state::management::dkg::{DealtKey, LocalCommittee};
use fp_state::management::{canonical_window, EpochDirectory};

use crate::dkg::{digest32, log_unfinalizable, Unfinalizable};
use crate::frame::Frame;
use crate::{
    directory_refresh_channel, Ceremony, DirectGateway, DirectoryClient, DirectoryServer, DkgError,
    DkgOutput, DkgShare, GatewayClient, ShareStore,
};
use fp_state::management::{DkgAgreement, LocalAgreement, QualifiedLogs};

type Suite = PsoFpV1;
type Var = <Suite as FpSuite>::Variant;
type Client = GatewayClient;

/// `(endpoint PK, share index)` membership built from the dealt key.
fn members(
    node_pks: &[ed25519::PublicKey],
    dealt: &DealtKey<Suite>,
) -> Vec<(ed25519::PublicKey, u32)> {
    node_pks
        .iter()
        .cloned()
        .zip(dealt.shares.iter().map(|s| s.index.get()))
        .collect()
}

/// A Byzantine node: echoes the blinded points back as "shards" — structurally
/// valid G1 points that fail per-shard verification against its `Y_{e,i}`.
async fn byzantine_serve<S, R>(mut sender: S, mut receiver: R)
where
    S: Sender<PublicKey = ed25519::PublicKey>,
    R: Receiver<PublicKey = ed25519::PublicKey>,
{
    while let Ok((from, buf)) = receiver.recv().await {
        let Ok(Frame::Evaluate { rid, points, .. }) = Frame::decode(buf.as_ref()) else {
            continue;
        };
        // Echo the blinded points back as "shards": valid G1 points (they decode fine on the
        // gateway) that fail the per-shard verify. Shards are raw bytes now, so echo directly.
        sender.send(
            Recipients::One(from),
            Frame::Shards {
                rid,
                node_id: 999,
                generation: 0,
                shards: points,
            }
            .encode(),
            false,
        );
    }
}

/// The simulated network's sender type, as seen by a merged actor's `CombineHandle`.
type SimSender = commonware_p2p::simulated::Sender<ed25519::PublicKey, deterministic::Context>;
type SimOracle = commonware_p2p::simulated::Oracle<ed25519::PublicKey, deterministic::Context>;
type Handle = crate::CombineHandle<SimSender, deterministic::Context>;

/// Start the simulated network over `peers` (links are added separately, after every peer
/// has registered its channel).
async fn sim_network(
    context: &mut deterministic::Context,
    peers: &[ed25519::PublicKey],
) -> SimOracle {
    let (network, oracle) = Network::new_with_peers(
        context.child("net"),
        NetConfig {
            max_size: 1 << 20,
            disconnect_on_block: true,
            tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
            max_peers_per_set: commonware_utils::NZUsize!(64),
        },
        peers.to_vec(),
    )
    .await;
    network.start();
    oracle
}

/// Fully connect every pair of `peers`.
async fn link_all(oracle: &SimOracle, peers: &[ed25519::PublicKey]) {
    let link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
    };
    for a in peers {
        for b in peers {
            if a != b {
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }
}

/// A stand-in for a host's finalized seal state: the records this host would answer a `"H"`
/// from, keyed by cursor. The production implementation reads the FS store through the same
/// mailbox `GetSealedBatch` uses; what a test needs is only "does this node's state establish
/// this batch, and with what contents".
#[derive(Default, Clone)]
struct MemSeals {
    seals: std::collections::BTreeMap<[u8; 32], fp_state::dedup::SealRecord>,
    /// The epoch directory entries this host's state establishes, as their digests.
    entries: std::collections::BTreeMap<u32, [u8; 32]>,
}

impl MemSeals {
    /// A host holding one sealed record for `ctx`, with the pinned attester/attempt pair.
    fn one(
        ctx: [u8; 32],
        record: fp_state::dedup::SealRecord,
    ) -> std::sync::Arc<dyn crate::SealLookup> {
        std::sync::Arc::new(Self {
            seals: std::collections::BTreeMap::from([(ctx, record)]),
            ..Default::default()
        })
    }

    /// A host whose directory holds these `(epoch, digest)` entries.
    fn entries(entries: &[(u32, [u8; 32])]) -> std::sync::Arc<dyn crate::SealLookup> {
        std::sync::Arc::new(Self {
            entries: entries.iter().copied().collect(),
            ..Default::default()
        })
    }
}

impl crate::SealLookup for MemSeals {
    fn attempt_of(
        &self,
        ctx: fp_state::dedup::LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
    ) -> futures::future::BoxFuture<'_, Option<fp_state::dedup::SealRecord>> {
        let found = self
            .seals
            .get(ctx.as_bytes())
            .copied()
            .filter(|r| r.fs_epoch == pool_epoch && r.seal_id == seal_id);
        Box::pin(async move { found })
    }

    fn entry_digest(&self, epoch: u32) -> futures::future::BoxFuture<'_, Option<[u8; 32]>> {
        let found = self.entries.get(&epoch).copied();
        Box::pin(async move { found })
    }
}

/// The seal record every `"H"` test host holds for the cursor under test.
fn test_seal_record() -> fp_state::dedup::SealRecord {
    fp_state::dedup::SealRecord {
        f_fold: [0x1F; 32],
        count: 7,
        applied_height: 11,
        fs_epoch: 1,
        attester: [0xA7; 20],
        seal_id: [0x11; 32],
        certificate: None,
        state: fp_state::dedup::SealState::Proposed,
    }
}

/// Register `me`'s ONE Evaluate channel and start its merged actor on it. `node` carries the
/// host's share ring — `FpNode::new()` for a share-less (light) host, which then answers no
/// `"Q"` at all but still gathers normally. `epoch` seeds the actor's generation-0 view (the
/// erased-share feed is unused here — receiver dropped, sends ignored).
#[allow(clippy::too_many_arguments)]
async fn start_merged(
    context: &mut deterministic::Context,
    oracle: &SimOracle,
    me: ed25519::PublicKey,
    node: fp_node::FpNode<Suite>,
    epoch: u32,
    dealt: &DealtKey<Suite>,
    members: Vec<(ed25519::PublicKey, u32)>,
    need: usize,
    timeout: Duration,
) -> (crate::EvalMailbox, Handle) {
    // No seal state: the host answers `"Q"` normally and no `"H"` at all, which is what
    // every test but the seal-handle ones is about.
    start_merged_with_seals(
        context, oracle, me, node, epoch, dealt, members, need, timeout, None,
    )
    .await
}

/// [`start_merged`] for a host that also holds finalized seal state — the source its `"H"`
/// answers are rebuilt from.
#[allow(clippy::too_many_arguments)]
async fn start_merged_with_seals(
    context: &mut deterministic::Context,
    oracle: &SimOracle,
    me: ed25519::PublicKey,
    node: fp_node::FpNode<Suite>,
    epoch: u32,
    dealt: &DealtKey<Suite>,
    members: Vec<(ed25519::PublicKey, u32)>,
    need: usize,
    timeout: Duration,
    seals: Option<std::sync::Arc<dyn crate::SealLookup>>,
) -> (crate::EvalMailbox, Handle) {
    let quota = Quota::per_second(NonZeroU32::MAX);
    let (tx, rx) = oracle.control(me.clone()).register(0, quota).await.unwrap();
    let (mailbox, handle, _erased_rx) = crate::EvalActor::start(
        context.child("host"),
        crate::EvalConfig {
            sender: tx,
            receiver: rx,
            me,
            node,
            epoch,
            sharing: dealt.sharing.clone(),
            att_sharing: dealt.att_sharing.clone(),
            members,
            need,
            timeout,
            active_generations: 3,
            seals,
        },
    );
    (mailbox, handle)
}

/// A share ring holding exactly one `(epoch, generation)` pair of shares — member `i`'s
/// OPRF and attestation shares of `dealt` — installed `Live`.
fn share_ring(
    epoch: u32,
    generation: u32,
    dealt: &DealtKey<Suite>,
    i: usize,
) -> fp_node::FpNode<Suite> {
    let mut node = fp_node::FpNode::<Suite>::new();
    node.install_epoch(
        epoch,
        generation,
        dealt.shares[i].clone(),
        EpochStatus::Live,
    );
    node.install_att_share(epoch, generation, dealt.att_shares[i].clone());
    node
}

/// Build the network + the merged committee (`n` hosts, ONE p2p identity each) + a client, and
/// run `body` with the front-door [`GatewayClient`], the dealt key, and `need`.
///
/// Host 0 is the host the client talks to: it serves the remote `"C"`, gathers the round —
/// contributing its OWN shard in-process, since a self-addressed `"Q"` is silently discarded —
/// and replies `"R"`/`"E"`. `byzantine` indexes a host that returns bad shards instead of
/// running the merged actor; it must not be host 0, which is the **aggregator** (a lying
/// aggregator is a different property, caught by the client's `PK_e` check rather than by the
/// per-shard verify under test here). `live` is how many hosts run at all — the rest stay
/// silent — and must include host 0. `gw_timeout` bounds host 0's gather round.
fn harness<F, Fut>(n: usize, byzantine: Option<usize>, live: usize, gw_timeout: Duration, body: F)
where
    F: FnOnce(Client, DealtKey<Suite>, usize) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send,
{
    assert!(live >= 1, "host 0 serves the client's \"C\" round");
    assert_ne!(
        byzantine,
        Some(0),
        "host 0 is the aggregator, not a committee liar"
    );
    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(move |mut context| async move {
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let pk_e = *dealt.sharing.public();

        // No gateway identity: the aggregator IS host 0. One key, one address per host.
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let client_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = node_pks.clone();
        peers.push(client_pk.clone());

        let oracle = sim_network(&mut context, &peers).await;
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (client_tx, client_rx) = oracle
            .control(client_pk.clone())
            .register(0, quota)
            .await
            .unwrap();

        // The committee: one merged Evaluate actor per host.
        let mem = members(&node_pks, &dealt);
        for (i, pk) in node_pks.iter().enumerate().take(live) {
            if Some(i) == byzantine {
                let (tx, rx) = oracle.control(pk.clone()).register(0, quota).await.unwrap();
                context.child("byz").spawn(move |_| byzantine_serve(tx, rx));
            } else {
                // Both handles are dropped for EVERY host, host 0 included: nothing here drives
                // the keyring lifecycle, and the front door reaches host 0 by `"C"` over the
                // wire rather than in-process. Each actor must keep serving with its control
                // channel closed (`None => {}`, not `break`).
                drop(
                    start_merged(
                        &mut context,
                        &oracle,
                        pk.clone(),
                        share_ring(epoch, 0, &dealt, i),
                        epoch,
                        &dealt,
                        mem.clone(),
                        need,
                        gw_timeout,
                    )
                    .await,
                );
            }
        }
        link_all(&oracle, &peers).await;

        // The front door's client backend → talks only to host 0.
        let client = GatewayClient::start(
            context.child("client"),
            epoch,
            pk_e,
            node_pks[0].clone(),
            Duration::from_secs(10),
            client_tx,
            client_rx,
        );
        body(client, dealt, need).await;
    });
}

/// Per-node OPRF batch-throughput benchmark (single-threaded, NO network/consensus).
/// Isolates where a node's time actually goes per point: the raw shard `evaluate`
/// (one G1 scalar-mult) vs the wire `decode` (decompress + S2 subgroup check per
/// point) vs `encode` (compress each shard) vs the full `"Q"`-serving path
/// (decode→evaluate→encode). Also measures parallel eval across all cores, to show the
/// multi-core headroom the serial per-batch `evaluate` leaves on the table (the likely
/// reason a batched run underperforms an unbatched one that spread ops across cores).
/// Run: `cargo test -p fp-p2p bench_node_batch_oprf -- --ignored --nocapture`
#[test]
#[ignore = "per-node OPRF throughput benchmark; run with --ignored --nocapture"]
fn bench_node_batch_oprf() {
    use std::time::Instant;
    let executor = deterministic::Runner::timed(Duration::from_secs(600));
    executor.start(|mut context| async move {
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", 4).unwrap().dealt_key();
        let mut node = fp_node::FpNode::<Suite>::new();
        node.install_epoch(epoch, 0, dealt.shares[0].clone(), EpochStatus::Live);
        let cores = std::thread::available_parallelism().map(|c| c.get()).unwrap_or(1);

        // Reusable pool of valid in-subgroup G1 points (h1 outputs = the blinded inputs).
        let all: Vec<_> = (0..10_000usize).map(|k| Suite::h1(format!("PSO-FP bench {k}").as_bytes())).collect();

        eprintln!("\n=== per-node OPRF batch throughput (points/sec), single thread; {cores} cores available ===");
        eprintln!("{:>7} | {:>12} | {:>12} | {:>12} | {:>12}", "batch", "eval", "decode", "encode", "full");
        for &bsz in &[1usize, 10, 100, 1000, 10000] {
            let batch = &all[..bsz];
            let q_bytes =
                Frame::Evaluate { rid: 1, epoch, generation: 0, points: batch.iter().map(crate::frame::compress_point).collect() }.encode();
            let shards_frame = Frame::Shards {
                rid: 1,
                node_id: 0,
                generation: 0,
                shards: node.evaluate(epoch, 0, batch).unwrap().shards.iter().map(crate::frame::compress_point).collect(),
            };
            let iters = (20_000 / bsz).max(1);
            let total = (iters * bsz) as f64;

            let _ = node.evaluate(epoch, 0, batch).unwrap(); // warm
            let t = Instant::now();
            for _ in 0..iters {
                std::hint::black_box(node.evaluate(epoch, 0, batch).unwrap());
            }
            let eval = total / t.elapsed().as_secs_f64();

            let t = Instant::now();
            for _ in 0..iters {
                std::hint::black_box(Frame::decode(q_bytes.as_ref()).unwrap());
            }
            let decode = total / t.elapsed().as_secs_f64();

            let t = Instant::now();
            for _ in 0..iters {
                std::hint::black_box(shards_frame.encode());
            }
            let encode = total / t.elapsed().as_secs_f64();

            let t = Instant::now();
            for _ in 0..iters {
                let Ok(Frame::Evaluate { rid, epoch: e, generation: g, points }) = Frame::decode(q_bytes.as_ref()) else {
                    unreachable!()
                };
                // evaluate_wire fuses the (parallel) decode+subgroup-check with the eval.
                let sh = node.evaluate_wire(e, g, &points).unwrap();
                std::hint::black_box(
                    Frame::Shards {
                        rid,
                        node_id: sh.node_id,
                        generation: g,
                        shards: sh.shards.iter().map(crate::frame::compress_point).collect(),
                    }
                    .encode(),
                );
            }
            let full = total / t.elapsed().as_secs_f64();

            eprintln!("{bsz:>7} | {eval:>12.0} | {decode:>12.0} | {encode:>12.0} | {full:>12.0}");
        }

        // Multi-core headroom: split one 10k-point batch across `cores` per-thread nodes.
        let nodes: Vec<_> = (0..cores)
            .map(|_| {
                let mut nd = fp_node::FpNode::<Suite>::new();
                nd.install_epoch(epoch, 0, dealt.shares[0].clone(), EpochStatus::Live);
                nd
            })
            .collect();
        let chunk = all.len().div_ceil(cores);
        let iters = 8;
        let t = Instant::now();
        for _ in 0..iters {
            std::thread::scope(|s| {
                for (i, c) in all.chunks(chunk).enumerate() {
                    let nd = &nodes[i];
                    s.spawn(move || std::hint::black_box(nd.evaluate(epoch, 0, c).unwrap()));
                }
            });
        }
        let par = (iters * all.len()) as f64 / t.elapsed().as_secs_f64();
        eprintln!("\nparallel eval, batch=10000 across {cores} threads: {par:>.0} pts/s");
    });
}

/// The parallel `evaluate` path (batch ≥ threshold) must produce **exactly** the same
/// shards, in the same order, as a serial `node_eval` reference — parallelism is a
/// throughput change, never a result change.
#[test]
fn parallel_evaluate_matches_serial() {
    let executor = deterministic::Runner::timed(Duration::from_secs(30));
    executor.start(|mut context| async move {
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", 4)
            .unwrap()
            .dealt_key();
        let mut node = fp_node::FpNode::<Suite>::new();
        node.install_epoch(epoch, 0, dealt.shares[0].clone(), EpochStatus::Live);

        // 200 points is well above the parallel threshold (64), so this exercises the
        // rayon path (and would catch any order scramble or cross-thread corruption).
        let batch: Vec<_> = (0..200usize)
            .map(|k| Suite::h1(format!("parallel-correctness {k}").as_bytes()))
            .collect();
        let parallel = node.evaluate(epoch, 0, &batch).unwrap();
        let serial: Vec<_> = batch
            .iter()
            .map(|b| Suite::node_eval(&dealt.shares[0], b).value)
            .collect();

        assert_eq!(parallel.shards.len(), batch.len());
        assert_eq!(
            parallel.shards, serial,
            "parallel evaluate must equal serial, in request order"
        );
    });
}

/// Decode microbench: **compressed (48 B, needs a field sqrt to recover `y`) vs
/// uncompressed (96 B, no sqrt)** G1 point decode, plus the subgroup check in
/// isolation. Answers "how much of the decode cost is the decompression sqrt, and
/// would sending uncompressed points be faster?" (at 2× the wire size). Uses blst's
/// G1 (`min_sig::Signature`) directly — the same curve/impl commonware wraps.
/// Run: `cargo test -p fp-p2p bench_compressed_vs_uncompressed_decode -- --ignored --nocapture`
#[test]
#[ignore = "G1 decode microbench; run with --ignored --nocapture"]
fn bench_compressed_vs_uncompressed_decode() {
    use blst::min_sig::{SecretKey, Signature};
    use std::time::Instant;

    let sk = SecretKey::key_gen(&[7u8; 32], &[]).unwrap();
    let sig = sk.sign(b"PSO-FP decode bench point", b"PSO-FP-BENCH-DST", &[]);
    let comp = sig.compress(); // 48 bytes (compressed — decode needs a sqrt)
    let uncomp = sig.serialize(); // 96 bytes (uncompressed — decode reads x,y directly)
    assert!(Signature::uncompress(&comp).is_ok() && Signature::deserialize(&uncomp).is_ok());

    let iters = 300_000u64;
    let run = |label: &str, f: &dyn Fn()| {
        f(); // warm
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        let us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;
        eprintln!("  {label:<46} {us:>7.2} µs/pt  ({:>9.0} pts/s)", 1e6 / us);
    };

    eprintln!("\n=== G1 decode: compressed (48B, sqrt) vs uncompressed (96B, no sqrt) ===");
    run("decompress only (48B: sqrt + on-curve)", &|| {
        std::hint::black_box(Signature::uncompress(&comp).unwrap());
    });
    run("deserialize only (96B: on-curve, NO sqrt)", &|| {
        std::hint::black_box(Signature::deserialize(&uncomp).unwrap());
    });
    run("subgroup check only (validate)", &|| {
        std::hint::black_box(sig.validate(true).is_ok());
    });
    run(
        "FULL compressed decode (sqrt + subgroup)  [current]",
        &|| {
            std::hint::black_box(Signature::uncompress(&comp).unwrap().validate(true).is_ok());
        },
    );
    run("FULL uncompressed decode (subgroup, no sqrt)", &|| {
        std::hint::black_box(
            Signature::deserialize(&uncomp)
                .unwrap()
                .validate(true)
                .is_ok(),
        );
    });
}

/// End-to-end OPRF pipeline **per-point cost breakdown** (the crypto stages, no
/// network/consensus). Every stage is applied per point in the current code, so this
/// shows which one dominates a batch. Front-door stages (h1, blind, verify, unblind,
/// finalize) run serially on the requesting node; node_eval is distributed; combine +
/// shard-decode run on the gateway. Run:
/// `cargo test -p fp-p2p bench_oprf_pipeline_stages -- --ignored --nocapture`
#[test]
#[ignore = "OPRF pipeline per-point stage breakdown; run with --ignored --nocapture"]
fn bench_oprf_pipeline_stages() {
    use std::time::Instant;
    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    executor.start(|mut context| async move {
        let n = 4usize;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize; // t
        let pk_e = *dealt.sharing.public();

        // One representative point through the whole pipeline (op cost is input-independent).
        let preimage = b"PSO-FP pipeline stage bench tx".to_vec();
        let p = Suite::h1(&preimage);
        let rho = Scalar::random(&mut context);
        let b = Suite::blind(&p, &rho);
        let partials: Vec<_> = dealt
            .shares
            .iter()
            .take(need)
            .map(|s| Suite::node_eval(s, &b))
            .collect();
        let sigma = Suite::combine(&dealt.sharing, &partials).unwrap();
        let unblinded = Suite::unblind(&sigma, &rho);
        let comp = Suite::compress(&sigma); // a shard's wire bytes (for the decode stage)

        let iters = 500u64;
        let run = |label: &str, f: &dyn Fn()| {
            f(); // warm
            let t = Instant::now();
            for _ in 0..iters {
                f();
            }
            let us = t.elapsed().as_secs_f64() * 1e6 / iters as f64;
            eprintln!("  {label:<40} {us:>8.2} µs/pt  ({:>10.0}/s)", 1e6 / us);
        };

        eprintln!("\n=== OPRF pipeline per-point cost (t={need}) ===");
        eprintln!("  -- front-door (serial, on the requesting node) --");
        run("h1 (hash-to-curve)", &|| {
            std::hint::black_box(Suite::h1(&preimage));
        });
        run("blind  ([rho]P)", &|| {
            std::hint::black_box(Suite::blind(&p, &rho));
        });
        run("verify_combined (PAIRING, per-point)", &|| {
            std::hint::black_box(Suite::verify_combined(&pk_e, &b, &sigma));
        });
        {
            // Batched: N points → 2 MSMs + 1 pairing. Point value is input-independent
            // for cost, so replicate the one valid pair.
            let m = 1000usize;
            let bb = vec![b; m];
            let ss = vec![sigma; m];
            let mut rng = csprng();
            let biters = 50u64;
            let t = Instant::now();
            for _ in 0..biters {
                std::hint::black_box(Suite::verify_combined_batch(&pk_e, &bb, &ss, &mut rng));
            }
            let per_pt = t.elapsed().as_secs_f64() * 1e6 / (biters * m as u64) as f64;
            eprintln!(
                "  {:<40} {per_pt:>8.2} µs/pt  ({:>10.0}/s)  [batched, {m} pts]",
                "verify BATCHED (amortized/pt)",
                1e6 / per_pt
            );
        }
        run("unblind ([rho^-1]sigma)", &|| {
            std::hint::black_box(Suite::unblind(&sigma, &rho));
        });
        run("finalize (-> F)", &|| {
            std::hint::black_box(Suite::finalize(&unblinded).unwrap());
        });
        eprintln!("  -- node (distributed across the committee) --");
        run("node_eval ([s]B, one node)", &|| {
            std::hint::black_box(Suite::node_eval(&dealt.shares[0], &b));
        });
        eprintln!("  -- gateway (serial, per point x t shards) --");
        run(&format!("combine (Lagrange, t={need})"), &|| {
            std::hint::black_box(Suite::combine(&dealt.sharing, &partials).unwrap());
        });
        run("shard decode (1 point, subgroup)", &|| {
            std::hint::black_box(<Point<Suite>>::decode(comp.as_slice()).unwrap());
        });
        eprintln!("  -- front-door PARALLELIZED (amortized/pt across cores) --");
        {
            let m = 1000usize;
            let pres: Vec<Vec<u8>> = (0..m)
                .map(|k| format!("bench parallel {k}").into_bytes())
                .collect();
            let combined = vec![sigma; m];
            let rhos = vec![rho; m];
            let biters = 20u64;
            let t = Instant::now();
            for _ in 0..biters {
                std::hint::black_box(fp_core::oprf::blind_batch(&pres));
            }
            let per = t.elapsed().as_secs_f64() * 1e6 / (biters * m as u64) as f64;
            eprintln!(
                "  {:<40} {per:>8.2} µs/pt  ({:>10.0}/s)  [PAR, {m} pts]",
                "blind_batch (h1+blind)",
                1e6 / per
            );
            let t = Instant::now();
            for _ in 0..biters {
                std::hint::black_box(fp_core::oprf::unblind_finalize(&combined, &rhos).unwrap());
            }
            let per = t.elapsed().as_secs_f64() * 1e6 / (biters * m as u64) as f64;
            eprintln!(
                "  {:<40} {per:>8.2} µs/pt  ({:>10.0}/s)  [PAR, {m} pts]",
                "unblind_finalize",
                1e6 / per
            );
            let raw: Vec<_> = (0..m)
                .map(|_| crate::frame::compress_point(&sigma))
                .collect();
            let t = Instant::now();
            for _ in 0..biters {
                std::hint::black_box(crate::frame::decode_points(&raw));
            }
            let per = t.elapsed().as_secs_f64() * 1e6 / (biters * m as u64) as f64;
            eprintln!(
                "  {:<40} {per:>8.2} µs/pt  ({:>10.0}/s)  [PAR, {m} pts]",
                "shard-decode (subgroup)",
                1e6 / per
            );
        }
    });
}

/// The batched trust-anchor verify must be EQUIVALENT to N per-point verifies: accept
/// an all-valid batch, and — the security property — REJECT a batch with even one bad σ
/// (a faulty/malicious gateway must not slip a forged combined point through the sum).
#[test]
fn batched_verify_accepts_valid_rejects_tampered() {
    let executor = deterministic::Runner::timed(Duration::from_secs(30));
    executor.start(|mut context| async move {
        let n = 4usize;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let pk_e = *dealt.sharing.public();
        let mut rng = csprng();

        let m = 64usize;
        let mut blinded = Vec::new();
        let mut sigmas = Vec::new();
        for k in 0..m {
            let p = Suite::h1(format!("batch-verify tx {k}").as_bytes());
            let rho = Scalar::random(&mut context);
            let b = Suite::blind(&p, &rho);
            let partials: Vec<_> = dealt
                .shares
                .iter()
                .take(need)
                .map(|s| Suite::node_eval(s, &b))
                .collect();
            sigmas.push(Suite::combine(&dealt.sharing, &partials).unwrap());
            blinded.push(b);
        }

        // Valid batch → accepted, and consistent with the per-point check.
        assert!(
            Suite::verify_combined_batch(&pk_e, &blinded, &sigmas, &mut rng),
            "valid batch must verify"
        );
        assert!(
            (0..m).all(|j| Suite::verify_combined(&pk_e, &blinded[j], &sigmas[j])),
            "per-point sanity"
        );

        // Tamper ONE σ (wrong point) → the batch MUST reject. Repeat a few times so a
        // fluke random-coefficient pass would be caught.
        let mut bad = sigmas.clone();
        bad[17] = sigmas[3];
        assert!(
            !Suite::verify_combined(&pk_e, &blinded[17], &bad[17]),
            "tampered σ fails per-point"
        );
        for _ in 0..8 {
            assert!(
                !Suite::verify_combined_batch(&pk_e, &blinded, &bad, &mut rng),
                "tampered σ must be caught"
            );
        }

        // Length mismatch → reject; empty → vacuously ok.
        assert!(
            !Suite::verify_combined_batch(&pk_e, &blinded, &sigmas[..m - 1], &mut rng),
            "length mismatch"
        );
        assert!(
            Suite::verify_combined_batch(&pk_e, &[], &[], &mut rng),
            "empty batch is ok"
        );
    });
}

fn reference_f(dealt: &DealtKey<Suite>, need: usize, bytes: &[u8]) -> ark_bn254::Fr {
    let p = Suite::h1(bytes);
    let parts: Vec<_> = dealt
        .shares
        .iter()
        .take(need)
        .map(|s| Suite::node_eval(s, &p))
        .collect();
    Suite::finalize(&Suite::combine(&dealt.sharing, &parts).unwrap()).unwrap()
}

#[test]
fn fingerprint_batch_matches_reference() {
    harness(
        4,
        None,
        4,
        Duration::from_secs(5),
        |client, dealt, need| async move {
            let pre = vec![
                b"PSO-FP-v1 sample A".to_vec(),
                b"PSO-FP-v1 sample B".to_vec(),
            ];
            let got = client
                .fingerprint_batch(1, pre.clone())
                .await
                .expect("p2p OPRF via gateway");
            assert_eq!(got.len(), 2);
            assert_eq!(got[0], reference_f(&dealt, need, &pre[0]), "F mismatch (A)");
            assert_eq!(got[1], reference_f(&dealt, need, &pre[1]), "F mismatch (B)");
            assert_ne!(got[0], got[1]);
            assert!(
                client.fingerprint_batch(2, pre).await.is_err(),
                "wrong epoch rejected"
            );
        },
    );
}

/// Exercises the PARALLEL front-door + gateway path (blind, gather-combine, unblind+
/// finalize) at batch sizes straddling `OPRF_PARALLEL_THRESHOLD`. The load-bearing check
/// is **per-index**: `F[j]` must equal the independently-computed reference for
/// `preimages[j]` — a ρ↔σ or output misalignment produces no error, only wrong values, so
/// this is the only thing that catches it. m=63 stays serial, m=64/200 go parallel; all
/// must be identical to the reference.
#[test]
fn parallel_frontdoor_gateway_matches_reference() {
    harness(
        4,
        None,
        4,
        Duration::from_secs(60),
        |client, dealt, need| async move {
            for m in [63usize, 64, 200] {
                let pre: Vec<Vec<u8>> = (0..m)
                    .map(|k| format!("PSO-FP parallel-path tx #{k}").into_bytes())
                    .collect();
                let got = client
                    .fingerprint_batch(1, pre.clone())
                    .await
                    .expect("parallel-path OPRF via gateway");
                assert_eq!(got.len(), m, "len at m={m}");
                for (j, p) in pre.iter().enumerate() {
                    assert_eq!(
                        got[j],
                        reference_f(&dealt, need, p),
                        "F[{j}] misaligned/incorrect at m={m}"
                    );
                }
            }
        },
    );
}

/// A fast Byzantine host returning bad shards is dropped by the gathering host
/// (per-shard verify); the round still succeeds from the `t` honest answerers —
/// host 0's own in-process shard plus hosts 2 and 3.
#[test]
fn byzantine_node_is_dropped() {
    harness(
        4,
        Some(1),
        4,
        Duration::from_secs(5),
        |client, dealt, need| async move {
            // A multi-point batch: the liar's whole shard vector must fail the BATCHED
            // per-node verify (one pairing over all points) so the node is dropped.
            let pre: Vec<Vec<u8>> = (0..5)
                .map(|k| format!("PSO-FP-v1 with one liar #{k}").into_bytes())
                .collect();
            let got = client
                .fingerprint_batch(1, pre.clone())
                .await
                .expect("survives one Byzantine node");
            for (j, p) in pre.iter().enumerate() {
                assert_eq!(
                    got[j],
                    reference_f(&dealt, need, p),
                    "Byzantine node must not change F[{j}]"
                );
            }
        },
    );
}

/// The **seal-handle round** over the real committee (N=4 on the deterministic runtime,
/// `t = 3`): host 0 fans the CURSOR out on the EVAL channel, every host looks that cursor up
/// in its own seal state, rebuilds the handle message from the record it finds, hashes it
/// under `DST_SEAL` and answers a one-shard `"S"`; the gatherer verifies each shard against
/// `Y_{e,i}` on the point it derived from ITS OWN record before combining.
///
/// The load-bearing assertions are (a) the result verifies under the `PK_e` the round
/// returns — the exact pairing the BDP enclave will run — (b) it is byte-identical to a
/// signature computed directly from the dealt shares over the message the RECORD implies,
/// which is what makes a re-signed certificate stable, and (c) a cursor no host has sealed
/// yields nothing at all: with the message off the wire, a peer cannot obtain a partial over
/// a statement the signers' state does not establish.
#[test]
fn sign_handle_round_yields_a_certificate_verifiable_under_pk_att() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let ctx = [0xC7u8; 32];
        let record = test_seal_record();
        assert_eq!(
            record.fs_epoch, epoch,
            "the record is pooled in the epoch the hosts hold"
        );
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"seal-handle", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &node_pks).await;
        let mem = members(&node_pks, &dealt);

        // Every host runs its merged actor over the same finalized seal state (they are
        // replicas of one log); host 0's gather seam is kept (it is the one signing on behalf
        // of the front door), the rest are dropped as elsewhere.
        let mut host0: Option<Handle> = None;
        for (i, pk) in node_pks.iter().enumerate() {
            let (mailbox, handle) = start_merged_with_seals(
                &mut context,
                &oracle,
                pk.clone(),
                share_ring(epoch, 0, &dealt, i),
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_secs(10),
                Some(MemSeals::one(ctx, record)),
            )
            .await;
            drop(mailbox);
            if i == 0 {
                host0 = Some(handle);
            }
        }
        link_all(&oracle, &node_pks).await;

        let gateway = DirectGateway::new(host0.expect("host 0 keeps its gather seam"));
        // The message the gatherer verifies against: rebuilt from its own record, whose pool
        // epoch is also the epoch whose key signs — the same derivation every signer runs.
        let msg = fp_core::handle_message(
            &record.attester,
            &ctx,
            &record.seal_id,
            record.count,
            &record.f_fold,
            record.fs_epoch,
        );
        let (sig, pk_att) = gateway
            .sign_seal_handle(&ctx, record.fs_epoch, &record.seal_id, &msg)
            .await
            .expect("seal-handle round");

        assert_eq!(
            pk_att,
            *dealt.att_sharing.public(),
            "the round returns the epoch's own PK_att"
        );
        assert_ne!(pk_att, *dealt.sharing.public(), "never the OPRF key");
        assert!(
            Suite::verify_handle(&pk_att, &msg, &sig),
            "the BDP's pairing check must pass"
        );
        assert!(
            !Suite::verify_handle(dealt.sharing.public(), &msg, &sig),
            "a handle is not a statement under PK_e"
        );
        assert_eq!(Suite::compress(&sig).len(), 48, "compressed G1");

        // The distributed round reproduces the direct threshold signature exactly.
        let parts: Vec<_> = dealt
            .att_shares
            .iter()
            .take(need)
            .map(|s| Suite::sign_handle_partial(s, &msg))
            .collect();
        let reference =
            Suite::combine_handle(&dealt.att_sharing, &parts).expect("reference combine");
        assert_eq!(
            Suite::compress(&sig),
            Suite::compress(&reference),
            "signature != reference"
        );

        // The signature is over THIS statement only, and no other pool can be signed for.
        let other = fp_core::handle_message(
            &record.attester,
            &ctx,
            &record.seal_id,
            record.count,
            &record.f_fold,
            record.fs_epoch + 1,
        );
        assert!(
            !Suite::verify_handle(&pk_att, &other, &sig),
            "another pool epoch must not verify"
        );
        assert!(
            gateway
                .sign_seal_handle(&ctx, 2, &record.seal_id, &msg)
                .await
                .is_err(),
            "a pool whose epoch no host holds a share of cannot be signed"
        );

        // An UNSEALED cursor: every host looks it up, finds nothing, and stays silent, so the
        // round cannot reach `t` and times out. This is the no-oracle property — a caller
        // cannot have the committee sign a handle for a batch no one sealed, and it cannot
        // steer the bytes either, because it never supplies them.
        let unsealed = [0xEEu8; 32];
        let unsealed_msg = fp_core::handle_message(
            &record.attester,
            &unsealed,
            &record.seal_id,
            record.count,
            &record.f_fold,
            record.fs_epoch,
        );
        assert!(
            gateway
                .sign_seal_handle(&unsealed, record.fs_epoch, &record.seal_id, &unsealed_msg)
                .await
                .is_err(),
            "an unsealed cursor must gather no shards at all"
        );

        // A sealed cursor but an attempt no host holds: the frame names the attempt, and a
        // signer answers only for a record its own state keeps under that name.
        let unknown_attempt = [0x77u8; 32];
        let unknown_msg = fp_core::handle_message(
            &record.attester,
            &ctx,
            &unknown_attempt,
            record.count,
            &record.f_fold,
            record.fs_epoch,
        );
        assert!(
            gateway
                .sign_seal_handle(&ctx, record.fs_epoch, &unknown_attempt, &unknown_msg)
                .await
                .is_err(),
            "an attempt no host holds must gather no shards at all"
        );
    });
}

/// The epoch-entry certification round (`"N"`): the outgoing committee (epoch 1's shares)
/// signs the digest each host's OWN directory holds for epoch 2, the result verifies under
/// `PK_1` and equals the direct threshold signature; an epoch no host's directory establishes
/// gathers nothing — the digest never travels, so the caller cannot steer it.
#[test]
fn sign_entry_round_yields_a_signature_verifiable_under_pk_att() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let digest = [0xD1u8; 32];
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"epoch-entry", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &node_pks).await;
        let mem = members(&node_pks, &dealt);

        let mut host0: Option<Handle> = None;
        for (i, pk) in node_pks.iter().enumerate() {
            let (mailbox, handle) = start_merged_with_seals(
                &mut context,
                &oracle,
                pk.clone(),
                share_ring(epoch, 0, &dealt, i),
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_secs(10),
                Some(MemSeals::entries(&[
                    (epoch + 1, digest),
                    (epoch + 5, digest),
                ])),
            )
            .await;
            drop(mailbox);
            if i == 0 {
                host0 = Some(handle);
            }
        }
        link_all(&oracle, &node_pks).await;

        let gateway = DirectGateway::new(host0.expect("host 0 keeps its gather seam"));
        let (sig, pk_att) = gateway
            .sign_epoch_entry(epoch, epoch + 1, &digest)
            .await
            .expect("entry round");
        assert_eq!(pk_att, *dealt.att_sharing.public());
        assert!(
            Suite::verify_handle(&pk_att, &digest, &sig),
            "verifies under PK_att(1) over the digest"
        );
        assert!(
            !Suite::verify_handle(dealt.sharing.public(), &digest, &sig),
            "never under the OPRF key"
        );
        let parts: Vec<_> = dealt
            .att_shares
            .iter()
            .take(need)
            .map(|s| Suite::sign_handle_partial(s, &digest))
            .collect();
        let reference =
            Suite::combine_handle(&dealt.att_sharing, &parts).expect("reference combine");
        assert_eq!(
            Suite::compress(&sig),
            Suite::compress(&reference),
            "signature != reference"
        );

        // A caller with a DIFFERENT reading of the entry gathers shards that do not verify
        // against its point, so it gets nothing — never a signature over its own bytes.
        assert!(gateway
            .sign_epoch_entry(epoch, epoch + 1, &[0xD2; 32])
            .await
            .is_err());
        // An entry every directory holds but that is NOT epoch e's successor: every host stays
        // silent — the epoch-e share signs entry(e+1) and nothing else.
        assert!(gateway
            .sign_epoch_entry(epoch, epoch + 5, &digest)
            .await
            .is_err());
        // An epoch no directory establishes: every host stays silent.
        assert!(gateway
            .sign_epoch_entry(epoch, epoch + 2, &digest)
            .await
            .is_err());
    });
}

/// A pool is certified under its OWN epoch's attestation key, and a node asked to sign a
/// handle with any other share stays silent — even for a record its state holds — so no
/// caller can obtain a rival certificate for a batch under a key the handle does not name.
/// Driven with raw `"H"` frames, because the gateway always asks for the pool epoch's share:
/// the matching frame is answered with a shard, the mismatched one with nothing.
#[test]
fn a_share_other_than_the_pool_epochs_does_not_sign() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let epoch = 1u32;
        let (ours, foreign) = ([0xC7u8; 32], [0xC8u8; 32]);
        // `ours` is pooled in the epoch the host holds a share of; `foreign` in epoch 5.
        let record = test_seal_record();
        let foreign_record = fp_state::dedup::SealRecord {
            fs_epoch: 5,
            ..test_seal_record()
        };
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"seal-handle-2", 4)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let host = ed25519::PrivateKey::random(&mut context).public_key();
        let probe = ed25519::PrivateKey::random(&mut context).public_key();
        let peers = [host.clone(), probe.clone()];
        let oracle = sim_network(&mut context, &peers).await;
        let seals: std::sync::Arc<dyn crate::SealLookup> = std::sync::Arc::new(MemSeals {
            seals: std::collections::BTreeMap::from([(ours, record), (foreign, foreign_record)]),
            ..Default::default()
        });
        let (_mailbox, _handle) = start_merged_with_seals(
            &mut context,
            &oracle,
            host.clone(),
            share_ring(epoch, 0, &dealt, 0),
            epoch,
            &dealt,
            members(std::slice::from_ref(&host), &dealt),
            need,
            Duration::from_secs(5),
            Some(seals),
        )
        .await;
        let (mut to_host, mut from_host) = oracle
            .control(probe.clone())
            .register(0, Quota::per_second(NonZeroU32::MAX))
            .await
            .unwrap();
        link_all(&oracle, &peers).await;

        // The pool epoch's own share: answered with one shard.
        to_host.send(
            Recipients::One(host.clone()),
            Frame::SignHandle {
                rid: 1,
                epoch,
                generation: 0,
                ctx: ours,
                pool_epoch: epoch,
                seal_id: record.seal_id,
            }
            .encode(),
            false,
        );
        let (_, reply) = from_host.recv().await.expect("the host answers");
        assert!(
            matches!(Frame::decode(reply.as_ref()), Ok(Frame::Shards { rid: 1, ref shards, .. }) if shards.len() == 1),
            "the pool epoch's share signs"
        );

        // Epoch 1's share asked to sign a handle of a pool of epoch 5: silence.
        to_host.send(
            Recipients::One(host.clone()),
            Frame::SignHandle {
                rid: 2,
                epoch,
                generation: 0,
                ctx: foreign,
                pool_epoch: 5,
                seal_id: foreign_record.seal_id,
            }
            .encode(),
            false,
        );
        let reply = futures::select! {
            r = from_host.recv().fuse() => Some(r),
            _ = context.sleep(Duration::from_secs(3)).fuse() => None,
        };
        assert!(
            reply.is_none(),
            "a share other than the pool epoch's must not sign, got {reply:?}"
        );
    });
}

/// The `GetEpoch` directory served over p2p: a client fetches the canonical
/// `EpochInfo` for `(epoch, day)` and reads back `PK_e`, the day-derived status,
/// and every member's endpoint + `Y_{e,i}` byte-for-byte; an unfinalized epoch
/// returns `None`.
#[test]
fn directory_get_epoch_over_p2p() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 2u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();

        // Finalize the directory for `epoch` with (node_id, endpoint, ed25519 p2p key) members.
        let mut dir = EpochDirectory::<Suite>::new();
        let member_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let dir_members: Vec<(u32, String, ed25519::PublicKey)> = dealt
            .shares
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    s.index.get(),
                    format!("node-{i}.fp.internal:9000"),
                    member_pks[i].clone(),
                )
            })
            .collect();
        let (opens, expires) = canonical_window(epoch);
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

        // Two peers: the directory server and a querying client.
        let dir_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let client_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let peers = vec![dir_pk.clone(), client_pk.clone()];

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
        let (dir_tx, dir_rx) = oracle
            .control(dir_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        let (cli_tx, cli_rx) = oracle
            .control(client_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        oracle
            .add_link(dir_pk.clone(), client_pk.clone(), link.clone())
            .await
            .unwrap();
        oracle
            .add_link(client_pk.clone(), dir_pk.clone(), link)
            .await
            .unwrap();

        context
            .child("dir")
            .spawn(move |_| DirectoryServer::serve_static(dir_tx, dir_rx, dir));
        let client = DirectoryClient::start(
            context.child("cli"),
            dir_pk,
            Duration::from_secs(5),
            cli_tx,
            cli_rx,
        );

        // A day inside the window → Live, with the full committee published.
        let day = opens + 1;
        let info = client
            .fetch(epoch, day)
            .await
            .expect("directory reachable")
            .expect("epoch finalized");
        assert_eq!(info.epoch, epoch);
        assert_eq!(info.status, EpochStatus::Live);
        assert_eq!((info.opens_day, info.expires_day), (opens, expires));
        assert_eq!(
            info.pk_e.encode().to_vec(),
            dealt.sharing.public().encode().to_vec(),
            "PK_e must round-trip"
        );
        assert_eq!(info.members.len(), n);
        for (m, want_pk) in info.members.iter().zip(member_pks.iter()) {
            let y = dealt
                .sharing
                .partial_public(Participant::new(m.node_id))
                .unwrap();
            assert_eq!(
                m.verification_key.encode().to_vec(),
                y.encode().to_vec(),
                "Y_i must round-trip"
            );
            assert!(m.endpoint.starts_with("node-") && m.endpoint.ends_with(":9000"));
            assert_eq!(&m.p2p_key, want_pk, "the ed25519 p2p key must round-trip");
        }
        // The served sharing reconstructs PK_e (a light node combines against it).
        assert_eq!(
            info.sharing.public().encode().to_vec(),
            dealt.sharing.public().encode().to_vec()
        );

        // A day past the window → the same record, but Expired.
        let later = client.fetch(epoch, expires + 1).await.unwrap().unwrap();
        assert_eq!(later.status, EpochStatus::Expired);

        // An unfinalized epoch → None (not an error).
        assert!(client
            .fetch(999, day)
            .await
            .expect("directory reachable")
            .is_none());
    });
}

/// Reshare-aware serving ([`DirectoryServer`]): the served `GetEpoch` record REFRESHES as generations
/// advance. A client fetches the gen-0 committee; a reshare's gen-1 directory (same `k_e`/`PK_e`,
/// refreshed `Y_i`) is pushed through the refresh feed; the client's next fetch sees the
/// new-generation committee — `PK_e` unchanged, `Y_i` refreshed — proving a light node that
/// bootstraps AFTER a reshare gets the current committee, not the stale gen-0 snapshot.
#[test]
fn directory_serve_refresh_advances_generation() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 2u32;
        // Committee gen-0, then a reshare to gen-1 (all Continuing ⇒ same PK_e, fresh Y_i).
        let comm = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n).unwrap();
        let gen0 = comm.dealt_key();
        let spec: Vec<_> = (0..n)
            .map(fp_state::management::dkg::MemberSpec::Continuing)
            .collect();
        let gen1 = comm
            .reshare(&mut context, b"dkg", 1, &spec)
            .unwrap()
            .dealt_key();
        assert_eq!(
            gen1.sharing.public(),
            gen0.sharing.public(),
            "PK_e stable across reshare"
        );

        // The published members (node_id, endpoint, p2p key) are identical across generations —
        // only each member's Y_i (derived internally from the sharing) changes on the reshare.
        let member_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let dir_members: Vec<(u32, String, ed25519::PublicKey)> = gen0
            .shares
            .iter()
            .enumerate()
            .map(|(i, s)| {
                (
                    s.index.get(),
                    format!("node-{i}.fp.internal:9000"),
                    member_pks[i].clone(),
                )
            })
            .collect();
        let (opens, expires) = canonical_window(epoch);

        // Initial served directory: gen-0 only.
        let mut dir0 = EpochDirectory::<Suite>::new();
        assert!(dir0
            .finalize_epoch(
                epoch,
                0,
                &gen0.sharing,
                &gen0.att_sharing,
                &dir_members,
                opens,
                expires
            )
            .unwrap()
            .is_yes());
        // Refreshed directory: gen-0 + gen-1 (so `get` returns the latest — gen-1).
        let mut dir1 = dir0.clone();
        assert!(dir1
            .finalize_epoch(
                epoch,
                1,
                &gen1.sharing,
                &gen1.att_sharing,
                &dir_members,
                opens,
                expires
            )
            .unwrap()
            .is_yes());

        // Two peers: the directory server and a querying client.
        let dir_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let client_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let peers = vec![dir_pk.clone(), client_pk.clone()];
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
        let (dir_tx, dir_rx) = oracle
            .control(dir_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        let (cli_tx, cli_rx) = oracle
            .control(client_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        oracle
            .add_link(dir_pk.clone(), client_pk.clone(), link.clone())
            .await
            .unwrap();
        oracle
            .add_link(client_pk.clone(), dir_pk.clone(), link)
            .await
            .unwrap();

        // Serve the REFRESHING directory, starting from the gen-0 snapshot.
        let (mut refresh_tx, refresh_rx) = directory_refresh_channel();
        DirectoryServer::start(context.child("dir"), dir_tx, dir_rx, dir0, refresh_rx);
        let client = DirectoryClient::start(
            context.child("cli"),
            dir_pk,
            Duration::from_secs(5),
            cli_tx,
            cli_rx,
        );

        let day = opens + 1;
        // Fetch #1: the gen-0 committee.
        let f0 = client
            .fetch(epoch, day)
            .await
            .expect("reachable")
            .expect("finalized");
        let pk_e = f0.pk_e.encode().to_vec();
        assert_eq!(pk_e, gen0.sharing.public().encode().to_vec());
        let y0: Vec<Vec<u8>> = f0
            .members
            .iter()
            .map(|m| m.verification_key.encode().to_vec())
            .collect();

        // Push the reshared directory through the refresh feed, then let the actor install it.
        assert!(refresh_tx.refresh(dir1), "refresh feed has capacity");
        context.sleep(Duration::from_millis(50)).await;

        // Fetch #2: the served record advanced to gen-1 — PK_e unchanged, Y_i refreshed.
        let f1 = client
            .fetch(epoch, day)
            .await
            .expect("reachable")
            .expect("finalized");
        assert_eq!(
            f1.pk_e.encode().to_vec(),
            pk_e,
            "PK_e must NOT change across the reshare refresh"
        );
        let y1: Vec<Vec<u8>> = f1
            .members
            .iter()
            .map(|m| m.verification_key.encode().to_vec())
            .collect();
        assert_ne!(
            y1, y0,
            "served Y_i did not refresh — the directory feed is still on gen-0"
        );
        // Every member's Y_i changed (a full reshare refreshes the whole committee).
        for (a, b) in y0.iter().zip(y1.iter()) {
            assert_ne!(a, b, "a member's Y_i was not refreshed by the reshare");
        }
    });
}

/// In-memory [`ShareStore`] for the ceremony tests: per-round transcripts plus the
/// completed-share records, behind a shared handle so a retry ("same store, new round
/// attempt") reuses what the first attempt persisted and assertions can inspect both.
/// A `Mutex` models the disk here the same way [`SharedAgreement`]'s models the replicated
/// log — a test oracle, not production actor style. `fail_persist_log` simulates a broken
/// medium to pin the propose choke point (no proposal without durable logs).
#[derive(Clone, Default)]
struct MemShareStore {
    inner: Arc<Mutex<MemStoreInner>>,
    fail_persist_log: bool,
}

#[derive(Default)]
struct MemStoreInner {
    /// round → digest → raw signed-log bytes.
    logs: std::collections::BTreeMap<u64, std::collections::BTreeMap<[u8; 32], Vec<u8>>>,
    /// Every completed-round `persist` call, as `(epoch, generation)`.
    shares: Vec<(u32, u32)>,
}

impl MemShareStore {
    fn failing() -> Self {
        Self {
            inner: Arc::default(),
            fail_persist_log: true,
        }
    }

    fn log_count(&self, round: u64) -> usize {
        self.inner
            .lock()
            .unwrap()
            .logs
            .get(&round)
            .map_or(0, |m| m.len())
    }

    fn persisted_shares(&self) -> Vec<(u32, u32)> {
        self.inner.lock().unwrap().shares.clone()
    }
}

impl ShareStore for MemShareStore {
    fn persist(
        &self,
        epoch: u32,
        generation: u32,
        _share: &Share,
        _output: &DkgOutput,
        _att_share: &Share,
        _att_output: &DkgOutput,
        _keep: usize,
    ) -> Result<(), String> {
        self.inner.lock().unwrap().shares.push((epoch, generation));
        Ok(())
    }

    fn persist_log(&self, round: u64, digest: &[u8; 32], raw: &[u8]) -> Result<(), String> {
        if self.fail_persist_log {
            return Err("simulated: the transcript medium is broken".into());
        }
        self.inner
            .lock()
            .unwrap()
            .logs
            .entry(round)
            .or_default()
            .insert(*digest, raw.to_vec());
        Ok(())
    }

    fn load_logs(&self, round: u64) -> Vec<([u8; 32], Vec<u8>)> {
        self.inner
            .lock()
            .unwrap()
            .logs
            .get(&round)
            .map(|m| m.iter().map(|(d, r)| (*d, r.clone())).collect())
            .unwrap_or_default()
    }

    fn prune_round(&self, round: u64) {
        self.inner.lock().unwrap().logs.remove(&round);
    }
}

/// A deliberately-lax fault model for CRAFTING Byzantine dealer logs in tests:
/// `max_faults = n - 1`, so `Dealer::finalize::<Lax>` keeps `Ok` results that the round's
/// real `N3f1` model would omit as its too-many-reveals marker — the > `f`-reveal
/// `Ok`-results shape only a Byzantine dealer can put on the wire (the log's signature does
/// not depend on the fault model). Never handed to a live protocol object.
struct Lax;

impl commonware_utils::Faults for Lax {
    fn max_faults(n: impl ToPrimitive) -> u32 {
        n.to_u32().expect("n fits in u32").saturating_sub(1)
    }
}

/// Craft `keys[dealer_idx]`'s signed dealer log for `info` offline: a real dealing whose
/// results record an ack from each player in `ack_from` (real signatures, made with those
/// players' keys) and a REVEAL for everyone else. `M` is the fault model handed to
/// `Dealer::finalize` — pass `N3f1` for the honest shapes (full acks ⇒ selectable; > `f`
/// reveals ⇒ the omitted-results marker) and [`Lax`] for the Byzantine > `f`-reveal
/// `Ok`-results shape. Also returns the dealing's `(pub_msg, priv_msgs)` so a test can
/// deliver the deal itself (a player whose ack a selected log records must hold a view for
/// the dealer, or its finalize dies with `MissingPlayerDealing`).
#[allow(clippy::type_complexity)]
fn craft_log<M: commonware_utils::Faults>(
    info: &Info<Var, ed25519::PublicKey>,
    keys: &[ed25519::PrivateKey],
    dealer_idx: usize,
    ack_from: &[usize],
) -> (
    SignedDealerLog<Var, ed25519::PrivateKey>,
    DealerPubMsg<Var>,
    Vec<(ed25519::PublicKey, DealerPrivMsg)>,
) {
    let (mut dealer, pub_msg, priv_msgs) = Dealer::<Var, ed25519::PrivateKey>::start::<N3f1>(
        csprng(),
        info.clone(),
        keys[dealer_idx].clone(),
        None,
    )
    .expect("craft dealer");
    for (ppk, priv_msg) in &priv_msgs {
        let pi = keys
            .iter()
            .position(|k| k.public_key() == *ppk)
            .expect("player key");
        if !ack_from.contains(&pi) {
            continue;
        }
        let mut player = Player::<Var, ed25519::PrivateKey>::new(info.clone(), keys[pi].clone())
            .expect("player new");
        if let Ok(Some(ack)) = player.dealer_message::<N3f1>(
            keys[dealer_idx].public_key(),
            pub_msg.clone(),
            priv_msg.clone(),
        ) {
            dealer
                .receive_player_ack(ppk.clone(), ack)
                .expect("crafted ack accepted");
        }
    }
    (dealer.finalize::<M>(), pub_msg, priv_msgs)
}

/// Frame `bytes` as one DKG wire frame: `tag ‖ payload` (the byte-frozen `DkgFrame` layout
/// the golden vectors pin).
fn dkg_frame(tag: u8, bytes: &[u8]) -> Bytes {
    let mut b = vec![tag];
    b.extend_from_slice(bytes);
    Bytes::from(b)
}

/// Distributed DKG (spec-0004 §4): `n` nodes each run a [`Ceremony`] over the
/// simulated network — every node is both a Dealer and a Player. They must all
/// converge to the **same** `PK_e`, each finalize a **distinct** share, and `t`
/// of those shares must combine to a `[k_e]B` that verifies against `PK_e` — i.e.
/// the threshold key is usable — **without `k_e` ever being assembled** (each
/// `Ceremony` only ever computes its own share).
#[test]
fn distributed_dkg_converges_and_key_is_usable() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 4usize;
        let keys: Vec<ed25519::PrivateKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            pks.clone(),
        )
        .await;
        network.start();

        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        // Everyone is both a dealer and a player (initial DKG).
        let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());

        // Spawn one Ceremony per node; collect their (sharing, share) results.
        let mut handles = Vec::with_capacity(n);
        for key in &keys {
            let (tx, rx) = oracle
                .control(key.public_key())
                .register(0, quota)
                .await
                .unwrap();
            let (k, dset, pset) = (key.clone(), set.clone(), set.clone());
            let h = context.child("dkg").spawn(move |ctx| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: ctx,
                    my_key: k,
                    dealer_set: dset,
                    player_set: pset,
                    prior_share: None,
                    prior_att_share: None,
                    round: 0,
                    namespace: b"pso-fp-dkg-test".to_vec(),
                    previous: None,
                    previous_att: None,
                    phase_timeout: Duration::from_secs(10),
                    agreement: LocalAgreement,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            });
            handles.push(h);
        }

        let mut results = Vec::with_capacity(n);
        for h in handles {
            let out = h.await.expect("dkg task joined").expect("dkg finalized ok");
            results.push(out);
        }

        // (1) Every node agreed on the same PK_e.
        let pk_e = *results[0].sharing.public();
        for r in &results {
            assert_eq!(
                *r.sharing.public(),
                pk_e,
                "nodes disagree on PK_e (DKG forked)"
            );
        }

        // (2) Distinct shares (one per participant index).
        let mut indices: Vec<u32> = results.iter().map(|r| r.share.index.get()).collect();
        indices.sort_unstable();
        indices.dedup();
        assert_eq!(indices.len(), n, "shares are not distinct");

        // (3) Usable threshold key: t shards combine to σ that verifies vs PK_e —
        //     k_e is never assembled (we combine node_evals [s_i]B, not the shares).
        let t = results[0].sharing.required() as usize;
        let p = Suite::h1(b"PSO-FP-v1 dkg usability probe");
        let parts: Vec<_> = results
            .iter()
            .take(t)
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&results[0].sharing, &parts).expect("combine t shards");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "distributed-DKG key fails PK_e verification"
        );

        // (4) The SECOND key of the same ceremony: every node agreed on one PK_att, it is
        //     independent of PK_e, and the attestation shares sign a handle that verifies under
        //     PK_att alone.
        let pk_att = *results[0].att_sharing.public();
        for r in &results {
            assert_eq!(
                *r.att_sharing.public(),
                pk_att,
                "nodes disagree on PK_att (attestation lane forked)"
            );
            assert_eq!(
                r.att_share.index, r.share.index,
                "one participant index across both lanes"
            );
        }
        assert_ne!(
            pk_att.encode(),
            pk_e.encode(),
            "PK_att must be an independent key, not PK_e"
        );
        let msg = b"PSO-FP-v1 dkg attestation probe";
        let handle_parts: Vec<_> = results
            .iter()
            .take(t)
            .map(|r| Suite::sign_handle_partial(&r.att_share, msg))
            .collect();
        let handle =
            Suite::combine_handle(&results[0].att_sharing, &handle_parts).expect("combine handle");
        assert!(
            Suite::verify_handle(&pk_att, msg, &handle),
            "the handle verifies under PK_att"
        );
        assert!(
            !Suite::verify_handle(&pk_e, msg, &handle),
            "…and not under PK_e"
        );

        // (5) The reason there are two keys: an OPRF evaluation of the seal point under k_e is a
        //     valid signature under PK_e — obtainable by any OPRF caller — and is NOT a handle
        //     under PK_att.
        let h_seal = Suite::handle_point(msg);
        let oprf_parts: Vec<_> = results
            .iter()
            .take(t)
            .map(|r| Suite::node_eval(&r.share, &h_seal))
            .collect();
        let forged = Suite::combine(&results[0].sharing, &oprf_parts).expect("combine oprf shards");
        assert!(
            Suite::verify_handle(&pk_e, msg, &forged),
            "k_e·H_seal(m) verifies under PK_e"
        );
        assert!(
            !Suite::verify_handle(&pk_att, msg, &forged),
            "the OPRF path yields no handle under PK_att"
        );
    });
}

/// Resharing (spec-0004 §4): an initial committee A births `k_e`; then a quorum
/// of A **reshares the same `k_e`** to a new committee B (some members continue,
/// one is new) over a second channel. `PK_e` MUST be **unchanged** (so already-
/// issued fingerprints stay valid), and B's fresh shares must be a usable
/// threshold sharing of the *same* key — all without ever reconstructing `k_e`.
#[test]
fn distributed_dkg_reshare_preserves_key() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        // 5 identities: A = {0,1,2,3}, B = {1,2,3,4} (node 0 leaves, node 4 joins;
        // continuing dealers {1,2,3} = a quorum of A carry k_e forward).
        let keys: Vec<ed25519::PrivateKey> = (0..5)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            pks.clone(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let a_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks[0..4].iter().cloned());
        let b_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks[1..5].iter().cloned());
        let cont_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks[1..4].iter().cloned());
        let ns = b"pso-fp-reshare".to_vec();
        let timeout = Duration::from_secs(10);

        // ----- Round 0: initial DKG for committee A, on channel 0. -----
        let mut a_handles = Vec::with_capacity(4);
        for i in 0..4 {
            let (tx, rx) = oracle
                .control(pks[i].clone())
                .register(0, quota)
                .await
                .unwrap();
            let (k, ds, ps, nsc) = (keys[i].clone(), a_set.clone(), a_set.clone(), ns.clone());
            a_handles.push(context.child("a").spawn(move |c| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: c,
                    my_key: k,
                    dealer_set: ds,
                    player_set: ps,
                    prior_share: None,
                    prior_att_share: None,
                    round: 0,
                    namespace: nsc,
                    previous: None,
                    previous_att: None,
                    phase_timeout: timeout,
                    agreement: LocalAgreement,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            }));
        }
        let mut a: Vec<DkgShare> = Vec::with_capacity(4);
        for h in a_handles {
            a.push(h.await.expect("A task joined").expect("A DKG ok"));
        }
        let pk_a = *a[0].sharing.public();
        let pk_att_a = *a[0].att_sharing.public();
        let output_a = a[0].output.clone(); // identical across A's nodes
        let att_output_a = a[0].att_output.clone();

        // ----- Round 1: reshare the SAME k_e to committee B, on channel 1. -----
        // Continuing nodes 1,2,3 deal from their A shares; node 4 joins (player only).
        let mut b_handles = Vec::with_capacity(4);
        for i in 1..5 {
            let (tx, rx) = oracle
                .control(pks[i].clone())
                .register(1, quota)
                .await
                .unwrap();
            let prior = if i < 4 {
                Some(a[i].share.clone())
            } else {
                None
            };
            let prior_att = if i < 4 {
                Some(a[i].att_share.clone())
            } else {
                None
            };
            let (k, ds, ps, nsc, prev, prev_att) = (
                keys[i].clone(),
                cont_set.clone(),
                b_set.clone(),
                ns.clone(),
                output_a.clone(),
                att_output_a.clone(),
            );
            b_handles.push(context.child("b").spawn(move |c| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: c,
                    my_key: k,
                    dealer_set: ds,
                    player_set: ps,
                    prior_share: prior,
                    prior_att_share: prior_att,
                    round: 1,
                    namespace: nsc,
                    previous: Some(prev),
                    previous_att: Some(prev_att),
                    phase_timeout: timeout,
                    agreement: LocalAgreement,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            }));
        }
        let mut b: Vec<DkgShare> = Vec::with_capacity(4);
        for h in b_handles {
            b.push(h.await.expect("B task joined").expect("B reshare ok"));
        }

        // PK_e MUST be preserved (same k_e) and agreed across B.
        let pk_b = *b[0].sharing.public();
        for r in &b {
            assert_eq!(*r.sharing.public(), pk_b, "B nodes disagree on PK_e");
        }
        assert_eq!(pk_b, pk_a, "reshare CHANGED PK_e — k_e was not preserved");
        for r in &b {
            assert_eq!(
                *r.att_sharing.public(),
                pk_att_a,
                "reshare CHANGED PK_att — s_e was not preserved"
            );
        }

        // B's fresh shares are a usable threshold sharing of the SAME k_e.
        let t = b[0].sharing.required() as usize;
        let p = Suite::h1(b"PSO-FP-v1 reshare usability probe");
        let parts: Vec<_> = b
            .iter()
            .take(t)
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&b[0].sharing, &parts).expect("combine B shards");
        assert!(
            Suite::verify_combined(&pk_a, &p, &sigma),
            "resharing produced an unusable key"
        );
    });
}

/// DKG fault tolerance: with one of `n=4` committee members **absent** (never
/// participates), the remaining `t=3` honest nodes must still converge to a
/// single `PK_e` and a usable threshold key — the absent dealer is excluded
/// (its log never enters `Logs`) and `player.finalize` completes from the quorum.
#[test]
fn distributed_dkg_tolerates_absent_node() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 4usize;
        let present = 3usize; // node 3 never starts
        let keys: Vec<ed25519::PrivateKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            pks.clone(),
        )
        .await;
        network.start();

        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        // The agreed committee still names all n; only `present` of them run.
        let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let mut handles = Vec::with_capacity(present);
        for key in keys.iter().take(present) {
            let (tx, rx) = oracle
                .control(key.public_key())
                .register(0, quota)
                .await
                .unwrap();
            let (k, dset, pset) = (key.clone(), set.clone(), set.clone());
            // Shorter phase timeout: the missing member's slots time out each phase.
            let h = context.child("dkg").spawn(move |ctx| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: ctx,
                    my_key: k,
                    dealer_set: dset,
                    player_set: pset,
                    prior_share: None,
                    prior_att_share: None,
                    round: 0,
                    namespace: b"pso-fp-dkg-fault".to_vec(),
                    previous: None,
                    previous_att: None,
                    phase_timeout: Duration::from_secs(2),
                    agreement: LocalAgreement,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            });
            handles.push(h);
        }

        let mut results = Vec::with_capacity(present);
        for h in handles {
            results.push(
                h.await
                    .expect("dkg task joined")
                    .expect("dkg finalized despite absent node"),
            );
        }

        let pk_e = *results[0].sharing.public();
        for r in &results {
            assert_eq!(*r.sharing.public(), pk_e, "present nodes disagree on PK_e");
        }
        // The t=3 present shares must combine to a usable key.
        let t = results[0].sharing.required() as usize;
        assert_eq!(t, present, "expected t == present for n=4");
        let p = Suite::h1(b"PSO-FP-v1 dkg fault probe");
        let parts: Vec<_> = results
            .iter()
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&results[0].sharing, &parts).expect("combine t shards");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "key from quorum fails PK_e verification"
        );
    });
}

/// A test stand-in for the **management consensus** agreement (spec-0004 §5).
/// Real consensus replicates the canonical set through Simplex (no shared lock);
/// here a `Mutex` models that single replicated log: it records every node's
/// proposed set and returns the **first** as canonical to all — a faithful
/// "everyone learns the same agreed set" oracle for the seam.
#[derive(Clone, Default)]
struct SharedAgreement {
    /// The OPRF lane's agreement (the base round) — what every assertion below inspects.
    inner: Arc<Mutex<AgreementInner>>,
    /// The attestation lane's agreement (`att_round`), pinned on its own like the real log.
    att: Arc<Mutex<AgreementInner>>,
}

#[derive(Default)]
struct AgreementInner {
    submissions: Vec<QualifiedLogs<PsoFpV1>>,
    canonical: Option<QualifiedLogs<PsoFpV1>>,
}

impl SharedAgreement {
    /// A shared agreement PRE-PINNED with `canonical` — models resuming a round whose
    /// canonical set an earlier deployment (or another proposer) already settled on the
    /// consensus log: any submission is recorded but the pinned set always wins (S6).
    fn pinned(canonical: QualifiedLogs<PsoFpV1>) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AgreementInner {
                submissions: Vec::new(),
                canonical: Some(canonical),
            })),
            att: Arc::default(),
        }
    }
}

impl DkgAgreement for SharedAgreement {
    async fn agree(
        &self,
        round: u64,
        mine: QualifiedLogs<PsoFpV1>,
    ) -> Result<QualifiedLogs<PsoFpV1>, fp_state::management::AgreementError> {
        let lane = if round & fp_types::ATT_LANE_BIT == 0 {
            &self.inner
        } else {
            &self.att
        };
        let mut g = lane.lock().unwrap();
        g.submissions.push(mine.clone());
        Ok(g.canonical.get_or_insert(mine).clone())
    }
}

/// The DKG↔consensus seam (Inc 2, spec-0004 §5): each node proposes its qualified
/// set — every qualified dealer's identity + the **SHA-256 digest** of its signed
/// log — and finalizes over the canonical set the agreement returns. Because the
/// digest is content-addressed, every honest node that receives a given dealer's
/// log computes the **same** digest, so all `n` nodes submit the **identical**
/// `(dealer, digest)` set; consensus returns one canonical set; all finalize the
/// **same**, usable `PK_e` over exactly it. (Preventing a fork under a *Byzantine
/// equivocating* dealer needs fetch-by-digest — the next increment.)
#[test]
fn distributed_dkg_finalizes_over_agreed_qualified_set() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 4usize;
        let keys: Vec<ed25519::PrivateKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            pks.clone(),
        )
        .await;
        network.start();

        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let agreement = SharedAgreement::default();
        let mut handles = Vec::with_capacity(n);
        for key in &keys {
            let (tx, rx) = oracle
                .control(key.public_key())
                .register(0, quota)
                .await
                .unwrap();
            let (k, dset, pset, ag) = (key.clone(), set.clone(), set.clone(), agreement.clone());
            let h = context.child("dkg").spawn(move |ctx| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: ctx,
                    my_key: k,
                    dealer_set: dset,
                    player_set: pset,
                    prior_share: None,
                    prior_att_share: None,
                    round: 0,
                    namespace: b"pso-fp-dkg-agree".to_vec(),
                    previous: None,
                    previous_att: None,
                    phase_timeout: Duration::from_secs(10),
                    agreement: ag,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            });
            handles.push(h);
        }

        let mut results = Vec::with_capacity(n);
        for h in handles {
            results.push(
                h.await
                    .expect("dkg task joined")
                    .expect("dkg finalized over agreed set"),
            );
        }

        // (1) Every honest node proposed the *identical* qualified set — the digest
        //     is content-addressed, so cross-node agreement is well-defined.
        let inner = agreement.inner.lock().unwrap();
        assert_eq!(
            inner.submissions.len(),
            n,
            "every node should submit its set once"
        );
        let first = &inner.submissions[0];
        assert_eq!(first.len(), n, "happy path: all n dealers qualify");
        for s in &inner.submissions {
            assert_eq!(
                s, first,
                "honest nodes disagree on the (dealer, digest) set"
            );
        }
        // Sorted by dealer key (order-independent agreement).
        let mut sorted = first.clone();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(first, &sorted, "submitted set must be sorted by dealer key");
        // The canonical set consensus returned is that agreed set.
        assert_eq!(
            inner.canonical.as_ref(),
            Some(first),
            "canonical set must match the agreed submission"
        );
        drop(inner);

        // (2) All nodes finalized the same PK_e over the agreed set …
        let pk_e = *results[0].sharing.public();
        for r in &results {
            assert_eq!(
                *r.sharing.public(),
                pk_e,
                "nodes disagree on PK_e despite an agreed set"
            );
        }
        // (3) … and it is a usable threshold key (t shards combine, k_e never assembled).
        let t = results[0].sharing.required() as usize;
        let p = Suite::h1(b"PSO-FP-v1 dkg agreement probe");
        let parts: Vec<_> = results
            .iter()
            .take(t)
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&results[0].sharing, &parts).expect("combine t shards");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "agreed-set DKG key fails PK_e verification"
        );
    });
}

/// Drive the injection topology: 4 identities `{0,1,2,3}` where node 0 is a
/// non-ceremony **injector** that broadcasts `decoys` distinct fully-acked (selectable)
/// signed logs for its own key to the first `victim_count` honest nodes — plus variant 0's
/// `P`/`V` deal to every honest player, so a variant that qualifies is also finalizable
/// (post-propose-gate, an unfinalizable log can no longer qualify at all, and a selected
/// log recording a player's ack demands that player hold a view) — while nodes 1,2,3 run
/// honest [`Ceremony`]s through a shared agreement. Returns node 0's key, the agreed
/// qualified set, every node's proposal, and the honest results.
///
/// - `decoys == 1, victim_count == 3` ⇒ node 0 is a single selectable dealer that
///   **qualifies** (all see it) — the control that pins delivery.
/// - `decoys == 2, victim_count == 3` ⇒ node 0 **equivocates** and is excluded.
async fn run_injection_case(
    mut context: deterministic::Context,
    label: &'static str,
    decoys: usize,
    victim_count: usize,
) -> (
    ed25519::PublicKey,
    QualifiedLogs<Suite>,
    Vec<QualifiedLogs<Suite>>,
    Vec<DkgShare>,
) {
    let keys: Vec<ed25519::PrivateKey> = (0..4)
        .map(|_| ed25519::PrivateKey::random(&mut context))
        .collect();
    let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

    let (network, oracle) = Network::new_with_peers(
        context.child("net"),
        NetConfig {
            max_size: 1 << 20,
            disconnect_on_block: true,
            tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
            max_peers_per_set: commonware_utils::NZUsize!(64),
        },
        pks.clone(),
    )
    .await;
    network.start();
    let quota = Quota::per_second(NonZeroU32::MAX);
    let link = Link {
        latency: Duration::from_millis(10),
        jitter: Duration::from_millis(1),
        success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
    };
    for a in &pks {
        for b in &pks {
            if a != b {
                oracle
                    .add_link(a.clone(), b.clone(), link.clone())
                    .await
                    .unwrap();
            }
        }
    }

    let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
    let namespace = format!("pso-fp-dkg-inj-{label}").into_bytes();

    // `decoys` distinct fully-acked SELECTABLE logs for node 0's key (independent
    // polynomials ⇒ distinct commitments ⇒ distinct digests), each validly signed so
    // `SignedDealerLog::check` accepts it, each statically finalizable (full acks, zero
    // reveals) so the propose gate keeps it. Variant 0's deal (`P` + per-player `V`) is
    // delivered too, so the honest players hold a view for node 0 if it qualifies.
    let info: Info<Var, ed25519::PublicKey> = Info::new::<N3f1>(
        &namespace,
        0,
        None,
        Mode::NonZeroCounter,
        Reveal::V1,
        set.clone(),
        set.clone(),
    )
    .expect("info");
    let mut frames: Vec<Bytes> = Vec::with_capacity(decoys);
    let mut deal_frames: Vec<(ed25519::PublicKey, Bytes, Bytes)> = Vec::new();
    for v in 0..decoys {
        let (log, pub_msg, priv_msgs) = craft_log::<N3f1>(&info, &keys, 0, &[0, 1, 2, 3]);
        frames.push(dkg_frame(b'L', log.encode().as_ref()));
        if v == 0 {
            let p_frame = dkg_frame(b'P', pub_msg.encode().as_ref());
            deal_frames = priv_msgs
                .iter()
                .filter(|(ppk, _)| *ppk != pks[0])
                .map(|(ppk, pv)| {
                    (
                        ppk.clone(),
                        p_frame.clone(),
                        dkg_frame(b'V', pv.encode().as_ref()),
                    )
                })
                .collect();
        }
    }
    if decoys == 2 {
        assert_ne!(
            frames[0].as_ref(),
            frames[1].as_ref(),
            "the two equivocation variants must differ"
        );
    }
    let victims: Vec<ed25519::PublicKey> = pks[1..1 + victim_count].to_vec();

    // Byzantine injector on node 0's channel: spam variant 0's deal to every honest player
    // and every log variant to the victims from t≈0, so their demux buffers every variant
    // before they finalize.
    let (inj_tx, _inj_rx) = oracle
        .control(pks[0].clone())
        .register(0, quota)
        .await
        .unwrap();
    if !frames.is_empty() {
        context.child("byz").spawn(move |ctx| async move {
            let mut inj_tx = inj_tx;
            for _ in 0..80 {
                for (ppk, p_frame, v_frame) in &deal_frames {
                    inj_tx.send(Recipients::One(ppk.clone()), p_frame.clone(), false);
                    inj_tx.send(Recipients::One(ppk.clone()), v_frame.clone(), false);
                }
                for f in &frames {
                    inj_tx.send(Recipients::Some(victims.clone()), f.clone(), false);
                }
                ctx.sleep(Duration::from_millis(50)).await;
            }
        });
    }

    let agreement = SharedAgreement::default();
    let mut handles = Vec::with_capacity(3);
    for key in &keys[1..] {
        let (tx, rx) = oracle
            .control(key.public_key())
            .register(0, quota)
            .await
            .unwrap();
        let (k, dset, pset, ag, ns) = (
            key.clone(),
            set.clone(),
            set.clone(),
            agreement.clone(),
            namespace.clone(),
        );
        let h = context.child("dkg").spawn(move |ctx| {
            Ceremony {
                sender: tx,
                receiver: rx,
                context: ctx,
                my_key: k,
                dealer_set: dset,
                player_set: pset,
                prior_share: None,
                prior_att_share: None,
                round: 0,
                namespace: ns,
                previous: None,
                previous_att: None,
                phase_timeout: Duration::from_secs(1),
                agreement: ag,
                store: MemShareStore::default(),
                keep: 2,
                min_acks: 0,
            }
            .run()
        });
        handles.push(h);
    }
    let mut results = Vec::with_capacity(3);
    for h in handles {
        results.push(
            h.await
                .expect("dkg task joined")
                .expect("honest node finalized"),
        );
    }
    let inner = agreement.inner.lock().unwrap();
    let canonical = inner.canonical.clone().expect("canonical agreed");
    let submissions = inner.submissions.clone();
    drop(inner);
    (pks[0].clone(), canonical, submissions, results)
}

/// DKG equivocation defense (spec-0004 §5, Inc 3): a Byzantine dealer that
/// **equivocates** — signs two different logs for the round and broadcasts both —
/// is detected (≥2 variants land in a node's per-dealer multimap) and **excluded**
/// from every honest node's proposed qualified set. With the equivocator dropped
/// uniformly, all honest nodes finalize the **same** `PK_e` over the honest dealers
/// (no silent fork) and the threshold key stays usable. Recording an equivocated
/// variant would be unsound — `Player::finalize` pairs the selected commitment with
/// the player's *own* received share — so exclusion, not variant-selection, is the
/// sound policy.
///
/// A **control** case (one injected log ⇒ node 0 *qualifies*) pins the mechanism:
/// it proves the injector actually delivers and that the equivocation exclusion is
/// attributable to the *second* variant, not to node 0 being merely absent.
#[test]
fn distributed_dkg_excludes_equivocating_dealer() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|context| async move {
        // CONTROL: ONE injected log to ALL ⇒ node 0 is a single-variant dealer that
        // QUALIFIES. If the injector failed to deliver, node 0 would be absent and
        // this would be `3` — so the assertion positively proves delivery and that
        // a single variant is NOT excluded.
        let (n0, canon1, _subs1, _res1) =
            run_injection_case(context.child("ctrl"), "ctrl", 1, 3).await;
        assert_eq!(
            canon1.len(),
            4,
            "a single injected log must qualify the dealer (delivery + single-variant path)"
        );
        assert!(
            canon1.iter().any(|(pk, _)| *pk == n0),
            "the single-variant dealer must appear in the qualified set"
        );

        // EQUIVOCATION: TWO conflicting logs to ALL ⇒ node 0 is detected (≥2
        // variants) and EXCLUDED. Same topology/injector — only the second variant
        // differs — so the exclusion is attributable to equivocation, not absence.
        let (e0, canon2, subs2, res2) =
            run_injection_case(context.child("equiv"), "equiv", 2, 3).await;
        assert_eq!(
            canon2.len(),
            3,
            "an equivocating dealer (≥2 variants) must be excluded"
        );
        assert!(
            canon2.iter().all(|(pk, _)| *pk != e0),
            "the equivocator must not appear in the qualified set"
        );
        for s in &subs2 {
            assert_eq!(
                *s, canon2,
                "every honest node must exclude the equivocator identically"
            );
        }

        // No fork: all honest nodes agree on PK_e …
        let pk_e = *res2[0].sharing.public();
        for r in &res2 {
            assert_eq!(
                *r.sharing.public(),
                pk_e,
                "honest nodes forked under equivocation"
            );
        }
        // … and the honest-only threshold key is still usable (t=3 shards combine).
        let t = res2[0].sharing.required() as usize;
        assert_eq!(t, 3, "expected t=3 for n=4");
        let p = Suite::h1(b"PSO-FP-v1 dkg equivocation probe");
        let parts: Vec<_> = res2
            .iter()
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&res2[0].sharing, &parts).expect("combine t shards");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "honest-only DKG key fails PK_e verification"
        );
    });
}

/// DKG fetch-by-digest (spec-0004 §5, Inc 3b): when consensus pins a dealer log a
/// node never received, the node **fetches it by digest** from a peer that holds it
/// rather than finalizing over fewer dealers and forking.
///
/// Node 0 deals a **genuinely selectable** log (it sends `P`+`V` to every player,
/// so all hold a consistent view and node 0 CONTRIBUTES to `PK_e`), but its `log`
/// is delivered only to nodes 1,2 — not node 3. Nodes 1,2 gather the full 4-dealer
/// set and finish early, so they win the first-submission agreement and node 0 is
/// in the canonical set. Node 3 (which proposed only `{1,2,3}`, never having node
/// 0's log) must **fetch** it to finalize over the agreed set. Because node 0's
/// contribution is load-bearing, `{0,1,2,3}` and `{1,2,3}` yield *different*
/// `PK_e`, so the fetcher converging with nodes 1,2 proves the fetch succeeded —
/// disabling the responder makes this test fork/fail.
#[test]
fn distributed_dkg_fetches_missing_agreed_log() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let keys: Vec<ed25519::PrivateKey> = (0..4)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            pks.clone(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let namespace = b"pso-fp-dkg-fetch".to_vec();
        let info: Info<Var, ed25519::PublicKey> = Info::new::<N3f1>(
            &namespace,
            0,
            None,
            Mode::NonZeroCounter,
            Reveal::V1,
            set.clone(),
            set.clone(),
        )
        .expect("info");

        // Build node 0's SELECTABLE log offline: deal, then have every player ack it
        // (0 reveals ⇒ passes `check_dealer_log`, so it enters the finalized key).
        let (mut dealer0, pub0, privs0) = Dealer::<Var, ed25519::PrivateKey>::start::<N3f1>(
            csprng(),
            info.clone(),
            keys[0].clone(),
            None,
        )
        .expect("node 0 deal");
        for (ppk, priv_p) in &privs0 {
            let key_p = keys
                .iter()
                .find(|k| k.public_key() == *ppk)
                .expect("player key")
                .clone();
            let mut player_p =
                Player::<Var, ed25519::PrivateKey>::new(info.clone(), key_p).expect("player new");
            if let Ok(Some(ack)) =
                player_p.dealer_message::<N3f1>(pks[0].clone(), pub0.clone(), priv_p.clone())
            {
                let _ = dealer0.receive_player_ack(ppk.clone(), ack);
            }
        }
        let log0: SignedDealerLog<Var, ed25519::PrivateKey> = dealer0.finalize::<N3f1>();

        let mk = |tag: u8, bytes: &[u8]| -> Bytes {
            let mut b = vec![tag];
            b.extend_from_slice(bytes);
            Bytes::from(b)
        };
        let p_frame = mk(b'P', pub0.encode().as_ref());
        let v_frames: Vec<(ed25519::PublicKey, Bytes)> = privs0
            .iter()
            .filter(|(ppk, _)| *ppk != pks[0])
            .map(|(ppk, pv)| (ppk.clone(), mk(b'V', pv.encode().as_ref())))
            .collect();
        let l0_frame = mk(b'L', log0.encode().as_ref());
        let all_players = vec![pks[1].clone(), pks[2].clone(), pks[3].clone()];
        let holders = vec![pks[1].clone(), pks[2].clone()]; // node 0's LOG goes only to 1,2

        // Node 0 injector: deal (P+V) to every player so they hold a view, but send
        // the LOG only to nodes 1,2 — node 3 must fetch it.
        let (inj_tx, _inj_rx) = oracle
            .control(pks[0].clone())
            .register(0, quota)
            .await
            .unwrap();
        context.child("byz").spawn(move |ctx| async move {
            let mut inj_tx = inj_tx;
            for _ in 0..80 {
                inj_tx.send(
                    Recipients::Some(all_players.clone()),
                    p_frame.clone(),
                    false,
                );
                for (ppk, vf) in &v_frames {
                    inj_tx.send(Recipients::One(ppk.clone()), vf.clone(), false);
                }
                inj_tx.send(Recipients::Some(holders.clone()), l0_frame.clone(), false);
                ctx.sleep(Duration::from_millis(50)).await;
            }
        });

        let agreement = SharedAgreement::default();
        let mut handles = Vec::with_capacity(3);
        for key in &keys[1..] {
            let (tx, rx) = oracle
                .control(key.public_key())
                .register(0, quota)
                .await
                .unwrap();
            let (k, dset, pset, ag, ns) = (
                key.clone(),
                set.clone(),
                set.clone(),
                agreement.clone(),
                namespace.clone(),
            );
            let h = context.child("dkg").spawn(move |ctx| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: ctx,
                    my_key: k,
                    dealer_set: dset,
                    player_set: pset,
                    prior_share: None,
                    prior_att_share: None,
                    round: 0,
                    namespace: ns,
                    previous: None,
                    previous_att: None,
                    phase_timeout: Duration::from_secs(1),
                    agreement: ag,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            });
            handles.push(h);
        }
        let mut results = Vec::with_capacity(3);
        for h in handles {
            results.push(
                h.await
                    .expect("dkg task joined")
                    .expect("honest node finalized (fetched node 0's log)"),
            );
        }

        let inner = agreement.inner.lock().unwrap();
        let canonical = inner.canonical.clone().expect("canonical agreed");
        let submissions = inner.submissions.clone();
        drop(inner);

        // Nodes 1,2 gathered node 0's selectable log early and pinned the full set …
        assert_eq!(
            canonical.len(),
            4,
            "nodes 1,2 pin the full 4-dealer set incl. node 0"
        );
        assert!(
            canonical.iter().any(|(pk, _)| *pk == pks[0]),
            "node 0 must be in the agreed set"
        );
        // … and the fetcher proposed WITHOUT node 0 (it never received the log).
        assert!(
            submissions
                .iter()
                .any(|s| s.len() == 3 && s.iter().all(|(pk, _)| *pk != pks[0])),
            "expected the fetcher to have proposed only {{1,2,3}}",
        );

        // No fork: all three converge. Node 0 is load-bearing (selectable), so a
        // fetcher that did NOT fetch would finalize over {1,2,3} and diverge — equal
        // PK_e across a node that proposed {1,2,3} and nodes that proposed {0,1,2,3}
        // is only possible if the fetch delivered node 0's log.
        let pk_e = *results[0].sharing.public();
        for r in &results {
            assert_eq!(
                *r.sharing.public(),
                pk_e,
                "the fetcher failed to fetch and forked"
            );
        }
        let t = results[0].sharing.required() as usize;
        assert_eq!(t, 3, "expected t=3 for n=4");
        let p = Suite::h1(b"PSO-FP-v1 dkg fetch probe");
        let parts: Vec<_> = results
            .iter()
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&results[0].sharing, &parts).expect("combine t shards");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "fetched-set DKG key fails PK_e verification"
        );
    });
}

/// A test agreement that always fails AFTER the ceremony's propose choke point ran — the
/// realistic shape of the pinned-retry defect's first attempt: the consensus plane settled
/// (peers pinned the canonical set) but THIS node's driver timed out learning it, so its
/// round fails after its gathered logs were persisted but before fetch/finalize.
#[derive(Clone)]
struct FailAgreement;

impl DkgAgreement for FailAgreement {
    async fn agree(
        &self,
        round: u64,
        _mine: QualifiedLogs<PsoFpV1>,
    ) -> Result<QualifiedLogs<PsoFpV1>, fp_state::management::AgreementError> {
        Err(fp_state::management::AgreementError::Timeout(round))
    }
}

/// The pinned-round retry defect dies (dkg durability, tests (i) + (ii)): a round whose
/// agreement is pinned is completable — and servable — from durable transcripts.
///
/// Topology: dealers `{0,1,2,3}`, players `{0..6}` (7). Nodes 5 and 6 have **no outgoing
/// links** in attempt 1: they receive every deal and every log but their acks never arrive,
/// so every dealer's log records them as *reveals* (2 reveals = `f` for n=7 — the logs stay
/// valid). Nodes 0–4 complete and pin the canonical 4-dealer set; nodes 5 and 6 persist
/// their gathered logs at the propose choke point, then fail their round with an agreement
/// timeout — the exact first-attempt shape of the defect (`AgreeQualifiedLogs` pinned, round
/// failed, round memory gone).
///
/// The retry (attempt 2) runs ONLY nodes 5 and 6 — every peer's ceremony has long returned,
/// so the old serve-grace window is gone and nothing would be fetchable in the old world:
///
/// * **(i) node 5 retries with the SAME store**: it gathers nothing (no dealers are
///   running), proposes nothing, the agreement returns the pinned set, and the ceremony
///   seeds all 4 pinned logs from its own durable transcripts — no fetch, empty view,
///   share recovered from the logs' reveals of node 5.
/// * **(ii) node 6 retries with a WIPED store** (fresh medium): it must fetch all 4 pinned
///   digests from node 5 — whose attempt-2 memory is EMPTY (it gathered nothing), so every
///   reply is served from node 5's durable store — and each fetched log is persisted on
///   receipt (node 6's store ends the round holding the full transcript).
///
/// Both retried shares must be CORRECT, not merely returned: they must combine with the
/// attempt-1 committee's shares to a `σ` that verifies against the attempt-1 `PK_e` (a
/// share finalized against anything but the pinned commitments would fail this). And both
/// ceremonies must have persisted their completed share for the round's
/// `(epoch, generation)` before returning (the structural persist-inside-run guarantee).
#[test]
fn dkg_pinned_round_retry_completes_from_durable_transcripts() {
    let executor = deterministic::Runner::timed(Duration::from_secs(240));
    executor.start(|mut context| async move {
        let n = 7usize;
        let keys: Vec<ed25519::PrivateKey> =
            (0..n).map(|_| ed25519::PrivateKey::random(&mut context)).collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig { max_size: 1 << 20, disconnect_on_block: true, tracked_peer_sets: NonZeroUsize::new(1).unwrap(), max_peers_per_set: commonware_utils::NZUsize!(64) },
            pks.clone(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link { latency: Duration::from_millis(10), jitter: Duration::from_millis(1), success_rate: commonware_utils::Probability::new(1, 1).unwrap() };
        // Full mesh among 0..=4; nodes 5 and 6 get INCOMING links only (their sends vanish,
        // like a peer whose acks die on a saturated channel).
        for a in 0..n {
            for b in 0..n {
                if a != b && a <= 4 {
                    oracle.add_link(pks[a].clone(), pks[b].clone(), link.clone()).await.unwrap();
                }
            }
        }

        let dealer_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks[0..4].iter().cloned());
        let player_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let namespace = b"pso-fp-dkg-durable".to_vec();
        // The packed key_round(epoch = 7, generation = 1): the ceremony's persist-inside-run
        // must unpack it back to (7, 1).
        let round = (7u64 << 32) | 1;
        let timeout = Duration::from_secs(2);
        let agreement = SharedAgreement::default();
        let stores: Vec<MemShareStore> = (0..n).map(|_| MemShareStore::default()).collect();

        // ----- Attempt 1 -----
        let mut ok_handles = Vec::new();
        for i in 0..5 {
            let (tx, rx) = oracle.control(pks[i].clone()).register(0, quota).await.unwrap();
            let (k, ds, ps, ns, ag, st) = (
                keys[i].clone(),
                dealer_set.clone(),
                player_set.clone(),
                namespace.clone(),
                agreement.clone(),
                stores[i].clone(),
            );
            // A non-dealer skips phases 1/3, so its gather window opens one phase earlier
            // than the dealers' log broadcasts (which wait the full ack deadline on the
            // mute nodes 5/6) — give it a longer per-phase deadline so its gather spans
            // them, as a real deployment's generous phase budget does.
            let node_timeout = if i >= 4 { 2 * timeout } else { timeout };
            ok_handles.push(context.child("a1").spawn(move |c| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: c,
                    my_key: k,
                    dealer_set: ds,
                    player_set: ps,
                    prior_share: None,
                    prior_att_share: None,
                    round,
                    namespace: ns,
                    previous: None,
                    previous_att: None,
                    phase_timeout: node_timeout,
                    agreement: ag,
                    store: st,
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            }));
        }
        // Nodes 5 and 6: longer phase deadlines (their gather must outlast the dealers'
        // full ack wait), agreement fails AFTER the choke-point persist.
        let mut failed_handles = Vec::new();
        for i in 5..7 {
            let (tx, rx) = oracle.control(pks[i].clone()).register(0, quota).await.unwrap();
            let (k, ds, ps, ns, st) = (
                keys[i].clone(),
                dealer_set.clone(),
                player_set.clone(),
                namespace.clone(),
                stores[i].clone(),
            );
            failed_handles.push(context.child("a1f").spawn(move |c| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: c,
                    my_key: k,
                    dealer_set: ds,
                    player_set: ps,
                    prior_share: None,
                    prior_att_share: None,
                    round,
                    namespace: ns,
                    previous: None,
                    previous_att: None,
                    phase_timeout: 2 * timeout,
                    agreement: FailAgreement,
                    store: st,
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            }));
        }
        let mut committee: Vec<DkgShare> = Vec::new();
        for h in ok_handles {
            committee.push(h.await.expect("attempt-1 task joined").expect("attempt-1 committee node ok"));
        }
        let pk_e = *committee[0].sharing.public();
        for r in &committee {
            assert_eq!(*r.sharing.public(), pk_e, "attempt-1 committee disagrees on PK_e");
        }
        for h in failed_handles {
            match h.await.expect("attempt-1 task joined") {
                Ok(_) => panic!("nodes 5/6 must fail attempt 1"),
                Err(err) => {
                    assert!(matches!(err, DkgError::Agreement(_)), "expected an agreement failure, got: {err}")
                }
            }
        }
        // The defect's precondition, now survivable: the agreement pinned 4 dealers while
        // the failed nodes hold the 4 pinned transcripts DURABLY (choke-point persist).
        let canonical = agreement.inner.lock().unwrap().canonical.clone().expect("attempt 1 pinned a set");
        assert_eq!(canonical.len(), 4, "the full dealer set must be pinned");
        assert_eq!(stores[5].log_count(round), 4, "node 5 must hold every pinned transcript durably");
        assert_eq!(stores[6].log_count(round), 4, "node 6 persisted at the choke point too");
        assert!(stores[5].persisted_shares().is_empty(), "no completed share may be persisted by a failed round");

        // ----- Attempt 2: only the failed nodes retry; the committee's rounds are gone -----
        // Restore the missing links (the transient fault healed).
        for a in 5..7 {
            for b in 0..n {
                if a != b {
                    oracle.add_link(pks[a].clone(), pks[b].clone(), link.clone()).await.unwrap();
                }
            }
        }
        let mut retry_handles = Vec::new();
        for (i, store) in [(5usize, stores[5].clone()), (6, MemShareStore::default())] {
            // Re-register the retry on a fresh channel id: attempt 1's readers are gone.
            let (tx, rx) = oracle.control(pks[i].clone()).register(1, quota).await.unwrap();
            let (k, ds, ps, ns, ag) = (
                keys[i].clone(),
                dealer_set.clone(),
                player_set.clone(),
                namespace.clone(),
                agreement.clone(),
            );
            retry_handles.push((i, store.clone(), context.child("a2").spawn(move |c| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: c,
                    my_key: k,
                    dealer_set: ds,
                    player_set: ps,
                    prior_share: None,
                    prior_att_share: None,
                    round,
                    namespace: ns,
                    previous: None,
                    previous_att: None,
                    phase_timeout: timeout,
                    agreement: ag,
                    store,
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            })));
        }
        let mut retried: Vec<(usize, MemShareStore, DkgShare)> = Vec::new();
        for (i, store, h) in retry_handles {
            let share = h
                .await
                .expect("retry task joined")
                .unwrap_or_else(|e| panic!("node {i}'s pinned-round retry must complete from durable transcripts: {e}"));
            retried.push((i, store, share));
        }

        for (i, store, share) in &retried {
            // Correct key, not just any key: the retry finalized over the PINNED transcripts.
            assert_eq!(*share.sharing.public(), pk_e, "node {i}'s retry diverged from the pinned PK_e");
            // (e) persist-inside-run: the completed share is durable for the unpacked
            // (epoch, generation) before `run` returned it.
            assert_eq!(store.persisted_shares(), vec![(7u32, 1u32)], "node {i} must persist its share inside run()");
            // Transcript convergence: after a completed retry, both nodes hold the full
            // pinned transcript durably — node 6's arrived via fetch → persist-on-receipt.
            assert_eq!(store.log_count(round), 4, "node {i} must hold the pinned transcripts");
        }

        // The retried shares are REAL members of the attempt-1 sharing: t = quorum(7) = 5
        // shards — three attempt-1 committee shares plus BOTH retried shares — combine to a
        // σ that verifies against the attempt-1 PK_e. A share recovered against anything
        // but the pinned commitments would fail here.
        let t = committee[0].sharing.required() as usize;
        assert_eq!(t, 5, "expected quorum 5 for n=7");
        let p = Suite::h1(b"PSO-FP-v1 durable-retry probe");
        let mut parts: Vec<_> = committee.iter().take(3).map(|r| Suite::node_eval(&r.share, &p)).collect();
        parts.push(Suite::node_eval(&retried[0].2.share, &p));
        parts.push(Suite::node_eval(&retried[1].2.share, &p));
        let sigma = Suite::combine(&committee[0].sharing, &parts).expect("combine quorum with retried shares");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "retried shares do not belong to the pinned sharing — the retry finalized a divergent key"
        );
    });
}

/// The propose choke point (dkg durability, test (iii)): an agreement can only pin digests
/// whose bytes the proposer holds durably — a node whose transcript medium cannot persist
/// REFUSES to propose (fails the round loudly with a persistence error, BEFORE the
/// agreement is ever invoked), while the rest of the committee completes without it.
#[test]
fn dkg_agreement_refuses_without_durable_logs() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let n = 3usize;
        let keys: Vec<ed25519::PrivateKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();

        let (network, oracle) = Network::new_with_peers(
            context.child("net"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            pks.clone(),
        )
        .await;
        network.start();
        let quota = Quota::per_second(NonZeroU32::MAX);
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for a in &pks {
            for b in &pks {
                if a != b {
                    oracle
                        .add_link(a.clone(), b.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let round = 2u64 << 32; // key_round(epoch = 2, generation = 0)
        let agreement = SharedAgreement::default();
        let mut handles = Vec::with_capacity(n);
        for (i, key) in keys.iter().enumerate() {
            let (tx, rx) = oracle
                .control(key.public_key())
                .register(0, quota)
                .await
                .unwrap();
            // Node 0's transcript medium is broken; its round must die at the choke point.
            let store = if i == 0 {
                MemShareStore::failing()
            } else {
                MemShareStore::default()
            };
            let (k, dset, pset, ag) = (key.clone(), set.clone(), set.clone(), agreement.clone());
            let h = context.child("dkg").spawn(move |ctx| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: ctx,
                    my_key: k,
                    dealer_set: dset,
                    player_set: pset,
                    prior_share: None,
                    prior_att_share: None,
                    round,
                    namespace: b"pso-fp-dkg-choke".to_vec(),
                    previous: None,
                    previous_att: None,
                    phase_timeout: Duration::from_secs(2),
                    agreement: ag,
                    store,
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            });
            handles.push(h);
        }
        let mut results = Vec::new();
        for (i, h) in handles.into_iter().enumerate() {
            results.push((i, h.await.expect("dkg task joined")));
        }

        // Node 0 failed loudly with a persistence error …
        match &results[0].1 {
            Ok(_) => panic!("node 0 must refuse to propose without durable logs"),
            Err(err) => {
                assert!(
                    matches!(err, DkgError::Persistence(_)),
                    "expected a persistence failure, got: {err}"
                )
            }
        }
        // … and NEVER submitted a proposal: the agreement saw only the two healthy nodes.
        let inner = agreement.inner.lock().unwrap();
        assert_eq!(
            inner.submissions.len(),
            2,
            "the broken-store node must not reach the agreement"
        );
        assert_eq!(
            inner.canonical.as_ref().map(|c| c.len()),
            Some(3),
            "the healthy nodes still pin all 3 dealers"
        );
        drop(inner);

        // The healthy nodes converge without node 0's participation in the agreement.
        let ok: Vec<&DkgShare> = results[1..]
            .iter()
            .map(|(_, r)| r.as_ref().expect("healthy node ok"))
            .collect();
        assert_eq!(
            ok[0].sharing.public(),
            ok[1].sharing.public(),
            "healthy nodes disagree on PK_e"
        );
    });
}

/// Spawn one full-committee [`Ceremony`] per identity on `channel` (everyone deals and
/// plays), all through the one `agreement` and their per-node `stores`, and collect every
/// node's result — successes AND failures, since the degraded cases assert on the exact
/// error. `timeouts` is per node: a muted node's phases run AHEAD of the connected
/// dealers' (their deal/ack waits burn full deadlines its own phases don't), so it needs
/// the longer budget a real deployment's generous phase windows give (the same skew the
/// pinned-retry test absorbs the same way).
#[allow(clippy::too_many_arguments)]
async fn run_committee_round(
    context: &mut deterministic::Context,
    oracle: &SimOracle,
    keys: &[ed25519::PrivateKey],
    namespace: &[u8],
    round: u64,
    channel: u64,
    agreement: SharedAgreement,
    stores: &[MemShareStore],
    timeouts: &[Duration],
) -> Vec<Result<DkgShare, DkgError>> {
    let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(keys.iter().map(|k| k.public_key()));
    let quota = Quota::per_second(NonZeroU32::MAX);
    let mut handles = Vec::with_capacity(keys.len());
    for ((key, store), &timeout) in keys.iter().zip(stores).zip(timeouts) {
        let (tx, rx) = oracle
            .control(key.public_key())
            .register(channel, quota)
            .await
            .unwrap();
        let (k, ds, ps, ns, ag, st) = (
            key.clone(),
            set.clone(),
            set.clone(),
            namespace.to_vec(),
            agreement.clone(),
            store.clone(),
        );
        handles.push(context.child("dkg").spawn(move |c| {
            Ceremony {
                sender: tx,
                receiver: rx,
                context: c,
                my_key: k,
                dealer_set: ds,
                player_set: ps,
                prior_share: None,
                prior_att_share: None,
                round,
                namespace: ns,
                previous: None,
                previous_att: None,
                phase_timeout: timeout,
                agreement: ag,
                store: st,
                keep: 2,
                min_acks: 0,
            }
            .run()
        }));
    }
    let mut out = Vec::with_capacity(keys.len());
    for h in handles {
        out.push(h.await.expect("dkg task joined"));
    }
    out
}

/// The propose gate drops a Byzantine statically-unfinalizable log (dkg residual 1, test
/// (i), Byzantine shape): node 0 injects ONE fully-signed log whose `Ok` results carry
/// **2 reveals > f = 1** — the shape only a Byzantine dealer can produce, since an honest
/// dealer omits its results past `f` (crafted here via [`Lax`]). Every honest node gathers
/// it as node 0's single variant (delivery of a single injected selectable log is pinned by
/// [`distributed_dkg_excludes_equivocating_dealer`]'s control case on the same topology)
/// but the propose gate drops it, so it is **gathered yet never proposed**: the honest
/// nodes pin `{1,2,3}` — still at the finalize floor, so no refusal — and complete.
///
/// Also pins the classifier itself on all three offline-craftable shapes: Byzantine
/// `Ok`-results with > `f` reveals, the honest omitted-results marker, and a selectable
/// full-ack log.
#[test]
fn dkg_propose_drops_byzantine_unfinalizable_log() {
    let executor = deterministic::Runner::timed(Duration::from_secs(120));
    executor.start(|mut context| async move {
        let keys: Vec<ed25519::PrivateKey> = (0..4)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();
        let oracle = sim_network(&mut context, &pks).await;
        link_all(&oracle, &pks).await;
        let set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let namespace = b"pso-fp-dkg-unfinalizable".to_vec();
        let info: Info<Var, ed25519::PublicKey> = Info::new::<N3f1>(
            &namespace,
            0,
            None,
            Mode::NonZeroCounter,
            Reveal::V1,
            set.clone(),
            set.clone(),
        )
        .expect("info");

        // The Byzantine log: acks from {0,1}, REVEALS for {2,3} — 2 > f = 1, kept as `Ok`
        // results only because it was finalized under the lax crafting model.
        let (byz_log, _, _) = craft_log::<Lax>(&info, &keys, 0, &[0, 1]);
        let (_, byz) = byz_log
            .clone()
            .check(&info)
            .expect("crafted log verifies for the round");
        assert_eq!(
            log_unfinalizable(&byz, &set),
            Some(Unfinalizable::TooManyReveals {
                reveals: 2,
                max_reveals: 1
            }),
            "the classifier must reject a >f-reveal Ok-results log"
        );
        // The honest sibling shapes, for the classifier's other arms (offline only).
        let (ok_log, _, _) = craft_log::<N3f1>(&info, &keys, 1, &[0, 1, 2, 3]);
        let (_, ok) = ok_log.check(&info).expect("full-ack log verifies");
        assert_eq!(
            log_unfinalizable(&ok, &set),
            None,
            "a full-ack log is finalizable"
        );
        let (marker_log, _, _) = craft_log::<N3f1>(&info, &keys, 2, &[2]);
        let (_, marker) = marker_log.check(&info).expect("marker log verifies");
        assert_eq!(
            log_unfinalizable(&marker, &set),
            Some(Unfinalizable::ResultsOmitted),
            "an honest dealer past f reveals omits its results — also unfinalizable"
        );

        // Inject the Byzantine log to every honest node from t≈0.
        let quota = Quota::per_second(NonZeroU32::MAX);
        let l_frame = dkg_frame(b'L', byz_log.encode().as_ref());
        let honest: Vec<ed25519::PublicKey> = pks[1..].to_vec();
        let (inj_tx, _inj_rx) = oracle
            .control(pks[0].clone())
            .register(0, quota)
            .await
            .unwrap();
        context.child("byz").spawn(move |ctx| async move {
            let mut inj_tx = inj_tx;
            for _ in 0..80 {
                inj_tx.send(Recipients::Some(honest.clone()), l_frame.clone(), false);
                ctx.sleep(Duration::from_millis(50)).await;
            }
        });

        let agreement = SharedAgreement::default();
        let mut handles = Vec::with_capacity(3);
        for key in &keys[1..] {
            let (tx, rx) = oracle
                .control(key.public_key())
                .register(0, quota)
                .await
                .unwrap();
            let (k, dset, pset, ag, ns) = (
                key.clone(),
                set.clone(),
                set.clone(),
                agreement.clone(),
                namespace.clone(),
            );
            handles.push(context.child("dkg").spawn(move |ctx| {
                Ceremony {
                    sender: tx,
                    receiver: rx,
                    context: ctx,
                    my_key: k,
                    dealer_set: dset,
                    player_set: pset,
                    prior_share: None,
                    prior_att_share: None,
                    round: 0,
                    namespace: ns,
                    previous: None,
                    previous_att: None,
                    phase_timeout: Duration::from_secs(1),
                    agreement: ag,
                    store: MemShareStore::default(),
                    keep: 2,
                    min_acks: 0,
                }
                .run()
            }));
        }
        let mut results = Vec::with_capacity(3);
        for h in handles {
            results.push(
                h.await
                    .expect("dkg task joined")
                    .expect("honest node finalized"),
            );
        }

        // Gathered but NOT proposed: every honest proposal — and the pinned set — is
        // exactly the three honest dealers; the Byzantine unfinalizable log never entered
        // an agreement.
        let inner = agreement.inner.lock().unwrap();
        let canonical = inner.canonical.clone().expect("canonical agreed");
        assert_eq!(
            canonical.len(),
            3,
            "the unfinalizable dealer must be dropped from the pin"
        );
        assert!(
            canonical.iter().all(|(pk, _)| *pk != pks[0]),
            "the Byzantine dealer must not be pinned"
        );
        assert_eq!(inner.submissions.len(), 3, "every honest node proposed");
        for s in &inner.submissions {
            assert_eq!(
                s.len(),
                3,
                "an unfinalizable gathered log leaked into a proposal"
            );
            assert!(
                s.iter().all(|(pk, _)| *pk != pks[0]),
                "node 0's log leaked into a proposal"
            );
        }
        drop(inner);

        // No fork, and the honest-only threshold key is usable.
        let pk_e = *results[0].sharing.public();
        for r in &results {
            assert_eq!(*r.sharing.public(), pk_e, "honest nodes forked");
        }
        let t = results[0].sharing.required() as usize;
        assert_eq!(t, 3, "expected t=3 for n=4");
        let p = Suite::h1(b"PSO-FP-v1 dkg unfinalizable probe");
        let parts: Vec<_> = results
            .iter()
            .map(|r| Suite::node_eval(&r.share, &p))
            .collect();
        let sigma = Suite::combine(&results[0].sharing, &parts).expect("combine t shards");
        assert!(
            Suite::verify_combined(&pk_e, &p, &sigma),
            "honest-only key fails PK_e verification"
        );
    });
}

/// The propose-refusal gate (dkg residual 1, tests (i) table + (ii)): a table over `n = 4`
/// with `0 / 1 / 2` players MUTED — incoming links only, so deals and logs reach them but
/// their acks and logs vanish outbound. The deal re-send fix cannot heal a dead return
/// path, so this reaches the degraded gather deterministically (the "resend fix bypassed /
/// drops injected" shape):
///
/// * **0 muted** — control: all complete, the full 4-dealer set pins.
/// * **1 muted** — each connected dealer's log carries exactly `f = 1` reveal (still
///   finalizable); the muted dealer's own log carries 3 > `f` and is **gathered by the
///   muted node itself but never proposed**: every submission is the 3 connected dealers,
///   that set pins, and ALL FOUR nodes complete (the muted player's share rides its own
///   view / the pinned reveals).
/// * **2 muted** — every dealer log in every gather is statically unfinalizable (the
///   connected dealers' logs carry 2 > `f` reveals, so their own finalize emits the
///   omitted-results marker), dropping every candidate: the round FAILS CLEANLY at propose
///   on every node ([`DkgError::ProposeRefused`]) with **nothing pinned, nothing
///   submitted, nothing persisted** — and a healthy retry of the same round id (links
///   healed) then pins a fresh full set and completes.
#[test]
fn dkg_degraded_round_refuses_to_propose_then_heals() {
    let executor = deterministic::Runner::timed(Duration::from_secs(240));
    executor.start(|context| async move {
        for muted in [0usize, 1, 2] {
            let label = match muted {
                0 => "case0",
                1 => "case1",
                _ => "case2",
            };
            let mut cctx = context.child(label);
            let n = 4usize;
            let keys: Vec<ed25519::PrivateKey> = (0..n)
                .map(|_| ed25519::PrivateKey::random(&mut cctx))
                .collect();
            let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();
            let oracle = sim_network(&mut cctx, &pks).await;
            // Outgoing links only for the CONNECTED nodes: the last `muted` nodes receive
            // everything but their sends vanish.
            let link = Link {
                latency: Duration::from_millis(10),
                jitter: Duration::from_millis(1),
                success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
            };
            for a in 0..n {
                for b in 0..n {
                    if a != b && a < n - muted {
                        oracle
                            .add_link(pks[a].clone(), pks[b].clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }
            let agreement = SharedAgreement::default();
            let stores: Vec<MemShareStore> = (0..n).map(|_| MemShareStore::default()).collect();
            let round = (11u64 << 32) | muted as u64;
            let namespace = format!("pso-fp-dkg-degraded-{muted}").into_bytes();
            let timeout = Duration::from_secs(2);
            // Muted nodes run ahead of the connected dealers (see `run_committee_round`) —
            // give them the doubled budget so their gather window spans the slow logs.
            let timeouts: Vec<Duration> = (0..n)
                .map(|i| if i >= n - muted { 2 * timeout } else { timeout })
                .collect();
            let results = run_committee_round(
                &mut cctx,
                &oracle,
                &keys,
                &namespace,
                round,
                0,
                agreement.clone(),
                &stores,
                &timeouts,
            )
            .await;

            match muted {
                0 | 1 => {
                    for (i, r) in results.iter().enumerate() {
                        assert!(
                            r.is_ok(),
                            "case muted={muted}: node {i} must complete: {:?}",
                            r.as_ref().err()
                        );
                    }
                    let inner = agreement.inner.lock().unwrap();
                    let canonical = inner.canonical.clone().expect("a set must pin");
                    let expected = n - muted;
                    assert_eq!(
                        canonical.len(),
                        expected,
                        "case muted={muted}: wrong pinned set size"
                    );
                    if muted == 1 {
                        // The muted dealer's own >f-reveal log was gathered (it ingests its
                        // own log locally) but never proposed — by anyone, itself included.
                        assert_eq!(inner.submissions.len(), n, "all four nodes must propose");
                        for s in &inner.submissions {
                            assert_eq!(s.len(), 3, "a >f-reveal log leaked into a proposal");
                            assert!(
                                s.iter().all(|(pk, _)| *pk != pks[3]),
                                "the muted dealer must not be proposed"
                            );
                        }
                        assert!(
                            canonical.iter().all(|(pk, _)| *pk != pks[3]),
                            "the muted dealer must not be pinned"
                        );
                    }
                    drop(inner);
                    let pk_e = *results[0].as_ref().unwrap().sharing.public();
                    for r in &results {
                        assert_eq!(
                            *r.as_ref().unwrap().sharing.public(),
                            pk_e,
                            "case muted={muted}: fork"
                        );
                    }
                }
                _ => {
                    // Every node refuses at the propose choke point — loud, retryable,
                    // NOTHING pinned/submitted/persisted (the fail-clean half of (ii)).
                    for (i, r) in results.iter().enumerate() {
                        match r {
                            Ok(_) => panic!("node {i} must refuse to propose a degraded round"),
                            Err(err) => assert!(
                                matches!(err, DkgError::ProposeRefused(_)),
                                "node {i}: expected a propose refusal, got: {err}"
                            ),
                        }
                    }
                    {
                        let inner = agreement.inner.lock().unwrap();
                        assert!(
                            inner.submissions.is_empty(),
                            "a refused round must not reach the agreement"
                        );
                        assert!(
                            inner.canonical.is_none(),
                            "a refused round must pin nothing"
                        );
                    }
                    for (i, store) in stores.iter().enumerate() {
                        assert_eq!(
                            store.log_count(round),
                            0,
                            "node {i} persisted transcripts for a refused round"
                        );
                        assert!(
                            store.persisted_shares().is_empty(),
                            "node {i} persisted a share for a refused round"
                        );
                    }

                    // The healing half of (ii): restore the muted nodes' outgoing links and
                    // retry the SAME round id (fresh channel — attempt 1's readers are
                    // gone) with the same stores and agreement: a fresh valid set pins.
                    for a in (n - muted)..n {
                        for b in 0..n {
                            if a != b {
                                oracle
                                    .add_link(pks[a].clone(), pks[b].clone(), link.clone())
                                    .await
                                    .unwrap();
                            }
                        }
                    }
                    let retried = run_committee_round(
                        &mut cctx,
                        &oracle,
                        &keys,
                        &namespace,
                        round,
                        1,
                        agreement.clone(),
                        &stores,
                        &vec![timeout; n],
                    )
                    .await;
                    for (i, r) in retried.iter().enumerate() {
                        assert!(
                            r.is_ok(),
                            "healed retry: node {i} must complete: {:?}",
                            r.as_ref().err()
                        );
                    }
                    let inner = agreement.inner.lock().unwrap();
                    let canonical = inner.canonical.clone().expect("the healed retry must pin");
                    assert_eq!(
                        canonical.len(),
                        n,
                        "the healed retry must pin the full fresh set"
                    );
                    drop(inner);
                    let pk_e = *retried[0].as_ref().unwrap().sharing.public();
                    for r in &retried {
                        assert_eq!(
                            *r.as_ref().unwrap().sharing.public(),
                            pk_e,
                            "healed retry forked"
                        );
                    }
                }
            }
        }
    });
}

/// Resume-onto-a-poisoned-pin fails diagnosably (dkg residual 1, test (iii)): a round
/// whose PINNED set — from a pre-gate deployment or a Byzantine proposer — contains a
/// statically-unfinalizable dealer log that sinks it below the finalize floor must fail
/// with [`DkgError::PinnedUnfinalizable`] **naming the offending dealer**, before any
/// fetch/finalize retry that cannot succeed and before any share exists.
///
/// Shape: dealers `{0,1,2}`, players `{0..3}`; the pinned set is dealer 0's Byzantine
/// `Ok`-results log with 2 reveals > `f = 1` plus two valid logs — 2 usable < 3 required.
/// Node 3 (player-only) resumes the round as the classic straggler: it gathers nothing (no
/// dealer is live), proposes nothing (so the empty-resume path is preserved), learns the
/// pin, seeds all three transcripts from its durable store, and must then fail fast.
#[test]
fn dkg_resume_onto_poisoned_pin_fails_diagnosably() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let keys: Vec<ed25519::PrivateKey> = (0..4)
            .map(|_| ed25519::PrivateKey::random(&mut context))
            .collect();
        let pks: Vec<ed25519::PublicKey> = keys.iter().map(|k| k.public_key()).collect();
        let dealer_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks[0..3].iter().cloned());
        let player_set: Set<ed25519::PublicKey> = Set::from_iter_dedup(pks.iter().cloned());
        let namespace = b"pso-fp-dkg-poisoned-pin".to_vec();
        let round = (9u64 << 32) | 2; // key_round(epoch = 9, generation = 2)
        let info: Info<Var, ed25519::PublicKey> = Info::new::<N3f1>(
            &namespace,
            round,
            None,
            Mode::NonZeroCounter,
            Reveal::V1,
            dealer_set.clone(),
            player_set.clone(),
        )
        .expect("info");

        // The poisoned pinned transcript set: dealer 0 Byzantine (2 reveals > f = 1, `Ok`
        // results via the lax crafting model), dealers 1,2 valid. required = quorum(3) = 3.
        let (poisoned, _, _) = craft_log::<Lax>(&info, &keys, 0, &[0, 1]);
        let (valid1, _, _) = craft_log::<N3f1>(&info, &keys, 1, &[0, 1, 2, 3]);
        let (valid2, _, _) = craft_log::<N3f1>(&info, &keys, 2, &[0, 1, 2, 3]);
        let store = MemShareStore::default();
        let mut canonical: QualifiedLogs<Suite> = Vec::new();
        for (i, log) in [(0usize, &poisoned), (1, &valid1), (2, &valid2)] {
            let raw = log.encode();
            let digest = digest32(raw.as_ref());
            canonical.push((pks[i].clone(), digest));
            store
                .persist_log(round, &digest, raw.as_ref())
                .expect("preseed transcript");
        }
        canonical.sort_by(|a, b| a.0.cmp(&b.0));
        let agreement = SharedAgreement::pinned(canonical);

        // Node 3 resumes alone (no links — no peer is live; everything comes from disk).
        let oracle = sim_network(&mut context, &pks).await;
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (tx, rx) = oracle
            .control(pks[3].clone())
            .register(0, quota)
            .await
            .unwrap();
        let err = match (Ceremony {
            sender: tx,
            receiver: rx,
            context: context.child("dkg"),
            my_key: keys[3].clone(),
            dealer_set,
            player_set,
            prior_share: None,
            prior_att_share: None,
            round,
            namespace,
            previous: None,
            previous_att: None,
            phase_timeout: Duration::from_millis(500),
            agreement: agreement.clone(),
            store: store.clone(),
            keep: 2,
            min_acks: 0,
        })
        .run()
        .await
        {
            Ok(_) => panic!("a pin poisoned below the finalize floor must fail the round"),
            Err(err) => err,
        };

        match &err {
            DkgError::PinnedUnfinalizable {
                usable,
                required,
                offenders,
            } => {
                assert_eq!(
                    (*usable, *required),
                    (2, 3),
                    "2 valid pinned logs of 3 required"
                );
                assert!(
                    offenders.contains(&format!("{:?}", pks[0])),
                    "the offending dealer must be named: {offenders}"
                );
                assert!(
                    offenders.contains("2 reveals > f = 1"),
                    "the exact reason must be named: {offenders}"
                );
            }
            other => panic!("expected the diagnosable PinnedUnfinalizable, got: {other}"),
        }
        // Failed BEFORE any fetch spin or share: the straggler still submitted its empty
        // resume proposal (learning the pin), and no share was ever persisted.
        assert_eq!(
            agreement.inner.lock().unwrap().submissions.len(),
            1,
            "the resume submits once"
        );
        assert!(
            store.persisted_shares().is_empty(),
            "no share may exist for a poisoned round"
        );
    });
}

/// The in-process front-door path: the backend ([`DirectGateway`]) calls host 0's
/// [`CombineHandle`](crate::CombineHandle) by a **direct in-process call** (no `"C"`/`"R"`
/// frames), and that host gathers the committee **over p2p** — contributing its own shard
/// in-process, since it is itself a member. `F` must match the reference (and a wrong epoch is
/// rejected).
#[test]
fn direct_gateway_matches_reference() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;

        // No separate gateway identity — the gatherer IS host 0. One key, one address.
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &node_pks).await;
        let mem = members(&node_pks, &dealt);

        let mut gatherer = None;
        for (i, pk) in node_pks.iter().enumerate() {
            let (_mailbox, handle) = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                share_ring(epoch, 0, &dealt, i),
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
            if i == 0 {
                gatherer = Some(handle);
            }
        }
        link_all(&oracle, &node_pks).await;

        let backend = DirectGateway::new(gatherer.expect("host 0 handle"));

        let pre = vec![
            b"PSO-FP-v1 direct A".to_vec(),
            b"PSO-FP-v1 direct B".to_vec(),
        ];
        let got = backend
            .fingerprint_batch(epoch, pre.clone())
            .await
            .expect("direct gateway OPRF");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], reference_f(&dealt, need, &pre[0]), "F mismatch (A)");
        assert_eq!(got[1], reference_f(&dealt, need, &pre[1]), "F mismatch (B)");
        assert_ne!(got[0], got[1]);
        assert!(
            backend.fingerprint_batch(2, pre).await.is_err(),
            "wrong epoch rejected"
        );
    });
}

/// Epoch axis (rollover slice 1): ONE host's actor serves TWO epochs concurrently — each
/// with its own key (`k_e`, so distinct `PK_e`) — and `combine` returns each pinned view's
/// own `PK_e` (a cross-epoch verify would fail, so both `F`s matching their per-epoch
/// references proves the per-epoch key plumbing). Retiring an epoch flips it to
/// [`OprfError::UnknownEpoch`](crate::OprfError::UnknownEpoch) while the other keeps serving.
#[test]
fn direct_gateway_serves_two_epochs_and_retires_one() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let (epoch_a, epoch_b) = (7u32, 8u32);
        // Two INDEPENDENT keys — a fresh DKG per epoch, exactly as a rollover produces.
        let dealt_a = LocalCommittee::<Suite>::generate(&mut context, b"dkg-a", n)
            .unwrap()
            .dealt_key();
        let dealt_b = LocalCommittee::<Suite>::generate(&mut context, b"dkg-b", n)
            .unwrap()
            .dealt_key();
        let need = dealt_a.sharing.required() as usize;
        assert_ne!(
            dealt_a.sharing.public().encode(),
            dealt_b.sharing.public().encode(),
            "distinct epochs must carry distinct PK_e"
        );

        // No separate gateway identity — the gatherer IS host 0. One key, one address.
        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &node_pks).await;
        let mem_a = members(&node_pks, &dealt_a);

        let mut gatherer = None;
        for (i, pk) in node_pks.iter().enumerate() {
            // Every host holds BOTH epochs' shares, Live — the multi-epoch steady state.
            let mut node = fp_node::FpNode::<Suite>::new();
            node.install_epoch(epoch_a, 0, dealt_a.shares[i].clone(), EpochStatus::Live);
            node.install_epoch(epoch_b, 0, dealt_b.shares[i].clone(), EpochStatus::Live);
            let (mailbox, handle) = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                node,
                epoch_a,
                &dealt_a,
                mem_a.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
            if i == 0 {
                // Host 0 also needs epoch B registered in its OWN views to gather it —
                // exactly how the keyring driver feeds a rolled-over epoch into a running
                // actor.
                mailbox.install_view(
                    epoch_b,
                    0,
                    dealt_b.sharing.clone(),
                    dealt_b.att_sharing.clone(),
                );
                gatherer = Some((mailbox, handle));
            }
        }
        link_all(&oracle, &node_pks).await;

        let (mailbox, handle) = gatherer.expect("host 0 handles");
        let backend = DirectGateway::new(handle);

        // Both epochs serve concurrently, each verifying against its OWN PK_e.
        let pre = vec![b"PSO-FP-v1 two-epoch probe".to_vec()];
        let fa = backend
            .fingerprint_batch(epoch_a, pre.clone())
            .await
            .expect("epoch A serves");
        let fb = backend
            .fingerprint_batch(epoch_b, pre.clone())
            .await
            .expect("epoch B serves");
        assert_eq!(
            fa[0],
            reference_f(&dealt_a, need, &pre[0]),
            "epoch A F wrong"
        );
        assert_eq!(
            fb[0],
            reference_f(&dealt_b, need, &pre[0]),
            "epoch B F wrong"
        );
        assert_ne!(fa[0], fb[0], "distinct keys ⇒ distinct fingerprints");

        // Retire epoch A: it flips to UnknownEpoch; epoch B is untouched.
        mailbox.retire_epoch(epoch_a);
        let err = backend
            .fingerprint_batch(epoch_a, pre.clone())
            .await
            .expect_err("A retired");
        assert!(
            matches!(err, crate::OprfError::UnknownEpoch(e) if e == epoch_a),
            "got {err:?}"
        );
        let fb2 = backend
            .fingerprint_batch(epoch_b, pre.clone())
            .await
            .expect("B still serves");
        assert_eq!(fb2[0], fb[0], "epoch B unaffected by A's retirement");

        // An epoch never installed is UnknownEpoch too (missing entry, not a panic).
        let err = backend
            .fingerprint_batch(99, pre)
            .await
            .expect_err("unknown epoch");
        assert!(
            matches!(err, crate::OprfError::UnknownEpoch(99)),
            "got {err:?}"
        );
    });
}

/// Slice 3 (gather-of-one-generation): after a reshare, the gathering host pins the LATEST
/// generation. Every host holds ONLY generation 1; host 0 (the gatherer) is seeded with
/// generation 0 and then told `install_view(1, ..)`, so it must pin generation 1, gather its
/// shards — including its OWN, in-process — and combine to the SAME `F` (`PK_e`/`k_e` stable
/// across the reshare). Had it pinned generation 0, nobody (not even itself) would answer and
/// the round would time out — so success proves both the latest-generation pin and PK_e
/// stability.
#[test]
fn gateway_pins_latest_generation_after_reshare() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let comm = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n).unwrap();
        let gen0 = comm.dealt_key();
        let need = gen0.sharing.required() as usize;
        let pk_e = *gen0.sharing.public();
        // Reshare the whole committee to generation 1 (same PK_e, refreshed Y_i).
        let spec: Vec<_> = (0..n)
            .map(fp_state::management::dkg::MemberSpec::Continuing)
            .collect();
        let gen1 = comm
            .reshare(&mut context, b"dkg", 1, &spec)
            .unwrap()
            .dealt_key();
        assert_eq!(gen1.sharing.public(), &pk_e, "PK_e stable across reshare");

        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &node_pks).await;
        let mem0 = members(&node_pks, &gen0);
        // A `Continuing` reshare keeps every member's share INDEX — which is exactly what lets
        // `install_view` rebuild the membership from the actor's own stored `members` list
        // while carrying only the new public `sharing`.
        assert_eq!(
            mem0,
            members(&node_pks, &gen1),
            "reshare must preserve the share indices"
        );

        let mut gatherer = None;
        for (i, pk) in node_pks.iter().enumerate() {
            // Hosts hold ONLY generation 1 — a generation-0 request would go unanswered.
            let (mailbox, handle) = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                share_ring(epoch, 1, &gen1, i),
                epoch,
                &gen0,
                mem0.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
            if i == 0 {
                // The gatherer is seeded with generation 0; the reshare publishes generation 1.
                mailbox.install_view(epoch, 1, gen1.sharing.clone(), gen1.att_sharing.clone());
                gatherer = Some((mailbox, handle));
            }
        }
        link_all(&oracle, &node_pks).await;

        let (_mailbox, handle) = gatherer.expect("host 0 handles");
        let backend = DirectGateway::new(handle);

        let pre = vec![b"PSO-FP-v1 reshare probe".to_vec()];
        let got = backend
            .fingerprint_batch(epoch, pre.clone())
            .await
            .expect("gen-1 gather + combine");
        // Same F as EITHER generation would compute — k_e is unchanged by the reshare.
        assert_eq!(
            got[0],
            reference_f(&gen1, need, &pre[0]),
            "gen-1 combine wrong"
        );
        assert_eq!(
            got[0],
            reference_f(&gen0, need, &pre[0]),
            "F drifted across reshare"
        );
    });
}

/// The merged actor must keep **concurrent in-process rounds** separate: several
/// `fingerprint_batch` calls fired at once on ONE shared [`DirectGateway`] run as overlapping
/// [`CombineHandle::combine`](crate::CombineHandle) rounds over the host's single p2p channel.
/// The actor routes each peer's shards to the right round by `rid`; a demux bug would starve
/// or corrupt a round (a wrong `F` or a timeout). This is the in-process analogue of
/// `concurrent_requests_do_not_cross_contaminate` — and it is exactly what a one-round-at-a-time
/// channel `Mutex` would preclude.
#[test]
fn concurrent_direct_gateway_rounds_dont_cross_talk() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;

        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &node_pks).await;
        let mem = members(&node_pks, &dealt);

        let mut gatherer = None;
        for (i, pk) in node_pks.iter().enumerate() {
            let (_mailbox, handle) = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                share_ring(epoch, 0, &dealt, i),
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
            if i == 0 {
                gatherer = Some(handle);
            }
        }
        link_all(&oracle, &node_pks).await;

        let backend = DirectGateway::new(gatherer.expect("host 0 handle"));

        // Fire many rounds at once on the ONE shared gateway (all borrow `&backend`),
        // so their combine rounds overlap. Each must return exactly its own `F`.
        let pres: Vec<Vec<u8>> = (0..6)
            .map(|k| format!("PSO-FP-v1 direct concurrent {k}").into_bytes())
            .collect();
        let results = futures::future::join_all(
            pres.iter()
                .map(|p| backend.fingerprint_batch(epoch, vec![p.clone()])),
        )
        .await;
        for (k, r) in results.into_iter().enumerate() {
            let f = r.unwrap_or_else(|e| panic!("concurrent round {k} failed: {e}"));
            assert_eq!(f.len(), 1);
            assert_eq!(
                f[0],
                reference_f(&dealt, need, &pres[k]),
                "round {k} F wrong (concurrent cross-talk?)"
            );
        }
    });
}

/// Concurrency (spec-0004 §12 HA): two clients fire **different** batches at the SAME serving
/// host at the same instant. Its merged actor runs each remote `"C"` as an independent task and
/// routes every peer's shards to the right round by its internal `rid`, so neither client's
/// result is corrupted by the other. A demux bug would route a shard to the wrong round —
/// per-shard verify drops it (wrong blinded point), surfacing as a verify failure or timeout,
/// not a silently-wrong `F`.
#[test]
fn concurrent_requests_do_not_cross_contaminate() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let pk_e = *dealt.sharing.public();

        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let a_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let b_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = node_pks.clone();
        peers.extend([a_pk.clone(), b_pk.clone()]);

        let oracle = sim_network(&mut context, &peers).await;
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (a_tx, a_rx) = oracle
            .control(a_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        let (b_tx, b_rx) = oracle
            .control(b_pk.clone())
            .register(0, quota)
            .await
            .unwrap();

        let mem = members(&node_pks, &dealt);
        for (i, pk) in node_pks.iter().enumerate() {
            drop(
                start_merged(
                    &mut context,
                    &oracle,
                    pk.clone(),
                    share_ring(epoch, 0, &dealt, i),
                    epoch,
                    &dealt,
                    mem.clone(),
                    need,
                    Duration::from_secs(5),
                )
                .await,
            );
        }
        link_all(&oracle, &peers).await;

        // Both clients aim at the SAME host (host 0), so its one actor must keep the two
        // rounds apart.
        let client_a = GatewayClient::start(
            context.child("ca"),
            epoch,
            pk_e,
            node_pks[0].clone(),
            Duration::from_secs(10),
            a_tx,
            a_rx,
        );
        let client_b = GatewayClient::start(
            context.child("cb"),
            epoch,
            pk_e,
            node_pks[0].clone(),
            Duration::from_secs(10),
            b_tx,
            b_rx,
        );

        let pre_a = vec![b"PSO-FP-v1 client A tx".to_vec()];
        let pre_b = vec![b"PSO-FP-v1 client B tx".to_vec()];
        // Both rounds in flight at once — the serving host must keep them separate.
        let (ra, rb) = futures::future::join(
            client_a.fingerprint_batch(epoch, pre_a.clone()),
            client_b.fingerprint_batch(epoch, pre_b.clone()),
        )
        .await;
        let ra = ra.expect("client A round");
        let rb = rb.expect("client B round");
        assert_eq!(
            ra[0],
            reference_f(&dealt, need, &pre_a[0]),
            "client A F wrong (cross-contamination?)"
        );
        assert_eq!(
            rb[0],
            reference_f(&dealt, need, &pre_b[0]),
            "client B F wrong (cross-contamination?)"
        );
        assert_ne!(ra[0], rb[0]);
    });
}

/// With fewer than `t` node responders, the gateway hits its deadline and reports
/// failure (error frame) rather than wedging; the client surfaces a transport error.
#[test]
fn insufficient_responders_time_out() {
    harness(
        4,
        None,
        2,
        Duration::from_millis(500),
        |client, _dealt, _need| async move {
            let err = client
                .fingerprint_batch(1, vec![b"PSO-FP-v1 under quorum".to_vec()])
                .await
                .expect_err("must fail without quorum");
            assert!(
                matches!(err, crate::OprfError::Transport(_)),
                "expected transport error, got: {err}"
            );
        },
    );
}

/// The `"Q"` header peek must agree with a full decode: the merged Evaluate actor routes on
/// `peek_tag_rid` + [`peek_eval_header`](crate::frame::peek_eval_header) alone — it resolves
/// the share for `(epoch, generation)` on its loop and hands the still-encoded frame to an
/// offloaded task, never allocating the point vector. Both peeks read fixed-width BE fields
/// at variant-specific offsets, so a codec layout change must fail HERE, loudly, rather than
/// silently mis-routing every request.
#[test]
fn peek_eval_header_agrees_with_decode() {
    let pts: Vec<_> = (0..3usize)
        .map(|k| Suite::h1(format!("PSO-FP peek {k}").as_bytes()))
        .collect();
    let frame = Frame::Evaluate {
        rid: 0x0102_0304_0506_0708,
        epoch: 0xDEAD_BEEF,
        generation: 0x0000_002A,
        points: pts.iter().map(crate::frame::compress_point).collect(),
    };
    let bytes = frame.encode();
    assert_eq!(
        crate::frame::peek_tag_rid(bytes.as_ref()),
        Some((b'Q', 0x0102_0304_0506_0708))
    );
    assert_eq!(
        crate::frame::peek_eval_header(bytes.as_ref()),
        Some((0xDEAD_BEEF, 0x0000_002A))
    );
    let Ok(Frame::Evaluate {
        rid,
        epoch,
        generation,
        points,
    }) = Frame::decode(bytes.as_ref())
    else {
        panic!("Evaluate must round-trip");
    };
    assert_eq!(
        (b'Q', rid),
        crate::frame::peek_tag_rid(bytes.as_ref()).unwrap(),
        "peeked rid vs decoded"
    );
    assert_eq!(
        (epoch, generation),
        crate::frame::peek_eval_header(bytes.as_ref()).unwrap(),
        "peeked header vs decoded"
    );
    assert_eq!(points.len(), 3);
    // Too-short buffers must be `None`, never a panic or garbage offsets.
    assert_eq!(
        crate::frame::peek_eval_header(&bytes[..16]),
        None,
        "truncated header"
    );
    assert_eq!(crate::frame::peek_eval_header(&[]), None, "empty buffer");
}

/// **The self-shard test.** After the two p2p identities per host collapse into one, the
/// host that gathers a round is itself a committee member — and a p2p send addressed to
/// oneself is SILENTLY DISCARDED (the simulated network drops it explicitly; the real
/// transport never has itself in the router's `connections` map, yet `Sender::send` still
/// reports it accepted). So the gatherer's own shard MUST be produced in-process.
///
/// The setup makes that load-bearing: the gatherer's p2p identity IS `node_pks[0]`, `need`
/// is `n` (not `t` — EVERY member must answer), and only the OTHER `n-1` node loops are
/// spawned. The round can therefore only reach `need` if index 0's shard came from the
/// in-process path. Passing `local = None` here (i.e. the pre-merge behaviour, where the
/// self-addressed `"Q"` is simply dropped) times out instead.
///
/// Asserted on the VALUE of `F`, not merely on success: the local shard goes through the
/// identical inbox path as a remote one — authenticated by `from`, indexed via `index_of`,
/// deduped, decoded, batch-verified against `Y_{e,0}` — so a wrong-share or misaligned
/// local shard would be dropped (timeout) or, worse, silently change `F`.
#[test]
fn gather_uses_in_process_self_shard() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let pk_e = *dealt.sharing.public();
        // need = n, NOT t: with one answerer missing the round cannot complete.
        let need = n;

        let node_pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        // No separate gateway identity — the gatherer IS node 0. One key, one address.
        let peers = node_pks.clone();

        let oracle = sim_network(&mut context, &peers).await;
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (mut me_tx, mut me_rx) = oracle
            .control(node_pks[0].clone())
            .register(0, quota)
            .await
            .unwrap();
        // Only the OTHER n-1 members answer `"Q"` over the wire. Node 0 runs no Evaluate actor
        // at all — this `gather` call IS its round, so its shard has exactly one possible source.
        let mem = members(&node_pks, &dealt);
        for (i, pk) in node_pks.iter().enumerate().skip(1) {
            drop(
                start_merged(
                    &mut context,
                    &oracle,
                    pk.clone(),
                    share_ring(epoch, 0, &dealt, i),
                    epoch,
                    &dealt,
                    mem.clone(),
                    need,
                    Duration::from_secs(5),
                )
                .await,
            );
        }
        link_all(&oracle, &peers).await;

        // This round's inbox, plus the demux the merged actor performs in production: every
        // inbound frame on the host's ONE p2p receiver is forwarded into the round.
        let (tx, mut inbox) = futures::channel::mpsc::unbounded();
        let reader_tx = tx.clone();
        context.child("reader").spawn(move |_| async move {
            while let Ok((from, buf)) = me_rx.recv().await {
                if reader_tx
                    .unbounded_send((from, Bytes::copy_from_slice(buf.as_ref())))
                    .is_err()
                {
                    break;
                }
            }
        });

        let membership = crate::gather::Membership::new(&dealt.sharing, &dealt.att_sharing, &mem);
        let probe = b"PSO-FP-v1 in-process self shard";
        let blinded = vec![Suite::h1(probe)];
        let gclock = context.child("gather");
        let sigmas = crate::gather::GatherRound {
            sender: &mut me_tx,
            inbox: &mut inbox,
            inbox_tx: &tx,
            // This host's identity — it is excluded from the fan-out on membership alone,
            // whether or not a live share follows.
            me: &node_pks[0],
            // The in-process half: this host's live share for the pinned generation.
            local: Some(dealt.shares[0].clone()),
            m: &membership,
            sharing: &dealt.sharing,
            need,
            clock: &gclock,
            timeout: Duration::from_secs(5),
            rid: 1,
            epoch,
            generation: 0,
            blinded: &blinded,
            kind: crate::gather::RequestKind::Oprf,
        }
        .run()
        .await
        .expect("need = n is only reachable with the in-process self-shard");

        assert_eq!(sigmas.len(), 1);
        // Untrusted-aggregator anchor: the combined σ still verifies against PK_e.
        assert!(
            Suite::verify_combined(&pk_e, &blinded[0], &sigmas[0]),
            "combined σ fails PK_e"
        );
        assert_eq!(
            Suite::finalize(&sigmas[0]).unwrap(),
            reference_f(&dealt, need, probe),
            "F wrong — the in-process shard is on the wrong share or misaligned"
        );
    });
}

/// **THE test for the identity merge.** `n` merged actors, one p2p identity each. The
/// gatherer is host 0 — itself a committee member — and `need = n`, so EVERY member must
/// answer. Only the other `n-1` can answer over the wire: a self-addressed p2p frame is
/// dropped (the simulated network drops it explicitly; the real transport never has itself
/// in the router's connections map, while `Sender::send` still reports it accepted). So the
/// round completes only if host 0's shard came from the in-process path.
///
/// Also, implicitly, the `None => {}` control-close invariant: every other host's
/// `EvalMailbox` and `CombineHandle` are dropped right after `EvalActor::start`, closing their
/// control channels. A `None => break` in the actor loop would kill those hosts' Evaluate
/// service and this round would time out at 1/4 shards.
///
/// Asserted on the VALUE of `F` through the full front door (`DirectGateway`: blind →
/// gather+combine → PK_e verify → unblind → finalize), not merely on success.
#[test]
fn merged_actor_self_shard_at_need_n() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = n; // NOT t — every member, including this host, must answer.

        let pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &pks).await;
        let mem = members(&pks, &dealt);

        let mut gatherer = None;
        for (i, pk) in pks.iter().enumerate() {
            let node = share_ring(epoch, 0, &dealt, i);
            let started = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                node,
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
            if i == 0 {
                gatherer = Some(started.1);
                // The gatherer's own mailbox is dropped too — nothing here drives the
                // keyring lifecycle, and the actor must survive that.
                drop(started.0);
            }
            // Every other host: both handles dropped ⇒ control channel closed. The actor
            // must keep serving `"Q"` regardless.
        }
        link_all(&oracle, &pks).await;

        let backend = crate::DirectGateway::new(gatherer.expect("host 0 handle"));
        let pre = vec![
            b"PSO-FP-v1 merged A".to_vec(),
            b"PSO-FP-v1 merged B".to_vec(),
        ];
        let got = backend
            .fingerprint_batch(epoch, pre.clone())
            .await
            .expect("need = n needs the self-shard");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], reference_f(&dealt, need, &pre[0]), "F mismatch (A)");
        assert_eq!(got[1], reference_f(&dealt, need, &pre[1]), "F mismatch (B)");
        assert_ne!(got[0], got[1]);
        assert!(
            backend.fingerprint_batch(2, pre).await.is_err(),
            "wrong epoch rejected"
        );
    });
}

/// Head-of-line / self-deadlock: two merged actors gather at the same time, so each must keep
/// answering the other's `"Q"` *while awaiting its own `"S"`*. If `gather` ran on the actor's
/// task, or the shard eval ran inline on the loop, this deadlocks or times out.
///
/// It also forces the rid namespaces to overlap: every actor's rid counter starts at 1, so
/// both rounds are rid 1 simultaneously and each host echoes the other's rid 1 in its `"S"`
/// replies. `F` is asserted per round — a mis-routed shard would be caught by the per-shard
/// verify and otherwise surface only as a timeout.
///
/// Third round: host 0 also runs a DOOMED round for a SECOND epoch (7) that host 0 alone
/// has a registered view for (via `install_view`) but that no host's share ring holds — so
/// `begin_round` finds a view and fans "Q" out (this is a KNOWN epoch, not the unknown-epoch
/// fast-fail path), yet every peer answers with silence and it must ride out its deadline.
/// Host 1's round must still complete throughout — proof that a stalled round on a host does
/// not stop that host serving `"Q"`.
#[test]
fn merged_actors_serve_q_while_their_own_rounds_are_in_flight() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = n;

        let pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let oracle = sim_network(&mut context, &pks).await;
        let mem = members(&pks, &dealt);

        let mut handles = Vec::new();
        let mut host0_mailbox = None;
        for (i, pk) in pks.iter().enumerate() {
            let node = share_ring(epoch, 0, &dealt, i);
            let (mailbox, handle) = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                node,
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_millis(500),
            )
            .await;
            if i == 0 {
                host0_mailbox = Some(mailbox);
            }
            handles.push(handle);
        }
        link_all(&oracle, &pks).await;

        // Host 0 alone registers a view for epoch 7 (same committee/sharing, a different
        // epoch tag) — a KNOWN epoch with no answerers, distinct from an unknown one.
        host0_mailbox.expect("host 0 mailbox").install_view(
            7,
            0,
            dealt.sharing.clone(),
            dealt.att_sharing.clone(),
        );

        let probe_a = Suite::h1(b"PSO-FP-v1 concurrent host 0");
        let probe_b = Suite::h1(b"PSO-FP-v1 concurrent host 1");
        let doomed = Suite::h1(b"PSO-FP-v1 doomed round");
        let (a, b, d) = futures::future::join3(
            handles[0].combine(epoch, std::slice::from_ref(&probe_a)),
            handles[1].combine(epoch, std::slice::from_ref(&probe_b)),
            // No host's share ring holds epoch 7, so every `"Q"` is answered with silence.
            handles[0].combine(7, std::slice::from_ref(&doomed)),
        )
        .await;
        let (a, _) = a.expect("host 0's round");
        let (b, _) = b.expect("host 1's round (must survive host 0's stalled round)");
        assert!(
            matches!(d, Err(crate::OprfError::Transport(_))),
            "doomed round must time out, got {d:?}"
        );

        let expect = |p: &Point<Suite>| {
            let parts: Vec<_> = dealt
                .shares
                .iter()
                .take(need)
                .map(|s| Suite::node_eval(s, p))
                .collect();
            Suite::combine(&dealt.sharing, &parts).unwrap()
        };
        assert_eq!(
            a[0],
            expect(&probe_a),
            "host 0's σ wrong (cross-talk between overlapping rid 1s?)"
        );
        assert_eq!(
            b[0],
            expect(&probe_b),
            "host 1's σ wrong (cross-talk between overlapping rid 1s?)"
        );
    });
}

/// A share-less (light) host runs the SAME merged actor with an empty `FpNode`. It must
/// (a) gather and combine correctly — it is not a committee member, so it owes no shard —
/// and (b) answer an inbound `"Q"` with NOTHING: not an error frame, not a malformed shard.
/// A reply of any kind would risk a share-less peer being counted toward another host's
/// threshold.
#[test]
fn share_less_merged_actor_gathers_but_answers_no_evaluate() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = n; // all four share holders answer over the wire

        let pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let light_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let probe_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = pks.clone();
        peers.push(light_pk.clone());
        peers.push(probe_pk.clone());
        let oracle = sim_network(&mut context, &peers).await;
        let mem = members(&pks, &dealt);

        for (i, pk) in pks.iter().enumerate() {
            let node = share_ring(epoch, 0, &dealt, i);
            start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                node,
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
        }
        // The light host: no epoch installed at all, and not a committee member.
        let (_lm, light) = start_merged(
            &mut context,
            &oracle,
            light_pk.clone(),
            fp_node::FpNode::<Suite>::new(),
            epoch,
            &dealt,
            mem.clone(),
            need,
            Duration::from_secs(5),
        )
        .await;
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (mut probe_tx, mut probe_rx) = oracle
            .control(probe_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        link_all(&oracle, &peers).await;

        // (a) it gathers.
        let backend = crate::DirectGateway::new(light);
        let pre = vec![b"PSO-FP-v1 light host".to_vec()];
        let got = backend
            .fingerprint_batch(epoch, pre.clone())
            .await
            .expect("light host gathers");
        assert_eq!(
            got[0],
            reference_f(&dealt, need, &pre[0]),
            "light-host F wrong"
        );

        // (b) it answers no `"Q"`. Ask a share holder first, to prove the probe's own
        // send/receive path works, then ask the light host and assert silence.
        let point = crate::frame::compress_point(&Suite::h1(b"PSO-FP-v1 light probe"));
        let ask = |rid: u64| {
            Frame::Evaluate {
                rid,
                epoch,
                generation: 0,
                points: vec![point],
            }
            .encode()
        };
        probe_tx.send(Recipients::One(pks[0].clone()), ask(1), false);
        let control = probe_rx.recv().await.expect("a share holder DOES answer");
        assert!(
            matches!(
                Frame::decode(control.1.as_ref()),
                Ok(Frame::Shards { rid: 1, .. })
            ),
            "expected shards"
        );

        probe_tx.send(Recipients::One(light_pk.clone()), ask(2), false);
        let silence = futures::select_biased! {
            got = probe_rx.recv().fuse() => Some(got),
            _ = context.sleep(Duration::from_secs(2)).fuse() => None,
        };
        assert!(
            silence.is_none(),
            "a share-less host must answer nothing, got a frame back"
        );
    });
}

/// The merged actor's remote `"C"` path is NEW behaviour: the old standalone `handle_combine`
/// hardcoded `generation: 0` and so would time out on any host that had resharded. Here the
/// committee holds ONLY generation 1; the serving host is seeded at generation 0 and then told
/// `install_view(1, ..)`. A `GatewayClient` sends `"C"` and must get a correct `"R"` back —
/// which only happens if the `"C"` path pinned the LATEST generation.
#[test]
fn merged_actor_remote_combine_pins_latest_generation() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let comm = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n).unwrap();
        let gen0 = comm.dealt_key();
        let need = gen0.sharing.required() as usize;
        let pk_e = *gen0.sharing.public();
        let spec: Vec<_> = (0..n)
            .map(fp_state::management::dkg::MemberSpec::Continuing)
            .collect();
        let gen1 = comm
            .reshare(&mut context, b"dkg", 1, &spec)
            .unwrap()
            .dealt_key();
        assert_eq!(gen1.sharing.public(), &pk_e, "PK_e stable across reshare");

        let pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let client_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = pks.clone();
        peers.push(client_pk.clone());
        let oracle = sim_network(&mut context, &peers).await;
        let mem0 = members(&pks, &gen0);
        // A `Continuing` reshare keeps every member's share INDEX, which is what lets
        // `install_view` rebuild the membership from the actor's own stored `members` list.
        assert_eq!(
            mem0,
            members(&pks, &gen1),
            "reshare must preserve the share indices"
        );

        let mut serving = None;
        for (i, pk) in pks.iter().enumerate() {
            // Every host holds ONLY generation 1 — a generation-0 `"Q"` goes unanswered.
            let node = share_ring(epoch, 1, &gen1, i);
            let (mailbox, _handle) = start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                node,
                epoch,
                &gen0,
                mem0.clone(),
                need,
                Duration::from_secs(5),
            )
            .await;
            // Roll every host's pinned view to generation 1 (what the reshare driver does).
            mailbox.install_view(epoch, 1, gen1.sharing.clone(), gen1.att_sharing.clone());
            if i == 0 {
                serving = Some(mailbox); // keep host 0's mailbox alive; it serves the "C"
            }
        }
        let _serving = serving.expect("host 0 mailbox");
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (client_tx, client_rx) = oracle
            .control(client_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        link_all(&oracle, &peers).await;

        let client = GatewayClient::start(
            context.child("client"),
            epoch,
            pk_e,
            pks[0].clone(),
            Duration::from_secs(10),
            client_tx,
            client_rx,
        );
        let pre = vec![b"PSO-FP-v1 remote C after reshare".to_vec()];
        let got = client
            .fingerprint_batch(epoch, pre.clone())
            .await
            .expect("remote C must pin generation 1");
        // Same F as EITHER generation would compute — k_e is unchanged by the reshare.
        assert_eq!(
            got[0],
            reference_f(&gen1, need, &pre[0]),
            "gen-1 combine wrong"
        );
        assert_eq!(
            got[0],
            reference_f(&gen0, need, &pre[0]),
            "F drifted across reshare"
        );
    });
}

/// A sub-quorum remote `"C"` must come back as `"E"` PROMPTLY — the serving host's own round
/// deadline, not the client's — so the client is not left waiting out its (much longer)
/// timeout. Only 2 of 4 hosts hold a share, and `t = 3`.
#[test]
fn merged_actor_remote_combine_reports_failure_promptly() {
    let executor = deterministic::Runner::timed(Duration::from_secs(60));
    executor.start(|mut context| async move {
        let n = 4usize;
        let epoch = 1u32;
        let dealt = LocalCommittee::<Suite>::generate(&mut context, b"dkg", n)
            .unwrap()
            .dealt_key();
        let need = dealt.sharing.required() as usize;
        let pk_e = *dealt.sharing.public();

        let pks: Vec<ed25519::PublicKey> = (0..n)
            .map(|_| ed25519::PrivateKey::random(&mut context).public_key())
            .collect();
        let client_pk = ed25519::PrivateKey::random(&mut context).public_key();
        let mut peers = pks.clone();
        peers.push(client_pk.clone());
        let oracle = sim_network(&mut context, &peers).await;
        let mem = members(&pks, &dealt);

        for (i, pk) in pks.iter().enumerate() {
            // Hosts 2 and 3 hold nothing: 2 of 4 answerers vs t = 3.
            let node = if i < 2 {
                share_ring(epoch, 0, &dealt, i)
            } else {
                fp_node::FpNode::<Suite>::new()
            };
            start_merged(
                &mut context,
                &oracle,
                pk.clone(),
                node,
                epoch,
                &dealt,
                mem.clone(),
                need,
                Duration::from_millis(500), // the SERVER's round deadline
            )
            .await;
        }
        let quota = Quota::per_second(NonZeroU32::MAX);
        let (client_tx, client_rx) = oracle
            .control(client_pk.clone())
            .register(0, quota)
            .await
            .unwrap();
        link_all(&oracle, &peers).await;

        let client = GatewayClient::start(
            context.child("client"),
            epoch,
            pk_e,
            pks[0].clone(),
            Duration::from_secs(30), // the CLIENT's deadline — must not be what fires
            client_tx,
            client_rx,
        );
        let t0 = context.current();
        let err = client
            .fingerprint_batch(epoch, vec![b"PSO-FP-v1 sub-quorum via C".to_vec()])
            .await
            .expect_err("sub-quorum must fail");
        let elapsed = context.current().duration_since(t0).unwrap();
        assert!(
            matches!(err, crate::OprfError::Transport(_)),
            "expected transport error, got: {err}"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "an \"E\" frame must come back promptly, took {elapsed:?}"
        );
    });
}
