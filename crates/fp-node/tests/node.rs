//! fp-node data plane: build committee nodes from real DKG shares, exercise the
//! `Evaluate` surface over the wire (S2 validation), and reconstruct `[k_e]P` by
//! combining shards from `t` independent nodes — the gateway's job.

use commonware_cryptography::bls12381::primitives::group::Scalar;
use commonware_math::algebra::Random;
use rand::{rngs::StdRng, SeedableRng};

use fp_core::{FpSuite, PartialSignature, PsoFpV1};
use fp_node::{EpochStatus, FpNode, NodeError};
use fp_state::management::dkg::Ceremony;

const CANON_V1: &str =
    "50534f2d46502d763101000b6462633a47423a4e57424b033a000000000000000c04b7ec32d7a20000010135012b";
const EPOCH: u32 = 2907; // spec-0002 V1 epoch

/// Spin up 7 nodes from a real DKG, evaluate a blinded point over the wire on 5
/// of them, and combine the shards → the same `[k_e]P` a direct round produces.
#[test]
fn nodes_serve_shards_that_combine() {
    let mut rng = StdRng::seed_from_u64(0x0DE);
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");

    // Each committee member runs a node holding its own share for the epoch.
    let nodes: Vec<FpNode<PsoFpV1>> = dealt
        .shares
        .iter()
        .map(|s| {
            let mut n = FpNode::new();
            n.install_epoch(EPOCH, 0, s.clone(), EpochStatus::Live);
            n
        })
        .collect();

    // Client side: blind P, serialize the blinded point to the wire form.
    let p = PsoFpV1::h1(&hex::decode(CANON_V1).unwrap());
    let rho = Scalar::random(&mut rng);
    let b = PsoFpV1::blind(&p, &rho);
    let b_wire = PsoFpV1::compress(&b);

    // Gateway fans out to t=5 nodes via the wire surface, pairs node_id↔shard.
    let mut partials: Vec<PartialSignature<_>> = Vec::new();
    for node in nodes.iter().take(5) {
        let resp = node
            .evaluate_wire(EPOCH, 0, &[b_wire.as_slice()])
            .expect("evaluate");
        assert_eq!(resp.shards.len(), 1);
        partials.push(PartialSignature {
            index: commonware_utils::Participant::new(resp.node_id),
            value: resp.shards[0],
        });
    }

    let sigma = PsoFpV1::combine(&dealt.sharing, &partials).expect("combine");
    assert!(
        PsoFpV1::verify_combined(dealt.sharing.public(), &b, &sigma),
        "PK_e pairing"
    );

    // Unblinded result equals a finalize over the directly-dealt round.
    let kp = PsoFpV1::unblind(&sigma, &rho);
    let direct: Vec<_> = dealt.shares[0..5]
        .iter()
        .map(|s| PsoFpV1::node_eval(s, &b))
        .collect();
    let kp_direct = PsoFpV1::unblind(&PsoFpV1::combine(&dealt.sharing, &direct).unwrap(), &rho);
    assert_eq!(PsoFpV1::compress(&kp), PsoFpV1::compress(&kp_direct));
}

/// A node refuses to evaluate a non-`Live` epoch, and refuses without decoding.
#[test]
fn rejects_non_live_epoch() {
    let mut rng = StdRng::seed_from_u64(0x1);
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"ns", 7).expect("DKG");

    let mut node = FpNode::<PsoFpV1>::new();
    node.install_epoch(EPOCH, 0, dealt.shares[0].clone(), EpochStatus::Pending);

    let b_wire = PsoFpV1::compress(&PsoFpV1::blind(
        &PsoFpV1::h1(&hex::decode(CANON_V1).unwrap()),
        &Scalar::random(&mut rng),
    ));

    // Pending → refused.
    assert!(matches!(
        node.evaluate_wire(EPOCH, 0, &[b_wire.as_slice()]),
        Err(NodeError::EpochNotLive(EPOCH))
    ));
    // Unknown epoch → refused.
    assert!(matches!(
        node.evaluate_wire(9999, 0, &[b_wire.as_slice()]),
        Err(NodeError::UnknownEpoch(9999))
    ));

    // Opened → now serves.
    node.set_status(EPOCH, EpochStatus::Live).unwrap();
    assert!(node.evaluate_wire(EPOCH, 0, &[b_wire.as_slice()]).is_ok());

    // Expired + erased → unknown again (S4).
    node.forget_epoch(EPOCH);
    assert!(matches!(
        node.evaluate_wire(EPOCH, 0, &[b_wire.as_slice()]),
        Err(NodeError::UnknownEpoch(EPOCH))
    ));
}

/// S2: malformed / off-curve blinded points are rejected at decode, with the
/// offending batch index, and never reach the share.
#[test]
fn rejects_invalid_points() {
    let mut rng = StdRng::seed_from_u64(0x2);
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"ns", 7).expect("DKG");
    let mut node = FpNode::<PsoFpV1>::new();
    node.install_epoch(EPOCH, 0, dealt.shares[0].clone(), EpochStatus::Live);

    let good = PsoFpV1::compress(&PsoFpV1::blind(
        &PsoFpV1::h1(&hex::decode(CANON_V1).unwrap()),
        &Scalar::random(&mut rng),
    ));
    let all_zero = [0u8; 48]; // not a valid compressed G1 point
    let wrong_len = vec![0u8; 47]; // truncated

    // A bad point in the batch fails with its index.
    assert!(matches!(
        node.evaluate_wire(EPOCH, 0, &[good.to_vec(), all_zero.to_vec()]),
        Err(NodeError::InvalidPoint(1, _))
    ));
    assert!(matches!(
        node.evaluate_wire(EPOCH, 0, &[wrong_len]),
        Err(NodeError::InvalidPoint(0, _))
    ));
    // All-good batch still works.
    assert!(node.evaluate_wire(EPOCH, 0, &[good]).is_ok());
}

/// S5 keyring: an epoch holds a ring of per-generation shares — each generation evaluates
/// with its own polynomial, an unheld generation is refused as `UnknownGeneration` (not
/// `EpochNotLive`), a reshare install preserves the epoch's `Live` status, the ring is
/// bounded to the last `GENERATIONS_RETAINED`, and expiry erases every generation at once.
#[test]
fn keyring_rings_generations_and_forgets_all() {
    let mut rng = StdRng::seed_from_u64(0x5C0);
    // Two independent committees give distinct shares; the keyring is PK_e-agnostic, so we
    // install them as different generations of one epoch to exercise the ring mechanics.
    let g0 = Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");
    let g1 = Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");

    let mut node = FpNode::<PsoFpV1>::new();
    node.install_epoch(EPOCH, 0, g0.shares[0].clone(), EpochStatus::Live);
    // A later (reshare) install preserves the epoch's Live status despite the passed Pending.
    node.install_epoch(EPOCH, 1, g1.shares[0].clone(), EpochStatus::Pending);

    let p = PsoFpV1::h1(&hex::decode(CANON_V1).unwrap());
    let b_wire = PsoFpV1::compress(&PsoFpV1::blind(&p, &Scalar::random(&mut rng)));

    // Each generation evaluates with its OWN polynomial → different shards (proves Live too).
    let s0 = node
        .evaluate_wire(EPOCH, 0, &[b_wire.as_slice()])
        .expect("gen 0 live");
    let s1 = node
        .evaluate_wire(EPOCH, 1, &[b_wire.as_slice()])
        .expect("gen 1 live");
    assert_ne!(
        s0.shards[0], s1.shards[0],
        "different generation ⇒ different polynomial"
    );

    // An unheld generation of a Live epoch is UnknownGeneration (not EpochNotLive).
    assert!(matches!(
        node.evaluate_wire(EPOCH, 9, &[b_wire.as_slice()]),
        Err(NodeError::UnknownGeneration(EPOCH, 9))
    ));

    // The attestation share rides beside the OPRF share of its generation: absent until
    // installed, then a Live lookup returns it, and it is pruned with its generation.
    assert!(matches!(node.live_att_share_cloned(EPOCH, 0), Err(NodeError::UnknownGeneration(EPOCH, 0))));
    node.install_att_share(EPOCH, 0, g0.att_shares[0].clone());
    node.install_att_share(EPOCH, 7, g0.att_shares[0].clone()); // no OPRF share at 7 ⇒ dropped
    assert_eq!(
        node.live_att_share_cloned(EPOCH, 0).expect("installed").public::<fp_core::MinSig>(),
        g0.att_shares[0].public::<fp_core::MinSig>()
    );
    assert!(matches!(node.live_att_share_cloned(EPOCH, 7), Err(NodeError::UnknownGeneration(EPOCH, 7))));

    // The ring keeps the last GENERATIONS_RETAINED (3); installing gens 2, 3 evicts gen 0.
    node.install_epoch(EPOCH, 2, g0.shares[1].clone(), EpochStatus::Pending);
    node.install_epoch(EPOCH, 3, g1.shares[1].clone(), EpochStatus::Pending);
    assert!(
        matches!(node.live_att_share_cloned(EPOCH, 0), Err(NodeError::UnknownGeneration(EPOCH, 0))),
        "the attestation share aged out with its generation"
    );
    assert!(
        matches!(
            node.evaluate_wire(EPOCH, 0, &[b_wire.as_slice()]),
            Err(NodeError::UnknownGeneration(EPOCH, 0))
        ),
        "generation 0 aged out of the ring"
    );
    assert!(node.evaluate_wire(EPOCH, 3, &[b_wire.as_slice()]).is_ok());

    // Expiry erases the WHOLE ring at once — all generations share k_e (S4 forward secrecy).
    node.forget_epoch(EPOCH);
    assert!(matches!(
        node.evaluate_wire(EPOCH, 3, &[b_wire.as_slice()]),
        Err(NodeError::UnknownEpoch(EPOCH))
    ));
}

/// The `install_epoch` no-regress guard, stated (docs/engine-state-machine.md §2.3): the
/// eval actor's install path always passes `Pending`, so installing a reshare generation
/// into a LIVE epoch must keep it Live — regressing to the passed status would silently
/// stop the epoch serving until the next verdict tick. (The `or_insert` in `install_epoch`
/// is what carries this; a first install still takes the passed status.)
#[test]
fn install_into_live_never_regresses_to_pending() {
    let mut rng = StdRng::seed_from_u64(0x600D);
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");

    let mut node = FpNode::<PsoFpV1>::new();
    // The first install DOES take the passed status (a fresh epoch is genuinely Pending)…
    node.install_epoch(EPOCH, 0, dealt.shares[0].clone(), EpochStatus::Pending);
    assert!(
        !node.is_live(EPOCH),
        "a first install takes the passed status"
    );
    node.set_status(EPOCH, EpochStatus::Live).unwrap();

    // …but a later install into the now-Live epoch must NOT regress it.
    node.install_epoch(EPOCH, 1, dealt.shares[1].clone(), EpochStatus::Pending);
    assert!(
        node.is_live(EPOCH),
        "a reshare install must not regress Live to Pending"
    );
    assert_eq!(
        node.retained_generations(EPOCH),
        vec![0, 1],
        "both generations held"
    );
}

/// The share ring keeps EXACTLY `N = active_generations` generations when built with a
/// non-default `N` — the retention window is config-driven, not hardcoded to 3. Proves the
/// node-ring half of the "three aligned retention windows" invariant for `N ≠ 3`.
#[test]
fn ring_retains_exactly_n_generations() {
    let mut rng = StdRng::seed_from_u64(0x2E7);
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");
    let share = |g: u32| dealt.shares[(g as usize) % dealt.shares.len()].clone();

    // Default `new()` keeps 3.
    let mut d = FpNode::<PsoFpV1>::new();
    for g in 0..5 {
        d.install_epoch(EPOCH, g, share(g), EpochStatus::Live);
    }
    assert_eq!(
        d.retained_generations(EPOCH),
        vec![2, 3, 4],
        "default ring keeps the last 3"
    );

    // A non-default N = 2 keeps exactly the last 2 generations.
    let mut n2 = FpNode::<PsoFpV1>::with_generations_retained(2);
    for g in 0..5 {
        n2.install_epoch(EPOCH, g, share(g), EpochStatus::Live);
    }
    assert_eq!(
        n2.retained_generations(EPOCH),
        vec![3, 4],
        "N=2 ring keeps exactly the last 2"
    );

    // And N = 4 keeps exactly the last 4.
    let mut n4 = FpNode::<PsoFpV1>::with_generations_retained(4);
    for g in 0..6 {
        n4.install_epoch(EPOCH, g, share(g), EpochStatus::Live);
    }
    assert_eq!(
        n4.retained_generations(EPOCH),
        vec![2, 3, 4, 5],
        "N=4 ring keeps exactly the last 4"
    );
}
