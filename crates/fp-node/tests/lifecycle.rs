//! End-to-end epoch lifecycle: DKG → directory publishes the window → a node
//! syncs its keyring to the directory's day-derived status, serving while
//! `Live` and **erasing its share** (S4) once the directory reports `Expired` —
//! while the directory keeps a public tombstone.

use commonware_cryptography::bls12381::primitives::group::Scalar;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random;
use rand::{rngs::StdRng, SeedableRng};

use fp_core::{ed25519, EpochStatus, FpSuite, PsoFpV1};
use fp_node::{FpNode, NodeError};
use fp_state::management::dkg::Ceremony;
use fp_state::management::{canonical_window, EpochDirectory};

/// A deterministic dummy ed25519 p2p key from a seed (the directory just carries it here).
fn p2p_key(seed: u64) -> ed25519::PublicKey {
    ed25519::PrivateKey::random(StdRng::seed_from_u64(seed)).public_key()
}

const CANON_V1: &str =
    "50534f2d46502d763101000b6462633a47423a4e57424b033a000000000000000c04b7ec32d7a20000010135012b";
const EPOCH: u32 = 2907;

fn a_blinded(rng: &mut StdRng) -> Vec<u8> {
    let p = PsoFpV1::h1(&hex::decode(CANON_V1).unwrap());
    PsoFpV1::compress(&PsoFpV1::blind(&p, &Scalar::random(rng)))
}

/// A node driven purely by the directory's status walks the full lifecycle:
/// Pending (refused) → Live (serves) → Expired (share erased, then unknown),
/// and the directory still answers EXPIRED from its tombstone.
#[test]
fn node_follows_directory_through_expiry() {
    let mut rng = StdRng::seed_from_u64(0x11FE);

    // DKG, then publish the epoch in the directory over its canonical window.
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");
    let (opens, expires) = canonical_window(EPOCH);
    let members: Vec<(u32, String, ed25519::PublicKey)> = dealt
        .shares
        .iter()
        .map(|s| {
            (
                s.index.get(),
                format!("node-{}:0", s.index.get()),
                p2p_key(s.index.get() as u64),
            )
        })
        .collect();
    let mut dir = EpochDirectory::<PsoFpV1>::new();
    assert!(dir
        .finalize_epoch(
            EPOCH,
            0,
            &dealt.sharing,
            &dealt.att_sharing,
            &members,
            opens,
            expires
        )
        .unwrap()
        .is_yes());

    // One committee node installs its share (initially Pending, pre-open).
    let mut node = FpNode::<PsoFpV1>::new();
    node.install_epoch(EPOCH, 0, dealt.shares[0].clone(), EpochStatus::Pending);

    // The lifecycle driver: sync the node to the directory as of `day`.
    let sync = |node: &mut FpNode<PsoFpV1>, dir: &EpochDirectory<PsoFpV1>, day: u64| {
        node.apply_status(|e| dir.status(e, day).unwrap_or(EpochStatus::Expired))
    };
    let blinded = a_blinded(&mut rng);

    // Before open: directory says Pending → node refuses.
    let erased = sync(&mut node, &dir, opens - 1);
    assert!(erased.is_empty());
    assert!(matches!(
        node.evaluate_wire(EPOCH, 0, &[blinded.as_slice()]),
        Err(NodeError::EpochNotLive(EPOCH))
    ));

    // In window: directory says Live → node serves.
    sync(&mut node, &dir, opens);
    assert!(node.is_live(EPOCH));
    assert!(node.evaluate_wire(EPOCH, 0, &[blinded.as_slice()]).is_ok());

    // Still live at the last valid day.
    sync(&mut node, &dir, expires);
    assert!(node.evaluate_wire(EPOCH, 0, &[blinded.as_slice()]).is_ok());

    // Past expiry: directory says Expired → node ERASES its share (S4), reporting the
    // participant index captured pre-erasure (the DestructionAck's `node_id`).
    let my_id = dealt.shares[0].index.get();
    let erased = sync(&mut node, &dir, expires + 1);
    assert_eq!(
        erased,
        vec![(EPOCH, my_id)],
        "share must be erased on expiry, with its node_id"
    );
    assert!(!node.is_live(EPOCH));
    // The secret is gone — the node no longer even holds the epoch.
    assert!(matches!(
        node.evaluate_wire(EPOCH, 0, &[blinded.as_slice()]),
        Err(NodeError::UnknownEpoch(EPOCH))
    ));

    // But the directory keeps a public tombstone: stale requests get a clean
    // EXPIRED, not a wrong answer (spec-0004 §4).
    assert_eq!(dir.status(EPOCH, expires + 1), Some(EpochStatus::Expired));
    let info = dir.get(EPOCH, expires + 1).expect("tombstone present");
    assert_eq!(info.status, EpochStatus::Expired);
    assert_eq!(
        &info.pk_e,
        dealt.sharing.public(),
        "PK_e still served for verification"
    );
}

/// A node only erases epochs the directory expires — concurrent live epochs are
/// untouched, so overlapping keys coexist (spec-0004 §4: `≈⌈W/L⌉+1` live).
#[test]
fn sync_erases_only_expired_epochs() {
    let mut rng = StdRng::seed_from_u64(0x2);
    let dealt = Ceremony::<PsoFpV1>::run_local(&mut rng, b"ns", 7).expect("DKG");

    let mut dir = EpochDirectory::<PsoFpV1>::new();
    let members: Vec<(u32, String, ed25519::PublicKey)> = dealt
        .shares
        .iter()
        .map(|s| {
            (
                s.index.get(),
                format!("n{}:0", s.index.get()),
                p2p_key(s.index.get() as u64),
            )
        })
        .collect();
    let mut node = FpNode::<PsoFpV1>::new();
    // Two epochs the node holds; reuse the same sharing for the test.
    for e in [EPOCH, EPOCH + 4] {
        let (o, x) = canonical_window(e);
        assert!(dir
            .finalize_epoch(e, 0, &dealt.sharing, &dealt.att_sharing, &members, o, x)
            .unwrap()
            .is_yes());
        node.install_epoch(e, 0, dealt.shares[0].clone(), EpochStatus::Pending);
    }

    // A day where EPOCH has expired but EPOCH+4 is still live.
    let (open_next, _) = canonical_window(EPOCH + 4);
    let (_, expires_first) = canonical_window(EPOCH);
    assert!(
        open_next > expires_first,
        "windows are disjoint at this day"
    );

    let erased = node.apply_status(|e| dir.status(e, open_next).unwrap_or(EpochStatus::Expired));
    assert_eq!(
        erased,
        vec![(EPOCH, dealt.shares[0].index.get())],
        "only the expired epoch erased"
    );
    assert!(node.is_live(EPOCH + 4), "live epoch retained");
    assert!(matches!(
        node.node_id(EPOCH),
        Err(NodeError::UnknownEpoch(EPOCH))
    ));
}
