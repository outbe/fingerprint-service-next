//! Epoch directory: finalize from a real DKG sharing, derive the status
//! lifecycle by day, expose PK_e + Y_i, enforce the S6 single-PK_e anchor, and
//! coexist reshare generations under one stable PK_e (S5).

use commonware_codec::Encode as _;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use fp_canonical::WINDOW_DAYS;
use fp_core::{ed25519, EpochStatus, IdentityPublic, MinSig, PsoFpV1};
use fp_state::management::dkg::{Ceremony, DealtKey};
use fp_state::management::{canonical_window, CommitteeError, EpochDirectory};
use rand::{rngs::StdRng, SeedableRng};

const EPOCH: u32 = 2907; // spec-0002 V1 epoch

fn committee(seed: u64) -> DealtKey<PsoFpV1> {
    let mut rng = StdRng::seed_from_u64(seed);
    Ceremony::<PsoFpV1>::run_local(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG")
}

/// A deterministic dummy ed25519 p2p key from a seed (the directory just carries it here).
fn p2p_key(seed: u64) -> IdentityPublic<PsoFpV1> {
    ed25519::PrivateKey::random(StdRng::seed_from_u64(seed)).public_key()
}

fn members_of(dealt: &DealtKey<PsoFpV1>) -> Vec<(u32, String, IdentityPublic<PsoFpV1>)> {
    dealt
        .shares
        .iter()
        .map(|s| {
            (
                s.index.get(),
                format!("node-{}.fs.pso:9090", s.index.get()),
                p2p_key(s.index.get() as u64),
            )
        })
        .collect()
}

/// Finalize an epoch and serve it: PK_e + each member's Y_i are exposed, and the
/// status tracks the day across the `[opens, expires]` window.
#[test]
fn finalize_and_serve_with_day_status() {
    let dealt = committee(0xD1);
    let (opens, expires) = canonical_window(EPOCH);
    let mut dir = EpochDirectory::<PsoFpV1>::new();
    assert!(
        dir.finalize_epoch(
            EPOCH,
            0,
            &dealt.sharing,
            &dealt.att_sharing,
            &members_of(&dealt),
            opens,
            expires
        )
        .expect("finalize")
        .is_yes(),
        "a first finalize inserts a record"
    );

    // Status lifecycle.
    assert_eq!(dir.status(EPOCH, opens - 1), Some(EpochStatus::Pending));
    assert_eq!(dir.status(EPOCH, opens), Some(EpochStatus::Live));
    assert_eq!(dir.status(EPOCH, expires), Some(EpochStatus::Live));
    assert_eq!(dir.status(EPOCH, expires + 1), Some(EpochStatus::Expired));
    assert_eq!(dir.status(9999, opens), None, "unknown epoch");

    // Served record exposes PK_e and the verification keys, matching the DKG's own
    // sharing / shares (S3 anchor — Y_i comes from finalized consensus).
    let info = dir.get(EPOCH, opens).expect("epoch present");
    assert_eq!(info.status, EpochStatus::Live);
    assert_eq!(&info.pk_e, dealt.sharing.public(), "PK_e matches sharing");
    assert_eq!(
        &info.pk_att,
        dealt.att_sharing.public(),
        "PK_att matches the attestation sharing"
    );
    assert_ne!(
        info.pk_att.encode(),
        info.pk_e.encode(),
        "the two epoch keys are independent"
    );
    assert_eq!(info.members.len(), 7);
    for (m, share) in info.members.iter().zip(dealt.att_shares.iter()) {
        assert_eq!(m.att_verification_key, share.public::<MinSig>(), "Y_att_i");
    }
    for (m, share) in info.members.iter().zip(dealt.shares.iter()) {
        assert_eq!(m.node_id, share.index.get());
        assert_eq!(m.verification_key, share.public::<MinSig>(), "Y_i mismatch");
        assert!(m.endpoint.starts_with("node-"));
    }

    // Window math: expires = e_end + W (constants from fp_canonical, the single home).
    assert_eq!(expires, opens + 7 - 1 + WINDOW_DAYS as u64);
}

/// S6: a second, different PK_e for the same epoch is rejected (split-brain),
/// while re-finalizing with the same PK_e is idempotent.
#[test]
fn rejects_split_brain_pk_e() {
    let a = committee(1);
    let b = committee(2); // independent DKG ⇒ different PK_e
    let (opens, expires) = canonical_window(EPOCH);
    let mut dir = EpochDirectory::<PsoFpV1>::new();

    assert!(dir
        .finalize_epoch(
            EPOCH,
            0,
            &a.sharing,
            &a.att_sharing,
            &members_of(&a),
            opens,
            expires
        )
        .unwrap()
        .is_yes());

    // Same epoch, different key ⇒ rejected.
    assert!(matches!(
        dir.finalize_epoch(
            EPOCH,
            0,
            &b.sharing,
            &b.att_sharing,
            &members_of(&b),
            opens,
            expires
        ),
        Err(CommitteeError::SplitBrain(EPOCH))
    ));

    // Same epoch, same key ⇒ idempotent.
    assert!(
        !dir.finalize_epoch(
            EPOCH,
            0,
            &a.sharing,
            &a.att_sharing,
            &members_of(&a),
            opens,
            expires
        )
        .expect("idempotent re-finalize")
        .is_yes(),
        "an identical re-finalize mutates nothing, so it owes no durable snapshot"
    );

    // Original key still served.
    assert_eq!(&dir.get(EPOCH, opens).unwrap().pk_e, a.sharing.public());
}

/// S5 generation model: reshare generations coexist under one stable PK_e — the latest
/// wins default queries, both are retrievable by generation with distinct Y_i, a
/// conflicting re-finalize of a generation is `GenerationConflict` (not split-brain), and
/// only the last N generations are retained.
#[test]
fn reshare_generations_coexist_and_bound() {
    use fp_state::management::dkg::{LocalCommittee, MemberSpec};

    let mut rng = StdRng::seed_from_u64(0x6);
    let comm = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"PSO-FP-v1-dkg", 7).expect("DKG");
    let gen0 = comm.dealt_key();
    let pk_e = *gen0.sharing.public();
    let (opens, expires) = canonical_window(EPOCH);
    let spec: Vec<MemberSpec> = (0..7).map(MemberSpec::Continuing).collect();

    let mut dir = EpochDirectory::<PsoFpV1>::new().with_keep_generations(2);
    let m0 = members_of(&gen0);
    assert!(dir
        .finalize_epoch(
            EPOCH,
            0,
            &gen0.sharing,
            &gen0.att_sharing,
            &m0,
            opens,
            expires
        )
        .unwrap()
        .is_yes());

    // Reshare to generation 1 — same PK_e, refreshed Y_i (a different polynomial).
    let resh1 = comm.reshare(&mut rng, b"PSO-FP-v1-dkg", 1, &spec).unwrap();
    let gen1 = resh1.dealt_key();
    assert_eq!(gen1.sharing.public(), &pk_e, "PK_e stable across reshare");
    assert_eq!(
        gen1.att_sharing.public(),
        gen0.att_sharing.public(),
        "PK_att stable across reshare"
    );
    assert_ne!(
        gen1.att_shares[0].public::<MinSig>().encode(),
        gen0.att_shares[0].public::<MinSig>().encode(),
        "the attestation shares are refreshed too"
    );
    assert!(dir
        .finalize_epoch(
            EPOCH,
            1,
            &gen1.sharing,
            &gen1.att_sharing,
            &members_of(&gen1),
            opens,
            expires
        )
        .unwrap()
        .is_yes());

    // Both coexist; latest wins the default query; each retrievable by generation.
    assert_eq!(dir.latest_generation(EPOCH), Some(1));
    assert_eq!(dir.list_generations(EPOCH), vec![0, 1]);
    assert_eq!(dir.get(EPOCH, opens).unwrap().generation, 1);
    let y0 = dir.get_generation(EPOCH, 0, opens).unwrap();
    let y1 = dir.get_generation(EPOCH, 1, opens).unwrap();
    assert_eq!(y0.pk_e, y1.pk_e, "one PK_e across generations");
    assert_ne!(
        y0.members[0].verification_key, y1.members[0].verification_key,
        "Y_i refreshed"
    );

    // Re-finalizing (epoch, gen 1) with gen-0's Y_i (same PK_e, different Y_i) is a
    // GenerationConflict — NOT split-brain (PK_e is unchanged).
    assert!(matches!(
        dir.finalize_epoch(
            EPOCH,
            1,
            &gen0.sharing,
            &gen0.att_sharing,
            &m0,
            opens,
            expires
        ),
        Err(CommitteeError::GenerationConflict {
            epoch: EPOCH,
            generation: 1
        })
    ));

    // keep-last-2: reshare to gen 2 → gen 0 ages out.
    let resh2 = resh1.reshare(&mut rng, b"PSO-FP-v1-dkg", 2, &spec).unwrap();
    let gen2 = resh2.dealt_key();
    assert!(dir
        .finalize_epoch(
            EPOCH,
            2,
            &gen2.sharing,
            &gen2.att_sharing,
            &members_of(&gen2),
            opens,
            expires
        )
        .unwrap()
        .is_yes());
    assert_eq!(
        dir.list_generations(EPOCH),
        vec![1, 2],
        "keep-last-2 evicts gen 0"
    );
    assert!(
        dir.get_generation(EPOCH, 0, opens).is_none(),
        "gen 0 aged out"
    );
}
