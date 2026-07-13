//! Management plane: a totally-ordered command log, deterministically applied,
//! yields one canonical directory on every node (S6), handles reshare and
//! destruction acks, and rejects split-brain finalizations.

use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use rand::{rngs::StdRng, SeedableRng};

use fp_core::{ed25519, EpochStatus, GroupKey, IdentityPublic, PsoFpV1};
use fp_state::management::dkg::{LocalCommittee, MemberSpec};
use fp_state::management::{canonical_window, Command, CommitteeError, ManagementState};

const A: u32 = 2907;
const B: u32 = 2911;

/// A deterministic dummy ed25519 p2p key from a seed (the mgmt log just carries it here).
fn p2p_key(seed: u64) -> IdentityPublic<PsoFpV1> {
    ed25519::PrivateKey::random(&mut StdRng::seed_from_u64(seed)).public_key()
}

fn members(dealt: &fp_state::management::dkg::DealtKey<PsoFpV1>) -> Vec<(u32, String, IdentityPublic<PsoFpV1>)> {
    dealt.shares.iter().map(|s| (s.index.get(), format!("n{}:0", s.index.get()), p2p_key(s.index.get() as u64))).collect()
}

/// Build a representative command log: finalize two epochs, reshare A (same
/// PK_e, new committee) as generation 1, and collect destruction acks for B.
fn sample_log(rng: &mut StdRng) -> (Vec<Command<PsoFpV1>>, GroupKey<PsoFpV1>) {
    let comm_a = LocalCommittee::<PsoFpV1>::generate(rng, b"dkg", 7).unwrap();
    let dealt_a = comm_a.dealt_key();
    let comm_b = LocalCommittee::<PsoFpV1>::generate(rng, b"dkg", 7).unwrap();
    let dealt_b = comm_b.dealt_key();

    // Reshare A: keep 6, add 1 — same PK_e, new Y_i/members.
    let spec: Vec<MemberSpec> = (0..6).map(MemberSpec::Continuing).chain([MemberSpec::New]).collect();
    let resh_a = comm_a.reshare(rng, b"dkg", 1, &spec).unwrap();
    let dealt_a2 = resh_a.dealt_key();

    let (ao, ax) = canonical_window(A);
    let (bo, bx) = canonical_window(B);
    let log = vec![
        Command::Finalize { epoch: A, generation: 0, opens_day: ao, expires_day: ax, sharing: dealt_a.sharing.clone(), members: members(&dealt_a) },
        Command::Finalize { epoch: B, generation: 0, opens_day: bo, expires_day: bx, sharing: dealt_b.sharing.clone(), members: members(&dealt_b) },
        // Reshare A as generation 1 (same PK_e, refreshed Y_i) — coexists with gen 0.
        Command::Finalize { epoch: A, generation: 1, opens_day: ao, expires_day: ax, sharing: dealt_a2.sharing.clone(), members: members(&dealt_a2) },
    ];
    let mut log = log;
    // 5 of B's nodes confirm erasure (t=5 ⇒ destroyed).
    for s in dealt_b.shares.iter().take(5) {
        log.push(Command::DestructionAck { epoch: B, node_id: s.index.get() });
    }
    // PK_e of A must be preserved across the reshare command.
    assert_eq!(dealt_a2.sharing.public(), dealt_a.sharing.public());
    (log, *dealt_a.sharing.public())
}

/// The defining property: two independent nodes applying the **same** ordered
/// log reach **identical** state — same PK_e/status per epoch, same destroyed
/// set. This is S6 (one canonical map, no split-brain).
#[test]
fn same_log_yields_identical_state() {
    let mut rng = StdRng::seed_from_u64(0x5);
    let (log, pk_a) = sample_log(&mut rng);

    let mut node1 = ManagementState::<PsoFpV1>::new();
    let mut node2 = ManagementState::<PsoFpV1>::new();

    // Apply the same log in two different chunkings but the same order.
    let (first, second) = log.split_at(2);
    assert!(node1.apply_log(first.iter().cloned()).is_empty());
    assert!(node1.apply_log(second.iter().cloned()).is_empty());
    assert!(node2.apply_log(log).is_empty());

    let day = canonical_window(A).0;
    for n in [&node1, &node2] {
        // A is live with the reshared committee (latest generation); its PK_e is unchanged.
        let info = n.directory().get(A, day).expect("A present");
        assert_eq!(info.status, EpochStatus::Live);
        assert_eq!(info.pk_e, pk_a, "PK_e drifted");
        assert_eq!(info.members.len(), 7);
        // B's key is provably destroyed (5 acks ≥ t).
        assert!(n.is_destroyed(B));
        assert_eq!(n.ack_count(B), 5);
    }
}

/// A split-brain finalize (different PK_e for a finalized epoch) is rejected
/// deterministically, leaving the first key canonical.
#[test]
fn split_brain_finalize_is_rejected() {
    let mut rng = StdRng::seed_from_u64(0x6);
    let a = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7).unwrap().dealt_key();
    let b = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7).unwrap().dealt_key();
    let (o, x) = canonical_window(A);

    let mut state = ManagementState::<PsoFpV1>::new();
    state
        .apply(Command::Finalize { epoch: A, generation: 0, opens_day: o, expires_day: x, sharing: a.sharing.clone(), members: members(&a) })
        .unwrap();

    // Different PK_e, same epoch ⇒ rejected; state unchanged.
    let err = state.apply(Command::Finalize { epoch: A, generation: 0, opens_day: o, expires_day: x, sharing: b.sharing.clone(), members: members(&b) });
    assert!(matches!(err, Err(CommitteeError::SplitBrain(A))));
    assert_eq!(state.directory().get(A, o).unwrap().pk_e, *a.sharing.public());
}

/// Destruction acks below `t` don't mark the key destroyed; duplicate acks from
/// the same node don't inflate the tally.
#[test]
fn destruction_acks_need_threshold() {
    let mut rng = StdRng::seed_from_u64(0x7);
    let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7).unwrap().dealt_key();
    let (o, x) = canonical_window(A);
    let mut state = ManagementState::<PsoFpV1>::new();
    state
        .apply(Command::Finalize { epoch: A, generation: 0, opens_day: o, expires_day: x, sharing: dealt.sharing.clone(), members: members(&dealt) })
        .unwrap();

    // 4 distinct acks (< t=5), plus a duplicate — not destroyed.
    for s in dealt.shares.iter().take(4) {
        state.apply(Command::DestructionAck { epoch: A, node_id: s.index.get() }).unwrap();
    }
    state.apply(Command::DestructionAck { epoch: A, node_id: dealt.shares[0].index.get() }).unwrap();
    assert_eq!(state.ack_count(A), 4, "duplicate ack ignored");
    assert!(!state.is_destroyed(A));

    // The 5th distinct ack tips it over t.
    state.apply(Command::DestructionAck { epoch: A, node_id: dealt.shares[4].index.get() }).unwrap();
    assert!(state.is_destroyed(A));
}
