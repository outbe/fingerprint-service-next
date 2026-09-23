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
    ed25519::PrivateKey::random(StdRng::seed_from_u64(seed)).public_key()
}

fn members(
    dealt: &fp_state::management::dkg::DealtKey<PsoFpV1>,
) -> Vec<(u32, String, IdentityPublic<PsoFpV1>)> {
    dealt
        .shares
        .iter()
        .map(|s| {
            (
                s.index.get(),
                format!("n{}:0", s.index.get()),
                p2p_key(s.index.get() as u64),
            )
        })
        .collect()
}

/// Build a representative command log: finalize two epochs, reshare A (same
/// PK_e, new committee) as generation 1, and collect destruction acks for B.
fn sample_log(rng: &mut StdRng) -> (Vec<Command<PsoFpV1>>, GroupKey<PsoFpV1>) {
    let comm_a = LocalCommittee::<PsoFpV1>::generate(rng, b"dkg", 7).unwrap();
    let dealt_a = comm_a.dealt_key();
    let comm_b = LocalCommittee::<PsoFpV1>::generate(rng, b"dkg", 7).unwrap();
    let dealt_b = comm_b.dealt_key();

    // Reshare A: keep 6, add 1 — same PK_e, new Y_i/members.
    let spec: Vec<MemberSpec> = (0..6)
        .map(MemberSpec::Continuing)
        .chain([MemberSpec::New])
        .collect();
    let resh_a = comm_a.reshare(rng, b"dkg", 1, &spec).unwrap();
    let dealt_a2 = resh_a.dealt_key();

    let (ao, ax) = canonical_window(A);
    let (bo, bx) = canonical_window(B);
    let log = vec![
        Command::Finalize {
            epoch: A,
            generation: 0,
            opens_day: ao,
            expires_day: ax,
            sharing: dealt_a.sharing.clone(),
            att_sharing: dealt_a.att_sharing.clone(),
            members: members(&dealt_a),
        },
        Command::Finalize {
            epoch: B,
            generation: 0,
            opens_day: bo,
            expires_day: bx,
            sharing: dealt_b.sharing.clone(),
            att_sharing: dealt_b.att_sharing.clone(),
            members: members(&dealt_b),
        },
        // Reshare A as generation 1 (same PK_e, refreshed Y_i) — coexists with gen 0.
        Command::Finalize {
            epoch: A,
            generation: 1,
            opens_day: ao,
            expires_day: ax,
            sharing: dealt_a2.sharing.clone(),
            att_sharing: dealt_a2.att_sharing.clone(),
            members: members(&dealt_a2),
        },
    ];
    let mut log = log;
    // 5 of B's nodes confirm erasure (t=5 ⇒ destroyed).
    for s in dealt_b.shares.iter().take(5) {
        log.push(Command::DestructionAck {
            epoch: B,
            node_id: s.index.get(),
        });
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

    // Apply the same log per command (the consensus path: one `apply` per ordered command)
    // in two different chunkings but the same order — every command applies cleanly.
    let (first, second) = log.split_at(2);
    for cmd in first.iter().cloned().chain(second.iter().cloned()) {
        let _ = node1.apply(cmd).expect("clean log");
    }
    for cmd in log {
        let _ = node2.apply(cmd).expect("clean log");
    }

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
    let a = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7)
        .unwrap()
        .dealt_key();
    let b = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7)
        .unwrap()
        .dealt_key();
    let (o, x) = canonical_window(A);

    let mut state = ManagementState::<PsoFpV1>::new();
    assert!(state
        .apply(Command::Finalize {
            epoch: A,
            generation: 0,
            opens_day: o,
            expires_day: x,
            sharing: a.sharing.clone(),
            att_sharing: a.att_sharing.clone(),
            members: members(&a)
        })
        .unwrap()
        .is_yes());

    // Different PK_e, same epoch ⇒ rejected; state unchanged.
    let err = state.apply(Command::Finalize {
        epoch: A,
        generation: 0,
        opens_day: o,
        expires_day: x,
        sharing: b.sharing.clone(),
        att_sharing: b.att_sharing.clone(),
        members: members(&b),
    });
    assert!(matches!(err, Err(CommitteeError::SplitBrain(A))));
    assert_eq!(
        state.directory().get(A, o).unwrap().pk_e,
        *a.sharing.public()
    );
}

/// Destruction acks below `t` don't mark the key destroyed; duplicate acks from
/// the same node don't inflate the tally.
#[test]
fn destruction_acks_need_threshold() {
    let mut rng = StdRng::seed_from_u64(0x7);
    let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7)
        .unwrap()
        .dealt_key();
    let (o, x) = canonical_window(A);
    let mut state = ManagementState::<PsoFpV1>::new();
    assert!(state
        .apply(Command::Finalize {
            epoch: A,
            generation: 0,
            opens_day: o,
            expires_day: x,
            sharing: dealt.sharing.clone(),
            att_sharing: dealt.att_sharing.clone(),
            members: members(&dealt)
        })
        .unwrap()
        .is_yes());

    // 4 distinct acks (< t=5), plus a duplicate — not destroyed.
    for s in dealt.shares.iter().take(4) {
        assert!(state
            .apply(Command::DestructionAck {
                epoch: A,
                node_id: s.index.get()
            })
            .unwrap()
            .is_yes());
    }
    assert!(
        !state
            .apply(Command::DestructionAck {
                epoch: A,
                node_id: dealt.shares[0].index.get()
            })
            .unwrap()
            .is_yes(),
        "a duplicate ack mutates nothing, so it owes no durable snapshot"
    );
    assert_eq!(state.ack_count(A), 4, "duplicate ack ignored");
    assert!(!state.is_destroyed(A));

    // The 5th distinct ack tips it over t.
    assert!(state
        .apply(Command::DestructionAck {
            epoch: A,
            node_id: dealt.shares[4].index.get()
        })
        .unwrap()
        .is_yes());
    assert!(state.is_destroyed(A));
}

/// Restoring from a snapshot replays the directory in ASCENDING `(epoch, generation)` order, so
/// the retention prune drops the OLDEST generation — a descending replay would silently discard
/// the NEWEST records, the one bug this ordering exists to prevent. It also shows retention is
/// live config, not snapshot data: restoring under a smaller `N` keeps the newest `N`, which is
/// what a running node would converge to on its next `Finalize`.
#[test]
fn restore_replays_ascending_so_retention_drops_the_oldest_generation() {
    let mut rng = StdRng::seed_from_u64(0x51);
    let comm = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7).unwrap();
    let dealt = comm.dealt_key();
    let (o, x) = canonical_window(A);

    // Four generations retained (same PK_e each time — a reshare chain).
    let mut state = ManagementState::<PsoFpV1>::with_keep_generations(4);
    for g in 0..4u32 {
        assert!(state
            .apply(Command::Finalize {
                epoch: A,
                generation: g,
                opens_day: o,
                expires_day: x,
                sharing: dealt.sharing.clone(),
                att_sharing: dealt.att_sharing.clone(),
                members: members(&dealt),
            })
            .unwrap()
            .is_yes());
    }
    assert_eq!(state.directory().list_generations(A), vec![0, 1, 2, 3]);
    let snapshot = state.snapshot();

    // Restored under N = 3: the NEWEST three survive.
    let restored =
        ManagementState::<PsoFpV1>::restore(snapshot, 3, fp_canonical::Calendar::production(0))
            .expect("restore");
    assert_eq!(
        restored.directory().list_generations(A),
        vec![1, 2, 3],
        "ascending replay + prune keeps the newest N, never the oldest"
    );
    assert_eq!(restored.directory().latest_generation(A), Some(3));
    assert_eq!(
        restored.directory().get(A, o).unwrap().pk_e,
        *dealt.sharing.public(),
        "the restored record still serves PK_e"
    );

    // Restored under a LARGER N: nothing extra appears, nothing is lost.
    let restored_wide = ManagementState::<PsoFpV1>::restore(
        state.snapshot(),
        9,
        fp_canonical::Calendar::production(0),
    )
    .expect("restore");
    assert_eq!(
        restored_wide.directory().list_generations(A),
        vec![0, 1, 2, 3]
    );
}

/// `destroyed` is PATH-DEPENDENT and therefore snapshotted verbatim, never recomputed: acks that
/// reach quorum BEFORE the epoch is finalized leave it undestroyed forever (the tally is only
/// tested when an ack applies). A restore that replayed the acks against the restored directory
/// would destroy the epoch the original run had not — so this asserts the restored bookkeeping
/// matches the RUN, not what a replay would conclude.
#[test]
fn restore_keeps_destruction_bookkeeping_verbatim() {
    let mut rng = StdRng::seed_from_u64(0x52);
    let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 7)
        .unwrap()
        .dealt_key();
    let (o, x) = canonical_window(A);
    let mut state = ManagementState::<PsoFpV1>::new();

    // Every node acks BEFORE the Finalize: the tally is complete, but no committee size was
    // known when each ack applied, so the epoch is not destroyed.
    for s in &dealt.shares {
        assert!(state
            .apply(Command::DestructionAck {
                epoch: A,
                node_id: s.index.get()
            })
            .unwrap()
            .is_yes());
    }
    assert!(state
        .apply(Command::Finalize {
            epoch: A,
            generation: 0,
            opens_day: o,
            expires_day: x,
            sharing: dealt.sharing.clone(),
            att_sharing: dealt.att_sharing.clone(),
            members: members(&dealt),
        })
        .unwrap()
        .is_yes());
    assert_eq!(state.ack_count(A), 7);
    assert!(
        !state.is_destroyed(A),
        "a Finalize after the acks never re-tests the tally"
    );

    let restored = ManagementState::<PsoFpV1>::restore(
        state.snapshot(),
        3,
        fp_canonical::Calendar::production(0),
    )
    .expect("restore");
    assert_eq!(
        restored.ack_count(A),
        7,
        "the ack tally is restored verbatim"
    );
    assert!(
        !restored.is_destroyed(A),
        "destroyed must be restored verbatim, not recomputed from acks + directory"
    );
}

/// A snapshot cannot smuggle in a wrong `Y_i`: the verification keys are NOT stored, they are
/// re-derived from the stored sharing on restore. A member outside the sharing therefore fails
/// loudly as `UnknownMember` instead of yielding a plausible-but-wrong key the node would serve.
#[test]
fn a_member_outside_the_sharing_fails_the_restore_loudly() {
    use fp_state::management::{MgmtSnapshot, SnapshotEpoch, SnapshotGeneration};

    let mut rng = StdRng::seed_from_u64(0x53);
    let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"dkg", 5)
        .unwrap()
        .dealt_key();
    let (o, x) = canonical_window(A);
    let mut tampered = members(&dealt);
    tampered.push((999, "ghost:0".into(), p2p_key(999))); // no share in this sharing

    let snapshot = MgmtSnapshot::<PsoFpV1> {
        epochs: vec![SnapshotEpoch {
            entry: None,
            epoch: A,
            generations: vec![SnapshotGeneration {
                generation: 0,
                opens_day: o,
                expires_day: x,
                sharing: dealt.sharing.clone(),
                att_sharing: dealt.att_sharing.clone(),
                members: tampered,
            }],
        }],
        acks: Default::default(),
        destroyed: Default::default(),
        dkg_agreements: Default::default(),
    };
    let err =
        ManagementState::<PsoFpV1>::restore(snapshot, 3, fp_canonical::Calendar::production(0))
            .map(|_| ())
            .unwrap_err();
    assert!(
        matches!(
            err,
            CommitteeError::UnknownMember {
                epoch: A,
                node_id: 999
            }
        ),
        "a corrupt member must fail the restore, not produce a served record: {err:?}"
    );
}

/// The whole management half round-trips through a snapshot: directory records (PK_e, members,
/// each re-derived Y_i, window, sharing), the ack tally, the destroyed set and the DKG
/// agreements. This is the serving contract a restarted node must meet.
#[test]
fn snapshot_restore_preserves_everything_served() {
    let mut rng = StdRng::seed_from_u64(0x54);
    let (log, pk_e) = sample_log(&mut rng);
    let mut state = ManagementState::<PsoFpV1>::new();
    for cmd in log {
        let _ = state.apply(cmd).expect("the sample log applies cleanly");
    }
    // …plus a DKG agreement, so the round-trip covers all three command families.
    let agreed: Vec<(IdentityPublic<PsoFpV1>, [u8; 32])> =
        (1..=3u64).map(|i| (p2p_key(i), [i as u8; 32])).collect();
    assert!(state
        .apply(Command::AgreeQualifiedLogs {
            round: A as u64,
            qualified: agreed
        })
        .unwrap()
        .is_yes());
    let qualified = state.dkg_qualified(A as u64).cloned();
    assert!(
        qualified.is_some(),
        "the agreement is in the pre-snapshot state"
    );
    assert!(
        state.is_destroyed(B),
        "B reached its destruction quorum pre-snapshot"
    );

    let restored = ManagementState::<PsoFpV1>::restore(
        state.snapshot(),
        3,
        fp_canonical::Calendar::production(0),
    )
    .expect("restore");
    let (ao, _) = canonical_window(A);
    for epoch in [A, B] {
        let before = state.directory().get(epoch, ao).expect("served before");
        let after = restored.directory().get(epoch, ao).expect("served after");
        assert_eq!(before.pk_e, after.pk_e);
        assert_eq!(before.generation, after.generation);
        assert_eq!(before.status, after.status);
        assert_eq!(before.opens_day, after.opens_day);
        assert_eq!(before.expires_day, after.expires_day);
        assert_eq!(before.sharing.public(), after.sharing.public());
        assert_eq!(before.members.len(), after.members.len());
        for (b, a) in before.members.iter().zip(&after.members) {
            assert_eq!(b.node_id, a.node_id);
            assert_eq!(b.endpoint, a.endpoint);
            assert_eq!(b.p2p_key, a.p2p_key);
            assert_eq!(
                b.verification_key, a.verification_key,
                "Y_i re-derived identically"
            );
        }
        assert_eq!(
            state.directory().list_generations(epoch),
            restored.directory().list_generations(epoch)
        );
        assert_eq!(state.ack_count(epoch), restored.ack_count(epoch));
        assert_eq!(state.is_destroyed(epoch), restored.is_destroyed(epoch));
    }
    assert_eq!(restored.directory().get(A, ao).unwrap().pk_e, pk_e);
    assert_eq!(restored.dkg_qualified(A as u64).cloned(), qualified);
}
