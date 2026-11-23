//! Live multi-node FS consensus via the commonware **`Application` extension +
//! `marshal`** assembly (`Deferred`/`Marshaled` + buffered broadcast + resolver + archives +
//! Simplex `Engine`), fully actor-based. N validators run real over-the-wire
//! consensus; a claim submitted through the [`FsMailbox`] is proposed, finalized,
//! and applied on every node, converging to a byte-identical committed root.
//!
//! The unified FS engine carries the dedup command family (`ClaimBatch`/`Seal`/`Evict`)
//! alongside the DKG-agreement + epoch lifecycle; this exercises the dedup path at
//! CI speed (deterministic runtime + simulated p2p) — the cross-process e2e is `#[ignore]`d.

use std::collections::HashMap;
use std::num::{NonZeroU32, NonZeroU64, NonZeroUsize};
use std::time::Duration;

use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
use commonware_runtime::{deterministic, Clock, Quota, Runner, Supervisor};

use fp_canonical::Calendar;
use fp_consensus::{FsEngine, FsEngineConfig, FsSubmitError};
use fp_core::{EpochStatus, PsoFpV1};
use fp_state::dedup::{
    BucketAccumulator, ClaimEntry, ClaimStatus, DedupConfig, DedupError, LoaderContext, SealState,
    SumAccumulator,
};
use fp_state::fs::{FsCommand, FsRejection, FsState, MgmtRestore};
use fp_state::management::dkg::LocalCommittee;
use rand::{rngs::StdRng, SeedableRng};

/// The fold an honest proposer declares for a batch that won exactly `won` — built the way a
/// caller would, from its own records, with no reference to server state. The FS recomputes the
/// same value from its finalized claims and refuses a seal that disagrees.
fn fold_of(won: &[([u8; 32], LoaderContext)]) -> [u8; 32] {
    let mut acc = SumAccumulator::<PsoFpV1>::empty();
    for (f, ctx) in won {
        acc.add(f, ctx);
    }
    acc.root_bytes()
}

const N: u32 = 4;

/// The attester address and per-attempt seal id every `Seal` in this harness carries. The
/// signature check that establishes them lives at the gRPC front door (`fp-grpc`), which is not
/// in this test's stack; here they are what the front door would already have verified, and what
/// the replicated record must carry back unchanged.
const ATTESTER: [u8; 20] = [0xA7; 20];
const SEAL_ID: [u8; 32] = [0x5D; 32];

#[test]
fn live_marshal_fs_converges() {
    let namespace = b"fp-fs".to_vec();
    let executor = deterministic::Runner::timed(Duration::from_secs(300));
    let roots: Vec<[u8; 32]> = executor.start(move |mut context| async move {
        // Validator identities + ed25519 schemes.
        let fixture = ed_scheme::fixture(&mut context, &namespace, N);
        let participants = fixture.participants.clone();
        let schemes = fixture.schemes.clone();

        // Simulated all-to-all network.
        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            participants.clone(),
        )
        .await;
        network.start();

        // Five channels per node: Simplex vote/cert/resolver + marshal backfill/broadcast.
        // Finite: the engines preallocate queues of the channel capacity the simulated network
        // reports (`max_peers_per_set x burst`), so an unbounded burst is an unbounded allocation.
        let quota = Quota::per_second(NonZeroU32::new(1_024).unwrap());
        let mut regs = HashMap::new();
        for v in &participants {
            let c = oracle.control(v.clone());
            let vote = c.register(0, quota).await.unwrap();
            let cert = c.register(1, quota).await.unwrap();
            let res = c.register(2, quota).await.unwrap();
            let backfill = c.register(3, quota).await.unwrap();
            let broadcast = c.register(4, quota).await.unwrap();
            regs.insert(v.clone(), (vote, cert, res, backfill, broadcast));
        }
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for v1 in &participants {
            for v2 in &participants {
                if v1 != v2 {
                    oracle
                        .add_link(v1.clone(), v2.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        // Assemble one FS validator per node via the marshal Application extension.
        let mut engine_handles = Vec::new();
        let mut fs_handles = Vec::new();
        for (idx, v) in participants.iter().enumerate() {
            let state = FsState::<PsoFpV1, _>::open(
                context.child("state").with_attribute("node", idx),
                DedupConfig::new(format!("st{idx}")),
            )
            .await
            .unwrap();
            let (vote, cert, res, backfill, broadcast) = regs.remove(v).unwrap();
            let engine = FsEngine::new(
                context.child("node").with_attribute("node", idx),
                schemes[idx].clone(),
                state,
                oracle.manager(),
                oracle.control(v.clone()),
                FsEngineConfig::new(
                    v.clone(),
                    Calendar::production(0),
                    MgmtRestore::Restore,
                    NonZeroU64::new(1_000_000).unwrap(),
                    format!("fs{idx}"),
                ),
                backfill,
            )
            .await
            .expect("assemble the FS engine (store recovery included)");
            let (handle, handles) = engine.start(vote, cert, res, broadcast);
            fs_handles.push(handle);
            engine_handles.push(handles);
        }

        // Mesh warmup (peer discovery for the buffered broadcast + resolver).
        context.sleep(Duration::from_secs(5)).await;

        // Node 0 SYNCHRONOUSLY claims F1 under cursor 10: submit to the p2p log →
        // await finalization → first-claim outcome (the single-service dedup call).
        let claimed = fs_handles[0]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))],
            )
            .await
            .expect("claim finalized");
        assert_eq!(claimed.len(), 1);
        assert!(
            matches!(claimed[0].status, ClaimStatus::Claimed),
            "first claim must win, got {:?}",
            claimed[0].status
        );

        // Node 1 claims the SAME F1 under a DIFFERENT cursor → duplicate (cross-SRA
        // dedup, resolved by the finalized order over the replicated log).
        let dup = fs_handles[1]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([20; 32]))],
            )
            .await
            .expect("claim finalized");
        assert!(
            matches!(dup[0].status, ClaimStatus::Duplicate { .. }),
            "second cursor must be a duplicate, got {:?}",
            dup[0].status
        );

        // The Phase-7 `PoolSum` read surface (served beside `CommittedRoot` by the
        // state-owning applier): every replica answers the IDENTICAL pool sum for the
        // winning cursor — one first-claim, folded live, sound — and `None` for the losing
        // cursor, whose duplicate never entered a pool. (Seal validation itself runs inside
        // apply, not through this read — see `FsMailbox::pool_sum`.)
        let mut pool_sums = Vec::new();
        for h in &fs_handles {
            pool_sums.push(h.pool_sum(LoaderContext::new([10; 32]), 0).await);
        }
        let winner_pool = pool_sums[0].expect("the winning cursor's pool is readable");
        assert_eq!(
            (winner_pool.fs_epoch, winner_pool.count, winner_pool.sound),
            (0, 1, true),
            "one finalized first-claim, folded live in this process"
        );
        assert!(
            pool_sums.iter().all(|p| *p == pool_sums[0]),
            "replicas diverged on the pool sum: {pool_sums:?}"
        );
        assert!(
            fs_handles[0]
                .pool_sum(LoaderContext::new([20; 32]), 0)
                .await
                .is_none(),
            "the losing cursor holds no pool (its only record lost)"
        );

        // Seal count binding (FR-3 weak form), over the replicated log. Seal-before-claims:
        // a cursor with no finalized first-claims is deterministically rejected.
        let premature = fs_handles[0]
            .seal(
                LoaderContext::new([30; 32]),
                0,
                1,
                [0; 32],
                ATTESTER,
                SEAL_ID,
            )
            .await;
        assert!(
            matches!(
                premature,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(
                    DedupError::SealCountMismatch {
                        declared: 1,
                        counted: 0,
                        ..
                    }
                )))
            ),
            "seal before claims must be rejected, got {premature:?}"
        );

        // The losing cursor's duplicate never entered its pool — its seal is rejected too.
        let loser = fs_handles[2]
            .seal(
                LoaderContext::new([20; 32]),
                0,
                1,
                [0; 32],
                ATTESTER,
                SEAL_ID,
            )
            .await;
        assert!(
            matches!(
                loser,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(
                    DedupError::SealCountMismatch {
                        declared: 1,
                        counted: 0,
                        ..
                    }
                )))
            ),
            "a cursor whose only record lost must not seal, got {loser:?}"
        );

        // Seal after all claims: cursor 10 won exactly one first-claim; a matching count
        // seals — submitted on a DIFFERENT node than the one that claimed.
        let ctx_10 = LoaderContext::new([10; 32]);
        let fold_10 = fold_of(&[([1; 32], ctx_10)]);
        let sealed = fs_handles[1]
            .seal(ctx_10, 0, 1, fold_10, ATTESTER, SEAL_ID)
            .await
            .expect("seal finalized");
        assert_eq!(sealed.record.count, 1);
        // The record also carries what the committee will SIGN into the seal handle: the
        // fs-epoch of the single live pool the sum binding established (the claims above were
        // made in epoch 0), whose attestation key certifies it. An FS-established fact; the
        // record states no day.
        assert_eq!(
            sealed.record.fs_epoch, 0,
            "the pool epoch the claims were made under"
        );
        // ...and the attester pair the front door established, carried verbatim through
        // consensus onto every replica's record — the remaining two inputs to the handle
        // message, and what makes a read-path certificate possible at all.
        assert_eq!(
            sealed.record.attester, ATTESTER,
            "the verified attester address"
        );
        assert_eq!(sealed.record.seal_id, SEAL_ID, "the signed attempt id");

        // Replay: an identical re-seal is an idempotent no-op returning the same record —
        // INCLUDING the signed epoch, so a retried seal answers over the identical message.
        let replay = fs_handles[0]
            .seal(ctx_10, 0, 1, fold_10, ATTESTER, SEAL_ID)
            .await
            .expect("re-seal finalized");
        assert_eq!(
            replay, sealed,
            "identical re-seal must return the original record"
        );

        // Equivocation over the replicated log: the SAME attempt id with other aggregates is a
        // `SealConflict` on every node — an attempt is immutable once proposed, and the conflict
        // is checked before the count binding this count would also fail.
        let mutated = fs_handles[3]
            .seal(ctx_10, 0, 2, fold_10, ATTESTER, SEAL_ID)
            .await;
        assert!(
            matches!(
                mutated,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(
                    DedupError::SealConflict { .. }
                )))
            ),
            "the same seal_id with other aggregates must conflict, got {mutated:?}"
        );

        // The two-step seal (over the replicated log): a `Seal` request only PROPOSES, so the
        // record is `Proposed` and cursor 10's pool stays open — a NEW claim under it is
        // `Claimed` on every node (submitted on a DIFFERENT node than sealed), not frozen.
        // `ClaimAfterConfirm` attaches only once settlement confirms the record, which nothing on
        // the live path does yet.
        assert_eq!(
            sealed.record.state,
            SealState::Proposed,
            "a request proposes"
        );
        let open = fs_handles[2]
            .claim(
                0,
                vec![ClaimEntry::new([99; 32], LoaderContext::new([10; 32]))],
            )
            .await
            .expect("a claim under a proposed ctx finalizes");
        assert!(
            matches!(open[0].status, ClaimStatus::Claimed),
            "a new claim under a proposed ctx must not be frozen, got {:?}",
            open[0].status
        );

        // And an idempotent re-claim of the sealed batch's own record stays Idempotent — a full
        // replay of a sealed batch is harmless end-to-end.
        let replayed = fs_handles[3]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))],
            )
            .await
            .expect("idempotent re-claim finalized");
        assert!(
            matches!(replayed[0].status, ClaimStatus::Idempotent),
            "re-claim of the sealed set must be Idempotent, got {:?}",
            replayed[0].status
        );

        // A second attempt: the sync re-run from the same cursor keeps `ctx`, proposes
        // under a fresh seal id, and folds the whole grown pool. Accepted while the pool is only
        // proposed; both attempts are then held on every replica, and the pool's current attempt
        // is the latest.
        let retry_id = [0x5E; 32];
        let fold_10_grown = fold_of(&[([1; 32], ctx_10), ([99; 32], ctx_10)]);
        let second = fs_handles[0]
            .seal(ctx_10, 0, 2, fold_10_grown, ATTESTER, retry_id)
            .await
            .expect("a second attempt over the grown pool finalizes");
        assert_eq!(second.record.count, 2);
        assert_eq!(second.record.seal_id, retry_id);
        assert_eq!(second.record.state, SealState::Proposed);
        // The submitting node has applied it; poll the others until they have too.
        for h in &fs_handles {
            let mut current = None;
            for _ in 0..120 {
                current = h.seal_of(ctx_10, 0).await;
                if current == Some(second.record) {
                    break;
                }
                context.sleep(Duration::from_millis(500)).await;
            }
            assert_eq!(
                current,
                Some(second.record),
                "replicas diverged on the current attempt"
            );
            assert_eq!(
                h.attempt_of(ctx_10, 0, SEAL_ID).await,
                Some(sealed.record),
                "the first attempt is kept beside the second"
            );
        }

        // Lifecycle: node 0 records the epoch directory THROUGH consensus with a generation-0
        // Finalize; every replica finalizes it and can read back the day-derived status via the
        // new `epoch_status` surface (what the keyring bridge polls). The sharing is a local
        // threshold key just for the directory record; the consensus identities are separate.
        let dk = LocalCommittee::<PsoFpV1>::generate(
            &mut StdRng::seed_from_u64(7),
            b"fs-live",
            N as usize,
        )
        .unwrap()
        .dealt_key();
        fs_handles[0].submit(FsCommand::Finalize {
            epoch: 0,
            generation: 0,
            opens_day: 0,
            expires_day: 27,
            sharing: dk.sharing.clone(),
            att_sharing: dk.att_sharing.clone(),
            members: dk
                .shares
                .iter()
                .map(|s| {
                    use commonware_cryptography::Signer as _;
                    use commonware_math::algebra::Random as _;
                    let key = commonware_cryptography::ed25519::PrivateKey::random(
                        StdRng::seed_from_u64(s.index.get() as u64),
                    )
                    .public_key();
                    (s.index.get(), format!("n{}", s.index.get()), key)
                })
                .collect(),
        });
        // Poll the read surface until the Finalize is finalized + applied on node 0.
        let mut finalized = false;
        for _ in 0..120 {
            if fs_handles[0].epoch_status(0, 0).await.is_some() {
                finalized = true;
                break;
            }
            context.sleep(Duration::from_millis(500)).await;
        }
        assert!(
            finalized,
            "generation-0 Finalize never finalized into the directory"
        );
        // Every replica converges on the finalized epoch status (day 0 ∈ window [0,27] → Live).
        let mut statuses = Vec::new();
        for h in &fs_handles {
            statuses.push(h.epoch_status(0, 0).await);
        }
        assert!(
            statuses.iter().all(|s| *s == Some(EpochStatus::Live)),
            "replicas diverged on epoch status: {statuses:?}"
        );

        // Every replica converges on the committed root.
        let mut roots = Vec::new();
        for h in &fs_handles {
            roots.push(h.committed_root().await);
        }
        drop(engine_handles); // keep engines alive until here
        roots
    });

    assert_eq!(roots.len(), N as usize, "one root per validator");
    assert!(
        roots.iter().all(|r| *r == roots[0]),
        "replicas diverged on the committed root"
    );
}

/// **A node restarted mid-run must come back able to SERVE what it served before**, and reconverge
/// with the peers that stayed live.
///
/// This is the management half's durability under real consensus rather than in isolation. The
/// `Finalize` that populated the directory is finalized and ACKED before the restart, so marshal
/// will never deliver it again: after the reboot the epoch directory can only come from the durable
/// snapshot that rode the same atomic commit as the dedup checkpoints. Nothing in this test
/// re-submits a `Finalize`.
///
/// The dedup half is checked in the same breath (a pre-restart `F` must still lose as a duplicate),
/// and the committed root — which covers the dedup half only — must still agree across every
/// replica, proving the restart neither lost dedup state nor put the management half into the
/// consensus digest.
#[test]
fn live_marshal_restart_reconverges_and_still_serves_its_directory() {
    let namespace = b"fp-fs-restart".to_vec();
    let executor = deterministic::Runner::timed(Duration::from_secs(600));
    executor.start(move |mut context| async move {
        let fixture = ed_scheme::fixture(&mut context, &namespace, N);
        let participants = fixture.participants.clone();
        let schemes = fixture.schemes.clone();

        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            participants.clone(),
        )
        .await;
        network.start();

        // Five channels per node (Simplex vote/cert/resolver + marshal backfill/broadcast).
        // Finite: the engines preallocate queues of the channel capacity the simulated network
        // reports (`max_peers_per_set x burst`), so an unbounded burst is an unbounded allocation.
        let quota = Quota::per_second(NonZeroU32::new(1_024).unwrap());
        let register = |v: commonware_cryptography::ed25519::PublicKey| {
            let oracle = oracle.clone();
            async move {
                let c = oracle.control(v);
                let vote = c.register(0, quota).await.unwrap();
                let cert = c.register(1, quota).await.unwrap();
                let res = c.register(2, quota).await.unwrap();
                let backfill = c.register(3, quota).await.unwrap();
                let broadcast = c.register(4, quota).await.unwrap();
                (vote, cert, res, backfill, broadcast)
            }
        };
        let mut regs = HashMap::new();
        for v in &participants {
            regs.insert(v.clone(), register(v.clone()).await);
        }
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for v1 in &participants {
            for v2 in &participants {
                if v1 != v2 {
                    oracle
                        .add_link(v1.clone(), v2.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let mut engine_handles = Vec::new();
        let mut fs_handles = Vec::new();
        for (idx, v) in participants.iter().enumerate() {
            let state = FsState::<PsoFpV1, _>::open(
                context.child("state").with_attribute("node", idx),
                DedupConfig::new(format!("rst{idx}")),
            )
            .await
            .unwrap();
            let (vote, cert, res, backfill, broadcast) = regs.remove(v).unwrap();
            let engine = FsEngine::new(
                context.child("node").with_attribute("node", idx),
                schemes[idx].clone(),
                state,
                oracle.manager(),
                oracle.control(v.clone()),
                FsEngineConfig::new(
                    v.clone(),
                    Calendar::production(0),
                    MgmtRestore::Restore,
                    NonZeroU64::new(1_000_000).unwrap(),
                    format!("rfs{idx}"),
                ),
                backfill,
            )
            .await
            .expect("assemble the FS engine");
            let (handle, handles) = engine.start(vote, cert, res, broadcast);
            fs_handles.push(handle);
            engine_handles.push(handles);
        }

        context.sleep(Duration::from_secs(5)).await;

        // Pre-restart state, established through consensus on EVERY node: a claim (dedup half) and
        // a generation-0 Finalize (management half).
        let claimed = fs_handles[0]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))],
            )
            .await
            .expect("claim finalized");
        assert!(matches!(claimed[0].status, ClaimStatus::Claimed));

        let dk = LocalCommittee::<PsoFpV1>::generate(
            &mut StdRng::seed_from_u64(11),
            b"fs-restart",
            N as usize,
        )
        .unwrap()
        .dealt_key();
        let members: Vec<(u32, String, _)> = dk
            .shares
            .iter()
            .map(|s| {
                use commonware_cryptography::Signer as _;
                use commonware_math::algebra::Random as _;
                let key = commonware_cryptography::ed25519::PrivateKey::random(
                    StdRng::seed_from_u64(s.index.get() as u64),
                )
                .public_key();
                (s.index.get(), format!("n{}:9000", s.index.get()), key)
            })
            .collect();
        fs_handles[0].submit(FsCommand::Finalize {
            epoch: 0,
            generation: 0,
            opens_day: 0,
            expires_day: 27,
            sharing: dk.sharing.clone(),
            att_sharing: dk.att_sharing.clone(),
            members: members.clone(),
        });
        fs_handles[0].submit(FsCommand::AgreeQualifiedLogs {
            round: 4,
            qualified: dk
                .members
                .iter()
                .map(|id| (id.clone(), [3u8; 32]))
                .collect(),
        });
        let mut finalized = false;
        for _ in 0..120 {
            if fs_handles[0].epoch_status(0, 0).await.is_some()
                && fs_handles[0].dkg_qualified(4).await.is_some()
            {
                finalized = true;
                break;
            }
            context.sleep(Duration::from_millis(500)).await;
        }
        assert!(
            finalized,
            "the pre-restart Finalize never applied on node 0"
        );
        let before = fs_handles[0]
            .directory()
            .await
            .expect("node 0 serves its directory");
        let info_before = before.get(0, 0).expect("epoch 0 served pre-restart");

        // ── CRASH node 0 ─────────────────────────────────────────────────────────────────────
        // Abort its tasks (dropping a `Handle` does not stop the task) and drop its handle, so
        // nothing of the old process survives into the new one.
        for h in engine_handles.remove(0) {
            h.abort();
        }
        let dead = fs_handles.remove(0);
        drop(dead);

        // The surviving quorum (3 of 4) keeps making progress while node 0 is down, so the
        // restarted node must also catch up, not just restore.
        let dup_while_down = fs_handles[0] // formerly node 1
            .claim(
                0,
                vec![ClaimEntry::new([2; 32], LoaderContext::new([20; 32]))],
            )
            .await
            .expect("the surviving quorum keeps finalizing while node 0 is down");
        assert!(matches!(dup_while_down[0].status, ClaimStatus::Claimed));

        // ── RESTART node 0 ───────────────────────────────────────────────────────────────────
        // Same partitions (`rst0` / `rfs0`) — a process restart, not a new node. A fresh metrics
        // label keeps the runtime's registry unambiguous.
        let v0 = participants[0].clone();
        let (vote, cert, res, backfill, broadcast) = register(v0.clone()).await;
        let state = FsState::<PsoFpV1, _>::open(
            context.child("state_restarted"),
            DedupConfig::new("rst0".to_string()),
        )
        .await
        .unwrap();
        let engine = FsEngine::new(
            context.child("node_restarted"),
            schemes[0].clone(),
            state,
            oracle.manager(),
            oracle.control(v0.clone()),
            FsEngineConfig::new(
                v0,
                Calendar::production(0),
                MgmtRestore::Restore,
                NonZeroU64::new(1_000_000).unwrap(),
                "rfs0".to_string(),
            ),
            backfill,
        )
        .await
        .expect("the restarted engine recovers BOTH halves of the store");
        let (restarted, handles) = engine.start(vote, cert, res, broadcast);
        engine_handles.push(handles);

        // It SERVES what it served before, with no new `Finalize` anywhere in this test: the
        // directory record (PK_e, members, their Y_i, window, sharing), the derived status the
        // lifecycle bridge polls, and the DKG agreement.
        let after = restarted
            .directory()
            .await
            .expect("the restarted node serves a directory");
        let info_after = after
            .get(0, 0)
            .expect("epoch 0 must still be served after the restart");
        assert_eq!(
            info_after.pk_e, info_before.pk_e,
            "PK_e survived the restart"
        );
        assert_eq!(
            info_after.status,
            EpochStatus::Live,
            "Pending→Live is still derivable"
        );
        assert_eq!((info_after.opens_day, info_after.expires_day), (0, 27));
        assert_eq!(info_after.sharing.public(), info_before.sharing.public());
        assert_eq!(info_after.members.len(), info_before.members.len());
        for (b, a) in info_before.members.iter().zip(&info_after.members) {
            assert_eq!(b.node_id, a.node_id);
            assert_eq!(b.endpoint, a.endpoint);
            assert_eq!(b.p2p_key, a.p2p_key);
            assert_eq!(
                b.verification_key, a.verification_key,
                "Y_i came back identical"
            );
        }
        assert_eq!(
            restarted.epoch_status(0, 0).await,
            Some(EpochStatus::Live),
            "the epoch-status surface the keyring bridge polls answers again"
        );
        assert_eq!(
            restarted.dkg_qualified(4).await,
            Some(
                dk.members
                    .iter()
                    .map(|id| (id.clone(), [3u8; 32]))
                    .collect::<Vec<_>>()
            ),
            "the DKG agreement survived the restart"
        );

        // And it RECONVERGES: a claim submitted through the restarted node is finalized by the
        // whole committee, and a pre-restart fingerprint still loses to its original cursor.
        let dup = restarted
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([99; 32]))],
            )
            .await
            .expect("the restarted node finalizes a claim with the live committee");
        assert!(
            matches!(dup[0].status, ClaimStatus::Duplicate { .. }),
            "a pre-restart F must still lose to its original cursor, got {:?}",
            dup[0].status
        );

        // ── Phase 7: the recovery closure, through the real engine ─────────────────────────
        // The restart above interrupted cursor [10]'s pool mid-life (claimed at height H,
        // node crashed, reopened from durable state). The restarted node's pool table came
        // back from the `CKPT_POOLS` record committed atomically with its bucket's
        // checkpoint, cross-checked against the `BucketMeta` — so the pre-restart pool is
        // VISIBLE and SOUND again, byte-identical to a node that never restarted.
        let recovered = restarted.pool_sum(LoaderContext::new([10; 32]), 0).await;
        assert_eq!(
            recovered.map(|p| (p.count, p.sound)),
            Some((1, true)),
            "the pre-restart pool must be recovered trustworthily, got {recovered:?}"
        );
        assert_eq!(
            recovered,
            fs_handles[0]
                .pool_sum(LoaderContext::new([10; 32]), 0)
                .await,
            "the recovered pool sum must match a node that never restarted"
        );

        // A mis-declared seal of the recovered pool is rejected DETERMINISTICALLY — the same
        // typed rejection whether submitted through the restarted node or a survivor (the
        // bindings run inside the replicated apply, so every node computes it identically).
        let wrong = restarted
            .seal(
                LoaderContext::new([10; 32]),
                0,
                5,
                [0; 32],
                ATTESTER,
                SEAL_ID,
            )
            .await;
        assert!(
            matches!(
                wrong,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(
                    DedupError::SealCountMismatch {
                        declared: 5,
                        counted: 1,
                        ..
                    }
                )))
            ),
            "a mis-declared seal must be rejected after the restart, got {wrong:?}"
        );
        let wrong_peer = fs_handles[0]
            .seal(
                LoaderContext::new([10; 32]),
                0,
                5,
                [0; 32],
                ATTESTER,
                SEAL_ID,
            )
            .await;
        assert!(
            matches!(
                wrong_peer,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(
                    DedupError::SealCountMismatch {
                        declared: 5,
                        counted: 1,
                        ..
                    }
                )))
            ),
            "a survivor must compute the identical rejection, got {wrong_peer:?}"
        );

        // A post-restart Seal of the PRE-restart cursor now BINDS (both bindings — sum and
        // count — validate against the recovered pool). Before Phase 7 this was the
        // documented loud liveness gap: the pool was not rebuilt on recovery, so this exact
        // seal was rejected `SealCountMismatch { counted: 0 }`.
        let sealed = restarted
            .seal(
                LoaderContext::new([10; 32]),
                0,
                1,
                fold_of(&[([1; 32], LoaderContext::new([10; 32]))]),
                ATTESTER,
                SEAL_ID,
            )
            .await
            .expect("a post-restart seal of a pre-restart cursor must bind");
        assert_eq!(sealed.record.count, 1);

        // Every replica (restarted one included) agrees on the committed root — which covers the
        // dedup half ONLY. The management half is deliberately not in the digest, so this also
        // proves the snapshot work did not accidentally put it there.
        let mut roots = vec![restarted.committed_root().await];
        for h in &fs_handles {
            roots.push(h.committed_root().await);
        }
        assert!(
            roots.iter().all(|r| *r == roots[0]),
            "a restarted node must reconverge on the committed root: {roots:?}"
        );
        drop(engine_handles);
    });
}

/// **Consensus survives its own epoch boundaries** (unified-plane §5 step 7): with a tiny
/// `FixedEpocher` window the committee must cross several boundaries — each one a full
/// Simplex hand-off (boundary block finalized → instance killed → next epoch's instance
/// opens on fresh muxed subchannels with the boundary block as its genesis) — while claims
/// keep finalizing and every replica stays byte-identical.
#[test]
fn live_marshal_epoch_rotation_converges() {
    /// Blocks per consensus epoch — small enough to cross several boundaries at CI speed.
    const BLOCKS_PER_EPOCH: u64 = 10;
    /// Wait until the applied height sits in (at least) the fourth epoch.
    const TARGET_HEIGHT: u64 = 3 * BLOCKS_PER_EPOCH + 5;

    let namespace = b"fp-fs-rotate".to_vec();
    let executor = deterministic::Runner::timed(Duration::from_secs(600));
    let roots: Vec<[u8; 32]> = executor.start(move |mut context| async move {
        let fixture = ed_scheme::fixture(&mut context, &namespace, N);
        let participants = fixture.participants.clone();
        let schemes = fixture.schemes.clone();

        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            participants.clone(),
        )
        .await;
        network.start();

        // Finite: the engines preallocate queues of the channel capacity the simulated network
        // reports (`max_peers_per_set x burst`), so an unbounded burst is an unbounded allocation.
        let quota = Quota::per_second(NonZeroU32::new(1_024).unwrap());
        let mut regs = HashMap::new();
        for v in &participants {
            let c = oracle.control(v.clone());
            let vote = c.register(0, quota).await.unwrap();
            let cert = c.register(1, quota).await.unwrap();
            let res = c.register(2, quota).await.unwrap();
            let backfill = c.register(3, quota).await.unwrap();
            let broadcast = c.register(4, quota).await.unwrap();
            regs.insert(v.clone(), (vote, cert, res, backfill, broadcast));
        }
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for v1 in &participants {
            for v2 in &participants {
                if v1 != v2 {
                    oracle
                        .add_link(v1.clone(), v2.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let mut engine_handles = Vec::new();
        let mut fs_handles = Vec::new();
        for (idx, v) in participants.iter().enumerate() {
            let state = FsState::<PsoFpV1, _>::open(
                context.child("state").with_attribute("node", idx),
                DedupConfig::new(format!("rot{idx}")),
            )
            .await
            .unwrap();
            let (vote, cert, res, backfill, broadcast) = regs.remove(v).unwrap();
            let engine = FsEngine::new(
                context.child("node").with_attribute("node", idx),
                schemes[idx].clone(),
                state,
                oracle.manager(),
                oracle.control(v.clone()),
                FsEngineConfig::new(
                    v.clone(),
                    Calendar::production(0),
                    MgmtRestore::Restore,
                    NonZeroU64::new(BLOCKS_PER_EPOCH).unwrap(),
                    format!("rotfs{idx}"),
                ),
                backfill,
            )
            .await
            .expect("assemble the FS engine");
            let (handle, handles) = engine.start(vote, cert, res, broadcast);
            fs_handles.push(handle);
            engine_handles.push(handles);
        }

        context.sleep(Duration::from_secs(5)).await;

        // A claim finalized in epoch 0 (heights 1-9).
        let claimed = fs_handles[0]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))],
            )
            .await
            .expect("claim finalized in the first consensus epoch");
        assert!(matches!(claimed[0].status, ClaimStatus::Claimed));

        // Cross three boundaries: drain applied-height pings until the tip sits in epoch 3.
        // Every ping between here and there rode a chain that only advances if each
        // boundary hand-off (kill instance e → open instance e+1) succeeded on a quorum.
        let mut pings = fs_handles[0]
            .subscribe()
            .await
            .expect("subscribe to applied heights");
        loop {
            let (h, _) = pings
                .recv()
                .await
                .expect("the FS actor stays live across rotations");
            if h >= TARGET_HEIGHT {
                break;
            }
        }

        // Liveness + dedup correctness AFTER the rotations: a fresh claim finalizes, and an
        // epoch-0 fingerprint still loses to its original cursor across the boundary.
        let post = fs_handles[1]
            .claim(
                0,
                vec![ClaimEntry::new([2; 32], LoaderContext::new([30; 32]))],
            )
            .await
            .expect("claim finalized after three epoch rotations");
        assert!(matches!(post[0].status, ClaimStatus::Claimed));
        let dup = fs_handles[2]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([40; 32]))],
            )
            .await
            .expect("claim finalized after three epoch rotations");
        assert!(
            matches!(dup[0].status, ClaimStatus::Duplicate { .. }),
            "an epoch-0 F must still lose across consensus epochs, got {:?}",
            dup[0].status
        );

        let mut roots = Vec::new();
        for h in &fs_handles {
            roots.push(h.committed_root().await);
        }
        drop(engine_handles);
        roots
    });

    assert_eq!(roots.len(), N as usize);
    assert!(
        roots.iter().all(|r| *r == roots[0]),
        "replicas diverged across epoch rotations"
    );
}

/// **A node that misses whole consensus epochs must rejoin** — the step-7 catch-up path.
/// Node 0 crashes in epoch 0; the surviving quorum rotates through several epochs; the
/// restarted node 0 hears nothing on its stale epoch's subchannels, so its only way home
/// is the rotor's backup-channel wake-up (peer traffic on a higher subchannel →
/// `hint_finalized` → marshal fetches the boundary certificate from that peer and repairs
/// the gap block-by-block) — then it rotates up to the live epoch and finalizes with the
/// committee again.
#[test]
fn live_marshal_laggard_rejoins_across_epochs() {
    const BLOCKS_PER_EPOCH: u64 = 10;
    /// The surviving quorum crosses at least two boundaries while node 0 is down.
    const AHEAD_HEIGHT: u64 = 2 * BLOCKS_PER_EPOCH + 5;

    let namespace = b"fp-fs-laggard".to_vec();
    let executor = deterministic::Runner::timed(Duration::from_secs(600));
    executor.start(move |mut context| async move {
        let fixture = ed_scheme::fixture(&mut context, &namespace, N);
        let participants = fixture.participants.clone();
        let schemes = fixture.schemes.clone();

        let (network, oracle) = Network::new_with_peers(
            context.child("network"),
            NetConfig {
                max_size: 1 << 20,
                disconnect_on_block: true,
                tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                max_peers_per_set: commonware_utils::NZUsize!(64),
            },
            participants.clone(),
        )
        .await;
        network.start();

        // Finite: the engines preallocate queues of the channel capacity the simulated network
        // reports (`max_peers_per_set x burst`), so an unbounded burst is an unbounded allocation.
        let quota = Quota::per_second(NonZeroU32::new(1_024).unwrap());
        let register = |v: commonware_cryptography::ed25519::PublicKey| {
            let oracle = oracle.clone();
            async move {
                let c = oracle.control(v);
                let vote = c.register(0, quota).await.unwrap();
                let cert = c.register(1, quota).await.unwrap();
                let res = c.register(2, quota).await.unwrap();
                let backfill = c.register(3, quota).await.unwrap();
                let broadcast = c.register(4, quota).await.unwrap();
                (vote, cert, res, backfill, broadcast)
            }
        };
        let mut regs = HashMap::new();
        for v in &participants {
            regs.insert(v.clone(), register(v.clone()).await);
        }
        let link = Link {
            latency: Duration::from_millis(10),
            jitter: Duration::from_millis(1),
            success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
        };
        for v1 in &participants {
            for v2 in &participants {
                if v1 != v2 {
                    oracle
                        .add_link(v1.clone(), v2.clone(), link.clone())
                        .await
                        .unwrap();
                }
            }
        }

        let mut engine_handles = Vec::new();
        let mut fs_handles = Vec::new();
        for (idx, v) in participants.iter().enumerate() {
            let state = FsState::<PsoFpV1, _>::open(
                context.child("state").with_attribute("node", idx),
                DedupConfig::new(format!("lag{idx}")),
            )
            .await
            .unwrap();
            let (vote, cert, res, backfill, broadcast) = regs.remove(v).unwrap();
            let engine = FsEngine::new(
                context.child("node").with_attribute("node", idx),
                schemes[idx].clone(),
                state,
                oracle.manager(),
                oracle.control(v.clone()),
                FsEngineConfig::new(
                    v.clone(),
                    Calendar::production(0),
                    MgmtRestore::Restore,
                    NonZeroU64::new(BLOCKS_PER_EPOCH).unwrap(),
                    format!("lagfs{idx}"),
                ),
                backfill,
            )
            .await
            .expect("assemble the FS engine");
            let (handle, handles) = engine.start(vote, cert, res, broadcast);
            fs_handles.push(handle);
            engine_handles.push(handles);
        }

        context.sleep(Duration::from_secs(5)).await;

        // A claim finalized on everyone (node 0 included) in epoch 0.
        let claimed = fs_handles[0]
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))],
            )
            .await
            .expect("claim finalized before the crash");
        assert!(matches!(claimed[0].status, ClaimStatus::Claimed));

        // ── CRASH node 0 in epoch 0 ──────────────────────────────────────────────────────
        for h in engine_handles.remove(0) {
            h.abort();
        }
        drop(fs_handles.remove(0));

        // The surviving quorum (3 of 4) rotates through ≥ 2 epoch boundaries without it.
        let mut pings = fs_handles[0]
            .subscribe()
            .await
            .expect("subscribe on a survivor");
        loop {
            let (h, _) = pings
                .recv()
                .await
                .expect("the surviving quorum keeps finalizing");
            if h >= AHEAD_HEIGHT {
                break;
            }
        }

        // ── RESTART node 0, now epochs behind ────────────────────────────────────────────
        // Its tip is in epoch 0, the network is in epoch ≥ 2: nothing arrives on its own
        // subchannels, so rejoining exercises backup-hint → targeted certificate fetch →
        // ordered block repair → rotation to the live epoch.
        let v0 = participants[0].clone();
        let (vote, cert, res, backfill, broadcast) = register(v0.clone()).await;
        let state = FsState::<PsoFpV1, _>::open(
            context.child("state_restarted"),
            DedupConfig::new("lag0".to_string()),
        )
        .await
        .unwrap();
        let engine = FsEngine::new(
            context.child("node_restarted"),
            schemes[0].clone(),
            state,
            oracle.manager(),
            oracle.control(v0.clone()),
            FsEngineConfig::new(
                v0,
                Calendar::production(0),
                MgmtRestore::Restore,
                NonZeroU64::new(BLOCKS_PER_EPOCH).unwrap(),
                "lagfs0".to_string(),
            ),
            backfill,
        )
        .await
        .expect("the laggard's engine recovers its epoch-0 state");
        let (restarted, handles) = engine.start(vote, cert, res, broadcast);
        engine_handles.push(handles);

        // It catches up: its applied height reaches the committee's, epochs later. The
        // survivors keep producing while it repairs, so just require it to cross what they
        // had already finalized before the restart.
        let mut lag_pings = restarted
            .subscribe()
            .await
            .expect("subscribe on the restarted node");
        loop {
            let (h, _) = lag_pings
                .recv()
                .await
                .expect("the restarted node applies repaired blocks");
            if h >= AHEAD_HEIGHT {
                break;
            }
        }

        // And it participates again: a claim through the restarted node finalizes, and the
        // pre-crash fingerprint still loses to its original cursor.
        let dup = restarted
            .claim(
                0,
                vec![ClaimEntry::new([1; 32], LoaderContext::new([99; 32]))],
            )
            .await
            .expect("the rejoined laggard finalizes with the live committee");
        assert!(
            matches!(dup[0].status, ClaimStatus::Duplicate { .. }),
            "the pre-crash F must still lose after the rejoin, got {:?}",
            dup[0].status
        );

        // Byte-identical committed roots, laggard included.
        let mut roots = vec![restarted.committed_root().await];
        for h in &fs_handles {
            roots.push(h.committed_root().await);
        }
        assert!(
            roots.iter().all(|r| *r == roots[0]),
            "the rejoined laggard must reconverge on the committed root: {roots:?}"
        );
        drop(engine_handles);
    });
}
