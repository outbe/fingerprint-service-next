//! Live multi-node FS consensus via the commonware **`Application` extension +
//! `marshal`** assembly (`Deferred`/`Marshaled` + buffered broadcast + resolver + archives +
//! Simplex `Engine`), fully actor-based. N validators run real over-the-wire
//! consensus; a claim submitted through the [`FsHandle`] is proposed, finalized,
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

use fp_consensus::marshal::{FsEngine, FsSubmitError};
use fp_core::{EpochStatus, PsoFpV1};
use fp_state::dedup::{ClaimEntry, ClaimStatus, DedupConfig, DedupError, LoaderContext, TimeAnchor};
use fp_state::fs::{FsCommand, FsRejection, FsState};
use fp_state::management::dkg::LocalCommittee;
use rand::{rngs::StdRng, SeedableRng};

const N: u32 = 4;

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
            },
            participants.clone(),
        )
        .await;
        network.start();

        // Five channels per node: Simplex vote/cert/resolver + marshal backfill/broadcast.
        let quota = Quota::per_second(NonZeroU32::MAX);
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
        let link = Link { latency: Duration::from_millis(10), jitter: Duration::from_millis(1), success_rate: 1.0 };
        for v1 in &participants {
            for v2 in &participants {
                if v1 != v2 {
                    oracle.add_link(v1.clone(), v2.clone(), link.clone()).await.unwrap();
                }
            }
        }

        // Assemble one FS validator per node via the marshal Application extension.
        let mut engine_handles = Vec::new();
        let mut fs_handles = Vec::new();
        for (idx, v) in participants.iter().enumerate() {
            let state = FsState::<PsoFpV1, _>::open(
                context.child("state").with_attribute("node", idx),
                DedupConfig::new(TimeAnchor::new(0, 1), format!("st{idx}")),
            )
            .await
            .unwrap();
            let (vote, cert, res, backfill, broadcast) = regs.remove(v).unwrap();
            let engine = FsEngine::new(
                context.child("node").with_attribute("node", idx),
                v.clone(),
                schemes[idx].clone(),
                state,
                oracle.manager(),
                oracle.control(v.clone()),
                NonZeroU64::new(1_000_000).unwrap(),
                format!("fs{idx}"),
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
            .claim(0, vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))])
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
            .claim(0, vec![ClaimEntry::new([1; 32], LoaderContext::new([20; 32]))])
            .await
            .expect("claim finalized");
        assert!(
            matches!(dup[0].status, ClaimStatus::Duplicate { .. }),
            "second cursor must be a duplicate, got {:?}",
            dup[0].status
        );

        // Seal count binding (FR-3 weak form), over the replicated log. Seal-before-claims:
        // a cursor with no finalized first-claims is deterministically rejected.
        let premature = fs_handles[0].seal(LoaderContext::new([30; 32]), [7; 32], [8; 32], 1).await;
        assert!(
            matches!(
                premature,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(DedupError::SealCountMismatch {
                    declared: 1,
                    counted: 0,
                    ..
                })))
            ),
            "seal before claims must be rejected, got {premature:?}"
        );

        // The losing cursor's duplicate never entered its pool — its seal is rejected too.
        let loser = fs_handles[2].seal(LoaderContext::new([20; 32]), [7; 32], [8; 32], 1).await;
        assert!(
            matches!(
                loser,
                Err(FsSubmitError::Rejected(FsRejection::Dedup(DedupError::SealCountMismatch {
                    declared: 1,
                    counted: 0,
                    ..
                })))
            ),
            "a cursor whose only record lost must not seal, got {loser:?}"
        );

        // Seal after all claims: cursor 10 won exactly one first-claim; a matching count
        // seals — submitted on a DIFFERENT node than the one that claimed.
        let sealed = fs_handles[1]
            .seal(LoaderContext::new([10; 32]), [7; 32], [8; 32], 1)
            .await
            .expect("seal finalized");
        assert_eq!(sealed.record.count, 1);

        // Replay: an identical re-seal is an idempotent no-op returning the same record.
        let replay = fs_handles[0]
            .seal(LoaderContext::new([10; 32]), [7; 32], [8; 32], 1)
            .await
            .expect("re-seal finalized");
        assert_eq!(replay, sealed, "identical re-seal must return the original record");

        // ClaimAfterSeal freeze (over the replicated log): a NEW claim under the now-SEALED
        // cursor 10 is rejected on every node — submitted on a DIFFERENT node than sealed.
        let frozen = fs_handles[2]
            .claim(0, vec![ClaimEntry::new([99; 32], LoaderContext::new([10; 32]))])
            .await;
        assert!(
            matches!(frozen, Err(FsSubmitError::Rejected(FsRejection::Dedup(DedupError::ClaimAfterSeal { .. })))),
            "a new claim under a sealed ctx must be frozen, got {frozen:?}"
        );

        // But an idempotent re-claim of the sealed batch's own record stays allowed — a full
        // replay of a sealed batch is harmless end-to-end.
        let replayed = fs_handles[3]
            .claim(0, vec![ClaimEntry::new([1; 32], LoaderContext::new([10; 32]))])
            .await
            .expect("idempotent re-claim finalized");
        assert!(
            matches!(replayed[0].status, ClaimStatus::Idempotent),
            "re-claim of the sealed set must be Idempotent, got {:?}",
            replayed[0].status
        );

        // Lifecycle: node 0 records the epoch directory THROUGH consensus with a generation-0
        // Finalize; every replica finalizes it and can read back the day-derived status via the
        // new `epoch_status` surface (what the keyring bridge polls). The sharing is a local
        // threshold key just for the directory record; the consensus identities are separate.
        let dk = LocalCommittee::<PsoFpV1>::generate(&mut StdRng::seed_from_u64(7), b"fs-live", N as usize)
            .unwrap()
            .dealt_key();
        fs_handles[0].submit(FsCommand::Finalize {
            epoch: 0,
            generation: 0,
            opens_day: 0,
            expires_day: 27,
            sharing: dk.sharing.clone(),
            members: dk
                .shares
                .iter()
                .map(|s| {
                    use commonware_cryptography::Signer as _;
                    use commonware_math::algebra::Random as _;
                    let key = commonware_cryptography::ed25519::PrivateKey::random(StdRng::seed_from_u64(
                        s.index.get() as u64,
                    ))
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
        assert!(finalized, "generation-0 Finalize never finalized into the directory");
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
    assert!(roots.iter().all(|r| *r == roots[0]), "replicas diverged on the committed root");
}
