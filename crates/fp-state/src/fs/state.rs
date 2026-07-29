//! `FsState` — the unified FS replicated state (compose-first).
//!
//! A **product of the two existing, deterministic reducers**: [`ManagementState`]
//! (committee/key lifecycle) and [`DedupState`] (the freezer-backed dedup set). Each
//! [`FsCommand`] *zooms* into exactly one half — dedup mutations into `dedup`, the
//! committee/key lifecycle into `mgmt` — so the two State machines compose with no
//! cross-talk. This step unifies only the entry point ([`apply`](FsState::apply)); a later
//! step folds the fields and adds the `(epoch, generation)` directory axis.
//!
//! The State-monad shape is explicit: `apply` is a state transition
//! (`FsCommand → State FsState FsOutcome`), `apply_block` is the monadic fold over an
//! ordered block, and the error channel is split — a [`FsApplyError::Rejected`] is a
//! **deterministic value** (record it, keep folding), a [`FsApplyError::Storage`] is a
//! **non-deterministic local fault** (halt, never fork).

use fp_core::FpSuite;
use crate::dedup::{
    ApplyError, ApplyResult, DedupCommand, DedupConfig, DedupError, DedupState, StoreContext,
};
use crate::management::{Command, CommitteeError, ManagementState};

use super::command::FsCommand;

/// The unified FS state: the committee/key half + the dedup half, each a lawful
/// deterministic State machine. The fields are the two "lenses" a command zooms into.
pub struct FsState<S: FpSuite, E: StoreContext> {
    /// Committee/key lifecycle (directory, destruction acks, DKG agreements).
    pub mgmt: ManagementState<S>,
    /// Dedup set (freezer buckets, accumulators, committed root).
    pub dedup: DedupState<S, E>,
}

/// A successful `apply`, tagged by which half handled it.
pub enum FsOutcome {
    /// A dedup mutation's per-command result.
    Dedup(ApplyResult),
    /// A committee/key-lifecycle command applied (the mgmt reducer yields no value).
    Committee,
}

/// A **deterministic** rejection — computed identically on every node, so it is a value,
/// not a fork. Either half can produce one. `Clone` + `Error` so the consensus layer can
/// fan a rejection out to multiple sync waiters **typed** (stringified only at the gRPC
/// transport boundary).
#[derive(Debug, Clone, thiserror::Error)]
pub enum FsRejection {
    /// A dedup rule rejection (claim/seal conflict, evict-not-expired, epoch expired, …).
    #[error(transparent)]
    Dedup(DedupError),
    /// A committee rejection (split-brain `PK_e`, DKG-agreement conflict, unknown member, …).
    #[error(transparent)]
    Committee(CommitteeError),
}

/// An `apply` failure, preserving the dedup reducer's two-tier discipline: `Rejected` is
/// deterministic (record + continue), `Storage` is a non-deterministic local fault
/// (halt/retry, never fork).
#[derive(Debug)]
pub enum FsApplyError {
    /// Deterministic divergence signal — identical on every node.
    Rejected(FsRejection),
    /// Non-deterministic local store fault — halt/retry, never fork.
    Storage(String),
}

impl From<ApplyError> for FsApplyError {
    fn from(e: ApplyError) -> Self {
        match e {
            ApplyError::Rejected(d) => FsApplyError::Rejected(FsRejection::Dedup(d)),
            ApplyError::Storage(s) => FsApplyError::Storage(s),
        }
    }
}

/// An [`FsState`] whose store is open but **not yet recovered**, and which therefore cannot
/// apply a block: `recover` needs the block source's resume height, which is only known once
/// the block source itself has been initialized (see [`Self::recover`]).
///
/// A distinct type rather than a flag, so "opened but unrecovered" is unrepresentable in the
/// applier: the only way to get an [`FsState`] out of here is to name a resume height. Applying
/// a block to an unrecovered store would answer `None` for every pre-restart fs-epoch and
/// silently disable the `ClaimAfterSeal` freeze, the idempotent-`Seal` arm and `SealConflict`.
pub struct UnrecoveredFsState<S: FpSuite, E: StoreContext> {
    inner: FsState<S, E>,
}

impl<S: FpSuite, E: StoreContext> UnrecoveredFsState<S, E> {
    /// Re-open the dedup half's pre-restart buckets and hand back the usable [`FsState`].
    ///
    /// `resume_height` is the first block height this node will be delivered after the boot:
    /// marshal's durable processed cursor + 1, or `0` if it has never processed one. It is not
    /// a hint — it is what lets the dedup store tell "bytes from a crash before the first
    /// checkpoint" (discard: consensus replays them) from "bytes whose checkpoint metadata was
    /// lost" (halt: consensus will never re-deliver them). Passing a wrong `0` re-arms the
    /// silent-deletion path this type exists to close.
    pub async fn recover(mut self, resume_height: u64) -> Result<FsState<S, E>, ApplyError> {
        self.inner.dedup.recover(resume_height).await?;
        Ok(self.inner)
    }
}

impl<S: FpSuite, E: StoreContext> FsState<S, E> {
    /// Open the unified state: a fresh [`ManagementState`] (directory keeping the default
    /// number of reshare generations) + a [`DedupState`] over `context`, sharing the one store
    /// handle. The dedup half is opened against its durable checkpoint set but NOT yet
    /// recovered — call [`UnrecoveredFsState::recover`] with the block source's resume height.
    pub async fn open(context: E, cfg: DedupConfig) -> Result<UnrecoveredFsState<S, E>, ApplyError> {
        Self::build(ManagementState::new(), context, cfg).await
    }

    /// Open the unified state with the directory retaining the last `keep_generations` reshare
    /// generations per epoch (`N = active_generations`). Threads a non-default `N` into the
    /// mgmt directory so all three retention windows — this directory, the node ring, and the
    /// gateway's pinned-generation window — stay aligned end-to-end.
    pub async fn open_with_keep_generations(
        context: E,
        cfg: DedupConfig,
        keep_generations: usize,
    ) -> Result<UnrecoveredFsState<S, E>, ApplyError> {
        Self::build(ManagementState::with_keep_generations(keep_generations), context, cfg).await
    }

    async fn build(
        mgmt: ManagementState<S>,
        context: E,
        cfg: DedupConfig,
    ) -> Result<UnrecoveredFsState<S, E>, ApplyError> {
        let dedup = DedupState::init(context, cfg).await?;
        Ok(UnrecoveredFsState { inner: Self { mgmt, dedup } })
    }

    /// Apply one command at `height`, zooming into the half it belongs to. The dedup half
    /// is async (freezer I/O); the mgmt half is a pure in-memory transition (it ignores
    /// `height`). `Finalize.generation` is threaded to the directory, which keys records by
    /// `(epoch, generation)` — a new generation (same `PK_e`) coexists with prior ones (S5).
    pub async fn apply(&mut self, cmd: FsCommand<S>, height: u64) -> Result<FsOutcome, FsApplyError> {
        match cmd {
            FsCommand::ClaimBatch { fs_epoch, claims } => self
                .dedup
                .apply(DedupCommand::ClaimBatch { fs_epoch, claims }, height)
                .await
                .map(FsOutcome::Dedup)
                .map_err(FsApplyError::from),
            FsCommand::Seal { ctx, cfold, total_c, count } => self
                .dedup
                .apply(DedupCommand::Seal { ctx, cfold, total_c, count }, height)
                .await
                .map(FsOutcome::Dedup)
                .map_err(FsApplyError::from),
            FsCommand::Evict { fs_epoch } => self
                .dedup
                .apply(DedupCommand::Evict { fs_epoch }, height)
                .await
                .map(FsOutcome::Dedup)
                .map_err(FsApplyError::from),
            FsCommand::Finalize { epoch, generation, opens_day, expires_day, sharing, members } => self
                .mgmt
                .apply(Command::Finalize { epoch, generation, opens_day, expires_day, sharing, members })
                .map(|()| FsOutcome::Committee)
                .map_err(|e| FsApplyError::Rejected(FsRejection::Committee(e))),
            FsCommand::DestructionAck { epoch, node_id } => self
                .mgmt
                .apply(Command::DestructionAck { epoch, node_id })
                .map(|()| FsOutcome::Committee)
                .map_err(|e| FsApplyError::Rejected(FsRejection::Committee(e))),
            FsCommand::AgreeQualifiedLogs { round, qualified } => self
                .mgmt
                .apply(Command::AgreeQualifiedLogs { round, qualified })
                .map(|()| FsOutcome::Committee)
                .map_err(|e| FsApplyError::Rejected(FsRejection::Committee(e))),
        }
    }

    /// Apply a block's commands in order at `height` — the monadic fold with the two-tier
    /// error discipline: a `Rejected` outcome is recorded (with its index) and the fold
    /// continues; a `Storage` fault **halts** (returns early) so a local store failure
    /// never forks the replica. Returns the per-command rejects (empty ⇒ all clean).
    pub async fn apply_block(
        &mut self,
        commands: impl IntoIterator<Item = FsCommand<S>>,
        height: u64,
    ) -> Result<Vec<(usize, FsRejection)>, String> {
        let mut rejects = Vec::new();
        for (i, cmd) in commands.into_iter().enumerate() {
            match self.apply(cmd, height).await {
                Ok(_) => {}
                Err(FsApplyError::Rejected(r)) => rejects.push((i, r)),
                Err(FsApplyError::Storage(s)) => return Err(s),
            }
        }
        Ok(rejects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::Signer;
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use fp_core::{ed25519, IdentityPublic, PsoFpV1};
    use crate::dedup::{ClaimEntry, LoaderContext, TimeAnchor};
    use crate::management::dkg::{DealtKey, LocalCommittee};
    use rand::{rngs::StdRng, SeedableRng};

    type St = FsState<PsoFpV1, deterministic::Context>;

    fn cfg(tag: &'static str) -> DedupConfig {
        DedupConfig::new(TimeAnchor::new(0, 1), tag)
    }
    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }
    /// Open + recover a state over a fresh store: nothing has ever been acked, so the block
    /// source resumes at height 0.
    async fn open(context: deterministic::Context, tag: &'static str) -> St {
        St::open(context, cfg(tag)).await.unwrap().recover(0).await.unwrap()
    }
    fn dealt(seed: u64) -> DealtKey<PsoFpV1> {
        let mut rng = StdRng::seed_from_u64(seed);
        LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-state-fs", 5).unwrap().dealt_key()
    }
    fn members_of(d: &DealtKey<PsoFpV1>) -> Vec<(u32, String, IdentityPublic<PsoFpV1>)> {
        d.shares
            .iter()
            .map(|s| {
                let key = ed25519::PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64)).public_key();
                (s.index.get(), format!("n{}:0", s.index.get()), key)
            })
            .collect()
    }
    fn finalize(d: &DealtKey<PsoFpV1>) -> FsCommand<PsoFpV1> {
        FsCommand::Finalize {
            epoch: 0,
            generation: 0,
            opens_day: 0,
            expires_day: 27,
            sharing: d.sharing.clone(),
            members: members_of(d),
        }
    }
    fn claim(f: u8) -> FsCommand<PsoFpV1> {
        FsCommand::ClaimBatch { fs_epoch: 0, claims: vec![ClaimEntry::new([f; 32], ctx(9))] }
    }

    /// A mixed log mutates BOTH halves and returns the right outcome per command.
    #[test]
    fn mixed_log_touches_both_halves() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let mut s = open(context.child("a"), "a").await;

            assert!(matches!(s.apply(finalize(&d), 1).await, Ok(FsOutcome::Committee)));
            let agr = FsCommand::AgreeQualifiedLogs {
                round: 0,
                qualified: d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect(),
            };
            assert!(matches!(s.apply(agr, 1).await, Ok(FsOutcome::Committee)));
            assert!(matches!(s.apply(claim(1), 1).await, Ok(FsOutcome::Dedup(ApplyResult::Claims(_)))));

            // mgmt half mutated (directory has epoch 0, DKG round 0 agreed).
            assert_eq!(s.mgmt.directory().get(0, 0).unwrap().pk_e, *d.sharing.public());
            assert!(s.mgmt.dkg_qualified(0).is_some());
            // dedup half mutated (F claimed, root non-empty).
            assert!(s.dedup.is_claimed(0, &[1; 32]).await.unwrap().is_some());
            assert_ne!(s.dedup.committed_root(), [0u8; 32]);
        });
    }

    /// Determinism ⇒ convergence: the same ordered log yields the same directory + the
    /// same `committed_root` on two independent states.
    #[test]
    fn same_log_converges() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            let mut s1 = open(context.child("s1"), "s1").await;
            let mut s2 = open(context.child("s2"), "s2").await;
            for s in [&mut s1, &mut s2] {
                s.apply(finalize(&d), 1).await.unwrap();
                s.apply(claim(1), 1).await.unwrap();
                s.apply(claim(2), 1).await.unwrap();
            }
            assert_eq!(s1.dedup.committed_root(), s2.dedup.committed_root());
            assert_eq!(s1.mgmt.directory().get(0, 0).unwrap().pk_e, s2.mgmt.directory().get(0, 0).unwrap().pk_e);
        });
    }

    /// `FsState::open_with_keep_generations` threads a non-default `N` into the mgmt directory, so a
    /// reshare chain (successive `Finalize` generations of the SAME `PK_e`) retains exactly `N`
    /// generations in the FS state's directory — the directory half of the three aligned windows.
    #[test]
    fn with_keep_generations_threads_into_directory() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xA1);
            // N = 2: keep exactly the last 2 reshare generations of epoch 0.
            let mut s = St::open_with_keep_generations(context.child("k2"), cfg("k2"), 2)
                .await
                .unwrap()
                .recover(0)
                .await
                .unwrap();
            for g in 0..4u32 {
                s.apply(
                    FsCommand::Finalize {
                        epoch: 0,
                        generation: g,
                        opens_day: 0,
                        expires_day: 27,
                        sharing: d.sharing.clone(), // same PK_e each generation → no split-brain
                        members: members_of(&d),
                    },
                    1,
                )
                .await
                .unwrap();
            }
            assert_eq!(
                s.mgmt.directory().list_generations(0),
                vec![2, 3],
                "FsState directory retains exactly N=2 generations"
            );
            assert_eq!(s.mgmt.directory().latest_generation(0), Some(3));
        });
    }

    /// The two-tier fold: a deterministic `Rejected` (split-brain `PK_e`) is recorded and
    /// the fold CONTINUES applying the rest of the block.
    #[test]
    fn apply_block_records_rejection_and_continues() {
        deterministic::Runner::default().start(|context| async move {
            let a = dealt(0xA1);
            let b = dealt(0xB2); // different committee ⇒ different PK_e
            let mut s = open(context.child("c"), "c").await;
            s.apply(finalize(&a), 1).await.unwrap();

            // A block: a good claim, then a split-brain re-finalize of epoch 0, then another claim.
            let split_brain = finalize(&b); // same epoch 0, different PK_e
            let rejects = s.apply_block(vec![claim(3), split_brain, claim(4)], 2).await.expect("no storage fault");

            assert_eq!(rejects.len(), 1, "exactly the split-brain finalize is rejected");
            assert_eq!(rejects[0].0, 1, "at block index 1");
            assert!(matches!(rejects[0].1, FsRejection::Committee(CommitteeError::SplitBrain(0))));
            // Both surrounding claims still applied (Rejected did not abort the fold).
            assert!(s.dedup.is_claimed(0, &[3; 32]).await.unwrap().is_some());
            assert!(s.dedup.is_claimed(0, &[4; 32]).await.unwrap().is_some());
            // The original PK_e is untouched.
            assert_eq!(s.mgmt.directory().get(0, 0).unwrap().pk_e, *a.sharing.public());
        });
    }
}
