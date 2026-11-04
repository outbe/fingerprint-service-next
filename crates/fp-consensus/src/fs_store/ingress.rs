//! Ingress for the FS front actor: the [`FsStoreMessage`] protocol enum + the cloneable
//! typed mailbox [`FsMailbox`] (the Simplex [`Application`] + the marshal
//! [`Reporter`](commonware_consensus::Reporter), plus the submit/claim/seal/agree/query
//! surface), with the per-message-class bounds declared beside the contracts that cite them.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use commonware_actor::Feedback;
use commonware_consensus::marshal::{ancestry::Ancestry, Update};
use commonware_consensus::{Application, Heightable as _, Reporter};
use commonware_cryptography::sha256::Digest;
use commonware_cryptography::Digestible;
use commonware_runtime::Spawner;
use commonware_utils::acknowledgement::Exact;
use commonware_utils::channel::fallible::FallibleExt;
use commonware_utils::channel::{mpsc, oneshot};
use futures::StreamExt as _;
// `Rng` is what commonware's `Application<E>` bounds its context on; `CryptoRng` (=
// `Rng + TryCryptoRng<Error = Infallible>`) is what the marshal/Simplex stack bounds on and
// what both `commonware_runtime::{deterministic, tokio}::Context` satisfy. Taken from
// `rand_core` — in rand 0.10 `rand::Rng` is just a re-export of it, but 0.8's `rand::Rng`
// was the *extension* trait (now `RngExt`), so name the source to keep the meaning pinned.
use rand_core::Rng;

use fp_core::{EpochStatus, FpSuite};
use fp_state::dedup::{
    ClaimCheck, ClaimEntry, ClaimOutcome, DedupValue, LoaderContext, PoolSum, SealHandle,
    SealRecord,
};
use fp_state::fs::{FsCommand, FsRejection};
use fp_state::management::{EpochDirectory, EpochEntryRecord, QualifiedLogs};

use crate::engine::{FsBlk, FsContext, Sch};

/// Why a sync claim/seal yielded no outcome — **typed** to the caller (the gRPC seam maps
/// each variant to its own status code; stringification happens only at that transport
/// boundary, never here).
#[derive(Debug, Clone, thiserror::Error)]
pub enum FsSubmitError {
    /// A deterministic rejection by the replicated state — identical on every node (a
    /// value, not a fault): seal conflict, claim into an expired epoch, ….
    #[error(transparent)]
    Rejected(#[from] FsRejection),
    /// The node is overloaded: the pending mempool is at capacity. Retryable — shed load
    /// upstream (`ResourceExhausted` at the gRPC seam, NFR-6) instead of queueing unboundedly.
    #[error("fs mempool at capacity (retry later)")]
    Busy,
    /// The FS consensus actor closed (shutdown, or halted on a storage fault). Terminal for
    /// this process.
    #[error("fs consensus closed")]
    Closed,
}

/// Cap on the pending mempool — the backpressure point for client-facing claim/seal
/// submissions (each command is typically a whole `ClaimBatch` page). A block drains up to
/// ~15 batch-sized commands (`MAX_BLOCK_BYTES`), so 4096 pending ≈ minutes of backlog at
/// steady finalization; beyond that the node is genuinely overloaded and sheds
/// ([`FsSubmitError::Busy`]) rather than queueing unboundedly. Internal `Submit`s (mgmt
/// lifecycle, evictions) bypass the cap — they are low-rate and must not be dropped.
pub(crate) const MAX_PENDING_COMMANDS: usize = 4096;

/// Applied-height ping buffer per subscriber: deep enough that a briefly-busy subscriber
/// (the DKG-agreement poller, the keyring lifecycle bridge) never misses a ping under a
/// finalization burst; a subscriber that falls a full buffer behind is dropped (send-lossy).
pub(crate) const SUBSCRIBER_BUFFER: usize = 256;

/// The FS actor's protocol — every request that needs an answer carries a `oneshot` reply.
pub enum FsStoreMessage<S: FpSuite> {
    /// Build a block from pending commands extending `parent` — `(digest, height,
    /// timestamp_secs)`, the parent timestamp being what the leader's stamp is `max`-ed
    /// against — embedding the leader's consensus `context` (Deferred requires the block to
    /// carry it). The reply carries the idle residual pace (post-commit min-inter-block
    /// delay; `ZERO` for a command-carrying or already-overdue block) the leader applies
    /// OUTSIDE the mempool actor, off the hot path.
    Build {
        parent: Option<(Digest, u64, u64)>,
        context: FsContext,
        response: oneshot::Sender<Option<(FsBlk<S>, Duration)>>,
    },
    /// Apply a finalized block's commands, then acknowledge marshal.
    Apply { block: FsBlk<S>, ack: Exact },
    /// Submit a command for a future block (fire-and-forget; mgmt `AgreeQualifiedLogs` /
    /// `Finalize` / `DestructionAck` and dedup `Evict` ride this).
    Submit { command: FsCommand<S> },
    /// Synchronously claim a page: submit, then reply once finalized + applied.
    Claim {
        command: FsCommand<S>,
        response: oneshot::Sender<Result<Vec<ClaimOutcome>, FsSubmitError>>,
    },
    /// Synchronously seal a batch: submit, then reply with the sealed handle once finalized.
    Seal {
        command: FsCommand<S>,
        response: oneshot::Sender<Result<SealHandle, FsSubmitError>>,
    },
    /// Synchronously certify a sealed batch: submit and reply once the certificate is applied.
    /// Shares the seal waiter map — the apply yields the same `Sealed` outcome, now carrying
    /// the certificate.
    Certify {
        command: FsCommand<S>,
        response: oneshot::Sender<Result<SealHandle, FsSubmitError>>,
    },
    /// The canonical qualified-dealer-log set agreed for a DKG round (the `DkgAgreement`
    /// seam polls this).
    DkgQualified {
        round: u64,
        response: oneshot::Sender<Option<QualifiedLogs<S>>>,
    },
    /// The finalized epoch's day-derived status, if the epoch is in the directory (the
    /// keyring lifecycle bridge polls this to promote Pending → Live → Expired).
    EpochStatus {
        epoch: u32,
        day: u64,
        response: oneshot::Sender<Option<EpochStatus>>,
    },
    /// The day-derived status of EVERY finalized epoch — the whole-map verdict the
    /// multi-epoch lifecycle bridge feeds to the share ring each height ping (D4: an epoch
    /// missing from the map is treated as Pending downstream, never Expired).
    EpochStatuses {
        day: u64,
        response: oneshot::Sender<BTreeMap<u32, EpochStatus>>,
    },
    /// Whether ≥ quorum distinct nodes have acked erasure of `epoch`'s key (S4 complete) —
    /// the read surface for the DestructionAck loop.
    IsDestroyed {
        epoch: u32,
        response: oneshot::Sender<bool>,
    },
    /// A snapshot clone of the current canonical [`EpochDirectory`] — what the p2p
    /// `DirectoryServer` answers `GetEpoch` from (so a storage-less light node can bootstrap
    /// its gateway).
    Directory {
        response: oneshot::Sender<EpochDirectory<S>>,
    },
    /// One epoch's canonical entry record — a keyed read, so `GetEpoch` and the seal
    /// responses never clone the whole directory for one entry.
    EpochEntry {
        epoch: u32,
        response: oneshot::Sender<Option<EpochEntryRecord<S>>>,
    },
    /// Subscribe to applied-block pings: `(height, timestamp_secs)` per applied finalized
    /// block — the ONE clock the keyring driver and lifecycle bridge read
    /// (`docs/consensus-time.md` §11.2: the ping carries the timestamp so subscribers never
    /// re-read the block).
    Subscribe {
        response: oneshot::Sender<mpsc::Receiver<(u64, u64)>>,
    },
    /// Query the committed state root.
    CommittedRoot { response: oneshot::Sender<[u8; 32]> },
    /// Query the `(ctx, fs_epoch)` pool sum — Phase 7's per-pool read model, beside
    /// `CommittedRoot` (see [`FsMailbox::pool_sum`]).
    PoolSum {
        ctx: LoaderContext,
        fs_epoch: u32,
        response: oneshot::Sender<Option<PoolSum>>,
    },
    /// Query whether `(fs_epoch, F)` is claimed.
    IsClaimed {
        fs_epoch: u32,
        f: [u8; 32],
        response: oneshot::Sender<Option<DedupValue>>,
    },
    /// Whether the claim rule would refuse a claim into `fs_epoch` on the last applied block's
    /// day, or that no block has applied yet (see [`FsMailbox::claim_refusal`]).
    ClaimRefusal {
        fs_epoch: u32,
        response: oneshot::Sender<ClaimCheck>,
    },
    /// Query a finalized seal record (`GetSealedBatch`): the attempt `seal_id` names, or with
    /// none the pool's current attempt (the `Confirmed` one, else the latest proposal).
    SealOf {
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: Option<[u8; 32]>,
        response: oneshot::Sender<Option<SealRecord>>,
    },
}

/// A cloneable handle to the FS actor: the Simplex `Application`, the marshal `Reporter`,
/// and the submit/agree/query surface.
///
/// ## Channel contract
///
/// The mailbox channel itself is UNBOUNDED (constructed by [`FsMailbox::channel`]); each
/// message class carries its own bound. Client-facing `Claim`/`Seal` shed at the mempool cap
/// `MAX_PENDING_COMMANDS` (4096) — the actor replies [`FsSubmitError::Busy`] instead of
/// queueing. `Apply` is capped at ONE in flight by marshal's ack protocol
/// (`MAX_PENDING_ACKS` = 1: block `H+1` is never dispatched before `H` is acked durable).
/// Queries and internal `Submit`s are uncapped — low-rate by construction, and every query
/// caller awaits its own oneshot reply, so query occupancy is bounded by caller concurrency.
pub struct FsMailbox<S: FpSuite> {
    sender: mpsc::UnboundedSender<FsStoreMessage<S>>,
}

// Manual `Clone` so the suite marker `S` need not be `Clone`.
impl<S: FpSuite> Clone for FsMailbox<S> {
    fn clone(&self) -> Self {
        Self {
            sender: self.sender.clone(),
        }
    }
}

impl<S: FpSuite> FsMailbox<S> {
    /// The mailbox plus the front actor's receiver end.
    ///
    /// UNBOUNDED: the per-message-class bounds (Claim/Seal shed at the mempool cap, Apply
    /// capped by the ack protocol) live in the handlers — see the channel contract on
    /// [`FsMailbox`].
    pub(crate) fn channel() -> (Self, mpsc::UnboundedReceiver<FsStoreMessage<S>>) {
        let (sender, mailbox) = mpsc::unbounded_channel();
        (Self { sender }, mailbox)
    }

    /// Submit a command for a future proposed block (fire-and-forget). Mgmt commands
    /// (`AgreeQualifiedLogs`, `Finalize`, `DestructionAck`) and dedup `Evict` ride this.
    pub fn submit(&self, command: FsCommand<S>) {
        self.sender.send_lossy(FsStoreMessage::Submit { command });
    }

    /// Synchronously claim a page of fingerprints under one cursor: submit and **await
    /// finalization**, returning the per-entry first / duplicate outcomes. Errors are
    /// typed ([`FsSubmitError`]): deterministic rejection / mempool-full / actor closed.
    pub async fn claim(
        &self,
        fs_epoch: u32,
        claims: Vec<ClaimEntry>,
    ) -> Result<Vec<ClaimOutcome>, FsSubmitError> {
        let command = FsCommand::ClaimBatch { fs_epoch, claims };
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::Claim { command, response });
        rx.await.unwrap_or(Err(FsSubmitError::Closed))
    }

    /// Synchronously seal a batch: submit and await the finalized sealed handle. Errors are
    /// typed ([`FsSubmitError`]).
    ///
    /// `attester` is the address the FRONT DOOR established — the request's enclave signature
    /// verified and L2 holds that enclave as an active deployment of this attester — and
    /// `seal_id` the attempt id that signature covered. Neither is verified down here — a request that failed the check never reaches
    /// this call — and both are replicated so the seal record can carry them (they are the
    /// remaining inputs to the handle message the committee signs).
    pub async fn seal(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        count: u64,
        f_fold: [u8; 32],
        attester: [u8; 20],
        seal_id: [u8; 32],
    ) -> Result<SealHandle, FsSubmitError> {
        let command = FsCommand::Seal {
            ctx,
            fs_epoch,
            count,
            f_fold,
            attester,
            seal_id,
        };
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::Seal { command, response });
        rx.await.unwrap_or(Err(FsSubmitError::Closed))
    }

    /// Synchronously certify a sealed batch: submit `Certify` and **await its apply**, exactly
    /// as [`Self::seal`] awaits the seal's. Returns the record as replicated state now holds
    /// it, so the caller answers from the stored certificate rather than from the signature it
    /// happens to have in hand.
    ///
    /// The apply is validated on every replica (`FsState::apply`): the attempt must be proposed,
    /// `group_key` must be the one the finalized directory holds for `pool_epoch`, and the
    /// signature must verify over the handle message rebuilt from the record. A certificate
    /// this node cannot get past that check comes back [`FsSubmitError::Rejected`] — and a
    /// record that is already certified is an idempotent no-op returning the original.
    pub async fn certify(
        &self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
        group_key: [u8; 96],
        signature: [u8; 48],
    ) -> Result<SealHandle, FsSubmitError> {
        let command = FsCommand::Certify {
            ctx,
            pool_epoch,
            seal_id,
            group_key,
            signature,
        };
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::Certify { command, response });
        rx.await.unwrap_or(Err(FsSubmitError::Closed))
    }

    /// The canonical qualified-dealer-log set finalized for a DKG `round`, if any. This is
    /// what the consensus-backed `DkgAgreement` seam polls after submitting its proposal.
    pub async fn dkg_qualified(&self, round: u64) -> Option<QualifiedLogs<S>> {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::DkgQualified { round, response });
        rx.await.ok().flatten()
    }

    /// The day-derived [`EpochStatus`] for a finalized epoch, or `None` if the epoch has not
    /// been finalized into the directory yet. The keyring lifecycle bridge polls this to
    /// promote a locally-held share Pending → Live → Expired from consensus state.
    pub async fn epoch_status(&self, epoch: u32, day: u64) -> Option<EpochStatus> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(FsStoreMessage::EpochStatus {
            epoch,
            day,
            response,
        });
        rx.await.ok().flatten()
    }

    /// The day-derived [`EpochStatus`] of **every** finalized epoch — the whole-map verdict
    /// the multi-epoch lifecycle bridge sends per height ping (a single-epoch ping would
    /// wrongly demote every OTHER held epoch, D4). `None` only if the FS actor has closed —
    /// distinct from an empty directory, so the bridge can skip a ping instead of sending
    /// an all-Pending verdict.
    pub async fn epoch_statuses(&self, day: u64) -> Option<BTreeMap<u32, EpochStatus>> {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::EpochStatuses { day, response });
        rx.await.ok()
    }

    /// Whether ≥ quorum distinct nodes have confirmed erasure of `epoch`'s key — the S4
    /// "provably destroyed" verdict accumulated from `DestructionAck`s. `false` also when
    /// the FS actor has closed.
    pub async fn is_destroyed(&self, epoch: u32) -> bool {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::IsDestroyed { epoch, response });
        rx.await.unwrap_or(false)
    }

    /// A snapshot clone of the current canonical [`EpochDirectory`] — the finalized
    /// `(epoch → PK_e, committee incl. ed25519 p2p keys, window, sharing)` map. Feeds
    /// the p2p directory server so a storage-less light node can fetch the epoch directory
    /// and gateway to the committee. `None` only if the FS actor has already closed.
    pub async fn directory(&self) -> Option<EpochDirectory<S>> {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::Directory { response });
        rx.await.ok()
    }

    /// The canonical [`EpochEntryRecord`] the finalized directory holds for `epoch`: the
    /// entry and, once certified, the previous committee's signature. The outer `None` only
    /// if the FS actor has closed; the inner `None` if the directory holds no entry.
    pub async fn epoch_entry(&self, epoch: u32) -> Option<Option<EpochEntryRecord<S>>> {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::EpochEntry { epoch, response });
        rx.await.ok()
    }

    /// Subscribe to applied-block pings — one `(height, timestamp_secs)` per applied
    /// finalized block.
    pub async fn subscribe(&self) -> Option<mpsc::Receiver<(u64, u64)>> {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::Subscribe { response });
        rx.await.ok()
    }

    /// The committed state root.
    pub async fn committed_root(&self) -> [u8; 32] {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::CommittedRoot { response });
        rx.await.unwrap_or([0u8; 32])
    }

    /// The `(ctx, fs_epoch)` pool's [`PoolSum`] — accumulator digest + first-claim count +
    /// honesty flag — or `None` when the bucket is not live, the cursor holds no *visible*
    /// pool there, or the FS actor has closed. **The Phase 7 read**, served beside
    /// [`Self::committed_root`] by the state-owning applier (drained in order with block
    /// applies, so it never observes a partially-applied block).
    ///
    /// Consumers: operators, tests, and future attestation flows ONLY. Seal validation does
    /// NOT go through this read — the sum binding (`seal_sum_binding`, beside `PL-255`'s
    /// count binding) runs INSIDE the apply fold (`fp_state`'s `DedupState::apply_seal`,
    /// reached through the applier's one `FsState::apply_block` call), where it is
    /// deterministic on every node; a read-then-seal here would race the very claims it
    /// checks. Note the unsound-recovery caveat on `DedupState::pool_sum`: in a bucket whose
    /// pools were not recovered trustworthily, a pre-restart cursor's pool answers `None`
    /// even though claims may exist — the seal path refuses (`SealPoolUnsound`) instead of
    /// consulting this read.
    pub async fn pool_sum(&self, ctx: LoaderContext, fs_epoch: u32) -> Option<PoolSum> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(FsStoreMessage::PoolSum {
            ctx,
            fs_epoch,
            response,
        });
        rx.await.ok().flatten()
    }

    /// Whether `(fs_epoch, F)` is claimed, and under which cursor.
    pub async fn is_claimed(&self, fs_epoch: u32, f: [u8; 32]) -> Option<DedupValue> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(FsStoreMessage::IsClaimed {
            fs_epoch,
            f,
            response,
        });
        rx.await.ok().flatten()
    }

    /// Whether the claim rule refuses a claim into `fs_epoch` — the epoch past its retention, or
    /// beyond the slack ahead of the clock — judged on the day of the **last applied** block,
    /// by the same pure rule the `ClaimBatch` apply runs ([`fp_state::dedup::claim_refusal`]).
    /// [`ClaimCheck::Claimable`] when the epoch is claimable on that day.
    /// [`ClaimCheck::NoAppliedDay`] when no block has applied since this node started — a
    /// restarted node keeps none until its first block applies, and until then it cannot tell
    /// a claimable epoch from an erased one — or when the FS actor has closed: either way this
    /// node has no day to answer from.
    ///
    /// A read, not a verdict: the apply that would carry a claim runs on a later block, whose
    /// day can only be the same or later. So an epoch this reports expired stays expired, and
    /// the front door answers it per record before spending an OPRF round on it. An epoch this
    /// reports ahead may not be by the time the claim applies (a node catching up judges a day
    /// the network has left), so for that verdict the apply remains the authority.
    pub async fn claim_refusal(&self, fs_epoch: u32) -> ClaimCheck {
        let (response, rx) = oneshot::channel();
        self.sender
            .send_lossy(FsStoreMessage::ClaimRefusal { fs_epoch, response });
        rx.await.unwrap_or(ClaimCheck::NoAppliedDay)
    }

    /// The finalized [`SealRecord`] for a batch cursor, if it has been sealed — the read
    /// backing `GetSealedBatch`, so a lost seal response is recoverable from finalized
    /// state (`FR-3`). `None` if the ctx is unsealed (or the FS actor has closed).
    ///
    /// Like [`Self::is_claimed`], this routes through the state-owning applier's FIFO, so a
    /// read is drained in order with block applies (it can never observe a partially-applied
    /// block). NOTE: `GetSealedBatch` is the first *client-driven* read on that queue, and a
    /// miss scans the live seal buckets — so the external edge needs the same rate-limiting /
    /// authentication that gates the whole client surface (arrives with the identity milestone)
    /// before it can be trusted against a hostile caller; until then it shares the front door's
    /// existing (unauthenticated) exposure with claim/seal.
    ///
    /// With several attempts at the pool, this is its current one: the `Confirmed` attempt once
    /// settlement has chosen it, otherwise the latest proposal. [`Self::attempt_of`] names one.
    pub async fn seal_of(&self, ctx: LoaderContext, fs_epoch: u32) -> Option<SealRecord> {
        self.seal_record(ctx, fs_epoch, None).await
    }

    /// The finalized record of the attempt `seal_id` at the `(ctx, fs_epoch)` pool, if it was
    /// proposed. Routed like [`Self::seal_of`].
    pub async fn attempt_of(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: [u8; 32],
    ) -> Option<SealRecord> {
        self.seal_record(ctx, fs_epoch, Some(seal_id)).await
    }

    async fn seal_record(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: Option<[u8; 32]>,
    ) -> Option<SealRecord> {
        let (response, rx) = oneshot::channel();
        self.sender.send_lossy(FsStoreMessage::SealOf {
            ctx,
            fs_epoch,
            seal_id,
            response,
        });
        rx.await.ok().flatten()
    }
}

impl<S: FpSuite, E> Application<E> for FsMailbox<S>
where
    E: Rng + Spawner + commonware_runtime::Metrics + commonware_runtime::Clock,
{
    type SigningScheme = Sch;
    type Context = FsContext;
    type Block = FsBlk<S>;
    /// No per-proposal input beyond the context and ancestry (commonware 2026.9).
    type Input = ();

    async fn propose(
        &mut self,
        context: (E, Self::Context),
        mut ancestry: impl Ancestry<FsBlk<S>>,
        (): Self::Input,
    ) -> Option<FsBlk<S>> {
        // `Deferred` supplies the parent via the ancestry stream (park-on-miss backfill), so
        // pull it asynchronously instead of `peek`-ing an inline ancestry.
        let parent = ancestry.next().await?;
        let parent_ref = (
            parent.digest(),
            parent.height().get(),
            parent.timestamp_secs,
        );
        let (response, rx) = oneshot::channel();
        // Embed the leader's consensus context in the block — Deferred matches `block.context()`
        // against the consensus context on recovery / certify.
        self.sender.send_lossy(FsStoreMessage::Build {
            parent: Some(parent_ref),
            context: context.1,
            response,
        });
        let (block, pace) = rx.await.ok().flatten()?;
        // Idle pacing (relocated off the propose critical path): the actor computes the residual
        // min-inter-block delay from the LAST COMMIT (post-commit state), so `pace` is ZERO
        // whenever the leader is slow/loaded — it can no longer be spent against `leader_timeout`
        // (the old fixed-700ms-in-propose storm). A fast idle leader waits the small residual to
        // avoid busy-spinning empty blocks; a command-carrying block always paces zero.
        if !pace.is_zero() {
            context.0.sleep(pace).await;
        }
        Some(block)
    }

    async fn verify(
        &mut self,
        context: (E, Self::Context),
        mut ancestry: impl Ancestry<FsBlk<S>>,
    ) -> bool {
        // Deferred handles parent digest + height contiguity and yields the ancestry as
        // `[block, parent, …]`; command validity stays decided deterministically at apply
        // time. What IS verified here — the first semantic check on this seam — is the
        // consensus clock (`docs/consensus-time.md` §3.3):
        //
        //   1. `ts >= parent.ts` — monotone non-decreasing (deliberately not strict, so
        //      second granularity puts no ceiling on block rate), which also transitively
        //      enforces `ts >= genesis_secs` (the genesis block is stamped with it);
        //   2. `ts <= local wall + MAX_AHEAD_DRIFT_SECS` — bounds a leader stamping ahead.
        //      The wall clock is consulted only to bound the leader, never to compute
        //      state; rejecting resolves `false`, which Simplex treats as immediate
        //      timeout expiry (instant nullify), so a bad stamp costs ~one round-trip.
        //
        // A lagging timestamp (`ts == parent.ts`) is always valid — the next honest
        // leader's `max(parent, now)` re-anchors the clock — so there is no lower bound
        // against wall time to veto honest proposals with.
        let Some(block) = ancestry.next().await else {
            return false;
        };
        let Some(parent) = ancestry.next().await else {
            return false;
        };
        if block.timestamp_secs < parent.timestamp_secs {
            return false;
        }
        let now_secs = super::policy::unix_secs(context.0.current());
        block.timestamp_secs <= now_secs.saturating_add(crate::block::MAX_AHEAD_DRIFT_SECS)
    }
}

impl<S: FpSuite> Reporter for FsMailbox<S> {
    type Activity = Update<FsBlk<S>, Exact>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            // 2026.7 changed `Update::Block` to carry an `Arc<B>` so marshal can fan one block
            // out to several reporters without cloning it. We are the sole reporter and the
            // applier needs an owned block, so take it out of the `Arc` when the refcount is 1
            // (the normal case — no copy, same as the pre-2026.7 owned block) and fall back to
            // a clone only if marshal really did hand a copy to someone else.
            let block = Arc::try_unwrap(block).unwrap_or_else(|shared| (*shared).clone());
            self.sender.send_lossy(FsStoreMessage::Apply { block, ack });
        }
        Feedback::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block::{FsBlock, MAX_AHEAD_DRIFT_SECS};
    use crate::genesis::{fs_genesis_block, fs_genesis_context};
    use commonware_consensus::marshal::ancestry;
    use commonware_consensus::types::Height;
    use commonware_cryptography::Sha256;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use fp_canonical::Calendar;
    use fp_core::PsoFpV1;

    const CAL: Calendar = Calendar::production(0);

    /// One `verify` call over an `[block, parent]` ancestry (the order `Deferred` supplies),
    /// with the block stamped `ts` on a parent stamped `parent_ts`.
    async fn verdict(context: deterministic::Context, parent_ts: u64, ts: u64) -> bool {
        let parent = fs_genesis_block::<PsoFpV1>(&CAL);
        let parent = FsBlock::new::<Sha256>(
            fs_genesis_context(&CAL),
            commonware_cryptography::Digestible::digest(&parent),
            Height::new(1),
            parent_ts,
            Vec::new(),
        );
        let block = FsBlock::new::<Sha256>(
            fs_genesis_context(&CAL),
            commonware_cryptography::Digestible::digest(&parent),
            Height::new(2),
            ts,
            Vec::new(),
        );
        let (mut mailbox, _rx) = FsMailbox::<PsoFpV1>::channel();
        let stream = ancestry::from_iter([Arc::new(block), Arc::new(parent)]);
        mailbox
            .verify((context, fs_genesis_context(&CAL)), stream)
            .await
    }

    /// The consensus-clock verification table (`docs/consensus-time.md` §3.3): monotone
    /// NON-decreasing (equal stamps valid — second granularity must not cap block rate),
    /// regression rejected, and the ahead-drift bound inclusive at `now + δ` — a leader
    /// stamping one second beyond it is rejected (Simplex turns that into an immediate
    /// nullify), while a frozen stamp is healed by the next `max(parent, now)`.
    #[test]
    fn verify_timestamp_rules_table() {
        // The deterministic clock starts at Unix epoch 0; anchor the fixtures at a nonzero
        // "now" by picking parent stamps around it.
        deterministic::Runner::default().start(|context| async move {
            let now = 0u64; // deterministic runtime: UNIX_EPOCH at start
            let cases: &[(u64, u64, bool, &str)] = &[
                (
                    now,
                    now,
                    true,
                    "equal stamps (frozen clock) are valid — no block-rate ceiling",
                ),
                (
                    now + 3,
                    now + 2,
                    false,
                    "a regressing timestamp is permanently invalid",
                ),
                (
                    now,
                    now + MAX_AHEAD_DRIFT_SECS,
                    true,
                    "the drift bound is inclusive",
                ),
                (
                    now,
                    now + MAX_AHEAD_DRIFT_SECS + 1,
                    false,
                    "one second beyond the bound is rejected",
                ),
            ];
            for (i, &(parent_ts, ts, want, note)) in cases.iter().enumerate() {
                let label: &'static str = ["v0", "v1", "v2", "v3"][i];
                assert_eq!(
                    verdict(context.child(label), parent_ts, ts).await,
                    want,
                    "{note}"
                );
            }
        });
    }
}
