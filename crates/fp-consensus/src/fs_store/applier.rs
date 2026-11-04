//! The ordered [`FsApplier`] task — the sole owner of [`FsState`] — plus its typed
//! [`ApplierMailbox`] / [`ApplierMessage`] protocol and the [`ApplyDone`] completion report.
//! Constructed and spawned explicitly by [`FsEngine`](crate::engine::FsEngine) (`new` builds
//! it beside the front actor; `start` spawns it as the last listed handle).

use std::collections::BTreeMap;
use std::time::Instant;

use commonware_consensus::Heightable as _;
use commonware_cryptography::sha256::Digest;
use commonware_macros::select_loop;
use commonware_runtime::{spawn_cell, ContextCell, Handle, Spawner};
use commonware_utils::acknowledgement::Exact;
use commonware_utils::channel::fallible::{FallibleExt, OneshotExt};
use commonware_utils::channel::{mpsc, oneshot};
use commonware_utils::Acknowledgement;

use fp_core::{EpochStatus, FpSuite};
use fp_state::dedup::{
    claim_check, ClaimCheck, DedupValue, LoaderContext, PoolSum, SealRecord, StoreContext,
};
use fp_state::fs::BlockClock;
use fp_state::fs::{FsApplyError, FsOutcome, FsRejection, FsState};
use fp_state::management::{EpochDirectory, EpochEntryRecord, QualifiedLogs};

use super::command_id;
use crate::engine::FsBlk;

/// A request to the ordered [`FsApplier`] task — the sole owner of [`FsState`]. Block applies and
/// state reads are drained FIFO on the applier's own task, so a heavy per-block claim insert no
/// longer stalls the front [`FsStore`](super::actor::FsStore) actor: the leader keeps proposing
/// (`Build`) and clients keep submitting while a block applies.
pub(crate) enum ApplierMessage<S: FpSuite> {
    /// Apply a finalized block in finalization order; ack marshal once durable, then report the
    /// per-command outcomes + new applied height back to the front actor. Boxed so this large
    /// variant doesn't bloat every (mostly tiny, oneshot-only) `ApplierMessage` on the channel.
    Apply {
        block: Box<FsBlk<S>>,
        ack: Exact,
    },
    DkgQualified {
        round: u64,
        response: oneshot::Sender<Option<QualifiedLogs<S>>>,
    },
    EpochStatus {
        epoch: u32,
        day: u64,
        response: oneshot::Sender<Option<EpochStatus>>,
    },
    EpochStatuses {
        day: u64,
        response: oneshot::Sender<BTreeMap<u32, EpochStatus>>,
    },
    IsDestroyed {
        epoch: u32,
        response: oneshot::Sender<bool>,
    },
    Directory {
        response: oneshot::Sender<EpochDirectory<S>>,
    },
    EpochEntry {
        epoch: u32,
        response: oneshot::Sender<Option<EpochEntryRecord<S>>>,
    },
    CommittedRoot {
        response: oneshot::Sender<[u8; 32]>,
    },
    /// The `(ctx, fs_epoch)` pool-sum read (Phase 7's per-pool read model, beside
    /// `CommittedRoot`) — served from `FsState::pool_sum`. See
    /// [`FsMailbox::pool_sum`](super::ingress::FsMailbox::pool_sum) for who this read is for.
    PoolSum {
        ctx: LoaderContext,
        fs_epoch: u32,
        response: oneshot::Sender<Option<PoolSum>>,
    },
    IsClaimed {
        fs_epoch: u32,
        f: [u8; 32],
        response: oneshot::Sender<Option<DedupValue>>,
    },
    SealOf {
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: Option<[u8; 32]>,
        response: oneshot::Sender<Option<SealRecord>>,
    },
    /// The claim rule's verdict on `fs_epoch` at the last applied block's day, or that no
    /// block has applied yet. See
    /// [`FsMailbox::claim_refusal`](super::ingress::FsMailbox::claim_refusal).
    ClaimRefusal {
        fs_epoch: u32,
        response: oneshot::Sender<ClaimCheck>,
    },
}

/// The applier's report to the front actor once a finalized block is durably applied: the new
/// applied height + the block's consensus timestamp (for subscribers + idle pacing) and the
/// per-command results (for the sync claim/seal waiters the front owns).
pub struct ApplyDone {
    pub(crate) applied_height: u64,
    /// The applied block's [`timestamp_secs`](crate::block::FsBlock::timestamp_secs) — the
    /// consensus clock reading the `(height, ts)` subscriber pings carry.
    pub(crate) applied_timestamp_secs: u64,
    /// Per-command results: an applied outcome or a **deterministic** rejection. A local
    /// `Storage` fault never appears here — it aborts the whole block apply instead (the
    /// applier halts un-acked; see the `ApplierMessage::Apply` arm), so the type rules it out.
    pub(crate) outcomes: Vec<(Digest, Result<FsOutcome, FsRejection>)>,
}

/// A handle to the [`FsApplier`] task, mirroring [`FsMailbox`](super::ingress::FsMailbox): the
/// front actor calls typed methods — an `apply` command plus the state reads — instead of
/// hand-building [`ApplierMessage`]s (which stay private to this handle). Reads take the
/// caller's oneshot, so the front *routes* a query to the applier without blocking. Pair it
/// with its receiver via [`ApplierMailbox::channel`].
pub struct ApplierMailbox<S: FpSuite> {
    sender: mpsc::UnboundedSender<ApplierMessage<S>>,
}

impl<S: FpSuite> ApplierMailbox<S> {
    /// The handle plus the applier task's receiver end. The channel is UNBOUNDED, nothing is
    /// shed: `Apply` traffic is already capped at ONE in flight by marshal's ack protocol
    /// (`MAX_PENDING_ACKS` = 1), and every read arrives with its caller's awaited oneshot,
    /// so occupancy is bounded by the front's caller concurrency, not by this channel.
    pub(crate) fn channel() -> (Self, mpsc::UnboundedReceiver<ApplierMessage<S>>) {
        let (sender, rx) = mpsc::unbounded_channel();
        (Self { sender }, rx)
    }

    /// Apply a finalized block in order (the applier acks marshal on durability and reports back).
    pub(crate) fn apply(&self, block: FsBlk<S>, ack: Exact) {
        // Boxed to keep the (mostly tiny, oneshot-only) `ApplierMessage` small on the channel.
        self.sender.send_lossy(ApplierMessage::Apply {
            block: Box::new(block),
            ack,
        });
    }
    /// Route the claim-refusal query.
    pub(crate) fn claim_refusal(&self, fs_epoch: u32, response: oneshot::Sender<ClaimCheck>) {
        self.sender
            .send_lossy(ApplierMessage::ClaimRefusal { fs_epoch, response });
    }
    /// Route the committed state-root query.
    pub(crate) fn committed_root(&self, response: oneshot::Sender<[u8; 32]>) {
        self.sender
            .send_lossy(ApplierMessage::CommittedRoot { response });
    }
    /// Route the `(ctx, fs_epoch)` pool-sum query.
    pub(crate) fn pool_sum(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        response: oneshot::Sender<Option<PoolSum>>,
    ) {
        self.sender.send_lossy(ApplierMessage::PoolSum {
            ctx,
            fs_epoch,
            response,
        });
    }
    /// Route the `(fs_epoch, f)` claimed-lookup.
    pub(crate) fn is_claimed(
        &self,
        fs_epoch: u32,
        f: [u8; 32],
        response: oneshot::Sender<Option<DedupValue>>,
    ) {
        self.sender.send_lossy(ApplierMessage::IsClaimed {
            fs_epoch,
            f,
            response,
        });
    }
    /// Route the seal lookup: the attempt `seal_id` names, or the pool's current one.
    pub(crate) fn seal_of(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: Option<[u8; 32]>,
        response: oneshot::Sender<Option<SealRecord>>,
    ) {
        self.sender.send_lossy(ApplierMessage::SealOf {
            ctx,
            fs_epoch,
            seal_id,
            response,
        });
    }
    /// Route the DKG qualified-log-set query for `round`.
    pub(crate) fn dkg_qualified(
        &self,
        round: u64,
        response: oneshot::Sender<Option<QualifiedLogs<S>>>,
    ) {
        self.sender
            .send_lossy(ApplierMessage::DkgQualified { round, response });
    }
    /// Route the finalized epoch-status query.
    pub(crate) fn epoch_status(
        &self,
        epoch: u32,
        day: u64,
        response: oneshot::Sender<Option<EpochStatus>>,
    ) {
        self.sender.send_lossy(ApplierMessage::EpochStatus {
            epoch,
            day,
            response,
        });
    }
    /// Route the whole-map epoch-statuses query (one verdict per finalized epoch).
    pub(crate) fn epoch_statuses(
        &self,
        day: u64,
        response: oneshot::Sender<BTreeMap<u32, EpochStatus>>,
    ) {
        self.sender
            .send_lossy(ApplierMessage::EpochStatuses { day, response });
    }
    /// Route the destruction-quorum query.
    pub(crate) fn is_destroyed(&self, epoch: u32, response: oneshot::Sender<bool>) {
        self.sender
            .send_lossy(ApplierMessage::IsDestroyed { epoch, response });
    }
    /// Route the epoch-directory snapshot query.
    pub(crate) fn directory(&self, response: oneshot::Sender<EpochDirectory<S>>) {
        self.sender
            .send_lossy(ApplierMessage::Directory { response });
    }
    /// Route the keyed epoch-entry query.
    pub(crate) fn epoch_entry(
        &self,
        epoch: u32,
        response: oneshot::Sender<Option<EpochEntryRecord<S>>>,
    ) {
        self.sender
            .send_lossy(ApplierMessage::EpochEntry { epoch, response });
    }
}

/// How many applied blocks between `info`-level progress lines. At the ~1-2 s block cadence a
/// healthy deployment runs at, this is a line every few minutes: frequent enough to see the
/// chain moving in a tail, rare enough to leave the log readable.
const PROGRESS_EVERY: u64 = 100;

/// The ordered applier task: the **sole** owner of [`FsState`]. Drains [`ApplierMessage`]s FIFO,
/// so block applies stay in finalization order and reads see a consistent post-apply snapshot.
/// Split out from [`FsStore`](super::actor::FsStore) so the heavy per-block claim inserts run off
/// the front actor's mailbox — `Build`/`Submit`/`Claim` never wait behind an apply. Determinism is
/// unchanged: the same commands apply in the same order; only *where* the work runs moved.
pub struct FsApplier<S: FpSuite, E: StoreContext + Spawner> {
    context: ContextCell<E>,
    /// The applied state.
    ///
    /// An `Option` ONLY because `FsState`'s mutating methods consume and return it
    /// (commonware 2026.9 made storage work that way, and the fs half threads it through so
    /// a deterministic rejection hands the state back). This actor's loop borrows
    /// `self.mailbox`, so `self` cannot be rebound here and the value has to leave the field
    /// for the duration of one `apply_block`. It is absent only inside that call, which runs
    /// serially with every reader below, so `state()` cannot observe `None`.
    pub(crate) state: Option<FsState<S, E>>,
    /// The deployment calendar — the one place a block's `timestamp_secs` becomes the
    /// consensus day the state fold and eviction run on (`docs/consensus-time.md` §5).
    calendar: fp_canonical::Calendar,
    /// The consensus day of the last block this applier applied — what the claim-refusal read
    /// judges an epoch on. `None` until the first block applies after boot, which the read
    /// reports as [`ClaimCheck::NoAppliedDay`] rather than as claimable.
    applied_day: Option<u64>,
    mailbox: mpsc::UnboundedReceiver<ApplierMessage<S>>,
    to_front: mpsc::UnboundedSender<ApplyDone>,
    /// Blocks applied since boot, and the commands in them — the counters behind the periodic
    /// progress line. Per-block detail stays at `debug`; this pair is what makes "consensus is
    /// moving, and how fast" visible at `info` without a line per block.
    applied: u64,
    cmds_applied: u64,
}

impl<S: FpSuite, E: StoreContext + Spawner> FsApplier<S, E> {
    /// Build the applier over the recovered `state` (which it solely owns from here on), the
    /// deployment calendar, its mailbox receiver, and the completion-report sender back to
    /// the front actor.
    pub(crate) fn new(
        context: E,
        state: FsState<S, E>,
        calendar: fp_canonical::Calendar,
        mailbox: mpsc::UnboundedReceiver<ApplierMessage<S>>,
        to_front: mpsc::UnboundedSender<ApplyDone>,
    ) -> Self {
        Self {
            context: ContextCell::new(context),
            state: Some(state),
            calendar,
            applied_day: None,
            mailbox,
            to_front,
            applied: 0,
            cmds_applied: 0,
        }
    }

    /// Spawn the applier's `run` loop.
    pub(crate) fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        select_loop! {
            self.context,
            on_stopped => {},
            Some(msg) = self.mailbox.recv() else break => {
                match msg {
                    ApplierMessage::Apply { block, ack } => {
                        let height = block.height().get();
                        match self.apply_block(*block).await {
                            Ok(done) => {
                                // Ack marshal only once the block is durably applied (post-`sync`).
                                ack.acknowledge();
                                self.to_front.send_lossy(done);
                            }
                            Err(e) => {
                                // A local storage fault: **halt, never fork.** Dropping `ack`
                                // un-acknowledged is fatal to marshal by design (it panics —
                                // "ack failures are fatal for marshal/application coordination"),
                                // halting this node before it can diverge; marshal's processed
                                // height was not advanced past this block, so a restart replays
                                // it (`FsState::apply` is idempotent under redelivery). The front
                                // actor tears down when this loop exits, so sync claim/seal
                                // waiters fail fast ("fs consensus closed") instead of hanging.
                                tracing::error!(
                                    height,
                                    err = ?e,
                                    "storage fault applying finalized block; halting applier (un-acked → marshal halts; restart replays)"
                                );
                                drop(ack);
                                break;
                            }
                        }
                    }
                    ApplierMessage::DkgQualified { round, response } => {
                        response.send_lossy(self.state().dkg_qualified(round).cloned());
                    }
                    ApplierMessage::EpochStatus { epoch, day, response } => {
                        response.send_lossy(self.state().epoch_status(epoch, day));
                    }
                    ApplierMessage::EpochStatuses { day, response } => {
                        response.send_lossy(self.state().epoch_statuses(day));
                    }
                    ApplierMessage::IsDestroyed { epoch, response } => {
                        response.send_lossy(self.state().is_destroyed(epoch));
                    }
                    ApplierMessage::Directory { response } => {
                        response.send_lossy(self.state().directory().clone());
                    }
                    ApplierMessage::EpochEntry { epoch, response } => {
                        response.send_lossy(self.state().directory().entry(epoch).cloned());
                    }
                    ApplierMessage::CommittedRoot { response } => {
                        response.send_lossy(self.state().committed_root());
                    }
                    ApplierMessage::PoolSum { ctx, fs_epoch, response } => {
                        response.send_lossy(self.state().pool_sum(&ctx, fs_epoch));
                    }
                    ApplierMessage::IsClaimed { fs_epoch, f, response } => {
                        let v = self.state().is_claimed(fs_epoch, &f).await.ok().flatten();
                        response.send_lossy(v);
                    }
                    ApplierMessage::ClaimRefusal { fs_epoch, response } => {
                        response.send_lossy(claim_check(fs_epoch, self.applied_day));
                    }
                    ApplierMessage::SealOf { ctx, fs_epoch, seal_id, response } => {
                        let v = match seal_id {
                            Some(id) => self.state().attempt_of(&ctx, fs_epoch, &id).await,
                            None => self.state().seal_of(&ctx, fs_epoch).await,
                        };
                        response.send_lossy(v.ok().flatten());
                    }
                }
            },
        }
    }

    /// Apply a finalized block through [`FsState`] in order, returning the per-command outcomes +
    /// new applied height. The front owns the mempool/waiters, so this touches neither.
    ///
    /// The two-tier error discipline is [`FsState::apply_block`]'s — THE one fold; this method
    /// only zips its positional results with the command-id digests the front's waiters key on:
    /// a **deterministic** rejection is a *value* (recorded per command, the fold continues —
    /// every node computes it identically); a **`Storage`** fault — from a command apply, the
    /// auto-eviction, or the durability `sync()` — aborts the whole block with `Err`, so the
    /// caller can halt un-acked rather than ack a block that is not durably applied.
    /// Borrow the applied state. Present except inside [`Self::apply_block`], which runs
    /// serially with every caller of this.
    pub(crate) fn state(&self) -> &FsState<S, E> {
        self.state
            .as_ref()
            .expect("applier state is only absent inside apply_block")
    }

    pub(crate) async fn apply_block(&mut self, block: FsBlk<S>) -> Result<ApplyDone, FsApplyError> {
        let apply_start = Instant::now();
        let height = block.height().get();
        // The consensus clock: the applying block's leader-stamped, quorum-verified
        // timestamp, read through the deployment calendar exactly once per block. Verified
        // monotone non-decreasing, so `day` never regresses across applies.
        let timestamp_secs = block.timestamp_secs;
        let day = self.calendar.day_of(timestamp_secs);
        let cmds = block.commands;
        let n_cmds = cmds.len();
        let ids: Vec<Digest> = cmds.iter().map(command_id).collect();
        // A storage fault mid-block aborts here (`?`, the block is not fully applied). Commands
        // already applied re-apply idempotently when the restarted node replays.
        // The state leaves the field for this call and goes back before returning; a
        // storage fault keeps it out, and this actor halts rather than applying again.
        let state = self.state.take().ok_or_else(|| {
            FsApplyError::Storage("applier state lost to an earlier fault".into())
        })?;
        let (state, results) = state
            .apply_block(cmds, height, BlockClock { day })
            .await
            .map_err(FsApplyError::from)?;
        let outcomes: Vec<_> = ids.into_iter().zip(results).collect();
        let cmds_ms = apply_start.elapsed().as_millis() as u64;
        let evict_t0 = Instant::now();
        let (state, _evicted) = state
            .evict_expired(height, day)
            .await
            .map_err(FsApplyError::from)?;
        let evict_ms = evict_t0.elapsed().as_millis() as u64;
        // The dedup store flush — every finalized block awaits this storage `sync()` before the
        // NEXT block applies; this is the durability point the marshal ack asserts, so a failed
        // sync MUST propagate (acking it would let marshal advance past a non-durable block).
        //
        // `FsState::sync` is NOT a bare fsync: it commits the freezer checkpoint set that makes
        // those buckets re-openable at all, plus — in the SAME atomic metadata commit — the
        // management half's snapshot when that half moved in this block. Marshal's recovery point
        // is its own durable cursor and it resumes at cursor+1, so a block acked while its
        // checkpoint is stale is never re-delivered: its claims would be silently, permanently
        // lost, and its `Finalize` / `AgreeQualifiedLogs` / ack would leave the restarted node
        // unable to serve the epoch it had already committed to. Nothing here may be made lazy or
        // moved after the ack. (A block that changed neither half still costs only the bucket
        // commit — the management snapshot is written on change, never per block.)
        let sync_t0 = Instant::now();
        self.state = Some(state.sync().await.map_err(FsApplyError::from)?);
        self.applied_day = Some(day);
        let sync_ms = sync_t0.elapsed().as_millis() as u64;
        let total_ms = apply_start.elapsed().as_millis() as u64;
        // Per block, so `debug` either way; the two messages stay distinct because command
        // blocks are the ones a test waits on for durability (`fs apply_block (commands)` is
        // logged AFTER `sync`).
        self.applied += 1;
        self.cmds_applied += n_cmds as u64;
        // Positive proof of progress at `info`, rate-limited to one line per
        // `PROGRESS_EVERY` blocks so it stays readable at full block rate. The bridge's quiet
        // heartbeat covers the opposite case (no blocks at all); between them an operator can
        // always tell moving from stuck without turning on `debug`.
        if self.applied.is_multiple_of(PROGRESS_EVERY) {
            tracing::info!(
                height,
                blocks = self.applied,
                cmds = self.cmds_applied,
                "fs consensus progress"
            );
        }
        if n_cmds > 0 {
            tracing::debug!(
                height,
                cmds = n_cmds,
                cmds_ms,
                evict_ms,
                sync_ms,
                total_ms,
                "fs apply_block (commands)"
            );
        } else {
            tracing::debug!(
                height,
                cmds = 0,
                cmds_ms,
                evict_ms,
                sync_ms,
                total_ms,
                "fs apply_block (heartbeat)"
            );
        }
        Ok(ApplyDone {
            applied_height: self.state().applied_height(),
            applied_timestamp_secs: timestamp_secs,
            outcomes,
        })
    }
}
