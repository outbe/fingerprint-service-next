//! The [`FsStore`] **front actor**: it owns the pending mempool + the sync claim/seal
//! waiters and routes every state touch to the [`FsApplier`](super::applier::FsApplier)
//! task — the sole owner of the unified [`FsState`](fp_state::fs::FsState). No `Arc<Mutex>`.

use std::collections::{HashMap, HashSet};
use std::time::{Instant, SystemTime};

use commonware_consensus::types::Height;
use commonware_consensus::Heightable as _;
use commonware_cryptography::sha256::Digest;
use commonware_cryptography::Sha256;
use commonware_macros::select_loop;
use commonware_runtime::{spawn_cell, ContextCell, Handle, Spawner};
use commonware_utils::channel::fallible::{AsyncFallibleExt, OneshotExt};
use commonware_utils::channel::{mpsc, oneshot};

use fp_core::FpSuite;
use fp_state::dedup::{ApplyResult, ClaimOutcome, SealHandle, StoreContext};
use fp_state::fs::{FsCommand, FsOutcome, FsRejection};

use super::applier::{ApplierMailbox, ApplyDone};
use super::command_id;
use super::ingress::{
    FsMailbox, FsStoreMessage, FsSubmitError, MAX_PENDING_COMMANDS, SUBSCRIBER_BUFFER,
};
use crate::block::FsBlock;
use crate::engine::{FsBlk, FsContext};

/// Sync-claim reply waiters keyed by command-id.
type ClaimWaiters = HashMap<Digest, Vec<oneshot::Sender<Result<Vec<ClaimOutcome>, FsSubmitError>>>>;
/// Sync-seal reply waiters keyed by command-id.
type SealWaiters = HashMap<Digest, Vec<oneshot::Sender<Result<SealHandle, FsSubmitError>>>>;

/// Drain every sync waiter registered under `id` in `map`, sending each a clone of `result`
/// (the one waiter-fan-out shape, shared by the claim/seal maps and the Ok/Err arms).
fn drain_waiters<T: Clone>(
    map: &mut HashMap<Digest, Vec<oneshot::Sender<Result<T, FsSubmitError>>>>,
    id: &Digest,
    result: &Result<T, FsSubmitError>,
) {
    if let Some(waiters) = map.remove(id) {
        for w in waiters {
            w.send_lossy(result.clone());
        }
    }
}

pub struct FsStore<S: FpSuite, E: StoreContext + Spawner> {
    context: ContextCell<E>,
    /// A cheap child context used only to read the clock ([`Clock::current`]) for the idle
    /// residual pace — kept separate from `context` (which `spawn_cell!`/`select_loop!` own) so
    /// timestamping never depends on the cell being present.
    pub(crate) clock: E,
    mailbox: mpsc::UnboundedReceiver<FsStoreMessage<S>>,
    /// Typed handle to the ordered applier (block applies + state reads run off this loop).
    applier: ApplierMailbox<S>,
    /// Completion reports from the applier (new applied height + per-command outcomes).
    from_applier: mpsc::UnboundedReceiver<ApplyDone>,
    /// Pending commands keyed by id, in submit order.
    pub(crate) pending: Vec<(Digest, FsCommand<S>)>,
    /// Pending commands this node already put into a block, with that block's height. They are
    /// skipped by [`build`](Self::build) until that height is decided, so a leader whose apply
    /// trails consensus does not propose one command in every block it leads.
    pub(crate) proposed: HashMap<Digest, u64>,
    genesis: Digest,
    /// The genesis block's timestamp (`Calendar::genesis_secs`) — the parent timestamp a
    /// height-1 build stamps against when no parent ref is supplied.
    genesis_timestamp_secs: u64,
    /// When the most recent finalized block was applied (post-commit state) — the reference the
    /// idle residual pace is measured from (see
    /// [`IDLE_PACE_INTERVAL`](super::policy::IDLE_PACE_INTERVAL)).
    pub(crate) last_finalized_at: SystemTime,
    subscriptions: Vec<mpsc::Sender<(u64, u64)>>,
    /// Sync-claim waiters keyed by command-id.
    pending_claims: ClaimWaiters,
    /// Sync-seal waiters keyed by command-id.
    pending_seals: SealWaiters,
}

impl<S: FpSuite, E: StoreContext + Spawner> FsStore<S, E> {
    /// Build the actor over the applier plumbing, plus the cloneable [`FsMailbox`].
    ///
    /// The applier — the sole owner of [`FsState`](fp_state::fs::FsState) — is constructed
    /// and spawned by [`FsEngine`](crate::engine::FsEngine) (`new` builds it, `start` spawns
    /// it as the last listed handle); this front actor takes its typed [`ApplierMailbox`]
    /// plus the completion-report receiver so heavy applies never block the propose/submit
    /// path.
    pub fn new(
        context: E,
        applier: ApplierMailbox<S>,
        from_applier: mpsc::UnboundedReceiver<ApplyDone>,
        genesis: Digest,
        genesis_timestamp_secs: u64,
    ) -> (Self, FsMailbox<S>) {
        let (handle, mailbox) = FsMailbox::channel();
        let clock = context.child("fs_pace");
        let last_finalized_at = clock.current();
        (
            Self {
                context: ContextCell::new(context),
                clock,
                mailbox,
                applier,
                from_applier,
                pending: Vec::new(),
                proposed: HashMap::new(),
                genesis,
                genesis_timestamp_secs,
                last_finalized_at,
                subscriptions: Vec::new(),
                pending_claims: HashMap::new(),
                pending_seals: HashMap::new(),
            },
            handle,
        )
    }

    /// Queue a command for a future block.
    pub(crate) fn push(&mut self, command: FsCommand<S>) {
        let id = command_id(&command);
        self.pending.push((id, command));
    }

    /// Prune a finalized `block`'s commands from the mempool (every pending entry whose
    /// command-id appears in the block — duplicates included). The block's ids are hashed
    /// into one `HashSet` first so the prune is `O(pending + cmds)` rather than the old
    /// `retain(contains)`'s `O(pending × cmds)`; `pending` itself stays a `Vec` because
    /// block building depends on its FIFO submit order
    /// ([`select_block_commands`](Self::select_block_commands) takes whole commands from the
    /// head), and `retain` preserves the survivors' relative order.
    pub(crate) fn prune_committed(&mut self, block: &FsBlk<S>) {
        let ids: HashSet<Digest> = block.commands.iter().map(command_id).collect();
        self.pending.retain(|(id, _)| !ids.contains(id));
        // Height `h` is decided: whatever this node proposed at or below it and is still
        // pending lost its block, and may be proposed again.
        let decided = block.height().get();
        self.proposed.retain(|_, h| *h > decided);
    }

    /// Build a block extending `parent` from the pending mempool (leader propose), embedding
    /// the leader's consensus `context` and the leader's timestamp stamp
    /// (`docs/consensus-time.md` §3.2): `max(parent_ts, wall now)`, monotone non-decreasing
    /// by construction on the honest path.
    pub(crate) fn build(&mut self, parent: Option<(Digest, u64, u64)>, context: FsContext) -> FsBlk<S> {
        let (parent_digest, height, parent_ts) = match parent {
            Some((d, h, t)) => (d, h + 1, t),
            None => (self.genesis, 1, self.genesis_timestamp_secs),
        };
        let timestamp_secs = parent_ts.max(super::policy::unix_secs(self.clock.current()));
        // Bound the block to the p2p frame limit (see `select_block_commands`): take as many
        // whole pending commands as fit, leaving any remainder for the next block.
        // Building at `height` means no earlier block of ours at or above it is an ancestor.
        self.proposed.retain(|_, h| *h < height);
        let commands = self.select_block_commands();
        self.proposed.extend(commands.iter().map(|c| (command_id(c), height)));
        FsBlock::new::<Sha256>(
            context,
            parent_digest,
            Height::new(height),
            timestamp_secs,
            commands,
        )
    }

    /// Reply to any sync claim/seal request waiting on command-id `id`, now applied. A
    /// deterministic rejection replies `Err`. A storage fault never reaches here — it aborts the
    /// whole block apply and halts the applier (see [`ApplyDone::outcomes`]), tearing this front
    /// actor down with it, so parked waiters fail fast ("fs consensus closed") instead of hanging.
    fn reply_to_waiters(&mut self, id: Digest, result: Result<FsOutcome, FsRejection>) {
        match result {
            Ok(FsOutcome::Dedup(ApplyResult::Claims(outcomes))) => {
                drain_waiters(&mut self.pending_claims, &id, &Ok(outcomes));
            }
            Ok(FsOutcome::Dedup(ApplyResult::Sealed(handle))) => {
                drain_waiters(&mut self.pending_seals, &id, &Ok(handle));
            }
            Ok(_) => {} // Evicted / Committee — no sync waiters
            Err(r) => {
                let err = FsSubmitError::Rejected(r);
                drain_waiters(&mut self.pending_claims, &id, &Err(err.clone()));
                drain_waiters(&mut self.pending_seals, &id, &Err(err));
            }
        }
    }

    /// Spawn the actor's `run` loop.
    pub fn start(mut self) -> Handle<()> {
        spawn_cell!(self.context, self.run())
    }

    async fn run(mut self) {
        // Branch order is declaration-order biased (`select_loop!` polls arms in written order):
        // when both inboxes are ready, the mailbox (new submissions / Build / Apply routing) is
        // served before `from_applier` (apply-completion reports). A deferred completion only
        // delays waiter replies + height pings, and at most one is ever outstanding
        // (`MAX_PENDING_ACKS` = 1), so the bias cannot back the applier up.
        select_loop! {
            self.context,
            on_stopped => {},
            Some(message) = self.mailbox.recv() else break => {
                match message {
                    FsStoreMessage::Build { parent, context, response } => {
                        // Leader propose/Build: assemble a block from the mempool. Never blocked by
                        // an in-flight apply (that runs on the applier task) — the point of the split.
                        let build_t0 = Instant::now();
                        let block = self.build(parent, context);
                        let build_ms = build_t0.elapsed().as_millis() as u64;
                        let cmds = block.commands.len();
                        if cmds > 0 {
                            tracing::debug!(height = block.height().get(), cmds, build_ms, "fs propose/Build (commands)");
                        } else {
                            tracing::debug!(height = block.height().get(), cmds = 0, build_ms, "fs propose/Build (heartbeat)");
                        }
                        let pace = self.idle_pace(&block);
                        response.send_lossy(Some((block, pace)));
                    }
                    FsStoreMessage::Apply { block, ack } => {
                        // Prune the finalized block's commands from the mempool now (they're
                        // committed — must not be re-proposed while the apply is in flight), then
                        // hand the heavy apply to the applier off this loop. Waiters are replied +
                        // subscribers pinged when the applier reports back (`from_applier`).
                        self.prune_committed(&block);
                        self.applier.apply(block, ack);
                    }
                    FsStoreMessage::Submit { command } => self.push(command),
                    // Client-facing submissions shed load when the mempool is at capacity
                    // (`Busy` → `ResourceExhausted` at the gRPC seam, NFR-6): the mempool is
                    // the real queue, so bounding it here is the backpressure point. Internal
                    // `Submit`s (mgmt lifecycle / evictions) are low-rate and never shed.
                    FsStoreMessage::Claim { command, response } => {
                        if self.pending.len() >= MAX_PENDING_COMMANDS {
                            response.send_lossy(Err(FsSubmitError::Busy));
                        } else {
                            let id = command_id(&command);
                            self.push(command);
                            self.pending_claims.entry(id).or_default().push(response);
                        }
                    }
                    // `Seal` and `Certify` are the same shape — submit, park a waiter on the
                    // command id, reply when the apply reports — because the certificate's
                    // apply produces the same `Sealed` outcome the seal's does. Sharing the
                    // waiter map is what makes "await the certificate the same way you await
                    // the seal" literal rather than a second mechanism.
                    FsStoreMessage::Seal { command, response }
                    | FsStoreMessage::Certify { command, response } => {
                        if self.pending.len() >= MAX_PENDING_COMMANDS {
                            response.send_lossy(Err(FsSubmitError::Busy));
                        } else {
                            let id = command_id(&command);
                            self.push(command);
                            self.pending_seals.entry(id).or_default().push(response);
                        }
                    }
                    // State reads are answered by the applier (the state owner), in order behind any
                    // in-flight apply — off this loop so a read never blocks propose/submit either.
                    FsStoreMessage::DkgQualified { round, response } => {
                        self.applier.dkg_qualified(round, response);
                    }
                    FsStoreMessage::EpochStatus { epoch, day, response } => {
                        self.applier.epoch_status(epoch, day, response);
                    }
                    FsStoreMessage::EpochStatuses { day, response } => {
                        self.applier.epoch_statuses(day, response);
                    }
                    FsStoreMessage::IsDestroyed { epoch, response } => {
                        self.applier.is_destroyed(epoch, response);
                    }
                    FsStoreMessage::Directory { response } => {
                        self.applier.directory(response);
                    }
                    FsStoreMessage::EpochEntry { epoch, response } => {
                        self.applier.epoch_entry(epoch, response);
                    }
                    FsStoreMessage::Subscribe { response } => {
                        let (tx, rx) = mpsc::channel(SUBSCRIBER_BUFFER);
                        self.subscriptions.push(tx);
                        response.send_lossy(rx);
                    }
                    FsStoreMessage::CommittedRoot { response } => {
                        self.applier.committed_root(response);
                    }
                    FsStoreMessage::PoolSum { ctx, fs_epoch, response } => {
                        self.applier.pool_sum(ctx, fs_epoch, response);
                    }
                    FsStoreMessage::IsClaimed { fs_epoch, f, response } => {
                        self.applier.is_claimed(fs_epoch, f, response);
                    }
                    FsStoreMessage::ClaimRefusal { fs_epoch, response } => {
                        self.applier.claim_refusal(fs_epoch, response);
                    }
                    FsStoreMessage::SealOf { ctx, fs_epoch, seal_id, response } => {
                        self.applier.seal_of(ctx, fs_epoch, seal_id, response);
                    }
                }
            },
            Some(done) = self.from_applier.recv() else break => {
                // A finalized block finished applying durably: reply to any sync claim/seal waiters,
                // advance the commit clock (idle pacing reference), and ping subscribers.
                for (id, result) in done.outcomes {
                    self.reply_to_waiters(id, result);
                }
                self.last_finalized_at = self.clock.current();
                self.subscriptions.retain(|s| s.try_send_lossy((done.applied_height, done.applied_timestamp_secs)));
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::applier::FsApplier;
    use super::*;
    use crate::genesis::{fs_genesis_block, fs_genesis_context};
    use commonware_cryptography::ed25519::PrivateKey;
    use commonware_cryptography::{Digestible, Signer as _};
    use commonware_math::algebra::Random as _;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use commonware_utils::acknowledgement::Exact;
    use commonware_utils::Acknowledgement as _;
    use fp_canonical::Calendar;
    use fp_core::{EpochStatus, PsoFpV1};
    use fp_state::dedup::{ClaimEntry, DedupConfig, LoaderContext};

    /// The production calendar at genesis 0 — the unit-test deployment calendar.
    const CAL: Calendar = Calendar::production(0);
    use fp_state::fs::FsState;
    use fp_state::management::dkg::{DealtKey, LocalCommittee};
    use rand::{rngs::StdRng, SeedableRng};

    fn dealt(seed: u64) -> DealtKey<PsoFpV1> {
        let mut rng = StdRng::seed_from_u64(seed);
        LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fs-marshal", 5)
            .unwrap()
            .dealt_key()
    }

    /// Build the front actor + the (unstarted) applier the way [`FsEngine::new`]
    /// (crate::engine::FsEngine::new) wires them, so unit tests can drive the applier
    /// directly on the test task.
    fn store_with_applier(
        context: deterministic::Context,
        state: FsState<PsoFpV1, deterministic::Context>,
        genesis: Digest,
    ) -> (
        FsStore<PsoFpV1, deterministic::Context>,
        FsMailbox<PsoFpV1>,
        FsApplier<PsoFpV1, deterministic::Context>,
    ) {
        let (applier_mailbox, applier_rx) = ApplierMailbox::channel();
        let (to_front, from_applier) = mpsc::unbounded_channel();
        let applier = FsApplier::new(
            context.child("fs_applier"),
            state,
            CAL,
            applier_rx,
            to_front,
        );
        let (store, handle) = FsStore::new(
            context,
            applier_mailbox,
            from_applier,
            genesis,
            CAL.genesis_secs,
        );
        (store, handle, applier)
    }

    /// Mempool pruning on `Apply`: [`FsStore::prune_committed`] removes exactly the finalized
    /// block's commands — duplicates of a finalized id included — and preserves the FIFO
    /// submit order of the survivors (block building takes from the head). Pins the behavior
    /// across the Phase 3 `retain(contains)` → hashed-id-set swap.
    #[test]
    fn prune_committed_removes_finalized_ids_and_keeps_order() {
        deterministic::Runner::default().start(|context| async move {
            // No state needed: pruning touches only the front actor's mempool.
            let (applier_mailbox, _applier_rx) = ApplierMailbox::channel();
            let (_to_front, from_applier) = mpsc::unbounded_channel();
            let genesis = fs_genesis_block::<PsoFpV1>(&CAL).digest();
            let (mut store, _handle) = FsStore::<PsoFpV1, _>::new(
                context.child("store"),
                applier_mailbox,
                from_applier,
                genesis,
                CAL.genesis_secs,
            );

            // Distinct commands with distinct ids; `ack` is a closure so we can mint the same
            // command bytes (⇒ the same command-id) again for the finalized block.
            let ack = |node_id: u32| FsCommand::<PsoFpV1>::DestructionAck { epoch: 0, node_id };
            for node_id in [0, 1, 2, 3] {
                store.push(ack(node_id));
            }
            // A duplicate of node 0's ack: same bytes ⇒ same id, pruned together with it.
            store.push(ack(0));
            assert_eq!(store.pending.len(), 5);

            // Finalize a block carrying acks 0 and 2 (as if another leader proposed them).
            let block: FsBlk<PsoFpV1> = FsBlock::new::<Sha256>(
                fs_genesis_context(&CAL),
                genesis,
                Height::new(1),
                CAL.genesis_secs,
                vec![ack(0), ack(2)],
            );
            store.prune_committed(&block);

            // Exactly the finalized ids are gone (0 twice, 2 once); survivors keep submit order.
            let expect: Vec<Digest> = [ack(1), ack(3)].iter().map(command_id).collect();
            let left: Vec<Digest> = store.pending.iter().map(|(id, _)| *id).collect();
            assert_eq!(left, expect, "acks 1 and 3 survive, in FIFO submit order");

            // Re-pruning the same block is a no-op (marshal never redelivers, but the prune
            // itself must be idempotent).
            store.prune_committed(&block);
            assert_eq!(store.pending.len(), 2);
        });
    }

    /// A command already in one of this node's blocks is not proposed again until that block's
    /// height is decided or rebuilt.
    #[test]
    fn build_skips_commands_already_proposed() {
        deterministic::Runner::default().start(|context| async move {
            let (applier_mailbox, _applier_rx) = ApplierMailbox::channel();
            let (_to_front, from_applier) = mpsc::unbounded_channel();
            let genesis = fs_genesis_block::<PsoFpV1>(&CAL).digest();
            let (mut store, _handle) = FsStore::<PsoFpV1, _>::new(
                context.child("store"),
                applier_mailbox,
                from_applier,
                genesis,
                CAL.genesis_secs,
            );
            let ack = |node_id: u32| FsCommand::<PsoFpV1>::DestructionAck { epoch: 0, node_id };
            let parent = |h: u64| Some((genesis, h, CAL.genesis_secs));
            let cmds = |store: &mut FsStore<PsoFpV1, _>, p| {
                store.build(p, fs_genesis_context(&CAL)).commands.len()
            };
            store.push(ack(0));
            store.push(ack(1));

            assert_eq!(cmds(&mut store, None), 2, "height 1 takes both");
            store.push(ack(2));
            assert_eq!(cmds(&mut store, parent(4)), 1, "height 5 takes only the new one");
            assert_eq!(cmds(&mut store, parent(5)), 0, "nothing left to propose");
            assert_eq!(cmds(&mut store, parent(4)), 1, "rebuilding height 5 frees its commands");

            // Another leader's block is finalized at height 1: ours lost, its commands return.
            let other: FsBlk<PsoFpV1> = FsBlock::new::<Sha256>(
                fs_genesis_context(&CAL),
                genesis,
                Height::new(1),
                CAL.genesis_secs,
                vec![],
            );
            store.prune_committed(&other);
            assert_eq!(cmds(&mut store, parent(5)), 2, "the height-1 commands, not height 5's");
            assert_eq!(store.pending.len(), 3, "nothing is dropped before it is finalized");
        });
    }

    /// The actor's core (build a block from the mempool, apply it through the unified state)
    /// works end-to-end without the full Simplex engine: a mixed block touches BOTH halves.
    #[test]
    fn store_build_apply_touches_both_halves() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xC0);
            let state = FsState::<PsoFpV1, deterministic::Context>::open(
                context.child("state"),
                DedupConfig::new("fsm"),
            )
            .await
            .unwrap()
            .recover(0)
            .await
            .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>(&CAL).digest();
            let (mut store, _handle, mut applier) =
                store_with_applier(context.child("store"), state, genesis);

            // Queue a mgmt Finalize + a dedup ClaimBatch, propose a block, apply it.
            store.push(FsCommand::Finalize {
                epoch: 0,
                generation: 0,
                opens_day: 0,
                expires_day: 27,
                sharing: d.sharing.clone(),
                att_sharing: d.att_sharing.clone(),
                members: d
                    .shares
                    .iter()
                    .map(|s| {
                        let key = PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64))
                            .public_key();
                        (s.index.get(), format!("n{}:0", s.index.get()), key)
                    })
                    .collect(),
            });
            store.push(FsCommand::ClaimBatch {
                fs_epoch: 0,
                claims: vec![ClaimEntry::new([1; 32], LoaderContext::new([9; 32]))],
            });
            store.push(FsCommand::AgreeQualifiedLogs {
                round: 3,
                qualified: d.members.iter().map(|id| (id.clone(), [7u8; 32])).collect(),
            });

            let block = store.build(None, fs_genesis_context(&CAL));
            assert_eq!(
                block.commands.len(),
                3,
                "block carries all pending commands"
            );
            assert_eq!(block.height, Height::new(1));

            // State lives in the applier (split off the front actor so heavy applies don't
            // stall propose/submit); drive it directly for this unit test.
            let done = applier
                .apply_block(block)
                .await
                .expect("no storage fault on a healthy store");
            assert_eq!(done.applied_height, 1);
            assert_eq!(done.outcomes.len(), 3, "one outcome per applied command");
            // All three command families mutated their half.
            assert!(applier
                .state()
                .is_claimed(0, &[1; 32])
                .await
                .unwrap()
                .is_some());
            assert_eq!(
                applier.state().directory().get(0, 0).unwrap().pk_e,
                *d.sharing.public()
            );
            // The Finalize populated the directory through consensus — the new epoch-status
            // read surface (what the keyring bridge polls) sees day 0 inside window [0,27].
            assert_eq!(
                applier.state().epoch_status(0, 0),
                Some(EpochStatus::Live),
                "finalized epoch 0, day 0 in window [0,27] → Live"
            );
            // The query `FsConsensusAgreement::agree` polls now returns the finalized set.
            assert!(
                applier.state().dkg_qualified(3).is_some(),
                "AgreeQualifiedLogs applied → dkg_qualified"
            );
            assert_ne!(applier.state().committed_root(), [0u8; 32]);
            // (Mempool pruning moved to the live loop's `Apply` handler — covered by the live tests.)
        });
    }

    /// `DestructionAck`s from ≥ quorum DISTINCT node_ids flip `is_destroyed` (the S4
    /// destruction loop), applied through the same finalized-block path as every other
    /// command — and a duplicate ack from one node never double-counts.
    #[test]
    fn destruction_ack_quorum_flips_is_destroyed() {
        deterministic::Runner::default().start(|context| async move {
            let d = dealt(0xDA);
            let state = FsState::<PsoFpV1, deterministic::Context>::open(
                context.child("state"),
                DedupConfig::new("fsm-ack"),
            )
            .await
            .unwrap()
            .recover(0)
            .await
            .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>(&CAL).digest();
            let (mut store, _handle, mut applier) =
                store_with_applier(context.child("store"), state, genesis);

            // Finalize epoch 0 first — `committee_size` (5) is what the quorum derives from.
            store.push(FsCommand::Finalize {
                epoch: 0,
                generation: 0,
                opens_day: 0,
                expires_day: 27,
                sharing: d.sharing.clone(),
                att_sharing: d.att_sharing.clone(),
                members: d
                    .shares
                    .iter()
                    .map(|s| {
                        let key = PrivateKey::random(StdRng::seed_from_u64(s.index.get() as u64))
                            .public_key();
                        (s.index.get(), format!("n{}:0", s.index.get()), key)
                    })
                    .collect(),
            });
            // Three DISTINCT acks + one duplicate: below quorum(5) = 4 (N3f1, f = 1).
            for node_id in [0u32, 1, 2, 2] {
                store.push(FsCommand::DestructionAck { epoch: 0, node_id });
            }
            let block = store.build(None, fs_genesis_context(&CAL));
            let parent = (block.digest(), block.height().get(), block.timestamp_secs);
            applier.apply_block(block).await.expect("apply block 1");
            assert_eq!(
                applier.state().ack_count(0),
                3,
                "duplicate ack must not double-count"
            );
            assert!(
                !applier.state().is_destroyed(0),
                "3 distinct acks < quorum(5) = 4"
            );

            // The 4th distinct ack crosses quorum → provably destroyed. (The mempool still
            // holds block 1's commands — live-loop pruning is out of scope here — and
            // re-applying them is idempotent, exactly as a marshal redelivery would be.)
            store.push(FsCommand::DestructionAck {
                epoch: 0,
                node_id: 3,
            });
            let block2 = store.build(Some(parent), fs_genesis_context(&CAL));
            applier.apply_block(block2).await.expect("apply block 2");
            assert_eq!(applier.state().ack_count(0), 4);
            assert!(
                applier.state().is_destroyed(0),
                "quorum acks ⇒ is_destroyed"
            );
        });
    }

    /// The durability gate on the marshal ack — the unified fold CANNOT ack early. The applier's
    /// `Apply` arm acknowledges marshal only after [`FsApplier::apply_block`] returns `Ok`, and
    /// `apply_block` awaits [`FsState::sync`] (the freezer-checkpoint + mgmt-snapshot commit)
    /// before returning. Marshal never re-delivers an acked block, so this test pins the promise
    /// in observable terms: once the marshal-side waiter resolves, a "crash" and re-open of the
    /// SAME partitions at marshal's resume height (acked cursor + 1) MUST come back with the
    /// block's claims and the same committed root. If the `sync` were skipped, made lazy, or
    /// moved after `ack.acknowledge()`, the direct-drive teardown below would recover an empty
    /// (or unrecoverable) store and fail. (What a restored snapshot must CONTAIN is fp-state's
    /// `restart_serves_the_same_directory`; this pins the consensus-side ack ordering around it.)
    #[test]
    fn marshal_ack_implies_the_block_is_durably_recoverable() {
        deterministic::Runner::default().start(|context| async move {
            let cfg = || DedupConfig::new("fsm-ack-durable");
            let state =
                FsState::<PsoFpV1, deterministic::Context>::open(context.child("boot"), cfg())
                    .await
                    .unwrap()
                    .recover(0)
                    .await
                    .unwrap();
            let genesis = fs_genesis_block::<PsoFpV1>(&CAL).digest();

            // The applier task exactly as `FsEngine` wires + spawns it. The front actor is not
            // needed: the ack gate under test lives in the applier's `ApplierMessage::Apply` arm.
            let (mailbox, applier_rx) = ApplierMailbox::channel();
            let (to_front, mut from_applier) = mpsc::unbounded_channel();
            let handle = FsApplier::new(
                context.child("fs_applier"),
                state,
                CAL,
                applier_rx,
                to_front,
            )
            .start();

            // Deliver finalized block 1 the way marshal does: with an `Exact` ack whose waiter
            // is the marshal-side "processed" gate.
            let block: FsBlk<PsoFpV1> = FsBlock::new::<Sha256>(
                fs_genesis_context(&CAL),
                genesis,
                Height::new(1),
                CAL.genesis_secs,
                vec![FsCommand::ClaimBatch {
                    fs_epoch: 0,
                    claims: vec![ClaimEntry::new([1; 32], LoaderContext::new([9; 32]))],
                }],
            );
            let (ack, waiter) = Exact::handle();
            mailbox.apply(block, ack);
            waiter
                .await
                .expect("the applier must ack a durably applied block (un-acked = halt)");
            let done = from_applier
                .recv()
                .await
                .expect("the completion report accompanies the ack");
            assert_eq!(done.applied_height, 1);

            // Snapshot the root the acked state serves, then tear the applier down — a crash
            // immediately after the ack, the worst allowed moment.
            let (root_tx, root_rx) = oneshot::channel();
            mailbox.committed_root(root_tx);
            let root = root_rx.await.unwrap();
            drop(mailbox); // closes the applier's mailbox → its loop exits
            handle.await.expect("applier task exits cleanly");

            // Re-open the SAME partitions at marshal's resume height (acked cursor 1 + 1).
            // Block 1 will never be re-delivered: only the pre-ack `sync` can bring it back.
            let restarted =
                FsState::<PsoFpV1, deterministic::Context>::open(context.child("restart"), cfg())
                    .await
                    .unwrap()
                    .recover(2)
                    .await
                    .unwrap();
            assert!(
                restarted.is_claimed(0, &[1; 32]).await.unwrap().is_some(),
                "the acked block's claim must survive the restart (the ack promised durability)"
            );
            assert_eq!(
                restarted.committed_root(),
                root,
                "the restart serves the acked committed root"
            );
        });
    }
}
