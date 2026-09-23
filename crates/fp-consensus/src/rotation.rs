//! [`Rotor`] — the per-epoch Simplex lifecycle (unified-plane §5 step 7). One Simplex
//! instance runs exactly one consensus epoch (`FixedEpocher` over `blocks_per_epoch`);
//! the rotor spawns the instance for the epoch the local finalized tip sits in, waits for
//! that epoch's boundary block to finalize, then kills the instance and starts the next
//! epoch's. `Deferred` already re-proposes the boundary block once the parent is
//! last-in-epoch, so the dying instance idles rather than over-producing while the
//! hand-off happens.
//!
//! ## Subchannel muxing
//!
//! Each Simplex instance owns three fresh `(sender, receiver)` pairs per epoch without any
//! new p2p channels: the engine's vote / certificate / resolver channels are wrapped in
//! [`Muxer`](commonware_p2p::utils::mux::Muxer)s (by [`FsEngine::start`](crate::engine::FsEngine::start)),
//! and the rotor registers **subchannel = consensus epoch** on each. Cross-epoch traffic
//! can therefore never reach the wrong instance: a peer still finishing epoch `e` and a
//! peer already in `e+1` each route to their own engine, and traffic for an epoch this
//! node no longer runs is simply unrouted. Aborting an instance drops its `SubReceiver`s,
//! which deregister their subchannels on `Drop`.
//!
//! ## Catch-up (the ledger's "`Start::Floor` sync")
//!
//! A node that rejoins after missing one or more whole epochs hears *nothing* on its own
//! epoch's subchannels — every peer has rotated past it. The vote muxer's **backup
//! channel** is the wake-up: unrouted traffic on a subchannel `s` greater than the epoch
//! we are running is a peer claiming the network reached consensus epoch `s`, which
//! implies the boundary of `s-1` is finalized. The rotor answers with
//! `marshal.hint_finalized(last(s-1), [that peer])`: marshal fetches the finalization
//! certificate (verified against the scheme — a lying peer is blocked by the resolver),
//! repairs the block gap, and delivers every block **in order** to the application. No
//! state is skipped — `Start::Floor`-style floor *jumps* stay out until FR-13 state sync
//! exists, because the dedup state must apply every block. As blocks apply, the local tip
//! crosses the stale epochs' boundaries and the rotor rotates (or skips straight) to the
//! live epoch.
//!
//! ## Durability
//!
//! The rotation condition — the boundary height is finalized per marshal's archives — is
//! durable, so a crash between rotations is safe: a reboot re-derives the same (or a
//! later) epoch from the same tip and never resurrects an instance the network rotated
//! past. That is also why the previous instance's voter journal is dead the moment the
//! *next* rotation happens; the rotor prunes it with one rotation of grace (the partition
//! of epoch `e` is removed when rotating `e+1 → e+2`), so an abort's in-flight writes
//! never race the removal. Partitions abandoned by *prior process runs* (boots into later
//! epochs) are not swept — bounded by one journal per epoch actually served.
//!
//! Each instance's runtime context is a fresh `child("simplex")` carrying the epoch as a
//! metric *attribute* (`with_attribute("epoch", …)` — the runtime's designed home for
//! dynamic dimensions), so metric names stay stable while instances stay distinguishable.

use std::time::{Duration, SystemTime};

use commonware_consensus::marshal::core::Mailbox as MarshalMailbox;
use commonware_consensus::marshal::Identifier;
use commonware_consensus::simplex::elector::RoundRobin;
use commonware_consensus::simplex::{
    Config as SimplexConfig, Engine as SimplexEngine, Floor, ForwardPolicy, SkipBudget, SkipPolicy,
};
use commonware_consensus::types::{Epoch, Epocher as _, FixedEpocher, Height, ViewDelta};
use commonware_consensus::Epochable as _;
use commonware_cryptography::sha256::Digest;
use commonware_macros::select;
use commonware_p2p::utils::mux::MuxHandle;
use commonware_p2p::{Blocker, Channel, Message, Receiver as P2pReceiver, Sender as P2pSender};
use commonware_parallel::Sequential;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{spawn_cell, ContextCell, Handle, Spawner, Supervisor};
use commonware_utils::channel::mpsc;
use commonware_utils::vec::NonEmptyVec;
use rand_core::CryptoRng;

use fp_core::FpSuite;
use fp_state::dedup::StoreContext;

use crate::engine::{FsEngineTuning, FsReporter, FsVariant, Marshaled, NoopReporter, Sch};

use commonware_cryptography::ed25519::PublicKey;

/// How often the rotor re-reads marshal's finalized tip while an instance runs. The tick
/// is the rotation trigger (the durable condition is *marshal's*, not the instance's), so
/// this bounds rotation latency — negligible against epoch lengths of days, and one
/// mailbox round-trip per tick against a plane that paces ≥ ~700ms/block when idle.
const ROTOR_TICK: Duration = Duration::from_secs(1);

/// Minimum spacing between two `hint_finalized` calls for the SAME claimed epoch. A first
/// sighting of a *higher* epoch always hints immediately; repeats within the window are
/// dropped (marshal already retries its resolver fetch, and repeated hints only add
/// targets).
const HINT_COOLDOWN: Duration = Duration::from_secs(10);

/// The vote muxer's backup receiver — unrouted `(subchannel, (peer, bytes))` traffic, the
/// rotor's epoch-ahead catch-up signal.
pub(crate) type BackupRx = mpsc::Receiver<(Channel, Message<PublicKey>)>;

/// Where the next Simplex instance starts, decided from the local finalized tip alone.
/// Pure — the async floor resolution (certificate / parent-digest fetches) happens in
/// [`Rotor::locate`], keyed off this plan.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum StartPlan {
    /// No finalized tip beyond the genesis anchor: epoch 0 from the application genesis.
    Fresh,
    /// The tip IS an epoch's boundary block: the next epoch, with the boundary block as
    /// its epoch-genesis payload (`Deferred`'s "last block of the previous epoch" rule).
    NextEpoch { epoch: Epoch, boundary: Digest },
    /// The tip is mid-epoch: resume that epoch from the tip's finalization certificate.
    MidEpoch { epoch: Epoch, tip: Height },
}

/// Decide the [`StartPlan`] for a local finalized tip (`None` / height 0 = genesis only).
pub(crate) fn plan_start(epocher: &FixedEpocher, tip: Option<(Height, Digest)>) -> StartPlan {
    match tip {
        None => StartPlan::Fresh,
        Some((h, _)) if h == Height::zero() => StartPlan::Fresh,
        Some((h, d)) => {
            let info = epocher
                .containing(h)
                .expect("FixedEpocher covers every height");
            if info.last() == h {
                StartPlan::NextEpoch {
                    epoch: info.epoch().next(),
                    boundary: d,
                }
            } else {
                StartPlan::MidEpoch {
                    epoch: info.epoch(),
                    tip: h,
                }
            }
        }
    }
}

/// The per-epoch Simplex lifecycle actor — see the module doc. Built by
/// [`FsEngine::new`](crate::engine::FsEngine::new) with every epoch-independent ingredient
/// of a Simplex instance; [`Rotor::start`] (called from `FsEngine::start`, after buffer →
/// marshal → application, preserving the alto ordering) takes the three mux handles and
/// runs the rotation loop for the life of the process.
pub(crate) struct Rotor<S, E, BL>
where
    S: FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    BL: Blocker<PublicKey = PublicKey> + Sync,
{
    context: ContextCell<E>,
    scheme: Sch,
    blocker: BL,
    marshaled: Marshaled<S, E>,
    marshal_mailbox: MarshalMailbox<Sch, FsVariant<S>>,
    epocher: FixedEpocher,
    tuning: FsEngineTuning,
    page_cache: CacheRef,
    partition_prefix: String,
    genesis_digest: Digest,
}

impl<S, E, BL> Rotor<S, E, BL>
where
    S: FpSuite,
    E: StoreContext + Spawner + Supervisor + CryptoRng,
    BL: Blocker<PublicKey = PublicKey> + Sync,
{
    /// Pack the epoch-independent ingredients of every Simplex instance this rotor will run.
    #[allow(clippy::too_many_arguments)] // one call site (FsEngine::new); a struct-of-structs would just rename the fields
    pub(crate) fn new(
        context: E,
        scheme: Sch,
        blocker: BL,
        marshaled: Marshaled<S, E>,
        marshal_mailbox: MarshalMailbox<Sch, FsVariant<S>>,
        epocher: FixedEpocher,
        tuning: FsEngineTuning,
        page_cache: CacheRef,
        partition_prefix: String,
        genesis_digest: Digest,
    ) -> Self {
        Self {
            context: ContextCell::new(context),
            scheme,
            blocker,
            marshaled,
            marshal_mailbox,
            epocher,
            tuning,
            page_cache,
            partition_prefix,
            genesis_digest,
        }
    }

    /// Spawn the rotation loop. `vote` carries the vote mux handle plus the muxer's backup
    /// receiver (unrouted-subchannel traffic — the catch-up wake-up); `certificate` and
    /// `resolver` are plain mux handles.
    pub(crate) fn start<VS, VR, CS, CR, RS, RR>(
        mut self,
        vote: (MuxHandle<VS, VR>, BackupRx),
        certificate: MuxHandle<CS, CR>,
        resolver: MuxHandle<RS, RR>,
    ) -> Handle<()>
    where
        VS: P2pSender<PublicKey = PublicKey>,
        VR: P2pReceiver<PublicKey = PublicKey>,
        CS: P2pSender<PublicKey = PublicKey>,
        CR: P2pReceiver<PublicKey = PublicKey>,
        RS: P2pSender<PublicKey = PublicKey>,
        RR: P2pReceiver<PublicKey = PublicKey>,
    {
        spawn_cell!(self.context, self.run(vote, certificate, resolver))
    }

    async fn run<VS, VR, CS, CR, RS, RR>(
        self,
        vote: (MuxHandle<VS, VR>, BackupRx),
        mut certificate: MuxHandle<CS, CR>,
        mut resolver: MuxHandle<RS, RR>,
    ) where
        VS: P2pSender<PublicKey = PublicKey>,
        VR: P2pReceiver<PublicKey = PublicKey>,
        CS: P2pSender<PublicKey = PublicKey>,
        CR: P2pReceiver<PublicKey = PublicKey>,
        RS: P2pSender<PublicKey = PublicKey>,
        RR: P2pReceiver<PublicKey = PublicKey>,
    {
        let (mut vote_mux, mut backup) = vote;
        let mut shutdown = self.context.stopped();
        // Backup-channel state: the muxer end closing must NOT hot-loop the select below.
        let mut backup_closed = false;
        // Last `hint_finalized` issued: `(claimed epoch, when)` — see [`HINT_COOLDOWN`].
        let mut last_hint: Option<(u64, SystemTime)> = None;
        // The killed-one-rotation-ago instance's journal partition, pruned on the NEXT
        // rotation (grace: an abort's in-flight writes never race the removal).
        let mut retired: Option<String> = None;

        loop {
            // (1) Decide the epoch + certified root from the local finalized tip. `None`
            // is transient marshal state (e.g. a floor certificate not yet readable) —
            // wait a tick and re-derive.
            let Some((epoch, floor)) = self.locate().await else {
                select! {
                    _ = &mut shutdown => return,
                    _ = self.context.sleep(ROTOR_TICK) => {},
                }
                continue;
            };
            let sub: Channel = epoch.get();

            // (2) Fresh per-epoch subchannels. `Closed` = the muxers are torn down
            // (process shutdown); an `AlreadyRegistered` would mean the monotone-epoch
            // invariant broke — halt loudly rather than run two instances of one epoch.
            let Ok(vote_pair) = vote_mux.register(sub).await else {
                return;
            };
            let Ok(cert_pair) = certificate.register(sub).await else {
                return;
            };
            let Ok(resolver_pair) = resolver.register(sub).await else {
                return;
            };

            // (3) The epoch's Simplex instance — one engine per epoch (upstream contract:
            // "each running engine should have a unique epoch"), its own journal partition
            // and runtime context.
            let partition = format!("{}-simplex-{sub}", self.partition_prefix);
            let engine = SimplexEngine::new(
                self.context.child("simplex").with_attribute("epoch", sub),
                SimplexConfig {
                    scheme: self.scheme.clone(),
                    elector: RoundRobin::<commonware_cryptography::Sha256>::default(),
                    blocker: self.blocker.clone(),
                    automaton: self.marshaled.clone(),
                    relay: self.marshaled.clone(),
                    reporter: FsReporter::<S>::from((
                        self.marshal_mailbox.clone(),
                        Option::<NoopReporter>::None,
                    )),
                    strategy: Sequential,
                    partition: partition.clone(),
                    mailbox_size: self.tuning.mailbox_size,
                    epoch,
                    floor,
                    replay_buffer: self.tuning.simplex_replay_buffer,
                    write_buffer: self.tuning.simplex_write_buffer,
                    page_cache: self.page_cache.clone(),
                    leader_timeout: self.tuning.leader_timeout,
                    certification_timeout: self.tuning.certification_timeout,
                    timeout_retry: self.tuning.timeout_retry,
                    view_retention: ViewDelta::new(self.tuning.activity_timeout_views),
                    // 2026.9: skips are a wall-clock timeout with a budget, not a view
                    // delta. Derived from the certification timeout, which the config
                    // asserts it must exceed, so a slow deployment cannot panic at startup.
                    skip: SkipPolicy::Enabled {
                        timeout: self.tuning.certification_timeout
                            * self.tuning.skip_timeout_views as u32,
                        budget: SkipBudget::default(),
                    },
                    fetch_timeout: self.tuning.fetch_timeout,
                    // Vote evidence is released once a certificate exists unless retained;
                    // this consensus has no slashing reporter, so the default stands.
                    track_historical_votes: false,
                    forward: ForwardPolicy::Disabled,
                },
            );
            let engine_handle = engine.start(vote_pair, cert_pair, resolver_pair);
            tracing::info!(epoch = sub, "fs consensus epoch instance started");

            // (3b) The instance killed one rotation ago can no longer be replayed into
            // (rotation conditions are durable) — prune its journal.
            if let Some(stale) = retired.take() {
                if let Err(e) = self.context.remove(&stale, None).await {
                    tracing::debug!(partition = stale, err = ?e, "stale simplex journal not removed (may not exist)");
                }
            }

            // (4) Run the epoch: wake on the tick to test the boundary, and on backup
            // traffic to hint marshal about epochs ahead of us. Bias order (`select!` is
            // declaration-order biased): shutdown first — the standard discipline; the
            // tick before backup so a boundary check can never starve behind a flood of
            // stale-subchannel traffic (each backup arm is O(1) with no await; the tick
            // arm's one mailbox round-trip runs at most once per `ROTOR_TICK`). The tick
            // future is held ACROSS iterations and re-armed only after it fires —
            // recreating it per iteration would let steady backup traffic reset the timer
            // forever and starve rotation exactly when catch-up traffic is heaviest.
            let target = self
                .epocher
                .last(epoch)
                .expect("FixedEpocher covers every epoch");
            let mut tick = Box::pin(self.context.sleep(ROTOR_TICK));
            loop {
                select! {
                    _ = &mut shutdown => {
                        engine_handle.abort();
                        return;
                    },
                    _ = &mut tick => {
                        tick = Box::pin(self.context.sleep(ROTOR_TICK));
                        if let Some((h, _)) = self.marshal_mailbox.get_info(Identifier::Latest).await {
                            if h >= target {
                                break;
                            }
                        }
                    },
                    msg = Self::recv_backup(&mut backup, &mut backup_closed) => {
                        let (claimed, (from, _bytes)) = msg;
                        self.maybe_hint(claimed, from, epoch, &mut last_hint);
                    },
                }
            }

            // (5) Rotate: the boundary is finalized (durably, per marshal), so this
            // epoch's instance is done. Aborting cascades through the supervision tree to
            // its voter/batcher/resolver, whose dropped `SubReceiver`s deregister the
            // subchannels.
            engine_handle.abort();
            tracing::info!(
                epoch = sub,
                boundary = target.get(),
                "fs consensus epoch complete; rotating"
            );
            retired = Some(partition);
        }
    }

    /// Receive from the vote muxer's backup channel, degrading to forever-pending once the
    /// channel closes — a closed backup must not busy-spin the rotation select (the tick +
    /// shutdown arms keep the loop live).
    async fn recv_backup(
        backup: &mut mpsc::Receiver<(Channel, Message<PublicKey>)>,
        closed: &mut bool,
    ) -> (Channel, Message<PublicKey>) {
        if !*closed {
            if let Some(msg) = backup.recv().await {
                return msg;
            }
            *closed = true;
        }
        std::future::pending().await
    }

    /// Resolve the [`StartPlan`] to `(epoch, floor)`. `None` = transient (a certificate or
    /// parent digest marshal should hold was not readable this instant) — retry.
    async fn locate(&self) -> Option<(Epoch, Floor<Sch, Digest>)> {
        let tip = self.marshal_mailbox.get_info(Identifier::Latest).await;
        match plan_start(&self.epocher, tip) {
            StartPlan::Fresh => Some((Epoch::zero(), Floor::Genesis(self.genesis_digest))),
            StartPlan::NextEpoch { epoch, boundary } => Some((epoch, Floor::Genesis(boundary))),
            StartPlan::MidEpoch { epoch, tip } => {
                match self.marshal_mailbox.get_finalization(tip).await {
                    // Mid-epoch, the tip's certificate carries the tip's own epoch; a
                    // mismatch would put the floor in the wrong instance — fall through.
                    Some(fin) if fin.epoch() == epoch => Some((epoch, Floor::Finalized(fin))),
                    _ => {
                        // Resume from the epoch's opening root instead: the previous
                        // epoch's boundary block (or the application genesis in epoch 0).
                        // The instance's own journal + resolver re-cover the epoch's
                        // views from there.
                        let first = self
                            .epocher
                            .first(epoch)
                            .expect("FixedEpocher covers every epoch");
                        if first == Height::zero() {
                            return Some((epoch, Floor::Genesis(self.genesis_digest)));
                        }
                        let parent = Height::new(first.get() - 1);
                        let (_, boundary) = self
                            .marshal_mailbox
                            .get_info(Identifier::Height(parent))
                            .await?;
                        Some((epoch, Floor::Genesis(boundary)))
                    }
                }
            }
        }
    }

    /// React to unrouted vote traffic: a peer sending on subchannel `claimed` above our
    /// running epoch is evidence the network finalized the boundary of `claimed - 1` —
    /// point marshal's targeted fetch at that peer (it verifies the certificate; a liar
    /// is blocked by the resolver). Rate-limited per claimed epoch by [`HINT_COOLDOWN`].
    fn maybe_hint(
        &self,
        claimed: Channel,
        from: PublicKey,
        current: Epoch,
        last_hint: &mut Option<(u64, SystemTime)>,
    ) {
        if claimed <= current.get() {
            return;
        }
        let now = self.context.current();
        if let Some((epoch, at)) = *last_hint {
            let cooled = now.duration_since(at).map_or(true, |d| d >= HINT_COOLDOWN);
            if claimed <= epoch && !cooled {
                return;
            }
        }
        // The boundary of the epoch below the claimed one must be finalized for the claim
        // to be honest. `None` = an absurd claimed epoch whose boundary overflows — ignore.
        let Some(boundary) = self.epocher.last(Epoch::new(claimed - 1)) else {
            return;
        };
        tracing::debug!(
            claimed,
            boundary = boundary.get(),
            ?from,
            "epoch-ahead traffic; hinting marshal"
        );
        self.marshal_mailbox
            .hint_finalized(boundary, NonEmptyVec::new(from));
        *last_hint = Some((claimed, now));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU64;

    fn epocher() -> FixedEpocher {
        FixedEpocher::new(NonZeroU64::new(10).unwrap())
    }

    fn d(b: u8) -> Digest {
        Digest([b; 32])
    }

    /// No tip / genesis-only tip → epoch 0 from the application genesis.
    #[test]
    fn plan_fresh() {
        assert_eq!(plan_start(&epocher(), None), StartPlan::Fresh);
        assert_eq!(
            plan_start(&epocher(), Some((Height::zero(), d(1)))),
            StartPlan::Fresh
        );
    }

    /// A mid-epoch tip resumes that epoch from the tip's certificate.
    #[test]
    fn plan_mid_epoch() {
        assert_eq!(
            plan_start(&epocher(), Some((Height::new(3), d(1)))),
            StartPlan::MidEpoch {
                epoch: Epoch::zero(),
                tip: Height::new(3)
            }
        );
        assert_eq!(
            plan_start(&epocher(), Some((Height::new(25), d(1)))),
            StartPlan::MidEpoch {
                epoch: Epoch::new(2),
                tip: Height::new(25)
            }
        );
    }

    /// A boundary tip opens the NEXT epoch with the boundary block as its genesis payload
    /// — `FixedEpocher(10)`: epoch 0 = heights 0–9, so 9, 19, … are boundaries.
    #[test]
    fn plan_boundary_rolls_forward() {
        assert_eq!(
            plan_start(&epocher(), Some((Height::new(9), d(7)))),
            StartPlan::NextEpoch {
                epoch: Epoch::new(1),
                boundary: d(7)
            }
        );
        assert_eq!(
            plan_start(&epocher(), Some((Height::new(29), d(9)))),
            StartPlan::NextEpoch {
                epoch: Epoch::new(3),
                boundary: d(9)
            }
        );
    }
}
