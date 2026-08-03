//! The **Evaluate-channel actor** — ONE p2p identity per host, one actor on it.
//!
//! The actor owns the host's single `EVAL` receiver and serves every role on it: it answers a
//! peer's `"Q"`, routes inbound `"S"` to the round that asked for them, runs a peer's remote
//! `"C"`, and gathers this host's own rounds.
//!
//! **Why one actor is forced, not chosen.** `commonware_p2p::Receiver::recv` takes `&mut self`
//! and `Receiver` is not `Clone`, while `Sender` is — so a channel has exactly one possible
//! reader. One identity ⇒ one receiver ⇒ one loop.
//!
//! **The in-process self-shard.** The host *is* a committee member of the rounds it gathers,
//! and a p2p send addressed to oneself is silently discarded (this host is never in the
//! router's connections map, yet `Sender::send` still reports it accepted). So a round's own
//! shard is produced in-process and injected into the round's inbox — see
//! [`RoundStart::local`] and `gather`'s `local` parameter. Without it a host loses one
//! answerer, which is fatal at `n = 4, t = 3`.
//!
//! **The epoch axis.** A host serves every epoch whose window is open, each with its own key
//! (`k_e`, so a distinct `PK_e` and its own reshare-generation chain) — the views map is
//! `epoch → generation → view`, and `combine`/`"C"`/`"Q"` all carry the epoch on the wire
//! already ([`crate::frame::peek_eval_header`] / [`crate::frame::peek_combine_epoch`]). An
//! unknown or retired epoch is a normal typed miss (`None` from [`begin_round`]) — never a
//! panic — mapped to [`OprfError::UnknownEpoch`] for the in-process path and a `"E"` `Failed`
//! frame for a peer's remote `"C"`.
//!
//! **What the actor owns, with no lock and no `Arc<Mutex>` anywhere:** the `receiver`, the
//! [`FpNode`] share ring, the `epoch → generation → view` map, the `rid → inbox` routing
//! table, and the single `rid` counter. Everything else talks to it by mailbox.
//!
//! **What the actor must never do:** run BLS, or run a `gather`. Each `"Q"` is offloaded to
//! the blocking pool (`.shared(true)`) and each round runs on its own task, so a slow round
//! never blocks the routing of another round's shards — and a `gather` on the actor's task
//! would deadlock instantly, since only the actor can deliver the frames it awaits.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ark_bn254::Fr;
use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, Spawner};
use futures::channel::{mpsc, oneshot};
use futures::{FutureExt, StreamExt};
use fp_core::{csprng, EpochStatus, FpSuite, GroupKey, Point, Share, Sharing};
use fp_node::{evaluate_wire_with, FpNode};

use crate::frame::{
    compress_point, peek_combine_epoch, peek_eval_header, peek_tag_rid, Frame, TAG_COMBINE, TAG_EVALUATE,
    TAG_SHARDS,
};
use crate::gateway::{gather, Membership};
use crate::oprf::{blind_batch, unblind_finalize};
use crate::{OprfBackend, OprfError, Suite, Var};

/// One reshare generation's public view: its `sharing` (`PK_e` + each `Y_{e,i}`) and the
/// committee's authenticated `membership` (share index + endpoint per node PK).
pub(crate) struct GenView {
    pub(crate) sharing: Arc<Sharing<Var>>,
    pub(crate) membership: Arc<Membership>,
}

impl GenView {
    pub(crate) fn new(sharing: Sharing<Var>, members: &[(PublicKey, u32)]) -> Self {
        Self { membership: Arc::new(Membership::new(&sharing, members)), sharing: Arc::new(sharing) }
    }
}

/// The actor's private protocol: the keyring lifecycle AND the round/view bookkeeping, in one
/// enum, because one actor owns both halves of the state. Callers never see it — they use
/// [`EvalMailbox`] / [`CombineHandle`].
enum EvalControl {
    /// The gRPC front door opening a round for `epoch`: the ACTOR allocates the `rid`,
    /// registers the inbox and pins that epoch's newest generation, then replies — one
    /// mailbox hop for all three. Because the rid is allocated *inside* the actor,
    /// "registered before fan-out" is structural rather than a consequence of select bias:
    /// the caller cannot fan out before it learns its rid, and it learns it only from this
    /// reply. `None` on the reply means `epoch` is unknown/retired here.
    BeginRound {
        epoch: u32,
        inbox: mpsc::UnboundedSender<(PublicKey, Bytes)>,
        reply: oneshot::Sender<Option<RoundStart>>,
    },
    /// Apply the consensus directory's WHOLE-MAP status verdicts (Pending→Live at window
    /// open; `Expired` erases the share — S4 forward secrecy). A held epoch MISSING from the
    /// map is treated as `Pending`, never `Expired` — a just-installed rollover share whose
    /// `Finalize` hasn't applied yet must not be erased. Idempotent and re-sent per height
    /// ping.
    ApplyStatuses { verdicts: BTreeMap<u32, EpochStatus> },
    /// Install a freshly-resharded share for `(epoch, generation)` into the ring. One-shot:
    /// unlike a status verdict it is never re-sent, so it must be delivered reliably.
    InstallGeneration { epoch: u32, generation: u32, share: Share },
    /// Roll `epoch`'s PINNED gather generation to `generation` (the reshare crossover, or a
    /// rollover's first install). The actor rebuilds `Membership` from its own stored
    /// committee list, so this carries only the new public `sharing`.
    InstallView { epoch: u32, generation: u32, sharing: Sharing<Var> },
    /// Drop every view of `epoch` (post-expiry) — subsequent rounds for it fail
    /// [`OprfError::UnknownEpoch`]. The gather half of S4: the node ring erases the share
    /// (via `ApplyStatuses`), this stops the serving.
    RetireEpoch { epoch: u32 },
}

/// What one round is pinned to, as decided by the actor.
struct RoundStart {
    /// This round's id in the host's single rid space.
    rid: u64,
    /// The pinned reshare generation — every `"Q"` asks for it and every `"S"` must echo it.
    generation: u32,
    sharing: Arc<Sharing<Var>>,
    membership: Arc<Membership>,
    /// `Some` iff this host is itself a member of the pinned view AND holds the live share
    /// for it — the in-process replacement for the loopback self-dial. `None` on a share-less
    /// (light) host, or before the epoch is `Live`, or during a crossover where the pinned
    /// generation is not in this host's ring: in every one of those cases the host simply is
    /// not one of the round's answerers, exactly as a silent remote node would not be.
    ///
    /// Note this is the SHARE only: `gather` excludes this host from the fan-out based on
    /// [`Self::me`] and the pinned membership, independently of whether a share exists — a
    /// self-addressed frame is silently discarded either way.
    local: Option<Share>,
    /// This host's p2p identity, carried so `gather` can exclude it from the fan-out and
    /// attribute the in-process shard. Owned by the actor; the front door never needs it.
    me: PublicKey,
}

/// Open a round for `epoch`: reap dead entries, allocate the rid, register the inbox, pin
/// that epoch's newest generation, and resolve this host's own share for it. Shared verbatim
/// by the in-process `BeginRound` and the remote `"C"` path so both get the identical
/// bookkeeping — in particular both pin the LATEST generation (the old standalone
/// `handle_combine` hardcoded generation 0 and would have timed out on any host that had
/// resharded).
///
/// `None` when `epoch` has no view here (never installed, or retired) — checked BEFORE any
/// bookkeeping mutation, so an unknown epoch costs no rid and leaves no stray inbox
/// registration.
fn begin_round(
    pending: &mut HashMap<u64, mpsc::UnboundedSender<(PublicKey, Bytes)>>,
    next_rid: &mut u64,
    views: &BTreeMap<u32, BTreeMap<u32, GenView>>,
    node: &FpNode<Suite>,
    me: &PublicKey,
    epoch: u32,
    inbox: mpsc::UnboundedSender<(PublicKey, Bytes)>,
) -> Option<RoundStart> {
    let gens = views.get(&epoch)?;
    pending.retain(|_, tx| !tx.is_closed()); // reap finished rounds
    let rid = *next_rid;
    // A 2^64 wrap is unreachable — and only live rounds are ever in the map, so a wrapped
    // id could not collide with one anyway.
    *next_rid += 1;
    pending.insert(rid, inbox);
    // Pin the LATEST generation of this epoch (an epoch present in `views` always has ≥ 1
    // generation — `InstallView` inserts before pruning, `RetireEpoch` removes the whole key).
    let (&generation, view) = gens.iter().next_back().expect("epoch present ⇒ non-empty generation map");
    let local =
        view.membership.contains(me).then(|| node.live_share_cloned(epoch, generation).ok()).flatten();
    Some(RoundStart {
        rid,
        generation,
        sharing: view.sharing.clone(),
        membership: view.membership.clone(),
        local,
        me: me.clone(),
    })
}

/// Apply a whole-map verdict to the node's keyring. The closure's default for a held epoch
/// MISSING from `verdicts` is `Pending` — NEVER `Expired`: the verdict map only covers
/// finalized epochs, so a just-installed rollover share whose `Finalize` hasn't applied yet
/// would otherwise be erased before it could go Live. Returns the `(epoch, node_id)` pairs
/// erased (the `DestructionAck` feed).
fn apply_verdicts(node: &mut FpNode<Suite>, verdicts: &BTreeMap<u32, EpochStatus>) -> Vec<(u32, u32)> {
    node.apply_status(|e| verdicts.get(&e).copied().unwrap_or(EpochStatus::Pending))
}

/// The one loop. Owns the host's `EVAL` receiver, share ring, epoch/generation views and
/// round table; routes every frame on the channel by tag.
///
/// Each `(epoch, node_id)` whose share a verdict ERASED is forwarded on `erased_tx` — the
/// feed the `DestructionAck` submitter drains (S4 §5.4). A caller that doesn't ack (tests,
/// a light host) may simply drop the receiver; the forward is fire-and-forget.
#[allow(clippy::too_many_arguments)]
async fn eval_serve<S, R, E>(
    context: E,
    sender: S,
    mut receiver: R,
    me: PublicKey,
    mut node: FpNode<Suite>,
    control: mpsc::UnboundedReceiver<EvalControl>,
    mut views: BTreeMap<u32, BTreeMap<u32, GenView>>,
    members: Vec<(PublicKey, u32)>,
    need: usize,
    timeout: Duration,
    active_generations: usize,
    erased_tx: mpsc::UnboundedSender<(u32, u32)>,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    // Fuse the STREAM, not the per-iteration future: once `control` closes, a fused stream
    // reports `is_terminated()`, so `select_biased!` skips the branch entirely. Fusing only
    // the future would make a closed channel a permanently-ready branch — with control first,
    // an infinite busy loop that starves the p2p branch.
    let mut control = control.fuse();
    // `rid → that round's inbox`, for MY in-flight rounds. Owned solely here — no lock, no
    // `Arc`. Cleanup is drop-based: a round that finishes or is cancelled drops its receiver,
    // closing the sender held here, reaped on the next `begin_round` sweep or a failed
    // forward. A `"Q"` rid NEVER touches this map (routing is tag-first), so a peer's rid
    // space cannot collide with ours.
    let mut pending: HashMap<u64, mpsc::UnboundedSender<(PublicKey, Bytes)>> = HashMap::new();
    let mut next_rid: u64 = 1;
    loop {
        // Control FIRST so a just-installed generation or status is visible to the next
        // round. It cannot starve the p2p branch: every control arm is O(1) with no await,
        // and a closed control stream is skipped rather than polled. The p2p branch loses
        // nothing by being second — `select_biased!` returns on the first ready branch
        // without polling later ones, and an unpolled `recv()` future consumes nothing.
        futures::select_biased! {
            msg = control.next() => match msg {
                Some(EvalControl::BeginRound { epoch, inbox, reply }) => {
                    let start = begin_round(&mut pending, &mut next_rid, &views, &node, &me, epoch, inbox);
                    // The caller may have gone away; the round is reaped on the next sweep.
                    let _ = reply.send(start);
                }
                Some(EvalControl::ApplyStatuses { verdicts }) => {
                    for (epoch, node_id) in apply_verdicts(&mut node, &verdicts) {
                        // Fire-and-forget: a dropped receiver (no ack consumer) is fine.
                        let _ = erased_tx.unbounded_send((epoch, node_id));
                    }
                }
                Some(EvalControl::InstallGeneration { epoch, generation, share }) => {
                    // A reshare's new share for a Live epoch keeps its status (`or_insert`
                    // semantics — the passed Pending is ignored); a rollover's brand-new
                    // epoch is genuinely installed Pending and promoted Live by the next
                    // verdict at its `opens_day`.
                    node.install_epoch(epoch, generation, share, EpochStatus::Pending);
                }
                Some(EvalControl::InstallView { epoch, generation, sharing }) => {
                    let gens = views.entry(epoch).or_default();
                    gens.insert(generation, GenView::new(sharing, &members));
                    // Generation pruning is PER EPOCH — concurrent epochs each keep their
                    // own `active_generations` window.
                    if let Some(&newest) = gens.keys().next_back() {
                        let floor = newest.saturating_sub(active_generations as u32 - 1);
                        gens.retain(|&g, _| g >= floor);
                    }
                }
                Some(EvalControl::RetireEpoch { epoch }) => {
                    views.remove(&epoch);
                }
                // NOT `break`. A closed control channel means every mailbox handle was
                // dropped — it does NOT mean this host has stopped serving `Evaluate`.
                // Breaking here would silently kill the node half with the p2p receiver
                // still open, taking one answerer off the committee with no error anywhere.
                None => {}
            },
            msg = receiver.recv().fuse() => {
                let Ok((from, buf)) = msg else { break }; // p2p channel closed
                let bytes = Bytes::copy_from_slice(buf.as_ref());
                match peek_tag_rid(bytes.as_ref()) {
                    // A peer asking US to evaluate. Routed WITHOUT decoding the point
                    // vector: the fixed-width header gives `(epoch, generation)`, the share
                    // is resolved here on the loop, and the still-encoded frame goes to the
                    // blocking pool. The actor itself never runs BLS.
                    Some((TAG_EVALUATE, rid)) => {
                        let Some((epoch, generation)) = peek_eval_header(bytes.as_ref()) else { continue };
                        let share = match node.live_share_cloned(epoch, generation) {
                            Ok(share) => share,
                            Err(err) => {
                                // A share-less (light) host, a not-yet-`Live` epoch and an
                                // un-held generation all land here and reply NOTHING — not an
                                // error frame, not a malformed shard — so such a peer can
                                // never be counted toward another host's threshold.
                                tracing::debug!(rid, epoch, generation, ?err, "node Evaluate: no live share, not replying");
                                continue;
                            }
                        };
                        let mut reply_to = sender.clone();
                        // `.shared(true)`: decode (the S2 subgroup check) + the shard
                        // scalar-mults are CPU-bound and belong on the blocking pool. Detached
                        // — many `"Q"` can be in flight, and none of them holds up routing.
                        drop(context.child("eval").shared(true).spawn(move |_| async move {
                            let Ok(Frame::Evaluate { points, .. }) = Frame::decode(bytes.as_ref()) else { return };
                            // Timing THIS isolates node-crypto cost from the gatherer-side
                            // wait: `eval_ms ≈ wait_ms` ⇒ node crypto bound; `eval_ms ≪
                            // wait_ms` ⇒ computed fast but arriving late (scheduling/network).
                            let eval_t0 = Instant::now();
                            let evaluated = evaluate_wire_with::<Suite, _>(&share, &points);
                            let eval_ms = eval_t0.elapsed().as_millis() as u64;
                            match evaluated {
                                Ok(shards) => {
                                    tracing::debug!(rid, epoch, generation, points = points.len(), eval_ms, "node Evaluate: computed shard batch");
                                    let resp = Frame::Shards {
                                        rid,
                                        node_id: shards.node_id,
                                        generation,
                                        shards: shards.shards.iter().map(compress_point).collect(),
                                    }
                                    .encode();
                                    reply_to.send(Recipients::One(from), resp, false);
                                }
                                Err(err) => {
                                    tracing::debug!(rid, epoch, generation, points = points.len(), eval_ms, ?err, "node Evaluate: rejected (bad point)");
                                }
                            }
                        }));
                    }
                    // A peer's shard for one of OUR rounds: forward the whole frame by rid,
                    // without decoding its points. `gather` re-parses and per-shard verifies.
                    Some((TAG_SHARDS, rid)) => {
                        if let Some(tx) = pending.get(&rid) {
                            if tx.unbounded_send((from, bytes.clone())).is_err() {
                                pending.remove(&rid); // round finished/cancelled → reap
                            }
                        }
                    }
                    // A peer asking US to run a whole round for it. Same bookkeeping as
                    // `BeginRound`, then an independent task — so a slow round never blocks
                    // this loop, which is the only thing that can deliver the shards it
                    // awaits.
                    //
                    // Test-support: only the remote [`GatewayClient`](crate::GatewayClient)
                    // sends `"C"` — production front doors gather in-process via
                    // [`DirectGateway`]. Coverage is kept by fp-grpc's `p2p_wiring` test.
                    Some((TAG_COMBINE, client_req_id)) => {
                        // Peek the epoch only (fixed offset, no allocation): decoding the point
                        // vector subgroup-checks every point serially and its length is chosen
                        // by the peer, so it happens on the round's task, never on this loop.
                        let Some(epoch) = peek_combine_epoch(bytes.as_ref()) else {
                            continue;
                        };
                        // Unbounded on purpose: a bounded inbox would let one flooding node
                        // fill it and evict honest shards, so the round could not reach
                        // `need` → a liveness DoS. Growth is bounded by the round `timeout`
                        // and by per-peer p2p quotas; junk is dropped by per-shard verify.
                        let (tx, rx) = mpsc::unbounded();
                        match begin_round(&mut pending, &mut next_rid, &views, &node, &me, epoch, tx.clone()) {
                            Some(start) => {
                                let sender_c = sender.clone();
                                drop(context.child("combine").spawn(move |ctx| {
                                    combine_round(sender_c, rx, tx, ctx, start, need, timeout, epoch, bytes, from, client_req_id)
                                }));
                            }
                            // Unknown/retired epoch: no view to gather against — fail fast
                            // rather than spawn a round that could never resolve.
                            None => {
                                let mut reply_to = sender.clone();
                                reply_to.send(Recipients::One(from), Frame::Failed { rid: client_req_id }.encode(), false);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// One remote-`"C"` round, on its own task: gather (fanning out `"Q"`, contributing this
/// host's own shard in-process) and reply `"R"`/`"E"` to the client. It owns the round's
/// receiver; when this future ends — return, error, *or cancellation* — the receiver drops,
/// closing the actor's matching sender, and the actor reaps the round. No explicit
/// deregistration, so cleanup cannot be skipped on any exit path.
#[allow(clippy::too_many_arguments)]
async fn combine_round<S, E>(
    mut sender: S,
    mut inbox: mpsc::UnboundedReceiver<(PublicKey, Bytes)>,
    inbox_tx: mpsc::UnboundedSender<(PublicKey, Bytes)>,
    clock: E,
    start: RoundStart,
    need: usize,
    timeout: Duration,
    epoch: u32,
    raw: Bytes,
    client: PublicKey,
    client_req_id: u64,
) where
    S: Sender<PublicKey = PublicKey>,
    E: Clock + Spawner,
{
    let RoundStart { rid, generation, sharing, membership, local, me } = start;
    // Decode HERE, not on the actor loop. `Frame::Combine.points` is a `Vec<Point<Suite>>`,
    // so the codec decompresses and S2-subgroup-checks every point serially — and a peer
    // chooses that vector's length (bounded only by `MAX_POINTS` / the p2p frame cap). Doing
    // it on the routing loop would stall delivery of every in-flight round's `"S"` frames and
    // every peer's `"Q"` for the duration, which is the one thing this actor must never do.
    // A malformed batch just drops the round: the client's own deadline covers it, and the
    // inbox drop below deregisters us.
    let Ok(Frame::Combine { points: blinded, .. }) = Frame::decode(raw.as_ref()) else {
        tracing::debug!(rid, client_rid = client_req_id, "combine round dropped: undecodable point batch");
        return;
    };
    let gathered = gather(
        &mut sender, &mut inbox, &inbox_tx, &me, local, &membership, &sharing, need, &clock, timeout, rid, epoch,
        generation, &blinded,
    )
    .await;
    let reply = match gathered {
        Ok(sigmas) => Frame::Combined { rid: client_req_id, sigmas }.encode(),
        // Signal failure promptly so the client doesn't wait out its own deadline — but leave
        // a server-side breadcrumb first (the `Failed` frame carries no reason).
        Err(e) => {
            tracing::debug!(rid, client_rid = client_req_id, err = %e, "combine round failed");
            Frame::Failed { rid: client_req_id }.encode()
        }
    };
    sender.send(Recipients::One(client), reply, false);
}

/// Start this host's ONE Evaluate actor and return its two handles: the [`EvalMailbox`]
/// (keyring + reshare lifecycle) and the [`CombineHandle`] (the front door's gather seam).
///
/// * `me` — this host's single p2p identity, used for self-exclusion from the fan-out and to
///   authenticate its own in-process shard.
/// * `node` — the share ring. `FpNode::new()` (empty) on a share-less light host, which then
///   answers no `"Q"` at all but still gathers normally.
/// * `epoch` / `sharing` / `members` — the SEED epoch's generation-0 public view (further
///   epochs arrive via [`EvalMailbox::install_view`]) and the committee (`node PK`, share
///   index), stable across generations AND epochs — the same committee reshares its key
///   weekly, it does not change membership — so `members` is retained once and reused for
///   every later [`EvalMailbox::install_view`], which need only carry the new `sharing`.
/// * `need` — `t` verified shards; `timeout` bounds each round; `active_generations` is the
///   pinned-view retention window, kept **per epoch** (equal to the node ring's and the
///   directory's).
/// * `erased_tx` — forwards each `(epoch, node_id)` a verdict ERASES (S4); the caller wires a
///   `DestructionAck` submitter to its receiver, or drops the receiver to ignore it.
///
/// The actor is detached and runs until the p2p channel closes; it deliberately does NOT stop
/// when the mailbox handles are dropped.
#[allow(clippy::too_many_arguments)]
pub fn eval_spawn<S, R, E>(
    context: E,
    sender: S,
    receiver: R,
    me: PublicKey,
    node: FpNode<Suite>,
    epoch: u32,
    sharing: Sharing<Var>,
    members: Vec<(PublicKey, u32)>,
    need: usize,
    timeout: Duration,
    active_generations: usize,
    erased_tx: mpsc::UnboundedSender<(u32, u32)>,
) -> (EvalMailbox, CombineHandle<S, E>)
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    let views = BTreeMap::from([(epoch, BTreeMap::from([(0u32, GenView::new(sharing, &members))]))]);
    // Control mailbox — UNBOUNDED by contract, for all five `EvalControl` kinds:
    // - `BeginRound`: one per front-door round, and the caller awaits the oneshot reply, so
    //   the number of in-flight rounds — not the mailbox — is the effective bound.
    // - `ApplyStatuses`: idempotent, re-sent on every height ping; a drop would self-heal.
    // - `InstallGeneration`: ONE-SHOT, never re-sent — the reason the mailbox must stay
    //   unbounded: an install refused for capacity would silently leave the host without
    //   that generation (see [`EvalMailbox::install_generation`]).
    // - `InstallView` / `RetireEpoch`: rare lifecycle rolls, fire-and-forget.
    // Every arm is O(1) on the actor loop, so depth stays ~#concurrent-rounds plus a few
    // lifecycle messages; there is no overflow policy because refusal is the failure mode
    // being excluded.
    let (to_actor, control_rx) = mpsc::unbounded();
    // The actor runs on a COOPERATIVE worker (not `.shared(true)`): it must stay responsive
    // to route frames, and every CPU-bound step it triggers is offloaded individually.
    // Detached — `Handle` has no `Drop`, so the task lives until the channel closes. `drop`
    // (not `let _`) to state intent.
    let actor_sender = sender.clone();
    drop(context.child("eval_actor").spawn(move |ctx| {
        eval_serve(
            ctx, actor_sender, receiver, me, node, control_rx, views, members, need, timeout,
            active_generations.max(1), erased_tx,
        )
    }));
    let mailbox = EvalMailbox { tx: to_actor.clone() };
    let handle = CombineHandle { sender, clock: context, need, timeout, to_actor };
    (mailbox, handle)
}

/// The lifecycle control surface of a running Evaluate actor: keyring status verdicts,
/// reshared-share installs, and generation/epoch rolls. Cloneable; the actor owns the state,
/// so there is no lock anywhere — every method is a mailbox message. A host has one identity,
/// so it has exactly one control surface: the keyring bridge and the keyring driver both
/// drive this.
#[derive(Clone)]
pub struct EvalMailbox {
    tx: mpsc::UnboundedSender<EvalControl>,
}

impl EvalMailbox {
    /// Apply the consensus directory's whole-map status verdicts. Fire-and-forget: verdict
    /// maps are idempotent (latest wins) and re-sent on every height ping, so a send to a
    /// dead actor is simply dropped.
    pub fn apply_statuses(&self, verdicts: BTreeMap<u32, EpochStatus>) {
        let _ = self.tx.unbounded_send(EvalControl::ApplyStatuses { verdicts });
    }

    /// Install a freshly-resharded share for `(epoch, generation)`. **Reliable**: unlike a
    /// status verdict this is one-shot, and a drop would silently leave the host without that
    /// generation. The mailbox is unbounded precisely so this cannot be refused for capacity
    /// (the channel contract at the construction site in [`eval_spawn`]) — `Err` means only
    /// that the actor is gone (the reshare round must then fail loudly).
    /// `async` is kept so the caller's await point is preserved if the mailbox is ever bounded.
    pub async fn install_generation(&self, epoch: u32, generation: u32, share: Share) -> Result<(), ()> {
        self.tx.unbounded_send(EvalControl::InstallGeneration { epoch, generation, share }).map_err(|_| ())
    }

    /// Roll `epoch`'s pinned gather generation to `generation` (the reshare crossover, once
    /// ≥ `t` hosts hold the new share — or a rollover's first publish for a brand-new epoch).
    /// The actor keeps the last `active_generations` views per epoch, so a round already
    /// pinned to a prior generation still resolves. Fire-and-forget: if the actor is gone the
    /// host is dead anyway and every round fails loudly.
    pub fn install_view(&self, epoch: u32, generation: u32, sharing: Sharing<Var>) {
        let _ = self.tx.unbounded_send(EvalControl::InstallView { epoch, generation, sharing });
    }

    /// Drop every view of `epoch` (the lifecycle bridge, once the directory reports it
    /// Expired) — subsequent combine rounds for it fail [`OprfError::UnknownEpoch`], the
    /// gather half of S4 (the node ring erases the share via [`Self::apply_statuses`]; this
    /// stops the serving). Fire-and-forget, same as [`Self::install_view`].
    pub fn retire_epoch(&self, epoch: u32) {
        let _ = self.tx.unbounded_send(EvalControl::RetireEpoch { epoch });
    }
}

/// The front door's gather seam onto a running Evaluate actor. `&self` + a cloneable
/// `Sender` means many concurrent rounds share ONE handle with no lock; each round runs on
/// the CALLER's task, so it never occupies the actor — which is what keeps the actor free to
/// route the very `"S"` frames that round is waiting on.
pub struct CombineHandle<S, E> {
    sender: S,
    clock: E,
    need: usize,
    timeout: Duration,
    to_actor: mpsc::UnboundedSender<EvalControl>,
}

impl<S, E> CombineHandle<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    /// Fan `blinded` out to the committee for `epoch`, gather `need` verified shards of the
    /// pinned generation — including this host's OWN shard, computed in-process — and
    /// Lagrange-combine to `[k_e]B_j`; returns the combined points **plus the pinned view's
    /// `PK_e`** (`sharing.public()`), so the caller can verify σ per epoch without pinning
    /// any epoch state of its own (D3). An unknown/retired epoch fails
    /// [`OprfError::UnknownEpoch`].
    ///
    /// One mailbox hop returns the rid, the pinned view AND this host's share for it, so the
    /// round is registered before it can possibly fan out.
    pub async fn combine(
        &self,
        epoch: u32,
        blinded: &[Point<Suite>],
    ) -> Result<(Vec<Point<Suite>>, GroupKey<Suite>), OprfError> {
        // Round inbox — unbounded on purpose, same liveness-DoS rationale as the remote-`"C"`
        // twin in `eval_serve`'s `TAG_COMBINE` arm: a bounded inbox would let one flooding
        // node evict honest shards below `need`. Growth is bounded by the round `timeout` and
        // per-peer p2p quotas; junk is dropped by `gather`'s per-shard verify.
        let (tx, mut inbox) = mpsc::unbounded();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.to_actor
            .unbounded_send(EvalControl::BeginRound { epoch, inbox: tx.clone(), reply: reply_tx })
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?;
        let RoundStart { rid, generation, sharing, membership, local, me } = reply_rx
            .await
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?
            .ok_or(OprfError::UnknownEpoch(epoch))?;
        let pk_e = *sharing.public();
        let mut sender = self.sender.clone();
        let combined = gather(
            &mut sender, &mut inbox, &tx, &me, local, &membership, &sharing, self.need, &self.clock, self.timeout, rid,
            epoch, generation, blinded,
        )
        .await?;
        Ok((combined, pk_e))
    }
}

/// The gRPC front door's **in-process** OPRF backend: blind → gather+combine → **verify σ vs
/// `PK_e`** → unblind → finalize, over this host's own [`CombineHandle`]. Implements
/// [`OprfBackend`], so the gRPC service is identical to the remote-`"C"` [`GatewayClient`]
/// path.
///
/// Epoch-agnostic (D3): it holds no `epoch`/`PK_e` pin — each round's `PK_e` is the one
/// `combine` returns from the pinned view, so this one backend serves every epoch the host
/// holds. An epoch the host doesn't hold fails [`OprfError::UnknownEpoch`] inside `combine`.
pub struct DirectGateway<S, E> {
    gateway: CombineHandle<S, E>,
}

impl<S, E> DirectGateway<S, E> {
    /// Build the backend over a `gateway` handle that gathers the committee's shards.
    pub fn new(gateway: CombineHandle<S, E>) -> Self {
        Self { gateway }
    }
}

impl<S, E> OprfBackend for DirectGateway<S, E>
where
    // `S: Sender` already implies `Clone + Send + Sync + 'static` (LimitedSender), so many
    // concurrent rounds share `&self` with no lock anywhere.
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn fingerprint_batch(&self, epoch: u32, preimages: Vec<Vec<u8>>) -> Result<Vec<Fr>, OprfError> {
        let batch_start = Instant::now();
        let (blinded, rhos) = blind_batch(&preimages);
        let blind_ms = batch_start.elapsed().as_millis() as u64;
        // The gather round (fan-out + collect `t` verified shards + Lagrange) — its own detailed
        // breakdown is logged inside `gather`; here we bound the whole combine step. The
        // pinned view's `PK_e` rides back with the combined points (per-epoch keys, D3); an
        // unheld epoch fails UnknownEpoch here.
        let combine_t0 = Instant::now();
        let (combined, pk_e) = self.gateway.combine(epoch, &blinded).await?;
        let combine_ms = combine_t0.elapsed().as_millis() as u64;
        // Trust anchor: every σ_j MUST verify e(σ_j,g₂)==e(B_j,PK_e) — batched into one
        // pairing. Preserved even though the aggregator is now co-resident with a share
        // holder: it is precisely what makes the aggregator untrusted, and one of the shards
        // it combined is its own. Offloaded to the runtime's blocking pool via `.shared(true)`
        // (a CPU-bound MSM must not starve the Simplex timers / gRPC handler on a cooperative
        // worker); the verify LOGIC is unchanged. A spawn failure is treated as verify-fail
        // (reject) — the safe default.
        let verify_t0 = Instant::now();
        let (verified, combined) = self
            .gateway
            .clock
            .child("combine_verify")
            .shared(true)
            .spawn(move |_| async move {
                let ok = Suite::verify_combined_batch(&pk_e, &blinded, &combined, &mut csprng());
                (ok, combined)
            })
            .await
            .unwrap_or((false, Vec::new()));
        let verify_ms = verify_t0.elapsed().as_millis() as u64;
        if !verified {
            return Err(OprfError::VerificationFailed);
        }
        let out = unblind_finalize(&combined, &rhos);
        // The client-side OPRF cost split for one epoch's fan-out: blind + gather(=combine) +
        // the final combined-σ MSM verify. `combine_ms` here should ≈ the `gather` round's
        // `total_ms`; the gap is p2p/scheduling around the gather.
        tracing::info!(
            epoch, points = preimages.len(), blind_ms, combine_ms, verify_ms,
            total_ms = batch_start.elapsed().as_millis() as u64,
            "DirectGateway fingerprint_batch complete"
        );
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fp_state::management::dkg::LocalCommittee;
    use rand::{rngs::StdRng, SeedableRng};

    /// D4: a held epoch MISSING from the verdict map stays Pending — it is neither promoted
    /// nor (crucially) erased. Only an explicit `Expired` verdict erases, and the erasure
    /// reports the pre-captured `(epoch, node_id)`.
    #[test]
    fn missing_verdict_is_pending_never_expired() {
        let mut rng = StdRng::seed_from_u64(0xD4);
        let dealt = LocalCommittee::<Suite>::generate(&mut rng, b"verdicts", 4).unwrap().dealt_key();
        let my_id = dealt.shares[0].index.get();

        let mut node = FpNode::<Suite>::new();
        node.install_epoch(1, 0, dealt.shares[0].clone(), EpochStatus::Pending);
        node.install_epoch(2, 0, dealt.shares[0].clone(), EpochStatus::Pending);

        // Epoch 1 goes Live; epoch 2 is ABSENT from the map (e.g. its Finalize hasn't
        // applied yet) → it must stay held (Pending), not be erased.
        let verdicts = BTreeMap::from([(1u32, EpochStatus::Live)]);
        assert!(apply_verdicts(&mut node, &verdicts).is_empty(), "nothing may be erased");
        assert!(node.is_live(1));
        assert!(!node.is_live(2), "missing verdict → Pending");
        assert!(node.node_id(2).is_ok(), "epoch 2 still held");

        // Only an explicit Expired erases — and reports the node_id captured pre-erasure.
        let verdicts = BTreeMap::from([(1u32, EpochStatus::Expired), (2u32, EpochStatus::Live)]);
        assert_eq!(apply_verdicts(&mut node, &verdicts), vec![(1, my_id)]);
        assert!(node.node_id(1).is_err(), "epoch 1 erased");
        assert!(node.is_live(2), "epoch 2 promoted Live");
    }
}
