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
//! **What the actor owns, with no lock and no `Arc<Mutex>` anywhere:** the `receiver`, the
//! [`FpNode`] share ring, the `generation → view` map, the `rid → inbox` routing table, and
//! the single `rid` counter. Everything else talks to it by mailbox.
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
use rand::rngs::OsRng;

use fp_core::{EpochStatus, FpSuite, GroupKey, Point, Share, Sharing};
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
    /// The gRPC front door opening a round: the ACTOR allocates the `rid`, registers the
    /// inbox and pins the generation, then replies — one mailbox hop for all three. Because
    /// the rid is allocated *inside* the actor, "registered before fan-out" is structural
    /// rather than a consequence of select bias: the caller cannot fan out before it learns
    /// its rid, and it learns it only from this reply.
    BeginRound {
        epoch: u32,
        inbox: mpsc::UnboundedSender<(PublicKey, Bytes)>,
        reply: oneshot::Sender<RoundStart>,
    },
    /// Apply an epoch's consensus-directory status (Pending→Live at window open; `Expired`
    /// erases the share — S4 forward secrecy). Idempotent and re-sent per height ping.
    ApplyStatus { epoch: u32, status: EpochStatus },
    /// Install a freshly-resharded share for `(epoch, generation)` into the ring. One-shot:
    /// unlike a status verdict it is never re-sent, so it must be delivered reliably.
    InstallGeneration { epoch: u32, generation: u32, share: Share },
    /// Roll the PINNED gather generation to `generation` (the reshare crossover). The actor
    /// rebuilds `Membership` from its own stored committee list, so this carries only the
    /// new public `sharing`.
    InstallView { generation: u32, sharing: Sharing<Var> },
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

/// Open a round: reap dead entries, allocate the rid, register the inbox, pin the newest
/// generation, and resolve this host's own share for it. Shared verbatim by the in-process
/// `BeginRound` and the remote `"C"` path so both get the identical bookkeeping — in
/// particular both pin the LATEST generation (the old standalone `handle_combine` hardcoded
/// generation 0 and would have timed out on any host that had resharded).
fn begin_round(
    pending: &mut HashMap<u64, mpsc::UnboundedSender<(PublicKey, Bytes)>>,
    next_rid: &mut u64,
    views: &BTreeMap<u32, GenView>,
    node: &FpNode<Suite>,
    me: &PublicKey,
    epoch: u32,
    inbox: mpsc::UnboundedSender<(PublicKey, Bytes)>,
) -> RoundStart {
    pending.retain(|_, tx| !tx.is_closed()); // reap finished rounds
    let rid = *next_rid;
    // A 2^64 wrap is unreachable — and only live rounds are ever in the map, so a wrapped
    // id could not collide with one anyway.
    *next_rid += 1;
    pending.insert(rid, inbox);
    // Pin the LATEST generation (gen 0 is always seeded and pruning keeps the newest, so the
    // map is never empty).
    let (&generation, view) = views.iter().next_back().expect("generation 0 always seeded");
    let local =
        view.membership.contains(me).then(|| node.live_share_cloned(epoch, generation).ok()).flatten();
    RoundStart {
        rid,
        generation,
        sharing: view.sharing.clone(),
        membership: view.membership.clone(),
        local,
        me: me.clone(),
    }
}

/// The one loop. Owns the host's `EVAL` receiver, share ring, generation views and round
/// table; routes every frame on the channel by tag.
#[allow(clippy::too_many_arguments)]
async fn eval_serve<S, R, E>(
    context: E,
    sender: S,
    mut receiver: R,
    me: PublicKey,
    mut node: FpNode<Suite>,
    control: mpsc::UnboundedReceiver<EvalControl>,
    mut views: BTreeMap<u32, GenView>,
    members: Vec<(PublicKey, u32)>,
    need: usize,
    timeout: Duration,
    active_generations: usize,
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
                Some(EvalControl::ApplyStatus { epoch, status }) => {
                    node.apply_status(|e| if e == epoch { status } else { EpochStatus::Pending });
                }
                Some(EvalControl::InstallGeneration { epoch, generation, share }) => {
                    // A reshare's new share; the epoch is already Live, so the insert
                    // preserves its status (the passed Pending is ignored).
                    node.install_epoch(epoch, generation, share, EpochStatus::Pending);
                }
                Some(EvalControl::InstallView { generation, sharing }) => {
                    views.insert(generation, GenView::new(sharing, &members));
                    if let Some(&newest) = views.keys().next_back() {
                        let floor = newest.saturating_sub(active_generations as u32 - 1);
                        views.retain(|&g, _| g >= floor);
                    }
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
                        let start = begin_round(&mut pending, &mut next_rid, &views, &node, &me, epoch, tx.clone());
                        let sender_c = sender.clone();
                        drop(context.child("combine").spawn(move |ctx| {
                            combine_round(sender_c, rx, tx, ctx, start, need, timeout, epoch, bytes, from, client_req_id)
                        }));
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
/// * `sharing` / `members` — generation 0's public view and the committee (`node PK`, share
///   index), stable across generations; `members` is retained so [`EvalMailbox::install_view`]
///   need only carry the new `sharing`.
/// * `need` — `t` verified shards; `timeout` bounds each round; `active_generations` is the
///   pinned-view retention window (keep it equal to the node ring's and the directory's).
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
    sharing: Sharing<Var>,
    members: Vec<(PublicKey, u32)>,
    need: usize,
    timeout: Duration,
    active_generations: usize,
) -> (EvalMailbox, CombineHandle<S, E>)
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    let views = BTreeMap::from([(0u32, GenView::new(sharing, &members))]);
    let (to_actor, control_rx) = mpsc::unbounded();
    // The actor runs on a COOPERATIVE worker (not `.shared(true)`): it must stay responsive
    // to route frames, and every CPU-bound step it triggers is offloaded individually.
    // Detached — `Handle` has no `Drop`, so the task lives until the channel closes. `drop`
    // (not `let _`) to state intent.
    let actor_sender = sender.clone();
    drop(context.child("eval_actor").spawn(move |ctx| {
        eval_serve(
            ctx, actor_sender, receiver, me, node, control_rx, views, members, need, timeout,
            active_generations.max(1),
        )
    }));
    let mailbox = EvalMailbox { tx: to_actor.clone() };
    let handle = CombineHandle { sender, clock: context, need, timeout, to_actor };
    (mailbox, handle)
}

/// The lifecycle control surface of a running Evaluate actor: keyring status verdicts,
/// reshared-share installs, and generation rolls. Cloneable; the actor owns the state, so
/// there is no lock anywhere — every method is a mailbox message. A host has one identity, so
/// it has exactly one control surface: the keyring bridge and the reshare driver both drive
/// this.
#[derive(Clone)]
pub struct EvalMailbox {
    tx: mpsc::UnboundedSender<EvalControl>,
}

impl EvalMailbox {
    /// Apply an epoch's consensus-directory status verdict. Fire-and-forget: verdicts are
    /// idempotent (latest wins) and re-sent on every height ping, so a send to a dead actor
    /// is simply dropped.
    pub fn apply_status(&self, epoch: u32, status: EpochStatus) {
        let _ = self.tx.unbounded_send(EvalControl::ApplyStatus { epoch, status });
    }

    /// Install a freshly-resharded share for `(epoch, generation)`. **Reliable**: unlike a
    /// status verdict this is one-shot, and a drop would silently leave the host without that
    /// generation. The mailbox is unbounded, so delivery cannot be refused for capacity —
    /// `Err` means only that the actor is gone (the reshare round must then fail loudly).
    /// `async` is kept so the caller's await point is preserved if the mailbox is ever bounded.
    pub async fn install_generation(&self, epoch: u32, generation: u32, share: Share) -> Result<(), ()> {
        self.tx.unbounded_send(EvalControl::InstallGeneration { epoch, generation, share }).map_err(|_| ())
    }

    /// Roll the pinned gather generation to `generation` (the reshare crossover, once ≥ `t`
    /// hosts hold the new share). The actor keeps the last `active_generations` views, so a
    /// round already pinned to a prior generation still resolves. Fire-and-forget: if the
    /// actor is gone the host is dead anyway and every round fails loudly.
    pub fn install_view(&self, generation: u32, sharing: Sharing<Var>) {
        let _ = self.tx.unbounded_send(EvalControl::InstallView { generation, sharing });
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
    /// Lagrange-combine to `[k_e]B_j`.
    ///
    /// One mailbox hop returns the rid, the pinned view AND this host's share for it, so the
    /// round is registered before it can possibly fan out.
    pub async fn combine(&self, epoch: u32, blinded: &[Point<Suite>]) -> Result<Vec<Point<Suite>>, OprfError> {
        let (tx, mut inbox) = mpsc::unbounded();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.to_actor
            .unbounded_send(EvalControl::BeginRound { epoch, inbox: tx.clone(), reply: reply_tx })
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?;
        let RoundStart { rid, generation, sharing, membership, local, me } =
            reply_rx.await.map_err(|_| OprfError::Transport("eval actor closed".into()))?;
        let mut sender = self.sender.clone();
        gather(
            &mut sender, &mut inbox, &tx, &me, local, &membership, &sharing, self.need, &self.clock, self.timeout, rid,
            epoch, generation, blinded,
        )
        .await
    }
}

/// The gRPC front door's **in-process** OPRF backend: blind → gather+combine → **verify σ vs
/// `PK_e`** → unblind → finalize, over this host's own [`CombineHandle`]. Implements
/// [`OprfBackend`], so the gRPC service is identical to the remote-`"C"` [`GatewayClient`]
/// path.
pub struct DirectGateway<S, E> {
    epoch: u32,
    pk_e: GroupKey<Suite>,
    gateway: CombineHandle<S, E>,
}

impl<S, E> DirectGateway<S, E> {
    /// Build the backend for `epoch`, verifying combined points against `pk_e`, over the
    /// `gateway` handle that gathers the committee's shards.
    pub fn new(epoch: u32, pk_e: GroupKey<Suite>, gateway: CombineHandle<S, E>) -> Self {
        Self { epoch, pk_e, gateway }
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
        if epoch != self.epoch {
            return Err(OprfError::UnknownEpoch(epoch));
        }
        let batch_start = Instant::now();
        let (blinded, rhos) = blind_batch(&preimages);
        let blind_ms = batch_start.elapsed().as_millis() as u64;
        // The gather round (fan-out + collect `t` verified shards + Lagrange) — its own detailed
        // breakdown is logged inside `gather`; here we bound the whole combine step.
        let combine_t0 = Instant::now();
        let combined = self.gateway.combine(epoch, &blinded).await?;
        let combine_ms = combine_t0.elapsed().as_millis() as u64;
        // Trust anchor: every σ_j MUST verify e(σ_j,g₂)==e(B_j,PK_e) — batched into one
        // pairing. Preserved even though the aggregator is now co-resident with a share
        // holder: it is precisely what makes the aggregator untrusted, and one of the shards
        // it combined is its own. Offloaded to the runtime's blocking pool via `.shared(true)`
        // (a CPU-bound MSM must not starve the Simplex timers / gRPC handler on a cooperative
        // worker); the verify LOGIC is unchanged. A spawn failure is treated as verify-fail
        // (reject) — the safe default.
        let pk_e = self.pk_e;
        let verify_t0 = Instant::now();
        let (verified, combined) = self
            .gateway
            .clock
            .child("combine_verify")
            .shared(true)
            .spawn(move |_| async move {
                let ok = Suite::verify_combined_batch(&pk_e, &blinded, &combined, &mut OsRng);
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
