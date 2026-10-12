//! The actor half of the Evaluate subsystem: [`EvalActor`] — the one loop per host — with
//! its helpers as methods/associated fns. See the module doc on [`crate::eval`] for the
//! ownership and never-do rules the loop obeys.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, Spawner};
use fp_core::{EpochStatus, FpSuite, Sharing};
use fp_node::{evaluate_wire_with, FpNode};
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use crate::frame::{
    compress_point, peek_combine_epoch, peek_eval_header, peek_tag_rid, Frame, TAG_COMBINE,
    TAG_EVALUATE, TAG_SHARDS, TAG_SIGN_ENTRY, TAG_SIGN_HANDLE,
};
use crate::gather::{GatherRound, Membership, RequestKind};
use crate::{Suite, Var};

use super::ingress::{CombineHandle, EvalConfig, EvalMailbox, EvalMessage, RoundStart, SealLookup};
use fp_state::dedup::LoaderContext;

/// One reshare generation's public view: its OPRF `sharing` (`PK_e` + each `Y_{e,i}`), its
/// `att_sharing` (`PK_att` + each `Y_att_{e,i}`) and the committee's authenticated
/// `membership` (share index + endpoint + both verification keys per node PK).
pub(crate) struct GenView {
    pub(crate) sharing: Arc<Sharing<Var>>,
    pub(crate) att_sharing: Arc<Sharing<Var>>,
    pub(crate) membership: Arc<Membership>,
}

impl GenView {
    pub(crate) fn new(
        sharing: Sharing<Var>,
        att_sharing: Sharing<Var>,
        members: &[(PublicKey, u32)],
    ) -> Self {
        Self {
            membership: Arc::new(Membership::new(&sharing, &att_sharing, members)),
            sharing: Arc::new(sharing),
            att_sharing: Arc::new(att_sharing),
        }
    }
}

/// The host's ONE Evaluate actor, packed: the state the loop owns exclusively — the p2p
/// `receiver`, the [`FpNode`] share ring, the `epoch → generation → view` map and the
/// control mailbox's receiver — plus the round parameters (`need`, `timeout`,
/// `active_generations`) and the erased-share feed. No lock and no `Arc<Mutex>` anywhere:
/// everything else talks to it via [`EvalMailbox`] / [`CombineHandle`].
pub struct EvalActor<S, R, E> {
    context: E,
    sender: S,
    receiver: R,
    me: PublicKey,
    node: FpNode<Suite>,
    control: mpsc::UnboundedReceiver<EvalMessage>,
    views: BTreeMap<u32, BTreeMap<u32, GenView>>,
    members: Vec<(PublicKey, u32)>,
    need: usize,
    timeout: Duration,
    active_generations: usize,
    erased_tx: mpsc::UnboundedSender<(u32, u32)>,
    /// This host's finalized seal state — the only thing a `"H"` may be answered from.
    /// `None` on a host that holds none, which then answers no `"H"`.
    seals: Option<Arc<dyn SealLookup>>,
}

/// One remote-`"C"` round's state and wiring, packed for the hand-off from the actor loop to
/// the round's own task ([`EvalActor::combine_round`], which destructures it immediately —
/// pure argument packing, no behavior). The round owns its `inbox` receiver, so dropping this
/// struct on any exit path is what deregisters the round.
struct RemoteRound<S> {
    sender: S,
    inbox: mpsc::UnboundedReceiver<(PublicKey, Bytes)>,
    inbox_tx: mpsc::UnboundedSender<(PublicKey, Bytes)>,
    start: RoundStart,
    need: usize,
    timeout: Duration,
    epoch: u32,
    /// The still-encoded `"C"` frame — decoded on the round's task, never on the actor loop.
    raw: Bytes,
    client: PublicKey,
    client_req_id: u64,
}

/// The generic-bound-free helpers (pure bookkeeping over the actor's state, no I/O), kept in
/// a bound-free impl block so unit tests can call them without instantiating a network —
/// `EvalActor::<(), (), ()>::…`.
impl<S, R, E> EvalActor<S, R, E> {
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
        let (&generation, view) = gens
            .iter()
            .next_back()
            .expect("epoch present ⇒ non-empty generation map");
        let member = view.membership.contains(me);
        let local = member
            .then(|| node.live_share_cloned(epoch, generation).ok())
            .flatten();
        let local_att = member
            .then(|| node.live_att_share_cloned(epoch, generation).ok())
            .flatten();
        Some(RoundStart {
            rid,
            generation,
            sharing: view.sharing.clone(),
            att_sharing: view.att_sharing.clone(),
            membership: view.membership.clone(),
            local,
            local_att,
            me: me.clone(),
        })
    }

    /// Apply a whole-map verdict to the node's keyring. The closure's default for a held epoch
    /// MISSING from `verdicts` is `Pending` — NEVER `Expired`: the verdict map only covers
    /// finalized epochs, so a just-installed rollover share whose `Finalize` hasn't applied yet
    /// would otherwise be erased before it could go Live. Returns the `(epoch, node_id)` pairs
    /// erased (the `DestructionAck` feed).
    fn apply_verdicts(
        node: &mut FpNode<Suite>,
        verdicts: &BTreeMap<u32, EpochStatus>,
    ) -> Vec<(u32, u32)> {
        node.apply_status(|e| verdicts.get(&e).copied().unwrap_or(EpochStatus::Pending))
    }
}

impl<S, R, E> EvalActor<S, R, E>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    /// Start this host's ONE Evaluate actor and return its two handles — the [`EvalMailbox`]
    /// (keyring + reshare lifecycle) and the [`CombineHandle`] (the front door's gather seam)
    /// — plus the erased-share feed's receiver: each `(epoch, node_id)` a status verdict
    /// ERASES (S4) is delivered there. The caller wires a `DestructionAck` submitter to it,
    /// or drops it to ignore the feed. Everything else the actor needs arrives packed in
    /// [`EvalConfig`] (each field documented there).
    ///
    /// The actor is detached and runs until the p2p channel closes; it deliberately does NOT stop
    /// when the mailbox handles are dropped.
    pub fn start(
        context: E,
        config: EvalConfig<S, R>,
    ) -> (
        EvalMailbox,
        CombineHandle<S, E>,
        mpsc::UnboundedReceiver<(u32, u32)>,
    ) {
        let EvalConfig {
            sender,
            receiver,
            me,
            node,
            epoch,
            sharing,
            att_sharing,
            members,
            need,
            timeout,
            active_generations,
            seals,
        } = config;
        let views = BTreeMap::from([(
            epoch,
            BTreeMap::from([(0u32, GenView::new(sharing, att_sharing, &members))]),
        )]);
        // Erased-share feed — UNBOUNDED by contract: it carries at most ONE event per
        // (epoch, node) per process life (a share is erased exactly once), so depth is bounded
        // by the number of epochs the process ever holds. The receiver may be dropped (tests, a
        // light host with no `DestructionAck` submitter) — sends into a closed channel are
        // ignored; the forward in the actor loop is fire-and-forget.
        let (erased_tx, erased_rx) = mpsc::unbounded();
        // Control mailbox — UNBOUNDED by contract, for all five [`EvalMessage`] kinds:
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
            Self {
                context: ctx,
                sender: actor_sender,
                receiver,
                me,
                node,
                control: control_rx,
                views,
                members,
                need,
                timeout,
                active_generations: active_generations.max(1),
                erased_tx,
                seals,
            }
            .run()
        }));
        let mailbox = EvalMailbox {
            tx: to_actor.clone(),
        };
        let handle = CombineHandle {
            sender,
            clock: context,
            need,
            timeout,
            to_actor,
        };
        (mailbox, handle, erased_rx)
    }

    /// The one loop. Owns the host's `EVAL` receiver, share ring, epoch/generation views and
    /// round table; routes every frame on the channel by tag.
    ///
    /// Each `(epoch, node_id)` whose share a verdict ERASED is forwarded on `erased_tx` — the
    /// feed the `DestructionAck` submitter drains (S4 §5.4). A caller that doesn't ack (tests,
    /// a light host) may simply drop the receiver; the forward is fire-and-forget.
    async fn run(self) {
        // Unpack the packed state into the loop's locals (the former `eval_serve` parameter
        // list, verbatim) — single-owner throughout, exactly as before the packing.
        let Self {
            context,
            sender,
            mut receiver,
            me,
            mut node,
            control,
            mut views,
            members,
            need,
            timeout,
            active_generations,
            erased_tx,
            seals,
        } = self;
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
                    Some(EvalMessage::BeginRound { epoch, inbox, reply }) => {
                        let start = Self::begin_round(&mut pending, &mut next_rid, &views, &node, &me, epoch, inbox);
                        // The caller may have gone away; the round is reaped on the next sweep.
                        let _ = reply.send(start);
                    }
                    Some(EvalMessage::ApplyStatuses { verdicts }) => {
                        for (epoch, node_id) in Self::apply_verdicts(&mut node, &verdicts) {
                            // Fire-and-forget: a dropped receiver (no ack consumer) is fine.
                            let _ = erased_tx.unbounded_send((epoch, node_id));
                        }
                    }
                    Some(EvalMessage::InstallGeneration { epoch, generation, share, att_share }) => {
                        // A reshare's new share for a Live epoch keeps its status (`or_insert`
                        // semantics — the passed Pending is ignored); a rollover's brand-new
                        // epoch is genuinely installed Pending and promoted Live by the next
                        // verdict at its `opens_day`. The attestation share rides beside it.
                        node.install_epoch(epoch, generation, share, EpochStatus::Pending);
                        node.install_att_share(epoch, generation, att_share);
                    }
                    Some(EvalMessage::InstallView { epoch, generation, sharing, att_sharing }) => {
                        let gens = views.entry(epoch).or_default();
                        gens.insert(generation, GenView::new(sharing, att_sharing, &members));
                        // Generation pruning is PER EPOCH — concurrent epochs each keep their
                        // own `active_generations` window.
                        if let Some(&newest) = gens.keys().next_back() {
                            let floor = newest.saturating_sub(active_generations as u32 - 1);
                            gens.retain(|&g, _| g >= floor);
                        }
                    }
                    Some(EvalMessage::RetireEpoch { epoch }) => {
                        views.remove(&epoch);
                    }
                    // The newest epoch this host could sign a seal handle under: a Live share
                    // AND a view to gather against. Answered here because the actor owns both
                    // maps; O(#epochs) over a map with a handful of entries.
                    Some(EvalMessage::SigningEpoch { reply }) => {
                        let live = views.keys().rev().copied().find(|e| node.is_live(*e));
                        let _ = reply.send(live);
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
                        // A peer asking US to sign a seal handle. Same shape as `"Q"` —
                        // resolve the share on the loop, run the BLS off it — with the one
                        // difference that is the point of the frame: what arrives is a CURSOR,
                        // and the message this node signs is the one IT rebuilds from its own
                        // finalized seal record. So this path can only ever produce
                        // `[s_i]·H_seal(m)` for an `m` this node's state establishes: never a
                        // shard over an attacker-picked group element, and never a committee
                        // signature over a batch that was not sealed here, or was sealed with
                        // other contents.
                        Some((TAG_SIGN_HANDLE, rid)) => {
                            let Some((epoch, generation)) = peek_eval_header(bytes.as_ref()) else { continue };
                            // The ATTESTATION share: a handle is never made with the OPRF share.
                            let share = match node.live_att_share_cloned(epoch, generation) {
                                Ok(share) => share,
                                Err(err) => {
                                    // Silent, exactly as `"Q"`: a host that cannot answer must
                                    // not be counted toward anyone's threshold.
                                    tracing::debug!(rid, epoch, generation, ?err, "node SignHandle: no live attestation share, not replying");
                                    continue;
                                }
                            };
                            // A host with no seal state answers no `"H"` at all — the same
                            // silence as a missing share, and for the same reason: it has
                            // nothing to sign, not a different thing to sign.
                            let Some(seals) = seals.clone() else {
                                tracing::debug!(rid, epoch, "node SignHandle: no seal state on this host, not replying");
                                continue;
                            };
                            let mut reply_to = sender.clone();
                            // `.shared(true)` for the same reason as `"Q"`: hash-to-curve plus a
                            // scalar mult is CPU-bound and must not run on the routing loop. The
                            // state read runs there too — it is a freezer lookup behind a
                            // mailbox, which must never sit on the routing loop.
                            drop(context.child("sign_handle").shared(true).spawn(move |_| async move {
                                let Ok(Frame::SignHandle { ctx, pool_epoch, seal_id, .. }) = Frame::decode(bytes.as_ref()) else { return };
                                let ctx = LoaderContext::new(ctx);
                                // THE rule: sign what our own state says, or say nothing.
                                let Some(record) = seals.attempt_of(ctx, pool_epoch, seal_id).await else {
                                    tracing::debug!(rid, epoch, "node SignHandle: no sealed record for this cursor, not replying");
                                    return;
                                };
                                // A record already certified under ANOTHER epoch is settled: its
                                // certificate is the committee's one statement about this batch,
                                // and signing a second handle under a second epoch would create a
                                // rival one. (The same epoch is harmless — threshold BLS has no
                                // nonce, so it reproduces the very bytes already stored — and is
                                // the path a lost reply heals on.)
                                if let Some(existing) = record.certificate {
                                    if existing.fs_epoch != epoch {
                                        tracing::debug!(
                                            rid, epoch, certified_under = existing.fs_epoch,
                                            "node SignHandle: the record is already certified under another epoch, not replying"
                                        );
                                        return;
                                    }
                                }
                                // The epoch signed into the message is the frame's — which is
                                // the epoch whose share is about to make the signature, so the
                                // message can never name an epoch other than the signer's.
                                let message = fp_core::handle_message(
                                    &record.attester,
                                    ctx.as_bytes(),
                                    &record.seal_id,
                                    record.count,
                                    &record.f_fold,
                                    epoch,
                                    record.worldwide_day,
                                );
                                let sign_t0 = Instant::now();
                                let partial = Suite::sign_handle_partial(&share, &message);
                                tracing::debug!(
                                    rid, epoch, generation, msg_len = message.len(),
                                    sign_ms = sign_t0.elapsed().as_millis() as u64,
                                    "node SignHandle: signed the seal handle its own state establishes"
                                );
                                // Answered as an ordinary one-shard `"S"`: it is a shard on the
                                // pinned polynomial and is verified as one by the gatherer.
                                let resp = Frame::Shards {
                                    rid,
                                    node_id: partial.index.get(),
                                    generation,
                                    shards: vec![compress_point(&partial.value)],
                                }
                                .encode();
                                reply_to.send(Recipients::One(from), resp, false);
                            }));
                        }
                        // A peer asking US to certify an epoch directory entry with this
                        // share — the `"H"` shape over the directory instead of the seal
                        // store: what arrives is the target EPOCH, and the digest signed is
                        // the one this node's own finalized directory establishes for it.
                        Some((TAG_SIGN_ENTRY, rid)) => {
                            let Some((epoch, generation)) = peek_eval_header(bytes.as_ref()) else { continue };
                            let share = match node.live_att_share_cloned(epoch, generation) {
                                Ok(share) => share,
                                Err(err) => {
                                    tracing::debug!(rid, epoch, generation, ?err, "node SignEntry: no live attestation share, not replying");
                                    continue;
                                }
                            };
                            let Some(seals) = seals.clone() else {
                                tracing::debug!(rid, epoch, "node SignEntry: no finalized state on this host, not replying");
                                continue;
                            };
                            let mut reply_to = sender.clone();
                            drop(context.child("sign_entry").shared(true).spawn(move |_| async move {
                                let Ok(Frame::SignEntry { target, .. }) = Frame::decode(bytes.as_ref()) else { return };
                                // The epoch-`e` share signs exactly one entry: its successor's.
                                // Anything else would make this arm a signing oracle over every
                                // digest the directory holds.
                                if epoch.checked_add(1) != Some(target) {
                                    tracing::debug!(rid, epoch, target, "node SignEntry: the target is not this epoch's successor, not replying");
                                    return;
                                }
                                // THE rule: sign the entry our own directory holds, or say nothing.
                                let Some(digest) = seals.entry_digest(target).await else {
                                    tracing::debug!(rid, epoch, target, "node SignEntry: no directory entry for this epoch, not replying");
                                    return;
                                };
                                let partial = Suite::sign_handle_partial(&share, &digest);
                                tracing::debug!(rid, epoch, generation, target, "node SignEntry: signed the entry its own directory establishes");
                                let resp = Frame::Shards {
                                    rid,
                                    node_id: partial.index.get(),
                                    generation,
                                    shards: vec![compress_point(&partial.value)],
                                }
                                .encode();
                                reply_to.send(Recipients::One(from), resp, false);
                            }));
                        }
                        // A peer's shard for one of OUR rounds: forward the whole frame by rid,
                        // without decoding its points. The gather round re-parses and per-shard
                        // verifies.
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
                        // [`DirectGateway`](crate::DirectGateway). Coverage is kept by fp-grpc's
                        // `p2p_wiring` test.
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
                            match Self::begin_round(&mut pending, &mut next_rid, &views, &node, &me, epoch, tx.clone()) {
                                Some(start) => {
                                    let round = RemoteRound {
                                        sender: sender.clone(),
                                        inbox: rx,
                                        inbox_tx: tx,
                                        start,
                                        need,
                                        timeout,
                                        epoch,
                                        raw: bytes,
                                        client: from,
                                        client_req_id,
                                    };
                                    drop(context.child("combine").spawn(move |ctx| {
                                        Self::combine_round(ctx, round)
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
    /// receiver (inside `round`); when this future ends — return, error, *or cancellation* —
    /// the receiver drops, closing the actor's matching sender, and the actor reaps the round.
    /// No explicit deregistration, so cleanup cannot be skipped on any exit path.
    ///
    /// `clock` arrives separately because it is the spawned task's own context, produced by
    /// the spawn closure after [`RemoteRound`] is built.
    async fn combine_round(clock: E, round: RemoteRound<S>) {
        let RemoteRound {
            mut sender,
            mut inbox,
            inbox_tx,
            start,
            need,
            timeout,
            epoch,
            raw,
            client,
            client_req_id,
        } = round;
        let RoundStart {
            rid,
            generation,
            sharing,
            membership,
            local,
            me,
            ..
        } = start;
        // Decode HERE, not on the actor loop. `Frame::Combine.points` is a `Vec<Point<Suite>>`,
        // so the codec decompresses and S2-subgroup-checks every point serially — and a peer
        // chooses that vector's length (bounded only by `MAX_POINTS` / the p2p frame cap). Doing
        // it on the routing loop would stall delivery of every in-flight round's `"S"` frames and
        // every peer's `"Q"` for the duration, which is the one thing this actor must never do.
        // A malformed batch just drops the round: the client's own deadline covers it, and the
        // inbox drop below deregisters us.
        let Ok(Frame::Combine {
            points: blinded, ..
        }) = Frame::decode(raw.as_ref())
        else {
            tracing::debug!(
                rid,
                client_rid = client_req_id,
                "combine round dropped: undecodable point batch"
            );
            return;
        };
        let gathered = GatherRound {
            sender: &mut sender,
            inbox: &mut inbox,
            inbox_tx: &inbox_tx,
            me: &me,
            local,
            m: &membership,
            sharing: &sharing,
            need,
            clock: &clock,
            timeout,
            rid,
            epoch,
            generation,
            blinded: &blinded,
            kind: RequestKind::Oprf,
        }
        .run()
        .await;
        let reply = match gathered {
            Ok(sigmas) => Frame::Combined {
                rid: client_req_id,
                sigmas,
            }
            .encode(),
            // Signal failure promptly so the client doesn't wait out its own deadline — but leave
            // a server-side breadcrumb first (the `Failed` frame carries no reason).
            Err(e) => {
                tracing::debug!(rid, client_rid = client_req_id, err = %e, "combine round failed");
                Frame::Failed { rid: client_req_id }.encode()
            }
        };
        sender.send(Recipients::One(client), reply, false);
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
        // The helper lives in the bound-free impl block, so unit types instantiate the
        // actor's network generics.
        type A = EvalActor<(), (), ()>;

        let mut rng = StdRng::seed_from_u64(0xD4);
        let dealt = LocalCommittee::<Suite>::generate(&mut rng, b"verdicts", 4)
            .unwrap()
            .dealt_key();
        let my_id = dealt.shares[0].index.get();

        let mut node = FpNode::<Suite>::new();
        node.install_epoch(1, 0, dealt.shares[0].clone(), EpochStatus::Pending);
        node.install_epoch(2, 0, dealt.shares[0].clone(), EpochStatus::Pending);

        // Epoch 1 goes Live; epoch 2 is ABSENT from the map (e.g. its Finalize hasn't
        // applied yet) → it must stay held (Pending), not be erased.
        let verdicts = BTreeMap::from([(1u32, EpochStatus::Live)]);
        assert!(
            A::apply_verdicts(&mut node, &verdicts).is_empty(),
            "nothing may be erased"
        );
        assert!(node.is_live(1));
        assert!(!node.is_live(2), "missing verdict → Pending");
        assert!(node.node_id(2).is_ok(), "epoch 2 still held");

        // Only an explicit Expired erases — and reports the node_id captured pre-erasure.
        let verdicts = BTreeMap::from([(1u32, EpochStatus::Expired), (2u32, EpochStatus::Live)]);
        assert_eq!(A::apply_verdicts(&mut node, &verdicts), vec![(1, my_id)]);
        assert!(node.node_id(1).is_err(), "epoch 1 erased");
        assert!(node.is_live(2), "epoch 2 promoted Live");
    }
}
