//! Gateway tier (Combine, untrusted aggregator — spec-0004 §6/§7, O3).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Spawner};
use commonware_utils::Participant;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};
use rand::rngs::OsRng;

use fp_core::{FpSuite, GroupKey, PartialSignature, Point, Sharing};

use crate::frame::{compress_point, decode_points, peek_tag_rid, Frame, TAG_COMBINE, TAG_SHARDS};
use crate::{OprfError, Suite, Var};

/// The gateway's authenticated view of the committee for an epoch: each node's
/// share index (keyed by its p2p PK, so a node can't claim another's) and its
/// per-shard verification key `Y_{e,i}`, derived from the public `sharing`.
pub(crate) struct Membership {
    endpoints: Vec<PublicKey>,
    index_of: HashMap<PublicKey, u32>,
    y: HashMap<u32, GroupKey<Suite>>,
}

impl Membership {
    pub(crate) fn new(sharing: &Sharing<Var>, members: &[(PublicKey, u32)]) -> Self {
        Self {
            endpoints: members.iter().map(|(pk, _)| pk.clone()).collect(),
            index_of: members.iter().map(|(pk, i)| (pk.clone(), *i)).collect(),
            y: members
                .iter()
                .filter_map(|(_, i)| sharing.partial_public(Participant::new(*i)).ok().map(|y| (*i, y)))
                .collect(),
        }
    }
}

/// Fan `blinded` out to the committee nodes and gather `need` **verified** shards
/// per point from this round's `inbox` (one round, bounded by `timeout`), then
/// Lagrange-combine to `[k_e]B_j`. Each shard is authenticated by its p2p sender
/// (not the self-reported id) and per-shard verified against `Y_{e,i}`, so one
/// Byzantine node can neither impersonate another index nor poison the round (O3).
/// The deadline stops a silent sub-quorum from wedging the handler.
#[allow(clippy::too_many_arguments)]
#[tracing::instrument(
    skip_all,
    fields(rid = rid, epoch = epoch, generation = generation, need = need, n = blinded.len(), got = tracing::field::Empty)
)]
pub(crate) async fn gather<S, E>(
    sender: &mut S,
    inbox: &mut mpsc::UnboundedReceiver<(PublicKey, Bytes)>,
    m: &Membership,
    sharing: &Sharing<Var>,
    need: usize,
    clock: &E,
    timeout: Duration,
    rid: u64,
    epoch: u32,
    generation: u32,
    blinded: &[Point<Suite>],
) -> Result<Vec<Point<Suite>>, OprfError>
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock + Spawner,
{
    let n = blinded.len();
    // One gather round's latency breakdown, so the analysis can attribute a claim's wall-clock:
    //   `wait_ms`    — blocked awaiting shard frames (nodes slow to compute OR reply not arriving
    //                  OR this task starved by the always-on engine): the SCHEDULING/arrival axis.
    //   `verify_ms`  — the per-node MSM shard-verify (offloaded to the blocking pool): gateway CPU.
    //   `combine_ms` — the final per-point Lagrange recover: gateway CPU.
    //   `arrivals`   — per-responding-node `idx@ms` since fan-out, so a uniformly-late cluster
    //                  reads as node-Evaluate-CPU while a spread/gap reads as starvation/loss.
    // Compare `wait_ms` here against the nodes' `node Evaluate eval_ms`: eval≈wait ⇒ node crypto
    // bound; eval≪wait ⇒ shards computed fast but arriving late (starvation/network).
    let round_start = Instant::now();
    let mut wait_total = Duration::ZERO;
    let mut verify_total = Duration::ZERO;
    let mut arrivals: Vec<(u32, u64)> = Vec::with_capacity(need);
    // Gather-of-ONE-generation: request the pinned `generation` and reject any reply from a
    // node still on another generation (its shard is on a different polynomial — mixing in
    // Lagrange = garbage). The per-shard verify vs this generation's `Y_i` is the backstop.
    //
    // --- fan-out SEND instrumentation (gw_net → node connectivity probe) ---
    // Log, per round, WHICH committee node (by share index) the Q ("Evaluate") frame is
    // fanned out to and whether the gw_net p2p send layer ACCEPTED it. `Sender::send`
    // returns the recipients it will ATTEMPT to deliver to — those passing the p2p
    // rate-limit / connection `check()`; a requested node ABSENT from that returned set was
    // filtered by the p2p layer (rate-limited, or NOT CONNECTED / no channel to that peer,
    // or local backpressure) and gets NO request this round. That absence is the direct
    // send-layer connectivity signal: if only 1-2 of 5 are "accepted" each round, the
    // gateway is not even attempting to reach the rest. Timing the call surfaces a
    // blocking/slow send. Additive only — the send args and the `is_empty` guard below are
    // unchanged.
    let send_t0 = Instant::now();
    let sent = sender.send(
        Recipients::Some(m.endpoints.clone()),
        Frame::Evaluate { rid, epoch, generation, points: blinded.iter().map(compress_point).collect() }
            .encode(),
        false,
    );
    let send_ms = send_t0.elapsed().as_millis() as u64;
    // The per-index breakdown Vecs (incl. the O(n²) `dropped` set-difference) are built only
    // when `debug` is actually enabled — this runs on every hot-path round.
    if tracing::enabled!(tracing::Level::DEBUG) {
        let requested: Vec<u32> = m.endpoints.iter().filter_map(|pk| m.index_of.get(pk).copied()).collect();
        let accepted: Vec<u32> = sent.iter().filter_map(|pk| m.index_of.get(pk).copied()).collect();
        let dropped: Vec<u32> = requested.iter().copied().filter(|i| !accepted.contains(i)).collect();
        tracing::debug!(
            rid, epoch, generation,
            n_committee = m.endpoints.len(), n_accepted = accepted.len(), n_dropped = dropped.len(),
            requested = ?requested, accepted = ?accepted, dropped = ?dropped, send_ms,
            "gather fan-out Q: send-layer connectivity (accepted = gw_net will attempt delivery; dropped = filtered by rate-limit/not-connected/backpressure)"
        );
    }
    if sent.is_empty() {
        return Err(OprfError::Transport("no nodes accepted the evaluate request".into()));
    }
    let fanout_at = Instant::now();

    let mut good: Vec<(u32, Vec<Point<Suite>>)> = Vec::with_capacity(need);
    // Blinded points shared read-only into each offloaded verify (below): the per-shard BLS
    // verify is a CPU-bound MSM, so it runs on the blocking pool, not a cooperative worker.
    let blinded_shared = std::sync::Arc::new(blinded.to_vec());
    let deadline = clock.sleep(timeout).fuse();
    futures::pin_mut!(deadline);
    while good.len() < need {
        // `select_biased!` (inbox branch FIRST): if the round is polled late after
        // scheduling starvation with BOTH the deadline elapsed and a shard ready, prefer
        // consuming the shard that already arrived over failing the round on the deadline.
        let wait_t0 = Instant::now();
        let (from, buf) = futures::select_biased! {
            msg = inbox.next().fuse() => match msg {
                Some(m) => m,
                None => return Err(OprfError::Transport("node inbox closed".into())),
            },
            _ = deadline => {
                tracing::info!(
                    got = good.len(), need, arrivals = ?arrivals,
                    wait_ms = wait_total.as_millis() as u64, verify_ms = verify_total.as_millis() as u64,
                    total_ms = round_start.elapsed().as_millis() as u64,
                    "gather round TIMED OUT (sub-quorum before deadline)"
                );
                return Err(OprfError::Transport(format!(
                    "only {}/{} verified shards before deadline", good.len(), need
                )));
            }
        };
        wait_total += wait_t0.elapsed();
        // Node response: decode + confirm it's this round's shards (filter by rid — the
        // inbox can carry other rounds' late replies).
        let Ok(Frame::Shards { rid: got_rid, generation: got_gen, shards, .. }) = Frame::decode(buf.as_ref()) else {
            continue;
        };
        if got_rid != rid || got_gen != generation || shards.len() != n {
            continue;
        }
        // Authenticate by the p2p sender; use ITS share index, never the self-reported id.
        let Some(&idx) = m.index_of.get(&from) else { continue };
        if good.iter().any(|(i, _)| *i == idx) {
            continue;
        }
        // Record this node's shard-arrival latency (post fan-out) BEFORE the CPU-bound verify,
        // so `arrivals` measures response-arrival, not verify time.
        arrivals.push((idx, fanout_at.elapsed().as_millis() as u64));
        let Some(y) = m.y.get(&idx) else { continue };
        // Decode + S2-subgroup-check the raw shard bytes in parallel across cores (deferred
        // out of the codec). A malformed point drops the whole frame — the rejection the
        // codec used to do inline. Order-preserving, so shards[j] stays aligned to blinded[j].
        let Some(shards) = decode_points(&shards) else { continue };
        // Per-shard verify against Y_{e,idx} on THIS round's blinded points — BATCHED into
        // ONE pairing (all n shards at once) instead of n. A faulty node's shards fail the
        // batch and are dropped. This is also the backstop that makes routing mistakes
        // harmless — a stale or mis-delivered shard (e.g. a late "S" for a since-reaped/
        // reused rid) is for different blinded points, so it fails here and never reaches
        // `good`. Fresh `OsRng` drawn after the shards arrive (the node has committed them).
        // Offload the per-shard batch verify (2 MSMs + 1 pairing) to the runtime's blocking
        // pool via `.shared(true)` and await it, so a cooperative worker (which also drives
        // the Simplex timers + gRPC handler) is never parked on the MSM. The verify LOGIC is
        // unchanged (same adversarial-soundness check); only its execution thread moves. A
        // spawn/await failure is treated as verify-fail (reject) — the safe default, so a
        // forged / under-threshold shard is never admitted to `good`.
        let y_owned = *y;
        let blinded_c = blinded_shared.clone();
        // `verify_ms` accumulates the wall-clock of the offloaded MSM shard-verify (the
        // gateway-side crypto). Measured across the spawn+await, so it also captures blocking-
        // pool queueing — the thermal component of a per-shard verify.
        let verify_t0 = Instant::now();
        let (ok, shards) = clock
            .child("shard_verify")
            .shared(true)
            .spawn(move |_| async move {
                let ok = Suite::verify_shard_batch(&y_owned, &blinded_c, &shards, &mut OsRng);
                (ok, shards)
            })
            .await
            .unwrap_or((false, Vec::new()));
        verify_total += verify_t0.elapsed();
        if ok {
            good.push((idx, shards));
        }
    }

    // Per-point Lagrange recover (~98µs/pt) is embarrassingly parallel — each σ_j reads
    // `good`/`sharing` immutably and is independent. Order-preserving, so σ_j stays
    // aligned to blinded[j] (the client verifies + unblinds positionally). `Suite::combine`
    // recovers with `&Sequential` internally, so there is no nested pool. Small batches
    // stay serial.
    let combine_t0 = Instant::now();
    let combine_one = |j: usize| -> Result<Point<Suite>, OprfError> {
        let partials: Vec<PartialSignature<Var>> = good
            .iter()
            .map(|(id, sh)| PartialSignature { index: Participant::new(*id), value: sh[j] })
            .collect();
        Suite::combine(sharing, &partials).map_err(|e| OprfError::Combine(format!("{e:?}")))
    };
    let combined: Result<Vec<Point<Suite>>, OprfError> = if n < fp_core::OPRF_PARALLEL_THRESHOLD {
        (0..n).map(combine_one).collect()
    } else {
        fp_core::oprf_pool().map_collect_vec(0..n, combine_one).into_iter().collect()
    };
    // One line per successful gather round: the full CPU-vs-wait breakdown + per-node arrivals.
    tracing::Span::current().record("got", good.len());
    tracing::info!(
        got = good.len(), need, arrivals = ?arrivals,
        wait_ms = wait_total.as_millis() as u64,
        verify_ms = verify_total.as_millis() as u64,
        combine_ms = combine_t0.elapsed().as_millis() as u64,
        total_ms = round_start.elapsed().as_millis() as u64,
        "gather round complete"
    );
    combined
}

/// One in-flight `Combine` round, run as its own task: fan out (`gather`) and
/// reply to the client with the combined `[k_e]B_j` (or an error frame). Running
/// per-request is what lets the gateway serve many clients concurrently without
/// their rounds interfering. It owns `inbox` (the round's receiver); when this
/// future ends — return, error, *or cancellation* — `inbox` drops, which closes
/// the reader's matching sender, and the reader reaps the round. No explicit
/// deregistration, so cleanup can't be skipped on any exit path.
#[allow(clippy::too_many_arguments)]
async fn handle_combine<S, E>(
    mut sender: S,
    mut inbox: mpsc::UnboundedReceiver<(PublicKey, Bytes)>,
    clock: E,
    m: Arc<Membership>,
    sharing: Arc<Sharing<Var>>,
    need: usize,
    timeout: Duration,
    rid: u64,
    epoch: u32,
    blinded: Vec<Point<Suite>>,
    client: PublicKey,
    client_req_id: u64,
) where
    S: Sender<PublicKey = PublicKey>,
    E: Clock + Spawner,
{
    // The standalone `gateway_serve` topology serves a single generation (it holds no
    // per-generation install hook — the co-located `LocalGateway` is the reshare target).
    let reply = match gather(&mut sender, &mut inbox, &m, &sharing, need, &clock, timeout, rid, epoch, 0, &blinded)
        .await
    {
        Ok(sigmas) => Frame::Combined { rid: client_req_id, sigmas }.encode(),
        // Signal failure promptly so the client doesn't wait out its own deadline — but leave
        // a server-side breadcrumb first (the `Failed` frame carries no reason).
        Err(e) => {
            tracing::debug!(rid, client_rid = client_req_id, err = %e, "combine round failed");
            Frame::Failed { rid: client_req_id }.encode()
        }
    };
    sender.send(Recipients::One(client), reply, false);
    // `inbox` drops here (or on cancellation) → the reader's sender closes → the
    // reader reaps this round. No shared map to clean up.
}

/// Run the **Combine** gateway service for one epoch's committee. A single reader
/// loop owns the gateway's p2p channel and **demultiplexes** by frame: each
/// client `Combine` (`"C"`) spawns an independent [`handle_combine`] round
/// (assigned a fresh internal `rid`), and each node shard (`"S"`) is routed to the
/// matching round's inbox by that `rid`. So the gateway serves **many clients
/// concurrently** — a slow or stuck round never blocks the others. The routing
/// table (`rid → inbox`) is owned by the reader alone — no shared lock at all
/// (lock-free): a finished/aborted round drops its receiver, closing the reader's
/// sender, and the reader reaps it. Untrusted: it holds no key material and every
/// `σ` is re-checked by the client against `PK_e`. Runs until the channel closes.
/// `context` must be a [`Spawner`] (to launch per-request rounds) + [`Clock`]
/// (per-round deadlines). (spec-0004 §12 HA.)
pub async fn gateway_serve<S, R, E>(
    sender: S,
    mut receiver: R,
    context: E,
    sharing: Sharing<Var>,
    members: Vec<(PublicKey, u32)>,
    need: usize,
    timeout: Duration,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    let membership = Arc::new(Membership::new(&sharing, &members));
    let sharing = Arc::new(sharing);
    // Pending rounds: `rid → that round's inbox`. Owned solely by this reader loop
    // — no lock, no `Arc`: handlers never touch it, so routing is lock-free. A
    // handler that finishes or is aborted drops its receiver, which closes the
    // sender held here; we reap closed entries on a failed forward and sweep them
    // when the next round opens, so the map only ever holds live in-flight rounds.
    let mut pending_rounds: HashMap<u64, mpsc::UnboundedSender<(PublicKey, Bytes)>> = HashMap::new();
    // Monotonic per-round id (a 2^64 wrap is unreachable — and only live rounds are
    // ever in the map, so a wrapped id could not collide with one anyway).
    let mut inner_rid: u64 = 1;
    while let Ok((from, buf)) = receiver.recv().await {
        let bytes = Bytes::copy_from_slice(buf.as_ref());
        match peek_tag_rid(bytes.as_ref()) {
            Some((TAG_COMBINE, _)) => {
                // Client Combine: decode the blinded batch + spawn an independent round.
                let Ok(Frame::Combine { rid: client_req_id, epoch, points: blinded }) = Frame::decode(bytes.as_ref())
                else {
                    continue;
                };
                // Reap rounds whose handler has finished (its receiver was dropped).
                pending_rounds.retain(|_, tx| !tx.is_closed());
                let rid = inner_rid;
                inner_rid += 1;
                // Unbounded on purpose: a bounded inbox would let one flooding node fill
                // it and evict honest shards, so the round can't reach `need` → a liveness
                // DoS. Growth is instead bounded by the round `timeout` (the handler drains
                // then drops the inbox) and by p2p per-peer quotas; junk that does arrive is
                // dropped by per-shard verify, never combined.
                let (tx, rx) = mpsc::unbounded();
                pending_rounds.insert(rid, tx);
                let (sender_c, m, sh) = (sender.clone(), membership.clone(), sharing.clone());
                context.child("combine").spawn(move |ctx| {
                    handle_combine(sender_c, rx, ctx, m, sh, need, timeout, rid, epoch, blinded, from, client_req_id)
                });
            }
            Some((TAG_SHARDS, rid)) => {
                // Node shard: route to the matching round's inbox by rid (no point decode);
                // if the round's handler is already gone, the forward fails — reap it.
                if let Some(tx) = pending_rounds.get(&rid) {
                    if tx.unbounded_send((from, bytes.clone())).is_err() {
                        pending_rounds.remove(&rid);
                    }
                }
            }
            _ => {}
        }
    }
}
