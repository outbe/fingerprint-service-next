//! The aggregation half of `Combine` (untrusted aggregator — spec-0004 §6/§7, O3): one
//! committee view ([`Membership`]) and one gather round ([`GatherRound`]).
//!
//! There is no gateway *tier* any more — every host runs the merged Evaluate actor
//! ([`crate::EvalActor`]), which runs a [`GatherRound`] both for its own in-process rounds and
//! for a peer's remote `"C"`. The aggregator holds no key material beyond its own committee
//! share, and every combined `σ` is re-verified against `PK_e` by whoever asked for it.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::Bytes;
use commonware_codec::{Copying, DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Recipients, Sender};
use commonware_parallel::Strategy;
use commonware_runtime::{Clock, Spawner};
use commonware_utils::Participant;
use fp_core::{csprng, FpSuite, GroupKey, PartialSignature, Point, Share, Sharing};
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use crate::frame::{compress_point, decode_points, Frame, PointBytes};
use crate::{OprfError, Suite, Var};

/// The aggregator's authenticated view of the committee for an epoch: each node's
/// share index (keyed by its p2p PK, so a node can't claim another's) and its
/// per-shard verification keys — `Y_{e,i}` from the OPRF `sharing`, `Y_att_{e,i}` from the
/// attestation sharing — so a shard of either kind is checked against the key of its kind.
pub(crate) struct Membership {
    endpoints: Vec<PublicKey>,
    index_of: HashMap<PublicKey, u32>,
    y: HashMap<u32, GroupKey<Suite>>,
    y_att: HashMap<u32, GroupKey<Suite>>,
}

impl Membership {
    pub(crate) fn new(
        sharing: &Sharing<Var>,
        att_sharing: &Sharing<Var>,
        members: &[(PublicKey, u32)],
    ) -> Self {
        let keys_of = |sharing: &Sharing<Var>| {
            members
                .iter()
                .filter_map(|(_, i)| {
                    sharing
                        .partial_public(Participant::new(*i))
                        .ok()
                        .map(|y| (*i, y))
                })
                .collect()
        };
        Self {
            endpoints: members.iter().map(|(pk, _)| pk.clone()).collect(),
            index_of: members.iter().map(|(pk, i)| (pk.clone(), *i)).collect(),
            y: keys_of(sharing),
            y_att: keys_of(att_sharing),
        }
    }

    /// The verification keys a request of `kind` gathers against: the OPRF keys for an OPRF
    /// round, the attestation keys for every signing round.
    fn keys_for(&self, kind: &RequestKind<'_>) -> &HashMap<u32, GroupKey<Suite>> {
        match kind {
            RequestKind::Oprf => &self.y,
            _ => &self.y_att,
        }
    }

    /// Whether `pk` is a committee member of this view — i.e. whether a shard signed by it
    /// would be admitted. The merged Evaluate actor asks this about **itself** to decide
    /// whether it owes the round an in-process shard.
    pub(crate) fn contains(&self, pk: &PublicKey) -> bool {
        self.index_of.contains_key(pk)
    }
}

/// What a gather round asks the committee for. Both kinds gather the SAME shape — `t`
/// verified shards `[s_i]·P` on the pinned generation's polynomial — and differ in which
/// polynomial (the OPRF key for [`Oprf`](Self::Oprf), the attestation key for every signing
/// kind), in what travels on the wire and therefore in who chooses `P`.
pub(crate) enum RequestKind<'a> {
    /// The OPRF (`"Q"`): the caller's blinded points travel, and each node multiplies its
    /// OPRF share into a point the CALLER chose. That is what an oblivious PRF is.
    Oprf,
    /// The seal handle (`"H"`): the batch CURSOR travels, and each node rebuilds the handle
    /// message from its own seal record before hashing it under `DST_SEAL` and signing with
    /// its ATTESTATION share. The caller chooses neither the point nor the message, and the
    /// OPRF key — which does evaluate caller-chosen points — never signs. Carries the cursor,
    /// the pool epoch and the attempt's `seal_id`.
    Handle(&'a [u8; 32], u32, &'a [u8; 32]),
    /// The epoch directory entry (`"N"`): the target epoch NUMBER travels, and each node
    /// hashes the digest of the entry ITS OWN directory holds for it — the same no-oracle
    /// shape as [`Handle`](Self::Handle), for the chain's certification.
    Entry(u32),
}

/// One gather round, packed: fan `blinded` out to the committee nodes and gather `need`
/// **verified** shards per point from this round's `inbox` (one round, bounded by
/// `timeout`), then Lagrange-combine against `sharing` — the OPRF sharing for an OPRF
/// round, the attestation sharing for a signing round. Each shard is authenticated by its
/// p2p sender (not the self-reported id) and per-shard verified against that sharing's
/// `Y_{e,i}`, so one Byzantine node can neither impersonate another index nor poison the
/// round (O3).
/// The deadline stops a silent sub-quorum from wedging the handler.
///
/// The fields are the former `gather` free fn's parameters, verbatim; [`Self::run`] is the
/// round (including the in-process local eval of this host's own shard from `local`).
pub(crate) struct GatherRound<'a, S, E> {
    pub(crate) sender: &'a mut S,
    pub(crate) inbox: &'a mut mpsc::UnboundedReceiver<(PublicKey, Bytes)>,
    pub(crate) inbox_tx: &'a mpsc::UnboundedSender<(PublicKey, Bytes)>,
    pub(crate) me: &'a PublicKey,
    pub(crate) local: Option<Share>,
    pub(crate) m: &'a Membership,
    pub(crate) sharing: &'a Sharing<Var>,
    pub(crate) need: usize,
    pub(crate) clock: &'a E,
    pub(crate) timeout: Duration,
    pub(crate) rid: u64,
    pub(crate) epoch: u32,
    pub(crate) generation: u32,
    /// The points every gathered shard is verified against — the caller's blinded batch for
    /// [`RequestKind::Oprf`], or the single `H_seal(message)` for [`RequestKind::Handle`] /
    /// [`RequestKind::Entry`], which the gatherer derives from ITS OWN state exactly as each
    /// node derives it from theirs (the message itself never travels).
    pub(crate) blinded: &'a [Point<Suite>],
    /// What to fan out. The verification, collection and combine are identical either way.
    pub(crate) kind: RequestKind<'a>,
}

impl<S, E> GatherRound<'_, S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Clock + Spawner,
{
    /// Run the round to completion (or its deadline). Consumes `self`; dropping the round's
    /// `inbox` receiver on any exit path is what deregisters the round with the owning actor.
    #[tracing::instrument(
        skip_all,
        fields(
            rid = self.rid, epoch = self.epoch, generation = self.generation, need = self.need,
            n = self.blinded.len(), got = tracing::field::Empty
        )
    )]
    pub(crate) async fn run(self) -> Result<Vec<Point<Suite>>, OprfError> {
        let Self {
            sender,
            inbox,
            inbox_tx,
            me,
            local,
            m,
            sharing,
            need,
            clock,
            timeout,
            rid,
            epoch,
            generation,
            blinded,
            kind,
        } = self;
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
        // Compressed once, reused for BOTH the wire fan-out and (below) the in-process local
        // eval, so the local shard traverses the identical decode(S2)→multiply→compress path a
        // remote node runs.
        let points: Vec<PointBytes> = blinded.iter().map(compress_point).collect();
        // --- SELF-EXCLUSION ---
        // A p2p send addressed to ourselves is SILENTLY DISCARDED: this host is never in the
        // router's `connections` map (it records itself as `Address::Myself`/`Status::Inert`),
        // and the router has no `else` branch for an absent recipient. So if we are ourselves a
        // committee member, our own shard can NEVER arrive over the wire — it must be produced
        // in-process (below) and injected into this round's inbox. Excluding `me` from the
        // fan-out is also true when we hold no share for the pinned generation (`local` is
        // `None`): the frame would be dropped either way, and excluding it keeps the `dropped`
        // debug set from logging a phantom every round.
        // `me` is this host's identity, known independently of whether we hold a live share for
        // the pinned generation — so the exclusion holds in BOTH cases the comment above
        // describes. Deriving it from `local` instead would put our own PK back in the fan-out
        // exactly when we have no share (boot before the epoch goes Live, or a crossover where
        // the pinned generation is not yet in our ring), re-adding a recipient whose frame is
        // silently discarded and defeating the `sent.is_empty() && local.is_none()` fast-fail.
        let self_member = m.index_of.contains_key(me);
        let remote: Vec<PublicKey> = if self_member {
            m.endpoints.iter().filter(|e| *e != me).cloned().collect()
        } else {
            m.endpoints.clone()
        };
        // --- fan-out SEND instrumentation ---
        // Log, per round, WHICH committee node (by share index) the Q ("Evaluate") frame is
        // fanned out to and whether the p2p send layer ACCEPTED it. NOTE what `Sender::send`'s
        // returned set does and does NOT mean: it is the RATE-LIMIT-checked set only — `check()`
        // consults the per-peer quota and nothing else, so a peer we are NOT CONNECTED to is
        // still reported as accepted and is then dropped silently by the router. `n_dropped`
        // therefore measures local rate-limiting/backpressure, and is NOT a connectivity signal;
        // an absent shard with `n_dropped = 0` is the normal shape of a connectivity failure.
        // Timing the call surfaces a blocking/slow send.
        // The request frame differs per kind; everything after it — the local shard, the
        // collect loop, the per-shard verify, the combine — is shared verbatim.
        let request = match kind {
            RequestKind::Oprf => Frame::Evaluate {
                rid,
                epoch,
                generation,
                points: points.clone(),
            },
            RequestKind::Handle(ctx, pool_epoch, seal_id) => Frame::SignHandle {
                rid,
                epoch,
                generation,
                ctx: *ctx,
                pool_epoch,
                seal_id: *seal_id,
            },
            RequestKind::Entry(target) => Frame::SignEntry {
                rid,
                epoch,
                generation,
                target,
            },
        };
        let send_t0 = Instant::now();
        let sent = sender.send(Recipients::Some(remote.clone()), request.encode(), false);
        let send_ms = send_t0.elapsed().as_millis() as u64;
        // The per-index breakdown Vecs (incl. the O(n²) `dropped` set-difference) are built only
        // when `debug` is actually enabled — this runs on every hot-path round.
        if tracing::enabled!(tracing::Level::DEBUG) {
            let requested: Vec<u32> = remote
                .iter()
                .filter_map(|pk| m.index_of.get(pk).copied())
                .collect();
            let accepted: Vec<u32> = sent
                .iter()
                .filter_map(|pk| m.index_of.get(pk).copied())
                .collect();
            let dropped: Vec<u32> = requested
                .iter()
                .copied()
                .filter(|i| !accepted.contains(i))
                .collect();
            tracing::debug!(
                rid, epoch, generation, local = self_member,
                n_committee = m.endpoints.len(), n_accepted = accepted.len(), n_dropped = dropped.len(),
                requested = ?requested, accepted = ?accepted, dropped = ?dropped, send_ms,
                "gather fan-out Q: rate-limit admission (dropped = refused by the local rate limiter/backpressure; NOT a connectivity signal)"
            );
        }
        if sent.is_empty() && local.is_none() {
            return Err(OprfError::Transport(
                "no nodes accepted the evaluate request".into(),
            ));
        }
        let fanout_at = Instant::now();
        // --- IN-PROCESS SELF-SHARD ---
        // Our own shard, computed here and pushed into this round's inbox, replacing the
        // loopback dial the split node/gateway identities used to do. It re-enters the collect
        // loop through the identical path — authenticated by `from == me`, indexed via
        // `m.index_of`, deduped, decoded, batch-verified against `Y_{e,me}` — so the collect
        // loop below has ZERO special cases and the "every shard is verified" invariant stays
        // literal. Offloaded to the blocking pool (`.shared(true)`): the scalar-mult batch is
        // CPU-bound and must not park the cooperative worker driving this round. Detached (no
        // `await`) so the remote shards keep arriving while it computes; a failure to compute
        // simply means one fewer answerer, handled by the deadline like any silent node.
        if let Some(share) = local {
            let inbox_tx = inbox_tx.clone();
            let me = me.clone();
            drop(clock.child("local_eval").shared(true).spawn(move |_| async move {
                let eval_t0 = Instant::now();
                let evaluated = fp_node::evaluate_wire_with::<Suite, _>(&share, &points);
                let eval_ms = eval_t0.elapsed().as_millis() as u64;
                match evaluated {
                    Ok(shards) => {
                        tracing::debug!(rid, epoch, generation, points = points.len(), eval_ms, "local Evaluate: computed own shard batch in-process");
                        let frame = Frame::Shards {
                            rid,
                            node_id: shards.node_id,
                            generation,
                            shards: shards.shards.iter().map(compress_point).collect(),
                        }
                        .encode();
                        let _ = inbox_tx.unbounded_send((me, frame));
                    }
                    Err(e) => {
                        tracing::debug!(rid, epoch, generation, err = ?e, "local Evaluate: own shard batch rejected");
                    }
                }
            }));
        }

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
                    tracing::warn!(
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
            let Ok(Frame::Shards {
                rid: got_rid,
                generation: got_gen,
                shards,
                ..
            }) = Frame::decode(Copying(buf.as_ref()))
            else {
                continue;
            };
            if got_rid != rid || got_gen != generation || shards.len() != n {
                continue;
            }
            // Authenticate by the p2p sender; use ITS share index, never the self-reported id.
            let Some(&idx) = m.index_of.get(&from) else {
                continue;
            };
            if good.iter().any(|(i, _)| *i == idx) {
                continue;
            }
            // Record this node's shard-arrival latency (post fan-out) BEFORE the CPU-bound verify,
            // so `arrivals` measures response-arrival, not verify time.
            arrivals.push((idx, fanout_at.elapsed().as_millis() as u64));
            let Some(y) = m.keys_for(&kind).get(&idx) else {
                continue;
            };
            // Decode + S2-subgroup-check the raw shard bytes in parallel across cores (deferred
            // out of the codec). A malformed point drops the whole frame — the rejection the
            // codec used to do inline. Order-preserving, so shards[j] stays aligned to blinded[j].
            let Some(shards) = decode_points(&shards) else {
                continue;
            };
            // Per-shard verify against Y_{e,idx} on THIS round's blinded points — BATCHED into
            // ONE pairing (all n shards at once) instead of n. A faulty node's shards fail the
            // batch and are dropped. This is also the backstop that makes routing mistakes
            // harmless — a stale or mis-delivered shard (e.g. a late "S" for a since-reaped/
            // reused rid) is for different blinded points, so it fails here and never reaches
            // `good`. A fresh `csprng()` is drawn after the shards arrive (the node has committed
            // them) — the coefficients' unpredictability IS the batch's soundness argument.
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
                    let ok =
                        Suite::verify_shard_batch(&y_owned, &blinded_c, &shards, &mut csprng());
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
                .map(|(id, sh)| PartialSignature {
                    index: Participant::new(*id),
                    value: sh[j],
                })
                .collect();
            Suite::combine(sharing, &partials).map_err(|e| OprfError::Combine(format!("{e:?}")))
        };
        let combined: Result<Vec<Point<Suite>>, OprfError> = if n < fp_core::OPRF_PARALLEL_THRESHOLD
        {
            (0..n).map(combine_one).collect()
        } else {
            fp_core::oprf_pool()
                .map_collect_vec(0..n, combine_one)
                .into_iter()
                .collect()
        };
        // One line per successful gather round: the full CPU-vs-wait breakdown + per-node arrivals.
        // Per batch, so `debug` — the timeout above is the one that matters at the default level.
        tracing::Span::current().record("got", good.len());
        tracing::debug!(
            got = good.len(), need, arrivals = ?arrivals,
            wait_ms = wait_total.as_millis() as u64,
            verify_ms = verify_total.as_millis() as u64,
            combine_ms = combine_t0.elapsed().as_millis() as u64,
            total_ms = round_start.elapsed().as_millis() as u64,
            "gather round complete"
        );
        combined
    }
}
