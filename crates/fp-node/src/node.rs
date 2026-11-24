//! FS data-plane node — the `Evaluate` surface (spec-0004 §6, `FingerprintData`).
//!
//! A committee node holds its per-epoch OPRF share of `k_e` and, given blinded
//! points for a **LIVE** epoch, returns the shards `σ_{i,j} = [s_{e,i}]B_j`
//! (via the suite's [`node_eval`](fp_core::FpSuite::node_eval)). It only ever
//! sees **blinded** points (S2) and never reconstructs `k_e`. Beside it, for the
//! same `(epoch, generation)`, it holds its share of the attestation key `s_e` —
//! the one seal handles and epoch entries are signed with, never evaluated.
//!
//! **Validation (S2).** Each wire point is decoded through commonware's `G1`
//! reader, which rejects non-canonical encodings, off-curve points, small-
//! subgroup points, and the identity — exactly the spec's "non-canonical /
//! not-on-curve / not-in-subgroup" rejection. The epoch must be `Live`.

use core::marker::PhantomData;
use std::collections::BTreeMap;

use commonware_codec::{Copying, DecodeExt};
use commonware_parallel::{Rayon, Strategy};
use fp_core::{EpochStatus, FpSuite, Point, Share};

use crate::error::NodeError;

/// Below this batch size, evaluate serially — for a tiny batch the rayon dispatch
/// overhead exceeds the per-point scalar-mult, so parallelism would be a net loss.
const PARALLEL_THRESHOLD: usize = 64;

/// Default number of reshare generations of an epoch's share a node retains, when the node
/// is built with [`FpNode::new`]. Must be ≥ the gateway's `active_generations` so a round
/// pinned to generation `g` still finds this node's share after a reshare advances the ring
/// (else the node is simply not selected). A non-default `N = active_generations` is threaded
/// in via [`FpNode::with_generations_retained`], keeping all three retention windows (this
/// ring, the directory's `keep_generations`, and the gateway's `active_generations`) aligned.
pub const DEFAULT_GENERATIONS_RETAINED: usize = 3;

/// The shard scalar-mult pool. Each `[s_{e,i}]B_j` is an independent point
/// multiplication, so a batch is embarrassingly parallel. Delegates to the single
/// process-wide [`fp_core::oprf_pool`] so the node and the co-located front-door/gateway
/// share ONE rayon pool (a second pool would oversubscribe cores).
fn shard_pool() -> &'static Rayon {
    fp_core::oprf_pool()
}

/// One node's key material for a single epoch: a ring of the last
/// [`generations_retained`](FpNode::with_generations_retained) reshare generations' shares
/// (each `s_{e,g,i}` is a fresh polynomial for the same `k_e`), plus the epoch-level status
/// (`PK_e`/window/liveness are generation-invariant).
struct EpochKey {
    /// The OPRF shares (`k_e`), by generation.
    shares: BTreeMap<u32, Share>,
    /// The attestation shares (`s_e`), by generation — installed beside the OPRF share of
    /// the same generation and pruned with it.
    att_shares: BTreeMap<u32, Share>,
    status: EpochStatus,
}

/// A node's evaluation result for one request: the node's participant index
/// (`node_id`) and one shard per blinded point, aligned to request order.
pub struct Shards<S: FpSuite> {
    /// The responding node's participant index for this epoch.
    pub node_id: u32,
    /// `σ_{i,j} = [s_{e,i}]B_j`, one per requested blinded point.
    pub shards: Vec<Point<S>>,
}

/// A committee node holding per-epoch shares; serves the `Evaluate` data plane.
/// Consensus-free and stateless across requests (spec-0004 O2): a shard is a
/// pure function of `(share, B_j)`.
pub struct FpNode<S: FpSuite> {
    keys: BTreeMap<u32, EpochKey>,
    /// How many reshare generations of each epoch this node's ring keeps (`N`, aligned to the
    /// gateway's `active_generations` and the directory's `keep_generations`).
    generations_retained: usize,
    _marker: PhantomData<S>,
}

impl<S: FpSuite> Default for FpNode<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S: FpSuite> FpNode<S> {
    /// A node holding no epoch keys, retaining the [`DEFAULT_GENERATIONS_RETAINED`] most recent
    /// reshare generations per epoch.
    pub fn new() -> Self {
        Self::with_generations_retained(DEFAULT_GENERATIONS_RETAINED)
    }

    /// A node holding no epoch keys, retaining the last `n` reshare generations per epoch
    /// (`≥ 1`). Set `n = active_generations` so the node ring keeps exactly as many generations
    /// as the gateway pins and the directory publishes — the reshare crossover relies on all
    /// three windows staying aligned.
    pub fn with_generations_retained(n: usize) -> Self {
        Self {
            keys: BTreeMap::new(),
            generations_retained: n.max(1),
            _marker: PhantomData,
        }
    }

    /// The reshare generations this node currently holds for `epoch`, ascending (empty if the
    /// epoch is not installed). At most [`generations_retained`](FpNode::with_generations_retained).
    pub fn retained_generations(&self, epoch: u32) -> Vec<u32> {
        self.keys
            .get(&epoch)
            .map(|k| k.shares.keys().copied().collect())
            .unwrap_or_default()
    }

    /// Install this node's share for `(epoch, generation)`. The initial `status` applies
    /// only on the epoch's FIRST install (generation 0 from the DKG); a later reshare
    /// install (a new generation) PRESERVES the epoch's driven status — it does not regress
    /// `Live` back to the passed value. Keeps the last
    /// [`generations_retained`](FpNode::with_generations_retained) generations.
    pub fn install_epoch(
        &mut self,
        epoch: u32,
        generation: u32,
        share: Share,
        status: EpochStatus,
    ) {
        // STATED GUARD (docs/engine-state-machine.md §2.3 reversibility table): `or_insert`
        // takes the passed `status` only when the epoch is NOT yet held — an install into an
        // already-held epoch must never regress its driven status (the eval actor always
        // passes `Pending` here, so a reshare generation landing in a Live epoch would
        // otherwise silently stop it serving until the next verdict tick). Pinned by
        // `install_into_live_never_regresses_to_pending` in `tests/node.rs`.
        let key = self.keys.entry(epoch).or_insert(EpochKey {
            shares: BTreeMap::new(),
            att_shares: BTreeMap::new(),
            status,
        });
        key.shares.insert(generation, share);
        // Keep only the last N generations — a superseded share's secret scalar zeroizes on
        // drop (intra-epoch forward secrecy, the point of proactive resharing).
        while key.shares.len() > self.generations_retained {
            let oldest = *key.shares.keys().next().expect("non-empty after insert");
            key.shares.remove(&oldest);
            key.att_shares.remove(&oldest);
        }
    }

    /// Install this node's **attestation** share for `(epoch, generation)` beside the OPRF
    /// share installed by [`install_epoch`](Self::install_epoch) — which must come first: the
    /// epoch's status and retention are the OPRF ring's, and an attestation share for a
    /// generation the ring does not hold is dropped. A node without one for a generation
    /// answers no handle or epoch-entry request for it, exactly as a node without the OPRF
    /// share answers no `Evaluate`.
    pub fn install_att_share(&mut self, epoch: u32, generation: u32, att_share: Share) {
        if let Some(key) = self.keys.get_mut(&epoch) {
            if key.shares.contains_key(&generation) {
                key.att_shares.insert(generation, att_share);
            }
        }
    }

    /// Transition an installed epoch's status (open → `Live`, retire → `Expired`).
    pub fn set_status(&mut self, epoch: u32, status: EpochStatus) -> Result<(), NodeError> {
        self.keys
            .get_mut(&epoch)
            .map(|k| k.status = status)
            .ok_or(NodeError::UnknownEpoch(epoch))
    }

    /// Securely drop an expired epoch's share — S4 forward secrecy: after
    /// `e_end + W` the node erases `s_{e,i}` so a later compromise can't recover
    /// a destroyed `k_e`.
    pub fn forget_epoch(&mut self, epoch: u32) {
        self.keys.remove(&epoch);
    }

    /// Whether `epoch` is installed and `Live`.
    pub fn is_live(&self, epoch: u32) -> bool {
        matches!(self.keys.get(&epoch), Some(k) if k.status == EpochStatus::Live)
    }

    /// Sync every held epoch to the directory's authoritative status, completing
    /// the key lifecycle (spec-0004 §4). `status_of` is the directory's verdict
    /// for an epoch as of the current day — typically
    /// `|e| dir.status(e, day).unwrap_or(EpochStatus::Expired)`.
    ///
    /// A held epoch reported [`Expired`](EpochStatus::Expired) has its share
    /// **erased** ([`forget_epoch`](FpNode::forget_epoch), S4 forward secrecy) —
    /// the secret is destroyed even though the directory keeps a public
    /// tombstone for clean `EXPIRED` replies. Others are transitioned in place
    /// (e.g. `Pending → Live` at open). Returns the `(epoch, node_id)` pairs
    /// erased this sync — the basis for a node's `DestructionAck` (spec-0004 §5),
    /// which must name the confirming participant index. The index is captured
    /// **before** `forget_epoch` runs: erasure destroys the share, and the index
    /// lives inside it.
    pub fn apply_status<F: Fn(u32) -> EpochStatus>(&mut self, status_of: F) -> Vec<(u32, u32)> {
        let held: Vec<u32> = self.keys.keys().copied().collect();
        let mut erased = Vec::new();
        for epoch in held {
            match status_of(epoch) {
                EpochStatus::Expired => {
                    // Capture the participant index while the share still exists (a held
                    // epoch always has ≥ 1 generation, so this cannot fail).
                    if let Ok(node_id) = self.node_id(epoch) {
                        erased.push((epoch, node_id));
                    }
                    self.forget_epoch(epoch);
                }
                live_or_pending => {
                    if let Some(key) = self.keys.get_mut(&epoch) {
                        key.status = live_or_pending;
                    }
                }
            }
        }
        erased
    }

    /// The node's participant index (`node_id`) for an installed `epoch` — committee-stable
    /// across reshare generations, so read from the newest generation's share.
    pub fn node_id(&self, epoch: u32) -> Result<u32, NodeError> {
        let share = self
            .epoch_key(epoch)?
            .shares
            .values()
            .next_back()
            .ok_or(NodeError::UnknownEpoch(epoch))?;
        Ok(share.index.get())
    }

    fn epoch_key(&self, epoch: u32) -> Result<&EpochKey, NodeError> {
        self.keys.get(&epoch).ok_or(NodeError::UnknownEpoch(epoch))
    }

    /// The share for `(epoch, generation)` if the epoch is `Live` and that generation is
    /// held. A node lacking the pinned generation errors [`UnknownGeneration`](NodeError::UnknownGeneration)
    /// and is simply not selected — never corrupting the round with a wrong-polynomial shard.
    fn live_share(&self, epoch: u32, generation: u32) -> Result<&Share, NodeError> {
        let key = self.epoch_key(epoch)?;
        if key.status != EpochStatus::Live {
            return Err(NodeError::EpochNotLive(epoch));
        }
        key.shares
            .get(&generation)
            .ok_or(NodeError::UnknownGeneration(epoch, generation))
    }

    /// An **owned** clone of the share for `(epoch, generation)`, subject to the identical
    /// liveness/generation checks as [`live_share`](FpNode::live_share). For a caller that
    /// must take the share *out* of the keyring's borrow — the merged Evaluate actor looks
    /// the share up on its loop and then hands it to an offloaded task, so it cannot hold a
    /// `&Share` across the spawn. The clone is a scalar copy; the original still zeroizes on
    /// eviction, and the clone lives only for the one batch it evaluates.
    pub fn live_share_cloned(&self, epoch: u32, generation: u32) -> Result<Share, NodeError> {
        self.live_share(epoch, generation).cloned()
    }

    /// An **owned** clone of the attestation share for `(epoch, generation)`, under the same
    /// liveness/generation checks as [`live_share_cloned`](FpNode::live_share_cloned) — what
    /// a node signs a seal handle or an epoch entry with.
    pub fn live_att_share_cloned(&self, epoch: u32, generation: u32) -> Result<Share, NodeError> {
        let key = self.epoch_key(epoch)?;
        if key.status != EpochStatus::Live {
            return Err(NodeError::EpochNotLive(epoch));
        }
        key.att_shares
            .get(&generation)
            .cloned()
            .ok_or(NodeError::UnknownGeneration(epoch, generation))
    }

    /// Evaluate already-decoded blinded points for a `Live` epoch → shards.
    /// Callers handling untrusted wire bytes should use
    /// [`evaluate_wire`](FpNode::evaluate_wire), which decodes (and thereby
    /// validates) the points first.
    pub fn evaluate(
        &self,
        epoch: u32,
        generation: u32,
        blinded: &[Point<S>],
    ) -> Result<Shards<S>, NodeError> {
        let share = self.live_share(epoch, generation)?;
        // Shards are independent, so a batch is embarrassingly parallel — spread it
        // across all cores (`map_collect_vec` preserves request order). Small batches
        // stay serial to dodge the thread-dispatch overhead.
        let shards = if blinded.len() < PARALLEL_THRESHOLD {
            blinded
                .iter()
                .map(|b| S::node_eval(share, b).value)
                .collect()
        } else {
            shard_pool().map_collect_vec(blinded.iter(), |b| S::node_eval(share, b).value)
        };
        Ok(Shards {
            node_id: share.index.get(),
            shards,
        })
    }

    /// Evaluate **wire** blinded points (compressed-G1 bytes) for a `Live` epoch.
    /// Each point is decoded through commonware's validating reader, enforcing S2
    /// (canonical, on-curve, **in-subgroup**, non-infinity); a single bad point fails
    /// the whole batch with its request index. The epoch is checked first, so a
    /// non-live request is rejected without any decoding.
    ///
    /// Decode (the dominant cost — that S2 subgroup check) is **fused with the shard
    /// scalar-mult in one parallel pass across all cores**, so validation parallelizes
    /// too, not just the multiply. Order-preserving; small batches stay serial.
    pub fn evaluate_wire<B: AsRef<[u8]> + Sync>(
        &self,
        epoch: u32,
        generation: u32,
        blinded: &[B],
    ) -> Result<Shards<S>, NodeError> {
        let share = self.live_share(epoch, generation)?;
        evaluate_wire_with(share, blinded)
    }
}

/// Evaluate **wire** blinded points with an already-resolved `share` — the body of
/// [`FpNode::evaluate_wire`], factored out so a caller that holds only the share (having
/// resolved it earlier, e.g. on an actor loop before offloading the CPU work) runs the
/// *identical* code path.
///
/// Each point is decoded through commonware's validating reader, enforcing S2 (canonical,
/// on-curve, **in-subgroup**, non-infinity); a single bad point fails the whole batch with
/// its request index. Decode (the dominant cost — that S2 subgroup check) is **fused with
/// the shard scalar-mult in one parallel pass across all cores**, so validation parallelizes
/// too, not just the multiply. Order-preserving; small batches stay serial.
pub fn evaluate_wire_with<S: FpSuite, B: AsRef<[u8]> + Sync>(
    share: &Share,
    blinded: &[B],
) -> Result<Shards<S>, NodeError> {
    let eval_one = |(i, b): (usize, &B)| -> Result<Point<S>, NodeError> {
        let p = <Point<S>>::decode(Copying(b.as_ref()))
            .map_err(|e| NodeError::InvalidPoint(i, format!("{e:?}")))?;
        Ok(S::node_eval(share, &p).value)
    };
    let results: Vec<Result<Point<S>, NodeError>> = if blinded.len() < PARALLEL_THRESHOLD {
        blinded.iter().enumerate().map(eval_one).collect()
    } else {
        shard_pool().map_collect_vec(blinded.iter().enumerate(), eval_one)
    };
    let shards = results.into_iter().collect::<Result<Vec<_>, _>>()?;
    Ok(Shards {
        node_id: share.index.get(),
        shards,
    })
}
