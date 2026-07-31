//! Node-side Evaluate handler.

use std::collections::BTreeMap;
use std::time::Instant;

use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use fp_core::{EpochStatus, Share};
use fp_node::FpNode;

use crate::frame::{compress_point, Frame};
use crate::Suite;

/// Serve `Evaluate` for one committee node: receive requests, compute this
/// node's shards (S2-validating the blinded points), reply to the requester.
/// Runs until the receiver closes.
/// A control message to a running [`node_serve`] actor — the keyring lifecycle bridge. The
/// actor owns its keys, so it applies the verdict from its own loop with **no shared lock**.
pub enum NodeControl {
    /// Apply the consensus directory's WHOLE-MAP status verdicts (Pending→Live at window
    /// open; `Expired` erases the share — S4 forward secrecy). A held epoch MISSING from
    /// the map is treated as `Pending`, never `Expired` — a just-installed rollover share
    /// whose `Finalize` hasn't applied yet must not be erased (D4).
    ApplyStatuses { verdicts: BTreeMap<u32, EpochStatus> },
    /// Install a freshly-resharded share for `(epoch, generation)` into the live actor (a
    /// reshare round's output). One-shot — unlike `ApplyStatuses` it is NOT re-sent per ping,
    /// so the reshare driver must deliver it RELIABLY (not via the lossy status channel),
    /// else the node silently never holds that generation.
    InstallGeneration { epoch: u32, generation: u32, share: Share },
}

/// The control-channel buffer for [`node_serve`]. Verdicts are idempotent (latest status
/// wins), so a bounded, lossy channel suffices — a dropped stale verdict is re-sent on the
/// next height ping.
const NODE_CONTROL_CAPACITY: usize = 4;

/// A typed, cloneable mailbox to a running [`node_serve`] actor — the keyring lifecycle
/// surface (mirrors `fp-consensus`' `ApplierMailbox` idiom: callers use methods; the
/// [`NodeControl`] protocol stays an implementation detail of the handle + actor). The two
/// methods deliberately differ in delivery semantics — see each.
#[derive(Clone)]
pub struct NodeMailbox {
    sender: mpsc::Sender<NodeControl>,
}

impl NodeMailbox {
    /// Apply the consensus directory's whole-map status verdicts. **Lossy by design**:
    /// verdict maps are idempotent (latest wins) and re-sent on every height ping, so a
    /// full buffer just drops this one.
    pub fn apply_statuses(&mut self, verdicts: BTreeMap<u32, EpochStatus>) {
        let _ = self.sender.try_send(NodeControl::ApplyStatuses { verdicts });
    }

    /// Install a freshly-resharded share for `(epoch, generation)`. **Reliable** (awaits
    /// buffer space): unlike a status verdict this is one-shot — a drop would silently leave
    /// the node without that generation. `Err` ⇒ the node actor is gone (round must fail).
    pub async fn install_generation(&mut self, epoch: u32, generation: u32, share: Share) -> Result<(), ()> {
        use futures::SinkExt as _;
        self.sender
            .send(NodeControl::InstallGeneration { epoch, generation, share })
            .await
            .map_err(|_| ())
    }
}

/// Create the control mailbox for a [`node_serve`] actor: drive the keyring lifecycle
/// through the typed [`NodeMailbox`]; pass the receiver to `node_serve`.
pub fn node_control_channel() -> (NodeMailbox, mpsc::Receiver<NodeControl>) {
    let (sender, rx) = mpsc::channel(NODE_CONTROL_CAPACITY);
    (NodeMailbox { sender }, rx)
}

/// Apply a whole-map verdict to the node's keyring. The closure's default for a held epoch
/// MISSING from `verdicts` is `Pending` — NEVER `Expired` (D4): the verdict map only covers
/// finalized epochs, so a just-installed rollover share whose `Finalize` hasn't applied yet
/// would otherwise be erased before it could go Live. Returns the `(epoch, node_id)` pairs
/// erased (the `DestructionAck` feed).
fn apply_verdicts(node: &mut FpNode<Suite>, verdicts: &BTreeMap<u32, EpochStatus>) -> Vec<(u32, u32)> {
    node.apply_status(|e| verdicts.get(&e).copied().unwrap_or(EpochStatus::Pending))
}

/// The `Evaluate` actor: owns this node's [`FpNode`] and serves shard requests off the p2p
/// channel, while a `control` mailbox carries keyring status verdicts. `select_biased!` with
/// the eval branch FIRST means a ready shard request always wins the poll, so the p2p
/// `recv()` future is only ever dropped while pending (no request lost); status updates are
/// applied in the gaps between requests (they matter at boot, before any request flows).
///
/// Each `(epoch, node_id)` whose share a verdict ERASED is forwarded on `erased_tx` — the
/// feed the `DestructionAck` submitter drains (S4 §5.4). Callers that don't ack (tests)
/// may simply drop the receiver; the forward is fire-and-forget.
pub async fn node_serve<S, R>(
    mut sender: S,
    mut receiver: R,
    mut node: FpNode<Suite>,
    control: mpsc::Receiver<NodeControl>,
    erased_tx: mpsc::UnboundedSender<(u32, u32)>,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    let mut control = control.fuse();
    loop {
        futures::select_biased! {
            // Evaluate request: `evaluate_wire` fuses decode (S2 subgroup check) + the
            // shard multiply into one parallel pass across all cores.
            req = receiver.recv().fuse() => {
                let Ok((from, buf)) = req else { break };
                let Ok(Frame::Evaluate { rid, epoch, generation, points }) = Frame::decode(buf.as_ref()) else {
                    continue;
                };
                // Node-side Evaluate crypto: the `[s_{e,i}]·B` shard batch (fused parallel
                // decode + scalar-mult). Timing THIS isolates node-crypto cost from the
                // gateway-side gather wait — if `eval_ms` here is small but the gateway waits
                // long, the shards are computed fast and the delay is scheduling/network, not
                // node CPU.
                let eval_t0 = Instant::now();
                let evaluated = node.evaluate_wire(epoch, generation, &points);
                let eval_ms = eval_t0.elapsed().as_millis() as u64;
                if let Ok(shards) = evaluated {
                    tracing::debug!(rid, epoch, generation, points = points.len(), eval_ms, "node Evaluate: computed shard batch");
                    let resp = Frame::Shards {
                        rid,
                        node_id: shards.node_id,
                        generation,
                        shards: shards.shards.iter().map(compress_point).collect(),
                    }
                    .encode();
                    sender.send(Recipients::One(from), resp, false);
                } else {
                    tracing::debug!(rid, epoch, generation, points = points.len(), eval_ms, "node Evaluate: rejected (not live / bad point / unknown generation)");
                }
            }
            // Keyring lifecycle: the actor owns `node`, so it applies verdicts / installs
            // reshared shares directly. Once `control` closes, `select_biased!` skips it.
            ctrl = control.next() => {
                match ctrl {
                    Some(NodeControl::ApplyStatuses { verdicts }) => {
                        for (epoch, node_id) in apply_verdicts(&mut node, &verdicts) {
                            // Fire-and-forget, but observable: with no consumer (receiver
                            // dropped — deliberate in tests, a dead ack task in prod) this
                            // erasure's DestructionAck will never be submitted (S4).
                            if erased_tx.unbounded_send((epoch, node_id)).is_err() {
                                tracing::warn!(epoch, node_id, "erased-share feed has no consumer — DestructionAck not submitted");
                            }
                        }
                    }
                    Some(NodeControl::InstallGeneration { epoch, generation, share }) => {
                        // A reshare's new share for a Live epoch keeps its status
                        // (`or_insert` semantics — the passed Pending is ignored); a
                        // rollover's brand-new epoch is genuinely installed Pending and
                        // promoted Live by the next verdict at its `opens_day`.
                        node.install_epoch(epoch, generation, share, EpochStatus::Pending);
                    }
                    None => {}
                }
            }
        }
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
