//! Node-side Evaluate handler.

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
    /// Apply an epoch's consensus-directory status (Pending→Live at window open; `Expired`
    /// erases the share — S4 forward secrecy).
    ApplyStatus { epoch: u32, status: EpochStatus },
    /// Install a freshly-resharded share for `(epoch, generation)` into the live actor (a
    /// reshare round's output). One-shot — unlike `ApplyStatus` it is NOT re-sent per ping,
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
    /// Apply an epoch's consensus-directory status verdict. **Lossy by design**: verdicts
    /// are idempotent (latest wins) and re-sent on every height ping, so a full buffer just
    /// drops this one.
    pub fn apply_status(&mut self, epoch: u32, status: EpochStatus) {
        let _ = self.sender.try_send(NodeControl::ApplyStatus { epoch, status });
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

/// The `Evaluate` actor: owns this node's [`FpNode`] and serves shard requests off the p2p
/// channel, while a `control` mailbox carries keyring status verdicts. `select_biased!` with
/// the eval branch FIRST means a ready shard request always wins the poll, so the p2p
/// `recv()` future is only ever dropped while pending (no request lost); status updates are
/// applied in the gaps between requests (they matter at boot, before any request flows).
pub async fn node_serve<S, R>(
    mut sender: S,
    mut receiver: R,
    mut node: FpNode<Suite>,
    control: mpsc::Receiver<NodeControl>,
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
                    Some(NodeControl::ApplyStatus { epoch, status }) => {
                        node.apply_status(|e| if e == epoch { status } else { EpochStatus::Pending });
                    }
                    Some(NodeControl::InstallGeneration { epoch, generation, share }) => {
                        // A reshare's new share; the epoch is already Live, so `or_insert`
                        // preserves its status (the passed Pending is ignored).
                        node.install_epoch(epoch, generation, share, EpochStatus::Pending);
                    }
                    None => {}
                }
            }
        }
    }
}
