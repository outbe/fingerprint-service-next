//! Client tier (the OPRF client / gRPC front door's backend).
//!
//! **Test-support.** The remote-`"C"` topology this client drives (a share-less front door
//! sending its blinded batch to one serving host's `Combine`) is exercised only by tests
//! (`tests.rs` here, fp-grpc's `p2p_wiring`); production front doors gather in-process via
//! [`DirectGateway`](crate::DirectGateway).

use std::time::Duration;

use ark_bn254::Fr;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::{Clock, Spawner};
use fp_core::oprf::{blind_batch, unblind_finalize};
use fp_core::{csprng, FpSuite, GroupKey, Point};
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use crate::frame::Frame;
use crate::{OprfError, Suite};

/// A request to the [`GatewayClient`]'s actor. Callers use
/// [`GatewayClient::fingerprint_batch`].
pub enum FrontdoorMessage {
    /// A `Combine` round request: the blinded batch plus the round's reply slot.
    Combine {
        blinded: Vec<Point<Suite>>,
        reply: futures::channel::oneshot::Sender<Result<Vec<Point<Suite>>, OprfError>>,
    },
}

/// The OPRF client that drives the committee **through a gateway**: it blinds,
/// sends the blinded batch to one gateway's `Combine`, **verifies the returned
/// `σ` against `PK_e`** (the trust anchor — a faulty/malicious gateway is caught
/// here), then unblinds and finalizes. Its inherent
/// [`fingerprint_batch`](Self::fingerprint_batch) mirrors
/// [`DirectGateway`](crate::DirectGateway)'s, so the gRPC front door wraps either
/// one identically.
///
/// The handle is a plain cloneable mailbox: a spawned **actor owns the `(sender,
/// receiver)` channel pair** and serves one round at a time (the same one-in-flight
/// serialization the old channel `Mutex` enforced, expressed as single-owner actor +
/// mailbox per the house rule). Blind/unblind (per-request CPU) stay on the caller's task.
// TODO(epoch-rollover): still single-epoch pinned (`epoch`/`pk_e`). Only the test-only
// remote-`"C"` topology uses this client; the in-process `DirectGateway` path is multi-epoch.
#[derive(Clone)]
pub struct GatewayClient {
    epoch: u32,
    requests: mpsc::UnboundedSender<FrontdoorMessage>,
}

impl GatewayClient {
    /// Spawn the client actor for `epoch`, reaching `gateway` through `(sender, receiver)`
    /// and verifying combined points against `pk_e`; `timeout` bounds each round trip.
    /// Returns the cloneable handle. The actor runs until every handle is dropped.
    #[allow(clippy::too_many_arguments)]
    pub fn start<S, R, E>(
        context: E,
        epoch: u32,
        pk_e: GroupKey<Suite>,
        gateway: PublicKey,
        timeout: Duration,
        sender: S,
        receiver: R,
    ) -> Self
    where
        S: Sender<PublicKey = PublicKey>,
        R: Receiver<PublicKey = PublicKey>,
        E: Spawner + Clock,
    {
        // Request mailbox — unbounded; the serial actor is the effective bound: rounds are
        // served one at a time and every caller awaits its oneshot reply, so depth tracks
        // the number of concurrent callers, not an unconsumed queue.
        let (requests, requests_rx) = mpsc::unbounded();
        // Detached (`Handle` has no abort-on-drop): the actor exits when the request
        // stream closes (all handles dropped) or the p2p channel dies.
        drop(context.child("gw_client").spawn(move |ctx| {
            gateway_client_actor(
                ctx,
                epoch,
                pk_e,
                gateway,
                timeout,
                sender,
                receiver,
                requests_rx,
            )
        }));
        Self { epoch, requests }
    }
}

/// The [`GatewayClient`] actor body: sole owner of the node-facing `(sender, receiver)`,
/// serving `Combine` rounds serially off its mailbox.
#[allow(clippy::too_many_arguments)]
async fn gateway_client_actor<S, R, E>(
    clock: E,
    epoch: u32,
    pk_e: GroupKey<Suite>,
    gateway: PublicKey,
    timeout: Duration,
    mut sender: S,
    mut receiver: R,
    mut requests: mpsc::UnboundedReceiver<FrontdoorMessage>,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Clock,
{
    let mut req_id = 0u64;
    while let Some(FrontdoorMessage::Combine { blinded, reply }) = requests.next().await {
        req_id += 1;
        let result = combine_round(
            &clock,
            epoch,
            &pk_e,
            &gateway,
            timeout,
            &mut sender,
            &mut receiver,
            req_id,
            &blinded,
        )
        .await;
        let _ = reply.send(result); // a cancelled caller just drops its receiver
    }
}

/// One gateway `Combine` round: send the blinded batch, await THIS round's reply (by `rid`),
/// verify the returned `σ` against `PK_e`.
#[allow(clippy::too_many_arguments)]
async fn combine_round<S, R, E>(
    clock: &E,
    epoch: u32,
    pk_e: &GroupKey<Suite>,
    gateway: &PublicKey,
    timeout: Duration,
    sender: &mut S,
    receiver: &mut R,
    req_id: u64,
    blinded: &[Point<Suite>],
) -> Result<Vec<Point<Suite>>, OprfError>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Clock,
{
    let n = blinded.len();
    let sent = sender.send(
        Recipients::One(gateway.clone()),
        Frame::Combine {
            rid: req_id,
            epoch,
            points: blinded.to_vec(),
        }
        .encode(),
        false,
    );
    if sent.is_empty() {
        return Err(OprfError::Transport("gateway unreachable".into()));
    }

    let deadline = clock.sleep(timeout).fuse();
    futures::pin_mut!(deadline);
    loop {
        let (from, buf) = futures::select! {
            _ = deadline => return Err(OprfError::Transport("gateway did not respond before deadline".into())),
            msg = receiver.recv().fuse() => msg.map_err(|e| OprfError::Transport(format!("{e:?}")))?,
        };
        if from != *gateway {
            continue; // only trust the configured gateway
        }
        match Frame::decode(buf.as_ref()) {
            // Only the reply to THIS request (by rid) counts.
            Ok(Frame::Failed { rid }) if rid == req_id => {
                return Err(OprfError::Transport(
                    "gateway could not gather a quorum".into(),
                ));
            }
            Ok(Frame::Combined { rid, sigmas }) if rid == req_id && sigmas.len() == n => {
                // Trust anchor: σ_j MUST verify e(σ_j,g₂)==e(B_j,PK_e); the untrusted
                // gateway cannot forge a valid combined point.
                if !Suite::verify_combined_batch(pk_e, blinded, &sigmas, &mut csprng()) {
                    return Err(OprfError::VerificationFailed);
                }
                return Ok(sigmas);
            }
            _ => continue,
        }
    }
}

impl GatewayClient {
    /// Fingerprint a batch of canonical preimages keyed by `epoch` to their `F` values.
    /// One OPRF round through the configured gateway's `Combine`.
    pub async fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<Fr>, OprfError> {
        let (blinded, rhos) = blind_batch(&preimages);
        let combined = self.evaluate(epoch, blinded).await?;
        unblind_finalize(&combined, &rhos).map_err(|e| OprfError::Finalize(format!("{e:?}")))
    }

    /// Evaluate already-blinded points through the configured gateway's `Combine`; the actor
    /// verifies the result against `PK_e`.
    pub async fn evaluate(
        &self,
        epoch: u32,
        blinded: Vec<Point<Suite>>,
    ) -> Result<Vec<Point<Suite>>, OprfError> {
        if epoch != self.epoch {
            return Err(OprfError::UnknownEpoch(epoch));
        }
        let (tx, rx) = futures::channel::oneshot::channel();
        self.requests
            .unbounded_send(FrontdoorMessage::Combine { blinded, reply: tx })
            .map_err(|_| OprfError::Transport("gateway client actor closed".into()))?;
        rx.await
            .map_err(|_| OprfError::Transport("gateway client actor closed".into()))?
    }
}
