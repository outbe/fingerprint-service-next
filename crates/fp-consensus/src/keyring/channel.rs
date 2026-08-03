//! The persistent keyring DKG channel: ONE real p2p channel registration serving many
//! serialized ceremony rounds, each handed a fresh `(Sender, RoundReceiver)` pair by
//! [`KeyringDkgChannel`] (a private `keyring_reader` actor owns the real receiver and
//! forwards into the current round's inbox).

use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{IoBuf, Spawner};
use futures::channel::mpsc as fmpsc;
use futures::{FutureExt, StreamExt};

/// One inbound p2p message on the keyring DKG channel: the authenticated sender + its payload.
type ChannelMessage = (PublicKey, IoBuf);

/// The keyring DKG channel is closed (the real p2p receiver ended or the reader stopped).
#[derive(Debug, thiserror::Error)]
#[error("keyring dkg channel closed")]
pub struct ChannelClosed;

/// A `commonware_p2p::Receiver` backed by an in-process inbox the persistent `keyring_reader`
/// forwards into — so each round gets a "fresh" receiver while ONE real channel receiver
/// is owned for the whole process. Forwards the untouched [`IoBuf`], so the ceremony's inner
/// reader decodes exactly as it would off the wire.
pub struct RoundReceiver {
    rx: fmpsc::UnboundedReceiver<ChannelMessage>,
}

impl std::fmt::Debug for RoundReceiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RoundReceiver")
    }
}

impl Receiver for RoundReceiver {
    type Error = ChannelClosed;
    type PublicKey = PublicKey;

    async fn recv(&mut self) -> Result<ChannelMessage, ChannelClosed> {
        self.rx.next().await.ok_or(ChannelClosed)
    }
}

/// The persistent reader actor: owns the real keyring-channel receiver and forwards every
/// message to the **current** round's inbox (swapped via `set_inbox`). Actor + channels, no
/// lock. Between rounds `current` is `None` and stray traffic is dropped; because rounds are
/// serialized and each lingers through its serve phase, no cross-round bleed reaches the next.
async fn keyring_reader<R>(
    mut receiver: R,
    mut set_inbox: fmpsc::UnboundedReceiver<fmpsc::UnboundedSender<ChannelMessage>>,
) where
    R: Receiver<PublicKey = PublicKey>,
{
    let mut current: Option<fmpsc::UnboundedSender<ChannelMessage>> = None;
    loop {
        futures::select_biased! {
            // Prefer a round swap so a new round's inbox is installed before its own traffic.
            inbox = set_inbox.next().fuse() => match inbox {
                Some(tx) => current = Some(tx),
                None => break, // driver dropped → done
            },
            msg = receiver.recv().fuse() => match msg {
                Ok(m) => {
                    if let Some(cur) = &current {
                        let _ = cur.unbounded_send(m);
                    }
                }
                Err(_) => break, // real p2p channel closed
            },
        }
    }
}

/// Owns a DKG channel for the process lifetime and hands each **serialized** round a fresh
/// `(Sender, RoundReceiver)`. The `Sender` is a cheap clone; the `RoundReceiver` is a fresh
/// inbox registered with the persistent `keyring_reader`. Public: the driver owns one over
/// `DKG_RESHARE_CHANNEL`, and cold boot owns one over `DKG_CHANNEL` for its up-to-four
/// serialized gen-0 rounds (D5) — a ceremony consumes a receiver per round, and each real
/// channel is registered exactly once.
pub struct KeyringDkgChannel<S> {
    sender: S,
    set_inbox: fmpsc::UnboundedSender<fmpsc::UnboundedSender<ChannelMessage>>,
}

impl<S> KeyringDkgChannel<S>
where
    S: Sender<PublicKey = PublicKey>,
{
    /// Spawn the persistent reader over the real `(sender, receiver)`; returns the channel.
    pub fn new<R, E>(ctx: &E, sender: S, receiver: R) -> Self
    where
        R: Receiver<PublicKey = PublicKey>,
        E: Spawner,
    {
        // UNBOUNDED: carries one inbox-swap message per serialized round (~1 msg/round), so
        // occupancy is effectively ≤ 1.
        let (set_inbox, set_rx) = fmpsc::unbounded();
        // Detached child of the caller's context: lives across rounds (unlike the ceremony's
        // own inner reader, which is torn down each round). It stops when the owner drops.
        drop(ctx.child("keyring_reader").spawn(move |_| keyring_reader(receiver, set_rx)));
        Self { sender, set_inbox }
    }

    /// A fresh channel for the next round: clone the sender, install a new inbox with the reader.
    pub fn round(&mut self) -> (S, RoundReceiver) {
        // UNBOUNDED: one round's DKG frames, already rate-bounded upstream by the p2p layer
        // (`fp_types::DKG_QUOTA_PER_S` = 1024/s + `fp_types::BACKLOG` = 256 per channel) and
        // drained for at most one round's phase deadlines before the inbox is swapped out.
        let (tx, rx) = fmpsc::unbounded();
        let _ = self.set_inbox.unbounded_send(tx);
        (self.sender.clone(), RoundReceiver { rx })
    }
}
