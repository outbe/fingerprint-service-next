//! The persistent keyring DKG channel: ONE real p2p channel registration (`DKG_CHANNEL`,
//! id 0 — every ceremony rides it since the Phase 6 0+10 merge) serving many serialized
//! ceremony rounds, each handed a fresh **round-tagged** `(TaggedSender, RoundReceiver)`
//! pair by [`KeyringDkgChannel`] (a private `keyring_reader` actor owns the real receiver
//! and forwards into the current round's inbox).
//!
//! ## Cross-round isolation — what is verified, and why the tag exists
//!
//! Rounds are serialized within a driver, but ACROSS nodes rounds skew (ping/spawn skew;
//! at boot, a node can still be mid `key_round(e, 0)` while a faster peer already deals
//! `key_round(e+1, 0)` on the same channel). What the ceremony itself rejects — verified
//! against commonware-cryptography 2026.7 `feldman_desmedt`:
//!
//! - **Player acks** (`"A"`): signed over the round transcript (`Info::new` commits
//!   `namespace ‖ round ‖ previous ‖ dealers ‖ players`; `transcript_for_ack`), and
//!   `Dealer::receive_player_ack` verifies that signature — a wrong-round ack is refused.
//! - **Dealer logs** (`"L"`, and `"R"` fetch replies): signed over `transcript_for_log`;
//!   `SignedDealerLog::check(&info)` fails for any other round, so the gather and
//!   fetch-verify paths drop them.
//! - **Deals** (`"P"` pub / `"V"` priv): **nothing rejects them.** Deals carry NO signature
//!   (their authenticity is the authenticated p2p link), and for a fresh-key round
//!   (`previous = None` — every gen-0 boot and rollover round) `Player::dealer_message`
//!   validates only the commitment degree and the share-vs-commitment consistency, both of
//!   which a well-formed deal from a committee member's OTHER fresh round satisfies. The
//!   damage is real: the player mis-acks the stale deal (harmless — that ack then fails the
//!   dealer's transcript check) but also marks that dealer *done* for the current round, so
//!   the dealer's REAL deal is ignored, the player degrades to a reveal in its log, and
//!   with the boot rounds' full-coverage `min_acks` gate armed the round refuses and
//!   retries — cross-node skew becomes a liveness leak. (Reshare rounds are narrower:
//!   `previous` pins the deal's constant term to the prior output, so only same-chain
//!   confusion is even representable — but boot/rollover rounds are exactly the ones that
//!   share this channel cold.)
//!
//! Hence the explicit tag: every frame a round sends is prefixed with its 8-byte
//! big-endian round id (the packed [`fp_types::key_round`]`(epoch, generation)` — D1, so
//! ids never collide across epochs/generations), and the reader admits a frame into the
//! current round's inbox only when the tag matches, stripping it before the ceremony's
//! decoder sees the bytes. Wrong-round frames — including the unsigned deals above — die
//! at the reader. Fresh-genesis wire note: the prefix is part of the Phase 6 channel-merge
//! break (no fleet, no compat shim).

use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{CheckedSender, LimitedSender, Receiver, Recipients, Sender};
use commonware_runtime::{IoBuf, IoBufs, Spawner};
use futures::channel::mpsc as fmpsc;
use futures::{FutureExt, StreamExt};
use std::time::SystemTime;

/// One inbound p2p message on the keyring DKG channel: the authenticated sender + its payload.
type ChannelMessage = (PublicKey, IoBuf);

/// The length of the round tag prefixed to every keyring-channel frame: the 8-byte
/// big-endian [`fp_types::key_round`]`(epoch, generation)` id.
pub const ROUND_TAG_LEN: usize = 8;

/// The keyring DKG channel is closed (the real p2p receiver ended or the reader stopped).
#[derive(Debug, thiserror::Error)]
#[error("keyring dkg channel closed")]
pub struct ChannelClosed;

/// A `commonware_p2p::Receiver` backed by an in-process inbox the persistent `keyring_reader`
/// forwards into — so each round gets a "fresh" receiver while ONE real channel receiver
/// is owned for the whole process. The reader admits only frames tagged with this round's id
/// and strips the tag, so the ceremony's inner reader decodes exactly the [`IoBuf`] it would
/// have seen off a dedicated wire.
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

/// The per-round sender: a cheap clone of the real channel sender that prefixes every
/// outgoing frame with its round's 8-byte tag (zero-copy — the tag rides as its own chunk).
/// `Sender` comes via the blanket `LimitedSender → Sender` impl.
#[derive(Clone, Debug)]
pub struct TaggedSender<S> {
    inner: S,
    tag: [u8; ROUND_TAG_LEN],
}

impl<S> LimitedSender for TaggedSender<S>
where
    S: LimitedSender<PublicKey = PublicKey>,
{
    type PublicKey = PublicKey;
    type Checked<'a>
        = TaggedChecked<S::Checked<'a>>
    where
        Self: 'a;

    fn check(&mut self, recipients: Recipients<PublicKey>) -> Result<Self::Checked<'_>, SystemTime> {
        let tag = self.tag;
        self.inner.check(recipients).map(|inner| TaggedChecked { inner, tag })
    }
}

/// The checked half of [`TaggedSender`]: prepends the round tag at the actual send.
pub struct TaggedChecked<C> {
    inner: C,
    tag: [u8; ROUND_TAG_LEN],
}

impl<C: CheckedSender> CheckedSender for TaggedChecked<C> {
    type PublicKey = C::PublicKey;

    fn recipients(&self) -> Vec<Self::PublicKey> {
        self.inner.recipients()
    }

    fn send(self, message: impl Into<IoBufs> + Send, priority: bool) -> Unreliable<Feedback> {
        let payload: IoBufs = message.into();
        let framed = IoBufs::from(vec![IoBuf::from(self.tag.to_vec()), payload.coalesce()]);
        self.inner.send(framed, priority)
    }
}

/// The persistent reader actor: owns the real keyring-channel receiver and forwards every
/// **current-round-tagged** message (tag stripped) to the current round's inbox (swapped,
/// with its round id, via `set_inbox`). Actor + channels, no lock. Between rounds `current`
/// is `None` and all traffic is dropped; a frame whose tag names any OTHER round is dropped
/// too — that filter, not the ceremony's signature checks, is what rejects wrong-round
/// deals (see the module doc).
async fn keyring_reader<R>(
    mut receiver: R,
    mut set_inbox: fmpsc::UnboundedReceiver<(u64, fmpsc::UnboundedSender<ChannelMessage>)>,
) where
    R: Receiver<PublicKey = PublicKey>,
{
    let mut current: Option<(u64, fmpsc::UnboundedSender<ChannelMessage>)> = None;
    loop {
        futures::select_biased! {
            // Prefer a round swap so a new round's inbox is installed before its own traffic.
            inbox = set_inbox.next().fuse() => match inbox {
                Some(entry) => current = Some(entry),
                None => break, // driver dropped → done
            },
            msg = receiver.recv().fuse() => match msg {
                Ok((from, buf)) => {
                    let Some((round, cur)) = &current else { continue };
                    if buf.len() < ROUND_TAG_LEN {
                        continue; // malformed (shorter than the tag): drop
                    }
                    let tag = u64::from_be_bytes(
                        buf.as_ref()[..ROUND_TAG_LEN].try_into().expect("tag is 8 bytes"),
                    );
                    if tag != *round {
                        tracing::debug!(
                            frame_round = tag,
                            current_round = round,
                            "keyring channel: dropping frame tagged for a round we are not running"
                        );
                        continue;
                    }
                    let _ = cur.unbounded_send((from, buf.slice(ROUND_TAG_LEN..)));
                }
                Err(_) => break, // real p2p channel closed
            },
        }
    }
}

/// Owns THE DKG channel (`DKG_CHANNEL`, one per process) for the process lifetime and hands
/// each **serialized** round a fresh round-tagged `(TaggedSender, RoundReceiver)` pair. The
/// sender is a cheap clone that prefixes the round tag; the receiver is a fresh inbox
/// registered (with its round id) at the persistent `keyring_reader`, which admits only
/// matching frames. Public: the driver owns one for every ceremony it runs (gen-0 boot,
/// rollover, reshare — the 0+10 merge), and harnesses that run ceremonies externally own
/// their own — a ceremony consumes a receiver per round, and each real channel is
/// registered exactly once.
pub struct KeyringDkgChannel<S> {
    sender: S,
    set_inbox: fmpsc::UnboundedSender<(u64, fmpsc::UnboundedSender<ChannelMessage>)>,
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

    /// A fresh channel for round `round` (the packed `key_round(epoch, generation)` id):
    /// clone the sender behind the round's tag, install a new inbox — keyed by the same
    /// id — with the reader.
    pub fn round(&mut self, round: u64) -> (TaggedSender<S>, RoundReceiver) {
        // UNBOUNDED: one round's DKG frames, already rate-bounded upstream by the p2p layer
        // (`fp_types::DKG_QUOTA_PER_S` = 1024/s + `fp_types::BACKLOG` = 256 per channel) and
        // drained for at most one round's phase deadlines before the inbox is swapped out.
        let (tx, rx) = fmpsc::unbounded();
        let _ = self.set_inbox.unbounded_send((round, tx));
        (
            TaggedSender { inner: self.sender.clone(), tag: round.to_be_bytes() },
            RoundReceiver { rx },
        )
    }
}
