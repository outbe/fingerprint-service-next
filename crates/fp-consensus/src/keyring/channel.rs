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
//! at the reader, EXCEPT that each one is first offered to the channel's
//! [`StrayFetchResponder`] (see [`seam`](super::seam)): a lone straggler retrying a pinned
//! round every peer completed can only be served by a standing reader, so the reader lets
//! the responder answer fetch-shaped frames from the durable round store (the reply rides
//! this same channel, re-tagged with the stray round's id — existing frame bytes, no new
//! kinds) and drops everything else exactly as before. Fresh-genesis wire note: the prefix
//! is part of the Phase 6 channel-merge break (no fleet, no compat shim).

use commonware_actor::{Feedback, Unreliable};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{CheckedSender, LimitedSender, Receiver, Recipients, Sender};
use commonware_runtime::{IoBuf, IoBufs, Spawner};
use futures::channel::mpsc as fmpsc;
use futures::{FutureExt, StreamExt};
use std::num::NonZeroUsize;
use std::time::SystemTime;

use super::seam::StrayFetchResponder;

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
    /// The real channel receiver's capacity (the inbox itself is unbounded).
    capacity: NonZeroUsize,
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

    fn capacity(&self) -> NonZeroUsize {
        self.capacity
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

    fn check(
        &mut self,
        recipients: Recipients<PublicKey>,
    ) -> Result<Self::Checked<'_>, SystemTime> {
        let tag = self.tag;
        self.inner
            .check(recipients)
            .map(|inner| TaggedChecked { inner, tag })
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

/// The persistent reader actor: owns the real keyring-channel receiver (plus a cheap clone
/// of the real sender, for stray-fetch replies only) and forwards every
/// **current-round-tagged** message (tag stripped) to the current round's inbox (swapped,
/// with its round id, via `set_inbox`). Actor + channels, no lock. A frame that cannot be
/// admitted to the active round's inbox — between rounds (`current` is `None`), a tag that
/// names any OTHER round, or the active round's receiver already torn down (its ceremony
/// returned) — is first offered to the [`StrayFetchResponder`]: `Some(reply)` is unicast
/// back to the sender re-tagged with the stray round's id (the standing pinned-transcript
/// serve path; the responder impl bounds the work — see the seam doc), `None` is dropped —
/// that filter, not the ceremony's signature checks, is what rejects wrong-round deals
/// (see the module doc).
async fn keyring_reader<S, R, F>(
    mut sender: S,
    mut receiver: R,
    mut set_inbox: fmpsc::UnboundedReceiver<(u64, fmpsc::UnboundedSender<ChannelMessage>)>,
    responder: F,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    F: StrayFetchResponder,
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
                    if buf.len() < ROUND_TAG_LEN {
                        continue; // malformed (shorter than the tag): drop
                    }
                    let tag = u64::from_be_bytes(
                        buf.as_ref()[..ROUND_TAG_LEN].try_into().expect("tag is 8 bytes"),
                    );
                    let payload = buf.slice(ROUND_TAG_LEN..);
                    // Admit into the active round's inbox when the tag matches AND that
                    // round's receiver is still alive — a completed ceremony drops its
                    // `RoundReceiver`, so late frames for the just-finished round are
                    // stray traffic like any other (exactly the frames a retrying
                    // straggler sends us). The clones are cheap (refcounted buf, 32-byte
                    // key) and only the admit path pays them.
                    if let Some((round, cur)) = &current {
                        if tag == *round
                            && cur.unbounded_send((from.clone(), payload.clone())).is_ok()
                        {
                            continue;
                        }
                    }
                    // A round we are not running: offer the frame to the stray-fetch
                    // responder (the standing serve path for pinned transcripts we hold
                    // durably). Work is bounded at the seam: the responder answers only
                    // fetch-shaped frames, and the channel's ingress quota
                    // (`fp_types::DKG_QUOTA_PER_S`) caps how often we get here at all.
                    match responder.respond(tag, payload.as_ref()) {
                        Some(reply) => {
                            // Re-tag with the STRAY round's id so the requester's own
                            // reader (which is running that round) admits the reply.
                            let framed = IoBufs::from(vec![
                                IoBuf::from(tag.to_be_bytes().to_vec()),
                                IoBuf::from(reply),
                            ]);
                            let _ = sender.send(Recipients::One(from), framed, false);
                        }
                        None => tracing::debug!(
                            frame_round = tag,
                            "keyring channel: dropping frame tagged for a round we are not running"
                        ),
                    }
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
    capacity: NonZeroUsize,
}

impl<S> KeyringDkgChannel<S>
where
    S: Sender<PublicKey = PublicKey>,
{
    /// Spawn the persistent reader over the real `(sender, receiver)`; returns the channel.
    /// `responder` is the stray-fetch seam ([`StrayFetchResponder`]) the reader consults for
    /// frames tagged with a round it is not running — pass `()` to drop them all (harnesses;
    /// production passes bin's transcript server so pinned rounds stay servable after their
    /// ceremonies return).
    pub fn new<R, E, F>(ctx: &E, sender: S, receiver: R, responder: F) -> Self
    where
        R: Receiver<PublicKey = PublicKey>,
        E: Spawner,
        F: StrayFetchResponder,
    {
        // UNBOUNDED: carries one inbox-swap message per serialized round (~1 msg/round), so
        // occupancy is effectively ≤ 1.
        let (set_inbox, set_rx) = fmpsc::unbounded();
        // Detached child of the caller's context: lives across rounds (unlike the ceremony's
        // own inner reader, which is torn down each round). It stops when the owner drops.
        // The reader keeps a cheap clone of the real sender purely for stray-fetch replies.
        let reader_sender = sender.clone();
        let capacity = receiver.capacity();
        drop(
            ctx.child("keyring_reader")
                .spawn(move |_| keyring_reader(reader_sender, receiver, set_rx, responder)),
        );
        Self {
            sender,
            set_inbox,
            capacity,
        }
    }

    /// A fresh channel for round `round` (the packed `key_round(epoch, generation)` id):
    /// clone the sender behind the round's tag, install a new inbox — keyed by the same
    /// id — with the reader.
    pub fn round(&mut self, round: u64) -> (TaggedSender<S>, RoundReceiver) {
        // UNBOUNDED: one round's DKG frames, already rate-bounded upstream by the p2p layer
        // (`fp_types::DKG_QUOTA_PER_S` = 1024/s, behind a bounded inbound mailbox that drops
        // at capacity) and
        // drained for at most one round's phase deadlines before the inbox is swapped out.
        let (tx, rx) = fmpsc::unbounded();
        let _ = self.set_inbox.unbounded_send((round, tx));
        (
            TaggedSender {
                inner: self.sender.clone(),
                tag: round.to_be_bytes(),
            },
            RoundReceiver {
                rx,
                capacity: self.capacity,
            },
        )
    }
}

#[cfg(test)]
mod tests {
    //! The reader's admit/stray split, over the REAL simulated network: active-round frames
    //! flow to the round inbox untouched (and never reach the responder); everything else —
    //! another round's tag, no round installed... and, crucially, the active round's tag
    //! AFTER its receiver dropped (a completed ceremony) — is offered to the
    //! [`StrayFetchResponder`], whose `Some` reply comes back re-tagged on the same channel.

    use std::num::{NonZeroU32, NonZeroUsize};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use commonware_cryptography::ed25519::PrivateKey;
    use commonware_cryptography::Signer as _;
    use commonware_math::algebra::Random as _;
    use commonware_p2p::simulated::{Config as NetConfig, Link, Network};
    use commonware_runtime::{deterministic, Quota, Runner as _, Supervisor as _};

    use super::super::seam::StrayFetchResponder;
    use super::*;

    /// One recorded consultation: `(round tag, tag-stripped frame bytes)`.
    type Consultation = (u64, Vec<u8>);

    /// Records every consultation; serves only the fetch-shaped probe body (the reader must
    /// stay dumb — the shape decision is the responder's).
    #[derive(Clone, Default)]
    struct MockResponder {
        calls: Arc<Mutex<Vec<Consultation>>>, // test oracle, not production actor style
    }

    impl StrayFetchResponder for MockResponder {
        fn respond(&self, round: u64, frame: &[u8]) -> Option<Vec<u8>> {
            self.calls.lock().unwrap().push((round, frame.to_vec()));
            (frame == b"fetch-shaped").then(|| format!("served-{round}").into_bytes())
        }
    }

    /// A hand-tagged frame, exactly as a peer's [`TaggedSender`] would put it on the wire.
    fn tagged(round: u64, body: &[u8]) -> Bytes {
        let mut v = round.to_be_bytes().to_vec();
        v.extend_from_slice(body);
        Bytes::from(v)
    }

    #[test]
    fn reader_admits_active_round_and_offers_stray_frames_to_the_responder() {
        let executor = deterministic::Runner::timed(Duration::from_secs(60));
        executor.start(|mut context| async move {
            let a = PrivateKey::random(&mut context).public_key(); // the reader's node
            let b = PrivateKey::random(&mut context).public_key(); // the probing peer
            let peers = vec![a.clone(), b.clone()];
            let (network, oracle) = Network::new_with_peers(
                context.child("net"),
                NetConfig {
                    max_size: 1 << 20,
                    disconnect_on_block: true,
                    tracked_peer_sets: NonZeroUsize::new(1).unwrap(),
                    max_peers_per_set: commonware_utils::NZUsize!(64),
                },
                peers.clone(),
            )
            .await;
            network.start();
            let quota = Quota::per_second(NonZeroU32::MAX);
            // Zero jitter: per-link FIFO delivery, so the probe order below is the reader's
            // processing order.
            let link = Link {
                latency: Duration::from_millis(5),
                jitter: Duration::from_millis(0),
                success_rate: commonware_utils::Probability::new(1, 1).unwrap(),
            };
            for x in &peers {
                for y in &peers {
                    if x != y {
                        oracle
                            .add_link(x.clone(), y.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }
            let (a_tx, a_rx) = oracle.control(a.clone()).register(0, quota).await.unwrap();
            let (mut b_tx, mut b_rx) = oracle.control(b.clone()).register(0, quota).await.unwrap();

            let responder = MockResponder::default();
            let mut channel = KeyringDkgChannel::new(&context, a_tx, a_rx, responder.clone());
            let (_round_tx, mut round_rx) = channel.round(7);

            // 1. Active-round frame: admitted, tag stripped, responder never consulted.
            b_tx.send(Recipients::One(a.clone()), tagged(7, b"deal"), false);
            let (from, buf) = round_rx.recv().await.expect("round inbox open");
            assert_eq!(from, b, "admitted frame keeps its authenticated sender");
            assert_eq!(
                buf.as_ref(),
                b"deal",
                "tag must be stripped for the ceremony"
            );

            // 2. Stray round, fetch-shaped: the responder's reply comes back re-tagged with
            //    the STRAY round's id, on the same channel.
            b_tx.send(
                Recipients::One(a.clone()),
                tagged(9, b"fetch-shaped"),
                false,
            );
            let (from, buf) = b_rx.recv().await.expect("probe channel open");
            assert_eq!(from, a, "the reply comes from the reader's node");
            assert_eq!(
                buf.as_ref(),
                tagged(9, b"served-9").as_ref(),
                "reply = stray tag ‖ responder bytes"
            );

            // 3. Stray round, NOT fetch-shaped: consulted, refused, dropped (no reply) —
            //    then an active-round frame right behind it still flows to the inbox.
            b_tx.send(Recipients::One(a.clone()), tagged(9, b"drop-me"), false);
            b_tx.send(
                Recipients::One(a.clone()),
                tagged(7, b"fetch-shaped"),
                false,
            );
            let (_, buf) = round_rx.recv().await.expect("round inbox open");
            assert_eq!(
                buf.as_ref(),
                b"fetch-shaped",
                "an ACTIVE-round frame is admitted even when it looks like a fetch"
            );

            // 4. The completed-ceremony shape (the lone-straggler case): the round's
            //    receiver is dropped, so its OWN tag is stray traffic now — served.
            drop(round_rx);
            b_tx.send(
                Recipients::One(a.clone()),
                tagged(7, b"fetch-shaped"),
                false,
            );
            let (_, buf) = b_rx.recv().await.expect("probe channel open");
            assert_eq!(
                buf.as_ref(),
                tagged(7, b"served-7").as_ref(),
                "a completed round's transcripts stay servable through the standing reader"
            );

            // The responder saw exactly the three non-admitted frames — never the two
            // admitted active-round ones.
            assert_eq!(
                *responder.calls.lock().unwrap(),
                vec![
                    (9, b"fetch-shaped".to_vec()),
                    (9, b"drop-me".to_vec()),
                    (7, b"fetch-shaped".to_vec()),
                ],
                "consultations = stray frames only, in arrival order"
            );
        });
    }
}
