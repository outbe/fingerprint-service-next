//! The Evaluate actor's ingress: the start-up configuration ([`EvalConfig`]), the mailbox
//! protocol ([`EvalMessage`]) and the two typed handles onto a running actor —
//! [`EvalMailbox`] (keyring + reshare lifecycle) and [`CombineHandle`] (the front door's
//! gather seam).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};
use fp_core::{EpochStatus, FpSuite, GroupKey, Point, Share, Sharing};
use fp_node::FpNode;
use futures::channel::{mpsc, oneshot};

use fp_state::dedup::{LoaderContext, SealRecord};
use futures::future::BoxFuture;

use crate::gather::{GatherRound, Membership, RequestKind};
use crate::{OprfError, Suite, Var};

/// This host's read side of finalized state — the ONLY thing a `"H"` or `"N"` frame may be
/// answered from.
///
/// A node asked to sign a seal handle does not receive the bytes to sign; it receives a
/// cursor, looks the cursor up here, and rebuilds the message from the record it finds. A
/// node asked to sign an epoch directory entry receives the epoch number and hashes the entry
/// its own directory holds. So this trait is the boundary that makes "a signer signs only
/// what its own state establishes" enforceable: no record, no signature.
///
/// It is a trait (and not, say, an `FsMailbox`) because fp-p2p must not depend on the
/// consensus engine — the same seam shape `fp-grpc`'s `DedupBackend` uses, adapted by the
/// binary at wiring time over exactly the read `GetSealedBatch` serves.
pub trait SealLookup: Send + Sync + 'static {
    /// The finalized record of the attempt `seal_id` at the `(ctx, pool_epoch)` pool, or `None`
    /// if this node's state does not establish one (not proposed, or not yet applied here).
    /// Boxed rather than an `async fn` so the actor can hold this behind `dyn`.
    fn attempt_of(
        &self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
    ) -> BoxFuture<'_, Option<SealRecord>>;

    /// The digest of the canonical directory entry this node's finalized directory holds for
    /// `epoch`, or `None` if it holds none — the message a `"N"` frame is answered over. A
    /// host without a directory (the default) signs no entry, exactly as a host without seal
    /// state signs no handle.
    fn entry_digest(&self, epoch: u32) -> BoxFuture<'_, Option<[u8; 32]>> {
        let _ = epoch;
        Box::pin(async { None })
    }
}

/// Everything [`EvalActor::start`](crate::EvalActor::start) needs besides the runtime
/// context: the host's single `EVAL` channel pair, its identity and share ring, the seed
/// epoch's generation-0 public view, and the round parameters. `S`/`R` are the p2p
/// sender/receiver types (the actor's only network generics).
pub struct EvalConfig<S, R> {
    /// The `EVAL` channel's sender (cloneable — the returned [`CombineHandle`] keeps a copy).
    pub sender: S,
    /// The `EVAL` channel's receiver. `commonware_p2p::Receiver` is not `Clone`, so handing
    /// it over here is what makes this the host's ONE actor on the channel.
    pub receiver: R,
    /// This host's single p2p identity, used for self-exclusion from the fan-out and to
    /// authenticate its own in-process shard.
    pub me: PublicKey,
    /// The share ring. `FpNode::new()` (empty) on a share-less light host, which then
    /// answers no `"Q"` at all but still gathers normally.
    pub node: FpNode<Suite>,
    /// The SEED epoch — further epochs arrive via [`EvalMailbox::install_view`].
    pub epoch: u32,
    /// The seed epoch's generation-0 public OPRF view (`PK_e` + each `Y_{e,i}`).
    pub sharing: Sharing<Var>,
    /// The seed epoch's generation-0 attestation view (`PK_att` + each `Y_att_{e,i}`) —
    /// what handle partials are verified against and combined under.
    pub att_sharing: Sharing<Var>,
    /// The committee (`node PK`, share index), stable across generations AND epochs — the
    /// same committee reshares its key weekly, it does not change membership — so it is
    /// retained once and reused for every later [`EvalMailbox::install_view`], which need
    /// only carry the new `sharing`.
    pub members: Vec<(PublicKey, u32)>,
    /// `t` — how many verified shards a round must gather.
    pub need: usize,
    /// Bounds each gather round.
    pub timeout: Duration,
    /// The pinned-view retention window, kept **per epoch** (equal to the node ring's and
    /// the directory's). The actor clamps it to ≥ 1.
    pub active_generations: usize,
    /// This host's finalized seal state, if it has any — the source every `"H"` answer is
    /// rebuilt from. `None` on a host with no replicated dedup state (a light front door),
    /// which then answers no `"H"` at all, exactly as a share-less host answers no `"Q"`.
    pub seals: Option<Arc<dyn SealLookup>>,
}

/// The actor's protocol: the keyring lifecycle AND the round/view bookkeeping, in one
/// enum, because one actor owns both halves of the state. Callers never send it directly —
/// they use [`EvalMailbox`] / [`CombineHandle`].
pub enum EvalMessage {
    /// The gRPC front door opening a round for `epoch`: the ACTOR allocates the `rid`,
    /// registers the inbox and pins that epoch's newest generation, then replies — one
    /// mailbox hop for all three. Because the rid is allocated *inside* the actor,
    /// "registered before fan-out" is structural rather than a consequence of select bias:
    /// the caller cannot fan out before it learns its rid, and it learns it only from this
    /// reply. `None` on the reply means `epoch` is unknown/retired here.
    BeginRound {
        epoch: u32,
        inbox: mpsc::UnboundedSender<(PublicKey, Bytes)>,
        reply: oneshot::Sender<Option<RoundStart>>,
    },
    /// Apply the consensus directory's WHOLE-MAP status verdicts (Pending→Live at window
    /// open; `Expired` erases the share — S4 forward secrecy). A held epoch MISSING from the
    /// map is treated as `Pending`, never `Expired` — a just-installed rollover share whose
    /// `Finalize` hasn't applied yet must not be erased. Idempotent and re-sent per height
    /// ping.
    ApplyStatuses {
        verdicts: BTreeMap<u32, EpochStatus>,
    },
    /// Install a freshly-dealt OPRF share and attestation share for `(epoch, generation)`
    /// into the ring. One-shot: unlike a status verdict it is never re-sent, so it must be
    /// delivered reliably.
    InstallGeneration {
        epoch: u32,
        generation: u32,
        share: Share,
        att_share: Share,
    },
    /// Roll `epoch`'s PINNED gather generation to `generation` (the reshare crossover, or a
    /// rollover's first install). The actor rebuilds `Membership` from its own stored
    /// committee list, so this carries only the new public sharings.
    InstallView {
        epoch: u32,
        generation: u32,
        sharing: Sharing<Var>,
        att_sharing: Sharing<Var>,
    },
    /// Drop every view of `epoch` (post-expiry) — subsequent rounds for it fail
    /// [`OprfError::UnknownEpoch`]. The gather half of S4: the node ring erases the share
    /// (via `ApplyStatuses`), this stops the serving.
    RetireEpoch { epoch: u32 },
    /// Which epoch this host would **sign** under right now: the newest epoch it holds a Live
    /// share for and has a view of. `None` on a host that holds none (light, pre-boot, or
    /// mid-rollover). Answered by the actor because it is the owner of both maps.
    SigningEpoch { reply: oneshot::Sender<Option<u32>> },
}

/// What one round is pinned to, as decided by the actor (the [`EvalMessage::BeginRound`]
/// reply).
pub struct RoundStart {
    /// This round's id in the host's single rid space.
    pub(crate) rid: u64,
    /// The pinned reshare generation — every `"Q"` asks for it and every `"S"` must echo it.
    pub(crate) generation: u32,
    /// The OPRF sharing (`PK_e`) — what an OPRF round combines against.
    pub(crate) sharing: Arc<Sharing<Var>>,
    /// The attestation sharing (`PK_att`) — what a signing round combines against.
    pub(crate) att_sharing: Arc<Sharing<Var>>,
    pub(crate) membership: Arc<Membership>,
    /// `Some` iff this host is itself a member of the pinned view AND holds the live share
    /// for it — the in-process replacement for the loopback self-dial. `None` on a share-less
    /// (light) host, or before the epoch is `Live`, or during a crossover where the pinned
    /// generation is not in this host's ring: in every one of those cases the host simply is
    /// not one of the round's answerers, exactly as a silent remote node would not be.
    ///
    /// Note this is the SHARE only: the gather round excludes this host from the fan-out
    /// based on [`Self::me`] and the pinned membership, independently of whether a share
    /// exists — a self-addressed frame is silently discarded either way.
    pub(crate) local: Option<Share>,
    /// This host's own attestation share for the pinned generation, under the same rule as
    /// [`Self::local`] — the in-process partial of a signing round.
    pub(crate) local_att: Option<Share>,
    /// This host's p2p identity, carried so the gather round can exclude it from the fan-out
    /// and attribute the in-process shard. Owned by the actor; the front door never needs it.
    pub(crate) me: PublicKey,
}

/// The lifecycle control surface of a running Evaluate actor: keyring status verdicts,
/// reshared-share installs, and generation/epoch rolls. Cloneable; the actor owns the state,
/// so there is no lock anywhere — every method is a mailbox message. A host has one identity,
/// so it has exactly one control surface: the keyring bridge and the keyring driver both
/// drive this.
#[derive(Clone)]
pub struct EvalMailbox {
    pub(crate) tx: mpsc::UnboundedSender<EvalMessage>,
}

impl EvalMailbox {
    /// Apply the consensus directory's whole-map status verdicts. Fire-and-forget: verdict
    /// maps are idempotent (latest wins) and re-sent on every height ping, so a send to a
    /// dead actor is simply dropped.
    pub fn apply_statuses(&self, verdicts: BTreeMap<u32, EpochStatus>) {
        let _ = self
            .tx
            .unbounded_send(EvalMessage::ApplyStatuses { verdicts });
    }

    /// Install a freshly-resharded share for `(epoch, generation)`. **Reliable**: unlike a
    /// status verdict this is one-shot, and a drop would silently leave the host without that
    /// generation. The mailbox is unbounded precisely so this cannot be refused for capacity
    /// (the channel contract at the construction site in
    /// [`EvalActor::start`](crate::EvalActor::start)) — `Err` means only that the actor is
    /// gone (the reshare round must then fail loudly).
    /// `async` is kept so the caller's await point is preserved if the mailbox is ever bounded.
    #[allow(clippy::result_unit_err)] // Err carries nothing by design: it only means the actor is gone
    pub async fn install_generation(
        &self,
        epoch: u32,
        generation: u32,
        share: Share,
        att_share: Share,
    ) -> Result<(), ()> {
        self.tx
            .unbounded_send(EvalMessage::InstallGeneration {
                epoch,
                generation,
                share,
                att_share,
            })
            .map_err(|_| ())
    }

    /// Roll `epoch`'s pinned gather generation to `generation` (the reshare crossover, once
    /// ≥ `t` hosts hold the new share — or a rollover's first publish for a brand-new epoch).
    /// The actor keeps the last `active_generations` views per epoch, so a round already
    /// pinned to a prior generation still resolves. Fire-and-forget: if the actor is gone the
    /// host is dead anyway and every round fails loudly.
    pub fn install_view(
        &self,
        epoch: u32,
        generation: u32,
        sharing: Sharing<Var>,
        att_sharing: Sharing<Var>,
    ) {
        let _ = self.tx.unbounded_send(EvalMessage::InstallView {
            epoch,
            generation,
            sharing,
            att_sharing,
        });
    }

    /// Drop every view of `epoch` (the lifecycle bridge, once the directory reports it
    /// Expired) — subsequent combine rounds for it fail [`OprfError::UnknownEpoch`], the
    /// gather half of S4 (the node ring erases the share via [`Self::apply_statuses`]; this
    /// stops the serving). Fire-and-forget, same as [`Self::install_view`].
    pub fn retire_epoch(&self, epoch: u32) {
        let _ = self.tx.unbounded_send(EvalMessage::RetireEpoch { epoch });
    }
}

/// The front door's gather seam onto a running Evaluate actor. `&self` + a cloneable
/// `Sender` means many concurrent rounds share ONE handle with no lock; each round runs on
/// the CALLER's task, so it never occupies the actor — which is what keeps the actor free to
/// route the very `"S"` frames that round is waiting on.
pub struct CombineHandle<S, E> {
    pub(crate) sender: S,
    pub(crate) clock: E,
    pub(crate) need: usize,
    pub(crate) timeout: Duration,
    pub(crate) to_actor: mpsc::UnboundedSender<EvalMessage>,
}

impl<S: Clone, E: Spawner> CombineHandle<S, E> {
    /// A second front onto the SAME actor (the keyring driver's epoch-entry signer beside the
    /// gRPC front door's gateway): the sender and mailbox are cloned, the context is a child
    /// labeled `label` (runtime contexts derive, they do not clone).
    pub fn fork(&self, label: &'static str) -> Self {
        Self {
            sender: self.sender.clone(),
            clock: self.clock.child(label),
            need: self.need,
            timeout: self.timeout,
            to_actor: self.to_actor.clone(),
        }
    }
}

impl<S, E> CombineHandle<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock,
{
    /// Fan `blinded` out to the committee for `epoch`, gather `need` verified shards of the
    /// pinned generation — including this host's OWN shard, computed in-process — and
    /// Lagrange-combine to `[k_e]B_j`; returns the combined points **plus the pinned view's
    /// `PK_e`** (`sharing.public()`), so the caller can verify σ per epoch without pinning
    /// any epoch state of its own (D3). An unknown/retired epoch fails
    /// [`OprfError::UnknownEpoch`].
    ///
    /// One mailbox hop returns the rid, the pinned view AND this host's share for it, so the
    /// round is registered before it can possibly fan out.
    pub async fn combine(
        &self,
        epoch: u32,
        blinded: &[Point<Suite>],
    ) -> Result<(Vec<Point<Suite>>, GroupKey<Suite>), OprfError> {
        // Round inbox — unbounded on purpose, same liveness-DoS rationale as the remote-`"C"`
        // twin in the actor's `TAG_COMBINE` arm: a bounded inbox would let one flooding
        // node evict honest shards below `need`. Growth is bounded by the round `timeout` and
        // per-peer p2p quotas; junk is dropped by the gather round's per-shard verify.
        let (tx, mut inbox) = mpsc::unbounded();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.to_actor
            .unbounded_send(EvalMessage::BeginRound {
                epoch,
                inbox: tx.clone(),
                reply: reply_tx,
            })
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?;
        let RoundStart {
            rid,
            generation,
            sharing,
            membership,
            local,
            me,
            ..
        } = reply_rx
            .await
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?
            .ok_or(OprfError::UnknownEpoch(epoch))?;
        let pk_e = *sharing.public();
        let mut sender = self.sender.clone();
        let combined = GatherRound {
            sender: &mut sender,
            inbox: &mut inbox,
            inbox_tx: &tx,
            me: &me,
            local,
            m: &membership,
            sharing: &sharing,
            need: self.need,
            clock: &self.clock,
            timeout: self.timeout,
            rid,
            epoch,
            generation,
            blinded,
            kind: RequestKind::Oprf,
        }
        .run()
        .await?;
        Ok((combined, pk_e))
    }

    /// The epoch this host would sign a seal handle under right now — the newest one whose
    /// share is Live here and whose view it holds. `None` when it holds none.
    ///
    /// The seal path needs this because a certificate is signed under the **live** epoch, not
    /// under the epoch the batch's claims were pooled in: a batch sealed after a rollover must
    /// still be certifiable, and the shares of the pool's epoch may already be erased.
    pub async fn signing_epoch(&self) -> Option<u32> {
        let (reply, rx) = oneshot::channel();
        self.to_actor
            .unbounded_send(EvalMessage::SigningEpoch { reply })
            .ok()?;
        rx.await.ok().flatten()
    }

    /// Threshold-sign the **seal handle** of the cursor `ctx` for `epoch`: fan the CURSOR out
    /// to the committee, gather `need` verified attestation shards of the pinned generation —
    /// including this host's own, computed in-process — and combine to
    /// `[s_e]·H_seal(message)`; returns the signature **plus the pinned view's `PK_att`**,
    /// the key the caller must publish it under. The OPRF key never signs.
    ///
    /// `message` is this host's own rendering of the handle — rebuilt from the seal record it
    /// holds — and is used **locally only**: it is the point every gathered shard is verified
    /// against, and the point this host's own shard is computed over. It never goes on the
    /// wire. Every other signer rebuilds the message from its own state, so a host whose
    /// `message` disagrees with the committee's simply gathers nothing that verifies — which
    /// is the intended outcome, not an error to handle.
    ///
    /// The same round as [`combine`](Self::combine) in every respect that matters (one
    /// `BeginRound` hop, the same fan-out, the same per-shard verify — against the
    /// attestation keys `Y_att_{e,i}` — the same Lagrange recovery, against the attestation
    /// sharing) with the one deliberate difference described on [`RequestKind`]: the point
    /// being signed is derived by each signer from state, not supplied by the caller.
    ///
    /// One frame per seal, so this rides the EVAL channel and its existing quota.
    /// An unknown/retired epoch fails [`OprfError::UnknownEpoch`]; the signature is
    /// returned unverified against `PK_att`, exactly as `combine` returns σ unverified — the
    /// caller (the front door) is the trust anchor and re-checks it.
    pub async fn sign_handle(
        &self,
        epoch: u32,
        ctx: &[u8; 32],
        pool_epoch: u32,
        seal_id: &[u8; 32],
        message: &[u8],
    ) -> Result<(Point<Suite>, GroupKey<Suite>), OprfError> {
        self.sign_point(
            epoch,
            Suite::handle_point(message),
            RequestKind::Handle(ctx, pool_epoch, seal_id),
        )
        .await
    }

    /// Threshold-sign the canonical directory entry of epoch `target` under this host's
    /// `epoch` attestation share (`epoch = target − 1`: the outgoing committee certifies its
    /// successor). Only `target` travels; `digest` is this host's own reading of the entry,
    /// used locally to derive the point the gathered shards are verified against. Same round,
    /// same rule, same return as [`sign_handle`](Self::sign_handle) — the signature is
    /// returned unverified against `PK_att`; the caller re-checks it.
    pub async fn sign_epoch_entry(
        &self,
        epoch: u32,
        target: u32,
        digest: &[u8; 32],
    ) -> Result<(Point<Suite>, GroupKey<Suite>), OprfError> {
        self.sign_point(
            epoch,
            Suite::handle_point(digest),
            RequestKind::Entry(target),
        )
        .await
    }

    /// One signing round over `point` under `epoch`'s pinned ATTESTATION view: a
    /// `BeginRound` hop, the `kind` fan-out, the per-shard verify against `Y_att_{e,i}` on
    /// `point`, and the Lagrange recovery of the single signature against the attestation
    /// sharing. Returns the signature and `PK_att`.
    async fn sign_point(
        &self,
        epoch: u32,
        point: Point<Suite>,
        kind: RequestKind<'_>,
    ) -> Result<(Point<Suite>, GroupKey<Suite>), OprfError> {
        // Same unbounded round inbox, same rationale as `combine`.
        let (tx, mut inbox) = mpsc::unbounded();
        let (reply_tx, reply_rx) = oneshot::channel();
        self.to_actor
            .unbounded_send(EvalMessage::BeginRound {
                epoch,
                inbox: tx.clone(),
                reply: reply_tx,
            })
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?;
        let RoundStart {
            rid,
            generation,
            att_sharing,
            membership,
            local_att,
            me,
            ..
        } = reply_rx
            .await
            .map_err(|_| OprfError::Transport("eval actor closed".into()))?
            .ok_or(OprfError::UnknownEpoch(epoch))?;
        let pk_att = *att_sharing.public();
        // The verification point, computed HERE the same way every node computes it.
        let point = [point];
        let mut sender = self.sender.clone();
        let combined = GatherRound {
            sender: &mut sender,
            inbox: &mut inbox,
            inbox_tx: &tx,
            me: &me,
            local: local_att,
            m: &membership,
            sharing: &att_sharing,
            need: self.need,
            clock: &self.clock,
            timeout: self.timeout,
            rid,
            epoch,
            generation,
            blinded: &point,
            kind,
        }
        .run()
        .await?;
        let signature = combined
            .into_iter()
            .next()
            .ok_or_else(|| OprfError::Combine("signing round combined no signature".into()))?;
        Ok((signature, pk_att))
    }
}
