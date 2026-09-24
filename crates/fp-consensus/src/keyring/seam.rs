//! The keyring's consumer-side seams (§3.5): [`GenerationSink`] (install a generation /
//! install a view — the key-material plane), [`DkgRound`] (execute one ceremony round),
//! [`StrayFetchResponder`] (serve stored transcripts for rounds this node is not running) and
//! [`EpochSigner`] (gather the committee's signature over the next epoch's directory entry).
//!
//! All four traits are expressed ONLY in types this crate already sees — commonware
//! `Share`/`Sharing`/Feldman–Desmedt `Output`, ed25519 keys, `commonware_p2p` sender bounds,
//! and the [`RoundReceiver`](super::channel::RoundReceiver) handed out by the driver's own
//! [`KeyringDkgChannel`](super::channel::KeyringDkgChannel) — so the
//! [`KeyringDriver`](super::KeyringDriver) needs **no fp-p2p dependency**. The production
//! adapters live in `bin`'s wiring (over fp-p2p's `EvalMailbox` and `Ceremony`); the
//! live tests carry the same adapter shape in `tests/common`. (The `DkgAgreement` seam is
//! NOT here: its home stays [`fp_state::management::DkgAgreement`], which this crate already
//! depends on.)

use std::future::Future;
use std::time::Duration;

use commonware_cryptography::bls12381::dkg::feldman_desmedt::Output;
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::Sender;
use commonware_utils::ordered::Set;

use fp_core::{FpSuite, Point, PsoFpV1, Share, Sharing};
use fp_state::management::DkgAgreement;

use super::channel::RoundReceiver;

/// The keyring's OPRF suite variant (the one production suite — the seams are deliberately
/// monomorphic, like the driver they serve).
pub type Variant = <PsoFpV1 as FpSuite>::Variant;

/// The full Feldman–Desmedt output of one lane for our suite: carries that lane's public
/// key + the players. Feed a round's `output` / `att_output` back as
/// [`RoundParams::previous`] / [`RoundParams::previous_att`] (with its shares as
/// [`RoundParams::prior_share`] / [`RoundParams::prior_att_share`]) to reshare the same
/// `k_e` and `s_e`.
pub type RoundDkgOutput = Output<Variant, PublicKey>;

/// The generation sink is gone (the host's Evaluate actor closed) — a reliable install can
/// no longer land, so the round must fail loudly.
#[derive(Debug, thiserror::Error)]
#[error("generation sink closed")]
pub struct SinkClosed;

/// What the keyring driver needs from the key-material plane (production: the host's ONE
/// Evaluate actor behind fp-p2p's `EvalMailbox`) — mirror of the driver's exact two calls.
///
/// The two methods are deliberately asymmetric, mirroring the rollout contract:
///
/// - [`install_generation`](Self::install_generation) is **reliable** — an `Err` means the
///   sink is gone, never that the message was shed for capacity. A lost install (unlike an
///   idempotent, re-sent status verdict) would silently leave the host unable to serve the
///   new share for good, so the driver fails the round loudly on `Err`.
/// - [`install_view`](Self::install_view) is **fire-and-forget** — it rolls the
///   `(epoch, generation)` this host's own gathers pin, and if the sink is gone the host is
///   dead anyway and every round fails loudly on its own.
pub trait GenerationSink {
    /// Install a freshly-dealt OPRF `share` and attestation `att_share` for
    /// `(epoch, generation)` into the host's share ring. Reliable: `Err(SinkClosed)` only
    /// when the sink is gone.
    fn install_generation(
        &mut self,
        epoch: u32,
        generation: u32,
        share: Share,
        att_share: Share,
    ) -> impl Future<Output = Result<(), SinkClosed>> + Send;

    /// Publish the pinned members-view for `(epoch, generation)` — the public `sharing`
    /// (`PK_e` + each `Y_{e,i}`) and `att_sharing` (`PK_att` + each `Y_att_{e,i}`); the sink
    /// pairs them with its own retained committee list. Called only after the crossover
    /// grace that follows a successful [`install_generation`](Self::install_generation).
    fn install_view(&mut self, epoch: u32, generation: u32, sharing: Sharing<Variant>, att_sharing: Sharing<Variant>);
}

/// One ceremony round's inputs — the exact payload the driver hands the round executor
/// (production adapter: field-for-field into fp-p2p's `Ceremony`, which is spawned
/// `.shared(true)` so its BLS work stays off the cooperative pool).
///
/// `sender`/`receiver` are the per-round halves of the driver's single persistent
/// [`KeyringDkgChannel`](super::channel::KeyringDkgChannel) — the sender already tags every
/// frame with `round` and the channel's reader admits only current-`round` frames (see
/// [`channel`](super::channel) for the verified isolation story).
pub struct RoundParams<S, A> {
    /// The keyring channel's per-round sender (round-tagging; cheap clone of the real one).
    pub sender: S,
    /// The keyring channel's fresh per-round receiver (round-filtered inbox).
    pub receiver: RoundReceiver,
    /// This host's ed25519 identity (p2p + DKG).
    pub my_key: PrivateKey,
    /// The dealer committee (public, identical across nodes).
    pub dealer_set: Set<PublicKey>,
    /// The player committee (public, identical across nodes; == dealers for our fleet).
    pub player_set: Set<PublicKey>,
    /// `Some` only for a reshare: this node's OPRF share of the prior generation.
    pub prior_share: Option<Share>,
    /// `Some` only for a reshare: this node's attestation share of the prior generation.
    pub prior_att_share: Option<Share>,
    /// The round number: the packed [`fp_types::key_round`]`(epoch, generation)` namespace
    /// (D1) — commits into the ceremony's round transcript AND tags the channel frames.
    pub round: u64,
    /// The DKG namespace (`P2P_NAMESPACE`).
    pub namespace: Vec<u8>,
    /// `Some` only for a reshare: the prior round's full OPRF-lane output (same `k_e`
    /// carried forward). A fresh-key round (gen-0 boot, rollover) passes `None`.
    pub previous: Option<RoundDkgOutput>,
    /// `Some` only for a reshare: the prior round's attestation-lane output (same `s_e`
    /// carried forward).
    pub previous_att: Option<RoundDkgOutput>,
    /// Per-phase deadline inside the ceremony.
    pub phase_timeout: Duration,
    /// The agreement seam settling the round's canonical qualified-log set (the driver
    /// passes its consensus-backed, boot-gated implementation).
    pub agreement: A,
    /// Ack-coverage gate: drop any gathered log variant acked by fewer than this many
    /// players before it can be proposed or served (`0` = off; boot rounds pass the full
    /// committee size — see the driver's full-committee gate).
    pub min_acks: usize,
}

/// A completed round's result — mirror of fp-p2p's `DkgShare`. Deliberately NOT `Clone`
/// (it carries this node's secret share); the driver clones field-wise where needed.
pub struct RoundOutput {
    /// `PK_e` + each `Y_{e,i}` (identical across honest nodes).
    pub sharing: Sharing<Variant>,
    /// This node's secret OPRF share of `k_e`.
    pub share: Share,
    /// The full OPRF-lane output — feeds the next reshare as [`RoundParams::previous`].
    pub output: RoundDkgOutput,
    /// `PK_att` + each `Y_att_{e,i}` (identical across honest nodes).
    pub att_sharing: Sharing<Variant>,
    /// This node's secret attestation share of `s_e`.
    pub att_share: Share,
    /// The full attestation-lane output — feeds the next reshare as
    /// [`RoundParams::previous_att`].
    pub att_output: RoundDkgOutput,
}

/// Why a round failed for this node. Every variant is retryable from the driver's point of
/// view (WARN + retry at a later trigger); the split only preserves the two log flavors.
#[derive(Debug, thiserror::Error)]
pub enum RoundError {
    /// The ceremony itself failed (config / protocol / agreement — the adapter flattens
    /// fp-p2p's `DkgError` here).
    #[error("dkg ceremony: {0}")]
    Ceremony(String),
    /// The task running the ceremony failed to join (runtime teardown).
    #[error("dkg round task: {0}")]
    Task(String),
}

/// Answers DKG-channel traffic for rounds this node is NOT currently running — the standing
/// serve path for a **lone straggler** retrying a pinned round after every peer completed
/// it. A completed peer's ceremony reader is torn down with its round, and the channel's
/// persistent `keyring_reader` drops frames for rounds it is not running — yet the pinned
/// transcripts sit durable on every completed node's disk. This seam makes them servable
/// for the transcript's life: the reader consults the responder with the frame's round tag
/// and its tag-stripped bytes whenever a frame cannot be admitted to the active round's
/// inbox (no round installed, another round's tag, or the round's receiver already gone);
/// `Some(reply)` is unicast back to the requesting peer over the SAME channel, re-tagged
/// with `round` — existing frame bytes only, never a new frame kind.
///
/// **Bounding the work** — the reader stays dumb and consults for EVERY non-admitted frame,
/// so an implementation must decide cheaply whether the frame is fetch-shaped and answer
/// `None` for everything else (production: `fp_bin::keyring_adapter::StrayTranscriptServer`
/// answers only the fixed-33-byte fetch-request frame, from the durable round store — the
/// shape check runs before any disk read). Total inbound rate is already quota-bounded
/// upstream by the DKG channel's ingress limit (`fp_types::DKG_QUOTA_PER_S` = 1024/s per
/// peer, behind the channel's bounded inbound mailbox), which bounds the responder's disk
/// reads exactly as it
/// bounds ceremony traffic.
///
/// Like every seam here, it speaks raw bytes only (the frame codec is fp-p2p's), so the
/// driver keeps its no-fp-p2p-dependency invariant.
pub trait StrayFetchResponder: Send + Sync + 'static {
    /// The reply frame (tag-stripped wire bytes, same codec) to unicast back to the peer
    /// that sent `frame` tagged for `round` — or `None` to drop the frame, exactly the
    /// pre-seam behavior.
    fn respond(&self, round: u64, frame: &[u8]) -> Option<Vec<u8>>;
}

/// The no-op responder: every stray frame is dropped (the original reader behavior). For
/// harnesses and drivers that hold no durable transcripts to serve.
impl StrayFetchResponder for () {
    fn respond(&self, _round: u64, _frame: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// Gathers the epoch-`epoch` committee's threshold signature over the canonical directory
/// entry of epoch `target` (`= epoch + 1`): the driver's seam onto fp-p2p's
/// `DirectGateway::sign_epoch_entry` — one `"N"` fan-out under this host's `epoch` share,
/// where every signer hashes the digest ITS OWN directory holds for `target`. `digest` is
/// this host's reading, used to verify the gathered shards; the driver re-verifies the
/// result under `PK_att(epoch)` before submitting `FsCommand::CertifyEpoch`. Any `Err` is
/// retryable (WARN + retry at the next height).
pub trait EpochSigner {
    /// One signing round; `Err` carries the reason for the log line.
    fn sign_epoch_entry(
        &self,
        epoch: u32,
        target: u32,
        digest: [u8; 32],
    ) -> impl Future<Output = Result<Point<PsoFpV1>, String>> + Send;
}

/// The no-op signer: every round fails, so a driver built with it certifies nothing (a
/// harness that only exercises the DKG paths, or a host that never holds a share).
impl EpochSigner for () {
    async fn sign_epoch_entry(&self, _epoch: u32, _target: u32, _digest: [u8; 32]) -> Result<Point<PsoFpV1>, String> {
        Err("no epoch signer".into())
    }
}

/// Executes one DKG / reshare ceremony round: the driver's seam onto fp-p2p's `Ceremony`
/// (production adapter constructs the ceremony from [`RoundParams`] verbatim — plus the
/// adapter's own durable `fp_p2p::ShareStore` and retention window, the ceremony's required
/// persistence seam: the ceremony itself persists the round's dealer-log transcripts and the
/// completed share before `run` returns, so a pinned agreement is completable on retry and a
/// returned share always survives a restart — and spawns it `.shared(true)` on its own
/// captured context). Rounds are serialized by the driver — a `run` call never overlaps
/// another on the same driver.
pub trait DkgRound {
    /// Run one round to completion (bounded by the ceremony's phase deadlines + the
    /// agreement timeout inside `params.agreement` — the driver never hangs here).
    fn run<S, A>(
        &mut self,
        params: RoundParams<S, A>,
    ) -> impl Future<Output = Result<RoundOutput, RoundError>> + Send
    where
        S: Sender<PublicKey = PublicKey>,
        A: DkgAgreement + 'static;
}
