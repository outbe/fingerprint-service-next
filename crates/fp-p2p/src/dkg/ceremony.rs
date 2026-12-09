//! The ceremony: [`Ceremony`] (one DKG / reshare round, packed — the former `dkg_run` free
//! fn), its result/error types, the [`ShareStore`] persistence seam a round's key material
//! AND its dealer-log transcripts are kept durable through, and the demux reader task the
//! round owns.
//!
//! # Durability is the ceremony's own invariant, not a caller courtesy
//!
//! No DKG round and no key material exists without persistence: the ceremony itself writes
//! through its required [`ShareStore`] at every point where losing state would strand the
//! round. Invariant (1) — **nothing pinned is unreconstructible OR unfinalizable**:
//!
//! * every log it is about to **propose** is durable BEFORE the agreement is invoked (an
//!   agreement can only pin digests whose bytes this node holds durably) AND statically
//!   finalizable (see [`log_unfinalizable`](super::log_unfinalizable)) — a pin is forever
//!   (S6), and no durability makes finalize accept a log carrying more than `f` reveals; a
//!   proposable set below the round's finalize floor — logs dropped as doomed, or simply
//!   not gathered before the deadline — is NEVER submitted: the node learns the set its
//!   peers agree on instead, and the round REFUSES (loud, retryable, nothing pinned) if
//!   none is agreed in time. A round that resumes under a set some pre-gate or Byzantine
//!   proposer already pinned below that floor fails with a diagnosable
//!   [`DkgError::PinnedUnfinalizable`] naming the offending dealers, never by spinning on
//!   fetch/finalize retries that cannot succeed;
//! * every **pinned** log it holds or **fetches** is durable before finalize;
//! * a round entered under an already-pinned agreement **reloads** pinned logs from the
//!   store and **serves** them to peers (memory first, then the store), so a pinned round
//!   stays completable and servable from durable transcripts, not just a grace window;
//! * the completed round's `(share, output)` is durable BEFORE `run` returns
//!   `Ok(DkgShare)`, so nothing downstream (Finalize submission, share install, serving)
//!   can ever act on a share a restart would lose.

use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use bytes::Bytes;
use commonware_codec::Decode;
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    DealerLogSummary, DealerPrivMsg, DealerPubMsg, Info, Output, Player, PlayerAck, Reveal,
    SignedDealerLog,
};
use commonware_cryptography::bls12381::primitives::{group::Share, sharing::Mode};
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_cryptography::Signer;
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::ordered::{Quorum, Set};
use futures::channel::mpsc;
use thiserror::Error;

use fp_core::Sharing;
use fp_state::management::DkgAgreement;

use super::frame::{DkgFrame, KeyLane};
use super::phases::{
    guard_pinned_consistency, guard_pinned_finalizable, phase_ack, phase_agree, phase_deal,
    phase_fetch_missing, phase_finalize, phase_gather_logs, phase_log, phase_propose,
    phase_serve_grace, settle_pinned_transcripts, DealtRound, RoundCtx, Variants,
};
use super::Faults;
use crate::Var;

/// The Feldman–Desmedt output for our suite (carries the lane's public key + the players).
pub type DkgOutput = Output<Var, PublicKey>;

/// The result of a node's DKG / reshare round — BOTH lanes of the one ceremony: the OPRF
/// polynomial (`sharing` = `PK_e` + each `Y_{e,i}`, identical across honest nodes, this
/// node's secret `share`, the full `output`) and the independent attestation polynomial
/// (`att_sharing` = `PK_att` + each `Y_att_{e,i}`, `att_share`, `att_output`). To
/// **reshare** (same `k_e` and `s_e`, new committee), pass this round's outputs as
/// `previous` / `previous_att` and its shares as `prior_share` / `prior_att_share` to the
/// next [`Ceremony`].
pub struct DkgShare {
    /// `PK_e` + each `Y_{e,i}`.
    pub sharing: Sharing<Var>,
    /// This node's secret OPRF share of `k_e`.
    pub share: Share,
    /// The full OPRF-lane output — feed as `previous` to a reshare.
    pub output: DkgOutput,
    /// `PK_att` + each `Y_att_{e,i}`.
    pub att_sharing: Sharing<Var>,
    /// This node's secret attestation share of `s_e`.
    pub att_share: Share,
    /// The full attestation-lane output — feed as `previous_att` to a reshare.
    pub att_output: DkgOutput,
}

/// Where a round's durable state is kept — the seam between a [`Ceremony`] and whatever
/// medium survives a crash. It carries TWO kinds of record with different sensitivities:
///
/// 1. **Key material** ([`persist`](Self::persist)) — a completed round's secret shares +
///    outputs of both lanes, what lets this host rejoin its committee after a restart without
///    dragging every peer through a fresh DKG. Secret; full sharefile security discipline.
/// 2. **Round transcripts** ([`persist_log`](Self::persist_log) /
///    [`load_logs`](Self::load_logs) / [`prune_round`](Self::prune_round)) — the raw
///    `SignedDealerLog` BYTES of an in-flight round, keyed by their SHA-256 digest (the
///    cross-node identity the agreement pins — computed over exactly these bytes, which is
///    why the stored unit is the raw encoding: store what you serve). A pinned agreement
///    is forever (S6), so the logs behind its digests must outlive round memory and the
///    serve-grace window or every retry of that round starves ("could not fetch N agreed
///    dealer log(s)"). Dealer logs are **broadcast material** — commitments plus per-player
///    acks and reveals, already sent to every peer — so unlike the share record they need
///    no zeroizing; the file discipline (owner-only 0600, permission-gate on read, atomic
///    tmp+fsync+rename publication) stays.
///
/// It lives here beside [`DkgShare`] because this crate is where `Share`/[`DkgOutput`] are
/// visible; the one production implementation is the node binary's share-file store
/// (`fp-bin`'s `sharefile`), because a p2p crate has no business knowing a filesystem path.
///
/// # Contract
///
/// * **Durability ordering** — `persist` returns `Ok` only once the record for
///   `(epoch, generation)` is durable under its final name (written, fsynced, atomically
///   published). The caller installs/serves the new share only after that, so a share that
///   is being served is ALWAYS already on disk: a crash at any moment leaves either the
///   previous state or the complete new record, never a torn one, and never a serving node
///   whose share did not survive the restart.
/// * **Retention / erasure** — `keep` is the one retention number `N = active_generations`
///   (shared with the host's share ring, the directory's `keep_generations` and the
///   Evaluate actor's pinned-view window): after a successful write, generations of `epoch`
///   older than the newest `keep` are deleted. Deletion is **best-effort-durable**: a
///   removal must be made crash-proof (fsync the parent directory, so an unlinked share
///   cannot be resurrected by a crash), but a prune *failure* is logged by the
///   implementation and never returned — a stale superseded record is harmless, since an
///   aged-out generation has no `Y_i` in the directory. Whole-epoch S4 expiry erasure is
///   deliberately NOT on this seam; it is driven by the boot/expiry path against the
///   backing medium directly (disk before memory).
/// * **Security preconditions** — the record carries this node's secret share, so an
///   implementation must create it readable by its owner ONLY from the very first instant
///   (never briefly wider), must refuse to read a record any other account can read, must
///   zeroize every in-memory serialized image of it, and must never echo a byte of a
///   record's contents in an error: the `Err(String)` names wording and a location, never
///   data.
pub trait ShareStore: Send + Sync {
    /// Persist this node's completed round for `(epoch, generation)` — the secret OPRF
    /// `share` plus the full `output`, and the attestation lane's `att_share` + `att_output`
    /// (each lane's public sharing is its `output.public()`; storing it separately would
    /// create a second, divergeable copy of the key) — then prune generations of `epoch`
    /// outside the newest `keep` (best-effort, see the trait doc). One record, both lanes:
    /// a host never holds one key of a generation without the other.
    // KEPT at 8 parameters: the record's own fields, two lanes of `(share, output)`, and the
    // retention window — a struct would only rename them.
    #[allow(clippy::too_many_arguments)]
    fn persist(
        &self,
        epoch: u32,
        generation: u32,
        share: &Share,
        output: &DkgOutput,
        att_share: &Share,
        att_output: &DkgOutput,
        keep: usize,
    ) -> Result<(), String>;

    /// Persist one dealer-log transcript for `round` — the raw `SignedDealerLog` bytes whose
    /// SHA-256 is `digest` (the identity the agreement pins; the ceremony re-serves these
    /// exact bytes on a peer's fetch-by-digest). **Idempotent** (re-persisting an existing
    /// `(round, digest)` is `Ok` and a no-op) and **atomic** (`Ok` only once the record is
    /// durable under its final name — written, fsynced, atomically published — so a crash
    /// leaves either no record or the complete one, never a torn one). Broadcast material:
    /// no zeroizing, but the file discipline of [`persist`](Self::persist) stays. The
    /// `Err(String)` names wording and a location, never record contents.
    fn persist_log(&self, round: u64, digest: &[u8; 32], raw: &[u8]) -> Result<(), String>;

    /// Every transcript persisted for `round`, as `(digest, raw signed-log bytes)` pairs.
    /// Failure-tolerant by design: an implementation logs-and-skips an unreadable entry and
    /// a round with no transcripts is simply empty — the ceremony re-verifies every returned
    /// entry end-to-end (decode + signature + digest + dealer-set membership) before trusting
    /// it, so this method never needs to fail loudly. Called on the resume path (seeding a
    /// pinned round's gathered set) and on the serve path (answering a peer's fetch after
    /// this attempt's memory came up empty), so it should stay cheap for the ≤ committee-size
    /// records a round holds.
    fn load_logs(&self, round: u64) -> Vec<([u8; 32], Vec<u8>)>;

    /// Delete every transcript persisted for `round`, best-effort-durable (like
    /// [`persist`](Self::persist)'s pruning: fsync the parent so an unlinked record cannot
    /// be resurrected by a crash; log a failure, don't surface it — a stale transcript is
    /// harmless, it re-verifies or it is ignored). **The ceremony never calls this**: a
    /// completed round's transcripts must outlive the round, because a straggling peer's
    /// retry of the same pinned round fetches from them. Transcripts retire with their
    /// epoch — the round id is the packed `fp_types::key_round(epoch, generation)` (epoch
    /// in the high 32 bits), so the S4 epoch-erase path can enumerate an epoch's rounds and
    /// drive this against the backing medium, exactly like whole-epoch share erasure.
    fn prune_round(&self, round: u64);
}

/// A shared reference to a store is a store: the two lanes of one ceremony persist through
/// the same one.
impl<T: ShareStore> ShareStore for &T {
    fn persist(
        &self,
        epoch: u32,
        generation: u32,
        share: &Share,
        output: &DkgOutput,
        att_share: &Share,
        att_output: &DkgOutput,
        keep: usize,
    ) -> Result<(), String> {
        (**self).persist(
            epoch, generation, share, output, att_share, att_output, keep,
        )
    }

    fn persist_log(&self, round: u64, digest: &[u8; 32], raw: &[u8]) -> Result<(), String> {
        (**self).persist_log(round, digest, raw)
    }

    fn load_logs(&self, round: u64) -> Vec<([u8; 32], Vec<u8>)> {
        (**self).load_logs(round)
    }

    fn prune_round(&self, round: u64) {
        (**self).prune_round(round)
    }
}

/// Why a distributed DKG round failed for this node.
#[derive(Debug, Error)]
pub enum DkgError {
    /// Bad configuration (empty player set, etc.).
    #[error("dkg config: {0}")]
    Config(&'static str),
    /// A commonware Feldman–Desmedt step failed.
    #[error("dkg protocol: {0}")]
    Protocol(String),
    /// The agreement step (settling the canonical qualified-log set through the
    /// management consensus) failed or was abandoned for this round.
    #[error("dkg agreement: {0}")]
    Agreement(String),
    /// A [`ShareStore`] write failed. Always fails the round loudly (retryable): proposing
    /// an agreement over logs we don't hold durably, or serving a share a restart would
    /// lose, is exactly the state the persistence seam exists to prevent.
    #[error("dkg persistence: {0}")]
    Persistence(String),
    /// This node's proposable set is below the round's finalize floor — statically-
    /// unfinalizable logs dropped (invariant (1)'s second clause: nothing pinned may be
    /// unfinalizable — see [`log_unfinalizable`](super::log_unfinalizable)) or logs not
    /// gathered in time — so it proposed nothing, and no peer got a set agreed before the
    /// agreement deadline. Loud and **retryable** with nothing pinned on this node's behalf
    /// — the same semantics as the persistence refusal: a later attempt on a healed mesh
    /// proposes a fresh valid set for the same round id.
    #[error("dkg propose refused: {0}")]
    ProposeRefused(String),
    /// The round's PINNED canonical set cannot pass finalize: after excluding its
    /// statically-unfinalizable logs, fewer than the finalize floor remain. The pin is
    /// forever (S6), so — unlike every other variant — **no retry of this round id can
    /// succeed**; such a set was pinned by a pre-gate deployment or a Byzantine proposer
    /// (the propose choke point refuses to create one). `offenders` names each poisoned
    /// dealer log and why, so the failure is diagnosable instead of a retry loop of
    /// fetch/finalize errors.
    #[error(
        "dkg pinned round unfinalizable: only {usable} of the pinned dealer logs can pass \
         finalize (need {required}); {offenders} — the pin is forever (S6), no retry of \
         this round id can succeed"
    )]
    PinnedUnfinalizable {
        /// Pinned logs that can still pass finalize (held-and-valid, plus any not yet
        /// fetched, counted optimistically).
        usable: usize,
        /// The finalize floor (`required_commitments`).
        required: usize,
        /// Each statically-unfinalizable pinned log: `dealer <pk>: <reason>; …`.
        offenders: String,
    },
}

// ----- demux channels: one per message kind, split into sender/receiver halves -----

/// The sender half of the demux — one channel per message kind, moved into
/// [`dkg_reader`] (the receiver half stays with the [`Ceremony`]'s phases).
struct DkgDemux {
    pub_tx: mpsc::UnboundedSender<(PublicKey, DealerPubMsg<Var>)>,
    priv_tx: mpsc::UnboundedSender<(PublicKey, DealerPrivMsg)>,
    ack_tx: mpsc::UnboundedSender<(PublicKey, PlayerAck<PublicKey>)>,
    log_tx: mpsc::UnboundedSender<(PublicKey, SignedDealerLog<Var, PublicKey>)>,
    req_tx: mpsc::UnboundedSender<(PublicKey, [u8; 32])>,
    resp_tx: mpsc::UnboundedSender<(PublicKey, SignedDealerLog<Var, PublicKey>)>,
}

/// The receiver half of the demux, drained phase-by-phase by the [`Ceremony`]:
/// messages that arrive out of phase sit buffered in their (unbounded) channel,
/// not dropped. The effective cap lives upstream: the p2p DKG channel admits at
/// most `DKG_QUOTA_PER_S` (1024 msg/s, `fp-types/src/lib.rs:60`) per peer, and
/// every phase is bounded by its `phase_timeout` deadline — so buffered depth is
/// quota × deadline per peer, never open-ended.
pub(super) struct DkgChannels {
    pub(super) pub_rx: mpsc::UnboundedReceiver<(PublicKey, DealerPubMsg<Var>)>,
    pub(super) priv_rx: mpsc::UnboundedReceiver<(PublicKey, DealerPrivMsg)>,
    pub(super) ack_rx: mpsc::UnboundedReceiver<(PublicKey, PlayerAck<PublicKey>)>,
    pub(super) log_rx: mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PublicKey>)>,
    pub(super) req_rx: mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
    pub(super) resp_rx: mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PublicKey>)>,
}

/// Create one lane's six demux channels: the sender half for [`dkg_reader`], the
/// receiver half for the [`Ceremony`]'s phases. All six are unbounded
/// (buffered-not-dropped is the point); [`DkgChannels`] documents the effective cap.
fn dkg_channels() -> (DkgDemux, DkgChannels) {
    let (pub_tx, pub_rx) = mpsc::unbounded();
    let (priv_tx, priv_rx) = mpsc::unbounded();
    let (ack_tx, ack_rx) = mpsc::unbounded();
    let (log_tx, log_rx) = mpsc::unbounded();
    let (req_tx, req_rx) = mpsc::unbounded();
    let (resp_tx, resp_rx) = mpsc::unbounded();
    (
        DkgDemux {
            pub_tx,
            priv_tx,
            ack_tx,
            log_tx,
            req_tx,
            resp_tx,
        },
        DkgChannels {
            pub_rx,
            priv_rx,
            ack_rx,
            log_rx,
            req_rx,
            resp_rx,
        },
    )
}

/// The demux reader: owns the p2p receiver, splits each frame into its [`KeyLane`] (the
/// case of the tag byte), decodes it as a [`DkgFrame`] (a frame that fails to decode —
/// unknown tag, malformed payload — is dropped, as before), and routes the typed message
/// (tagged with its authenticated p2p sender) to that lane's matching phase channel. Runs
/// until the receiver closes.
async fn dkg_reader<R>(mut receiver: R, n_players: NonZeroU32, demux: [DkgDemux; 2])
where
    R: Receiver<PublicKey = PublicKey>,
{
    let [oprf, att] = demux;
    while let Ok((from, buf)) = receiver.recv().await {
        let Some((lane, bytes)) = KeyLane::split(buf.as_ref()) else {
            continue;
        };
        let Ok(frame) = DkgFrame::decode_cfg(bytes, &n_players) else {
            continue;
        };
        let DkgDemux {
            pub_tx,
            priv_tx,
            ack_tx,
            log_tx,
            req_tx,
            resp_tx,
        } = match lane {
            KeyLane::Oprf => &oprf,
            KeyLane::Attestation => &att,
        };
        match frame {
            DkgFrame::DealerPub(m) => {
                let _ = pub_tx.unbounded_send((from, m));
            }
            DkgFrame::DealerPriv(m) => {
                let _ = priv_tx.unbounded_send((from, m));
            }
            DkgFrame::PlayerAck(m) => {
                let _ = ack_tx.unbounded_send((from, m));
            }
            DkgFrame::DealerLog(m) => {
                let _ = log_tx.unbounded_send((from, m));
            }
            // Fetch-by-digest (spec-0004 §5): `FetchReq` = a 32-byte log digest requested
            // by `from`; `FetchResp` = a signed log served in reply.
            DkgFrame::FetchReq(digest) => {
                let _ = req_tx.unbounded_send((from, digest));
            }
            DkgFrame::FetchResp(m) => {
                let _ = resp_tx.unbounded_send((from, m));
            }
        }
    }
}

/// One distributed DKG / reshare round for **this** node, packed: the fields are the former
/// `dkg_run` free fn's parameters, verbatim and in declaration order — construct with the
/// round's inputs, then [`run`](Self::run). Returns the public sharings of both lanes
/// (`PK_e` + each `Y_{e,i}`, `PK_att` + each `Y_att_{e,i}` — identical across all honest
/// nodes) and **this node's own secret shares**. Neither `k_e` nor `s_e` is ever
/// reconstructed.
///
/// **Two lanes, one ceremony.** The OPRF polynomial and the attestation polynomial are
/// dealt, acked, logged, agreed, fetched and finalized as two independent Feldman–Desmedt
/// instances (their own [`Info`] — the attestation lane's namespace carries a suffix —
/// their own agreement round, [`KeyLane::round`], and their own transcripts) run phase by
/// phase in lockstep over the one channel, the lane riding in each frame's tag byte. A
/// lane that fails fails the ceremony: a generation is never installed with one key and not
/// the other.
///
/// `my_key` is the node's ed25519 identity (p2p + DKG). `dealer_set`/`player_set`
/// are the agreed committees (public, identical across nodes). `prior_share` +
/// `previous` (and `prior_att_share` + `previous_att`) are `Some` only for a reshare (carry
/// the same `k_e` / `s_e` forward). `phase_timeout` bounds each of the four phases.
/// `agreement` settles each lane's canonical qualified-dealer-log set (pass
/// [`LocalAgreement`](fp_state::management::LocalAgreement) for the legacy
/// trust-your-own-set behavior, or a consensus-backed impl to prevent forks).
///
/// **Precondition — the mesh must already be connected.** Real p2p DROPS a send to a
/// not-yet-connected peer (no buffering), so the caller must warm the node mesh before
/// invoking this (the all-in-one server does so with a warmup exchange). A robust
/// in-protocol readiness barrier needs a global ready-signal exchange (a per-node
/// "am I connected" probe doesn't guarantee every *peer* is ready when I deal) — a
/// follow-up, ideally coordinated by the mgmt consensus.
pub struct Ceremony<S, R, E, A, St> {
    pub sender: S,
    pub receiver: R,
    pub context: E,
    pub my_key: PrivateKey,
    pub dealer_set: Set<PublicKey>,
    pub player_set: Set<PublicKey>,
    pub prior_share: Option<Share>,
    /// `Some` only for a reshare: this node's attestation share of the prior generation.
    pub prior_att_share: Option<Share>,
    pub round: u64,
    pub namespace: Vec<u8>,
    pub previous: Option<DkgOutput>,
    /// `Some` only for a reshare: the prior generation's attestation-lane output.
    pub previous_att: Option<DkgOutput>,
    pub phase_timeout: Duration,
    pub agreement: A,
    /// The REQUIRED durability seam (see the [`ShareStore`] and module docs). The ceremony
    /// itself persists the round's proposable/pinned/fetched dealer logs and — before `run`
    /// returns `Ok` — the completed `(share, output)`, deriving `(epoch, generation)` from
    /// [`round`](Self::round) (the packed `fp_types::key_round`: epoch in the high 32 bits).
    /// A `DkgRound` adapter must therefore NOT persist the returned share again: the write
    /// is idempotent, but durability has exactly one owner — the ceremony.
    pub store: St,
    /// `N = active_generations` — the retention window handed to
    /// [`ShareStore::persist`] when the ceremony persists the completed share (the same one
    /// number shared with the host's share ring and the directory's `keep_generations`).
    pub keep: usize,
    /// Ack-coverage gate: drop any gathered log variant acked by fewer than this many
    /// players BEFORE it can be proposed or served (`0` = off — every recurring round,
    /// unchanged behavior). Boot rounds pass the full player count.
    ///
    /// Why this exists (§6.1 fail-safe): the driver's full-committee agreement gate counts
    /// DEALER LOGS, but a dealer finalizes its log with only `t` acks — so on a half-formed
    /// mesh a full n-log gather can still hide a player that never received its deals
    /// (its share sits in the log only as a reveal). Proposing such a round pins its
    /// digests forever (S6) while the round itself can fail that player's finalize
    /// (`player finalize: DkgFailed`), poisoning every retry with "could not fetch N
    /// agreed dealer log(s)". Dropping under-acked variants here makes the dealer drop out
    /// of the gather, so the `min_dealers` gate refuses BEFORE anything is pinned and the
    /// retry converges once the mesh completes.
    ///
    /// This is stricter than — and complementary to — the always-on propose gate
    /// ([`log_unfinalizable`](super::log_unfinalizable)): that gate drops only logs
    /// finalize is guaranteed to REJECT (> `f` reveals / omitted results), while this one
    /// also drops logs finalize would *accept* at the cost of leaving an unreached
    /// player's share recoverable only from a reveal.
    pub min_acks: usize,
}

impl<S, R, E, A, St> Ceremony<S, R, E, A, St>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
    A: DkgAgreement,
    St: ShareStore,
{
    /// Run the round (the four deadline-bounded phases + agreement + fetch/serve — see the
    /// module doc on [`crate::dkg`]), both lanes in lockstep, and return this node's
    /// [`DkgShare`].
    #[tracing::instrument(skip_all, fields(round = self.round, n = self.player_set.len()))]
    pub async fn run(self) -> Result<DkgShare, DkgError> {
        let Self {
            sender,
            receiver,
            context,
            my_key,
            dealer_set,
            player_set,
            prior_share,
            prior_att_share,
            round,
            namespace,
            previous,
            previous_att,
            phase_timeout,
            agreement,
            store,
            keep,
            min_acks,
        } = self;
        let n_players =
            NonZeroU32::new(player_set.len() as u32).ok_or(DkgError::Config("empty player set"))?;
        let my_pk = my_key.public_key();
        let am_dealer = dealer_set.position(&my_pk).is_some();

        // Spawn the ONE demux reader, routing each lane's frames to that lane's channels.
        let (oprf_demux, oprf_chans) = dkg_channels();
        let (att_demux, att_chans) = dkg_channels();
        context
            .child("dkg_reader")
            .spawn(move |_| dkg_reader(receiver, n_players, [oprf_demux, att_demux]));

        let dkg_start = Instant::now();
        // The two lanes' state. Every phase below runs the two lanes CONCURRENTLY (`join!`):
        // each lane has its own deadline-bounded phases, and a lane degraded by a missing
        // dealer must not push the other lane's — or a peer's serve window — out by a whole
        // phase. The OPRF lane's log lines carry the same shape as before.
        let mut oprf = LaneState::new(
            KeyLane::Oprf,
            sender.clone(),
            context.child("oprf_lane"),
            &my_key,
            &dealer_set,
            &player_set,
            &namespace,
            round,
            previous,
            prior_share,
            phase_timeout,
            &store,
            oprf_chans,
        )?;
        let mut att = LaneState::new(
            KeyLane::Attestation,
            sender,
            context.child("att_lane"),
            &my_key,
            &dealer_set,
            &player_set,
            &namespace,
            round,
            previous_att,
            prior_att_share,
            phase_timeout,
            &store,
            att_chans,
        )?;

        // ----- Phase 1 (deal): only if I'm a dealer -----
        let mut mark = Instant::now();
        if am_dealer {
            for lane in [&mut oprf, &mut att] {
                lane.dealt = Some(phase_deal(
                    &mut lane.ctx,
                    &my_key,
                    lane.prior_share.take(),
                    &mut lane.player,
                    &mut lane.acked_pubs,
                )?);
            }
        }
        tracing::info!(
            round,
            am_dealer,
            phase_ms = mark.elapsed().as_millis() as u64,
            "dkg phase 1 (deal) done"
        );
        mark = Instant::now();

        // ----- Phase 2 (ack): as a player, process each dealer's (pub, priv) -----
        let (dealers_processed, att_dealers_processed) = futures::join!(
            phase_ack(
                &mut oprf.ctx,
                &mut oprf.player,
                &mut oprf.chans.pub_rx,
                &mut oprf.chans.priv_rx,
                am_dealer,
                &mut oprf.acked_pubs
            ),
            phase_ack(
                &mut att.ctx,
                &mut att.player,
                &mut att.chans.pub_rx,
                &mut att.chans.priv_rx,
                am_dealer,
                &mut att.acked_pubs
            ),
        );
        tracing::info!(
            round,
            dealers_processed,
            att_dealers_processed,
            of = dealer_set.len(),
            phase_ms = mark.elapsed().as_millis() as u64,
            "dkg phase 2 (ack) done"
        );
        mark = Instant::now();

        // ----- Phase 3 (log): as a dealer, collect acks → finalize → broadcast -----
        if let (Some(d_oprf), Some(d_att)) = (oprf.dealt.take(), att.dealt.take()) {
            let (l_oprf, l_att) = futures::join!(
                phase_log(&mut oprf.ctx, d_oprf, &mut oprf.chans.ack_rx),
                phase_log(&mut att.ctx, d_att, &mut att.chans.ack_rx),
            );
            oprf.my_log = Some(l_oprf);
            att.my_log = Some(l_att);
        }
        tracing::info!(
            round,
            produced_log = am_dealer,
            phase_ms = mark.elapsed().as_millis() as u64,
            "dkg phase 3 (log) done"
        );
        mark = Instant::now();

        // ----- Phase 4 (gather): collect each dealer's verified log VARIANTS -----
        let (have_oprf, have_att) = futures::join!(
            phase_gather_logs(&oprf.ctx, oprf.my_log.take(), &mut oprf.chans.log_rx),
            phase_gather_logs(&att.ctx, att.my_log.take(), &mut att.chans.log_rx),
        );
        oprf.have = have_oprf;
        att.have = have_att;
        for lane in [&mut oprf, &mut att] {
            // Ack-coverage gate (see [`Ceremony::min_acks`]): an under-acked variant is
            // dropped before it can be indexed, proposed, or served; a dealer with no
            // variants drops out of `have`, and the agreement's `min_dealers` gate then
            // refuses the proposal — retryable, with nothing pinned.
            if min_acks > 0 {
                let before = lane.have.len();
                for variants in lane.have.values_mut() {
                    variants.retain(|_, (log, _)| match log.summary() {
                        DealerLogSummary::Ok { acks, .. } => acks.len() >= min_acks,
                        DealerLogSummary::TooManyReveals => false,
                    });
                }
                lane.have.retain(|_, variants| !variants.is_empty());
                if lane.have.len() < before {
                    tracing::warn!(
                        round,
                        lane = ?lane.ctx.lane,
                        dropped = before - lane.have.len(),
                        min_acks,
                        "dkg ack gate: dropped dealer log(s) lacking full ack coverage — a player \
                         is missing its deals (mesh still connecting?); the round will refuse to \
                         propose and retry"
                    );
                }
            }
            // Index our gathered logs by digest so we can SERVE them (by digest) to any peer
            // whose agreed set names a log it never received. We serve INLINE — from phase
            // 5a's select and a post-finalize grace loop — because anything spawned as a child
            // of this round is aborted the instant `run` returns (the runtime aborts a
            // finished parent's whole subtree), which would strand a late fetcher.
            lane.signed_by_digest = lane
                .have
                .values()
                .flat_map(|variants| variants.iter().map(|(d, (_, bytes))| (*d, bytes.clone())))
                .collect();
        }
        tracing::info!(
            round,
            dealers_gathered = oprf.have.len(),
            att_dealers_gathered = att.have.len(),
            of = dealer_set.len(),
            phase_ms = mark.elapsed().as_millis() as u64,
            "dkg phase 4 (gather) done"
        );
        mark = Instant::now();

        // ----- Phase 4.5 (agree): settle each lane's canonical qualified set -----
        // The propose choke point (invariant (1)): `phase_propose` drops any
        // statically-unfinalizable log, never submits a set below `required_commitments`
        // (such a lane learns the set its peers agree on instead), and persists every log it
        // will submit, on BOTH lanes, BEFORE either agreement is invoked, so a pinned set is
        // always reconstructible AND finalizable even when the other lane's agreement fails.
        let mine_oprf = phase_propose(
            oprf.ctx.round,
            &oprf.have,
            &oprf.ctx.store,
            &oprf.ctx.player_set,
            oprf.required_commitments,
        )?;
        let mine_att = phase_propose(
            att.ctx.round,
            &att.have,
            &att.ctx.store,
            &att.ctx.player_set,
            att.required_commitments,
        )?;
        let (canonical_oprf, canonical_att) = futures::join!(
            phase_agree(&agreement, oprf.ctx.round, mine_oprf),
            phase_agree(&agreement, att.ctx.round, mine_att),
        );
        // Each lane is settled and guarded in turn, the OPRF lane first: a lane already pinned
        // below the finalize floor is diagnosed (`PinnedUnfinalizable`, below) — and its
        // pinned logs made durable — even when the other lane's agreement failed retryably.
        for (lane, canonical) in [(&mut oprf, canonical_oprf), (&mut att, canonical_att)] {
            lane.canonical = canonical?;
            // Settle the pinned transcripts against the store (the resume path): every pinned
            // log we already hold becomes durable (idempotent — covers a pinned variant we held
            // but did not propose), and every pinned log we lack is reloaded from the store —
            // a retry of an already-pinned round starts from disk, and only what is on neither
            // side goes to the peer fetch below.
            let seeded = settle_pinned_transcripts(&lane.ctx, &lane.canonical, &mut lane.have)?;
            if seeded > 0 {
                tracing::info!(round, lane = ?lane.ctx.lane, seeded, "dkg resume: seeded pinned dealer log(s) from the durable store");
            }
            // The pinned-set guard, first pass (resume path): if the logs already on hand —
            // gathered or seeded from the store — prove the PINNED set can never reach the
            // finalize floor (a pre-gate or Byzantine pin), fail with the diagnosable
            // `PinnedUnfinalizable` NOW, without burning a fetch deadline that cannot help.
            guard_pinned_finalizable(
                &lane.canonical,
                &lane.have,
                &lane.ctx.player_set,
                lane.required_commitments,
            )?;
        }
        tracing::info!(
            round,
            agreed = oprf.canonical.len(),
            att_agreed = att.canonical.len(),
            phase_ms = mark.elapsed().as_millis() as u64,
            "dkg phase 4.5 (agree via FS consensus) done"
        );
        mark = Instant::now();

        // ----- Phase 5a (fetch): retrieve any agreed log we don't already hold -----
        let (fetched_oprf, fetched_att) = futures::join!(
            phase_fetch_missing(
                &mut oprf.ctx,
                &oprf.canonical,
                &mut oprf.have,
                &oprf.signed_by_digest,
                &mut oprf.chans.req_rx,
                &mut oprf.chans.resp_rx,
            ),
            phase_fetch_missing(
                &mut att.ctx,
                &att.canonical,
                &mut att.have,
                &att.signed_by_digest,
                &mut att.chans.req_rx,
                &mut att.chans.resp_rx,
            ),
        );
        fetched_oprf?;
        fetched_att?;
        for lane in [&oprf, &att] {
            // Second pass, now exact: every pinned log is held, so a poisoned log that arrived
            // only via the fetch is diagnosed here rather than as finalize's opaque `DkgFailed`.
            guard_pinned_finalizable(
                &lane.canonical,
                &lane.have,
                &lane.ctx.player_set,
                lane.required_commitments,
            )?;
            // Refuse to finalize a pinned log that commits to a DIFFERENT dealing than the one
            // this attempt's player acked (see `acked_pubs`) — loud and retryable, never a
            // silently-divergent share.
            guard_pinned_consistency(&lane.canonical, &lane.have, &lane.acked_pubs)?;
        }

        // ----- Phase 5b (finalize): record exactly the agreed variant per dealer -----
        let (output, share) =
            phase_finalize(&oprf.ctx.info, oprf.player, &oprf.canonical, &oprf.have)?;
        let (att_output, att_share) =
            phase_finalize(&att.ctx.info, att.player, &att.canonical, &att.have)?;
        tracing::info!(
            round,
            phase_ms = mark.elapsed().as_millis() as u64,
            total_ms = dkg_start.elapsed().as_millis() as u64,
            "dkg phase 5 (fetch+finalize) done — round complete"
        );

        // The structural durability guarantee: the completed round's key material — both
        // lanes, one record — is on disk BEFORE `run` returns it, so no caller can install,
        // serve, or Finalize a share a restart would lose. `(epoch, generation)` is the
        // unpacked round id (the inverse of `fp_types::key_round`, pinned collision-free by
        // fp-types' own test).
        let (epoch, generation) = (fp_types::round_epoch(round), round as u32);
        store
            .persist(
                epoch,
                generation,
                &share,
                &output,
                &att_share,
                &att_output,
                keep,
            )
            .map_err(DkgError::Persistence)?;
        tracing::info!(
            epoch,
            generation,
            "dkg shares persisted (durable BEFORE the round returns)"
        );

        // ----- Phase 5c (serve): keep answering peers' fetches before returning -----
        let (mut oprf_ctx, oprf_logs, mut oprf_req) =
            (oprf.ctx, oprf.signed_by_digest, oprf.chans.req_rx);
        let (mut att_ctx, att_logs, mut att_req) =
            (att.ctx, att.signed_by_digest, att.chans.req_rx);
        phase_serve_grace(&mut [
            (&mut oprf_ctx, &oprf_logs, &mut oprf_req),
            (&mut att_ctx, &att_logs, &mut att_req),
        ])
        .await;

        Ok(DkgShare {
            sharing: output.public().clone(),
            share,
            output,
            att_sharing: att_output.public().clone(),
            att_share,
            att_output,
        })
    }
}

/// One lane's state through the ceremony: its [`RoundCtx`] (own [`Info`], own agreement /
/// transcript round), player, demux receivers, and the per-phase products the next phase
/// consumes.
struct LaneState<S, E, St> {
    ctx: RoundCtx<S, E, St>,
    player: Player<Var, PrivateKey>,
    chans: DkgChannels,
    /// `Some` only for a reshare: this node's prior share on this lane, consumed by phase 1.
    prior_share: Option<Share>,
    /// The lane's finalize floor — how many valid dealer logs `Logs::select` demands: a
    /// dealer quorum, raised to the PREVIOUS sharing's quorum on a reshare (the
    /// interpolation threshold). Mirrors commonware's `Info::required_commitments` (private
    /// there), computed from the same public inputs; gates the propose choke point and the
    /// pinned-set guard.
    required_commitments: usize,
    /// The dealing this node acked per dealer THIS attempt, as the encoded `DealerPubMsg`
    /// bytes — the consistency witness `guard_pinned_consistency` checks each pinned log
    /// against before finalize (a pinned log from an EARLIER attempt commits to a different
    /// dealing than the one this attempt's player holds; finalizing over it would silently
    /// emit a share that does not match the pinned commitments).
    acked_pubs: BTreeMap<PublicKey, Vec<u8>>,
    dealt: Option<DealtRound>,
    my_log: Option<SignedDealerLog<Var, PublicKey>>,
    have: BTreeMap<PublicKey, Variants>,
    signed_by_digest: HashMap<[u8; 32], Bytes>,
    canonical: fp_state::management::QualifiedLogs<crate::Suite>,
}

impl<S, E, St> LaneState<S, E, St> {
    /// The lane's deterministic [`Info`] (identical across nodes) and its fresh player.
    #[allow(clippy::too_many_arguments)]
    fn new(
        lane: KeyLane,
        sender: S,
        context: E,
        my_key: &PrivateKey,
        dealer_set: &Set<PublicKey>,
        player_set: &Set<PublicKey>,
        namespace: &[u8],
        round: u64,
        previous: Option<DkgOutput>,
        prior_share: Option<Share>,
        phase_timeout: Duration,
        store: St,
        chans: DkgChannels,
    ) -> Result<Self, DkgError> {
        let required_commitments = {
            let dealer_quorum = dealer_set.quorum::<Faults>();
            let prev_quorum = previous
                .as_ref()
                .map(DkgOutput::quorum::<Faults>)
                .unwrap_or(0);
            dealer_quorum.max(prev_quorum) as usize
        };
        let info = Info::<Var, PublicKey>::new::<Faults>(
            &lane.namespace(namespace),
            round,
            previous,
            Mode::NonZeroCounter,
            Reveal::V1,
            dealer_set.clone(),
            player_set.clone(),
        )
        .map_err(|e| DkgError::Protocol(format!("info ({lane:?}): {e:?}")))?;
        // Every committee member is a player.
        let player = Player::<Var, PrivateKey>::new(info.clone(), my_key.clone())
            .map_err(|e| DkgError::Protocol(format!("player new ({lane:?}): {e:?}")))?;
        Ok(Self {
            ctx: RoundCtx {
                sender,
                context,
                my_pk: my_key.public_key(),
                dealer_set: dealer_set.clone(),
                player_set: player_set.clone(),
                info,
                phase_timeout,
                round: lane.round(round),
                lane,
                store,
            },
            player,
            chans,
            prior_share,
            required_commitments,
            acked_pubs: BTreeMap::new(),
            dealt: None,
            my_log: None,
            have: BTreeMap::new(),
            signed_by_digest: HashMap::new(),
            canonical: Vec::new(),
        })
    }
}
