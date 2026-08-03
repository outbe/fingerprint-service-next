//! The ceremony: [`Ceremony`] (one DKG / reshare round, packed — the former `dkg_run` free
//! fn), its result/error types, and the demux reader task the round owns.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::time::{Duration, Instant};

use bytes::Bytes;
use commonware_codec::Decode;
use commonware_cryptography::bls12381::dkg::feldman_desmedt::{
    DealerPrivMsg, DealerPubMsg, Info, Output, Player, PlayerAck, SignedDealerLog,
};
use commonware_cryptography::bls12381::primitives::{group::Share, sharing::Mode};
use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_cryptography::Signer;
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::ordered::Set;
use futures::channel::mpsc;
use thiserror::Error;

use fp_state::management::DkgAgreement;
use fp_core::Sharing;

use super::phases::{
    phase_ack, phase_agree, phase_deal, phase_fetch_missing, phase_finalize, phase_gather_logs,
    phase_log, phase_serve_grace, RoundCtx,
};
use super::Faults;
use crate::Var;

/// The Feldman–Desmedt output for our suite (carries `PK_e` + the players).
pub type DkgOutput = Output<Var, PublicKey>;

/// The result of a node's DKG / reshare round: the public `sharing` (`PK_e` +
/// each `Y_{e,i}`, identical across honest nodes), this node's own secret
/// `share`, and the full `output`. To **reshare** later (same `k_e`, new
/// committee), pass this round's `output` as `previous` and `share` as
/// `prior_share` to the next [`Ceremony`].
pub struct DkgShare {
    /// `PK_e` + each `Y_{e,i}`.
    pub sharing: Sharing<Var>,
    /// This node's secret share `s_{e,i}`.
    pub share: Share,
    /// The full round output — feed as `previous` to a reshare.
    pub output: DkgOutput,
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
}

// ----- demux channels: one per message kind, split into sender/receiver halves -----

/// The sender half of the demux — one channel per message kind, moved into
/// [`dkg_reader`] (the receiver half stays with the [`Ceremony`]'s phases).
struct DkgDemux {
    pub_tx: mpsc::UnboundedSender<(PublicKey, DealerPubMsg<Var>)>,
    priv_tx: mpsc::UnboundedSender<(PublicKey, DealerPrivMsg)>,
    ack_tx: mpsc::UnboundedSender<(PublicKey, PlayerAck<PublicKey>)>,
    log_tx: mpsc::UnboundedSender<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
    req_tx: mpsc::UnboundedSender<(PublicKey, [u8; 32])>,
    resp_tx: mpsc::UnboundedSender<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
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
    pub(super) log_rx: mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
    pub(super) req_rx: mpsc::UnboundedReceiver<(PublicKey, [u8; 32])>,
    pub(super) resp_rx: mpsc::UnboundedReceiver<(PublicKey, SignedDealerLog<Var, PrivateKey>)>,
}

/// Create the six demux channels: the sender half for [`dkg_reader`], the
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
        DkgDemux { pub_tx, priv_tx, ack_tx, log_tx, req_tx, resp_tx },
        DkgChannels { pub_rx, priv_rx, ack_rx, log_rx, req_rx, resp_rx },
    )
}

/// The demux reader: owns the p2p receiver, decodes each frame by its prefix, and
/// routes the typed message (tagged with its authenticated p2p sender) to the
/// matching phase channel. Runs until the receiver closes.
async fn dkg_reader<R>(mut receiver: R, n_players: NonZeroU32, demux: DkgDemux)
where
    R: Receiver<PublicKey = PublicKey>,
{
    let DkgDemux { pub_tx, priv_tx, ack_tx, log_tx, req_tx, resp_tx } = demux;
    while let Ok((from, buf)) = receiver.recv().await {
        let b = buf.as_ref();
        let Some((&tag, payload)) = b.split_first() else { continue };
        match tag {
            b'P' => {
                if let Ok(m) = <DealerPubMsg<Var>>::decode_cfg(payload, &n_players) {
                    let _ = pub_tx.unbounded_send((from, m));
                }
            }
            b'V' => {
                if let Ok(m) = <DealerPrivMsg>::decode_cfg(payload, &()) {
                    let _ = priv_tx.unbounded_send((from, m));
                }
            }
            b'A' => {
                if let Ok(m) = <PlayerAck<PublicKey>>::decode_cfg(payload, &()) {
                    let _ = ack_tx.unbounded_send((from, m));
                }
            }
            b'L' => {
                if let Ok(m) = <SignedDealerLog<Var, PrivateKey>>::decode_cfg(payload, &n_players) {
                    let _ = log_tx.unbounded_send((from, m));
                }
            }
            // Fetch-by-digest (spec-0004 §5): `Q` = a 32-byte log digest requested by
            // `from`; `R` = a signed log served in reply (decoded like `L`).
            b'Q' => {
                if let Ok(digest) = <[u8; 32]>::try_from(payload) {
                    let _ = req_tx.unbounded_send((from, digest));
                }
            }
            b'R' => {
                if let Ok(m) = <SignedDealerLog<Var, PrivateKey>>::decode_cfg(payload, &n_players) {
                    let _ = resp_tx.unbounded_send((from, m));
                }
            }
            _ => {}
        }
    }
}

/// One distributed DKG / reshare round for **this** node, packed: the fields are the former
/// `dkg_run` free fn's parameters, verbatim and in declaration order — construct with the
/// round's inputs, then [`run`](Self::run). Returns the public `sharing` (`PK_e` + each
/// `Y_{e,i}`, identical across all honest nodes) and **this node's own secret share**.
/// `k_e` is never reconstructed.
///
/// `my_key` is the node's ed25519 identity (p2p + DKG). `dealer_set`/`player_set`
/// are the agreed committees (public, identical across nodes). `prior_share` +
/// `previous` are `Some` only for a reshare (carry the same `k_e` forward).
/// `phase_timeout` bounds each of the four phases. `agreement` settles the
/// canonical qualified-dealer-log set (pass [`LocalAgreement`](crate::LocalAgreement) for the legacy
/// trust-your-own-set behavior, or a consensus-backed impl to prevent forks).
///
/// **Precondition — the mesh must already be connected.** Real p2p DROPS a send to a
/// not-yet-connected peer (no buffering), so the caller must warm the node mesh before
/// invoking this (the all-in-one server does so with a warmup exchange). A robust
/// in-protocol readiness barrier needs a global ready-signal exchange (a per-node
/// "am I connected" probe doesn't guarantee every *peer* is ready when I deal) — a
/// follow-up, ideally coordinated by the mgmt consensus.
pub struct Ceremony<S, R, E, A> {
    pub sender: S,
    pub receiver: R,
    pub context: E,
    pub my_key: PrivateKey,
    pub dealer_set: Set<PublicKey>,
    pub player_set: Set<PublicKey>,
    pub prior_share: Option<Share>,
    pub round: u64,
    pub namespace: Vec<u8>,
    pub previous: Option<DkgOutput>,
    pub phase_timeout: Duration,
    pub agreement: A,
}

impl<S, R, E, A> Ceremony<S, R, E, A>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock,
    A: DkgAgreement,
{
    /// Run the round (the four deadline-bounded phases + agreement + fetch/serve — see the
    /// module doc on [`crate::dkg`]) and return this node's [`DkgShare`].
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
            round,
            namespace,
            previous,
            phase_timeout,
            agreement,
        } = self;
        let n_players = NonZeroU32::new(player_set.len() as u32).ok_or(DkgError::Config("empty player set"))?;
        let my_pk = my_key.public_key();

        // Info is deterministic from the public inputs → identical across nodes.
        let info = Info::<Var, PublicKey>::new::<Faults>(
            &namespace,
            round,
            previous,
            Mode::default(),
            dealer_set.clone(),
            player_set.clone(),
        )
        .map_err(|e| DkgError::Protocol(format!("info: {e:?}")))?;

        // Spawn the demux reader.
        let (demux, mut chans) = dkg_channels();
        context.child("dkg_reader").spawn(move |_| dkg_reader(receiver, n_players, demux));

        // Every committee member is a player.
        let mut player = Player::<Var, PrivateKey>::new(info.clone(), my_key.clone())
            .map_err(|e| DkgError::Protocol(format!("player new: {e:?}")))?;
        let am_dealer = dealer_set.position(&my_pk).is_some();

        // The round-wide resources the phases share (see [`RoundCtx`]).
        let mut ctx = RoundCtx { sender, context, my_pk, dealer_set, player_set, info, phase_timeout };

        // Per-phase boot timing: this runs once per node at boot, so these one-shot `info` lines are
        // the DKG portion of the boot trace — they localize whether the DKG cost is ack/log/gather
        // (message round-trips, bounded by `phase_timeout` + arrivals), the consensus `agree` step,
        // or `finalize` (the Feldman–Desmedt share recovery CPU). `mark` is reset after each phase.
        let dkg_start = Instant::now();
        let mut mark = dkg_start;

        // ----- Phase 1 (deal): only if I'm a dealer -----
        let mut my_dealer = None;
        if am_dealer {
            my_dealer = Some(phase_deal(&mut ctx, &my_key, prior_share, &mut player)?);
        }
        tracing::info!(round, am_dealer, phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 1 (deal) done");
        mark = Instant::now();

        // ----- Phase 2 (ack): as a player, process each dealer's (pub, priv) -----
        let dealers_processed = phase_ack(&mut ctx, &mut player, &mut chans.pub_rx, &mut chans.priv_rx, am_dealer).await;
        tracing::info!(round, dealers_processed, of = ctx.dealer_set.len(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 2 (ack) done");
        mark = Instant::now();

        // ----- Phase 3 (log): as a dealer, collect acks → finalize → broadcast -----
        let mut my_log: Option<SignedDealerLog<Var, PrivateKey>> = None;
        if let Some(dealer) = my_dealer.take() {
            my_log = Some(phase_log(&mut ctx, dealer, &mut chans.ack_rx).await);
        }
        tracing::info!(round, produced_log = my_log.is_some(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 3 (log) done");
        mark = Instant::now();

        // ----- Phase 4 (gather): collect each dealer's verified log VARIANTS -----
        let mut have = phase_gather_logs(&ctx, my_log.take(), &mut chans.log_rx).await;
        tracing::info!(round, dealers_gathered = have.len(), of = ctx.dealer_set.len(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 4 (gather) done");
        mark = Instant::now();

        // Index our gathered logs by digest so we can SERVE them (by digest) to any
        // peer whose agreed set names a log it never received. We serve INLINE — from
        // phase 5a's select and a post-finalize grace loop — because a task spawned as
        // a child of this round is aborted the instant `run` returns (the runtime
        // aborts a completed task's whole subtree), which would strand a late fetcher.
        let signed_by_digest: HashMap<[u8; 32], Bytes> = have
            .values()
            .flat_map(|variants| variants.iter().map(|(d, (_, bytes))| (*d, bytes.clone())))
            .collect();

        // ----- Phase 4.5 (agree): settle the canonical qualified set -----
        let canonical = phase_agree(agreement, round, &have).await?;
        tracing::info!(round, agreed = canonical.len(), phase_ms = mark.elapsed().as_millis() as u64, "dkg phase 4.5 (agree via FS consensus) done");
        mark = Instant::now();

        // ----- Phase 5a (fetch): retrieve any agreed log we don't already hold -----
        phase_fetch_missing(&mut ctx, &canonical, &mut have, &signed_by_digest, &mut chans.req_rx, &mut chans.resp_rx)
            .await?;

        // ----- Phase 5b (finalize): record exactly the agreed variant per dealer -----
        let (output, share) = phase_finalize(&ctx.info, player, &canonical, &have)?;
        tracing::info!(
            round,
            phase_ms = mark.elapsed().as_millis() as u64,
            total_ms = dkg_start.elapsed().as_millis() as u64,
            "dkg phase 5 (fetch+finalize) done — round complete"
        );

        // ----- Phase 5c (serve): keep answering peers' fetches before returning -----
        phase_serve_grace(&mut ctx, &signed_by_digest, &mut chans.req_rx).await;

        Ok(DkgShare { sharing: output.public().clone(), share, output })
    }
}
