//! # reshare — the proactive-reshare driver (Stage 5, the finale)
//!
//! Every generation plumbing piece already exists (slices 1–4): the directory's
//! `(epoch, generation)` axis, the host's share-ring
//! ([`install_generation`](fp_p2p::EvalMailbox::install_generation)), the gather pinning the
//! latest generation ([`install_view`](fp_p2p::EvalMailbox::install_view)),
//! [`FsCommand::Finalize`]`{generation}`, [`dkg_run`]'s reshare mode, and the config knobs
//! `R = reshare_interval_blocks` + `N = active_generations`. **What was missing: nothing
//! DROVE a reshare at runtime.** This module is that driver.
//!
//! The generation-0 dance runs once at boot (`node-full`): DKG → agree the qualified logs
//! over the FS log → submit `Finalize{generation:0}` → install the share. The reshare driver
//! runs that **same** dance per `R`-block boundary for `generation = g+1`, keeping `PK_e` and
//! the fingerprint `F` stable (a reshare refreshes each node's share `s_{e,i}` / `Y_i`, never
//! the group key `k_e`). It keeps the ONE always-on unified engine and drives reshare via
//! `dkg_run` + the agreement seam — it does NOT spin per-epoch consensus engines.
//!
//! ## How the DKG channel is supplied per round
//!
//! [`dkg_run`] consumes its `Receiver` for a single round (its internal demux reader is torn
//! down when the round returns). A recurring driver therefore owns ONE dedicated persistent
//! reshare p2p channel and hands each round a **fresh** receiver: a persistent
//! [`reshare_reader`] actor owns the real receiver and forwards each message to the current
//! round's inbox; a [`RoundReceiver`] adapter (`commonware_p2p::Receiver`) drains that inbox.
//! The `Sender` is simply cloned per round (`LimitedSender: Clone`). This works identically on
//! the real `authenticated::lookup` network and the deterministic simulated network — the
//! channel is registered once, up front.
//!
//! ## Serialization + crypto placement (hardening)
//!
//! Only ONE reshare round is ever in flight: the loop `await`s the round to completion before
//! it will act on the next boundary. The round's [`dkg_run`] — BLS-heavy `Dealer::start` /
//! `player.finalize` (Lagrange + pairings) — is spawned `.shared(true)` onto the runtime's
//! blocking pool, so it never starves the cooperative OPRF `gather` + Simplex timers.
//!
//! ## Reliable + ordered rollover
//!
//! Both halves of the rollover now land on the host's ONE Evaluate actor
//! ([`EvalMailbox`](fp_p2p::EvalMailbox)) — but they remain two distinct, ORDERED steps. The new
//! share reaches the share ring **reliably** ([`install_generation`](fp_p2p::EvalMailbox::install_generation),
//! whose `Err` means the actor is gone — not the lossy, idempotent status verdicts), and only
//! then, after a crossover grace, does this host roll the generation its own gathers PIN
//! ([`install_view`](fp_p2p::EvalMailbox::install_view)). Never pin `g+1` before enough hosts
//! can answer for it, or the pinned-generation `gather` finds too few `g+1` answerers. `N ≥ 2`
//! keeps the old generation serving throughout the crossover.

use std::time::Duration;

use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, IoBuf, Spawner};
use commonware_utils::ordered::Set;
use futures::channel::mpsc as fmpsc;
use futures::{FutureExt, StreamExt};

use fp_core::{FpSuite, PsoFpV1, Sharing};
use fp_p2p::{dkg_run, DkgShare, EvalMailbox};
use fp_state::fs::FsCommand;

use crate::agreement::FsConsensusAgreement;
use crate::marshal::FsHandle;

type Suite = PsoFpV1;
type Var = <Suite as FpSuite>::Variant;

/// One inbound p2p message on the reshare DKG channel: the authenticated sender + its payload.
type ChannelMessage = (PublicKey, IoBuf);

// ----- the persistent reshare DKG channel (fresh receiver per round over one real channel) -----

/// The reshare DKG channel is closed (the real p2p receiver ended or the reader stopped).
#[derive(Debug, thiserror::Error)]
#[error("reshare dkg channel closed")]
pub struct ChannelClosed;

/// A `commonware_p2p::Receiver` backed by an in-process inbox the persistent [`reshare_reader`]
/// forwards into — so each reshare round gets a "fresh" receiver while ONE real channel receiver
/// is owned for the whole process. Forwards the untouched [`IoBuf`], so `dkg_run`'s inner reader
/// decodes exactly as it would off the wire.
struct RoundReceiver {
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

/// The persistent reader actor: owns the real reshare-channel receiver and forwards every
/// message to the **current** round's inbox (swapped via `set_inbox`). Actor + channels, no
/// lock. Between rounds `current` is `None` and stray traffic is dropped; because rounds are
/// serialized and each lingers through its serve phase, no cross-round bleed reaches the next.
async fn reshare_reader<R>(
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

/// Owns the reshare DKG channel for the process lifetime and hands each round a fresh
/// `(Sender, RoundReceiver)`. The `Sender` is a cheap clone; the `RoundReceiver` is a fresh
/// inbox registered with the persistent [`reshare_reader`].
struct ReshareDkgChannel<S> {
    sender: S,
    set_inbox: fmpsc::UnboundedSender<fmpsc::UnboundedSender<ChannelMessage>>,
}

impl<S> ReshareDkgChannel<S>
where
    S: Sender<PublicKey = PublicKey>,
{
    /// Spawn the persistent reader over the real `(sender, receiver)`; returns the channel.
    fn new<R, E>(ctx: &E, sender: S, receiver: R) -> Self
    where
        R: Receiver<PublicKey = PublicKey>,
        E: Spawner,
    {
        let (set_inbox, set_rx) = fmpsc::unbounded();
        // Detached child of the driver's context: lives across rounds (unlike `dkg_run`'s own
        // inner reader, which is torn down each round). It stops when the driver drops.
        drop(ctx.child("reshare_reader").spawn(move |_| reshare_reader(receiver, set_rx)));
        Self { sender, set_inbox }
    }

    /// A fresh channel for the next round: clone the sender, install a new inbox with the reader.
    fn round(&mut self) -> (S, RoundReceiver) {
        let (tx, rx) = fmpsc::unbounded();
        let _ = self.set_inbox.unbounded_send(tx);
        (self.sender.clone(), RoundReceiver { rx })
    }
}

// ----- the driver -----

/// Static (process-lifetime) inputs to the reshare driver.
pub struct ReshareParams {
    /// This node's ed25519 identity (p2p + DKG), same as gen-0.
    pub my_key: PrivateKey,
    /// The committee — dealers AND players are the full stable set for a proactive reshare.
    pub node_set: Set<PublicKey>,
    /// The DKG namespace (`P2P_NAMESPACE`).
    pub namespace: Vec<u8>,
    /// Per-phase deadline inside `dkg_run` (deal / ack / log / gather / fetch / serve-linger).
    pub phase_timeout: Duration,
    /// Outer bound on the agreement seam (retryable `Timeout`); margin over one real round.
    pub agreement_timeout: Duration,
    /// After the local ring installs `g+1`, wait this long before this host's gathers PIN
    /// `g+1` — the crossover window in which the OTHER hosts install their `g+1` rings while
    /// everyone still serves `g`. (Pre-merge this separated the node ring from a *separate*
    /// co-located gateway identity; post-merge the host that pins `g+1` is the host that just
    /// installed it, so the grace covers only peer lag — the same safety property, since a
    /// pinned generation is only useful once ≥ `t` hosts can answer for it.)
    pub crossover_grace: Duration,
    /// The (fixed) key epoch this driver reshares within.
    pub epoch: u32,
    /// `R` — reshare cadence in blocks (`0` disables the driver).
    ///
    /// The transition buffer `N = active_generations` is NOT a driver knob: it is enforced at
    /// construction by the three retention windows the crossover relies on — the Evaluate
    /// actor's pinned-view window ([`eval_spawn`](fp_p2p::eval_spawn)), the node ring's
    /// `GENERATIONS_RETAINED`, and the directory's `keep_generations` — which the caller must
    /// keep aligned (all default to 3). The driver only drives the cadence.
    pub reshare_interval_blocks: u64,
    /// The directory `Finalize.members` `(node_id, endpoint, ed25519 key)`, byte-identical on
    /// every node so the N `Finalize{g+1}` submissions command-id-dedup to one.
    pub finalize_members: Vec<(u32, String, PublicKey)>,
    /// `[opens_day, expires_day]` for the epoch (generation-invariant window).
    pub window: (u64, u64),
}

/// Run the proactive-reshare driver forever (until the FS plane closes): on each applied-height
/// ping, when `R > 0` and a new `R`-block boundary is due, run **one** serialized reshare round
/// for the next generation. See the module docs for the full contract.
///
/// `initial` is gen-0's [`DkgShare`] — the reshare chain's seed (`previous`/`prior_share` for
/// generation 1). Spawn this on a long-lived context (never abort it); it owns its state and
/// communicates only over channels (project rule: actor/loop + channels, never `Arc<Mutex>`).
#[allow(clippy::too_many_arguments)]
pub async fn run_reshare_driver<S, R, E>(
    ctx: E,
    fs_handle: FsHandle<Suite>,
    reshare_sender: S,
    reshare_receiver: R,
    mailbox: EvalMailbox,
    params: ReshareParams,
    initial: DkgShare,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    let r = params.reshare_interval_blocks;
    if r == 0 {
        tracing::debug!("reshare disabled (reshare_interval_blocks = 0)");
        return; // reshare disabled — the driver is inert
    }
    let Some(mut pings) = fs_handle.subscribe().await else {
        tracing::warn!("reshare driver: FS plane closed before subscribe");
        return;
    };

    let mut channel = ReshareDkgChannel::new(&ctx, reshare_sender, reshare_receiver);
    let mut current_gen: u32 = 0; // gen-0 installed at boot
    let mut prior = initial; // reshare-chain state (output + share threaded forward)

    while let Some(height) = pings.recv().await {
        // Deterministic per-height trigger: the boundary for generation g is height g·R, and
        // `due` is the highest generation whose boundary has passed. All nodes compute this
        // identically, so their `AgreeQualifiedLogs` round numbers align. We advance one
        // generation at a time (so a missed/lossy ping never skips a generation).
        let due = height / r;
        if due <= current_gen as u64 {
            continue; // no new boundary since the last completed reshare
        }
        let generation = current_gen + 1;

        tracing::info!(height, generation, "reshare boundary — driving generation rollover");
        match run_round(&ctx, &fs_handle, &mut channel, &mailbox, &params, &prior, generation).await {
            Some(new_share) => {
                prior = new_share;
                current_gen = generation;
                tracing::info!(generation, "reshare generation installed — PK_e / F unchanged");
            }
            None => {
                // Retryable (e.g. agreement timeout): leave `current_gen` unchanged and try
                // again at the next boundary. The round is bounded, so we never hang here.
                tracing::warn!(generation, "reshare round failed; retrying at the next boundary");
            }
        }
    }
    tracing::warn!("reshare driver: applied-height ping stream ended");
}

/// One serialized reshare round for `generation`. Returns the new [`DkgShare`] on success, or
/// `None` (retryable) on any failure. Crypto runs on the blocking pool; the rollover is
/// share-ring-first then pinned-view, with a crossover grace between.
#[allow(clippy::too_many_arguments)] // 7 distinct long-lived resources; the per-round scalars are derived inside
async fn run_round<S, E>(
    ctx: &E,
    fs_handle: &FsHandle<Suite>,
    channel: &mut ReshareDkgChannel<S>,
    mailbox: &EvalMailbox,
    params: &ReshareParams,
    prior: &DkgShare,
    generation: u32,
) -> Option<DkgShare>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    // Per-round scalars, derived (identical on every node): the agreement round number is the
    // generation (distinct from gen-0's round 0), and the window is generation-invariant.
    let round = generation as u64;
    let (opens_day, expires_day) = params.window;

    // 1. Fresh DKG channel for this round + the bounded consensus-backed agreement seam. The
    //    agreement's clock is a child context (`tokio::Context` isn't `Clone`; `child` is how
    //    the runtime hands out fresh contexts).
    let (send, recv) = channel.round();
    let agreement = FsConsensusAgreement::new(
        fs_handle.clone(),
        ctx.child("reshare_agree"),
        params.agreement_timeout,
    );

    // 2. Reshare `dkg_run` (same `k_e`: `previous` = prior output, `prior_share` = prior share),
    //    spawned `.shared(true)` so its BLS work stays OFF the cooperative pool.
    let my_key = params.my_key.clone();
    let dealer_set = params.node_set.clone();
    let player_set = params.node_set.clone();
    let namespace = params.namespace.clone();
    let phase_timeout = params.phase_timeout;
    let prior_share = Some(prior.share.clone());
    let previous = Some(prior.output.clone());
    let handle = ctx.child("reshare_dkg").shared(true).spawn(move |c| {
        dkg_run(
            send, recv, c, my_key, dealer_set, player_set, prior_share, round, namespace,
            previous, phase_timeout, agreement,
        )
    });
    let new = match handle.await {
        Ok(Ok(share)) => share,
        Ok(Err(e)) => {
            tracing::warn!(generation, error = %e, "reshare dkg_run failed");
            return None;
        }
        Err(e) => {
            tracing::warn!(generation, error = ?e, "reshare dkg_run task join failed");
            return None;
        }
    };
    let sharing: Sharing<Var> = new.sharing.clone();

    // 3. Record the epoch/generation directory THROUGH consensus. Byte-identical across nodes
    //    (canonical PK_e + Y_i, fixed members + window, same generation) → command-id-deduped.
    fs_handle.submit(FsCommand::Finalize {
        epoch: params.epoch,
        generation,
        opens_day,
        expires_day,
        sharing: sharing.clone(),
        members: params.finalize_members.clone(),
    });

    // 4. Share ring FIRST, RELIABLY — an `Err` here means the Evaluate actor is gone, not that
    //    the message was dropped for capacity, and a lost `InstallGeneration` (unlike an
    //    idempotent, re-sent status verdict) would silently leave this host unable to serve
    //    `g+1` for good. So it aborts the round rather than proceeding to pin a generation
    //    this host cannot answer for.
    if mailbox.install_generation(params.epoch, generation, new.share.clone()).await.is_err() {
        tracing::warn!(generation, "Evaluate actor gone — cannot install reshared share");
        return None;
    }

    // 5. Crossover grace, THEN pin `g+1` for this host's gathers. The two steps stay ORDERED
    //    and separated even though both now go to the same actor: during the grace every host
    //    installs its `g+1` ring while every gather still pins `g` (still fully served); after
    //    it, ≥ t hosts hold `g+1`, so the pinned-`g+1` gather finds its answerers. `N ≥ 2`
    //    keeps `g` live throughout, so a compute mid-crossover never sees an OPRF outage.
    ctx.sleep(params.crossover_grace).await;
    mailbox.install_view(generation, sharing);

    Some(new)
}
