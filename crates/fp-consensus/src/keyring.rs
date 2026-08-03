//! # keyring — the per-epoch key lifecycle driver (rollover + proactive reshare)
//!
//! The generalization of the old single-epoch reshare driver: ONE driver owns the host's
//! whole **keyring** — a chain per served epoch — and drives every DKG round the keyring
//! ever needs at runtime:
//!
//! - **Rollover** (the epoch fix): at the first finalized height whose consensus day
//!   reaches `opens_day(e_next) - rollover_lead_days`, run a **fresh-key** DKG for the next
//!   settlement week (`k_{e+1}` is new — a rollover is a new key, never a reshare), submit
//!   its `Finalize`, install the share into the share ring, and publish the pinned view
//!   after a crossover grace. `rollover_lead_days = 0` is the kill switch.
//! - **Proactive reshare**: per epoch, every `R = reshare_interval_blocks` blocks measured
//!   from that epoch's own chain origin, reshare to generation `g+1` (same `k_e`/`PK_e`/`F`,
//!   refreshed shares) — the old driver's behavior, now origin-relative so concurrently
//!   served epochs each keep their own cadence.
//! - **Pruning**: a chain past its `expires_day` is dropped from the driver (the share
//!   erasure itself is the lifecycle bridge's job — verdicts drive S4; the driver merely
//!   stops driving rounds for a dead epoch).
//!
//! Every trigger is a **pure function of finalized height** through the [`TimeAnchor`]
//! (never wall clock), so all nodes pick identical rounds in an identical order; round
//! numbers are the packed [`fp_types::key_round`]`(epoch, generation)` namespace (D1), so
//! concurrent epochs' rounds can never collide on the shared agreement log.
//!
//! ## How the DKG channel is supplied per round
//!
//! [`dkg_run`] consumes its `Receiver` for a single round (its internal demux reader is torn
//! down when the round returns). A recurring driver therefore owns ONE dedicated persistent
//! keyring p2p channel and hands each round a **fresh** receiver: a persistent
//! [`keyring_reader`] actor owns the real receiver and forwards each message to the current
//! round's inbox; a [`RoundReceiver`] adapter (`commonware_p2p::Receiver`) drains that inbox.
//! The `Sender` is simply cloned per round (`LimitedSender: Clone`). This works identically on
//! the real `authenticated::lookup` network and the deterministic simulated network — the
//! channel is registered once, up front. [`KeyringDkgChannel`] is **public** because the boot
//! path reuses it: cold boot runs up to four serialized gen-0 DKGs (one per in-window epoch,
//! D5) over the one `DKG_CHANNEL` registration.
//!
//! ## Serialization + crypto placement (hardening)
//!
//! Only ONE round is ever in flight — rollover or reshare, at most one per applied-height
//! ping: the loop `await`s the round to completion before it will act on the next trigger.
//! The round's [`dkg_run`] — BLS-heavy `Dealer::start` / `player.finalize` (Lagrange +
//! pairings) — is spawned `.shared(true)` onto the runtime's blocking pool, so it never
//! starves the cooperative OPRF `gather` + Simplex timers.
//!
//! ## Reliable + ordered rollout
//!
//! Both halves of a rollover/reshare land on the host's ONE Evaluate actor
//! ([`EvalMailbox`]) — but they remain two distinct, ORDERED steps. A new share reaches the
//! share ring **reliably** ([`EvalMailbox::install_generation`], whose `Err` means the actor
//! is gone — not the lossy, idempotent status verdicts), and only then, after a crossover
//! grace, does this host roll the `(epoch, generation)` its own gathers PIN
//! ([`EvalMailbox::install_view`]). Never pin before enough hosts can answer for it, or the
//! pinned gather finds too few answerers. `N ≥ 2` keeps the old generation serving throughout
//! a reshare crossover; a rollover's new epoch serves only from its `opens_day`, so its grace
//! merely paces the pinned-view publish.

use std::collections::BTreeMap;
use std::time::Duration;

use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, IoBuf, Spawner};
use commonware_utils::ordered::Set;
use futures::channel::mpsc as fmpsc;
use futures::{FutureExt, StreamExt};

use fp_core::{FpSuite, PsoFpV1, Sharing};
use fp_p2p::{dkg_run, DkgShare, EvalMailbox};
use fp_state::dedup::TimeAnchor;
use fp_state::fs::FsCommand;
use fp_state::management::canonical_window;

use crate::agreement::FsConsensusAgreement;
use crate::marshal::FsHandle;

type Suite = PsoFpV1;
type Var = <Suite as FpSuite>::Variant;

/// One inbound p2p message on the keyring DKG channel: the authenticated sender + its payload.
type ChannelMessage = (PublicKey, IoBuf);

// ----- the persistent keyring DKG channel (fresh receiver per round over one real channel) -----

/// The keyring DKG channel is closed (the real p2p receiver ended or the reader stopped).
#[derive(Debug, thiserror::Error)]
#[error("keyring dkg channel closed")]
pub struct ChannelClosed;

/// A `commonware_p2p::Receiver` backed by an in-process inbox the persistent [`keyring_reader`]
/// forwards into — so each round gets a "fresh" receiver while ONE real channel receiver
/// is owned for the whole process. Forwards the untouched [`IoBuf`], so `dkg_run`'s inner reader
/// decodes exactly as it would off the wire.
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
/// inbox registered with the persistent [`keyring_reader`]. Public: the driver owns one over
/// `DKG_RESHARE_CHANNEL`, and cold boot owns one over `DKG_CHANNEL` for its up-to-four
/// serialized gen-0 rounds (D5) — `dkg_run` consumes a receiver per round, and each real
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
        // Detached child of the caller's context: lives across rounds (unlike `dkg_run`'s own
        // inner reader, which is torn down each round). It stops when the owner drops.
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

// ----- the driver -----

/// Static (process-lifetime) inputs to the keyring driver.
pub struct KeyringParams {
    /// This host's ed25519 identity (p2p + DKG), same as gen-0.
    pub my_key: PrivateKey,
    /// The committee — dealers AND players are the full stable set for every round.
    pub node_set: Set<PublicKey>,
    /// The DKG namespace (`P2P_NAMESPACE`).
    pub namespace: Vec<u8>,
    /// Per-phase deadline inside `dkg_run` (deal / ack / log / gather / fetch / serve-linger).
    pub phase_timeout: Duration,
    /// Outer bound on the agreement seam (retryable `Timeout`); margin over one real round.
    pub agreement_timeout: Duration,
    /// After the share ring installs a new `(epoch, generation)`, wait this long before
    /// publishing the pinned view — the crossover window in which peers install their rings
    /// while everyone still gathers the previous pin.
    pub crossover_grace: Duration,
    /// `R` — per-epoch reshare cadence in blocks, measured from each chain's origin
    /// (`0` disables resharing; rollover is independent).
    ///
    /// The transition buffer `N = active_generations` is NOT a driver knob: it is enforced at
    /// construction by the three retention windows the crossover relies on — the Evaluate
    /// actor's pinned-view window ([`eval_spawn`](fp_p2p::eval_spawn)), the node ring's
    /// `GENERATIONS_RETAINED`, and the directory's `keep_generations` — which the caller must
    /// keep aligned (all default to 3). The driver only drives the cadence.
    pub reshare_interval_blocks: u64,
    /// How many days before `opens_day(e_next)` the rollover DKG runs (`0` = kill switch:
    /// no automatic rollover). Height-pure via `anchor`, so every node triggers identically.
    pub rollover_lead_days: u64,
    /// The consensus height → UTC-day mapping (genesis + block interval) — the ONLY clock
    /// the driver ever reads.
    pub anchor: TimeAnchor,
    /// The directory `Finalize.members` `(node_id, endpoint, ed25519 key)`, byte-identical on
    /// every node so the N `Finalize` submissions command-id-dedup to one.
    pub finalize_members: Vec<(u32, String, PublicKey)>,
    /// A floor on the FIRST epoch the driver may ever attempt to roll to — `max(every epoch
    /// this process has ever seen finalized) + 1`, from BOTH the D5 boot set and (after a
    /// restart) the recovered directory, which can extend past the original boot set if
    /// rollovers had already advanced it in a prior run. Without this floor, a restart where
    /// `initial` holds fewer chains than the directory actually knows about (the P2-sealing
    /// restart gap: a recovered-but-shareless epoch is never a chain) would derive the cursor
    /// from `initial` alone and could re-attempt an already-finalized epoch number — wasteful
    /// at best (SplitBrain rejects it) and a correctness hazard to rely on that backstop for.
    /// `0` for a genuinely fresh deployment (nothing has ever been finalized).
    pub next_epoch_floor: u32,
}

/// One served epoch's live reshare chain: its newest installed generation, the height its
/// cadence is measured from, and the prior round's [`DkgShare`] (the reshare seed).
struct EpochChain {
    generation: u32,
    /// The height the epoch's reshare cadence counts from: `0` for boot epochs; for a
    /// rolled-over epoch, the DETERMINISTIC first height of its trigger day (identical on
    /// every node — never the local completion height, which could skew cadences).
    origin_height: u64,
    prior: DkgShare,
}

/// The first finalized height whose consensus day reaches `day` (0 if genesis is already
/// past it) — the deterministic inverse of [`TimeAnchor::current_day`], used to give a
/// rolled-over epoch the SAME reshare-cadence origin on every node.
fn first_height_of_day(anchor: &TimeAnchor, day: u64) -> u64 {
    let target_secs = day.saturating_mul(86_400);
    let from_genesis = target_secs.saturating_sub(anchor.genesis_secs);
    from_genesis.div_ceil(anchor.block_interval_secs.max(1))
}

/// Run the keyring driver forever (until the FS plane closes): on each applied-height ping,
/// prune expired chains, then run at most **one** serialized round — a rollover DKG for the
/// next epoch if its lead window has opened, else the first due per-epoch reshare. See the
/// module docs for the full contract.
///
/// `initial` seeds one chain per boot epoch (its gen-0 [`DkgShare`], origin height 0) — the
/// D5 in-window set. The next rollover target is `max(initial) + 1` and the cursor only ever
/// moves forward, so an epoch that ever had a key is **never** re-DKG'd (a fresh `k_e` would
/// fork fingerprints; the directory's SplitBrain guard is the backstop). Spawn this on a
/// long-lived context (never abort it); it owns its state and communicates only over
/// channels (project rule: actor/loop + channels, never `Arc<Mutex>`).
#[allow(clippy::too_many_arguments)]
pub async fn run_keyring_driver<S, R, E>(
    ctx: E,
    fs_handle: FsHandle<Suite>,
    keyring_sender: S,
    keyring_receiver: R,
    mailbox: EvalMailbox,
    params: KeyringParams,
    initial: BTreeMap<u32, DkgShare>,
) where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    let r = params.reshare_interval_blocks;
    let lead = params.rollover_lead_days;
    if r == 0 && lead == 0 {
        tracing::debug!("keyring driver disabled (reshare_interval_blocks = 0, rollover_lead_days = 0)");
        return; // nothing to drive — the driver is inert
    }
    let Some(mut pings) = fs_handle.subscribe().await else {
        tracing::warn!("keyring driver: FS plane closed before subscribe");
        return;
    };

    let mut channel = KeyringDkgChannel::new(&ctx, keyring_sender, keyring_receiver);
    // The rollover cursor: strictly monotone, so no epoch that ever had a key can be
    // re-DKG'd even after its chain is pruned (D5 fork guard). Floored by
    // `next_epoch_floor` so a restart where a recovered-but-shareless epoch (no local chain
    // — the P2-sealing gap) sits ABOVE every chain in `initial` still starts the cursor past
    // it, not past merely the chains this process happens to hold shares for.
    let mut next_epoch = params.next_epoch_floor.max(initial.keys().next_back().map_or(0, |&e| e + 1));
    let mut chains: BTreeMap<u32, EpochChain> = initial
        .into_iter()
        .map(|(e, share)| (e, EpochChain { generation: 0, origin_height: 0, prior: share }))
        .collect();

    while let Some(height) = pings.recv().await {
        // Consensus "today" — height-pure (never wall clock), so all nodes agree on it.
        let day = params.anchor.current_day(height);

        // 1. Prune chains past their window: the driver stops driving them. Share erasure
        //    (S4) is the lifecycle bridge's job, via Expired verdicts — not ours.
        chains.retain(|&e, _| {
            let alive = day <= canonical_window(e).1;
            if !alive {
                tracing::info!(epoch = e, day, "keyring: epoch expired — chain pruned (verdicts drive erasure)");
            }
            alive
        });

        // 2. Rollover: the next week's fresh-key DKG, `lead` days before it opens. Height-
        //    pure trigger, one epoch per ping (a long stall catches up ping by ping).
        if lead > 0 && day >= canonical_window(next_epoch).0.saturating_sub(lead) {
            let epoch = next_epoch;
            tracing::info!(height, day, epoch, "rollover window open — driving the next epoch's DKG");
            match run_round(&ctx, &fs_handle, &mut channel, &mailbox, &params, epoch, 0, None).await {
                Some(share) => {
                    // Cadence origin = the trigger day's first height (deterministic across
                    // nodes), NOT this node's local completion height.
                    let origin_height =
                        first_height_of_day(&params.anchor, canonical_window(epoch).0.saturating_sub(lead));
                    chains.insert(epoch, EpochChain { generation: 0, origin_height, prior: share });
                    next_epoch += 1;
                    tracing::info!(epoch, "rollover complete — new epoch installed (Live at opens_day)");
                }
                None => {
                    // Retryable (e.g. agreement timeout): the cursor stays, so the next ping
                    // retries the SAME round number. The round is bounded, so we never hang.
                    tracing::warn!(epoch, "rollover round failed; retrying at the next ping");
                }
            }
            continue; // strictly one round per ping
        }

        // 3. Proactive reshare: the first chain whose origin-relative boundary has passed.
        //    `(height - origin) / R` is the due generation — advanced one at a time, so a
        //    missed/lossy ping never skips a generation.
        if r == 0 {
            continue;
        }
        let due = chains.iter().find_map(|(&e, chain)| {
            ((height.saturating_sub(chain.origin_height)) / r > chain.generation as u64)
                .then_some((e, chain.generation + 1))
        });
        let Some((epoch, generation)) = due else { continue };

        tracing::info!(height, epoch, generation, "reshare boundary — driving generation rollover");
        // Borrow the chain's prior share only for the round (`DkgShare` is deliberately not
        // `Clone` — the secret share is cloned field-wise inside `run_round` where needed).
        let result = {
            let prior = &chains.get(&epoch).expect("due chain exists").prior;
            run_round(&ctx, &fs_handle, &mut channel, &mailbox, &params, epoch, generation, Some(prior)).await
        };
        match result {
            Some(new_share) => {
                let chain = chains.get_mut(&epoch).expect("due chain exists");
                chain.prior = new_share;
                chain.generation = generation;
                tracing::info!(epoch, generation, "reshare generation installed — PK_e / F unchanged");
            }
            None => {
                // Retryable (e.g. agreement timeout): leave the chain unchanged and try
                // again at the next ping. The round is bounded, so we never hang here.
                tracing::warn!(epoch, generation, "reshare round failed; retrying");
            }
        }
    }
    tracing::warn!("keyring driver: applied-height ping stream ended");
}

/// One serialized DKG round for `(epoch, generation)`: a **reshare** when `prior` is given
/// (same `k_e`, refreshed shares), a **fresh-key** round when it is `None` (a rollover —
/// `k_e` is new, no party ever holds it). Returns the new [`DkgShare`] on success, or `None`
/// (retryable) on any failure. Crypto runs on the blocking pool; the rollout is share-ring
/// first then pinned-view, with a crossover grace between.
#[allow(clippy::too_many_arguments)] // 7 distinct long-lived resources; the per-round scalars are derived inside
async fn run_round<S, E>(
    ctx: &E,
    fs_handle: &FsHandle<Suite>,
    channel: &mut KeyringDkgChannel<S>,
    mailbox: &EvalMailbox,
    params: &KeyringParams,
    epoch: u32,
    generation: u32,
    prior: Option<&DkgShare>,
) -> Option<DkgShare>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    // Per-round scalars, derived (identical on every node): the agreement round number is
    // the packed `key_round(epoch, generation)` namespace (D1 — concurrent epochs' rounds
    // can never collide), and the window is the epoch's canonical one.
    let round = fp_types::key_round(epoch, generation);
    let (opens_day, expires_day) = canonical_window(epoch);

    // 1. Fresh DKG channel for this round — installed FIRST, then a one-phase settle before
    //    any frame is sent. Deals are one-shot (dkg phase 1), and hosts reach a trigger at
    //    slightly different times (ping skew; at boot, driver-spawn skew — a rollover whose
    //    lead window is already open at genesis is due on the very first ping): a deal that
    //    arrives before a peer swapped its inbox would die in the previous round's buffers
    //    and fail the round. Pre-install + settle keeps the fastest node's phase 1 behind
    //    every peer's inbox swap. Then the bounded consensus-backed agreement seam (its
    //    clock is a child context — `tokio::Context` isn't `Clone`).
    let (send, recv) = channel.round();
    ctx.sleep(params.phase_timeout).await;
    let agreement = FsConsensusAgreement::new(
        fs_handle.clone(),
        ctx.child("keyring_agree"),
        params.agreement_timeout,
    );

    // 2. `dkg_run`, spawned `.shared(true)` so its BLS work stays OFF the cooperative pool.
    //    Reshare mode (same `k_e`) iff `prior` is given: `previous` = prior output,
    //    `prior_share` = prior share; a rollover passes neither → fresh random `k_e`.
    let my_key = params.my_key.clone();
    let dealer_set = params.node_set.clone();
    let player_set = params.node_set.clone();
    let namespace = params.namespace.clone();
    let phase_timeout = params.phase_timeout;
    let prior_share = prior.map(|p| p.share.clone());
    let previous = prior.map(|p| p.output.clone());
    let handle = ctx.child("keyring_dkg").shared(true).spawn(move |c| {
        dkg_run(
            send, recv, c, my_key, dealer_set, player_set, prior_share, round, namespace,
            previous, phase_timeout, agreement,
        )
    });
    let new = match handle.await {
        Ok(Ok(share)) => share,
        Ok(Err(e)) => {
            tracing::warn!(epoch, generation, error = %e, "keyring dkg_run failed");
            return None;
        }
        Err(e) => {
            tracing::warn!(epoch, generation, error = ?e, "keyring dkg_run task join failed");
            return None;
        }
    };
    let sharing: Sharing<Var> = new.sharing.clone();

    // 3. Record the epoch/generation directory THROUGH consensus. Byte-identical across nodes
    //    (canonical PK_e + Y_i, fixed members + window, same generation) → command-id-deduped.
    fs_handle.submit(FsCommand::Finalize {
        epoch,
        generation,
        opens_day,
        expires_day,
        sharing: sharing.clone(),
        members: params.finalize_members.clone(),
    });

    // 4. Share ring FIRST, RELIABLY — an `Err` here means the Evaluate actor is gone, not
    //    that the message was dropped for capacity, and a lost `InstallGeneration` (unlike
    //    an idempotent, re-sent status verdict) would silently leave this host unable to
    //    serve the new share for good. A rollover's brand-new epoch enters the ring at
    //    whatever status `apply_statuses` next reports (Pending until `opens_day`); a
    //    reshare's epoch keeps its already-Live status (`or_insert` semantics inside
    //    `EvalControl::InstallGeneration`).
    if mailbox.install_generation(epoch, generation, new.share.clone()).await.is_err() {
        tracing::warn!(epoch, generation, "Evaluate actor gone — cannot install new share");
        return None;
    }

    // 5. Crossover grace, THEN publish the pinned view. During the grace every host installs
    //    its ring while every gather still pins the previous view (still fully served);
    //    after it, ≥ t hosts hold the new share, so the pinned gather finds its answerers.
    //    For a reshare `N ≥ 2` keeps the old generation live throughout, so a compute
    //    mid-crossover never sees an OPRF outage; a rollover's epoch isn't Live before
    //    `opens_day` anyway.
    ctx.sleep(params.crossover_grace).await;
    mailbox.install_view(epoch, generation, sharing);

    Some(new)
}
