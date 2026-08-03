//! [`KeyringDriver`] — the per-epoch key lifecycle actor (rollover + proactive reshare) —
//! and its static [`KeyringParams`]. See the [module docs](super) for the full contract.

use std::collections::BTreeMap;
use std::time::Duration;

use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::ordered::Set;

use fp_core::{FpSuite, PsoFpV1, Sharing};
use fp_p2p::{Ceremony, DkgShare, EvalMailbox};
use fp_state::dedup::TimeAnchor;
use fp_state::fs::FsCommand;
use fp_state::management::canonical_window;

use super::channel::KeyringDkgChannel;
use super::schedule;
use crate::agreement::FsConsensusAgreement;
use crate::fs_store::FsMailbox;

type Suite = PsoFpV1;
type Var = <Suite as FpSuite>::Variant;

/// Static (process-lifetime) inputs to the keyring driver.
pub struct KeyringParams {
    /// This host's ed25519 identity (p2p + DKG), same as gen-0.
    pub my_key: PrivateKey,
    /// The committee — dealers AND players are the full stable set for every round.
    pub node_set: Set<PublicKey>,
    /// The DKG namespace (`P2P_NAMESPACE`).
    pub namespace: Vec<u8>,
    /// Per-phase deadline inside the ceremony (deal / ack / log / gather / fetch / serve-linger).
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
    /// actor's pinned-view window, the node ring's `GENERATIONS_RETAINED`, and the directory's
    /// `keep_generations` — which the caller must keep aligned (all default to 3). The driver
    /// only drives the cadence.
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

/// The keyring driver actor: ONE driver owns the host's whole keyring — a chain per served
/// epoch — and drives every DKG round the keyring ever needs at runtime (rollover + proactive
/// reshare; see the [module docs](super)). Construct it with the same values the old
/// `run_keyring_driver` free fn took (fields in that declaration order), then spawn
/// [`KeyringDriver::run`] on a long-lived context (never abort it); it owns its state and
/// communicates only over channels (project rule: actor/loop + channels, never `Arc<Mutex>`).
pub struct KeyringDriver<S, R, E> {
    /// The driver's long-lived spawn/clock context.
    pub ctx: E,
    /// The FS plane: applied-height ping subscription + `Finalize` submission + agreement.
    pub fs_handle: FsMailbox<Suite>,
    /// The dedicated persistent keyring p2p channel's sender half (cloned per round).
    pub keyring_sender: S,
    /// The real keyring p2p receiver, owned for the process lifetime by the driver's
    /// [`KeyringDkgChannel`] reader.
    pub keyring_receiver: R,
    /// The host's ONE Evaluate actor: share-ring installs (reliable) + pinned-view publishes.
    pub mailbox: EvalMailbox,
    /// Static (process-lifetime) inputs.
    pub params: KeyringParams,
    /// Seeds one chain per boot epoch (its gen-0 [`DkgShare`], origin height 0) — the D5
    /// in-window set.
    pub initial: BTreeMap<u32, DkgShare>,
}

impl<S, R, E> KeyringDriver<S, R, E>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    /// Run the keyring driver forever (until the FS plane closes): on each applied-height
    /// ping, prune expired chains, then run at most **one** serialized round — a rollover DKG
    /// for the next epoch if its lead window has opened, else the first due per-epoch
    /// reshare. See the [module docs](super) for the full contract.
    ///
    /// [`Self::initial`] seeds one chain per boot epoch. The next rollover target is
    /// `max(initial) + 1` and the cursor only ever moves forward, so an epoch that ever had a
    /// key is **never** re-DKG'd (a fresh `k_e` would fork fingerprints; the directory's
    /// SplitBrain guard is the backstop).
    pub async fn run(self) {
        let Self { ctx, fs_handle, keyring_sender, keyring_receiver, mailbox, params, initial } = self;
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
        let mut next_epoch = schedule::next_epoch_cursor(params.next_epoch_floor, &initial);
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
            if schedule::rollover_due(day, next_epoch, lead) {
                let epoch = next_epoch;
                tracing::info!(height, day, epoch, "rollover window open — driving the next epoch's DKG");
                match Self::run_round(&ctx, &fs_handle, &mut channel, &mailbox, &params, epoch, 0, None).await {
                    Some(share) => {
                        // Cadence origin = the trigger day's first height (deterministic across
                        // nodes), NOT this node's local completion height.
                        let origin_height = schedule::first_height_of_day(
                            &params.anchor,
                            canonical_window(epoch).0.saturating_sub(lead),
                        );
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
                schedule::reshare_due(height, chain.origin_height, chain.generation, r).map(|g| (e, g))
            });
            let Some((epoch, generation)) = due else { continue };

            tracing::info!(height, epoch, generation, "reshare boundary — driving generation rollover");
            // Borrow the chain's prior share only for the round (`DkgShare` is deliberately not
            // `Clone` — the secret share is cloned field-wise inside `run_round` where needed).
            let result = {
                let prior = &chains.get(&epoch).expect("due chain exists").prior;
                Self::run_round(&ctx, &fs_handle, &mut channel, &mailbox, &params, epoch, generation, Some(prior))
                    .await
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
    // KEPT (evaluated for the Phase 3 config sweep): of the 8 parameters, 5 are long-lived
    // resources or already-packed config — `ctx`, `fs_handle`, `channel`, `mailbox`, and the
    // static [`KeyringParams`] — and the other 3 (`epoch`, `generation`, `prior`) are the
    // round's identity, different on every call. House rule: configs pack scalars, resources
    // stay explicit — there is no static scalar left to fold into `KeyringParams`, so a
    // per-round args struct would be pure indirection.
    #[allow(clippy::too_many_arguments)]
    async fn run_round(
        ctx: &E,
        fs_handle: &FsMailbox<Suite>,
        channel: &mut KeyringDkgChannel<S>,
        mailbox: &EvalMailbox,
        params: &KeyringParams,
        epoch: u32,
        generation: u32,
        prior: Option<&DkgShare>,
    ) -> Option<DkgShare> {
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

        // 2. The ceremony, spawned `.shared(true)` so its BLS work stays OFF the cooperative
        //    pool. Reshare mode (same `k_e`) iff `prior` is given: `previous` = prior output,
        //    `prior_share` = prior share; a rollover passes neither → fresh random `k_e`.
        let my_key = params.my_key.clone();
        let dealer_set = params.node_set.clone();
        let player_set = params.node_set.clone();
        let namespace = params.namespace.clone();
        let phase_timeout = params.phase_timeout;
        let prior_share = prior.map(|p| p.share.clone());
        let previous = prior.map(|p| p.output.clone());
        let handle = ctx.child("keyring_dkg").shared(true).spawn(move |c| {
            Ceremony {
                sender: send,
                receiver: recv,
                context: c,
                my_key,
                dealer_set,
                player_set,
                prior_share,
                round,
                namespace,
                previous,
                phase_timeout,
                agreement,
            }
            .run()
        });
        let new = match handle.await {
            Ok(Ok(share)) => share,
            Ok(Err(e)) => {
                tracing::warn!(epoch, generation, error = %e, "keyring dkg ceremony failed");
                return None;
            }
            Err(e) => {
                tracing::warn!(epoch, generation, error = ?e, "keyring dkg ceremony task join failed");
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
        //    `EvalMessage::InstallGeneration`).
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
}
