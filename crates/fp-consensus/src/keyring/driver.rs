//! [`KeyringDriver`] — the per-epoch key lifecycle actor (gen-0 boot rounds + rollover +
//! proactive reshare) — and its static [`KeyringParams`] / [`BootParams`]. See the
//! [module docs](super) for the full contract.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use commonware_cryptography::ed25519::{PrivateKey, PublicKey};
use commonware_p2p::{Receiver, Sender};
use commonware_runtime::{Clock, Spawner};
use commonware_utils::ordered::Set;
use commonware_utils::Faults as _;

use fp_canonical::Calendar;
use fp_core::{FpSuite, PsoFpV1, Sharing};
use fp_state::fs::FsCommand;
use fp_state::management::{canonical_window, AgreementError, DkgAgreement, QualifiedLogs};

use super::channel::KeyringDkgChannel;
use super::schedule;
use super::seam::{
    DkgRound, EpochSigner, GenerationSink, RoundOutput, RoundParams, StrayFetchResponder,
};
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
    /// no automatic rollover). Chain-pure via the block timestamps in the pings, so every
    /// node triggers identically.
    pub rollover_lead_days: u64,
    /// The deployment calendar — maps the applied block's consensus timestamp (carried in
    /// every ping) to the genesis-relative day. The ONLY clock the driver ever reads.
    pub calendar: Calendar,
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

/// Gen-0 **boot-round** inputs (§6.1 boot-round unification): the D5 boot-set anchor and
/// the boot agreement bound. No channel of its own — since the 0+10 merge, boot AND
/// recurring rounds all run over the driver's single [`KeyringDkgChannel`] (`DKG_CHANNEL`,
/// id 0); the channel's per-round `key_round` tagging is the cross-round isolation (see
/// [`channel`](super::channel)).
///
/// `Some` on a production full node: the driver then runs one serialized, height-anchored,
/// **fail-safe** gen-0 ceremony per in-window epoch not already in the consensus directory
/// (the old `run_boot_dkg`/`submit_gen0_finalize` free fns, dissolved). `None` on a driver
/// whose gen-0 ceremonies are run externally (test harnesses that pre-run the boot DKG).
pub struct BootParams {
    /// Outer bound on a boot round's agreement seam — generous (the old
    /// `boot_agreement_timeout`), vs the tighter recurring
    /// [`KeyringParams::agreement_timeout`].
    ///
    /// The boot set itself needs no parameter: with genesis-relative time it is
    /// always exactly `[0]` ([`schedule::boot_epochs`]).
    pub agreement_timeout: Duration,
}

/// The boot half's runtime bookkeeping (private, carried inside
/// [`DriverPhase::Booting`]): the fixed D5 set and which epochs this run already carried
/// through a ceremony + `Finalize` submission.
struct BootRounds {
    /// `schedule::boot_epochs()` — always `[0]` under genesis-relative time; fixed for the process life.
    epochs: Vec<u32>,
    /// Outer bound on a boot round's agreement seam.
    agreement_timeout: Duration,
    /// Epochs whose ceremony completed and whose gen-0 `Finalize` was submitted THIS process
    /// life. Kept separately from the directory read: a just-submitted `Finalize` is not
    /// applied yet, and re-running its ceremony while it is in flight would fork the key.
    completed: BTreeSet<u32>,
    /// Epochs already logged as the recovered-but-shareless restart gap (log once, not per
    /// ping).
    shareless_logged: BTreeSet<u32>,
    /// Retry alignment floor: after a FAILED round, no attempt before this height — the
    /// next multiple of [`BOOT_RETRY_GRID`] above the failed attempt's trigger height.
    ///
    /// Deals are one-shot and a round only completes when every member's phase windows
    /// overlap, so retries must re-align ACROSS nodes. "Next fresh ping after my round
    /// returned" does not do that: each node's round returns on its own clock (spawn skew
    /// alone was observed to hold two halves of a committee a full phase apart, every deal
    /// landing at the other half's phase boundary, forever). Heights ARE global, so the
    /// grid gives every node the same retry instant (± block-delivery skew, absorbed by
    /// the round's pre-install settle). Successful rounds skip the floor — a converged
    /// committee stays converged, so the happy-path boot runs its epochs back-to-back.
    retry_floor: u64,
}

/// The boot-retry height grid (see [`BootRounds::retry_floor`]): comfortably longer in
/// blocks than one failed round is (so every member is idle again at the wave), short
/// enough that a cold-mesh boot converges within a couple of waves.
const BOOT_RETRY_GRID: u64 = 64;

/// The retry grid for a failed rollover round (see the rollover branch of
/// [`KeyringDriver::run`]): after a failed attempt, the next one starts at the next multiple
/// of this height above the failed attempt's trigger height. Every member triggered that
/// attempt at the same height, so every member retries at the same height too — deals are
/// one-shot, and a retry on each node's own "next ping after my round returned" (the old
/// behavior) let members drift apart and deal into each other's dead phases. Comfortably
/// longer in blocks than one failed round (settle + four phases + the agreement deadline +
/// fetch), so every member is idle again when the wave arrives.
const ROLLOVER_RETRY_GRID: u64 = 128;

/// The retry grid for a failed successor-certification round (see
/// [`KeyringDriver::certify_successors`]): a gather round is bounded by the combine timeout,
/// so a short grid keeps a transient failure (peers still installing the new view) from
/// delaying the chain's certification by more than a few blocks.
const ENTRY_RETRY_GRID: u64 = 16;

/// Whose turn the next live-edge ping is while boot rounds are still owed — the
/// boot-vs-recurring interleave. Handed to [`Recurring`](Turn::Recurring) after every boot
/// attempt and back to [`Boot`](Turn::Boot) whenever the recurring half runs (or idles), so
/// when both halves have work they strictly alternate pings — a flapping boot round can
/// never starve rollover/reshare processing, and vice versa.
enum Turn {
    /// A due gen-0 boot round may run on this ping.
    Boot,
    /// The recurring half (rollover / reshare) gets this ping; the boot half may still take
    /// an off-turn attempt when the recurring half had nothing to do (no starvation is
    /// possible when there is nothing to starve).
    Recurring,
}

/// The driver's boot-vs-steady sub-machine (`docs/engine-state-machine.md` §2.3) — the
/// named form of what used to be `Option<BootRounds>` + a free `boot_turn: bool`. One-way
/// by design (boot rounds never return): [`Booting`](DriverPhase::Booting) →
/// [`Steady`](DriverPhase::Steady) once every in-window epoch is in the consensus
/// directory. The live-edge drain gate, the interleave turn, the off-turn boot attempt,
/// and the [`BOOT_RETRY_GRID`] wave (via [`BootRounds::retry_floor`], which stays inside
/// the bookkeeping it aligns) all hang off the variant instead of an `is_some()` check.
enum DriverPhase {
    /// Boot rounds are still owed: every ping is drain-gated to the live edge and split
    /// between the boot and recurring halves by `turn`.
    Booting {
        /// The boot half's bookkeeping: the fixed set, completed epochs, the retry floor.
        rounds: BootRounds,
        /// Whose turn the next ping is.
        turn: Turn,
    },
    /// The boot set is complete: no drain gate, no turns — recurring work only. Never left.
    Steady,
}

impl DriverPhase {
    /// Hand the next ping to `next`'s half. A no-op once [`Steady`](DriverPhase::Steady):
    /// there are no turns left to keep.
    fn set_turn(&mut self, next: Turn) {
        if let DriverPhase::Booting { turn, .. } = self {
            *turn = next;
        }
    }
}

/// What one boot pass did — drives the boot-vs-recurring interleave in [`KeyringDriver::run`].
enum BootStep {
    /// A ceremony was attempted (success or fail-safe failure): at most one per ping, and
    /// the recurring half gets the next ping so a flapping boot cannot starve it.
    Attempted,
    /// Nothing due right now (every remaining epoch's `Finalize` is submitted-but-unapplied).
    Idle,
    /// Every in-window epoch is in the consensus directory — the boot half retires.
    Finished,
}

/// The boot-round agreement gate (§6.1 fail-safe): refuse to PROPOSE a qualified-dealer set
/// smaller than `min_dealers` (the FULL committee for boot rounds; `0` = passthrough for
/// recurring rounds, whose behavior is unchanged).
///
/// Two reasons, both boot-specific:
/// - a gen-0 boot must birth a share on EVERY member — a partial set would permanently
///   strand the missing members;
/// - `AgreeQualifiedLogs` pins a round's canonical set forever (S6). The ceremony's durable
///   transcripts (its `ShareStore` seam: every proposable/pinned/fetched dealer log is on
///   disk before the propose, and a retry seeds its gather from the store and serves peers'
///   fetches from it) fix retry-AFTER-agreement — a pinned round is completable from disk —
///   but they cannot fix pinning a PARTIAL set: in a half-connected attempt's gather the
///   unreached players sit in the logs only as reveals, and a log carrying more than `f`
///   reveals can never pass finalize — no durability makes invalid bytes valid. Failing
///   BEFORE the submit keeps the round clean, so a later attempt on a fully-connected mesh
///   still pins the full set — the gate is still what lets a cold-boot ceremony fail
///   fail-safe and converge once peers finish connecting.
struct GatedAgreement<A> {
    inner: A,
    min_dealers: usize,
}

impl<A: DkgAgreement> DkgAgreement for GatedAgreement<A> {
    async fn agree(
        &self,
        round: u64,
        mine: QualifiedLogs<Suite>,
    ) -> Result<QualifiedLogs<Suite>, AgreementError> {
        if mine.len() < self.min_dealers {
            // Retryable by construction (the driver retries the round at a later ping);
            // the message carries the dealers-gathered context the WARN logs surface.
            return Err(AgreementError::Abandoned(format!(
                "boot gate: gathered {} of {} dealer logs — refusing to propose a partial \
                 gen-0 committee (retry when the mesh is fully connected)",
                mine.len(),
                self.min_dealers
            )));
        }
        self.inner.agree(round, mine).await
    }

    /// A node learns when it gathered too few logs to propose — which, in an armed (boot)
    /// round, is the gate's own refusal case. Refuse at once, as when that node submitted its
    /// partial set, so the round retries a height later instead of waiting out the boot
    /// agreement timeout for a set nobody may ever propose (every member below the gate
    /// learns, so on a half-connected mesh nobody proposes at all). Recurring rounds
    /// (`min_dealers == 0`) learn through the inner agreement.
    async fn learn(&self, round: u64) -> Result<QualifiedLogs<Suite>, AgreementError> {
        if self.min_dealers > 0 {
            return Err(AgreementError::Abandoned(format!(
                "boot gate: gathered fewer than {} dealer logs — refusing to propose a \
                 partial gen-0 committee (retry when the mesh is fully connected)",
                self.min_dealers
            )));
        }
        self.inner.learn(round).await
    }
}

/// One served epoch's live reshare chain: its newest installed generation, the height its
/// cadence is measured from, and the prior round's [`RoundOutput`] (the reshare seed).
struct EpochChain {
    generation: u32,
    /// The generation the epoch's chain started at — its first directory record: `0` for a
    /// boot epoch, the first live fresh-key generation for a rolled-over one (`> 0` only when
    /// an earlier rollover attempt was burned, see [`schedule::fresh_round_dead`]). The
    /// reshare cadence counts generations from here. A restored chain records `0`: its true
    /// start is not kept, and its cadence is already approximate (see `origin_height`).
    first_generation: u32,
    /// The height the epoch's reshare cadence counts from: `0` for boot epochs; for a
    /// rolled-over epoch, the DETERMINISTIC first height of its trigger day (identical on
    /// every node — never the local completion height, which could skew cadences).
    origin_height: u64,
    prior: RoundOutput,
}

/// The keyring driver actor: ONE driver owns the host's whole keyring — a chain per served
/// epoch — and drives every DKG round the keyring ever needs, **including the gen-0 boot
/// ceremonies** (§6.1 boot-round unification: height-anchored, retryable, fail-safe), plus
/// rollover + proactive reshare (see the [module docs](super)). Construct it with the same
/// values the old `run_keyring_driver` free fn took (fields in that declaration order, plus
/// [`boot`](Self::boot)), then spawn [`KeyringDriver::run`] on a long-lived context (never
/// abort it); it owns its state and communicates only over channels (project rule:
/// actor/loop + channels, never `Arc<Mutex>`).
///
/// The network/key-material planes enter through the §3.5 seams: `G` is the
/// [`GenerationSink`] (production: the host's ONE Evaluate actor), `D` the [`DkgRound`]
/// executor (production: fp-p2p's `Ceremony` behind bin's adapter) — fp-consensus itself
/// carries no fp-p2p dependency.
pub struct KeyringDriver<S, R, E, G, D, F = (), C = ()> {
    /// The driver's long-lived spawn/clock context.
    pub ctx: E,
    /// The FS plane: applied-height ping subscription + `Finalize` submission + agreement.
    pub fs_handle: FsMailbox<Suite>,
    /// THE DKG p2p channel's sender half (`DKG_CHANNEL`, id 0 — every ceremony; cloned,
    /// round-tagged, per round).
    pub keyring_sender: S,
    /// The real DKG p2p receiver, owned for the process lifetime by the driver's
    /// [`KeyringDkgChannel`] reader.
    pub keyring_receiver: R,
    /// The key-material plane: share-ring installs (reliable) + pinned-view publishes.
    pub sink: G,
    /// The ceremony executor — runs one serialized DKG/reshare round per call.
    pub dkg: D,
    /// Static (process-lifetime) inputs.
    pub params: KeyringParams,
    /// Seeds one chain per already-held epoch (origin height 0). Two producers: a test
    /// harness that pre-ran a gen-0 ceremony externally (its [`RoundOutput`], generation 0),
    /// and a RESTARTED node's sealed-share restore (`fp_bin`'s `BootDecision::initial_chains`
    /// — per rejoined epoch, the record of the newest generation the recovered directory
    /// finalizes). The chain's generation number is NOT carried here ([`RoundOutput`] is
    /// generation-blind): [`run`](Self::run) reads it from the recovered directory's
    /// `latest_generations` at start, which is the same state the boot decision validated
    /// each record against — an epoch the directory does not know stays a generation-0 chain
    /// (the pre-run-ceremony harness case, whose `Finalize` has not applied yet). With
    /// [`boot`](Self::boot) set and nothing restored this is empty — the driver births the
    /// chains itself as its boot rounds complete.
    pub initial: BTreeMap<u32, RoundOutput>,
    /// Gen-0 boot-round inputs ([`BootParams`]) — `Some` on a production full node, `None`
    /// where the gen-0 ceremonies are run externally (test harnesses).
    pub boot: Option<BootParams>,
    /// The stray-fetch seam ([`StrayFetchResponder`]) handed to the channel's persistent
    /// reader: serves the durable transcripts of rounds this driver is NOT currently
    /// running, so a lone straggler retrying a pinned round after this node completed it
    /// can still fetch (production: bin's `StrayTranscriptServer` over the same
    /// `ShareFileStore` the ceremonies persist through; `()` — the default — drops every
    /// stray frame, the pre-seam behavior).
    pub stray: F,
    /// The successor-certification seam ([`EpochSigner`]): gathers the epoch-`e` committee's
    /// signature over epoch `e+1`'s directory entry (production: bin's adapter over fp-p2p's
    /// `DirectGateway`; `()` — the default — certifies nothing).
    pub signer: C,
}

impl<S, R, E, G, D, F, C> KeyringDriver<S, R, E, G, D, F, C>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
    G: GenerationSink,
    D: DkgRound,
    F: StrayFetchResponder,
    C: EpochSigner,
{
    /// Run the keyring driver forever (until the FS plane closes): one boot pass on start,
    /// then, on each applied-height ping, prune expired chains and run at most **one**
    /// serialized round — a due gen-0 boot ceremony (on its interleave turn), else a rollover
    /// DKG for the next epoch if its lead window has opened, else the first due per-epoch
    /// reshare. See the [module docs](super) for the full contract.
    ///
    /// **Boot rounds are fail-safe** (§6.1 — the sanctioned behavior change): a gen-0
    /// ceremony that catches a half-connected committee fails with a WARN (epoch +
    /// dealers-gathered / ack-coverage context) and is retried at the next
    /// [`BOOT_RETRY_GRID`] height — the driver never exits, and the interleave (at most
    /// one boot attempt per ping, recurring work taking every other turn) means a flapping
    /// boot cannot starve rollover/reshare processing. A node whose peers are still
    /// connecting converges when they do.
    ///
    /// [`Self::initial`] seeds one chain per already-held boot epoch; completed boot rounds
    /// add theirs. The next rollover target starts past `max(initial ∪ boot set)` and the
    /// cursor only ever moves forward, so an epoch that ever had a key is **never** re-DKG'd
    /// (a fresh `k_e` would fork fingerprints; the directory's SplitBrain guard is the
    /// backstop).
    pub async fn run(self) {
        let Self {
            ctx,
            fs_handle,
            keyring_sender,
            keyring_receiver,
            mut sink,
            mut dkg,
            params,
            initial,
            boot,
            stray,
            signer,
        } = self;
        let r = params.reshare_interval_blocks;
        let lead = params.rollover_lead_days;
        if boot.is_none() && r == 0 && lead == 0 {
            tracing::debug!("keyring driver disabled (no boot rounds, reshare_interval_blocks = 0, rollover_lead_days = 0)");
            return; // nothing to drive — the driver is inert
        }
        let Some(mut pings) = fs_handle.subscribe().await else {
            tracing::warn!("keyring driver: FS plane closed before subscribe");
            return;
        };

        // THE DKG channel (0+10 merge): ONE registration serves every ceremony — boot,
        // rollover, reshare — with per-round `key_round` tagging as the isolation. The
        // stray-fetch responder keeps completed pinned rounds servable between/after
        // ceremonies (the lone-straggler retry path).
        let mut channel = KeyringDkgChannel::new(&ctx, keyring_sender, keyring_receiver, stray);
        // The boot half (§6.1), as the named sub-machine: [`DriverPhase::Booting`] owns the
        // FIXED boot set — always `[0]` under genesis-relative time, so it never grows at
        // runtime — plus the interleave turn; a driver without boot params starts Steady.
        let mut phase = match boot {
            Some(bp) => DriverPhase::Booting {
                rounds: BootRounds {
                    epochs: schedule::boot_epochs(),
                    agreement_timeout: bp.agreement_timeout,
                    completed: BTreeSet::new(),
                    shareless_logged: BTreeSet::new(),
                    retry_floor: 0,
                },
                turn: Turn::Boot,
            },
            None => DriverPhase::Steady,
        };
        // The rollover cursor: strictly monotone, so no epoch that ever had a key can be
        // re-DKG'd even after its chain is pruned (D5 fork guard). Floored by
        // `next_epoch_floor` so a restart where a recovered-but-shareless epoch (no local chain
        // — the P2-sealing gap) sits ABOVE every chain in `initial` still starts the cursor past
        // it, not past merely the chains this process happens to hold shares for. With boot
        // rounds owned here, the cursor ALSO starts past the whole boot set — an in-window
        // epoch still awaiting its gen-0 ceremony must never double as a rollover target.
        let mut next_epoch = schedule::next_epoch_cursor(params.next_epoch_floor, &initial);
        if let DriverPhase::Booting { rounds, .. } = &phase {
            next_epoch = next_epoch.max(rounds.epochs.last().map_or(0, |&e| e + 1));
        }
        // A restored chain resumes at the generation the recovered directory records for it
        // (see the `initial` field doc): gen-0-shaped seeding would make the first reshare
        // boundary of a rejoined epoch re-drive generation 1 of an epoch already at
        // generation g — a round no peer is running and whose `Finalize` the directory
        // already pins. Epochs the directory does not know keep generation 0 (the pre-run
        // test-harness case, unchanged), as does everything when `initial` is empty (one
        // less directory read on the common fresh boot). `origin_height` stays 0 for every
        // restored chain — for the genesis boot set that is exact, and for a recovered
        // rolled-over epoch it only shifts the next reshare boundary earlier (bounded waste:
        // the round retries until the peers' own boundary arrives), never a correctness
        // hazard.
        let restored_generations: BTreeMap<u32, u32> = if initial.is_empty() {
            BTreeMap::new()
        } else {
            fs_handle
                .directory()
                .await
                .map(|d| d.latest_generations())
                .unwrap_or_default()
        };
        let mut chains: BTreeMap<u32, EpochChain> = initial
            .into_iter()
            .map(|(e, share)| {
                let generation = restored_generations.get(&e).copied().unwrap_or(0);
                (
                    e,
                    EpochChain {
                        generation,
                        first_generation: 0,
                        origin_height: 0,
                        prior: share,
                    },
                )
            })
            .collect();

        // The START boot pass (§6.1): one attempt before the first ping, so a fully-linked
        // cold boot doesn't wait for consensus to emit a height first. On a still-cold mesh
        // it fails fail-safe (gate/timeout) and the ping loop below carries the retries.
        let started = if let DriverPhase::Booting { rounds, .. } = &mut phase {
            Some(
                Self::boot_step(
                    &ctx,
                    &fs_handle,
                    &mut chains,
                    &mut channel,
                    &mut sink,
                    &mut dkg,
                    &params,
                    rounds,
                    0,
                    0,
                )
                .await,
            )
        } else {
            None
        };
        if matches!(started, Some(BootStep::Finished)) {
            phase = DriverPhase::Steady;
        }
        // The first ping height that opened the pending rollover's lead window — captured
        // once and held across retry attempts, so the new chain's reshare-cadence origin is
        // the window-opening block, not this node's local completion time.
        let mut rollover_origin: Option<u64> = None;
        // Retry floor for a failed rollover round (see [`ROLLOVER_RETRY_GRID`]); `0` = none.
        let mut rollover_retry_floor: u64 = 0;
        // The finalize floor of a fresh-key round: the dealer quorum of the committee (the
        // ceremony's `required_commitments` with no previous sharing).
        let fresh_key_floor = <Suite as FpSuite>::Faults::quorum(params.node_set.len()) as usize;
        // Retry floor for a failed successor-certification round (grid-aligned like the boot
        // retries, so the committee re-attempts at the same height).
        let mut entry_floor: u64 = 0;
        while let Some((mut height, mut now_secs)) = pings.recv().await {
            // Boot live-edge anchor: while boot rounds are still owed, act only on a ping
            // received at the live edge (an empty queue) — a pass that drained a backlog is
            // skipped WHOLE, boot and recurring halves alike. Three reasons, the first two
            // about cross-node round alignment (deals are one-shot; a ceremony only
            // completes when every member's round overlaps every other's deal window):
            // - a ceremony spans many blocks, so acting on the backlog would retry on a
            //   per-node, round-duration-locked cadence — nodes drift apart and
            //   half-overlapping rounds can cross-contaminate attempts (a stale attempt's
            //   deal acked into a fresh attempt yields a share inconsistent with the agreed
            //   sharing). Anchoring every attempt to a fresh finalized height gives all
            //   nodes the same trigger instant (± block delivery skew, absorbed by the
            //   round's pre-install settle);
            // - a node still CATCHING UP (restart recovery, or a late joiner syncing the
            //   log) sees only stale heights — it must not deal into the committee's
            //   current rounds until it reaches the live edge.
            // - the recurring half must not act on a drained pass either: every round
            //   outlasts the ping cadence, so the pass after ANY round drains a backlog,
            //   and a trigger that is due on most passes (a short reshare interval, a
            //   compressed-clock rollover due at boot) would then consume every drained
            //   pass and starve the boot half forever — the boot gate would wait on a
            //   gen-0 Finalize that is never even attempted. Waiting for the next fresh
            //   ping (block cadence) costs the recurring half nothing but sub-second
            //   pacing: its triggers are pure functions of the latest height.
            // Once the boot set completes, no ping is ever drained again (steady-state
            // behavior is untouched).
            if matches!(phase, DriverPhase::Booting { .. }) {
                let mut drained = false;
                while let Ok((h, t)) = pings.try_recv() {
                    height = h;
                    now_secs = t;
                    drained = true;
                }
                if drained {
                    continue;
                }
            }
            // Consensus "today" — the applied block's quorum-verified timestamp through the
            // deployment calendar (never this node's wall clock), so all nodes agree on it.
            let day = params.calendar.day_of(now_secs);

            // 1. Prune chains past their window: the driver stops driving them. Share erasure
            //    (S4) is the lifecycle bridge's job, via Expired verdicts — not ours.
            chains.retain(|&e, _| {
                let alive = day <= canonical_window(e).1;
                if !alive {
                    tracing::info!(
                        epoch = e,
                        day,
                        "keyring: epoch expired — chain pruned (verdicts drive erasure)"
                    );
                }
                alive
            });

            // 2. Certify successors: every held epoch `e` whose successor `e+1` is finalized
            //    but unsigned gets one gather round for the epoch-`e` committee's signature
            //    over entry(e+1). A gather is bounded by the combine timeout (not a DKG round),
            //    so it does not count as this ping's round.
            if height >= entry_floor
                && !Self::certify_successors(&fs_handle, &chains, &signer).await
            {
                entry_floor = (height / ENTRY_RETRY_GRID + 1) * ENTRY_RETRY_GRID;
            }

            // 3. Boot (on its interleave turn — every pass from here is a fresh live-edge
            //    ping, per the anchor above): at most ONE gen-0 attempt per ping, so a
            //    still-failing boot round can never starve the recurring half below.
            let step = if let DriverPhase::Booting {
                rounds,
                turn: Turn::Boot,
            } = &mut phase
            {
                Some(
                    Self::boot_step(
                        &ctx,
                        &fs_handle,
                        &mut chains,
                        &mut channel,
                        &mut sink,
                        &mut dkg,
                        &params,
                        rounds,
                        height,
                        day,
                    )
                    .await,
                )
            } else {
                None
            };
            match step {
                Some(BootStep::Attempted) => {
                    phase.set_turn(Turn::Recurring);
                    continue; // strictly one round per ping
                }
                Some(BootStep::Finished) => phase = DriverPhase::Steady,
                Some(BootStep::Idle) | None => {}
            }

            // 4. Rollover: the next week's fresh-key DKG, `lead` days before it opens. Height-
            //    pure trigger, one epoch per ping (a long stall catches up ping by ping).
            if schedule::rollover_due(day, next_epoch, lead) {
                let epoch = next_epoch;
                // The committee already finalized this epoch without us (our attempt failed
                // while theirs completed): retrying cannot help — the pinned logs commit to
                // dealings this attempt's memory no longer holds — so move on rather than
                // retry this epoch forever and never reach the next one. This host holds no
                // share for it: the same state a restart recovers into (`next_epoch_floor`),
                // which a reshare round re-admits.
                if fs_handle
                    .directory()
                    .await
                    .is_some_and(|d| d.latest_generations().contains_key(&epoch))
                {
                    tracing::error!(
                        epoch,
                        "rollover: epoch {epoch} was finalized by the committee without this \
                         node — it holds no share for it; moving on to the next epoch"
                    );
                    rollover_origin = None;
                    rollover_retry_floor = 0;
                    next_epoch += 1;
                    phase.set_turn(Turn::Boot);
                    continue;
                }
                // Retry wave alignment (see [`ROLLOVER_RETRY_GRID`]): after a failure, wait
                // for the height every other member is waiting for too.
                if height < rollover_retry_floor {
                    phase.set_turn(Turn::Boot);
                    continue;
                }
                // The round: the first generation whose agreement is not pinned below the
                // finalize floor — decided from finalized state alone, so every member picks
                // the same one (see [`schedule::fresh_round_dead`]).
                let generation =
                    Self::first_live_generation(&fs_handle, epoch, fresh_key_floor).await;
                // Cadence origin = the first fresh ping inside the lead window (block-
                // deterministic up to retry skew), held across retries — NOT this node's
                // local completion height.
                let origin_height = *rollover_origin.get_or_insert(height);
                tracing::info!(
                    height,
                    day,
                    epoch,
                    generation,
                    "rollover window open — driving the next epoch's DKG"
                );
                match Self::run_round(
                    &ctx,
                    &fs_handle,
                    &mut channel,
                    &mut sink,
                    &mut dkg,
                    &params,
                    epoch,
                    generation,
                    None,
                    params.agreement_timeout,
                    0,
                )
                .await
                {
                    Some(share) => {
                        chains.insert(
                            epoch,
                            EpochChain {
                                generation,
                                first_generation: generation,
                                origin_height,
                                prior: share,
                            },
                        );
                        rollover_origin = None;
                        rollover_retry_floor = 0;
                        next_epoch += 1;
                        tracing::info!(
                            epoch,
                            generation,
                            "rollover complete — new epoch installed (Live at opens_day)"
                        );
                    }
                    None => {
                        // Retryable: the cursor stays and the next attempt starts at the next
                        // grid height, together with the rest of the committee. If this attempt
                        // left its round pinned below the finalize floor, the next attempt reads
                        // that from finalized state and moves to the next generation; a round
                        // pinned at or above the floor is retried as is.
                        rollover_retry_floor =
                            (height / ROLLOVER_RETRY_GRID + 1) * ROLLOVER_RETRY_GRID;
                        tracing::warn!(
                            epoch,
                            generation,
                            retry_at_height = rollover_retry_floor,
                            "rollover round failed; retrying at the next grid height"
                        );
                    }
                }
                phase.set_turn(Turn::Boot);
                continue; // strictly one round per ping
            }

            // 5. Proactive reshare: the first chain whose origin-relative boundary has passed.
            //    `(height - origin) / R` is the due generation — advanced one at a time, so a
            //    missed/lossy ping never skips a generation.
            let due = if r == 0 {
                None
            } else {
                chains.iter().find_map(|(&e, chain)| {
                    // Counted from the chain's first generation, so a rolled-over epoch that
                    // started above generation 0 keeps the same cadence as any other.
                    let reshared = chain.generation.saturating_sub(chain.first_generation);
                    schedule::reshare_due(height, chain.origin_height, reshared, r)
                        .map(|_| (e, chain.generation + 1))
                })
            };
            if let Some((epoch, generation)) = due {
                tracing::info!(
                    height,
                    epoch,
                    generation,
                    "reshare boundary — driving generation rollover"
                );
                // Borrow the chain's prior output only for the round ([`RoundOutput`] is
                // deliberately not `Clone` — the secret share is cloned field-wise inside
                // `run_round` where needed).
                let result = {
                    let prior = &chains.get(&epoch).expect("due chain exists").prior;
                    Self::run_round(
                        &ctx,
                        &fs_handle,
                        &mut channel,
                        &mut sink,
                        &mut dkg,
                        &params,
                        epoch,
                        generation,
                        Some(prior),
                        params.agreement_timeout,
                        0,
                    )
                    .await
                };
                match result {
                    Some(new_share) => {
                        let chain = chains.get_mut(&epoch).expect("due chain exists");
                        chain.prior = new_share;
                        chain.generation = generation;
                        tracing::info!(
                            epoch,
                            generation,
                            "reshare generation installed — PK_e / F unchanged"
                        );
                    }
                    None => {
                        // Retryable (e.g. agreement timeout): leave the chain unchanged and try
                        // again at the next ping. The round is bounded, so we never hang here.
                        // A retry of a round whose agreement is already PINNED (S6) is
                        // completable: the pinned dealer logs are durable in the ceremony's
                        // ShareStore (persisted at the propose choke point and on fetch receipt),
                        // seeded back into the retry's gather and served to peers from the store
                        // — they no longer exist only in the failed attempt's round memory and
                        // its serve-grace window.
                        tracing::warn!(epoch, generation, "reshare round failed; retrying");
                    }
                }
                phase.set_turn(Turn::Boot);
                continue; // strictly one round per ping
            }

            // 6. The recurring half had nothing to do: a due boot round may take an
            //    off-turn attempt (no starvation possible when there is nothing to starve).
            let step = if let DriverPhase::Booting { rounds, .. } = &mut phase {
                Some(
                    Self::boot_step(
                        &ctx,
                        &fs_handle,
                        &mut chains,
                        &mut channel,
                        &mut sink,
                        &mut dkg,
                        &params,
                        rounds,
                        height,
                        day,
                    )
                    .await,
                )
            } else {
                None
            };
            match step {
                Some(BootStep::Attempted) => phase.set_turn(Turn::Recurring),
                Some(BootStep::Finished) => phase = DriverPhase::Steady,
                // An idle boot half waives nothing — the next ping is its turn again (a
                // no-op once Steady: there are no turns left).
                Some(BootStep::Idle) | None => phase.set_turn(Turn::Boot),
            }
        }
        tracing::warn!("keyring driver: applied-height ping stream ended");
    }

    /// The first fresh-key generation of `epoch` whose round is not dead
    /// ([`schedule::fresh_round_dead`]), read from finalized state: `0` unless an earlier
    /// attempt's agreement was pinned below the finalize `floor` on either lane.
    async fn first_live_generation(fs_handle: &FsMailbox<Suite>, epoch: u32, floor: usize) -> u32 {
        let mut generation = 0;
        loop {
            let round = fp_types::key_round(epoch, generation);
            let oprf = fs_handle.dkg_qualified(round).await.map(|set| set.len());
            let att = fs_handle
                .dkg_qualified(fp_types::att_round(round))
                .await
                .map(|set| set.len());
            if !schedule::fresh_round_dead(oprf, att, floor) {
                return generation;
            }
            tracing::warn!(
                epoch,
                generation,
                oprf_pinned = ?oprf,
                att_pinned = ?att,
                floor,
                "rollover: round {round} is pinned below the finalize floor — no node can ever \
                 finalize it; moving to the next generation"
            );
            generation += 1;
        }
    }

    /// One successor-certification pass: for every held chain `e` whose successor `e+1` has
    /// a canonical entry in the consensus directory but no predecessor signature yet, gather
    /// the epoch-`e` committee's signature over that entry's digest through the
    /// [`EpochSigner`] seam, re-verify it under the directory's own `PK_att`, and submit
    /// `FsCommand::CertifyEpoch` (byte-identical on every node → command-id-deduped; a second
    /// valid signature is an idempotent no-op in the apply). Returns `false` if any round
    /// failed, so the caller arms the retry grid.
    ///
    /// The digest is THIS host's reading of the entry and is what the gathered shards are
    /// verified against; every signer hashes the entry its own directory holds. A host
    /// without an epoch-`e` share simply has no chain for it and gathers nothing — its peers
    /// do.
    async fn certify_successors(
        fs_handle: &FsMailbox<Suite>,
        chains: &BTreeMap<u32, EpochChain>,
        signer: &C,
    ) -> bool {
        let Some(dir) = fs_handle.directory().await else {
            return true;
        };
        let due: Vec<(u32, [u8; 32])> = chains
            .keys()
            .filter_map(|&e| {
                let rec = dir.entry(e + 1)?;
                rec.sig_prev.is_none().then(|| (e, rec.entry.digest()))
            })
            .collect();
        let mut all_ok = true;
        for (epoch, digest) in due {
            let target = epoch + 1;
            let signature = match signer.sign_epoch_entry(epoch, target, digest).await {
                Ok(sig) => sig,
                Err(err) => {
                    tracing::warn!(epoch, target, %err, "epoch entry certification round failed; retrying at the next grid height");
                    all_ok = false;
                    continue;
                }
            };
            if !dir
                .pk_att(epoch)
                .is_some_and(|pk| Suite::verify_handle(&pk, &digest, &signature))
            {
                tracing::warn!(epoch, target, "epoch entry signature did not verify under the directory's PK_att; withholding it");
                all_ok = false;
                continue;
            }
            let signature: [u8; 48] = Suite::compress(&signature)
                .try_into()
                .expect("a compressed G1 is 48 bytes");
            fs_handle.submit(FsCommand::CertifyEpoch {
                epoch: target,
                signature,
            });
            tracing::info!(
                epoch,
                target,
                "epoch entry certified by the outgoing committee — CertifyEpoch submitted"
            );
        }
        all_ok
    }

    /// One boot pass (§6.1): recompute the due gen-0 set — in-window epochs minus those
    /// already in the consensus directory (recovered from a prior run, finalized by peers,
    /// or completed earlier in this one) — and run at most **one** serialized gen-0 ceremony
    /// for the first missing epoch, over the shared DKG channel, with the full-committee
    /// agreement gate. Every node derives the same due list from the same directory,
    /// ascending, so the rounds line up across the committee exactly as the old serialized
    /// D5 loop did.
    ///
    /// A failure is a WARN + retry at the next [`BOOT_RETRY_GRID`] height (never an exit):
    /// the ceremony's own WARN carries the dealer/ack/agreement context (e.g. the gate's
    /// "gathered k of n dealer logs").
    // KEPT at 9 parameters (same rationale as `run_round` below): everything here is either
    // a long-lived resource threaded through by the caller or the pass's own trigger height.
    #[allow(clippy::too_many_arguments)]
    async fn boot_step(
        ctx: &E,
        fs_handle: &FsMailbox<Suite>,
        chains: &mut BTreeMap<u32, EpochChain>,
        channel: &mut KeyringDkgChannel<S>,
        sink: &mut G,
        dkg: &mut D,
        params: &KeyringParams,
        boot: &mut BootRounds,
        height: u64,
        day: u64,
    ) -> BootStep {
        // The applier answers from `ManagementState` — the same recovered-set consultation
        // the old `run_boot_dkg` did, re-read every pass so epochs finalized meanwhile
        // (by a prior run's snapshot, by peers, or by our own applied `Finalize`) drop out.
        let Some(dir) = fs_handle.directory().await else {
            // FS plane closed — the ping loop will end on its own; nothing to attempt.
            return BootStep::Idle;
        };
        let recovered: BTreeSet<u32> = dir.latest_generations().keys().copied().collect();
        let (to_dkg, already_finalized) = schedule::partition_boot_epochs(&boot.epochs, &recovered);

        // A finalized, still-in-window epoch this process holds no chain for is the KNOWN,
        // LOGGED restart gap: never re-DKG it — a fresh key would fork fingerprints, and the
        // directory's SplitBrain guard would reject the Finalize anyway. A restored chain
        // (`initial`, from the sealed-share restore) simply doesn't trigger this; an epoch
        // already past its window is excluded too — its directory record is the S4
        // tombstone, its share was deliberately erased, and "cannot serve it" is the point,
        // not a gap.
        for &e in &already_finalized {
            if day > canonical_window(e).1 {
                continue;
            }
            if !boot.completed.contains(&e)
                && !chains.contains_key(&e)
                && boot.shareless_logged.insert(e)
            {
                tracing::error!(
                    epoch = e,
                    "RESTART GAP: epoch {e} is already finalized in the directory, but this \
                     process holds no share for it — the sealed-share restore found nothing \
                     durable to rejoin from (and booting on with a directory record but no \
                     share file normally HALTS before this driver even starts). This node \
                     CANNOT serve epoch {e}'s Evaluate until it re-admits via a reshare \
                     round; it will still gather/relay compute for it if OTHER committee \
                     members hold live shares. Skipping its boot DKG."
                );
            }
        }

        if to_dkg.is_empty() {
            tracing::info!(epochs = ?boot.epochs, "D5 boot set complete — every in-window epoch is in the consensus directory");
            return BootStep::Finished;
        }
        // Ascending order (`boot_epochs` is ascending and the partition preserves it):
        // every node attempts the same first missing epoch.
        let Some(epoch) = to_dkg.iter().copied().find(|e| !boot.completed.contains(e)) else {
            return BootStep::Idle; // ceremonies done; their Finalizes are not applied yet
        };
        // Retry wave alignment (see [`BootRounds::retry_floor`]): after a failure, wait for
        // the grid height every other member is waiting for too, instead of re-dealing on
        // this node's own round-locked cadence.
        if height < boot.retry_floor {
            return BootStep::Idle;
        }

        tracing::info!(
            epoch,
            to_dkg = ?to_dkg,
            already_finalized = ?already_finalized,
            "gen-0 boot round due — driving the D5 ceremony (height-anchored, fail-safe)"
        );
        match Self::run_round(
            ctx,
            fs_handle,
            channel,
            sink,
            dkg,
            params,
            epoch,
            0,
            None,
            boot.agreement_timeout,
            // The full-committee gate: a gen-0 boot must birth a share on EVERY member, and a
            // partial proposal would pin `key_round(epoch, 0)` unrecoverably (see
            // [`GatedAgreement`]).
            params.node_set.len(),
        )
        .await
        {
            Some(share) => {
                boot.completed.insert(epoch);
                chains.insert(
                    epoch,
                    EpochChain {
                        generation: 0,
                        first_generation: 0,
                        origin_height: 0,
                        prior: share,
                    },
                );
                tracing::info!(
                    epoch,
                    "gen-0 boot round complete — share installed, Finalize submitted"
                );
            }
            None => {
                // FAIL-SAFE (§6.1): WARN + retry at the next grid height (never an exit).
                // The ceremony WARN above this line carries the per-round context (dealers
                // gathered / ack coverage / agreement outcome); peers still connecting will
                // converge at the wave, which lands on every member at the same height.
                boot.retry_floor = (height / BOOT_RETRY_GRID + 1) * BOOT_RETRY_GRID;
                tracing::warn!(
                    epoch,
                    retry_at_height = boot.retry_floor,
                    "gen-0 boot round failed — retrying at the next grid height (fail-safe; peers may still be connecting)"
                );
            }
        }
        BootStep::Attempted
    }

    /// One serialized DKG round for `(epoch, generation)`: a **reshare** when `prior` is given
    /// (same `k_e`, refreshed shares), a **fresh-key** round when it is `None` (a rollover or a
    /// gen-0 boot round — `k_e` is new, no party ever holds it). Returns the new
    /// [`RoundOutput`] on success, or `None` (retryable) on any failure. The ceremony itself
    /// runs behind the [`DkgRound`] seam (production: fp-p2p's `Ceremony` on the blocking
    /// pool); the rollout is share-ring first then pinned-view, with a crossover grace
    /// between.
    ///
    /// `agreement_timeout` is per-caller (the boot half passes its generous
    /// [`BootParams::agreement_timeout`], the recurring half the tighter
    /// [`KeyringParams::agreement_timeout`]); `min_dealers` arms the [`GatedAgreement`]
    /// full-committee gate (`0` = passthrough — every recurring round, unchanged behavior).
    // KEPT (evaluated for the Phase 3 config sweep): of the 11 parameters, 6 are long-lived
    // resources or already-packed config — `ctx`, `fs_handle`, `channel`, `sink`, `dkg`, and
    // the static [`KeyringParams`] — and the other 5 (`epoch`, `generation`, `prior`,
    // `agreement_timeout`, `min_dealers`) are the round's identity/policy, different per call
    // kind. House rule: configs pack scalars, resources stay explicit — there is no static
    // scalar left to fold into [`KeyringParams`], so a per-round args struct would be pure
    // indirection.
    #[allow(clippy::too_many_arguments)]
    async fn run_round(
        ctx: &E,
        fs_handle: &FsMailbox<Suite>,
        channel: &mut KeyringDkgChannel<S>,
        sink: &mut G,
        dkg: &mut D,
        params: &KeyringParams,
        epoch: u32,
        generation: u32,
        prior: Option<&RoundOutput>,
        agreement_timeout: Duration,
        min_dealers: usize,
    ) -> Option<RoundOutput> {
        // Per-round scalars, derived (identical on every node): the agreement round number is
        // the packed `key_round(epoch, generation)` namespace (D1 — concurrent epochs' rounds
        // can never collide), and the window is the epoch's canonical one. The same id tags
        // every frame of the round on the shared DKG channel (the 0+10-merge isolation).
        let round = fp_types::key_round(epoch, generation);
        let (opens_day, expires_day) = canonical_window(epoch);

        // 1. Fresh DKG channel for this round — installed FIRST, then a one-phase settle before
        //    any frame is sent. Deals are one-shot (dkg phase 1), and hosts reach a trigger at
        //    slightly different times (ping skew; at boot, driver-spawn skew — a rollover whose
        //    lead window is already open at genesis is due on the very first ping): a deal that
        //    arrives before a peer swapped its inbox would be dropped by that peer's tag filter
        //    and fail the round. Pre-install + settle keeps the fastest node's phase 1 behind
        //    every peer's inbox swap. Then the bounded consensus-backed agreement seam (its
        //    clock is a child context — `tokio::Context` isn't `Clone`).
        let (send, recv) = channel.round(round);
        ctx.sleep(params.phase_timeout).await;
        let agreement = GatedAgreement {
            inner: FsConsensusAgreement::new(
                fs_handle.clone(),
                ctx.child("keyring_agree"),
                agreement_timeout,
            ),
            min_dealers,
        };

        // 2. The ceremony, behind the [`DkgRound`] seam. Reshare mode (same `k_e`) iff `prior`
        //    is given: `previous` = prior output, `prior_share` = prior share; a rollover
        //    passes neither → fresh random `k_e`.
        let new = match dkg
            .run(RoundParams {
                sender: send,
                receiver: recv,
                my_key: params.my_key.clone(),
                dealer_set: params.node_set.clone(),
                player_set: params.node_set.clone(),
                prior_share: prior.map(|p| p.share.clone()),
                prior_att_share: prior.map(|p| p.att_share.clone()),
                round,
                namespace: params.namespace.clone(),
                previous: prior.map(|p| p.output.clone()),
                previous_att: prior.map(|p| p.att_output.clone()),
                phase_timeout: params.phase_timeout,
                agreement,
                // The same full-committee knob as the agreement gate: a boot round must
                // see every player's ack in every log it would propose (an under-acked
                // log means a player is missing its deals — see `Ceremony::min_acks`);
                // recurring rounds pass 0 (unchanged).
                min_acks: min_dealers,
            })
            .await
        {
            Ok(share) => share,
            Err(e) => {
                tracing::warn!(epoch, generation, error = %e, "keyring dkg ceremony failed");
                return None;
            }
        };
        let sharing: Sharing<Var> = new.sharing.clone();
        let att_sharing: Sharing<Var> = new.att_sharing.clone();

        // 3. Record the epoch/generation directory THROUGH consensus. Byte-identical across nodes
        //    (canonical PK_e + Y_i, PK_att + Y_att_i, fixed members + window, same generation)
        //    → command-id-deduped.
        fs_handle.submit(FsCommand::Finalize {
            epoch,
            generation,
            opens_day,
            expires_day,
            sharing: sharing.clone(),
            att_sharing: att_sharing.clone(),
            members: params.finalize_members.clone(),
        });

        // 4. Share ring FIRST, RELIABLY — an `Err` here means the sink (the Evaluate actor) is
        //    gone, not that the message was dropped for capacity, and a lost install (unlike
        //    an idempotent, re-sent status verdict) would silently leave this host unable to
        //    serve the new share for good. A rollover's brand-new epoch enters the ring at
        //    whatever status `apply_statuses` next reports (Pending until `opens_day`); a
        //    reshare's epoch keeps its already-Live status (`or_insert` semantics inside the
        //    sink's install).
        if sink
            .install_generation(epoch, generation, new.share.clone(), new.att_share.clone())
            .await
            .is_err()
        {
            tracing::warn!(
                epoch,
                generation,
                "generation sink gone — cannot install new share"
            );
            return None;
        }

        // 5. Crossover grace, THEN publish the pinned view. During the grace every host installs
        //    its ring while every gather still pins the previous view (still fully served);
        //    after it, ≥ t hosts hold the new share, so the pinned gather finds its answerers.
        //    For a reshare `N ≥ 2` keeps the old generation live throughout, so a compute
        //    mid-crossover never sees an OPRF outage; a rollover's epoch isn't Live before
        //    `opens_day` anyway.
        ctx.sleep(params.crossover_grace).await;
        sink.install_view(epoch, generation, sharing, att_sharing);

        Some(new)
    }
}

#[cfg(test)]
mod tests {
    use fp_state::management::LocalAgreement;

    use super::*;

    /// An armed (boot) gate refuses a learn at once instead of waiting on the inner
    /// agreement; a passthrough gate (recurring rounds) learns through the inner one.
    #[test]
    fn boot_gate_refuses_a_learn_and_passthrough_delegates_it() {
        let armed = GatedAgreement {
            inner: LocalAgreement,
            min_dealers: 4,
        };
        assert!(matches!(
            futures::executor::block_on(armed.learn(7)),
            Err(AgreementError::Abandoned(_))
        ));
        let passthrough = GatedAgreement {
            inner: LocalAgreement,
            min_dealers: 0,
        };
        assert!(matches!(
            futures::executor::block_on(passthrough.learn(7)),
            Err(AgreementError::Timeout(7))
        ));
    }
}
