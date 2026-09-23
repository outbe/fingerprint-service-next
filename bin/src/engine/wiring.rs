//! The [`Engine`] composition type — the assembly layer both binaries' `run()` reduced to
//! (refactoring plan §6) — plus the NAMED bridge actors that used to live as anonymous
//! closures inside `node-full` ([`LifecycleBridge`], [`DestructionAckForwarder`],
//! [`DirectoryServerBridge`]).
//!
//! # Full-node boot (§6.1 — engine first, ceremonies as driver rounds)
//!
//! The boot is the typestate chain in [`super::lifecycle`] — ONE vocabulary, shared by the
//! state structs, their `phase_name()` log fields, and `docs/engine-state-machine.md`:
//!
//! `Configured → Resolved → PeerUp → FsRecovered → BootDecided → EvalPlaneUp →
//! KeyringDriving → BootComplete → Serving`
//!
//! - **`Resolved` → `PeerUp`**: mesh resolve → p2p network (one peer, every channel
//!   registered);
//! - **`PeerUp` → `FsRecovered`**: the always-on FS engine — BEFORE any ceremony. Simplex
//!   needs only the ed25519 mesh and is natively cold-boot-safe: it finalizes nothing until
//!   quorum connects; consensus liveness is the readiness signal the old
//!   `mesh_warmup_secs` sleep tried to synthesize (that knob is deleted, not demoted);
//! - **`FsRecovered` → `BootDecided`**: the P2 boot decision
//!   ([`super::lifecycle::FsRecovered::decide_boot`] → [`crate::boot`]): this host's
//!   persisted DKG shares × the recovered directory, per in-window epoch — rejoin from
//!   disk / run the gen-0 ceremony / HALT (a typed
//!   [`BootError`](super::lifecycle::BootError), an operator-facing refusal → nonzero
//!   exit);
//! - **`BootDecided` → `EvalPlaneUp`**: the Evaluate plane — with an EMPTY share ring:
//!   every real epoch reaches the actor through the keyring driver's
//!   `install_generation`/`install_view`, the rejoin-from-disk installs, or the post-boot
//!   view install;
//! - **`EvalPlaneUp` → `KeyringDriving`**: the keyring driver, owning the gen-0 boot
//!   rounds too ([`fp_consensus::keyring::BootParams`]): height-anchored, retryable,
//!   fail-safe — a ceremony that catches a half-connected committee WARNs and retries at a
//!   later finalized height instead of killing the node;
//! - **`KeyringDriving` → `BootComplete`**: the wait-for-boot gate — gRPC OPRF serving and
//!   directory publication begin only after every in-window gen-0 `Finalize` is applied;
//!   the gate waits on a quiet plane (no timeout, periodic WARN) and errors on a CLOSED
//!   one;
//! - **`BootComplete` → `Serving`**: view installs, the directory server (via
//!   [`DirectoryServerBridge`]) → gRPC serve, with `grpc.health.v1` flipping SERVING; a
//!   closed FS plane flips it back and halts the process (no zombie serving).
//!
//! The light node runs its shorter chain (`Configured → Resolved → PeerUp →
//! DirectoryFetched → EvalPlaneUp → Serving`): p2p → directory fetch (the retry loop
//! absorbs mesh formation) → Evaluate plane → boot probe → directory sync → compute-only
//! gRPC.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use commonware_p2p::authenticated::lookup;
use commonware_runtime::{Clock, Supervisor};
use futures::channel::mpsc;
use futures::StreamExt as _;

use fp_canonical::Calendar;
use fp_consensus::FsMailbox;
use fp_core::ed25519::PublicKey;
use fp_core::EpochStatus;
use fp_p2p::{directory_refresh_channel, DirectoryServer, EvalMailbox};
use fp_state::fs::FsCommand;
use fp_state::management::canonical_window;
use fp_types::Suite;

use crate::boot::{serving_transition, EpochServing, Expiry};
use crate::config::Config;
use crate::sharefile::ShareFileStore;

use super::channels::Ctx;
use super::lifecycle;

/// The engine: the two binaries' one entry point into the boot. The boot itself is the
/// typestate chain in [`super::lifecycle`] (docs/engine-state-machine.md §2.1) — each
/// phase a state consuming its predecessor, every exit a typed
/// [`BootError`](super::lifecycle::BootError) — and the engine is the ONLY place two
/// subsystems meet (plan §2).
pub struct Engine;

impl Engine {
    /// Assemble and run a FULL node (one FS committee node per process) until its gRPC
    /// server returns. The whole `node-full` binary behind CLI/config parsing.
    pub async fn run_full(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
        lifecycle::run_full(ctx, cfg).await
    }

    /// Assemble and run a LIGHT node (storage-less, compute-only front door) until its gRPC
    /// server returns. The whole `node-light` binary behind CLI/config parsing + the
    /// light-slot validation.
    pub async fn run_light(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
        lifecycle::run_light(ctx, cfg).await
    }
}

// ----- the named bridge actors (formerly anonymous closures in node-full) -----

/// The DestructionAck submitter (S4 §5.4): forwards each `(epoch, node_id)` the Evaluate
/// actor's verdict handling erases into a consensus [`FsCommand::DestructionAck`], so once
/// ≥ quorum distinct nodes ack, the epoch's key is provably destroyed. A trivial pipe by
/// design — its state is the two handles it owns.
pub struct DestructionAckForwarder {
    /// The FS plane the acks are submitted through.
    pub(super) fs_handle: FsMailbox<Suite>,
    /// The erased-share feed (constructed inside `EvalActor::start`).
    pub(super) erased: mpsc::UnboundedReceiver<(u32, u32)>,
}

impl DestructionAckForwarder {
    /// Drain the erased-share feed until the Evaluate actor closes it.
    pub(super) async fn run(mut self) {
        while let Some((epoch, node_id)) = self.erased.next().await {
            tracing::info!(epoch, node_id, "share erased — submitting DestructionAck");
            self.fs_handle
                .submit(FsCommand::DestructionAck { epoch, node_id });
        }
    }
}

/// The keyring lifecycle bridge: on each finalized-height ping, read EVERY finalized
/// epoch's directory status as of that height's day and feed the WHOLE MAP to the Evaluate
/// actor (Pending→Live at window open; Expired erases the share — S4). A held epoch missing
/// from the map stays Pending (D4), so until its Finalize lands nothing is demoted.
///
/// The S4 erase is routed through [`boot::Expiry::expiry_action`](crate::boot::Expiry): on
/// an `Expired` verdict the epoch's persisted share files are deleted from DISK first, and
/// only then do the two memory effects flow — the once-per-epoch view retire
/// (`EvalMailbox::retire_epoch`, so combines fail fast `UnknownEpoch`) and the share-erasing
/// verdict forward (`apply_statuses` → `FpNode::forget_epoch`). A failed disk erase
/// WITHHOLDS that epoch's verdict for the tick (the in-memory share is the only trace left
/// of a share still on disk) and retries on the next ping; `Expiry` owns the one-shot
/// erase/retire bookkeeping. The ordering, the withhold rule, and their tests live in
/// [`crate::boot`] — this bridge stays the thin actor around them.
///
/// The bridge is also the ONE owner of the per-epoch [`EpochServing`] map
/// (`docs/engine-state-machine.md` §2.3): derived on every verdict tick by the pure
/// [`serving_transition`] from the verdicts, `expiry_action`'s `held` return, and the
/// relay-only set, and logged ON CHANGE only — the `lifecycle_snapshot` surface, a
/// logs/tests read (the gRPC health protocol stays boolean per service by the settled
/// decision).
pub struct LifecycleBridge {
    /// The FS plane: applied-block pings + per-day status verdicts.
    pub(super) fs_handle: FsMailbox<Suite>,
    /// Block-timestamp → genesis-relative-day mapping (the only clock read).
    pub(super) calendar: Calendar,
    /// The Evaluate actor's lifecycle surface (the production `StatusSink`).
    pub(super) mailbox: EvalMailbox,
    /// The durable share store (the production `ShareDisk`) — the SAME store the round
    /// executor persists through, so the erase glob walks exactly the files persist wrote.
    pub(super) store: ShareFileStore,
    /// The config epoch whose first Live verdict is logged as the boot-timeline
    /// "time-to-Live" mark.
    pub(super) watch_epoch: u32,
    /// The engine's boot stopwatch (for that log line).
    pub(super) boot_start: Instant,
    /// The epochs this host holds (or is about to hold) share material for.
    ///
    /// Seeded from the boot decision — the epochs it rejoined from disk plus the ones it
    /// owes a gen-0 ceremony for this run — and grown by the ShareInstalled feed below.
    /// [`EpochServing::RelayOnly`] is then derived from it on EVERY verdict tick by
    /// [`relay_only_for`], rather than carried as a boot-time deny-list.
    ///
    /// That direction is the point. A deny-list can only name epochs the boot decision saw,
    /// so an epoch that opens LATER — which is every rollover — was never checked for share
    /// material and fell through to `Live`, letting the node advertise a committee it
    /// cannot serve. Asking "do I hold this one?" each tick covers the epochs boot never
    /// knew about.
    pub(super) have_shares: BTreeSet<u32>,
    /// The ShareInstalled feed — the §2.3 back-edge's observation seam: every bin-side
    /// `install_generation` call site (the rejoin loop and the keyring driver's `EvalSink`)
    /// reports its epoch here after a successful share-ring install, so a reshare
    /// re-admission promotes that epoch out of RelayOnly. Chosen over threading share
    /// presence out
    /// of the eval actor: the actor's ring is its own single-owner state, and every install
    /// already flows through these two call sites.
    pub(super) share_installed: mpsc::UnboundedReceiver<u32>,
}

/// S4 wall-clock backstop margin (`docs/consensus-time.md` §6): how far past an epoch's
/// calendar expiry the wall clock must be before the bridge erases its disk material
/// without a consensus ping. Vastly larger than the timestamp drift bound (~5 s) + any
/// clock skew, so wall-triggered erasure is always *behind* the epoch's true expiry.
const S4_BACKSTOP_MARGIN: Duration = Duration::from_secs(3600);
/// How often the bridge checks the backstop while no pings arrive (a halted or partitioned
/// FS plane). Coarse on purpose — the margin is an hour.
const S4_BACKSTOP_POLL: Duration = Duration::from_secs(60);

impl LifecycleBridge {
    /// Run until the FS plane closes.
    pub(super) async fn run(self, ctx: Ctx) {
        let Self {
            fs_handle,
            calendar,
            mailbox,
            store,
            watch_epoch,
            boot_start,
            mut have_shares,
            mut share_installed,
        } = self;
        let Some(mut pings) = fs_handle.subscribe().await else {
            tracing::warn!("lifecycle bridge: FS plane closed before subscribe");
            return;
        };
        let mut logged_live = false;
        // The S4 expiry bookkeeping (one-shot disk erase + once-per-epoch view retire),
        // single-owned by this actor per the house rule — see `boot::Expiry`. The
        // wall-clock backstop below shares it, so a backstop-erased epoch is never
        // re-erased (or re-retired) when pings resume — and vice versa.
        let mut expiry = Expiry::new();
        // The authoritative per-epoch serving map (§2.3), single-owned here. Seeded now so
        // a boot-time RelayOnly set is visible in the log before the first verdict lands.
        let mut serving = BTreeMap::new();
        advance_serving(&mut serving, &BTreeMap::new(), &[], &BTreeSet::new());
        // Last finalized block this bridge saw applied. Only read by the backstop arm, which
        // fires exactly when no ping has arrived for `S4_BACKSTOP_POLL` — so the heartbeat it
        // prints is, by construction, only printed while the FS plane is quiet.
        let mut last_ping: Option<(u64, Instant)> = None;
        loop {
            commonware_macros::select! {
                ping = pings.recv() => {
                    let Some((h, now_secs)) = ping else {
                        tracing::warn!("lifecycle bridge: applied-height ping stream ended");
                        return;
                    };
                    last_ping = Some((h, Instant::now()));
                    let day = calendar.day_of(now_secs);
                    let Some(verdicts) = fs_handle.epoch_statuses(day).await else {
                        tracing::warn!(height = h, "lifecycle bridge: FS actor closed mid-ping — no more verdicts");
                        return;
                    };
                    if verdicts.is_empty() {
                        continue; // nothing finalized yet — the actor stays Pending
                    }
                    if !logged_live && verdicts.get(&watch_epoch) == Some(&EpochStatus::Live) {
                        tracing::info!(epoch = watch_epoch, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch went Live (time-to-Live — node now serves Evaluate)");
                        logged_live = true;
                    }
                    // DISK before memory (S4): failures are logged + withheld inside, and re-fire
                    // with the next ping's verdicts. The returned held set is no longer
                    // discarded — it drives the EraseWithheld entries of the serving map.
                    let held = expiry.expiry_action(verdicts.clone(), &store, &mailbox);
                    drain_installs(&mut share_installed, &mut have_shares);
                    let relay_only = relay_only_for(&verdicts, &have_shares);
                    advance_serving(&mut serving, &verdicts, &held, &relay_only);
                },
                _ = ctx.sleep(S4_BACKSTOP_POLL) => {
                    // Reaching this arm at all means no finalized block was applied for a whole
                    // poll interval: either the deployment is genuinely idle or consensus is
                    // stuck, and the two look identical from outside. Say so, with what the node
                    // believes it is serving — silence is the one symptom no event-driven log can
                    // report, and this arm is already the periodic tick, so it costs nothing while
                    // blocks are flowing (the sleep is re-armed after every ping).
                    match last_ping {
                        Some((h, at)) => tracing::info!(
                            last_applied_height = h,
                            quiet_for_secs = at.elapsed().as_secs(),
                            serving = ?serving,
                            "no finalized block applied for a poll interval — consensus idle or stalled"
                        ),
                        None => tracing::info!(
                            quiet_for_secs = boot_start.elapsed().as_secs(),
                            serving = ?serving,
                            "no finalized block applied since boot — consensus has not started producing"
                        ),
                    }
                    // The S4 wall-clock backstop: consensus time freezes when the chain
                    // halts, so an epoch whose calendar window has genuinely closed could
                    // otherwise keep its share on disk indefinitely. Disk deletion is not a
                    // state transition, so this is the one lifecycle decision allowed to
                    // read the wall clock (`docs/consensus-time.md` §6). Verdicts flow
                    // through the SAME disk-before-memory `expiry_action`; a missing epoch
                    // stays Pending downstream, so nothing else is demoted.
                    let now_secs = ctx
                        .current()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    match store.epochs_on_disk() {
                        Ok(on_disk) => {
                            let verdicts = crate::boot::s4_backstop_verdicts(
                                &on_disk,
                                &calendar,
                                now_secs,
                                S4_BACKSTOP_MARGIN.as_secs(),
                            );
                            if !verdicts.is_empty() {
                                tracing::warn!(
                                    epochs = ?verdicts.keys().collect::<Vec<_>>(),
                                    "S4 wall-clock backstop: calendar-expired share material on \
                                     disk with no consensus ping to erase it — erasing now"
                                );
                                let held = expiry.expiry_action(verdicts.clone(), &store, &mailbox);
                                drain_installs(&mut share_installed, &mut have_shares);
                                let relay_only = relay_only_for(&verdicts, &have_shares);
                                advance_serving(&mut serving, &verdicts, &held, &relay_only);
                            }
                        }
                        Err(err) => tracing::warn!(
                            error = %format!("{err:#}"),
                            "S4 wall-clock backstop: could not enumerate on-disk epochs; retrying"
                        ),
                    }
                },
            }
        }
    }
}

/// Fold every ShareInstalled event received since the last tick into the relay-only set —
/// the observation half of the §2.3 back-edge (the `RelayOnly → Live` flip itself lands in
/// the next [`advance_serving`] with that tick's verdicts). Non-blocking by design: the
/// events need no wakeup of their own, because a share install is itself ping-driven (the
/// driver's rounds), so the very cadence that produced it also delivers the next tick. A
/// closed feed (every sender gone — the plane is closing) just stops producing.
fn drain_installs(feed: &mut mpsc::UnboundedReceiver<u32>, have_shares: &mut BTreeSet<u32>) {
    // `Err` is Empty (nothing since the last tick) or Closed (every sender gone) — both
    // simply end the drain; a closed feed is re-consulted next tick at zero cost.
    while let Ok(epoch) = feed.try_recv() {
        if have_shares.insert(epoch) {
            tracing::info!(
                epoch,
                "share installed — this host can answer for the epoch (RelayOnly → Live at \
                 the next verdict tick)"
            );
        }
    }
}

/// The epochs to serve in [`EpochServing::RelayOnly`]: every epoch consensus has a verdict
/// for that this host holds no share material for.
///
/// Derived fresh each tick rather than carried from boot. An epoch whose window opens after
/// this host booted — every rollover — is in `verdicts` but was never in the boot decision,
/// so a boot-seeded set could not name it and it silently resolved to `Live`: the node then
/// advertised a committee for an epoch it had no share for, and every request failed with
/// "no committee serving epoch N".
///
/// `Expired` epochs are left out: their own verdict already outranks RelayOnly in
/// [`serving_transition`], and naming them here would only add churn to the log.
pub(crate) fn relay_only_for(
    verdicts: &BTreeMap<u32, EpochStatus>,
    have_shares: &BTreeSet<u32>,
) -> BTreeSet<u32> {
    verdicts
        .iter()
        .filter(|(_, status)| **status != EpochStatus::Expired)
        .map(|(epoch, _)| *epoch)
        .filter(|epoch| !have_shares.contains(epoch))
        .collect()
}

/// Advance the per-epoch serving map through the pure [`serving_transition`] and log it ON
/// CHANGE only — the `lifecycle_snapshot` surface (§2.3): one compact `info!` line per
/// actual lifecycle change, never per ping.
fn advance_serving(
    serving: &mut BTreeMap<u32, EpochServing>,
    verdicts: &BTreeMap<u32, EpochStatus>,
    held: &[u32],
    relay_only: &BTreeSet<u32>,
) {
    let next = serving_transition(serving, verdicts, held, relay_only);
    if next != *serving {
        // Per-epoch first — the snapshot alone makes an operator diff two lines by eye to
        // find which epoch moved, and never says why. Keys are only ever added by
        // `serving_transition` (it unions prev with this tick's inputs), so there is no
        // removal case to report.
        for (epoch, to) in &next {
            let from = serving.get(epoch);
            if from != Some(to) {
                tracing::info!(
                    epoch,
                    from = ?from,
                    to = ?to,
                    reason = serving_reason(*to, verdicts.contains_key(epoch)),
                    "epoch serving state changed"
                );
            }
        }
        tracing::info!(serving = ?next, "lifecycle_snapshot: per-epoch serving state changed");
        *serving = next;
    }
}

/// Why an epoch landed in `state`, for the transition log.
///
/// Keyed on the OUTCOME rather than re-testing `serving_transition`'s precedence, so the two
/// cannot drift: each state is reachable through exactly one arm there. `Pending` is the only
/// one with two sources — this tick's verdict said so, or no verdict has ever mentioned the
/// epoch and the D4 default carried it — which `has_verdict` separates.
fn serving_reason(state: EpochServing, has_verdict: bool) -> &'static str {
    match state {
        EpochServing::EraseWithheld => {
            "disk erase failed — share still on disk, retrying next tick"
        }
        EpochServing::Expired => "window closed — share erased, view retired (S4)",
        EpochServing::RelayOnly => {
            "no local share for a finalized record — relays and gathers, cannot answer Q"
        }
        EpochServing::Live => "in-window and keyed — answering Q",
        EpochServing::Pending if has_verdict => "window has not opened yet",
        EpochServing::Pending => "no verdict finalized for the epoch yet",
    }
}

/// The directory-server bridge: waits until every boot epoch's `Finalize` is visible,
/// snapshots the directory as the initial served record, starts the refreshing
/// [`DirectoryServer`], and then feeds it a fresh snapshot whenever any
/// `(epoch, latest generation)` changes — a reshare bumping a generation OR a rollover
/// finalizing a brand-new epoch — so a light node fetching later always sees the current
/// picture. Actor + channels (the refresh mpsc), not a shared lock.
pub struct DirectoryServerBridge {
    /// The FS plane: directory reads + height pings.
    pub(super) fs_handle: FsMailbox<Suite>,
    /// The expected in-window boot set — computed by the engine from
    /// [`schedule::boot_epochs`](fp_consensus::keyring::schedule::boot_epochs) (the same
    /// schedule the keyring driver's boot half runs on).
    pub(super) boot_epochs: Vec<u32>,
    /// The engine's boot stopwatch (for the time-to-directory log line).
    pub(super) boot_start: Instant,
    /// The `DIRECTORY_CHANNEL` sender half.
    pub(super) sender: lookup::Sender<PublicKey, Ctx>,
    /// The `DIRECTORY_CHANNEL` receiver half.
    pub(super) receiver: lookup::Receiver<PublicKey>,
}

impl DirectoryServerBridge {
    /// Run until the FS plane closes (the served snapshot keeps answering even then).
    pub(super) async fn run(self, ctx: Ctx) {
        let Self {
            fs_handle,
            boot_epochs,
            boot_start,
            sender,
            receiver,
        } = self;
        // Poll until EVERY boot epoch's Finalize is visible (fresh this boot, or already
        // recovered), then snapshot the directory as the initial served record. Polling
        // (not the `subscribe()` used for refresh below) because pings fire only per NEWLY
        // applied height: a Finalize recovered from a prior run never pings, so a
        // subscription alone could wait forever on a quiet log. Boot-only, so the 200ms
        // cadence costs nothing steady-state. (The engine's wait-for-boot gate has normally
        // already passed by the time this actor is spawned, so this re-check is instant —
        // it stays because THIS actor owns the publication contract: never serve a partial
        // boot set.)
        'wait: loop {
            for &e in &boot_epochs {
                if fs_handle
                    .epoch_status(e, canonical_window(e).0)
                    .await
                    .is_none()
                {
                    ctx.sleep(Duration::from_millis(200)).await;
                    continue 'wait;
                }
            }
            break;
        }
        tracing::info!(epochs = ?boot_epochs, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch directory finalized in the FS log (time-to-directory)");
        let Some(initial) = fs_handle.directory().await else {
            return;
        };
        // The change-detection snapshot: EVERY epoch's latest generation (not just one
        // epoch's) — a rollover adds a key, a reshare bumps a value; either must refresh.
        let mut last = initial.latest_generations();
        let (mut refresh_tx, refresh_rx) = directory_refresh_channel();
        tracing::info!("serving GetEpoch directory for light nodes (rollover- + reshare-aware)");
        // The refreshing GetEpoch server owns the p2p channels + the refresh inbox
        // (`DirectoryServer::start` owns its own spawn).
        DirectoryServer::start(
            ctx.child("dir_serve"),
            sender,
            receiver,
            initial,
            refresh_rx,
        );
        // Refresh feed: on each applied-height ping, if any (epoch, latest generation)
        // changed, re-snapshot and hand the fresh directory to the serving actor.
        let Some(mut pings) = fs_handle.subscribe().await else {
            return;
        };
        while pings.recv().await.is_some() {
            if let Some(dir) = fs_handle.directory().await {
                let now = dir.latest_generations();
                if now != last && refresh_tx.refresh(dir) {
                    last = now;
                }
            }
        }
    }
}
