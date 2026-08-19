//! The [`Engine`] composition type — the assembly layer both binaries' `run()` reduced to
//! (refactoring plan §6) — plus the NAMED bridge actors that used to live as anonymous
//! closures inside `node-full` ([`LifecycleBridge`], [`DestructionAckForwarder`],
//! [`DirectoryServerBridge`]).
//!
//! # Full-node boot order (§6.1 — engine first, ceremonies as driver rounds)
//!
//! 1. mesh resolve → p2p network (one peer, every channel registered);
//! 2. **the always-on FS engine** — BEFORE any ceremony. Simplex needs only the ed25519
//!    mesh and is natively cold-boot-safe: it finalizes nothing until quorum connects,
//!    without any timer to race. Consensus liveness is the readiness signal the old
//!    `mesh_warmup_secs` sleep tried to synthesize (that knob is deleted, not demoted);
//!    then the **P2 boot decision** (`boot_decision` → [`crate::boot`]): this host's
//!    persisted DKG shares × the recovered directory, per in-window epoch — rejoin from
//!    disk / run the gen-0 ceremony / HALT (an operator-facing refusal, process exit);
//! 3. the Evaluate plane — with an EMPTY share ring: every real epoch reaches the actor
//!    through the keyring driver's `install_generation`/`install_view`, the engine's
//!    rejoin-from-disk installs (durable records read back off disk), or the post-boot
//!    view install;
//! 4. the keyring driver, now owning the gen-0 **boot rounds** too
//!    ([`BootParams`]): height-anchored, retryable, **fail-safe** — a ceremony that catches
//!    a half-connected committee WARNs and retries at a later finalized height instead of
//!    killing the node (the §1.8 cold-boot race, dissolved);
//! 5. the **wait-for-boot gate**: gRPC OPRF serving and directory publication still begin
//!    only after every in-window gen-0 `Finalize` is applied — exactly the external
//!    contract the old blocking `run_boot_dkg` provided — but the engine now WAITS
//!    (no timeout, periodic WARN) instead of exiting on a slow mesh;
//! 6. the directory server (via [`DirectoryServerBridge`]) → gRPC serve.
//!
//! The light-node order is unchanged in substance: p2p → directory fetch (the retry loop
//! absorbs mesh formation now that the warmup sleep is gone) → Evaluate plane → boot probe
//! → directory sync → compute-only gRPC.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_p2p::authenticated::lookup::{self, Network};
use commonware_p2p::{Address, AddressableManager};
use commonware_runtime::{Clock, Handle, Spawner, Supervisor};
use commonware_utils::ordered::{Map, Set};
use futures::channel::mpsc;
use futures::StreamExt as _;

use fp_consensus::keyring::schedule;
use fp_consensus::keyring::{BootParams, KeyringDriver, KeyringParams, RoundOutput};
use fp_consensus::{FsEngine, FsEngineConfig, FsMailbox};
use fp_core::ed25519::{PrivateKey, PublicKey};
use fp_core::{EpochStatus, FpSuite, N3f1, Sharing};
use fp_grpc::{ComputeService, FingerprintService};
use fp_node::FpNode;
use fp_p2p::{
    directory_refresh_channel, DirectGateway, DirectoryClient, DirectoryServer, EvalActor,
    EvalConfig, EvalMailbox,
};
use fp_canonical::Calendar;
use fp_state::dedup::DedupConfig as DedupStoreConfig;
use fp_state::fs::{FsCommand, FsState, MgmtRestore};
use fp_state::management::canonical_window;
use fp_state::management::dkg::LocalCommittee;
use fp_types::{Suite, FS_NAMESPACE, MAX_MSG, P2P_NAMESPACE};

use crate::boot::{Artifacts, BootDecision, Expiry};
use crate::config::Config;
use crate::fs_adapter::FsBackendAdapter;
use crate::keyring_adapter::{CeremonyRound, EvalSink, StrayTranscriptServer};
use crate::light_sync;
use crate::oprf_adapter::OprfBackendAdapter;
use crate::mesh::{resolve, P2pPolicy, Resolved, Role};
use crate::sharefile::{self, ShareFileStore};

use super::channels::{
    drain_fs_plane, ChannelQuotas, Ctx, DedupChannels, LightChannels, NodeChannels, P2pChannel,
};

/// The BLS variant under our OPRF `Suite` — `Sharing<Var>` is the DKG's public output.
type Var = <Suite as FpSuite>::Variant;

/// Crossover grace (wall-clock): the window peers get to install a fresh share before the
/// pinned view rolls. A plain real-seconds constant — with the consensus clock carried in
/// block timestamps there is no compressed anchor to clamp against anymore
/// (`docs/consensus-time.md` §4); ~2 finalization intervals is ample.
const CROSSOVER_GRACE: Duration = Duration::from_secs(2);

/// A seed epoch far outside any real in-window set: [`EvalConfig`] needs SOME seed
/// `(epoch, sharing)` at construction, but at a §6.1 cold boot no real sharing exists yet —
/// every real epoch arrives through the keyring driver's `install_generation`/`install_view`
/// path (and, for a recovered epoch, the engine's post-boot view install). The placeholder
/// epoch is never Live, never gathered, never finalized. (Epoch 1,000,000 opens in the year
/// ~21,145 — no real deployment's boot set reaches it.)
const SEED_PLACEHOLDER_EPOCH: u32 = 1_000_000;

/// How often the wait-for-boot gate WARNs while an in-window gen-0 `Finalize` is still
/// missing. The gate has NO timeout: boot rounds are fail-safe and height-anchored, so a
/// slow mesh only delays serving — the node never exits for it.
const BOOT_GATE_WARN_EVERY: Duration = Duration::from_secs(15);
/// The gate's poll cadence. Polling (not a height subscription) because a Finalize
/// recovered from a prior run never pings; boot-only, so 200 ms costs nothing steady-state.
const BOOT_GATE_POLL: Duration = Duration::from_millis(200);

/// The running full-node peer: its channel registrations + network task.
struct NodePeer {
    /// Peer-authorization oracle — reused as the FS engine's peer Provider + resolver Blocker.
    oracle: lookup::Oracle<PublicKey>,
    /// Every registered channel (see [`NodeChannels`]).
    channels: NodeChannels,
    /// The running network task (keep alive until shutdown).
    handle: Handle<()>,
}

/// The always-on unified FS runtime.
struct FsRuntime {
    /// Mailbox to the running engine (submit / subscribe / epoch_status / directory).
    handle: FsMailbox<Suite>,
    /// The engine's spawned tasks (keep alive; never abort).
    engine_handles: Vec<Handle<()>>,
}

/// The ONE Evaluate plane.
struct EvalPlane {
    /// The gRPC OPRF backend: front door → in-process gather → p2p `"Q"`/`"S"` to the rest of
    /// the committee, with this host's own shard produced in-process where it holds one.
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    /// The actor's single lifecycle control surface — keyring status verdicts (from the
    /// [`LifecycleBridge`]) and the keyring driver's `install_generation` / `install_view`.
    /// One identity, one mailbox.
    mailbox: EvalMailbox,
}

/// The engine: config + the boot-phase stopwatch, with each numbered boot phase a focused
/// method. Construct it only through [`Engine::run_full`] / [`Engine::run_light`] — the
/// engine is the ONLY place two subsystems meet (plan §2).
pub struct Engine {
    ctx: Ctx,
    cfg: Config,
    /// Boot-phase stopwatch: every `boot_ms` log field below is measured from construction,
    /// so the node log reads as a boot timeline — peer-up → gen-0 rounds → epoch finalized
    /// in the log → epoch Live → serving.
    boot_start: Instant,
}

impl Engine {
    /// Assemble and run a FULL node (one FS committee node per process) until its gRPC
    /// server returns. The whole `node-full` binary behind CLI/config parsing.
    pub async fn run_full(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
        Self { ctx, cfg, boot_start: Instant::now() }.full().await
    }

    /// Assemble and run a LIGHT node (storage-less, compute-only front door) until its gRPC
    /// server returns. The whole `node-light` binary behind CLI/config parsing + the
    /// light-slot validation.
    pub async fn run_light(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
        Self { ctx, cfg, boot_start: Instant::now() }.light().await
    }

    /// Milliseconds since engine construction — the boot-timeline log field.
    fn boot_ms(&self) -> u64 {
        self.boot_start.elapsed().as_millis() as u64
    }

    /// The deployment calendar (`genesis_secs` + day length) — the ONE mapping from a
    /// finalized block's consensus timestamp to the genesis-relative day, shared by every
    /// lifecycle decision and the gRPC settlement→epoch boundary. Validated at config load
    /// (`Config::load`), so the `expect` here is unreachable on a booted node.
    fn calendar(&self) -> Calendar {
        self.cfg.dedup.calendar().expect("validated at config load")
    }

    /// Where this node's DKG share files live: the node's durable storage directory
    /// ([`Config::storage_dir`] — `$FP_STORAGE_DIR/node{index}`, the SAME directory the FS
    /// partitions and their management snapshot live in, so the two boot artifacts are
    /// backed up and restored together). With the variable unset the FS store is a
    /// commonware per-process temp dir the engine cannot see into, so the shares get a
    /// per-process temp dir of their own — BOTH artifacts are then equally ephemeral and
    /// every boot is the fresh-network case, byte-identical to before shares were durable.
    fn share_dir(&self) -> PathBuf {
        self.cfg.storage_dir().unwrap_or_else(|| {
            std::env::temp_dir()
                .join(format!("fp-shares-node{}-{}", self.cfg.node.index, std::process::id()))
        })
    }

    /// Phase 3b: the P2 boot decision — [`BootDecision::decide`] over the recovered
    /// directory and this host's persisted share files, per in-window epoch.
    ///
    /// Consensus "today" for the decision: day 0 — genesis — on a FRESH network (empty
    /// recovered directory — the boot set is in-window there by construction, and
    /// waiting for a height would gate the very boot rounds that produce them), and on a
    /// RESTART (non-empty directory) the day of the first applied-height ping — a prior run
    /// existed, so consensus resumes and its idle heartbeat blocks ping within moments of
    /// quorum connecting; day 0 would misdate every epoch that expired since
    /// genesis (their S4-erased shares would misread as the directory-without-share halt).
    /// A first ping still mid-catchup only UNDERdates: an epoch wrongly treated as
    /// in-window rejoins and is then expired by the verdicts — never the reverse.
    ///
    /// A `Halt` from the decision is logged at `error` verbatim (the message carries the
    /// artifact paths and the operator remedies) and returned as this engine's `Err` — an
    /// operator-facing boot REFUSAL (process exit), deliberately not a retry loop.
    async fn boot_decision(
        &self,
        fs_handle: &FsMailbox<Suite>,
        share_dir: &std::path::Path,
        boot_epochs: &[u32],
        my_pk: &PublicKey,
        committee_size: usize,
    ) -> anyhow::Result<BootDecision> {
        let recovered = fs_handle.directory().await.context("FS actor closed before the boot decision")?;
        let day = if recovered.latest_generations().is_empty() {
            0 // genesis: with genesis-relative time, a fresh network is at day 0
        } else {
            tracing::info!(
                boot_ms = self.boot_ms(),
                "restart detected (recovered directory) — waiting for the first finalized \
                 height to date the boot decision"
            );
            let mut pings = fs_handle
                .subscribe()
                .await
                .context("FS actor closed before the boot decision's height subscription")?;
            let (_, now_secs) =
                pings.recv().await.context("FS plane closed before its first applied height")?;
            self.calendar().day_of(now_secs)
        };
        // Re-read after the wait: catch-up blocks applied meanwhile (e.g. a peer's rollover
        // Finalize) belong in the decision's `D`.
        let dir = fs_handle.directory().await.context("FS actor closed before the boot decision")?;
        let mut persisted = BTreeMap::new();
        for &e in boot_epochs {
            let records = sharefile::load_epoch(share_dir, e, committee_size)
                .with_context(|| format!("reading this host's persisted DKG shares for epoch {e}"))?;
            if !records.is_empty() {
                persisted.insert(e, records);
            }
        }
        let artifacts = Artifacts::new(share_dir, self.cfg.node.index as u32);
        match BootDecision::decide(boot_epochs, persisted, &dir, my_pk, day, &artifacts) {
            Ok(decision) => Ok(decision),
            Err(halt) => {
                // Log it too: the message is the operator's remedy, and the log file is
                // where the e2e (and the operator) look first.
                tracing::error!("{halt}");
                Err(anyhow::anyhow!(halt))
            }
        }
    }

    // ----- the full-node assembly (§6.1 construct-in-order) -----

    async fn full(self) -> anyhow::Result<()> {
        let me = self.cfg.node.index;
        // The bootstrap epoch is always 0: with genesis-relative time, epoch 0 opens at
        // genesis and is the one epoch the cold boot serves (pre-genesis settlements
        // saturate into it).
        let epoch = 0u32;
        let quotas = ChannelQuotas::new();

        // 1. Resolve this host's identity, listen address and the tracked mesh — the ONE
        // shared resolver (`fp_bin::mesh::resolve`), so the two binaries can never diverge
        // on it. It dispatches on the presence of `mesh { }`: seed mode re-projects the
        // deterministic loopback derivation, mesh mode reads this host's key file and the
        // declared peer list. Everything below is one code path.
        let Resolved { my_key, my_pk, listen, mesh, node_set, endpoint_of, p2p, .. } =
            resolve(&self.cfg, Role::Full)?;
        // The committee size is the participant set in BOTH modes (in seed mode that is
        // `node.size`), so nothing downstream reads a seed-mode scalar.
        let n = node_set.len();

        // 1b. The durable DKG-share store — probed for writability NOW (boot phase 1,
        // `sharefile::ensure_writable`'s contract): a mis-owned `/data` bind mount fails in
        // seconds with a path-naming error instead of after a completed committee-wide DKG
        // whose share cannot be kept.
        let share_dir = self.share_dir();
        sharefile::ensure_writable(&share_dir)?;
        let share_store = ShareFileStore::new(share_dir.clone());

        // 2. This node's ONE p2p peer — the whole 8-id registry (DKG 0 / Evaluate 1 /
        // directory 2 / FS plane 3-7 — see docs/channels.md).
        let NodePeer { oracle, channels, handle: node_net_handle } =
            self.start_node_peer(my_key.clone(), listen, p2p, mesh, &quotas);
        let net_handles: Vec<Handle<()>> = vec![node_net_handle];
        // `pk` is what identifies this process in mesh mode: `node` is only its storage
        // index there, so the public key is the field an operator matches against a
        // `mesh.committee_peers` entry.
        tracing::info!(node = me, pk = %my_pk, n, addr = %listen, boot_ms = self.boot_ms(), "node-full peer up");
        let NodeChannels { dkg, eval, directory, dedup } = channels;

        // 3. The always-on unified FS engine — FIRST, before any ceremony (§6.1): Simplex
        // tolerates a cold mesh natively (it finalizes nothing until quorum connects — no
        // timer to race), and its finalized heights are what anchor the boot rounds below.
        let FsRuntime { handle: fs_handle, engine_handles: fs_engine_handles } =
            self.start_fs_engine(my_key.clone(), my_pk.clone(), &node_set, oracle, dedup).await?;

        // 3b. THE BOOT DECISION (P2 sealed-share persistence): persisted shares × the
        // recovered directory, per in-window epoch — pure rules in `crate::boot`. RunDkg
        // epochs stay the keyring driver's boot rounds exactly as before; Rejoin epochs skip
        // their ceremony AND their gen-0 Finalize (installed from disk below); a mismatch
        // HALTS the whole boot (log + `Err` out of the engine → process exit) — an
        // operator-facing refusal to guess, never a liveness path.
        let boot_epochs = schedule::boot_epochs();
        let decision = self
            .boot_decision(&fs_handle, &share_dir, &boot_epochs, &my_pk, n)
            .await?;

        // 4. The ONE Evaluate plane — empty share ring + placeholder seed view; the
        // lifecycle bridge (which owns the S4 disk-before-memory expiry ordering, through
        // the same share store) and the destruction-ack forwarder ride along.
        let EvalPlane { backend, mailbox } =
            self.spawn_eval_plane(my_pk.clone(), &node_set, epoch, eval, &fs_handle, share_store.clone());

        // 4b. REJOIN FROM DISK: install every rejoined epoch's persisted generations into
        // the share ring — reliable installs, exactly the keyring driver's own install path
        // (`EvalMailbox::install_generation`; the actor holds them Pending until the
        // lifecycle verdicts promote them). The pinned VIEW rides the post-gate directory
        // install below (step 6), same as a driver-DKG'd epoch. These shares are already
        // durable — they came FROM disk — so the persist-before-serve invariant holds here
        // trivially.
        for (&e, rejoin) in &decision.rejoins {
            for rec in &rejoin.records {
                mailbox
                    .install_generation(e, rec.generation, rec.share.clone())
                    .await
                    .map_err(|_| anyhow::anyhow!("eval actor closed during the rejoin installs"))?;
            }
        }
        if !decision.rejoins.is_empty() {
            let epochs: Vec<u32> = decision.rejoins.keys().copied().collect();
            tracing::info!(
                ?epochs,
                boot_ms = self.boot_ms(),
                "REJOINED on the durable DKG shares — share ring restored from disk; \
                 skipping these epochs' gen-0 ceremonies and Finalize submissions"
            );
        }

        // 5. The keyring driver — now owning the gen-0 BOOT ROUNDS too (§6.1: one
        // serialized, height-anchored, FAIL-SAFE ceremony per in-window epoch not already in
        // the consensus directory), plus automatic epoch ROLLOVER (a fresh k_{e+1} DKG,
        // `rollover_lead_days` ahead of each week's opens_day; 0 = kill switch) and the
        // per-epoch proactive RESHARE (`R = reshare_interval_blocks` cadence; 0 = disabled),
        // strictly serialized over the ONE always-on FS engine. Every trigger is a pure
        // function of finalized height via the TimeAnchor. Rejoined epochs enter as `initial`
        // chains (their reshare chains resume instead of the RESTART GAP firing); every
        // ceremony persists its pinned transcripts and completed share for itself, through
        // the store `CeremonyRound` hands it, BEFORE the driver serves anything.
        self.spawn_keyring_driver(
            my_key,
            &node_set,
            &endpoint_of,
            &fs_handle,
            mailbox.clone(),
            dkg,
            decision.initial_chains(),
            share_store,
        )
        .await?;

        // 6. The wait-for-boot gate: everything below (directory publication, gRPC serving)
        // begins only once every in-window epoch's gen-0 Finalize is applied — the same
        // external contract the old blocking boot loop provided, minus its exit path.
        self.wait_for_boot(&fs_handle, &boot_epochs).await;
        tracing::info!(
            n, epochs = ?boot_epochs, boot_ms = self.boot_ms(),
            "cold boot complete — every in-window epoch's PK_e finalized in the FS log (fresh gen-0 round or recovered directory)"
        );
        // Install EVERY in-window epoch's public view (D3). The driver installs views for
        // the epochs it freshly DKG'd (re-installing the same generation here is idempotent
        // — the actor's per-epoch view map keys by generation); a REJOINED epoch's pinned
        // view comes from this read (the directory's latest generation = the boot decision's
        // `install_view`, the newest one this host restored a share for); and a
        // recovered-but-shareless epoch — possible only when the boot decision could not
        // halt for it (it never fires past the decision on a full node, but the driver's
        // RESTART GAP arm still guards it) — gets its view ONLY from this read, so this host
        // still GATHERS/relays compute for it via whichever committee members hold live
        // shares.
        let dir = fs_handle.directory().await.context("FS actor closed after boot")?;
        for &e in &boot_epochs {
            let info = dir
                .get(e, canonical_window(e).0)
                .with_context(|| format!("epoch {e} passed the boot gate but has no directory record"))?;
            mailbox.install_view(e, info.generation, info.sharing);
        }

        // 7. Serve the GetEpoch directory for light nodes (rollover- + reshare-aware).
        self.spawn_directory_server(fs_handle.clone(), boot_epochs, directory);

        // 8. The gRPC front door: v1 compute-only + v2 dedup/seal, one shared backend.
        let schemes = self.cfg.fingerprint.scheme_policy()?;
        tracing::info!(listen = %self.cfg.grpc.listen, dedup = self.cfg.dedup.enabled, financial_institution_id_schemes = %schemes, boot_ms = self.boot_ms(), "node-full ready — serving FingerprintService v1+v2");
        let compute = ComputeService::new(OprfBackendAdapter::new(backend))
            .with_scheme_policy(schemes.clone())
            .with_calendar(self.calendar());
        let fingerprint = FingerprintService::from_arc(
            compute.oprf(),
            FsBackendAdapter::new(fs_handle.clone(), self.cfg.dedup.enabled),
        )
        .with_scheme_policy(schemes)
        .with_calendar(self.calendar());
        let result = fp_grpc::serve(self.cfg.grpc.listen, compute, fingerprint).await;
        drop(net_handles); // keep the p2p peer alive until the server returns
        drop(fs_engine_handles); // and the always-on FS engine
        result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
    }

    /// Phase 2: bring up this host's ONE p2p peer and register every channel it owns
    /// ([`NodeChannels::register_all`]), then start the network.
    fn start_node_peer(
        &self,
        key: PrivateKey,
        listen: SocketAddr,
        p2p: P2pPolicy,
        mesh: Map<PublicKey, Address>,
        quotas: &ChannelQuotas,
    ) -> NodePeer {
        let node_cfg = p2p.lookup_config(key, P2P_NAMESPACE, listen, MAX_MSG);
        let (mut node_net, mut node_oracle) = Network::new(self.ctx.child("node_net"), node_cfg);
        let _ = node_oracle.track(0, mesh);
        let channels = NodeChannels::register_all(&mut node_net, quotas);
        let handle = node_net.start();
        NodePeer { oracle: node_oracle, channels, handle }
    }

    /// Phase 3: start the always-on UNIFIED FS engine BEFORE any ceremony (§6.1) — one
    /// plane on channels 3-7 / FS_NAMESPACE. Never aborted.
    ///
    /// `MgmtRestore::Restore`: the management snapshot IS read back, so a restarted node's
    /// directory reflects every epoch a prior run finalized — the prerequisite for the
    /// driver's boot rounds to tell "never finalized" (safe to DKG) from "finalized by a
    /// prior run" (must NOT re-DKG — SplitBrain would reject it, and a fresh key would fork
    /// fingerprints if it somehow didn't), and one of the two artifacts the P2 boot decision
    /// (`Engine::boot_decision` → [`crate::boot`]) reconciles against this host's persisted
    /// share files: both present → rejoin from disk; neither → the fresh-network DKG;
    /// exactly one → an operator-facing HALT.
    async fn start_fs_engine(
        &self,
        node_key: PrivateKey,
        node_pk: PublicKey,
        node_set: &Set<PublicKey>,
        oracle: lookup::Oracle<PublicKey>,
        dedup: DedupChannels,
    ) -> anyhow::Result<FsRuntime> {
        let me = self.cfg.node.index;
        let blocks_per_epoch = NonZeroU64::new(self.cfg.dedup.blocks_per_epoch)
            .context("dedup.blocks_per_epoch must be > 0")?;
        // `N = active_generations` — the single retention window driven end-to-end through
        // ALL THREE consumers so a non-default N is consistent: the FS directory
        // (`keep_generations`, below), the node share-ring
        // (`FpNode::with_generations_retained`), and the Evaluate actor's pinned-view
        // window. Kept aligned so the reshare crossover holds.
        let active_generations = self.cfg.dedup.active_generations as usize;
        let scheme_fs = ed_scheme::Scheme::signer(FS_NAMESPACE, node_set.clone(), node_key)
            .ok_or_else(|| anyhow::anyhow!("node {me} is not in the FS participant set"))?;
        // Opened here, RECOVERED inside `FsEngine::new` — recovery needs marshal's durable
        // resume height, which only exists once marshal has been initialized (see the `(5b)`
        // step there).
        let fs_state = FsState::<Suite, _>::open_with_keep_generations(
            self.ctx.child("fs_state"),
            DedupStoreConfig::new(format!("fs-st-{me}")),
            active_generations,
        )
        .await
        .map_err(|e| anyhow::anyhow!("open FS dedup store: {e:?}"))?;
        let fs_engine = FsEngine::new(
            self.ctx.child("fs"),
            scheme_fs,
            fs_state,
            oracle.clone(), // Provider — marshal peer discovery / broadcast recipients
            oracle,         // Blocker — resolver
            // Default tuning = the production values; `MgmtRestore::Restore` — see the doc
            // comment above: the boot rounds depend on this.
            FsEngineConfig::new(node_pk, self.calendar(), MgmtRestore::Restore, blocks_per_epoch, format!("fs-{me}")),
            dedup.backfill, // marshal backfill resolver channel (consumed at assembly)
        )
        .await
        // A recovery halt lands here: the store refuses to discard data consensus already
        // acked. Failing the boot is the point — the alternative is silent, permanent dedup
        // loss.
        .map_err(|e| anyhow::anyhow!("recover FS dedup store: {e:?}"))?;
        // Canonical alto start ordering (buffer → marshal → application → consensus) is
        // inside `start`; the four runtime channels are the Simplex vote/cert/resolver +
        // block broadcast.
        let (handle, engine_handles) =
            fs_engine.start(dedup.vote, dedup.cert, dedup.resolver, dedup.broadcast);
        Ok(FsRuntime { handle, engine_handles })
    }

    /// Phase 4: start this host's ONE Evaluate actor over its ONE `Evaluate` channel — with
    /// an EMPTY share ring and a placeholder seed view ([`SEED_PLACEHOLDER_EPOCH`]): at a
    /// §6.1 cold boot no key material exists yet, and every real epoch reaches the actor
    /// exclusively via the keyring driver (share ring reliably first, pinned view after the
    /// crossover grace) and the engine's post-boot view install (recovered epochs). Builds
    /// the gRPC OPRF backend on top and spawns the two named bridge actors that feed the
    /// plane: the [`DestructionAckForwarder`] and the [`LifecycleBridge`].
    ///
    /// `members` is deterministic: each node's share index is the sorted position of its
    /// pubkey in the participant set, so this is identical on every process with no
    /// cross-node exchange. The actor retains it, so every later `install_view` need only
    /// carry the new `Sharing`.
    fn spawn_eval_plane(
        &self,
        me: PublicKey,
        node_set: &Set<PublicKey>,
        watch_epoch: u32,
        eval: P2pChannel,
        fs_handle: &FsMailbox<Suite>,
        share_store: ShareFileStore,
    ) -> EvalPlane {
        let n = node_set.len();
        let active_generations = self.cfg.dedup.active_generations as usize;
        // Empty ring — the driver's boot rounds birth every share this host will hold.
        let node = FpNode::<Suite>::with_generations_retained(active_generations);
        // The placeholder seed sharing: a locally-dealt committee of the same size, so
        // `required::<N3f1>()` (the gather threshold `t`) equals what every real epoch's
        // sharing yields. Its epoch is out-of-window forever — never Live, never gathered —
        // and the RNG is the runtime's CSPRNG (nothing about it is consensus- or
        // wire-visible).
        let mut rng = self.ctx.child("seed_rng");
        let placeholder_sharing: Sharing<Var> =
            LocalCommittee::<Suite>::generate(&mut rng, b"fp-engine-placeholder-seed", n)
                .expect("local placeholder dealing (n >= 4 is validated at config load)")
                .dealt_key()
                .sharing;
        let need = placeholder_sharing.required::<N3f1>() as usize;
        let members: Vec<(PublicKey, u32)> =
            node_set.iter().cloned().enumerate().map(|(i, pk)| (pk, i as u32)).collect();
        let (ev_tx, ev_rx) = eval;
        // The actor owns the receiver, the share ring, the epoch/generation views and the
        // round table — no lock, no `Arc<Mutex>`. It runs on a cooperative worker and
        // offloads every CPU-bound step (`"Q"` decode+eval, shard verifies, the combined-σ
        // verify) to the blocking pool, so it stays free to route the `"S"` frames its own
        // in-flight rounds are waiting on. The returned `erased_rx` is the erased-share feed
        // (constructed inside the actor): each `(epoch, node_id)` a verdict erases; the
        // [`DestructionAckForwarder`] turns each into a consensus `DestructionAck`.
        let (mailbox, combine, erased_rx) = EvalActor::start(
            self.ctx.child("eval"),
            EvalConfig {
                sender: ev_tx,
                receiver: ev_rx,
                me,
                node,
                epoch: SEED_PLACEHOLDER_EPOCH,
                sharing: placeholder_sharing,
                members,
                need,
                timeout: Duration::from_millis(self.cfg.committee.combine_timeout_ms),
                // the SAME N as the FS directory + node ring (all three aligned)
                active_generations,
            },
        );
        // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
        // returns, so one backend serves every epoch this host's actor holds a view for.
        let backend = DirectGateway::new(combine);

        // The DestructionAck submitter (S4 §5.4): each erased share is confirmed THROUGH
        // consensus, so once ≥ quorum distinct nodes ack, the epoch's key is provably
        // destroyed.
        let forwarder = DestructionAckForwarder { fs_handle: fs_handle.clone(), erased: erased_rx };
        self.ctx.child("destruction_ack").spawn(move |_| forwarder.run());

        // The keyring lifecycle bridge: consensus status verdicts → the actor's keyring,
        // with the S4 expiry routed disk-first through `boot::Expiry` over this same store.
        let bridge = LifecycleBridge {
            fs_handle: fs_handle.clone(),
            calendar: self.calendar(),
            mailbox: mailbox.clone(),
            store: share_store,
            watch_epoch,
            boot_start: self.boot_start,
        };
        self.ctx.child("lifecycle").spawn(move |c| bridge.run(c));

        EvalPlane { backend, mailbox }
    }

    /// Phase 5: spawn the keyring driver with its boot half armed ([`BootParams`]). The
    /// driver owns THE one DKG channel (id 0) for the process lifetime — boot, rollover and
    /// reshare rounds all ride it with per-round `key_round` frame tagging (the Phase 6
    /// 0+10 merge) — and reaches its two planes through the §3.5 seam adapters:
    /// [`EvalSink`] (share-ring installs + pinned-view publishes over the [`EvalMailbox`])
    /// and [`CeremonyRound`] (each round's real `fp_p2p::Ceremony`, spawned `.shared(true)`).
    /// `initial` carries the boot decision's REJOINED chains (empty on a fresh network —
    /// the driver then births every chain from its own boot rounds; the driver re-reads
    /// each restored chain's generation from the recovered directory). `finalize_members`
    /// is constructed DIRECTLY from the resolved mesh (share index = the sorted position of
    /// a node's pubkey in `node_set`, paired with its published endpoint text + ed25519 p2p
    /// key), byte-identical on every process so the N `Finalize` submissions
    /// command-id-dedup to one. `share_store` is the ceremony's required durability seam
    /// (P2, handed in through [`CeremonyRound`]): each round persists its pinned dealer-log
    /// transcripts and its completed share for itself, so a share is durable before the
    /// driver can submit its `Finalize` or install it, and a pinned round's retry is
    /// completable from disk. The same store also backs the [`StrayTranscriptServer`], the
    /// channel reader's standing stray-fetch responder: a straggler retrying a pinned round
    /// after every peer completed it fetches those durable transcripts even though no
    /// ceremony (and no serve-grace window) is alive anywhere.
    #[allow(clippy::too_many_arguments)] // long-lived resources + THE dkg channel; the scalars are packed in KeyringParams
    async fn spawn_keyring_driver(
        &self,
        my_key: PrivateKey,
        node_set: &Set<PublicKey>,
        endpoint_of: &HashMap<PublicKey, String>,
        fs_handle: &FsMailbox<Suite>,
        mailbox: EvalMailbox,
        dkg: P2pChannel,
        initial: BTreeMap<u32, RoundOutput>,
        share_store: ShareFileStore,
    ) -> anyhow::Result<()> {
        let finalize_members: Vec<(u32, String, PublicKey)> = node_set
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, pk)| {
                let endpoint =
                    endpoint_of.get(&pk).cloned().expect("every committee pubkey has an endpoint");
                (i as u32, endpoint, pk)
            })
            .collect();
        // The rollover-cursor floor: `max(every epoch a PRIOR run ever finalized) + 1`, from
        // the recovered directory (`MgmtRestore::Restore` above — empty on a fresh
        // deployment). The driver additionally floors the cursor past the boot set itself,
        // so an in-window epoch still awaiting its gen-0 ceremony can never double as a
        // rollover target.
        let recovered = fs_handle.directory().await.context("FS actor closed before boot")?;
        let next_epoch_floor =
            recovered.latest_generations().keys().max().map_or(0, |&e| e + 1);
        let params = KeyringParams {
            my_key,
            node_set: node_set.clone(),
            namespace: P2P_NAMESPACE.to_vec(),
            phase_timeout: Duration::from_secs(self.cfg.committee.dkg_phase_timeout_secs),
            agreement_timeout: Duration::from_secs(self.cfg.committee.reshare_agreement_timeout_secs),
            crossover_grace: CROSSOVER_GRACE,
            reshare_interval_blocks: self.cfg.dedup.reshare_interval_blocks,
            rollover_lead_days: self.cfg.dedup.rollover_lead_days,
            calendar: self.calendar(),
            finalize_members,
            next_epoch_floor,
        };
        let handle = fs_handle.clone();
        let (dkg_tx, dkg_rx) = dkg;
        let boot = Some(BootParams {
            agreement_timeout: Duration::from_secs(self.cfg.committee.boot_agreement_timeout_secs),
        });
        // The ceremony executor's own spawn context (each round is spawned `.shared(true)`
        // off it — BLS work stays off the cooperative pool), plus the durable share store
        // each ceremony persists through for itself (0600, atomic; zeroizing for the share
        // record, not for the broadcast-material transcripts) BEFORE the driver gets the
        // round back, pruned to the same `N = active_generations` every other retention
        // window uses.
        let dkg_exec = CeremonyRound {
            ctx: self.ctx.child("keyring_exec"),
            store: share_store.clone(),
            keep: self.cfg.dedup.active_generations as usize,
        };
        // The standing stray-fetch responder over the SAME store: a lone straggler
        // retrying a pinned round after this node completed it fetches the durable
        // transcripts through the channel's persistent reader — no live ceremony needed.
        let stray = StrayTranscriptServer { store: share_store };
        self.ctx.child("keyring").spawn(move |c| {
            KeyringDriver {
                ctx: c,
                fs_handle: handle,
                keyring_sender: dkg_tx,
                keyring_receiver: dkg_rx,
                sink: EvalSink(mailbox),
                dkg: dkg_exec,
                params,
                // The rejoined epochs' restored chains (empty on a fresh network — the
                // driver births every other chain from its boot rounds).
                initial,
                boot,
                stray,
            }
            .run()
        });
        Ok(())
    }

    /// Phase 6: the wait-for-boot gate. Poll until EVERY in-window epoch's gen-0 `Finalize`
    /// is visible in the consensus directory — fresh from a driver boot round, finalized by
    /// a peer, or recovered from a prior run. NO timeout: a boot round that keeps catching a
    /// half-connected committee fails fail-safe inside the driver and retries at a later
    /// height, so the right behavior here is to keep waiting (WARN periodically) — the node
    /// never exits for a slow mesh.
    async fn wait_for_boot(&self, fs_handle: &FsMailbox<Suite>, boot_epochs: &[u32]) {
        let mut last_warn = Instant::now();
        'wait: loop {
            for &e in boot_epochs {
                if fs_handle.epoch_status(e, canonical_window(e).0).await.is_none() {
                    if last_warn.elapsed() >= BOOT_GATE_WARN_EVERY {
                        last_warn = Instant::now();
                        tracing::warn!(
                            epoch = e,
                            boot_ms = self.boot_ms(),
                            "still waiting for the gen-0 Finalize — the boot rounds retry at \
                             later finalized heights (fail-safe); peers may still be connecting"
                        );
                    }
                    self.ctx.sleep(BOOT_GATE_POLL).await;
                    continue 'wait;
                }
            }
            return;
        }
    }

    /// Phase 7: serve the GetEpoch directory (spec-0004 §6) so a storage-less light node can
    /// fetch any served epoch's (PK_e, committee incl. ed25519 keys, window, sharing) and
    /// gather to the committee — via the named [`DirectoryServerBridge`]. Never aborted.
    fn spawn_directory_server(
        &self,
        fs_handle: FsMailbox<Suite>,
        boot_epochs: Vec<u32>,
        directory: P2pChannel,
    ) {
        let (dir_tx, dir_rx) = directory;
        let bridge = DirectoryServerBridge {
            fs_handle,
            boot_epochs,
            boot_start: self.boot_start,
            sender: dir_tx,
            receiver: dir_rx,
        };
        self.ctx.child("directory").spawn(move |c| bridge.run(c));
    }

    // ----- the light-node assembly -----

    async fn light(self) -> anyhow::Result<()> {
        let me = self.cfg.node.index; // seed mode: this process's light-slot index; mesh mode: a log label
        // The bootstrap epoch is always 0 (genesis-relative time): the directory never
        // prunes epochs, so epoch 0's record is fetchable for the network's whole life,
        // and the directory-sync actor walks forward from it to the current epochs.
        let epoch = 0u32;
        let quotas = ChannelQuotas::new();

        // 1. The SAME identities + mesh as node-full — the ONE shared resolver
        // (`fp_bin::mesh::resolve`), so the two binaries can never diverge on it. In seed
        // mode this host is the light slot `me`; in mesh mode it is whichever
        // `mesh.light_peers` entry matches `mesh.private_key_file`.
        let Resolved { my_key, my_pk, listen, mesh, node_set, directory_server, p2p, .. } =
            resolve(&self.cfg, Role::Light)?;
        let n = node_set.len();

        // 2. This light node's p2p peer: Evaluate (fan-out to nodes) + directory (fetch),
        // plus the five FS-plane DRAIN sinks — see `drain_fs_plane` for why an unregistered
        // channel would tear the whole connection down.
        let node_cfg = p2p.lookup_config(my_key, P2P_NAMESPACE, listen, MAX_MSG);
        let (mut net, mut oracle) = Network::new(self.ctx.child("light_net"), node_cfg);
        let _ = oracle.track(0, mesh);
        let LightChannels { eval: (ev_tx, ev_rx), directory: (dir_tx, dir_rx) } =
            LightChannels::register(&mut net, &quotas);
        drain_fs_plane(&self.ctx, &mut net, &quotas);
        let net_handles: Vec<Handle<()>> = vec![net.start()];
        // `pk` is what identifies this process in mesh mode: `light` is only a log label
        // there, so the public key is the field an operator matches against a
        // `mesh.light_peers` entry.
        tracing::info!(light = me, pk = %my_pk, n, addr = %listen, "node-light peer up");

        // 3. Fetch the epoch directory from a full node. No warmup sleep: the retry loop
        // (`light_sync::fetch_until`) absorbs mesh formation — an `Err` is a transport
        // that is not ready yet, an `Ok(None)` a committee that has not finalized yet.
        let client = DirectoryClient::start(
            self.ctx.child("dir_client"),
            directory_server,
            Duration::from_secs(self.cfg.committee.directory_fetch_timeout_secs),
            dir_tx,
            dir_rx,
        );
        let fetched = light_sync::fetch_until(
            &self.ctx,
            &client,
            epoch,
            self.cfg.committee.directory_fetch_attempts,
        )
        .await
        .context("directory never served the epoch (is the committee up?)")?;
        let need = fetched.sharing.required::<N3f1>() as usize;
        tracing::info!(
            epoch,
            members = fetched.members.len(),
            t = need,
            "fetched epoch directory — starting the Evaluate actor over the remote committee"
        );

        // 4. Start this host's ONE Evaluate actor over the fetched committee: each member's
        // ed25519 p2p key addresses/authenticates it over the mesh (share index = node_id),
        // and the fetched public `Sharing` drives the Lagrange combine + per-shard verify.
        // `FpNode::new()` is the empty ring — this host holds no share, so it answers no
        // `"Q"` and contributes no in-process shard; only the gather half is exercised. The
        // config epoch seeds the actor's view; every other fetched epoch rides
        // `install_view` in the boot probe below.
        let members: Vec<(PublicKey, u32)> =
            fetched.members.iter().map(|m| (m.p2p_key.clone(), m.node_id)).collect();
        // The erased-share feed is unused (this host holds no shares to erase) — the
        // returned receiver is dropped DELIBERATELY: the eval actor sends with
        // `let _ = unbounded_send(..)`, so a send into the closed channel is ignored.
        // Unbounded (were it live): at most 1 event per (epoch, node) per process lifetime.
        let (mailbox, combine, _erased_rx) = EvalActor::start(
            self.ctx.child("eval"),
            EvalConfig {
                sender: ev_tx,
                receiver: ev_rx,
                me: my_pk,
                node: FpNode::<Suite>::new(),
                epoch,
                sharing: fetched.sharing.clone(),
                members,
                need,
                timeout: Duration::from_millis(self.cfg.committee.combine_timeout_ms),
                active_generations: self.cfg.dedup.active_generations as usize,
            },
        );
        // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
        // returns (`combine` re-derives it from the installed sharing).
        let backend = DirectGateway::new(combine);

        // 4b. Best-effort boot probe of the window shape's earlier epochs (epoch-3..epoch —
        // empty for the genesis-relative bootstrap epoch 0): install whatever the committee
        // already serves for them (`light_sync::boot_probe` — the bootstrap epoch was
        // required and fetched above; the rest are opportunistic, since a light node has no
        // consensus height and cannot derive the served set itself the way `node-full`
        // does; the directory-sync actor walks forward from here).
        let held = light_sync::boot_probe(&client, &mailbox, epoch, fetched.generation).await;
        tracing::info!(epochs = ?held.keys().collect::<Vec<_>>(), "light node serving the fetched in-window epochs");

        // 4c. The directory-sync actor: every `committee.directory_refresh_secs`, re-probe
        // held-epochs ∪ {max_held + 1} — a reshare bumps a generation, a rollover appears as
        // exactly the next epoch (epochs are dense) — and retire `e` once `e + 4` is held
        // (clock-free: `expires_day(e) = 7e+27 < 7(e+4) = opens_day(e+4)`). Decision rules +
        // the actor body live in `fp_bin::light_sync`, so the deterministic-runtime test
        // drives the SAME code this engine runs.
        {
            let sync_client = client.clone();
            let sync_mailbox = mailbox.clone();
            let period = Duration::from_secs(self.cfg.committee.directory_refresh_secs.max(1));
            self.ctx.child("dir_sync").spawn(move |c| {
                light_sync::run_directory_sync(c, sync_client, sync_mailbox, held, period)
            });
        }

        // 5. Serve the gRPC front door (v1 compute-only).
        let schemes = self.cfg.fingerprint.scheme_policy()?;
        tracing::info!(listen = %self.cfg.grpc.listen, financial_institution_id_schemes = %schemes, "node-light ready — serving FingerprintService v1 (compute-only)");
        let service = ComputeService::new(OprfBackendAdapter::new(backend))
            .with_scheme_policy(schemes)
            .with_calendar(self.calendar());
        let result = fp_grpc::serve_compute(self.cfg.grpc.listen, service).await;
        drop(net_handles); // keep the p2p peer alive until the server returns
        result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
    }
}

// ----- the named bridge actors (formerly anonymous closures in node-full) -----

/// The DestructionAck submitter (S4 §5.4): forwards each `(epoch, node_id)` the Evaluate
/// actor's verdict handling erases into a consensus [`FsCommand::DestructionAck`], so once
/// ≥ quorum distinct nodes ack, the epoch's key is provably destroyed. A trivial pipe by
/// design — its state is the two handles it owns.
pub struct DestructionAckForwarder {
    /// The FS plane the acks are submitted through.
    fs_handle: FsMailbox<Suite>,
    /// The erased-share feed (constructed inside `EvalActor::start`).
    erased: mpsc::UnboundedReceiver<(u32, u32)>,
}

impl DestructionAckForwarder {
    /// Drain the erased-share feed until the Evaluate actor closes it.
    async fn run(mut self) {
        while let Some((epoch, node_id)) = self.erased.next().await {
            tracing::info!(epoch, node_id, "share erased — submitting DestructionAck");
            self.fs_handle.submit(FsCommand::DestructionAck { epoch, node_id });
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
pub struct LifecycleBridge {
    /// The FS plane: applied-block pings + per-day status verdicts.
    fs_handle: FsMailbox<Suite>,
    /// Block-timestamp → genesis-relative-day mapping (the only clock read).
    calendar: Calendar,
    /// The Evaluate actor's lifecycle surface (the production `StatusSink`).
    mailbox: EvalMailbox,
    /// The durable share store (the production `ShareDisk`) — the SAME store the round
    /// executor persists through, so the erase glob walks exactly the files persist wrote.
    store: ShareFileStore,
    /// The config epoch whose first Live verdict is logged as the boot-timeline
    /// "time-to-Live" mark.
    watch_epoch: u32,
    /// The engine's boot stopwatch (for that log line).
    boot_start: Instant,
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
    async fn run(self, ctx: Ctx) {
        let Self { fs_handle, calendar, mailbox, store, watch_epoch, boot_start } = self;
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
        loop {
            commonware_macros::select! {
                ping = pings.recv() => {
                    let Some((h, now_secs)) = ping else {
                        tracing::warn!("lifecycle bridge: applied-height ping stream ended");
                        return;
                    };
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
                    // with the next ping's verdicts — nothing to do with the returned held set here.
                    let _held = expiry.expiry_action(verdicts, &store, &mailbox);
                },
                _ = ctx.sleep(S4_BACKSTOP_POLL) => {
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
                                let _held = expiry.expiry_action(verdicts, &store, &mailbox);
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

/// The directory-server bridge: waits until every boot epoch's `Finalize` is visible,
/// snapshots the directory as the initial served record, starts the refreshing
/// [`DirectoryServer`], and then feeds it a fresh snapshot whenever any
/// `(epoch, latest generation)` changes — a reshare bumping a generation OR a rollover
/// finalizing a brand-new epoch — so a light node fetching later always sees the current
/// picture. Actor + channels (the refresh mpsc), not a shared lock.
pub struct DirectoryServerBridge {
    /// The FS plane: directory reads + height pings.
    fs_handle: FsMailbox<Suite>,
    /// The expected in-window boot set — computed by the engine from
    /// [`schedule::boot_epochs`] (the same schedule the keyring driver's boot half runs on).
    boot_epochs: Vec<u32>,
    /// The engine's boot stopwatch (for the time-to-directory log line).
    boot_start: Instant,
    /// The `DIRECTORY_CHANNEL` sender half.
    sender: lookup::Sender<PublicKey, Ctx>,
    /// The `DIRECTORY_CHANNEL` receiver half.
    receiver: lookup::Receiver<PublicKey>,
}

impl DirectoryServerBridge {
    /// Run until the FS plane closes (the served snapshot keeps answering even then).
    async fn run(self, ctx: Ctx) {
        let Self { fs_handle, boot_epochs, boot_start, sender, receiver } = self;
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
                if fs_handle.epoch_status(e, canonical_window(e).0).await.is_none() {
                    ctx.sleep(Duration::from_millis(200)).await;
                    continue 'wait;
                }
            }
            break;
        }
        tracing::info!(epochs = ?boot_epochs, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch directory finalized in the FS log (time-to-directory)");
        let Some(initial) = fs_handle.directory().await else { return };
        // The change-detection snapshot: EVERY epoch's latest generation (not just one
        // epoch's) — a rollover adds a key, a reshare bumps a value; either must refresh.
        let mut last = initial.latest_generations();
        let (mut refresh_tx, refresh_rx) = directory_refresh_channel();
        tracing::info!("serving GetEpoch directory for light nodes (rollover- + reshare-aware)");
        // The refreshing GetEpoch server owns the p2p channels + the refresh inbox
        // (`DirectoryServer::start` owns its own spawn).
        DirectoryServer::start(ctx.child("dir_serve"), sender, receiver, initial, refresh_rx);
        // Refresh feed: on each applied-height ping, if any (epoch, latest generation)
        // changed, re-snapshot and hand the fresh directory to the serving actor.
        let Some(mut pings) = fs_handle.subscribe().await else { return };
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
