//! # lifecycle — the boot typestate chain (docs/engine-state-machine.md §2.1–§2.2)
//!
//! The sequential boot spine, as TYPES: each phase is a struct owning exactly what the
//! later phases still need — the "accumulating locals" of the old 150-line `full()` become
//! fields — and each transition is ONE method that consumes its predecessor and returns the
//! next state or a [`BootError`]. An out-of-order boot is unrepresentable, and every phase
//! is unit-testable from a constructed predecessor.
//!
//! Full chain: [`Configured`] → [`Resolved`] → [`PeerUp`] → [`FsRecovered`] →
//! [`BootDecided`] → [`EvalPlaneUp`] → [`KeyringDriving`] → [`BootComplete`] → [`Serving`].
//! Light chain (same shape, shorter): [`Configured`] → [`LightResolved`] → [`LightPeerUp`]
//! → [`DirectoryFetched`] → [`LightEvalPlaneUp`] → [`LightServing`].
//!
//! Every exit is a [`BootError`] variant — an operator story, not an anonymous `?` — and
//! every exit path after handles exist (plus the happy-path server return) funnels through
//! the ONE `ordered_teardown` site: the FS engine's tasks first, the p2p network LAST, so
//! in-flight consensus messages drain instead of dying with their transport. The states'
//! `phase_name()` gives the boot timeline a uniform vocabulary (§4.2).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_p2p::authenticated::lookup::{self, Network};
use commonware_p2p::{Address, AddressableManager};
use commonware_runtime::telemetry::metrics::{Gauge, MetricsExt as _};
use commonware_runtime::{Clock, Handle, Spawner, Supervisor};
use commonware_utils::ordered::{Map, Set};
use futures::channel::mpsc;

use fp_canonical::{Calendar, SchemePolicy};
use fp_consensus::keyring::schedule;
use fp_consensus::keyring::{BootParams, KeyringDriver, KeyringParams};
use fp_consensus::{FsEngine, FsEngineConfig, FsMailbox};
use fp_core::ed25519::{PrivateKey, PublicKey};
use fp_core::{FpSuite, Sharing};
use fp_grpc::{AttesterRegistry, ComputeService, FingerprintService};
use fp_node::FpNode;
use fp_p2p::{DirectGateway, DirectoryClient, EvalActor, EvalConfig, EvalMailbox, FetchedEpoch};
use fp_state::dedup::DedupConfig as DedupStoreConfig;
use fp_state::fs::{FsState, MgmtRestore};
use fp_state::management::dkg::LocalCommittee;
use fp_state::management::{canonical_window, EpochDirectory};
use fp_types::{Suite, FS_NAMESPACE, MAX_MSG, P2P_NAMESPACE};

use crate::boot::{Artifacts, BootDecision};
use crate::config::{AttesterSource, Config};

/// This host's p2p peer-set cap, as the transport wants it. `Config::load` has already
/// rejected zero and any value below the declared peer count, so the conversion cannot fail
/// on a loaded config.
fn max_peers_per_set(cfg: &Config) -> std::num::NonZeroUsize {
    std::num::NonZeroUsize::new(cfg.node.max_peers_per_set)
        .expect("node.max_peers_per_set is validated non-zero at config load")
}
use crate::fs_adapter::{FsBackendAdapter, SealReader};
use crate::keyring_adapter::{CeremonyRound, EntrySigner, EvalSink, StrayTranscriptServer};
use crate::light_sync;
use crate::mesh::{resolve, P2pPolicy, Role};
use crate::oprf_adapter::OprfBackendAdapter;
use crate::sharefile::{self, ShareFileStore};

use super::channels::{
    drain_fs_plane, ChannelQuotas, Ctx, DedupChannels, LightChannels, NodeChannels, P2pChannel,
};
use super::wiring::{DestructionAckForwarder, DirectoryServerBridge, LifecycleBridge};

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

/// The one bounded pause on the `Serving → Halted(PlaneClosed)` exit (§2.3), between the
/// all-names `NOT_SERVING` health flip and the ordered teardown: in-flight `grpc.health.v1`
/// Watch streams live on the server's connection tasks, and the flip only reaches a
/// supervisor if those tasks get a beat to serialize it before the process exits. Bounded
/// and short on purpose — the halt must stay prompt, and a supervisor that misses the flip
/// still sees the nonzero exit.
const HEALTH_FLUSH_GRACE: Duration = Duration::from_millis(200);

// ----- the typed exits (§2.2) -----

/// The typed boot failure — every variant an operator story (§2.2).
///
/// Each variant wraps the underlying `anyhow::Error` TRANSPARENTLY (Display and `source`
/// forward straight through), so nothing of the operator-facing message text is lost: when
/// a binary's `anyhow::Result` absorbs a `BootError`, the exit report — top message and
/// `Caused by:` chain — is byte-identical to the untyped `?` chain this enum replaced.
#[derive(Debug, thiserror::Error)]
pub enum BootError {
    /// A config value rejected past `Config::load` (dedup scalars, scheme policy) — the
    /// operator fixes the config file.
    #[error(transparent)]
    ConfigRejected(anyhow::Error),
    /// This host is not in the peer list / FS participant set, or the mesh is
    /// half-configured — the operator fixes the topology.
    #[error(transparent)]
    TopologyRejected(anyhow::Error),
    /// The share directory or the FS store cannot be opened, read, or written (e.g. a
    /// mis-owned bind mount) — the operator fixes the storage.
    #[error(transparent)]
    StorageUnwritable(anyhow::Error),
    /// FS storage recovery refused to boot past acked-data-without-checkpoint — failing the
    /// boot is the point; the alternative is silent, permanent dedup loss.
    #[error(transparent)]
    RecoveryHalt(anyhow::Error),
    /// The P2 boot decision's Halt arms (P∧¬D, ¬P∧D, P∩D=∅, cross-checks) — an
    /// operator-facing refusal to guess; the message carries the artifact paths and
    /// remedies.
    #[error(transparent)]
    BootHalt(anyhow::Error),
    /// A plane actor (the FS engine or the eval actor) closed mid-boot — a cascade of some
    /// first cause already in the log, never a first cause itself.
    #[error(transparent)]
    PlaneClosed(anyhow::Error),
    /// A boot epoch passed the wait-for-boot gate without a directory record — a broken
    /// internal invariant, not an operator error.
    #[error(transparent)]
    InvariantViolated(anyhow::Error),
    /// Light node: the initial directory-fetch budget was exhausted — is the committee up?
    #[error(transparent)]
    DirectoryUnavailable(anyhow::Error),
    /// `l2 { }` is configured and the L2 node produced no attester snapshot within
    /// `l2.boot_wait_secs` — refusing to start beats coming up healthy and answering
    /// `PERMISSION_DENIED` to every seal.
    #[error(transparent)]
    RegistryUnavailable(anyhow::Error),
}

/// THE ordered teardown — the one place drop order is decided (§2.2): the FS engine's
/// tasks first, the p2p network LAST, so in-flight consensus messages drain instead of
/// dying with their transport. Every failing transition funnels what its state owns here
/// before returning its [`BootError`], and the happy-path server return ends here too —
/// the teardown is reachable from every exit, not just the happy path.
fn ordered_teardown(fs_engine_handles: Vec<Handle<()>>, net_handles: Vec<Handle<()>>) {
    drop(fs_engine_handles);
    drop(net_handles);
}

// ----- the engine core every phase carries -----

/// The core threaded through every phase: the runtime context, the loaded config, and the
/// boot stopwatch. Every `boot_ms` log field is measured from construction, so the node
/// log reads as a boot timeline — peer-up → gen-0 rounds → epoch finalized in the log →
/// epoch Live → serving.
struct Core {
    ctx: Ctx,
    cfg: Config,
    boot_start: Instant,
    /// `node_serving`: flipped alongside the gRPC health. Dropping it unregisters the metric.
    serving: Gauge,
}

impl Core {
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
            std::env::temp_dir().join(format!(
                "fp-shares-node{}-{}",
                self.cfg.node.index,
                std::process::id()
            ))
        })
    }
}

// ----- the chain entry points -----

/// The full-node boot chain (§2.1) — [`super::wiring::Engine::run_full`]'s body: a linear
/// `?` chain over the typestates, ending when the gRPC server returns.
pub async fn run_full(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
    Configured::new(ctx, cfg)
        .resolve()?
        .peer_up()
        .recover_fs()
        .await?
        .decide_boot()
        .await?
        .spawn_eval_plane()
        .drive_keyring()
        .await?
        .wait_for_boot()
        .await?
        .start_serving()
        .await?
        .serve()
        .await
}

/// The light-node boot chain (§2.1) — [`super::wiring::Engine::run_light`]'s body.
pub async fn run_light(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
    Configured::new(ctx, cfg)
        .resolve_light()?
        .peer_up()
        .fetch_directory()
        .await?
        .spawn_eval_plane()
        .await
        .start_serving()?
        .serve()
        .await
}

// ----- the full chain -----

/// Boot origin: a loaded config and a runtime context; nothing resolved, nothing running.
/// The boot stopwatch starts here.
pub struct Configured {
    core: Core,
}

impl Configured {
    /// Enter the chain: start the boot stopwatch over a loaded config.
    pub fn new(ctx: Ctx, cfg: Config) -> Self {
        if let Some(metrics) = &cfg.metrics {
            crate::telemetry::spawn(&ctx, metrics.listen);
        }
        let serving = ctx.child("node").gauge(
            "serving",
            "1 while this node serves gRPC, 0 while booting or halted",
        );
        Self {
            core: Core {
                ctx,
                cfg,
                boot_start: Instant::now(),
                serving,
            },
        }
    }

    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "configured"
    }

    /// Phase 1 (full): resolve this host's identity, listen address and the tracked mesh —
    /// the ONE shared resolver (`fp_bin::mesh::resolve`), so the two binaries can never
    /// diverge on it. It dispatches on the presence of `mesh { }`: seed mode re-projects
    /// the deterministic loopback derivation, mesh mode reads this host's key file and the
    /// declared peer list. Everything downstream is one code path.
    ///
    /// Phase 1b rides along: the durable DKG-share store is probed for writability NOW
    /// (`sharefile::ensure_writable`'s contract) — a mis-owned `/data` bind mount fails in
    /// seconds with a path-naming error instead of after a completed committee-wide DKG
    /// whose share cannot be kept.
    pub fn resolve(self) -> Result<Resolved, BootError> {
        let crate::mesh::Resolved {
            my_key,
            my_pk,
            listen,
            mesh,
            node_set,
            endpoint_of,
            p2p,
            ..
        } = resolve(&self.core.cfg, Role::Full).map_err(BootError::TopologyRejected)?;
        let share_dir = self.core.share_dir();
        sharefile::ensure_writable(&share_dir).map_err(BootError::StorageUnwritable)?;
        let share_store = ShareFileStore::new(share_dir.clone());
        Ok(Resolved {
            core: self.core,
            my_key,
            my_pk,
            listen,
            mesh,
            node_set,
            endpoint_of,
            p2p,
            share_dir,
            share_store,
        })
    }

    /// Phase 1 (light): the SAME identities + mesh as node-full — the ONE shared resolver
    /// (`fp_bin::mesh::resolve`), so the two binaries can never diverge on it. In seed mode
    /// this host is the light slot `node.index`; in mesh mode it is whichever
    /// `mesh.light_peers` entry matches `mesh.private_key_file`. No share store: a light
    /// node is storage-less by design.
    pub fn resolve_light(self) -> Result<LightResolved, BootError> {
        let crate::mesh::Resolved {
            my_key,
            my_pk,
            listen,
            mesh,
            node_set,
            directory_server,
            p2p,
            ..
        } = resolve(&self.core.cfg, Role::Light).map_err(BootError::TopologyRejected)?;
        Ok(LightResolved {
            core: self.core,
            my_key,
            my_pk,
            listen,
            mesh,
            node_set,
            directory_server,
            p2p,
        })
    }
}

/// Identity + mesh resolved and the share store probed writable; nothing listens yet.
pub struct Resolved {
    core: Core,
    /// This host's ed25519 private key — the ONE p2p identity it runs.
    my_key: PrivateKey,
    /// Its public half — what identifies this process in mesh mode (`node` is only its
    /// storage index there).
    my_pk: PublicKey,
    /// Where this host's p2p listener binds (consumed by peer-up).
    listen: SocketAddr,
    /// The single tracked peer map: committee ∪ light (consumed by peer-up).
    mesh: Map<PublicKey, Address>,
    /// The committee, sorted — the participant set in BOTH modes (in seed mode that is
    /// `node.size`), so nothing downstream reads a seed-mode scalar. Also the share-index
    /// basis: share index = a key's position in this set.
    node_set: Set<PublicKey>,
    /// The endpoint TEXT published per committee member in the gen-0 `Finalize`.
    endpoint_of: HashMap<PublicKey, String>,
    /// The p2p timing/IP posture this host's peer is built with (consumed by peer-up).
    p2p: P2pPolicy,
    /// The probed-writable share directory (the boot decision reads share files off it).
    share_dir: PathBuf,
    /// The durable DKG-share store over that directory.
    share_store: ShareFileStore,
}

impl Resolved {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "resolved"
    }

    /// Phase 2: bring up this host's ONE p2p peer — the whole 8-id registry (DKG 0 /
    /// Evaluate 1 / directory 2 / FS plane 3-7 — see `docs/channels.md`) — and start the
    /// network.
    pub fn peer_up(self) -> PeerUp {
        let Self {
            core,
            my_key,
            my_pk,
            listen,
            mesh,
            node_set,
            endpoint_of,
            p2p,
            share_dir,
            share_store,
        } = self;
        let quotas = ChannelQuotas::new();
        let node_cfg = p2p.lookup_config(
            my_key.clone(),
            P2P_NAMESPACE,
            listen,
            MAX_MSG,
            max_peers_per_set(&core.cfg),
        );
        let (mut node_net, mut node_oracle) = Network::new(core.ctx.child("node_net"), node_cfg);
        let _ = node_oracle.track(0, mesh);
        let channels = NodeChannels::register_all(&mut node_net, &quotas);
        let net_handles: Vec<Handle<()>> = vec![node_net.start()];
        // `pk` is what identifies this process in mesh mode: `node` is only its storage
        // index there, so the public key is the field an operator matches against a
        // `mesh.committee_peers` entry.
        tracing::info!(
            node = core.cfg.node.index,
            pk = %my_pk,
            n = node_set.len(),
            addr = %listen,
            boot_ms = core.boot_ms(),
            "node-full peer up"
        );
        let NodeChannels {
            dkg,
            eval,
            directory,
            dedup,
        } = channels;
        PeerUp {
            core,
            my_key,
            my_pk,
            node_set,
            endpoint_of,
            share_dir,
            share_store,
            oracle: node_oracle,
            dkg,
            eval,
            directory,
            dedup,
            net_handles,
        }
    }
}

/// The p2p peer is up with every channel registered; no plane consumes them yet.
pub struct PeerUp {
    core: Core,
    my_key: PrivateKey,
    my_pk: PublicKey,
    node_set: Set<PublicKey>,
    endpoint_of: HashMap<PublicKey, String>,
    share_dir: PathBuf,
    share_store: ShareFileStore,
    /// Peer-authorization oracle — reused as the FS engine's peer Provider + resolver
    /// Blocker (consumed by the FS assembly).
    oracle: lookup::Oracle<PublicKey>,
    /// THE DKG channel (0) — the keyring driver's, for the process lifetime.
    dkg: P2pChannel,
    /// The OPRF Evaluate channel (1) — the merged eval actor's ONE channel.
    eval: P2pChannel,
    /// The GetEpoch directory channel (2) — the directory-server bridge's.
    directory: P2pChannel,
    /// The FS-plane channels (3-7) — consumed by the FS engine assembly.
    dedup: DedupChannels,
    /// The running network task (kept alive until the ordered teardown; dropped LAST).
    net_handles: Vec<Handle<()>>,
}

impl PeerUp {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "peer_up"
    }

    /// Phase 3: the always-on unified FS engine — FIRST, before any ceremony (§6.1): Simplex
    /// tolerates a cold mesh natively (it finalizes nothing until quorum connects — no timer
    /// to race), and its finalized heights are what anchor the boot rounds. One plane on
    /// channels 3-7 / `FS_NAMESPACE`; never aborted.
    ///
    /// `MgmtRestore::Restore`: the management snapshot IS read back, so a restarted node's
    /// directory reflects every epoch a prior run finalized — the prerequisite for the
    /// driver's boot rounds to tell "never finalized" (safe to DKG) from "finalized by a
    /// prior run" (must NOT re-DKG — SplitBrain would reject it, and a fresh key would fork
    /// fingerprints if it somehow didn't), and one of the two artifacts the P2 boot decision
    /// ([`FsRecovered::decide_boot`] → [`crate::boot`]) reconciles against this host's
    /// persisted share files: both present → rejoin from disk; neither → the fresh-network
    /// DKG; exactly one → an operator-facing HALT.
    pub async fn recover_fs(self) -> Result<FsRecovered, BootError> {
        let Self {
            core,
            my_key,
            my_pk,
            node_set,
            endpoint_of,
            share_dir,
            share_store,
            oracle,
            dkg,
            eval,
            directory,
            dedup,
            net_handles,
        } = self;
        let me = core.cfg.node.index;
        let assembled: Result<(FsMailbox<Suite>, Vec<Handle<()>>), BootError> = async {
            let blocks_per_epoch = NonZeroU64::new(core.cfg.dedup.blocks_per_epoch)
                .context("dedup.blocks_per_epoch must be > 0")
                .map_err(BootError::ConfigRejected)?;
            // `N = active_generations` — the single retention window driven end-to-end through
            // ALL THREE consumers so a non-default N is consistent: the FS directory
            // (`keep_generations`, below), the node share-ring
            // (`FpNode::with_generations_retained`), and the Evaluate actor's pinned-view
            // window. Kept aligned so the reshare crossover holds.
            let active_generations = core.cfg.dedup.active_generations as usize;
            let scheme_fs =
                ed_scheme::Scheme::signer(FS_NAMESPACE, node_set.clone(), my_key.clone())
                    .ok_or_else(|| anyhow::anyhow!("node {me} is not in the FS participant set"))
                    .map_err(BootError::TopologyRejected)?;
            // Opened here, RECOVERED inside `FsEngine::new` — recovery needs marshal's durable
            // resume height, which only exists once marshal has been initialized (see the `(5b)`
            // step there).
            let fs_state = FsState::<Suite, _>::open_with_keep_generations(
                core.ctx.child("fs_state"),
                DedupStoreConfig::new(format!("fs-st-{me}")),
                active_generations,
                // Dates the directory's canonical epoch entries — consensus-binding, like
                // the calendar itself.
                core.calendar(),
            )
            .await
            .map_err(|e| {
                BootError::StorageUnwritable(anyhow::anyhow!("open FS dedup store: {e:?}"))
            })?;
            let fs_engine = FsEngine::new(
                core.ctx.child("fs"),
                scheme_fs,
                fs_state,
                oracle.clone(), // Provider — marshal peer discovery / broadcast recipients
                oracle,         // Blocker — resolver
                // Default tuning = the production values; `MgmtRestore::Restore` — see the doc
                // comment above: the boot rounds depend on this.
                FsEngineConfig::new(
                    my_pk.clone(),
                    core.calendar(),
                    MgmtRestore::Restore,
                    blocks_per_epoch,
                    format!("fs-{me}"),
                ),
                dedup.backfill, // marshal backfill resolver channel (consumed at assembly)
            )
            .await
            // A recovery halt lands here: the store refuses to discard data consensus already
            // acked. Failing the boot is the point — the alternative is silent, permanent dedup
            // loss.
            .map_err(|e| {
                BootError::RecoveryHalt(anyhow::anyhow!("recover FS dedup store: {e:?}"))
            })?;
            // Canonical alto start ordering (buffer → marshal → application → consensus) is
            // inside `start`; the four runtime channels are the Simplex vote/cert/resolver +
            // block broadcast.
            Ok(fs_engine.start(dedup.vote, dedup.cert, dedup.resolver, dedup.broadcast))
        }
        .await;
        match assembled {
            Ok((fs_handle, fs_engine_handles)) => Ok(FsRecovered {
                core,
                my_key,
                my_pk,
                node_set,
                endpoint_of,
                share_dir,
                share_store,
                dkg,
                eval,
                directory,
                net_handles,
                fs_handle,
                fs_engine_handles,
            }),
            Err(e) => {
                ordered_teardown(Vec::new(), net_handles);
                Err(e)
            }
        }
    }
}

/// The always-on FS engine is running, its state recovered at marshal's durable cursor.
pub struct FsRecovered {
    core: Core,
    my_key: PrivateKey,
    my_pk: PublicKey,
    node_set: Set<PublicKey>,
    endpoint_of: HashMap<PublicKey, String>,
    share_dir: PathBuf,
    share_store: ShareFileStore,
    dkg: P2pChannel,
    eval: P2pChannel,
    directory: P2pChannel,
    net_handles: Vec<Handle<()>>,
    /// Mailbox to the running engine (submit / subscribe / epoch_status / directory).
    fs_handle: FsMailbox<Suite>,
    /// The engine's spawned tasks (kept alive until the ordered teardown; never aborted).
    fs_engine_handles: Vec<Handle<()>>,
}

impl FsRecovered {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "fs_recovered"
    }

    /// Phase 3b: THE BOOT DECISION (P2 sealed-share persistence) — [`BootDecision::decide`]
    /// over the recovered directory and this host's persisted share files, per in-window
    /// epoch; pure rules in [`crate::boot`]. RunDkg epochs stay the keyring driver's boot
    /// rounds exactly as before; Rejoin epochs skip their ceremony AND their gen-0
    /// `Finalize` (installed from disk at [`EvalPlaneUp::drive_keyring`]); a mismatch HALTS
    /// the whole boot — an operator-facing refusal to guess, never a liveness path.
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
    /// artifact paths and the operator remedies) and returned as [`BootError::BootHalt`] —
    /// an operator-facing boot REFUSAL (process exit), deliberately not a retry loop.
    pub async fn decide_boot(self) -> Result<BootDecided, BootError> {
        let Self {
            core,
            my_key,
            my_pk,
            node_set,
            endpoint_of,
            share_dir,
            share_store,
            dkg,
            eval,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
        } = self;
        let boot_epochs = schedule::boot_epochs();
        let n = node_set.len();
        let decided: Result<(BootDecision, EpochDirectory<Suite>), BootError> = async {
            let recovered = fs_handle
                .directory()
                .await
                .context("FS actor closed before the boot decision")
                .map_err(BootError::PlaneClosed)?;
            let day = if recovered.latest_generations().is_empty() {
                0 // genesis: with genesis-relative time, a fresh network is at day 0
            } else {
                tracing::info!(
                    boot_ms = core.boot_ms(),
                    "restart detected (recovered directory) — waiting for the first finalized \
                     height to date the boot decision"
                );
                let mut pings = fs_handle
                    .subscribe()
                    .await
                    .context("FS actor closed before the boot decision's height subscription")
                    .map_err(BootError::PlaneClosed)?;
                let (_, now_secs) = pings
                    .recv()
                    .await
                    .context("FS plane closed before its first applied height")
                    .map_err(BootError::PlaneClosed)?;
                core.calendar().day_of(now_secs)
            };
            // Re-read after the wait: catch-up blocks applied meanwhile (e.g. a peer's rollover
            // Finalize) belong in the decision's `D`.
            let dir = fs_handle
                .directory()
                .await
                .context("FS actor closed before the boot decision")
                .map_err(BootError::PlaneClosed)?;
            // The boot set plus every rolled-over epoch still in-window: a restart after a
            // rollover must read that epoch's share back too, not only epoch 0's.
            let mut persisted = BTreeMap::new();
            for e in BootDecision::restore_epochs(&boot_epochs, &dir, day) {
                let records = sharefile::load_epoch(&share_dir, e, n)
                    .with_context(|| {
                        format!("reading this host's persisted DKG shares for epoch {e}")
                    })
                    .map_err(BootError::StorageUnwritable)?;
                if !records.is_empty() {
                    persisted.insert(e, records);
                }
            }
            let artifacts = Artifacts::new(share_dir.as_path(), core.cfg.node.index as u32);
            match BootDecision::decide(&boot_epochs, persisted, &dir, &my_pk, day, &artifacts) {
                Ok(decision) => Ok((decision, dir)),
                Err(halt) => {
                    // Log it too: the message is the operator's remedy, and the log file is
                    // where the e2e (and the operator) look first.
                    tracing::error!("{halt}");
                    Err(BootError::BootHalt(anyhow::anyhow!(halt)))
                }
            }
        }
        .await;
        match decided {
            Ok((decision, dir_at_decision)) => Ok(BootDecided {
                core,
                my_key,
                my_pk,
                node_set,
                endpoint_of,
                share_store,
                dkg,
                eval,
                directory,
                net_handles,
                fs_handle,
                fs_engine_handles,
                boot_epochs,
                decision,
                dir_at_decision,
            }),
            Err(e) => {
                ordered_teardown(fs_engine_handles, net_handles);
                Err(e)
            }
        }
    }
}

/// The P2 boot decision is made: per in-window epoch, rejoin from disk / run the gen-0
/// ceremony (a Halt never reaches this state).
pub struct BootDecided {
    core: Core,
    my_key: PrivateKey,
    my_pk: PublicKey,
    node_set: Set<PublicKey>,
    endpoint_of: HashMap<PublicKey, String>,
    share_store: ShareFileStore,
    dkg: P2pChannel,
    eval: P2pChannel,
    directory: P2pChannel,
    net_handles: Vec<Handle<()>>,
    fs_handle: FsMailbox<Suite>,
    fs_engine_handles: Vec<Handle<()>>,
    /// The expected in-window boot set ([`schedule::boot_epochs`]) — computed once, reused
    /// by the decision, the gate, the view installs, and the directory-server bridge.
    boot_epochs: Vec<u32>,
    /// The decision itself: the epochs to DKG and the epochs rejoined from disk.
    decision: BootDecision,
    /// The directory snapshot the decision was made over — carried forward so the keyring
    /// driver's rollover-cursor floor reads the SAME picture instead of re-fetching (§2.4's
    /// collapsed read). The post-gate `install_view` re-read stays separate on purpose:
    /// catch-up blocks applied during the gate belong in the served views.
    dir_at_decision: EpochDirectory<Suite>,
}

impl BootDecided {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "boot_decided"
    }

    /// Phase 4: start the ONE Evaluate plane — this host's Evaluate actor over its ONE
    /// `Evaluate` channel, with an EMPTY share ring and a placeholder seed view
    /// (`SEED_PLACEHOLDER_EPOCH`): at a §6.1 cold boot no key material exists yet, and
    /// every real epoch reaches the actor exclusively via the keyring driver (share ring
    /// reliably first, pinned view after the crossover grace) and the engine's post-boot
    /// view install (recovered epochs). Builds the gRPC OPRF backend on top and spawns the
    /// two named bridge actors that feed the plane: the [`DestructionAckForwarder`] and the
    /// [`LifecycleBridge`] (which owns the S4 disk-before-memory expiry ordering, through
    /// the same share store).
    ///
    /// `members` is deterministic: each node's share index is the sorted position of its
    /// pubkey in the participant set, so this is identical on every process with no
    /// cross-node exchange. The actor retains it, so every later `install_view` need only
    /// carry the new `Sharing`.
    pub fn spawn_eval_plane(self) -> EvalPlaneUp {
        let Self {
            core,
            my_key,
            my_pk,
            node_set,
            endpoint_of,
            share_store,
            dkg,
            eval,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            decision,
            dir_at_decision,
        } = self;
        // The bootstrap epoch is always 0: with genesis-relative time, epoch 0 opens at
        // genesis and is the one epoch the cold boot serves (pre-genesis settlements
        // saturate into it) — the lifecycle bridge's boot-timeline "time-to-Live" watch.
        let watch_epoch = 0u32;
        let n = node_set.len();
        let active_generations = core.cfg.dedup.active_generations as usize;
        // Empty ring — the driver's boot rounds birth every share this host will hold.
        let node = FpNode::<Suite>::with_generations_retained(active_generations);
        // The placeholder seed sharing: a locally-dealt committee of the same size, so
        // `required::<N3f1>()` (the gather threshold `t`) equals what every real epoch's
        // sharing yields. Its epoch is out-of-window forever — never Live, never gathered —
        // and the RNG is the runtime's CSPRNG (nothing about it is consensus- or
        // wire-visible).
        let mut rng = core.ctx.child("seed_rng");
        let placeholder =
            LocalCommittee::<Suite>::generate(&mut rng, b"fp-engine-placeholder-seed", n)
                .expect("local placeholder dealing (n >= 4 is validated at config load)")
                .dealt_key();
        let placeholder_sharing: Sharing<Var> = placeholder.sharing;
        let need = placeholder_sharing.required() as usize;
        let members: Vec<(PublicKey, u32)> = node_set
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, pk)| (pk, i as u32))
            .collect();
        let (ev_tx, ev_rx) = eval;
        // The actor owns the receiver, the share ring, the epoch/generation views and the
        // round table — no lock, no `Arc<Mutex>`. It runs on a cooperative worker and
        // offloads every CPU-bound step (`"Q"` decode+eval, shard verifies, the combined-σ
        // verify) to the blocking pool, so it stays free to route the `"S"` frames its own
        // in-flight rounds are waiting on. The returned `erased_rx` is the erased-share feed
        // (constructed inside the actor): each `(epoch, node_id)` a verdict erases; the
        // [`DestructionAckForwarder`] turns each into a consensus `DestructionAck`.
        let (mailbox, combine, erased_rx) = EvalActor::start(
            core.ctx.child("eval"),
            EvalConfig {
                sender: ev_tx,
                receiver: ev_rx,
                me: my_pk,
                node,
                epoch: SEED_PLACEHOLDER_EPOCH,
                sharing: placeholder_sharing,
                att_sharing: placeholder.att_sharing,
                members,
                need,
                timeout: Duration::from_millis(core.cfg.committee.combine_timeout_ms),
                // the SAME N as the FS directory + node ring (all three aligned)
                active_generations,
                // This host's finalized seal state: a `"H"` frame is answered only from the
                // record this node holds for the cursor, through the same read
                // `GetSealedBatch` serves. Ungated by `dedup.enabled` — that flag governs the
                // client surface, not whether this node will vouch for its own state.
                seals: Some(Arc::new(SealReader::new(fs_handle.clone()))),
            },
        );
        // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
        // returns, so one backend serves every epoch this host's actor holds a view for.
        let backend = DirectGateway::new(combine);

        // The DestructionAck submitter (S4 §5.4): each erased share is confirmed THROUGH
        // consensus, so once ≥ quorum distinct nodes ack, the epoch's key is provably
        // destroyed.
        let forwarder = DestructionAckForwarder {
            fs_handle: fs_handle.clone(),
            erased: erased_rx,
        };
        core.ctx
            .child("destruction_ack")
            .spawn(move |_| forwarder.run());

        // The share-material seed (docs/engine-state-machine.md §2.3): every epoch this host
        // either rejoined from disk — boot set AND rolled-over epochs — or owes a gen-0
        // ceremony for this run. The bridge re-derives RelayOnly from this set on every
        // verdict tick, which is what lets it name an epoch that opens AFTER boot; a
        // rolled-over epoch restored from disk must be in it, or it reads as RelayOnly.
        //
        // Only the boot decision knows this split, which is why it is computed here; the
        // bridge grows it from the ShareInstalled feed thereafter.
        let have_shares: BTreeSet<u32> = decision
            .to_dkg
            .iter()
            .copied()
            .chain(decision.rejoins.keys().copied())
            .collect();
        // The ShareInstalled feed: both bin-side `install_generation` call sites (the
        // rejoin loop and the driver's `EvalSink`) report each installed epoch, so a
        // reshare re-admission clears its RelayOnly — the §2.3 back-edge. Unbounded by
        // contract: at most one event per completed round / persisted record.
        let (installed_tx, installed_rx) = mpsc::unbounded();

        // The keyring lifecycle bridge: consensus status verdicts → the actor's keyring,
        // with the S4 expiry routed disk-first through `boot::Expiry` over this same store,
        // and the per-epoch `EpochServing` map single-owned inside.
        let bridge = LifecycleBridge {
            fs_handle: fs_handle.clone(),
            calendar: core.calendar(),
            mailbox: mailbox.clone(),
            store: share_store.clone(),
            watch_epoch,
            boot_start: core.boot_start,
            have_shares,
            share_installed: installed_rx,
        };
        core.ctx.child("lifecycle").spawn(move |c| bridge.run(c));

        EvalPlaneUp {
            core,
            my_key,
            node_set,
            endpoint_of,
            share_store,
            dkg,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            decision,
            dir_at_decision,
            backend,
            mailbox,
            installed_tx,
        }
    }
}

/// The Evaluate plane is up (actor + backend + bridges), its share ring still empty.
pub struct EvalPlaneUp {
    core: Core,
    my_key: PrivateKey,
    node_set: Set<PublicKey>,
    endpoint_of: HashMap<PublicKey, String>,
    share_store: ShareFileStore,
    dkg: P2pChannel,
    directory: P2pChannel,
    net_handles: Vec<Handle<()>>,
    fs_handle: FsMailbox<Suite>,
    fs_engine_handles: Vec<Handle<()>>,
    boot_epochs: Vec<u32>,
    decision: BootDecision,
    dir_at_decision: EpochDirectory<Suite>,
    /// The gRPC OPRF backend: front door → in-process gather → p2p `"Q"`/`"S"` to the rest
    /// of the committee, with this host's own shard produced in-process where it holds one.
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    /// The actor's single lifecycle control surface — keyring status verdicts (from the
    /// [`LifecycleBridge`]) and the keyring driver's `install_generation` / `install_view`.
    /// One identity, one mailbox.
    mailbox: EvalMailbox,
    /// The [`LifecycleBridge`]'s ShareInstalled feed (§2.3): every bin-side
    /// `install_generation` reports its epoch through this sender — the rejoin loop below
    /// directly, the keyring driver via [`EvalSink`] — so a RelayOnly epoch a reshare round
    /// re-admits flips Live in the bridge's serving map.
    installed_tx: mpsc::UnboundedSender<u32>,
}

impl EvalPlaneUp {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "eval_plane_up"
    }

    /// Phase 4b + 5: the rejoin-from-disk installs, then the keyring driver.
    ///
    /// REJOIN FROM DISK: install every rejoined epoch's persisted generations into the
    /// share ring — reliable installs, exactly the keyring driver's own install path
    /// (`EvalMailbox::install_generation`; the actor holds them Pending until the lifecycle
    /// verdicts promote them). A boot epoch's pinned VIEW rides the post-gate directory
    /// install ([`BootComplete::start_serving`]), same as a driver-DKG'd epoch; a rolled-over
    /// epoch (rejoined or shareless) is already finalized, so its view is installed here,
    /// from the decision's directory snapshot. These shares are
    /// already durable — they came FROM disk — so the persist-before-serve invariant holds
    /// here trivially.
    ///
    /// The keyring driver then owns the gen-0 BOOT ROUNDS too (§6.1: one serialized,
    /// height-anchored, FAIL-SAFE ceremony per in-window epoch not already in the consensus
    /// directory), plus automatic epoch ROLLOVER (a fresh k_{e+1} DKG, `rollover_lead_days`
    /// ahead of each week's opens_day; 0 = kill switch) and the per-epoch proactive RESHARE
    /// (`R = reshare_interval_blocks` cadence; 0 = disabled), strictly serialized over the
    /// ONE always-on FS engine. Every trigger is a pure function of finalized height via
    /// the TimeAnchor. Rejoined epochs enter as `initial` chains (their reshare chains
    /// resume instead of the RESTART GAP firing); every ceremony persists its pinned
    /// transcripts and completed share for itself, through the store [`CeremonyRound`]
    /// hands it, BEFORE the driver serves anything.
    ///
    /// The driver owns THE one DKG channel (id 0) for the process lifetime — boot, rollover
    /// and reshare rounds all ride it with per-round `key_round` frame tagging (the Phase 6
    /// 0+10 merge) — and reaches its two planes through the §3.5 seam adapters:
    /// [`EvalSink`] (share-ring installs + pinned-view publishes over the [`EvalMailbox`])
    /// and [`CeremonyRound`] (each round's real `fp_p2p::Ceremony`, spawned
    /// `.shared(true)`). `finalize_members` is constructed DIRECTLY from the resolved mesh
    /// (share index = the sorted position of a node's pubkey in `node_set`, paired with its
    /// published endpoint text + ed25519 p2p key), byte-identical on every process so the N
    /// `Finalize` submissions command-id-dedup to one. `share_store` is the ceremony's
    /// required durability seam (P2, handed in through [`CeremonyRound`]): each round
    /// persists its pinned dealer-log transcripts and its completed share for itself, so a
    /// share is durable before the driver can submit its `Finalize` or install it, and a
    /// pinned round's retry is completable from disk. The same store also backs the
    /// [`StrayTranscriptServer`], the channel reader's standing stray-fetch responder: a
    /// straggler retrying a pinned round after every peer completed it fetches those
    /// durable transcripts even though no ceremony (and no serve-grace window) is alive
    /// anywhere.
    pub async fn drive_keyring(self) -> Result<KeyringDriving, BootError> {
        let Self {
            core,
            my_key,
            node_set,
            endpoint_of,
            share_store,
            dkg,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            decision,
            dir_at_decision,
            backend,
            mailbox,
            installed_tx,
        } = self;
        let n = node_set.len();
        for (&e, rejoin) in &decision.rejoins {
            for rec in &rejoin.records {
                if mailbox
                    .install_generation(e, rec.generation, rec.share.clone(), rec.att_share.clone())
                    .await
                    .is_err()
                {
                    ordered_teardown(fs_engine_handles, net_handles);
                    return Err(BootError::PlaneClosed(anyhow::anyhow!(
                        "eval actor closed during the rejoin installs"
                    )));
                }
            }
            // Report the install to the lifecycle bridge (a rejoined epoch is never
            // relay-only, so this is a stated no-op — the invariant is "EVERY share
            // install clears RelayOnly", not "the driver's do").
            let _ = installed_tx.unbounded_send(e);
        }
        if !decision.rejoins.is_empty() {
            let epochs: Vec<u32> = decision.rejoins.keys().copied().collect();
            tracing::info!(
                ?epochs,
                boot_ms = core.boot_ms(),
                "REJOINED on the durable DKG shares — share ring restored from disk; \
                 skipping these epochs' gen-0 ceremonies and Finalize submissions"
            );
        }
        // Rolled-over epochs get their pinned VIEW here, from the decision's directory
        // snapshot: they were finalized before this boot, so the post-gate install in
        // `start_serving` (which walks only the boot set) has nothing to wait for — and no
        // driver round will ever install them, since the driver only installs views for rounds
        // it runs itself. Without this a restarted host holds no view for the epoch and every
        // compute keyed to it fails "no committee serving epoch N". Shareless ones too: the
        // view is what lets a RelayOnly host gather and relay for the committee.
        let rolled_over = decision
            .rejoins
            .keys()
            .chain(&decision.shareless)
            .copied()
            .filter(|e| !boot_epochs.contains(e));
        for e in rolled_over {
            let generation = dir_at_decision
                .latest_generation(e)
                .expect("a rolled-over epoch is decided only from a directory record");
            let info = dir_at_decision
                .get_generation(e, generation, canonical_window(e).0)
                .expect("the latest generation's record is present");
            mailbox.install_view(e, generation, info.sharing, info.att_sharing);
            tracing::info!(
                epoch = e,
                generation,
                share = decision.rejoins.contains_key(&e),
                "rolled-over epoch restored — view installed"
            );
        }

        let finalize_members: Vec<(u32, String, PublicKey)> = node_set
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, pk)| {
                let endpoint = endpoint_of
                    .get(&pk)
                    .cloned()
                    .expect("every committee pubkey has an endpoint");
                (i as u32, endpoint, pk)
            })
            .collect();
        // The rollover-cursor floor: `max(every epoch a PRIOR run ever finalized) + 1`, read
        // off the SAME recovered-directory snapshot the boot decision was made over
        // (`dir_at_decision`, `MgmtRestore::Restore` — empty on a fresh deployment). The
        // driver additionally floors the cursor past the boot set itself, so an in-window
        // epoch still awaiting its gen-0 ceremony can never double as a rollover target.
        let next_epoch_floor = dir_at_decision
            .latest_generations()
            .keys()
            .max()
            .map_or(0, |&e| e + 1);
        let params = KeyringParams {
            my_key,
            node_set,
            namespace: P2P_NAMESPACE.to_vec(),
            phase_timeout: Duration::from_secs(core.cfg.committee.dkg_phase_timeout_secs),
            agreement_timeout: Duration::from_secs(
                core.cfg.committee.reshare_agreement_timeout_secs,
            ),
            crossover_grace: CROSSOVER_GRACE,
            reshare_interval_blocks: core.cfg.dedup.reshare_interval_blocks,
            rollover_lead_days: core.cfg.dedup.rollover_lead_days,
            calendar: core.calendar(),
            finalize_members,
            next_epoch_floor,
        };
        let handle = fs_handle.clone();
        let (dkg_tx, dkg_rx) = dkg;
        let boot = Some(BootParams {
            agreement_timeout: Duration::from_secs(core.cfg.committee.boot_agreement_timeout_secs),
        });
        // The ceremony executor's own spawn context (each round is spawned `.shared(true)`
        // off it — BLS work stays off the cooperative pool), plus the durable share store
        // each ceremony persists through for itself (0600, atomic; zeroizing for the share
        // record, not for the broadcast-material transcripts) BEFORE the driver gets the
        // round back, pruned to the same `N = active_generations` every other retention
        // window uses.
        let dkg_exec = CeremonyRound {
            ctx: core.ctx.child("keyring_exec"),
            store: share_store.clone(),
            keep: core.cfg.dedup.active_generations as usize,
        };
        // The standing stray-fetch responder over the SAME store: a lone straggler
        // retrying a pinned round after this node completed it fetches the durable
        // transcripts through the channel's persistent reader — no live ceremony needed.
        let stray = StrayTranscriptServer { store: share_store };
        // The successor-certification seam: the driver signs epoch `e+1`'s directory entry
        // with this host's epoch-`e` share through a second front onto the same actor.
        let signer = EntrySigner(backend.fork("entry_signer"));
        let sink_mailbox = mailbox.clone();
        // The rejoined epochs' restored chains (empty on a fresh network — the driver
        // births every other chain from its boot rounds).
        let initial = decision.initial_chains();
        core.ctx.child("keyring").spawn(move |c| {
            KeyringDriver {
                ctx: c,
                fs_handle: handle,
                keyring_sender: dkg_tx,
                keyring_receiver: dkg_rx,
                sink: EvalSink {
                    mailbox: sink_mailbox,
                    installed: installed_tx,
                },
                dkg: dkg_exec,
                params,
                initial,
                boot,
                stray,
                signer,
            }
            .run()
        });

        Ok(KeyringDriving {
            core,
            n,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            backend,
            mailbox,
        })
    }
}

/// The keyring driver is running: boot rounds armed, rollover + reshare scheduling live.
pub struct KeyringDriving {
    core: Core,
    /// The committee size (the participant set's length — for the boot-complete log).
    n: usize,
    directory: P2pChannel,
    net_handles: Vec<Handle<()>>,
    fs_handle: FsMailbox<Suite>,
    fs_engine_handles: Vec<Handle<()>>,
    boot_epochs: Vec<u32>,
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    mailbox: EvalMailbox,
}

impl KeyringDriving {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "keyring_driving"
    }

    /// Phase 6: the wait-for-boot gate. Poll until EVERY in-window epoch's gen-0 `Finalize`
    /// is visible in the consensus directory — fresh from a driver boot round, finalized by
    /// a peer, or recovered from a prior run. NO timeout: a boot round that keeps catching a
    /// half-connected committee fails fail-safe inside the driver and retries at a later
    /// height, so the right behavior here is to keep waiting (WARN periodically) — the node
    /// never exits for a slow mesh. Everything after (directory publication, gRPC serving)
    /// begins only past this gate — the same external contract the old blocking boot loop
    /// provided, minus its exit path.
    ///
    /// The one exit is a CLOSED plane (§2.3): `epoch_status`'s `None` conflates "not
    /// finalized yet" (keep waiting) with "FS actor closed" (a Finalize that can never
    /// arrive), so each miss also probes `epoch_statuses`, whose `None` means ONLY a closed
    /// actor — turning the formerly invisible spin-forever hang into a typed
    /// [`BootError::PlaneClosed`].
    pub async fn wait_for_boot(self) -> Result<BootComplete, BootError> {
        let Self {
            core,
            n,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            backend,
            mailbox,
        } = self;
        let mut last_warn = Instant::now();
        'wait: loop {
            for &e in &boot_epochs {
                if fs_handle
                    .epoch_status(e, canonical_window(e).0)
                    .await
                    .is_none()
                {
                    // Closed or merely quiet? `epoch_statuses` answers `Some` (possibly empty)
                    // on any live actor and `None` only once it closed — the disambiguation
                    // probe. The probe day is irrelevant; only liveness is asked.
                    if fs_handle.epoch_statuses(0).await.is_none() {
                        ordered_teardown(fs_engine_handles, net_handles);
                        return Err(BootError::PlaneClosed(anyhow::anyhow!(
                            "FS plane closed while waiting for epoch {e}'s gen-0 Finalize — \
                             the first cause is already in the log"
                        )));
                    }
                    if last_warn.elapsed() >= BOOT_GATE_WARN_EVERY {
                        last_warn = Instant::now();
                        tracing::warn!(
                            epoch = e,
                            boot_ms = core.boot_ms(),
                            "still waiting for the gen-0 Finalize — the boot rounds retry at \
                             later finalized heights (fail-safe); peers may still be connecting"
                        );
                    }
                    core.ctx.sleep(BOOT_GATE_POLL).await;
                    continue 'wait;
                }
            }
            break;
        }
        tracing::info!(
            n, epochs = ?boot_epochs, boot_ms = core.boot_ms(),
            "cold boot complete — every in-window epoch's PK_e finalized in the FS log (fresh gen-0 round or recovered directory)"
        );
        Ok(BootComplete {
            core,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            backend,
            mailbox,
            gate: GatePassed(()),
        })
    }
}

/// Proof the wait-for-boot gate has passed: minted ONLY by [`KeyringDriving::wait_for_boot`]
/// (the private field keeps it unconstructible elsewhere) and demanded by
/// `spawn_directory_server`, so directory publication is typed to come after the gate
/// (§2.4).
pub struct GatePassed(());

/// Past the gate: every in-window epoch's gen-0 `Finalize` is applied. Holds the
/// [`GatePassed`] token directory publication requires.
pub struct BootComplete {
    core: Core,
    directory: P2pChannel,
    net_handles: Vec<Handle<()>>,
    fs_handle: FsMailbox<Suite>,
    fs_engine_handles: Vec<Handle<()>>,
    boot_epochs: Vec<u32>,
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    mailbox: EvalMailbox,
    gate: GatePassed,
}

impl BootComplete {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "boot_complete"
    }

    /// The post-gate serving assembly: install every in-window epoch's public view, start
    /// the directory server, and validate the serving policy.
    ///
    /// Install EVERY in-window epoch's public view (D3). The driver installs views for
    /// the epochs it freshly DKG'd (re-installing the same generation here is idempotent
    /// — the actor's per-epoch view map keys by generation); a REJOINED epoch's pinned
    /// view comes from this read (the directory's latest generation = the boot decision's
    /// `install_view`, the newest one this host restored a share for); and a
    /// recovered-but-shareless epoch — possible only when the boot decision could not
    /// halt for it (it never fires past the decision on a full node, but the driver's
    /// RESTART GAP arm still guards it) — gets its view ONLY from this read, so this host
    /// still GATHERS/relays compute for it via whichever committee members hold live
    /// shares. This read deliberately does NOT reuse the boot decision's snapshot: catch-up
    /// blocks applied during the gate (S6) belong in the served views.
    pub async fn start_serving(self) -> Result<Serving, BootError> {
        let Self {
            core,
            directory,
            net_handles,
            fs_handle,
            fs_engine_handles,
            boot_epochs,
            backend,
            mailbox,
            gate,
        } = self;
        let assembled: Result<SchemePolicy, BootError> = async {
            let dir = fs_handle
                .directory()
                .await
                .context("FS actor closed after boot")
                .map_err(BootError::PlaneClosed)?;
            for &e in &boot_epochs {
                let info = dir
                    .get(e, canonical_window(e).0)
                    .with_context(|| {
                        format!("epoch {e} passed the boot gate but has no directory record")
                    })
                    .map_err(BootError::InvariantViolated)?;
                mailbox.install_view(e, info.generation, info.sharing, info.att_sharing);
            }
            spawn_directory_server(&core, &gate, fs_handle.clone(), boot_epochs, directory);
            // Validated at `Config::load` already, so this re-derivation cannot fail on a
            // booted node — mapped to its variant all the same.
            core.cfg
                .fingerprint
                .scheme_policy()
                .map_err(BootError::ConfigRejected)
        }
        .await;
        match assembled {
            Ok(schemes) => Ok(Serving {
                core,
                net_handles,
                fs_handle,
                fs_engine_handles,
                backend,
                schemes,
            }),
            Err(e) => {
                ordered_teardown(fs_engine_handles, net_handles);
                Err(e)
            }
        }
    }
}

/// Phase 8's first act: build the registry the seal path asks "may this address seal here",
/// from whichever source the config names, and say which one in the log.
///
/// Three sources, one seam (`fp_grpc::AttesterRegistry`):
///
/// * `l2 { }` — [`fp_l2::L2AttesterRegistry`]: poll the co-located L2 node's finalized
///   `AttesterRegistry` and answer from the snapshot. **Fail fast**: the poller is started
///   here and the boot waits up to `l2.boot_wait_secs` for the FIRST snapshot, because a
///   sealing node that comes up without one is a node that passes its health check and
///   answers `PERMISSION_DENIED` to every seal — a failure that looks like an authorisation
///   bug to whoever is holding the batch.
/// * `attesters.addresses` — the statically provisioned set (compute-only / dev).
/// * neither — `NoAttesters`: no seals at all, which is correct for a compute-only node and
///   a misconfiguration a sealing node has to be able to see, hence the warning.
/// * `attesters.authenticate = false` — `None`: no registry, because the seal path checks
///   nothing. Dev only, and said so in the log.
///
/// The source is re-derived here rather than threaded down from `Config::load` so the phase
/// that installs it is the phase that names it; `Config::attester_source` is side-effect
/// free and already validated once, so the only error this can add is the L2 client build.
async fn install_attester_registry(
    core: &Core,
) -> Result<Option<Arc<dyn AttesterRegistry>>, BootError> {
    let source = core
        .cfg
        .attester_source()
        .map_err(BootError::ConfigRejected)?;
    match source {
        AttesterSource::Unauthenticated => {
            tracing::warn!(
                source = "unauthenticated",
                boot_ms = core.boot_ms(),
                "attester authentication is OFF (`attesters.authenticate = false`) — every \
                 SealBatch is accepted with its declared attester, unsigned. Dev only."
            );
            Ok(None)
        }
        AttesterSource::L2(l2) => {
            let (registry, poller) = fp_l2::L2AttesterRegistry::start(&fp_l2::L2Options {
                rpc_url: l2.rpc_url.clone(),
                poll: l2.poll(),
                max_stale: l2.max_stale(),
            })
            .map_err(|e| BootError::ConfigRejected(anyhow::anyhow!(e)))?;
            // The poller outlives this call and is never awaited: it has no failure to
            // report that the snapshot going stale does not already express.
            core.ctx.child("l2_attesters").spawn(move |_| poller.run());
            let Some(finalized_height) = registry.wait_for_snapshot(l2.boot_wait()).await else {
                return Err(BootError::RegistryUnavailable(anyhow::anyhow!(
                    "no attester snapshot from the L2 node at {} within l2.boot_wait_secs = {}s \
                     — refusing to start rather than serving PERMISSION_DENIED to every seal. \
                     Is the node up, is its attester JSON-RPC port reachable, and has its \
                     attester index finished building (it answers `not ready` until it has)?",
                    registry.rpc_url(),
                    l2.boot_wait_secs,
                )));
            };
            tracing::info!(
                source = "l2",
                rpc_url = %registry.rpc_url(),
                finalized_height,
                active = registry.active_count().unwrap_or(0),
                poll_secs = l2.poll_secs,
                max_stale_secs = l2.max_stale_secs,
                boot_ms = core.boot_ms(),
                "attester registry installed — seals are authenticated against L2"
            );
            Ok(Some(registry))
        }
        AttesterSource::List(addresses) => {
            tracing::info!(
                source = "config list",
                attesters = addresses.len(),
                boot_ms = core.boot_ms(),
                "attester registry installed — the configured `attesters.addresses` set, which \
                 carries no suspension state; a sealing deployment reads L2 (`l2 {{ }}`)"
            );
            Ok(Some(Arc::new(fp_grpc::ConfigAttesterRegistry::new(
                addresses,
            ))))
        }
        AttesterSource::None => {
            if core.cfg.dedup.enabled {
                tracing::warn!(
                    "dedup is enabled but no attester source is configured — every SealBatch \
                     will be refused PERMISSION_DENIED until this node is told where its \
                     attesters come from (`l2 {{ }}`, or `attesters.addresses` off-chain)"
                );
            }
            tracing::info!(
                source = "none",
                boot_ms = core.boot_ms(),
                "attester registry installed — none, so no seals are accepted"
            );
            Ok(Some(Arc::new(fp_grpc::NoAttesters)))
        }
    }
}

/// Phase 7: serve the GetEpoch directory (spec-0004 §6) so a storage-less light node can
/// fetch any served epoch's (PK_e, committee incl. ed25519 keys, window, sharing) and
/// gather to the committee — via the named [`DirectoryServerBridge`]. Never aborted.
///
/// Demands the [`GatePassed`] token: publication is typed to come after the wait-for-boot
/// gate. The bridge nonetheless RE-CHECKS the boot set itself (see
/// [`DirectoryServerBridge::run`]) — that actor owns the publication contract ("never
/// serve a partial boot set"), so its poll is deliberate, typed duplication, not a
/// redundancy the token removes.
fn spawn_directory_server(
    core: &Core,
    _gate: &GatePassed,
    fs_handle: FsMailbox<Suite>,
    boot_epochs: Vec<u32>,
    directory: P2pChannel,
) {
    let (dir_tx, dir_rx) = directory;
    let bridge = DirectoryServerBridge {
        fs_handle,
        boot_epochs,
        boot_start: core.boot_start,
        sender: dir_tx,
        receiver: dir_rx,
    };
    core.ctx.child("directory").spawn(move |c| bridge.run(c));
}

/// Fully assembled: views installed, directory published, ready to serve gRPC.
pub struct Serving {
    core: Core,
    net_handles: Vec<Handle<()>>,
    fs_handle: FsMailbox<Suite>,
    fs_engine_handles: Vec<Handle<()>>,
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    /// The validated SRA-facing canonicalization policy both services share.
    schemes: SchemePolicy,
}

impl Serving {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "serving"
    }

    /// Phase 8: the gRPC front door — v1 compute-only + v2 dedup/seal, one shared backend,
    /// plus the standard `grpc.health.v1` health service the lifecycle feeds (§4, resolved
    /// decision 3) — served until it returns OR the FS plane closes, then the
    /// `ordered_teardown`.
    ///
    /// The plane-closed watch is what kills the zombie (§2.3): before this refactor a
    /// storage-fault halt closed the FS plane and every bridge, but the eval actor and gRPC
    /// kept serving compute off a frozen keyring with no exit code. Now the engine holds an
    /// applied-ping subscription beside the server: a QUIET plane merely blocks it (the idle
    /// heartbeat still finalizes), so `recv() == None` means ONLY a closed plane — the
    /// `Serving → Halted(PlaneClosed)` transition. On it: every health name flips
    /// `NOT_SERVING` (published before exit, so a supervisor's Watch sees it), the server
    /// future is dropped (fail fast, not frozen), the ordered teardown runs, and the typed
    /// [`BootError::PlaneClosed`] exits the process nonzero — halt-never-fork reaching the
    /// process boundary.
    pub async fn serve(self) -> anyhow::Result<()> {
        let Self {
            core,
            net_handles,
            fs_handle,
            fs_engine_handles,
            backend,
            schemes,
        } = self;
        // Subscribe BEFORE the front door opens, so no close can slip between the last boot
        // phase and the watch.
        let Some(mut pings) = fs_handle.subscribe().await else {
            ordered_teardown(fs_engine_handles, net_handles);
            return Err(BootError::PlaneClosed(anyhow::anyhow!(
                "FS plane closed before the front door opened — the first cause is already in the log"
            ))
            .into());
        };
        // The attester set this node accepts seals from, and where it comes from. With
        // `l2 { }` configured this is also a BOOT GATE: no first snapshot inside
        // `l2.boot_wait_secs` and the node refuses to start.
        let attesters = match install_attester_registry(&core).await {
            Ok(attesters) => attesters,
            Err(e) => {
                ordered_teardown(fs_engine_handles, net_handles);
                return Err(e.into());
            }
        };
        tracing::info!(listen = %core.cfg.grpc.listen, dedup = core.cfg.dedup.enabled, financial_institution_id_schemes = %schemes, boot_ms = core.boot_ms(), "node-full ready — serving FingerprintService v1+v2");
        let compute = ComputeService::new(OprfBackendAdapter::new(backend))
            .with_scheme_policy(schemes.clone())
            .with_calendar(core.calendar());
        let fingerprint = FingerprintService::from_arc(
            compute.oprf(),
            FsBackendAdapter::new(fs_handle, core.cfg.dedup.enabled),
        )
        .with_scheme_policy(schemes)
        .with_calendar(core.calendar());
        let fingerprint = match attesters {
            Some(registry) => fingerprint.with_attester_registry(registry),
            None => fingerprint.without_attester_authentication(),
        };
        // Day-1 health (§4, resolved decision 3): SERVING on entering `Serving` — flipped
        // before the listener binds, so the first Check a probe can land already answers
        // truthfully. v2 is MOUNTED either way (one socket, both services), but only answers
        // dedup when it is enabled, so its health name stays NOT_SERVING otherwise.
        let health = fp_grpc::HealthReporter::full();
        health.set(fp_grpc::health::OVERALL, true);
        core.serving.set(1);
        health.set(fp_grpc::health::V1_COMPUTE, true);
        if core.cfg.dedup.enabled {
            health.set(fp_grpc::health::V2_FINGERPRINT, true);
        }
        let server = fp_grpc::serve(core.cfg.grpc.listen, compute, fingerprint, health.clone());
        // The plane-closed watch: swallow every applied-block ping; only the stream ENDING —
        // the FS actor dropping its subscribers on close — completes this future.
        let plane_closed = async move { while pings.recv().await.is_some() {} };
        commonware_macros::select! {
            result = server => {
                // The server returned on its own (bind failure / fatal transport error).
                health.set_all(false);
                core.serving.set(0);
                ordered_teardown(fs_engine_handles, net_handles);
                result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
            },
            _ = plane_closed => {
                // Serving → Halted(PlaneClosed). Flip every health name first, then give the
                // in-flight Watch streams one bounded beat to flush the NOT_SERVING update
                // before their transport dies with the process (see `HEALTH_FLUSH_GRACE`).
                health.set_all(false);
                core.serving.set(0);
                core.ctx.sleep(HEALTH_FLUSH_GRACE).await;
                ordered_teardown(fs_engine_handles, net_handles);
                Err(BootError::PlaneClosed(anyhow::anyhow!(
                    "FS plane closed while serving — halting instead of zombie-serving compute \
                     off a frozen keyring; the first cause is already in the log"
                ))
                .into())
            },
        }
    }
}

// ----- the light chain -----

/// Light: identity + mesh resolved; nothing listens yet.
pub struct LightResolved {
    core: Core,
    my_key: PrivateKey,
    my_pk: PublicKey,
    listen: SocketAddr,
    mesh: Map<PublicKey, Address>,
    /// The committee (for the peer-up log's `n` — a light node never joins it).
    node_set: Set<PublicKey>,
    /// Which committee member this light node fetches the epoch directory from.
    directory_server: PublicKey,
    p2p: P2pPolicy,
}

impl LightResolved {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "resolved"
    }

    /// Phase 2 (light): this light node's p2p peer — Evaluate (fan-out to nodes) +
    /// directory (fetch), plus the five FS-plane DRAIN sinks — see
    /// [`drain_fs_plane`] for why an unregistered channel would tear the whole connection
    /// down.
    pub fn peer_up(self) -> LightPeerUp {
        let Self {
            core,
            my_key,
            my_pk,
            listen,
            mesh,
            node_set,
            directory_server,
            p2p,
        } = self;
        let quotas = ChannelQuotas::new();
        let node_cfg = p2p.lookup_config(
            my_key,
            P2P_NAMESPACE,
            listen,
            MAX_MSG,
            max_peers_per_set(&core.cfg),
        );
        let (mut net, mut oracle) = Network::new(core.ctx.child("light_net"), node_cfg);
        let _ = oracle.track(0, mesh);
        let LightChannels { eval, directory } = LightChannels::register(&mut net, &quotas);
        drain_fs_plane(&core.ctx, &mut net, &quotas);
        let net_handles: Vec<Handle<()>> = vec![net.start()];
        // `pk` is what identifies this process in mesh mode: `light` is only a log label
        // there, so the public key is the field an operator matches against a
        // `mesh.light_peers` entry. (In seed mode it is this process's light-slot index.)
        tracing::info!(
            light = core.cfg.node.index,
            pk = %my_pk,
            n = node_set.len(),
            addr = %listen,
            "node-light peer up"
        );
        LightPeerUp {
            core,
            my_pk,
            directory_server,
            eval,
            directory,
            net_handles,
        }
    }
}

/// Light: the p2p peer is up (Evaluate + directory registered, FS plane drained).
pub struct LightPeerUp {
    core: Core,
    my_pk: PublicKey,
    directory_server: PublicKey,
    eval: P2pChannel,
    directory: P2pChannel,
    net_handles: Vec<Handle<()>>,
}

impl LightPeerUp {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "peer_up"
    }

    /// Phase 3 (light): fetch the epoch directory from a full node. No warmup sleep: the
    /// retry loop ([`light_sync::fetch_until`]) absorbs mesh formation — an `Err` is a
    /// transport that is not ready yet, an `Ok(None)` a committee that has not finalized
    /// yet. An exhausted budget is [`BootError::DirectoryUnavailable`].
    pub async fn fetch_directory(self) -> Result<DirectoryFetched, BootError> {
        let Self {
            core,
            my_pk,
            directory_server,
            eval,
            directory,
            net_handles,
        } = self;
        // The bootstrap epoch is always 0 (genesis-relative time): the directory never
        // prunes epochs, so epoch 0's record is fetchable for the network's whole life,
        // and the directory-sync actor walks forward from it to the current epochs.
        let epoch = 0u32;
        let (dir_tx, dir_rx) = directory;
        let client = DirectoryClient::start(
            core.ctx.child("dir_client"),
            directory_server,
            Duration::from_secs(core.cfg.committee.directory_fetch_timeout_secs),
            dir_tx,
            dir_rx,
        );
        let fetched = match light_sync::fetch_until(
            &core.ctx,
            &client,
            epoch,
            core.cfg.committee.directory_fetch_attempts,
        )
        .await
        .context("directory never served the epoch (is the committee up?)")
        {
            Ok(fetched) => fetched,
            Err(e) => {
                ordered_teardown(Vec::new(), net_handles);
                return Err(BootError::DirectoryUnavailable(e));
            }
        };
        let need = fetched.sharing.required() as usize;
        tracing::info!(
            epoch,
            members = fetched.members.len(),
            t = need,
            "fetched epoch directory — starting the Evaluate actor over the remote committee"
        );
        Ok(DirectoryFetched {
            core,
            my_pk,
            eval,
            net_handles,
            client,
            fetched,
            need,
            epoch,
        })
    }
}

/// Light: the bootstrap epoch's directory record is fetched — committee, window, sharing.
pub struct DirectoryFetched {
    core: Core,
    my_pk: PublicKey,
    eval: P2pChannel,
    net_handles: Vec<Handle<()>>,
    /// The GetEpoch client — reused by the boot probe and then owned by the sync actor.
    client: DirectoryClient,
    /// The fetched bootstrap-epoch record the Evaluate actor is seeded from.
    fetched: FetchedEpoch,
    /// The gather threshold `t` the fetched sharing yields (`required::<N3f1>()`).
    need: usize,
    /// The bootstrap epoch (0 — genesis-relative).
    epoch: u32,
}

impl DirectoryFetched {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "directory_fetched"
    }

    /// Phase 4 (light): start this host's ONE Evaluate actor over the fetched committee:
    /// each member's ed25519 p2p key addresses/authenticates it over the mesh (share index
    /// = node_id), and the fetched public `Sharing` drives the Lagrange combine + per-shard
    /// verify. `FpNode::new()` is the empty ring — this host holds no share, so it answers
    /// no `"Q"` and contributes no in-process shard; only the gather half is exercised. The
    /// bootstrap epoch seeds the actor's view; every other fetched epoch rides
    /// `install_view` in the boot probe (4b), and the directory-sync actor (4c) walks
    /// forward from there.
    pub async fn spawn_eval_plane(self) -> LightEvalPlaneUp {
        let Self {
            core,
            my_pk,
            eval,
            net_handles,
            client,
            fetched,
            need,
            epoch,
        } = self;
        let members: Vec<(PublicKey, u32)> = fetched
            .members
            .iter()
            .map(|m| (m.p2p_key.clone(), m.node_id))
            .collect();
        let (ev_tx, ev_rx) = eval;
        // The erased-share feed is unused (this host holds no shares to erase) — the
        // returned receiver is dropped DELIBERATELY: the eval actor sends with
        // `let _ = unbounded_send(..)`, so a send into the closed channel is ignored.
        // Unbounded (were it live): at most 1 event per (epoch, node) per process lifetime.
        let (mailbox, combine, _erased_rx) = EvalActor::start(
            core.ctx.child("eval"),
            EvalConfig {
                sender: ev_tx,
                receiver: ev_rx,
                me: my_pk,
                node: FpNode::<Suite>::new(),
                epoch,
                sharing: fetched.sharing.clone(),
                att_sharing: fetched.att_sharing.clone(),
                members,
                need,
                timeout: Duration::from_millis(core.cfg.committee.combine_timeout_ms),
                active_generations: core.cfg.dedup.active_generations as usize,
                // A light host runs no FS engine, so it holds no seal state and answers no
                // `"H"` — it has nothing to establish a handle from, and signing on someone
                // else's word is precisely what the frame is designed to prevent.
                seals: None,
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
            let period = Duration::from_secs(core.cfg.committee.directory_refresh_secs.max(1));
            core.ctx.child("dir_sync").spawn(move |c| {
                light_sync::run_directory_sync(c, sync_client, sync_mailbox, held, period)
            });
        }

        LightEvalPlaneUp {
            core,
            backend,
            net_handles,
        }
    }
}

/// Light: the Evaluate plane is up over the remote committee; directory sync is running.
pub struct LightEvalPlaneUp {
    core: Core,
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    net_handles: Vec<Handle<()>>,
}

impl LightEvalPlaneUp {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "eval_plane_up"
    }

    /// Validate the serving policy — the last exit before the light front door opens.
    pub fn start_serving(self) -> Result<LightServing, BootError> {
        let Self {
            core,
            backend,
            net_handles,
        } = self;
        // Validated at `Config::load` already, so this re-derivation cannot fail on a
        // booted node — mapped to its variant all the same.
        match core
            .cfg
            .fingerprint
            .scheme_policy()
            .map_err(BootError::ConfigRejected)
        {
            Ok(schemes) => Ok(LightServing {
                core,
                backend,
                net_handles,
                schemes,
            }),
            Err(e) => {
                ordered_teardown(Vec::new(), net_handles);
                Err(e)
            }
        }
    }
}

/// Light: ready to serve the compute-only front door.
pub struct LightServing {
    core: Core,
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    net_handles: Vec<Handle<()>>,
    /// The validated SRA-facing canonicalization policy.
    schemes: SchemePolicy,
}

impl LightServing {
    /// This phase's boot-timeline name (§4.2).
    pub fn phase_name(&self) -> &'static str {
        "serving"
    }

    /// Phase 5 (light): the gRPC front door (v1 compute-only, plus the standard
    /// `grpc.health.v1` health service) — served until it returns, then the
    /// `ordered_teardown` (trivially just the network here: a light node runs no FS
    /// engine, so there is no plane-closed watch either — a plain await).
    pub async fn serve(self) -> anyhow::Result<()> {
        let Self {
            core,
            backend,
            net_handles,
            schemes,
        } = self;
        tracing::info!(listen = %core.cfg.grpc.listen, financial_institution_id_schemes = %schemes, "node-light ready — serving FingerprintService v1 (compute-only)");
        let service = ComputeService::new(OprfBackendAdapter::new(backend))
            .with_scheme_policy(schemes)
            .with_calendar(core.calendar());
        // Day-1 health (§4, resolved decision 3), the compute-only registry: overall + v1
        // SERVING; v2 is not mounted here, so its name stays unregistered and probes answer
        // SERVICE_UNKNOWN rather than a false NOT_SERVING.
        let health = fp_grpc::HealthReporter::compute_only();
        health.set(fp_grpc::health::OVERALL, true);
        core.serving.set(1);
        health.set(fp_grpc::health::V1_COMPUTE, true);
        let result = fp_grpc::serve_compute(core.cfg.grpc.listen, service, health.clone()).await;
        // The server only returns on failure; flip health all the same in case a straggling
        // Watch stream outlives it by a beat.
        health.set_all(false);
        core.serving.set(0);
        ordered_teardown(Vec::new(), net_handles);
        result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::BootError;

    /// The §2.2 transparency contract: absorbed into `anyhow::Error`, a variant reports
    /// its payload verbatim, so the binaries' exit report — top message AND the
    /// `Caused by:` chain — is byte-identical to the untyped `?` chain the enum replaced.
    #[test]
    fn boot_error_preserves_the_operator_story() {
        use anyhow::Context as _;
        let inner: anyhow::Result<()> = Err(anyhow::anyhow!("mount is read-only"));
        let wrapped = BootError::StorageUnwritable(
            inner
                .context("reading this host's persisted DKG shares for epoch 3")
                .unwrap_err(),
        );
        let back: anyhow::Error = wrapped.into();
        assert_eq!(
            back.to_string(),
            "reading this host's persisted DKG shares for epoch 3"
        );
        assert_eq!(back.chain().count(), 2);
        assert_eq!(
            back.chain().nth(1).unwrap().to_string(),
            "mount is read-only"
        );
    }

    #[test]
    fn a_configured_node_reports_not_serving() {
        use commonware_runtime::{Metrics as _, Runner as _};
        let cfg: crate::config::Config = fp_config::load_str(
            "node { seed = 7, size = 4, index = 0, base_port = 18100 }\n\
             grpc { listen = \"127.0.0.1:18000\" }\n",
        )
        .unwrap();
        commonware_runtime::tokio::Runner::default().start(|ctx| async move {
            let configured = super::Configured::new(ctx, cfg);
            let dump = configured.core.ctx.encode();
            assert!(
                dump.lines().any(|l| l == "node_serving 0"),
                "a booting node must export node_serving 0, got:\n{dump}"
            );
        });
    }
}
