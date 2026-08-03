//! # node-full — one FS committee node per process (the deployment target).
//!
//! Runs a **single** node: a real authenticated-p2p peer that participates in the
//! distributed DKG, serves `Evaluate`, runs the always-on dedup Simplex, and exposes
//! the gRPC `FingerprintService`. N such processes (indices `0..size`) form the FS —
//! one dedup engine per process, so the always-on dedup path carries **no all-in-one
//! runtime contention**.
//!
//! **One host, one identity.** This process runs exactly ONE p2p peer. Its single
//! `Evaluate` channel is owned by the merged actor ([`eval_spawn`]), which answers
//! peers' `"Q"`, routes `"S"` for its own rounds, and gathers the rounds its gRPC front
//! door opens — contributing this host's own shard **in-process**, because a p2p send
//! addressed to oneself is silently discarded.
//!
//! **Multi-epoch serving (D5).** A committee serves every epoch whose 28-day window is
//! open, not just one: at cold boot it runs one gen-0 DKG per in-window epoch (the current
//! settlement week plus up to 3 past ones), and thereafter the keyring driver rolls forward
//! automatically ahead of each new week. `node.epoch` names the epoch current AT GENESIS —
//! bootstrap-only, validated in-window at config load — never the whole served set.
//!
//! Identities are derived deterministically from the shared `seed` (draws `0..n` are the
//! node keys, `n..n+light` the light-node slots); each process selects its own by
//! `index`. Share indices are the sorted position of a node's pubkey in the participant
//! set, so every process builds the committee `members` list identically with no
//! cross-node exchange.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_p2p::authenticated::lookup::{self, Network};
use commonware_p2p::{Address, AddressableManager};
use commonware_runtime::{Clock, Handle, Quota, Spawner, Supervisor};
use commonware_utils::ordered::{Map, Set};

use fp_consensus::agreement::FsConsensusAgreement;
use fp_consensus::keyring::{run_keyring_driver, KeyringDkgChannel, KeyringParams};
use fp_consensus::marshal::{FsEngine, FsHandle};
use fp_core::ed25519::{PrivateKey, PublicKey};
use fp_core::{EpochStatus, FpSuite, N3f1, Sharing};
use fp_grpc::{ComputeService, FingerprintService};
use fp_node::FpNode;
use fp_p2p::{
    await_mesh_ready, directory_refresh_channel, directory_serve_refreshing, dkg_run, eval_spawn, DirectGateway,
    DkgShare, EvalMailbox,
};
use fp_state::dedup::{DedupConfig as DedupStoreConfig, TimeAnchor};
use fp_state::fs::{FsCommand, FsState, MgmtRestore};
use fp_state::management::{canonical_window, EPOCH_LEN_DAYS};

use fp_bin::config::Config;
use fp_bin::fs_adapter::FsBackendAdapter;
use fp_bin::init_tracing;
use fp_bin::mesh::{resolve, P2pPolicy, Resolved, Role};

// Shared p2p namespaces + multiplexed channel ids + framing consts + the OPRF `Suite` alias
// now live in `fp-types` (single source of truth). The "must match `node-light`" invariant
// on the shared channels is now a compile-time fact instead of a hand-kept comment.
use fp_types::{
    Suite, BACKLOG, DEDUP_BACKFILL_CHANNEL, DEDUP_BROADCAST_CHANNEL, DEDUP_CERT_CHANNEL,
    DEDUP_NAMESPACE, DEDUP_RESOLVER_CHANNEL, DEDUP_VOTE_CHANNEL, DIRECTORY_CHANNEL, DKG_CHANNEL,
    DKG_RESHARE_CHANNEL, EVAL_CHANNEL, MAX_MSG, MESH_BARRIER_CHANNEL, P2P_NAMESPACE,
};

// The DKG/agreement timing knobs live in `committee { … }` config (serde defaults preserve
// the previous constants: dkg_phase 5s / boot_agreement 300s / reshare_agreement 30s).

/// Crossover-grace clamp (wall-clock seconds), applied to the derived `2 × block_interval`:
/// at least 1 s so peers get a real window to install a fresh share before the pinned view
/// rolls, and at most 10 s so a compressed-time anchor (test configs set `block_interval_secs`
/// to minutes-or-hours of DAY MATH per block while blocks still land ~1 s apart) can't turn
/// the grace into an hours-long wall sleep.
const CROSSOVER_GRACE_MIN_SECS: u64 = 1;
const CROSSOVER_GRACE_MAX_SECS: u64 = 10;

/// This binary's runtime context — every actor below is spawned from a child of it.
type Ctx = commonware_runtime::tokio::Context;
/// One registered p2p channel: the `(sender, receiver)` pair `Network::register` returns.
type P2pChannel = (lookup::Sender<PublicKey, Ctx>, lookup::Receiver<PublicKey>);
/// The BLS variant under our OPRF `Suite` — `Sharing<Var>` is the DKG's public output.
type Var = <Suite as FpSuite>::Variant;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).context("usage: node-full <config.toml>")?;
    let cfg = Config::load(&path)?;
    init_tracing(&cfg.log.level);

    // Runtime thread accounting (three tiers, so BLS/crypto never contends with the async
    // runtime — our analog of alto's separate signature executor, `create_strategy`):
    //   1. 4 cooperative workers (not the default 2): the always-on FS consensus engine's ~8
    //      async loops must not starve the latency-sensitive OPRF gather + gRPC handler that
    //      share this pool. NOT `available_parallelism` — that would oversubscribe against the
    //      rayon OPRF pool + the blocking pool.
    //   2. the tokio blocking pool: the BLS *verifies* (`gather`'s per-shard batch verify +
    //      `DirectGateway`'s combined-σ verify), the Evaluate actor's per-`"Q"` decode+eval, and
    //      storage I/O — CPU-bound work kept OFF the cooperative workers so it can't stall the
    //      Simplex timers. The Evaluate actor's LOOP itself stays cooperative and offloads each
    //      of those individually, so routing never waits on crypto.
    //   3. the process-wide rayon `fp_core::oprf_pool` (sized to the machine): the batch OPRF
    //      math (blind / eval / combine / unblind). A single dedicated `create_strategy`
    //      executor isn't cleanly threadable through the suite's internal `&Sequential`, so we
    //      keep this split and document the accounting here.
    let mut rt_cfg = commonware_runtime::tokio::Config::default().with_worker_threads(fp_types::RUNTIME_WORKER_THREADS);
    // Optional storage-dir override (e.g. a RAM disk) for the co-located throughput probe —
    // per-node subdir so the N processes don't collide. Unset ⇒ commonware default (unchanged).
    if let Ok(base) = std::env::var("FP_STORAGE_DIR") {
        rt_cfg = rt_cfg.with_storage_directory(std::path::PathBuf::from(base).join(format!("node{}", cfg.node.index)));
    }
    let runner = commonware_runtime::tokio::Runner::new(rt_cfg);
    commonware_runtime::Runner::start(runner, |ctx| async move { run(ctx, cfg).await })
}

/// The boot orchestrator: each numbered phase below is a focused helper (in this file);
/// this fn just wires their outputs together in boot order.
async fn run(ctx: Ctx, cfg: Config) -> anyhow::Result<()> {
    // Boot-phase stopwatch: every `boot_ms` field below is measured from here, so the node log
    // reads as a boot timeline — peer-up → (mesh warmup) → DKG complete → epoch finalized in the
    // log → epoch Live → serving. This localizes the boot breakdown even when the run never
    // reaches steady-state throughput (the guaranteed deliverable on a thermally-saturated box).
    let boot_start = Instant::now();
    let me = cfg.node.index;
    let epoch = cfg.node.epoch;
    let quotas = ChannelQuotas::new();

    // ----- 1. Resolve this host's identity, listen address and the tracked mesh — the ONE
    // shared resolver (`fp_bin::mesh::resolve`), so this binary and `node-light` can never
    // diverge on it. It dispatches on the presence of `mesh { }`: seed mode re-projects the
    // deterministic loopback derivation, mesh mode reads this host's key file and the declared
    // peer list. Everything below is one code path. -----
    let Resolved { my_key, my_pk, listen, mesh, node_set, endpoint_of, p2p, .. } =
        resolve(&cfg, Role::Full)?;
    // The committee size is the participant set in BOTH modes (in seed mode that is `node.size`),
    // so nothing downstream reads a seed-mode scalar.
    let n = node_set.len();

    // ----- 2. This node's ONE p2p peer (DKG 0 / Evaluate 1 / management 2-4 / dedup 5-9). -----
    let NodePeer { oracle, dkg, reshare, eval, directory, dedup, barrier, handle: node_net_handle } =
        start_node_peer(&ctx, my_key.clone(), listen, p2p, mesh, &quotas);
    let net_handles: Vec<Handle<()>> = vec![node_net_handle];
    // `pk` is what identifies this process in mesh mode: `node` is only its storage index there,
    // so the public key is the field an operator matches against a `mesh.committee_peers` entry.
    tracing::info!(node = me, pk = %my_pk, n, addr = %listen, boot_ms = boot_start.elapsed().as_millis() as u64, "node-full peer up");

    // ----- 3. Wait for the mesh, then run the D5 cold boot: one serialized gen-0 DKG per
    // epoch whose serving window is open at genesis day — the current week + up to 3 past
    // weeks — so settlements up to 21 days back are servable from first deployment (each
    // agreed through the always-on FS Simplex). Restored management state (if any) is
    // consulted FIRST: an epoch already finalized by a PRIOR run is never re-DKG'd. -----
    //
    // The wait is a readiness BARRIER, not a sleep: it returns as soon as every peer confirms it
    // can hear the whole committee, and `mesh_warmup_secs` degrades from "how long to hope for"
    // to an upper bound we fail against. A timer alone loses the race on a simultaneous cold
    // boot — every first dial is refused because no listener is accepting yet, and the links then
    // settle after it expires, which the one-shot DKG reports as `dealers_processed = 1`.
    let (barrier_sender, barrier_receiver) = barrier;
    await_mesh_ready(
        barrier_sender,
        barrier_receiver,
        ctx.child("mesh_barrier"),
        my_pk.clone(),
        node_set.clone(),
        fp_types::MESH_BARRIER_HEARTBEAT,
        Duration::from_secs(cfg.committee.mesh_warmup_secs),
    )
    .await?;
    let FsRuntime { handle: fs_handle, engine_handles: fs_engine_handles } =
        start_fs_engine(&ctx, &cfg, my_key.clone(), my_pk.clone(), &node_set, oracle, dedup).await?;
    let boot = run_boot_dkg(&ctx, &cfg, my_key.clone(), &node_set, &fs_handle, dkg).await?;

    // `node.epoch` is bootstrap-only (validated in-window at load): the SERVED set is the
    // derived in-window set. Its public sharing seeds the Evaluate actor; the rest ride
    // `install_view`.
    let (_seed_generation, seed_sharing) =
        boot.epoch_sharing.get(&epoch).cloned().context("node.epoch missing from the derived in-window boot set")?;
    let need = seed_sharing.required::<N3f1>() as usize;
    tracing::info!(
        n, t = need, epochs = ?boot.epoch_sharing.keys().collect::<Vec<_>>(),
        fresh = ?boot.shares.keys().collect::<Vec<_>>(),
        boot_ms = boot_start.elapsed().as_millis() as u64,
        "cold boot complete — every in-window epoch's PK_e known (fresh DKG or recovered directory)"
    );

    // ----- 3b. Record every FRESHLY-DKG'd boot epoch's directory THROUGH consensus (gen-0
    // Finalizes). A recovered (already-finalized-by-a-prior-run) epoch needs no new Finalize —
    // it is already in the directory, which is exactly why we skipped its DKG. -----
    let mut gen0_members = Vec::new();
    for (&e, share) in &boot.shares {
        // The members list is epoch-invariant (same committee); keep one copy for the driver.
        gen0_members = submit_gen0_finalize(&fs_handle, e, &node_set, &endpoint_of, share.sharing.clone());
    }
    // A restart where EVERY boot epoch was already recovered has no fresh Finalize to derive
    // `gen0_members` from; read it back from the (already-populated) directory instead.
    if gen0_members.is_empty() {
        let dir = fs_handle.directory().await.context("FS actor closed before boot")?;
        gen0_members = dir
            .get(epoch, canonical_window(epoch).0)
            .map(|info| info.members.iter().map(|m| (m.node_id, m.endpoint.clone(), m.p2p_key.clone())).collect())
            .context("node.epoch has neither a fresh nor a recovered directory record")?;
    }

    // ----- 3c. Serve the GetEpoch directory for light nodes (rollover- + reshare-aware). -----
    spawn_directory_server(&ctx, fs_handle.clone(), boot.epoch_sharing.keys().copied().collect(), boot_start, directory);

    // ----- 4. The ONE Evaluate plane: the merged actor (answers peers' `"Q"` with whatever
    // shares THIS node actually holds, and gathers this host's own rounds — contributing its
    // own shard in-process where it has one), the multi-epoch keyring lifecycle bridge, and
    // the gRPC OPRF backend over it. -----
    let EvalPlane { backend, mailbox } =
        spawn_eval_plane(&ctx, &cfg, boot_start, my_pk.clone(), &node_set, &boot, epoch, seed_sharing, need, eval, &fs_handle);

    // ----- 5. The keyring driver: automatic epoch ROLLOVER (a fresh k_{e+1} DKG,
    // `rollover_lead_days` ahead of each week's opens_day; 0 = kill switch) + the per-epoch
    // proactive RESHARE (`R = reshare_interval_blocks` cadence; 0 = disabled), strictly
    // serialized over the ONE always-on FS engine. Every trigger is a pure function of
    // finalized height via the TimeAnchor. `initial` seeds a chain only for epochs THIS
    // process holds a fresh LOCAL share for — a recovered-but-shareless epoch (the restart
    // gap logged in `run_boot_dkg`) gets no chain, so the driver can neither reshare it (no
    // `prior_share` to continue from) nor mistake it for a rollover target
    // (`next_epoch_floor` covers it). The crossover grace is clamped so a compressed-time
    // anchor can't turn it into an hours-long wall sleep. -----
    {
        let params = KeyringParams {
            my_key: my_key.clone(),
            node_set: node_set.clone(),
            namespace: P2P_NAMESPACE.to_vec(),
            phase_timeout: Duration::from_secs(cfg.committee.dkg_phase_timeout_secs),
            agreement_timeout: Duration::from_secs(cfg.committee.reshare_agreement_timeout_secs),
            crossover_grace: Duration::from_secs(
                (cfg.dedup.block_interval_secs * 2).clamp(CROSSOVER_GRACE_MIN_SECS, CROSSOVER_GRACE_MAX_SECS),
            ),
            reshare_interval_blocks: cfg.dedup.reshare_interval_blocks,
            rollover_lead_days: cfg.dedup.rollover_lead_days,
            anchor: TimeAnchor::new(cfg.dedup.genesis_secs, cfg.dedup.block_interval_secs),
            finalize_members: gen0_members,
            next_epoch_floor: boot.next_epoch_floor,
        };
        let handle = fs_handle.clone();
        let (keyring_tx, keyring_rx) = reshare;
        ctx.child("keyring").spawn(move |c| {
            run_keyring_driver(c, handle, keyring_tx, keyring_rx, mailbox, params, boot.shares)
        });
    }

    // ----- 6. The gRPC front door: v1 compute-only + v2 dedup/seal, one shared backend. -----
    let schemes = cfg.fingerprint.scheme_policy()?;
    tracing::info!(listen = %cfg.grpc.listen, dedup = cfg.dedup.enabled, financial_institution_id_schemes = %schemes, boot_ms = boot_start.elapsed().as_millis() as u64, "node-full ready — serving FingerprintService v1+v2");
    let compute = ComputeService::new(backend).with_scheme_policy(schemes.clone());
    let fingerprint =
        FingerprintService::from_arc(compute.oprf(), FsBackendAdapter::new(fs_handle.clone(), cfg.dedup.enabled))
            .with_scheme_policy(schemes);
    let result = fp_grpc::serve(cfg.grpc.listen, compute, fingerprint).await;
    drop(net_handles); // keep the p2p peer alive until the server returns
    drop(fs_engine_handles); // and the always-on FS engine
    result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
}

/// Differentiated per-channel quotas — the shared `fp_types::*_QUOTA_PER_S` values (single
/// source of truth with `node-light`), alto validator/main.rs style: the request-driven DKG
/// and the hot OPRF Evaluate path stay high; the always-on FS-consensus channels get lower
/// steady quotas so a flood on one channel can't starve the Simplex timers.
struct ChannelQuotas {
    /// Gen-0 DKG + the recurring keyring channel (both request-driven).
    dkg: Quota,
    /// The hot OPRF Evaluate path (node + gateway sides).
    eval: Quota,
    /// GetEpoch directory serving.
    directory: Quota,
    /// Simplex votes (always-on FS consensus).
    vote: Quota,
    /// Simplex certificates.
    cert: Quota,
    /// Simplex resolver.
    resolver: Quota,
    /// Marshal block backfill.
    backfill: Quota,
    /// Buffered-block broadcast.
    broadcast: Quota,
    /// Boot-time mesh readiness barrier.
    barrier: Quota,
}

impl ChannelQuotas {
    fn new() -> Self {
        Self {
            dkg: Quota::per_second(fp_types::DKG_QUOTA_PER_S),
            eval: Quota::per_second(fp_types::EVAL_QUOTA_PER_S),
            directory: Quota::per_second(fp_types::DIRECTORY_QUOTA_PER_S),
            vote: Quota::per_second(fp_types::VOTE_QUOTA_PER_S),
            cert: Quota::per_second(fp_types::CERT_QUOTA_PER_S),
            resolver: Quota::per_second(fp_types::RESOLVER_QUOTA_PER_S),
            backfill: Quota::per_second(fp_types::BACKFILL_QUOTA_PER_S),
            broadcast: Quota::per_second(fp_types::BROADCAST_QUOTA_PER_S),
            barrier: Quota::per_second(fp_types::MESH_BARRIER_QUOTA_PER_S),
        }
    }
}

/// The five dedup-plane channels (Simplex vote/cert/resolver + marshal backfill + block
/// broadcast) — registered on the node peer, consumed together by the unified FS engine.
struct DedupChannels {
    /// Simplex vote channel (5).
    vote: P2pChannel,
    /// Simplex certificate channel (6).
    cert: P2pChannel,
    /// Simplex resolver channel (7).
    resolver: P2pChannel,
    /// Marshal block-backfill channel (8).
    backfill: P2pChannel,
    /// Buffered-block broadcast channel (9).
    broadcast: P2pChannel,
}

/// The running node peer (phase 2 output): its channel registrations + network task.
struct NodePeer {
    /// Peer-authorization oracle — reused as the FS engine's peer Provider + resolver Blocker.
    oracle: lookup::Oracle<PublicKey>,
    /// Gen-0 DKG channel (consumed once per boot epoch by `dkg_run`, via the keyring channel
    /// helper's fresh-receiver-per-round idiom).
    dkg: P2pChannel,
    /// Persistent keyring channel — owned by the keyring driver for the process lifetime.
    reshare: P2pChannel,
    /// OPRF Evaluate channel — the merged actor's ONE channel (`"Q"`, `"S"` and `"C"`).
    eval: P2pChannel,
    /// GetEpoch directory channel.
    directory: P2pChannel,
    /// The dedup-plane channels for the unified FS engine.
    dedup: DedupChannels,
    /// Boot-only readiness barrier channel, consumed once before the gen-0 DKG.
    barrier: P2pChannel,
    /// The running network task (keep alive until shutdown).
    handle: Handle<()>,
}

/// Phase 2: bring up this host's ONE p2p peer (DKG 0 / Evaluate 1 / management 2-4 / dedup
/// 5-9) and register every channel it owns, then start the network.
///
/// Every channel this identity can receive on is registered here and really consumed —
/// including the three the always-on Simplex emits with `Recipients::All` (votes 5, certs 6,
/// buffered blocks 9), which the FS engine drains. That is what makes one identity per host
/// safe: an unregistered channel would make commonware reject the frame as `InvalidChannel`
/// and tear down the whole connection, taking the `Evaluate` link down with it.
fn start_node_peer(
    ctx: &Ctx,
    key: PrivateKey,
    listen: SocketAddr,
    p2p: P2pPolicy,
    mesh: Map<PublicKey, Address>,
    quotas: &ChannelQuotas,
) -> NodePeer {
    let node_cfg = p2p.lookup_config(key, P2P_NAMESPACE, listen, MAX_MSG);
    let (mut node_net, mut node_oracle) = Network::new(ctx.child("node_net"), node_cfg);
    let _ = node_oracle.track(0, mesh);
    let dkg = node_net.register(DKG_CHANNEL, quotas.dkg, BACKLOG);
    let barrier = node_net.register(MESH_BARRIER_CHANNEL, quotas.barrier, BACKLOG);
    // Dedicated, persistent channel for the recurring keyring driver (the gen-0 `DKG_CHANNEL`
    // receiver is consumed once per boot epoch). The keyring driver owns these for the
    // process lifetime.
    let reshare = node_net.register(DKG_RESHARE_CHANNEL, quotas.dkg, BACKLOG);
    let eval = node_net.register(EVAL_CHANNEL, quotas.eval, BACKLOG);
    let directory = node_net.register(DIRECTORY_CHANNEL, quotas.directory, BACKLOG);
    let dedup = DedupChannels {
        vote: node_net.register(DEDUP_VOTE_CHANNEL, quotas.vote, BACKLOG),
        cert: node_net.register(DEDUP_CERT_CHANNEL, quotas.cert, BACKLOG),
        resolver: node_net.register(DEDUP_RESOLVER_CHANNEL, quotas.resolver, BACKLOG),
        backfill: node_net.register(DEDUP_BACKFILL_CHANNEL, quotas.backfill, BACKLOG),
        broadcast: node_net.register(DEDUP_BROADCAST_CHANNEL, quotas.broadcast, BACKLOG),
    };
    let handle = node_net.start();
    NodePeer { oracle: node_oracle, dkg, reshare, eval, directory, dedup, barrier, handle }
}

/// The always-on unified FS runtime (phase 3 output).
struct FsRuntime {
    /// Mailbox to the running engine (submit / subscribe / epoch_status / directory).
    handle: FsHandle<Suite>,
    /// The engine's spawned tasks (keep alive; never abort).
    engine_handles: Vec<Handle<()>>,
}

/// Start the always-on UNIFIED FS engine BEFORE the DKG — the agreement seam blocks on
/// it — replacing BOTH the transient mgmt engine and the separate dedup engine (one
/// plane on channels 5-9 / DEDUP_NAMESPACE). Never aborted.
///
/// `MgmtRestore::Restore`: the management snapshot IS read back, so a restarted node's
/// directory reflects every epoch a prior run finalized — the prerequisite for the D5 cold
/// boot to tell "never finalized" (safe to DKG) from "finalized by a prior run, this
/// process just doesn't hold a durable share for it yet" (must NOT re-DKG — SplitBrain would
/// reject it, and a fresh key would fork fingerprints if it somehow didn't). Shares
/// themselves are still memory-only (P2 sealed-share persistence is not yet implemented),
/// so a recovered epoch this process cannot serve is a KNOWN, LOGGED gap — see
/// `run_boot_dkg` — not a silent one.
async fn start_fs_engine(
    ctx: &Ctx,
    cfg: &Config,
    node_key: PrivateKey,
    node_pk: PublicKey,
    node_set: &Set<PublicKey>,
    oracle: lookup::Oracle<PublicKey>,
    dedup: DedupChannels,
) -> anyhow::Result<FsRuntime> {
    let me = cfg.node.index;
    let anchor = TimeAnchor::new(cfg.dedup.genesis_secs, cfg.dedup.block_interval_secs);
    let blocks_per_epoch =
        NonZeroU64::new(cfg.dedup.blocks_per_epoch).context("dedup.blocks_per_epoch must be > 0")?;
    // `N = active_generations` — the single retention window driven end-to-end through ALL THREE
    // consumers so a non-default N is consistent: the FS directory (`keep_generations`, below),
    // the node share-ring (`FpNode::with_generations_retained`, §4), and the Evaluate actor's
    // pinned-view window (`eval_spawn`, §4). Kept aligned so the reshare crossover holds.
    let active_generations = cfg.dedup.active_generations as usize;
    let scheme_fs = ed_scheme::Scheme::signer(DEDUP_NAMESPACE, node_set.clone(), node_key)
        .ok_or_else(|| anyhow::anyhow!("node {me} is not in the FS participant set"))?;
    // Opened here, RECOVERED inside `FsEngine::new` — recovery needs marshal's durable resume
    // height, which only exists once marshal has been initialized (see the `(5b)` step there).
    let fs_state = FsState::<Suite, _>::open_with_keep_generations(
        ctx.child("fs_state"),
        DedupStoreConfig::new(anchor, format!("fs-st-{me}")),
        active_generations,
    )
    .await
    .map_err(|e| anyhow::anyhow!("open FS dedup store: {e:?}"))?;
    let fs_engine = FsEngine::new(
        ctx.child("fs"),
        node_pk,
        scheme_fs,
        fs_state,
        MgmtRestore::Restore, // see the doc comment above: the D5 boot depends on this
        oracle.clone(), // Provider — marshal peer discovery / broadcast recipients
        oracle,         // Blocker — resolver
        blocks_per_epoch,
        format!("fs-{me}"),
        dedup.backfill, // marshal backfill resolver channel (consumed at assembly)
    )
    .await
    // A recovery halt lands here: the store refuses to discard data consensus already acked.
    // Failing the boot is the point — the alternative is silent, permanent dedup loss.
    .map_err(|e| anyhow::anyhow!("recover FS dedup store: {e:?}"))?;
    // Canonical alto start ordering (buffer → marshal → application → consensus) is inside
    // `start`; the four runtime channels are the Simplex vote/cert/resolver + block broadcast.
    let (handle, engine_handles) =
        fs_engine.start(dedup.vote, dedup.cert, dedup.resolver, dedup.broadcast);
    Ok(FsRuntime { handle, engine_handles })
}

/// The D5 boot-set boundary math: `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}` with
/// `L = 7`, `W = 21` — window edges are INCLUSIVE on both sides, and the set clamps (never
/// underflows) near epoch 0.
fn in_window_epochs(genesis_day: u64) -> Vec<u32> {
    let newest = (genesis_day / EPOCH_LEN_DAYS) as u32;
    (newest.saturating_sub(3)..=newest)
        .filter(|&e| {
            let (opens, expires) = canonical_window(e);
            opens <= genesis_day && genesis_day <= expires
        })
        .collect()
}

/// The D5-vs-restart decision (pure, unit-testable): split `boot_epochs` into (a) epochs to
/// freshly DKG this run, and (b) epochs a PRIOR run already finalized (present in
/// `recovered_epochs`) — the restart gap owned by P2 sealed-share persistence / P6 reshare
/// re-admission. Re-DKG-ing (b) would be rejected by the directory's SplitBrain guard (a
/// fresh DKG draws a fresh random `k_e`, and the recovered record already pins the old one);
/// this decides NOT to attempt it in the first place, so the boot log names the gap plainly
/// instead of a generic rejection deep in consensus apply.
fn partition_boot_epochs(boot_epochs: &[u32], recovered_epochs: &BTreeSet<u32>) -> (Vec<u32>, Vec<u32>) {
    let mut to_dkg = Vec::new();
    let mut already_finalized = Vec::new();
    for &e in boot_epochs {
        if recovered_epochs.contains(&e) {
            already_finalized.push(e);
        } else {
            to_dkg.push(e);
        }
    }
    (to_dkg, already_finalized)
}

/// Phase 3 (D5 cold boot) output: the LOCAL secret shares this run actually holds (only for
/// freshly-DKG'd epochs), the PUBLIC sharing for every in-window epoch (fresh or recovered —
/// what seeds the Evaluate actor's views), and the keyring driver's rollover-cursor floor.
struct BootKeys {
    /// Freshly-DKG'd this run — LOCAL secret material, keyed by epoch. Only these become
    /// keyring-driver chains and node-ring installs.
    shares: BTreeMap<u32, DkgShare>,
    /// EVERY in-window epoch's `(generation, public sharing)` — fresh epochs at generation 0,
    /// recovered epochs at whatever generation the prior run last reshared to. Seeds the
    /// Evaluate actor's pinned views regardless of whether this process holds a local share.
    epoch_sharing: BTreeMap<u32, (u32, Sharing<Var>)>,
    /// `max(every epoch this process has ever seen finalized) + 1` — see
    /// `KeyringParams::next_epoch_floor`.
    next_epoch_floor: u32,
}

/// Phase 3: the D5 cold boot. Consults the (possibly `MgmtRestore::Restore`d) directory
/// FIRST, then runs one **serialized** distributed generation-0 DKG per in-window epoch that
/// is NOT already there — each agreed through the always-on FS consensus — while an
/// already-finalized epoch is logged loudly and skipped (never re-DKG'd: D5 fork guard, the
/// directory's SplitBrain guard is the backstop). Every fresh epoch gets its own fresh
/// random `k_e` (distinct `PK_e` per week). Serialization matters twice: `dkg_run` consumes
/// its receiver per round (the [`KeyringDkgChannel`] hands each round a fresh one over the
/// SINGLE `DKG_CHANNEL` registration), and every node runs the same epochs in the same
/// ascending order, so the rounds line up across the committee.
///
/// Fresh-DKG-ing is safe ONLY for an epoch absent from the recovered directory — on a
/// genuinely fresh deployment that is every boot epoch (no fingerprints exist yet for any of
/// them, so a fresh key can't fork anything); on a restart it is exactly the epochs no prior
/// run ever finalized.
async fn run_boot_dkg(
    ctx: &Ctx,
    cfg: &Config,
    node_key: PrivateKey,
    node_set: &Set<PublicKey>,
    fs_handle: &FsHandle<Suite>,
    dkg: P2pChannel,
) -> anyhow::Result<BootKeys> {
    let n = node_set.len();
    let genesis_day = cfg.dedup.genesis_secs / 86_400;
    let boot_epochs = in_window_epochs(genesis_day);

    // Consult the RECOVERED directory (population depends on `MgmtRestore::Restore` above —
    // empty on a genuinely fresh store) before deciding what to DKG.
    let recovered = fs_handle.directory().await.context("FS actor closed before boot")?;
    let recovered_epochs: BTreeSet<u32> = recovered.latest_generations().keys().copied().collect();
    let (to_dkg, already_finalized) = partition_boot_epochs(&boot_epochs, &recovered_epochs);
    for &e in &already_finalized {
        tracing::error!(
            epoch = e,
            "RESTART GAP: epoch {e} was already finalized by a PRIOR run, but this process \
             holds no durable share for it (sealed-share persistence — P2 — is not yet \
             implemented). This node CANNOT serve epoch {e}'s Evaluate until it re-admits via \
             a reshare round or a sealed-share restore lands; it will still gather/relay \
             compute for it if OTHER committee members still hold live shares. Skipping its \
             boot DKG — a fresh key would fork fingerprints, and the directory's SplitBrain \
             guard would reject the Finalize anyway."
        );
    }
    tracing::info!(n, genesis_day, to_dkg = ?to_dkg, already_finalized = ?already_finalized, "D5 cold boot: distributed gen-0 DKG per in-window epoch NOT already finalized — no party ever holds any k_e for those…");

    let (dkg_tx, dkg_rx) = dkg;
    let mut channel = KeyringDkgChannel::new(ctx, dkg_tx, dkg_rx);
    let mut shares = BTreeMap::new();
    let mut epoch_sharing = BTreeMap::new();
    for e in to_dkg {
        // Install this round's inbox FIRST, then settle for one phase timeout before
        // dealing. Deals are sent exactly once (dkg phase 1), and back-to-back serialized
        // rounds skew across nodes (each lingers in the previous round's serve-grace a
        // little differently) — a deal that arrives before a peer swapped its inbox would
        // be lost in the stale round's buffers and fail the round. Pre-installing makes
        // the inbox live immediately; the settle lets every peer reach the same point
        // before the fastest node's phase 1 fires. (`keyring::run_round` uses the same
        // idiom — a rollover already due at genesis starts under driver-spawn skew.)
        let (round_tx, round_rx) = channel.round();
        ctx.sleep(Duration::from_secs(cfg.committee.dkg_phase_timeout_secs)).await;
        // A fresh agreement seam per round: each polls its own `key_round(e, 0)` (D1).
        let agreement = FsConsensusAgreement::new(
            fs_handle.clone(),
            ctx.child("boot_agree"),
            Duration::from_secs(cfg.committee.boot_agreement_timeout_secs),
        );
        let share = dkg_run(
            round_tx,
            round_rx,
            ctx.child("dkg"),
            node_key.clone(),
            node_set.clone(),
            node_set.clone(),
            None,
            fp_types::key_round(e, 0),
            P2P_NAMESPACE.to_vec(),
            None,
            Duration::from_secs(cfg.committee.dkg_phase_timeout_secs),
            agreement,
        )
        .await
        .map_err(|err| anyhow::anyhow!("distributed DKG for epoch {e} failed: {err}"))?;
        tracing::info!(epoch = e, "gen-0 DKG complete");
        epoch_sharing.insert(e, (0u32, share.sharing.clone()));
        shares.insert(e, share);
    }
    // Every recovered (already-finalized) boot epoch's PUBLIC sharing, at whatever generation
    // the prior run last reshared to — read from the directory, no secret involved.
    for &e in &already_finalized {
        let info = recovered
            .get(e, genesis_day)
            .with_context(|| format!("epoch {e} is in latest_generations() but get() found nothing"))?;
        epoch_sharing.insert(e, (info.generation, info.sharing));
    }

    let next_epoch_floor = boot_epochs.iter().chain(recovered_epochs.iter()).max().map_or(0, |&e| e + 1);
    Ok(BootKeys { shares, epoch_sharing, next_epoch_floor })
}

/// Phase 3b: record ONE epoch's directory THROUGH consensus: submit its generation-0
/// Finalize (called once per FRESHLY-DKG'd boot epoch — each has its own PK_e + window) and
/// return the `(share index, endpoint, node PK)` members list (epoch-invariant, reused by the
/// keyring driver for every later Finalize). It is byte-identical on every node (PK_e + Y_i
/// from the DKG, sorted members, pure window), so the N submissions are command-id-deduped to
/// one; the leader's copy lands, every node applies it, and the finalized (PK_e, committee,
/// window) becomes readable via `FsHandle::epoch_statuses`. The secret share stays local
/// (never in the log). The keyring bridge that consumes these statuses to gate
/// Pending→Live→Expired is step 4.
fn submit_gen0_finalize(
    fs_handle: &FsHandle<Suite>,
    epoch: u32,
    node_set: &Set<PublicKey>,
    endpoint_of: &HashMap<PublicKey, String>,
    sharing: Sharing<Var>,
) -> Vec<(u32, String, PublicKey)> {
    let (opens_day, expires_day) = canonical_window(epoch);
    // Share index i is the sorted position of the node's pubkey in `node_set`, so build the
    // directory members from `node_set` (the sorted committee) paired with each node's
    // published endpoint text + ed25519 p2p key. Deterministic on every process (same set +
    // same endpoint text), so the N identical submissions are command-id-deduped to one. The
    // p2p key + endpoint are what let a light node route to and authenticate committee member i.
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
    fs_handle.submit(FsCommand::Finalize {
        epoch,
        generation: 0,
        opens_day,
        expires_day,
        sharing,
        members: finalize_members.clone(), // reused by the keyring driver for later Finalizes
    });
    tracing::info!(epoch, "submitted generation-0 Finalize — recording the epoch directory through consensus");
    finalize_members
}

/// Phase 3c: serve the GetEpoch directory (spec-0004 §6) so a storage-less light node can
/// fetch any served epoch's (PK_e, committee incl. ed25519 keys, window, sharing) and gather
/// to the committee. The served directory REFRESHES on ANY `(epoch, generation)` change — a
/// reshare bumping a generation OR a rollover finalizing a brand-new epoch — so a light node
/// fetching later always sees the current picture. Actor + channels (the refresh mpsc), not a
/// shared lock. Never aborted.
fn spawn_directory_server(
    ctx: &Ctx,
    handle: FsHandle<Suite>,
    boot_epochs: Vec<u32>,
    boot_start: Instant,
    directory: P2pChannel,
) {
    let (dir_tx, dir_rx) = directory;
    ctx.child("directory").spawn(move |c| async move {
        // Poll until EVERY boot epoch's Finalize is visible (fresh this boot, or already
        // recovered), then snapshot the directory as the initial served record.
        'wait: loop {
            for &e in &boot_epochs {
                if handle.epoch_status(e, canonical_window(e).0).await.is_none() {
                    c.sleep(Duration::from_millis(200)).await;
                    continue 'wait;
                }
            }
            break;
        }
        tracing::info!(epochs = ?boot_epochs, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch directory finalized in the FS log (time-to-directory)");
        let Some(initial) = handle.directory().await else { return };
        // The change-detection snapshot: EVERY epoch's latest generation (not just one
        // epoch's) — a rollover adds a key, a reshare bumps a value; either must refresh.
        let mut last = initial.latest_generations();
        let (mut refresh_tx, refresh_rx) = directory_refresh_channel();
        tracing::info!("serving GetEpoch directory for light nodes (rollover- + reshare-aware)");
        // The refreshing GetEpoch server owns the p2p channels + the refresh inbox.
        drop(c.child("dir_serve").spawn(move |_| {
            directory_serve_refreshing(dir_tx, dir_rx, initial, refresh_rx)
        }));
        // Refresh feed: on each applied-height ping, if any (epoch, latest generation)
        // changed, re-snapshot and hand the fresh directory to the serving actor.
        let Some(mut pings) = handle.subscribe().await else { return };
        while pings.recv().await.is_some() {
            if let Some(dir) = handle.directory().await {
                let now = dir.latest_generations();
                if now != last && refresh_tx.refresh(dir) {
                    last = now;
                }
            }
        }
    });
}

/// The ONE Evaluate plane (phase 4 output).
struct EvalPlane {
    /// The gRPC OPRF backend: front door → in-process gather → p2p `"Q"`/`"S"` to the rest of
    /// the committee, with this host's own shard produced in-process where it holds one.
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    /// The actor's single lifecycle control surface — keyring status verdicts (from the bridge
    /// spawned below) and the keyring driver's `install_generation` / `install_view`. One
    /// identity, one mailbox.
    mailbox: EvalMailbox,
}

/// Phase 4: start this host's ONE Evaluate actor over its ONE `Evaluate` channel, seeded with
/// EVERY in-window epoch's public view (fresh or recovered — `boot.epoch_sharing`), and build
/// the gRPC OPRF backend on top of it.
///
/// The share ring installs ONLY the epochs this host holds a fresh LOCAL share for
/// (`boot.shares`) — a recovered-but-shareless epoch answers no `"Q"` (exactly like a light
/// host, for that one epoch) but the actor still GATHERS/serves compute for it by relaying to
/// whichever committee members still hold live shares. Every ring-held epoch is installed
/// `Pending`; the lifecycle bridge spawned here promotes each from the consensus directory's
/// whole-map verdicts (`opens_day` already past ⇒ Live on the first verdict, D5). The secret
/// shares stay local — only the STATUS is gated on consensus.
///
/// `members` is deterministic: each node's share index is the sorted position of its pubkey
/// in the participant set, so this is identical on every process with no cross-node exchange.
/// The actor retains it, so a rollover/reshare's `install_view` need only carry the new
/// `Sharing`.
#[allow(clippy::too_many_arguments)]
fn spawn_eval_plane(
    ctx: &Ctx,
    cfg: &Config,
    boot_start: Instant,
    me: PublicKey,
    node_set: &Set<PublicKey>,
    boot: &BootKeys,
    seed_epoch: u32,
    seed_sharing: Sharing<Var>,
    need: usize,
    eval: P2pChannel,
    fs_handle: &FsHandle<Suite>,
) -> EvalPlane {
    let active_generations = cfg.dedup.active_generations as usize;
    let mut node = FpNode::<Suite>::with_generations_retained(active_generations);
    for (&e, share) in &boot.shares {
        node.install_epoch(e, 0, share.share.clone(), EpochStatus::Pending);
    }
    let members: Vec<(PublicKey, u32)> =
        node_set.iter().cloned().enumerate().map(|(i, pk)| (pk, i as u32)).collect();
    // The erased-share feed: `eval_serve` forwards each `(epoch, node_id)` a verdict erases;
    // the ack task below turns each into a consensus `DestructionAck`.
    let (erased_tx, mut erased_rx) = futures::channel::mpsc::unbounded();
    let (ev_tx, ev_rx) = eval;
    // The actor owns the receiver, the share ring, the epoch/generation views and the round
    // table — no lock, no `Arc<Mutex>`. It runs on a cooperative worker and offloads every
    // CPU-bound step (`"Q"` decode+eval, shard verifies, the combined-σ verify) to the
    // blocking pool, so it stays free to route the `"S"` frames its own in-flight rounds are
    // waiting on. Seeded with `seed_epoch`'s view; every other boot epoch is installed below.
    let (mailbox, combine) = eval_spawn(
        ctx.child("eval"),
        ev_tx,
        ev_rx,
        me,
        node,
        seed_epoch,
        seed_sharing,
        members,
        need,
        Duration::from_millis(cfg.committee.combine_timeout_ms),
        active_generations, // the SAME N as the FS directory + node ring (all three aligned)
        erased_tx,
    );
    for (&e, &(generation, ref sharing)) in &boot.epoch_sharing {
        if e != seed_epoch {
            mailbox.install_view(e, generation, sharing.clone());
        }
    }
    // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
    // returns, so one backend serves every epoch this host's actor holds a view for.
    let backend = DirectGateway::new(combine);

    // The DestructionAck submitter (S4 §5.4): each erased share is confirmed THROUGH
    // consensus, so once ≥ quorum distinct nodes ack, the epoch's key is provably destroyed.
    {
        use futures::StreamExt as _;
        let handle = fs_handle.clone();
        ctx.child("destruction_ack").spawn(move |_| async move {
            while let Some((epoch, node_id)) = erased_rx.next().await {
                tracing::info!(epoch, node_id, "share erased — submitting DestructionAck");
                handle.submit(FsCommand::DestructionAck { epoch, node_id });
            }
        });
    }

    // The keyring lifecycle bridge: on each finalized-height ping, read EVERY finalized
    // epoch's directory status as of that height's day and feed the WHOLE MAP to the actor
    // (Pending→Live at window open; Expired erases the share — S4). A held epoch missing
    // from the map stays Pending (D4), so until its Finalize lands nothing is demoted.
    {
        let handle = fs_handle.clone();
        let anchor = TimeAnchor::new(cfg.dedup.genesis_secs, cfg.dedup.block_interval_secs);
        let status_mailbox = mailbox.clone();
        ctx.child("lifecycle").spawn(move |_| async move {
            let Some(mut pings) = handle.subscribe().await else {
                tracing::warn!("lifecycle bridge: FS plane closed before subscribe");
                return;
            };
            let mut logged_live = false;
            // Retired-once tracking: `apply_statuses` erases the SHARE on every Expired
            // verdict (idempotently, since it's re-sent per ping), but the actor's public
            // VIEW must be dropped too so a combine round fails fast with `UnknownEpoch`
            // instead of a slow "not enough shards" timeout — see `EvalMailbox::retire_epoch`.
            let mut retired = std::collections::BTreeSet::new();
            while let Some(h) = pings.recv().await {
                let day = anchor.current_day(h);
                let Some(verdicts) = handle.epoch_statuses(day).await else {
                    tracing::warn!(height = h, "lifecycle bridge: FS actor closed mid-ping — no more verdicts");
                    break;
                };
                if verdicts.is_empty() {
                    continue; // nothing finalized yet — the actor stays Pending
                }
                if !logged_live && verdicts.get(&seed_epoch) == Some(&EpochStatus::Live) {
                    tracing::info!(epoch = seed_epoch, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch went Live (time-to-Live — node now serves Evaluate)");
                    logged_live = true;
                }
                for (&epoch, &status) in &verdicts {
                    if status == EpochStatus::Expired && retired.insert(epoch) {
                        tracing::info!(epoch, "epoch expired — retiring its view (UnknownEpoch from now on)");
                        status_mailbox.retire_epoch(epoch);
                    }
                }
                status_mailbox.apply_statuses(verdicts);
            }
            tracing::warn!("lifecycle bridge: applied-height ping stream ended");
        });
    }
    EvalPlane { backend, mailbox }
}

#[cfg(test)]
mod tests {
    use super::{in_window_epochs, partition_boot_epochs};
    use std::collections::BTreeSet;

    /// The D5 boot-set boundary math: `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}`
    /// with `L = 7`, `W = 21` — window edges are INCLUSIVE on both sides, and the set
    /// clamps (never underflows) near epoch 0.
    #[test]
    fn in_window_epochs_covers_the_d5_boundaries() {
        // Mid-window: day 25 sits inside epoch 3's week (21..=27); epochs 0..=3 all open.
        assert_eq!(in_window_epochs(25), vec![0, 1, 2, 3]);
        // Exactly on expires_day(0) = 27: epoch 0 is STILL in-window on its last day.
        assert_eq!(in_window_epochs(27), vec![0, 1, 2, 3]);
        // Exactly on opens_day(4) = 28: epoch 4 enters, epoch 0 fell out the day before.
        assert_eq!(in_window_epochs(28), vec![1, 2, 3, 4]);
        // Near epoch 0 the set clamps instead of underflowing (saturating_sub):
        assert_eq!(in_window_epochs(0), vec![0], "genesis day 0 → only epoch 0 exists");
        assert_eq!(in_window_epochs(6), vec![0], "all of week 0 → still only epoch 0");
        assert_eq!(in_window_epochs(7), vec![0, 1], "opens_day(1) → epoch 1 enters");
        assert_eq!(in_window_epochs(20), vec![0, 1, 2], "week 2, clamp still short of 4");
        // Steady state (the production shape): always exactly the last 4 weeks.
        assert_eq!(in_window_epochs(20354), vec![2904, 2905, 2906, 2907]);
    }

    /// The D5-vs-restart partition: an epoch present in the recovered directory is NEVER a
    /// DKG target (it would be rejected as a split brain, or worse fork if it somehow
    /// wasn't) — a fresh deployment (nothing recovered) DKGs everything; a restart DKGs only
    /// what no prior run ever finalized.
    #[test]
    fn partition_boot_epochs_never_redkgs_a_recovered_epoch() {
        let boot = vec![2904u32, 2905, 2906, 2907];

        // Fresh deployment: nothing recovered ⇒ everything goes to DKG.
        let (to_dkg, done) = partition_boot_epochs(&boot, &BTreeSet::new());
        assert_eq!(to_dkg, boot);
        assert!(done.is_empty());

        // A restart shortly after boot: 2904/2905 were finalized by the prior run
        // (recovered), 2906/2907 were not yet reached — only those go to DKG.
        let recovered = BTreeSet::from([2904u32, 2905]);
        let (to_dkg, done) = partition_boot_epochs(&boot, &recovered);
        assert_eq!(to_dkg, vec![2906, 2907]);
        assert_eq!(done, vec![2904, 2905]);

        // A restart long after full service: every boot epoch already recovered ⇒ NOTHING
        // goes to DKG (the empty-`to_dkg` case `next_epoch_floor` exists to make safe).
        let recovered: BTreeSet<u32> = boot.iter().copied().collect();
        let (to_dkg, done) = partition_boot_epochs(&boot, &recovered);
        assert!(to_dkg.is_empty());
        assert_eq!(done, boot);
    }
}
