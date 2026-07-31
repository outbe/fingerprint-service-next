//! # node-full — one FS committee node per process (the deployment target).
//!
//! Runs a **single** node: a real authenticated-p2p peer that participates in the
//! distributed DKG, serves `Evaluate`, runs the always-on dedup Simplex, and exposes
//! the gRPC `FingerprintService` (backed by a co-located gateway). N such processes
//! (indices `0..size`) form the FS — one dedup engine per process, so the always-on
//! dedup path carries **no all-in-one runtime contention**.
//!
//! Identities are derived deterministically from the shared `seed` (draws `0..n` are
//! the node keys, `n..2n` the co-located-gateway keys); each process selects its own
//! by `index`. Share indices are the sorted position of a node's pubkey in the
//! participant set, so every process builds the gateway's committee `members` list
//! identically with no cross-node exchange.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::num::NonZeroU64;
use std::time::{Duration, Instant};

use anyhow::Context as _;
use commonware_consensus::simplex::scheme::ed25519 as ed_scheme;
use commonware_p2p::authenticated::lookup::{self, Network};
use commonware_p2p::{Address, AddressableManager, Receiver as _};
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
    directory_refresh_channel, directory_serve_refreshing, dkg_run, node_control_channel, node_serve,
    DirectGateway, DkgShare, GatewayInstaller, LocalGateway, NodeMailbox,
};
use fp_state::dedup::{DedupConfig as DedupStoreConfig, TimeAnchor};
use fp_state::fs::{FsCommand, FsState};
use fp_state::management::{canonical_window, EPOCH_LEN_DAYS};

use fp_bin::config::Config;
use fp_bin::fs_adapter::FsBackendAdapter;
use fp_bin::init_tracing;
use fp_bin::mesh::{derive_mesh, Mesh};

// Shared p2p namespaces + multiplexed channel ids + framing consts + the OPRF `Suite` alias
// now live in `fp-types` (single source of truth). The "must match `node-light`" invariant
// on the shared channels is now a compile-time fact instead of a hand-kept comment.
use fp_types::{
    Suite, BACKLOG, DEDUP_BACKFILL_CHANNEL, DEDUP_BROADCAST_CHANNEL, DEDUP_CERT_CHANNEL,
    DEDUP_NAMESPACE, DEDUP_RESOLVER_CHANNEL, DEDUP_VOTE_CHANNEL, DIRECTORY_CHANNEL, DKG_CHANNEL,
    DKG_RESHARE_CHANNEL, EVAL_CHANNEL, MAX_MSG, P2P_NAMESPACE,
};

// The DKG/agreement timing knobs live in `committee { … }` config (serde defaults preserve
// the previous constants: dkg_phase 5s / boot_agreement 300s / reshare_agreement 30s).

/// Crossover-grace clamp (wall-clock seconds), applied to the derived `2 × block_interval`:
/// at least 1 s so peers get a real window to install a fresh share before the gateway pins
/// it, and at most 10 s so a compressed-time anchor (test configs set `block_interval_secs`
/// to minutes-or-hours of DAY MATH per block while blocks still land ~1 s apart) can't turn
/// the grace into an hours-long sleep that outlives the epoch being rolled.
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
    //   2. the tokio blocking pool: the gateway/front-door BLS *verifies* (`gather` +
    //      `DirectGateway`, now `.shared(true)`), `node_serve`'s decode+eval, and storage I/O —
    //      CPU-bound work kept OFF the cooperative workers so it can't stall the Simplex timers.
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
    let n = cfg.node.size;
    let me = cfg.node.index;
    let epoch = cfg.node.epoch;
    let quotas = ChannelQuotas::new();

    // ----- 1. Deterministic identities + mesh — the ONE shared derivation (`fp_bin::mesh`),
    // so this binary and `node-light` can never diverge on it. -----
    let Mesh { node_keys, gw_keys, node_pks, node_addrs, gw_addrs, mesh, node_set, .. } =
        derive_mesh(cfg.node.seed, n, cfg.node.light_nodes, cfg.node.base_port)?;

    // ----- 2. This node's p2p peer (DKG 0 / Evaluate 1 / management 2-4 / dedup 5-9). -----
    let NodePeer { oracle, dkg, reshare, eval, directory, dedup, handle: node_net_handle } =
        start_node_peer(&ctx, node_keys[me].clone(), node_addrs[me], mesh.clone(), &quotas);

    // ----- 3. This node's co-located gateway peer (Evaluate 1) — its own identity/address. -----
    let GatewayPeer { eval: gw_eval, handle: gw_net_handle } =
        start_gateway_peer(&ctx, gw_keys[me].clone(), gw_addrs[me], mesh, &quotas);
    let net_handles: Vec<Handle<()>> = vec![node_net_handle, gw_net_handle];
    tracing::info!(node = me, n, addr = %node_addrs[me], gateway = %gw_addrs[me], boot_ms = boot_start.elapsed().as_millis() as u64, "node-full peer up");

    // ----- 4. Wait for the mesh, then run the D5 cold boot: one serialized gen-0 DKG per
    // epoch whose serving window is open at genesis day — the current week + up to 3 past
    // weeks — so settlements up to 21 days back are servable from first deployment (each
    // agreed through the always-on FS Simplex). -----
    ctx.sleep(Duration::from_secs(cfg.committee.mesh_warmup_secs)).await;
    let FsRuntime { handle: fs_handle, engine_handles: fs_engine_handles } =
        start_fs_engine(&ctx, &cfg, node_keys[me].clone(), node_pks[me].clone(), &node_set, oracle, dedup).await?;
    let boot_shares = run_boot_dkg(&ctx, &cfg, node_keys[me].clone(), &node_set, &fs_handle, dkg).await?;

    // `node.epoch` is bootstrap-only (validated in-window at load): the SERVED set is the
    // derived in-window set. Its share seeds the gateway; the rest ride the installer.
    let my_share =
        boot_shares.get(&epoch).context("node.epoch missing from the derived in-window boot set")?;
    let sharing = my_share.sharing.clone();
    let need = sharing.required::<N3f1>() as usize;
    tracing::info!(
        n, t = need, epochs = ?boot_shares.keys().collect::<Vec<_>>(),
        boot_ms = boot_start.elapsed().as_millis() as u64,
        "boot DKGs complete — every in-window PK_e agreed; no party held any k_e (time-to-DKG-complete)"
    );

    // ----- 4b. Record every boot epoch's directory THROUGH consensus (gen-0 Finalizes). -----
    let mut gen0_members = Vec::new();
    for (&e, share) in &boot_shares {
        // The members list is epoch-invariant (same committee); keep one copy for the driver.
        gen0_members =
            submit_gen0_finalize(&fs_handle, e, &node_set, &node_pks, &node_addrs, share.sharing.clone());
    }

    // ----- 4c. Serve the GetEpoch directory for light nodes (rollover- + reshare-aware). -----
    spawn_directory_server(&ctx, fs_handle.clone(), boot_shares.keys().copied().collect(), boot_start, directory);

    // ----- 5. This node's co-located gateway (the gRPC OPRF backend). Built BEFORE the
    // node/lifecycle actors: the multi-epoch lifecycle bridge retires expired epochs from
    // the gateway, so it needs the installer up front. The seed epoch is `node.epoch`; every
    // other boot epoch's gen-0 view is fed through the installer (same path a rollover uses). -----
    let GatewayFrontend { backend, installer: gateway_installer, members } =
        build_gateway(&ctx, &cfg, &node_set, sharing, need, gw_eval);
    for (&e, share) in &boot_shares {
        if e != epoch {
            gateway_installer.install_generation(e, 0, share.sharing.clone(), members.clone());
        }
    }

    // ----- 5b. Serve Evaluate with EVERY boot epoch's DKG share + the keyring lifecycle
    // bridge. All install Pending; the first whole-map verdict flips the past epochs
    // directly Live (their opens_day has passed — D5). -----
    let keyring_control_tx = spawn_node_and_lifecycle(
        &ctx,
        &cfg,
        boot_start,
        &boot_shares,
        eval,
        &fs_handle,
        gateway_installer.clone(),
    );

    // ----- 6. (The dedup plane is now the unified FS engine, already started above.) -----

    // ----- 7b. The keyring driver: automatic epoch ROLLOVER (a fresh k_{e+1} DKG,
    // `rollover_lead_days` ahead of each week's opens_day; 0 = kill switch) + the per-epoch
    // proactive RESHARE (`R = reshare_interval_blocks` cadence; 0 = disabled), strictly
    // serialized over the ONE always-on FS engine (never a per-epoch engine). Every trigger
    // is a pure function of finalized height via the TimeAnchor. The crossover grace lets
    // peers install their rings before this node publishes the gateway view; it is CLAMPED
    // so a compressed-time anchor (block_interval_secs ≫ the real ~1 s block cadence) can't
    // turn it into an hours-long wall-clock sleep. -----
    {
        let params = KeyringParams {
            my_key: node_keys[me].clone(),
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
            gateway_members: members,
        };
        let handle = fs_handle.clone();
        let (keyring_tx, keyring_rx) = reshare;
        ctx.child("keyring").spawn(move |c| {
            run_keyring_driver(
                c, handle, keyring_tx, keyring_rx, keyring_control_tx, gateway_installer, params, boot_shares,
            )
        });
    }

    // ----- 8. The gRPC front door: v1 compute-only + v2 dedup/seal, one shared backend. -----
    let schemes = cfg.fingerprint.scheme_policy()?;
    tracing::info!(listen = %cfg.grpc.listen, dedup = cfg.dedup.enabled, financial_institution_id_schemes = %schemes, boot_ms = boot_start.elapsed().as_millis() as u64, "node-full ready — serving FingerprintService v1+v2");
    let compute = ComputeService::new(backend).with_scheme_policy(schemes.clone());
    let fingerprint =
        FingerprintService::from_arc(compute.oprf(), FsBackendAdapter::new(fs_handle.clone(), cfg.dedup.enabled))
            .with_scheme_policy(schemes);
    let result = fp_grpc::serve(cfg.grpc.listen, compute, fingerprint).await;
    drop(net_handles); // keep the p2p peers alive until the server returns
    drop(fs_engine_handles); // and the always-on FS engine
    result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
}

/// Differentiated per-channel quotas — the shared `fp_types::*_QUOTA_PER_S` values (single
/// source of truth with `node-light`), alto validator/main.rs style: the request-driven DKG
/// and the hot OPRF Evaluate path stay high; the always-on FS-consensus channels get lower
/// steady quotas so a flood on one channel can't starve the Simplex timers.
struct ChannelQuotas {
    /// Gen-0 DKG + the recurring reshare channel (both request-driven).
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
    /// Gen-0 DKG channel (consumed once by `dkg_run`).
    dkg: P2pChannel,
    /// Persistent proactive-reshare channel — owned by the reshare driver for the process lifetime.
    reshare: P2pChannel,
    /// OPRF Evaluate channel — this node's `node_serve` side.
    eval: P2pChannel,
    /// GetEpoch directory channel.
    directory: P2pChannel,
    /// The dedup-plane channels for the unified FS engine.
    dedup: DedupChannels,
    /// The running network task (keep alive until shutdown).
    handle: Handle<()>,
}

/// Phase 2: bring up this node's p2p peer (DKG 0 / Evaluate 1 / management 2-4 / dedup 5-9)
/// and register every channel it owns, then start the network.
fn start_node_peer(
    ctx: &Ctx,
    key: PrivateKey,
    addr: SocketAddr,
    mesh: Map<PublicKey, Address>,
    quotas: &ChannelQuotas,
) -> NodePeer {
    let node_cfg = lookup::Config::local(key, P2P_NAMESPACE, addr, MAX_MSG);
    let (mut node_net, mut node_oracle) = Network::new(ctx.child("node_net"), node_cfg);
    let _ = node_oracle.track(0, mesh);
    let dkg = node_net.register(DKG_CHANNEL, quotas.dkg, BACKLOG);
    // Dedicated, persistent channel for the recurring proactive reshare (the gen-0 `DKG_CHANNEL`
    // receiver is consumed once). The reshare driver owns these for the process lifetime.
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
    NodePeer { oracle: node_oracle, dkg, reshare, eval, directory, dedup, handle }
}

/// The running co-located gateway peer (phase 3 output).
struct GatewayPeer {
    /// OPRF Evaluate channel — the gateway's fan-out side.
    eval: P2pChannel,
    /// The running network task (keep alive until shutdown).
    handle: Handle<()>,
}

/// Phase 3: bring up this node's co-located gateway peer (Evaluate 1) — its own
/// identity/address — plus the consensus-broadcast drains, then start the network.
fn start_gateway_peer(
    ctx: &Ctx,
    key: PrivateKey,
    addr: SocketAddr,
    mesh: Map<PublicKey, Address>,
    quotas: &ChannelQuotas,
) -> GatewayPeer {
    let gw_cfg = lookup::Config::local(key, P2P_NAMESPACE, addr, MAX_MSG);
    let (mut gw_net, mut gw_oracle) = Network::new(ctx.child("gw_net"), gw_cfg);
    let _ = gw_oracle.track(0, mesh);
    let eval = gw_net.register(EVAL_CHANNEL, quotas.eval, BACKLOG);
    // The co-located gateway identity shares the ONE authenticated mesh with the node
    // identities (`gw_oracle.track(0, mesh)` above tracks all 2n peers), so `node_net`'s
    // always-on Simplex consensus BROADCASTS — votes (ch 5), certs (ch 6) and buffered blocks
    // (ch 9), each emitted with `Recipients::All` (→ every *connected* peer, gateways included)
    // — are also delivered to this gateway peer. `gw_net` otherwise registers only EVAL (ch 1),
    // so commonware rejects each stray consensus frame as `InvalidChannel` and TEARS DOWN the
    // whole connection — including the EVAL link the gateway needs to fan `Q` out to that node.
    // That teardown/re-dial churn is exactly the observed "gateway reaches only 1-2 of 5 nodes
    // per round → 0 tx/s". Registering those three `Recipients::All` channels as no-op DRAIN
    // sinks lets the stray frame be discarded instead of killing the link, so the EVAL
    // connection stays up. (Resolver/backfill/DKG/directory traffic is addressed to specific
    // NODE pubkeys via `Recipients::One`/`Some`, never the gateway identity, so it never reaches
    // `gw_net` and needs no drain.) The drains are actors owning their own receiver — no shared
    // state — and exit when the network stops (`recv` errors).
    for (label, channel, quota) in [
        ("gw_drain_vote", DEDUP_VOTE_CHANNEL, quotas.vote),
        ("gw_drain_cert", DEDUP_CERT_CHANNEL, quotas.cert),
        ("gw_drain_bcast", DEDUP_BROADCAST_CHANNEL, quotas.broadcast),
    ] {
        let (_drain_tx, mut drain_rx) = gw_net.register(channel, quota, BACKLOG);
        ctx.child(label).spawn(move |_| async move {
            while drain_rx.recv().await.is_ok() {}
        });
    }
    GatewayPeer { eval, handle: gw_net.start() }
}

/// The always-on unified FS runtime (phase 4 output).
struct FsRuntime {
    /// Mailbox to the running engine (submit / subscribe / epoch_status / directory).
    handle: FsHandle<Suite>,
    /// The engine's spawned tasks (keep alive; never abort).
    engine_handles: Vec<Handle<()>>,
}

/// Start the always-on UNIFIED FS engine BEFORE the DKG — the agreement seam blocks on
/// it — replacing BOTH the transient mgmt engine and the separate dedup engine (one
/// plane on channels 5-9 / DEDUP_NAMESPACE). Never aborted.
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
    // the node share-ring (`FpNode::with_generations_retained`, §5), and the gateway's pinned-
    // generation window (`LocalGateway::new`, §7). Kept aligned so the reshare crossover holds.
    let active_generations = cfg.dedup.active_generations as usize;
    let scheme_fs = ed_scheme::Scheme::signer(DEDUP_NAMESPACE, node_set.clone(), node_key)
        .ok_or_else(|| anyhow::anyhow!("node {me} is not in the FS participant set"))?;
    let fs_state = FsState::<Suite, _>::with_keep_generations(
        ctx.child("fs_state"),
        DedupStoreConfig::new(anchor, format!("fs-st-{me}")),
        active_generations,
    );
    let fs_engine = FsEngine::new(
        ctx.child("fs"),
        node_pk,
        scheme_fs,
        fs_state,
        oracle.clone(), // Provider — marshal peer discovery / broadcast recipients
        oracle,         // Blocker — resolver
        blocks_per_epoch,
        format!("fs-{me}"),
        dedup.backfill, // marshal backfill resolver channel (consumed at assembly)
    )
    .await;
    // Canonical alto start ordering (buffer → marshal → application → consensus) is inside
    // `start`; the four runtime channels are the Simplex vote/cert/resolver + block broadcast.
    let (handle, engine_handles) =
        fs_engine.start(dedup.vote, dedup.cert, dedup.resolver, dedup.broadcast);
    Ok(FsRuntime { handle, engine_handles })
}

/// The D5 cold-boot set: every epoch whose serving window is open at `genesis_day` —
/// `{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}`. With `W = 21` this is always the
/// current week plus the 3 preceding ones (clamped near epoch 0), so settlements up to 21
/// days in the past are servable from the very first deployment.
fn in_window_epochs(genesis_day: u64) -> Vec<u32> {
    let newest = (genesis_day / EPOCH_LEN_DAYS) as u32;
    (newest.saturating_sub(3)..=newest)
        .filter(|&e| {
            let (opens, expires) = canonical_window(e);
            opens <= genesis_day && genesis_day <= expires
        })
        .collect()
}

/// Phase 4 (D5 cold boot): run one **serialized** distributed generation-0 DKG per
/// in-window epoch over p2p — each agreed through the always-on FS consensus — and return
/// this node's shares, keyed by epoch. Every epoch gets its own fresh random `k_e`
/// (distinct `PK_e` per week). Serialization matters twice: `dkg_run` consumes its receiver
/// per round (the [`KeyringDkgChannel`] hands each round a fresh one over the SINGLE
/// `DKG_CHANNEL` registration), and every node runs the same epochs in the same ascending
/// order, so the rounds line up across the committee.
///
/// This runs only on a FRESH deployment (no fingerprints exist for the past epochs yet, so
/// their fresh keys can't fork anything). An epoch that ever had a key must never be
/// re-DKG'd — the directory's SplitBrain guard rejects the Finalize as the backstop.
async fn run_boot_dkg(
    ctx: &Ctx,
    cfg: &Config,
    node_key: PrivateKey,
    node_set: &Set<PublicKey>,
    fs_handle: &FsHandle<Suite>,
    dkg: P2pChannel,
) -> anyhow::Result<BTreeMap<u32, DkgShare>> {
    let n = cfg.node.size;
    let genesis_day = cfg.dedup.genesis_secs / 86_400;
    let boot_epochs = in_window_epochs(genesis_day);
    tracing::info!(n, genesis_day, epochs = ?boot_epochs, "cold boot: distributed gen-0 DKG per in-window epoch — no party ever holds any k_e…");

    let (dkg_tx, dkg_rx) = dkg;
    let mut channel = KeyringDkgChannel::new(ctx, dkg_tx, dkg_rx);
    let mut shares = BTreeMap::new();
    for e in boot_epochs {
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
        shares.insert(e, share);
    }
    Ok(shares)
}

/// Phase 4b: record ONE epoch's directory THROUGH consensus: submit its generation-0
/// Finalize (called once per boot epoch — each has its own PK_e + window) and return the
/// `(share index, endpoint, node PK)` members list (epoch-invariant, reused by the keyring
/// driver for every later Finalize). It is
/// byte-identical on every node (PK_e + Y_i from the DKG, sorted members, pure window),
/// so the N submissions are command-id-deduped to one; the leader's copy lands, every node
/// applies it, and the finalized (PK_e, committee, window) becomes readable via
/// `FsHandle::epoch_statuses`. The secret share stays local (never in the log). The keyring
/// bridge that consumes these statuses to gate Pending→Live→Expired is step 5b.
fn submit_gen0_finalize(
    fs_handle: &FsHandle<Suite>,
    epoch: u32,
    node_set: &Set<PublicKey>,
    node_pks: &[PublicKey],
    node_addrs: &[SocketAddr],
    sharing: Sharing<Var>,
) -> Vec<(u32, String, PublicKey)> {
    let (opens_day, expires_day) = canonical_window(epoch);
    // Share index i is the sorted position of the node's pubkey in `node_set`, so build the
    // directory members from `node_set` (not `node_addrs`, which is unsorted) paired with each
    // node's address + ed25519 p2p key. Deterministic on every process (same set + addresses),
    // so the N identical submissions are command-id-deduped to one. The p2p key + endpoint are
    // what let a light node route to and authenticate committee member i.
    let addr_of: HashMap<PublicKey, SocketAddr> =
        node_pks.iter().cloned().zip(node_addrs.iter().cloned()).collect();
    let finalize_members: Vec<(u32, String, PublicKey)> = node_set
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, pk)| {
            let addr = addr_of.get(&pk).copied().expect("every node pubkey has an address");
            (i as u32, addr.to_string(), pk)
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

/// Phase 4c: serve the GetEpoch directory (spec-0004 §6) so a storage-less light node can
/// fetch any served epoch's (PK_e, committee incl. ed25519 keys, window, sharing) and
/// gateway to the committee. The served directory REFRESHES on ANY `(epoch, generation)`
/// change — a reshare bumping a generation OR a rollover finalizing a brand-new epoch — so
/// a light node fetching later always sees the current picture. Actor + channels (the
/// refresh mpsc), not a shared lock. Never aborted.
fn spawn_directory_server(
    ctx: &Ctx,
    handle: FsHandle<Suite>,
    boot_epochs: Vec<u32>,
    boot_start: Instant,
    directory: P2pChannel,
) {
    let (dir_tx, dir_rx) = directory;
    ctx.child("directory").spawn(move |c| async move {
        // Poll until EVERY boot epoch's gen-0 Finalize lands, then snapshot the directory
        // as the initial served record (a light node may legitimately ask for any of them).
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

/// Phase 5b: serve Evaluate with EVERY boot epoch's DKG share. All install `Pending`; the
/// lifecycle bridge spawned here drives Pending→Live→Expired from the consensus directory's
/// whole-map verdicts — a past epoch (opens_day already behind us) flips directly Live on
/// the first verdict (D5). The secret shares stay local — only the STATUS is gated on
/// consensus. Returns the second control sender, for the keyring driver.
fn spawn_node_and_lifecycle(
    ctx: &Ctx,
    cfg: &Config,
    boot_start: Instant,
    boot_shares: &BTreeMap<u32, DkgShare>,
    eval: P2pChannel,
    fs_handle: &FsHandle<Suite>,
    gateway_installer: GatewayInstaller,
) -> NodeMailbox {
    let epoch = cfg.node.epoch;
    let active_generations = cfg.dedup.active_generations as usize;
    let mut node = FpNode::<Suite>::with_generations_retained(active_generations);
    for (&e, share) in boot_shares {
        node.install_epoch(e, 0, share.share.clone(), EpochStatus::Pending);
    }
    let (mut control_tx, control_rx) = node_control_channel();
    // A second sender for the keyring driver: it installs each new share RELIABLY (awaiting
    // capacity), unlike the idempotent, lossy status verdicts the lifecycle bridge sends.
    let keyring_control_tx = control_tx.clone();
    // The erased-share feed: `node_serve` forwards each `(epoch, node_id)` a verdict erased;
    // the ack task below turns each into a consensus `DestructionAck`.
    let (erased_tx, mut erased_rx) = futures::channel::mpsc::unbounded();
    // `.shared(true)`: node_serve does CPU-bound blocking work per request (the parallel
    // decode+eval), so run it on the runtime's blocking pool rather than a cooperative
    // worker — it must not park a worker that also drives consensus/gRPC. The node ACTOR
    // owns its keys and applies status verdicts from its own loop (no shared lock).
    let (ev_tx, ev_rx) = eval;
    ctx.child("node").shared(true).spawn(move |_| node_serve(ev_tx, ev_rx, node, control_rx, erased_tx));
    // The DestructionAck submitter (S4 §5.4): each erased share is confirmed THROUGH
    // consensus, so once ≥ quorum distinct nodes ack, the epoch's key is provably
    // destroyed. The command existed on the wire before but was never submitted.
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
    // epoch's directory status as of that height's day and feed the WHOLE MAP to the node
    // actor (Pending→Live at window open; Expired erases the share — S4). A held epoch
    // missing from the map stays Pending (D4), so until its Finalize lands nothing is
    // demoted. Epochs that newly flip Expired are also RETIRED from the gateway, so combine
    // rounds for them fail UnknownEpoch instead of gathering from erased rings.
    {
        let handle = fs_handle.clone();
        let anchor = TimeAnchor::new(cfg.dedup.genesis_secs, cfg.dedup.block_interval_secs);
        ctx.child("lifecycle").spawn(move |_| async move {
            let Some(mut pings) = handle.subscribe().await else {
                tracing::warn!("lifecycle bridge: FS plane closed before subscribe");
                return;
            };
            let mut logged_live = false;
            let mut retired: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
            while let Some(h) = pings.recv().await {
                let day = anchor.current_day(h);
                let Some(verdicts) = handle.epoch_statuses(day).await else {
                    tracing::warn!(height = h, "lifecycle bridge: FS actor closed mid-ping — no more verdicts");
                    break;
                };
                if verdicts.is_empty() {
                    continue; // nothing finalized yet — the node stays Pending
                }
                if !logged_live && verdicts.get(&epoch) == Some(&EpochStatus::Live) {
                    tracing::info!(epoch, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch went Live (time-to-Live — node now serves Evaluate)");
                    logged_live = true;
                }
                // Retire NEWLY-expired epochs from the gateway (idempotent, but tracked so
                // the log isn't spammed every ping while the tombstone persists).
                for (&e, &status) in &verdicts {
                    if status == EpochStatus::Expired && retired.insert(e) {
                        tracing::info!(epoch = e, day, "epoch expired — retiring from the gateway");
                        gateway_installer.retire_epoch(e);
                    }
                }
                control_tx.apply_statuses(verdicts);
            }
            tracing::warn!("lifecycle bridge: applied-height ping stream ended");
        });
    }
    keyring_control_tx
}

/// The co-located gateway front end (phase 7 output).
struct GatewayFrontend {
    /// The gRPC OPRF backend: front door → in-process gateway → p2p to the nodes.
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    /// Handle to roll the gateway's pinned generation to `g+1` after a reshare (the gateway
    /// itself is moved into the gRPC backend).
    installer: GatewayInstaller,
    /// `(node PK, share index)` — deterministic on every process; reused by the reshare
    /// driver to roll the gateway's pinned generation.
    members: Vec<(PublicKey, u32)>,
}

/// Phase 7: this node's co-located gateway. `members` is deterministic: each node's
/// share index is the sorted position of its pubkey in the participant set, so this
/// is identical on every process with no cross-node exchange.
fn build_gateway(
    ctx: &Ctx,
    cfg: &Config,
    node_set: &Set<PublicKey>,
    sharing: Sharing<Var>,
    need: usize,
    gw_eval: P2pChannel,
) -> GatewayFrontend {
    let epoch = cfg.node.epoch;
    let active_generations = cfg.dedup.active_generations as usize;
    let members: Vec<(PublicKey, u32)> =
        node_set.iter().cloned().enumerate().map(|(i, pk)| (pk, i as u32)).collect();
    let (gw_tx, gw_rx) = gw_eval;
    let gateway = LocalGateway::new(
        ctx.child("gateway"),
        gw_tx,
        gw_rx,
        epoch, // the seed epoch's gen-0 view; further epochs arrive via the installer
        sharing,
        members.clone(), // reused by the reshare driver to roll the gateway's pinned generation
        need,
        Duration::from_millis(cfg.committee.combine_timeout_ms),
        active_generations, // the SAME N as the FS directory + node ring (all three aligned)
    );
    let installer = gateway.installer();
    // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
    // returns, so one backend serves every epoch the gateway holds.
    let backend = DirectGateway::new(gateway);
    GatewayFrontend { backend, installer, members }
}

#[cfg(test)]
mod tests {
    use super::in_window_epochs;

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
}
