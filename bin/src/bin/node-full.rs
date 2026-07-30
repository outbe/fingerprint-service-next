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
//! Identities are derived deterministically from the shared `seed` (draws `0..n` are the
//! node keys, `n..n+light` the light-node slots); each process selects its own by
//! `index`. Share indices are the sorted position of a node's pubkey in the participant
//! set, so every process builds the committee `members` list identically with no
//! cross-node exchange.

use std::collections::HashMap;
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
use fp_consensus::marshal::{FsEngine, FsHandle};
use fp_consensus::reshare::{run_reshare_driver, ReshareParams};
use fp_core::ed25519::{PrivateKey, PublicKey};
use fp_core::{EpochStatus, FpSuite, GroupKey, N3f1, Share, Sharing};
use fp_grpc::{ComputeService, FingerprintService};
use fp_node::FpNode;
use fp_p2p::{
    directory_refresh_channel, directory_serve_refreshing, dkg_run, eval_spawn, DirectGateway, DkgShare, EvalMailbox,
};
use fp_state::dedup::{DedupConfig as DedupStoreConfig, TimeAnchor};
use fp_state::fs::{FsCommand, FsState, MgmtRestore};
use fp_state::management::canonical_window;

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
    DKG_RESHARE_CHANNEL, EVAL_CHANNEL, MAX_MSG, P2P_NAMESPACE,
};

// The DKG/agreement timing knobs live in `committee { … }` config (serde defaults preserve
// the previous constants: dkg_phase 5s / boot_agreement 300s / reshare_agreement 30s).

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
    let NodePeer { oracle, dkg, reshare, eval, directory, dedup, handle: node_net_handle } =
        start_node_peer(&ctx, my_key.clone(), listen, p2p, mesh, &quotas);
    let net_handles: Vec<Handle<()>> = vec![node_net_handle];
    // `pk` is what identifies this process in mesh mode: `node` is only its storage index there,
    // so the public key is the field an operator matches against a `mesh.committee_peers` entry.
    tracing::info!(node = me, pk = %my_pk, n, addr = %listen, boot_ms = boot_start.elapsed().as_millis() as u64, "node-full peer up");

    // ----- 3. Wait for the mesh, then run the distributed DKG (agreed through the
    // management Simplex, then stopped). -----
    ctx.sleep(Duration::from_secs(cfg.committee.mesh_warmup_secs)).await;
    let FsRuntime { handle: fs_handle, engine_handles: fs_engine_handles } =
        start_fs_engine(&ctx, &cfg, my_key.clone(), my_pk.clone(), &node_set, oracle, dedup).await?;
    let my_share = run_boot_dkg(&ctx, &cfg, my_key.clone(), &node_set, &fs_handle, dkg).await?;

    let sharing = my_share.sharing.clone();
    let pk_e = *sharing.public();
    let need = sharing.required::<N3f1>() as usize;
    tracing::info!(n, t = need, epoch, boot_ms = boot_start.elapsed().as_millis() as u64, "DKG complete — PK_e agreed; no party held k_e (time-to-DKG-complete)");

    // ----- 3b. Record the epoch directory THROUGH consensus (a generation-0 Finalize). -----
    let gen0 = submit_gen0_finalize(&fs_handle, epoch, &node_set, &endpoint_of, sharing.clone());

    // ----- 3c. Serve the GetEpoch directory for light nodes (reshare-aware). -----
    spawn_directory_server(&ctx, fs_handle.clone(), epoch, gen0.opens_day, boot_start, directory);

    // ----- 4. The ONE Evaluate plane: the merged actor (answers peers' `"Q"` with THIS node's
    // DKG share, and gathers this host's own rounds — contributing its own shard in-process),
    // the keyring lifecycle bridge, and the gRPC OPRF backend over it. -----
    let EvalPlane { backend, mailbox } = spawn_eval_plane(
        &ctx, &cfg, boot_start, my_pk.clone(), my_share.share.clone(), &node_set, sharing,
        pk_e, need, eval, &fs_handle,
    );

    // ----- 5. The proactive-reshare driver (Stage 5). With `R = reshare_interval_blocks > 0`
    // it drives generation `g+1` at each `R`-block boundary — same `k_e`/`PK_e`/`F`, refreshed
    // shares — over the ONE always-on FS engine (never a per-epoch engine). Inert when `R = 0`.
    // It installs `g+1` into this host's ring first, then — after the crossover grace, by which
    // point its peers have installed theirs — rolls the generation this host's gathers PIN, so
    // a pinned-generation gather always finds ≥ t answerers (N ≥ 2 keeps `g` serving
    // throughout). Both steps go to the one `EvalMailbox`. Its DKG crypto runs on the blocking
    // pool (inside the driver). -----
    {
        let params = ReshareParams {
            my_key: my_key.clone(),
            node_set: node_set.clone(),
            namespace: P2P_NAMESPACE.to_vec(),
            phase_timeout: Duration::from_secs(cfg.committee.dkg_phase_timeout_secs),
            agreement_timeout: Duration::from_secs(cfg.committee.reshare_agreement_timeout_secs),
            crossover_grace: Duration::from_secs((cfg.dedup.block_interval_secs * 2).max(1)),
            epoch,
            reshare_interval_blocks: cfg.dedup.reshare_interval_blocks,
            finalize_members: gen0.members,
            window: (gen0.opens_day, gen0.expires_day),
        };
        let handle = fs_handle.clone();
        let (reshare_tx, reshare_rx) = reshare;
        ctx.child("reshare").spawn(move |c| {
            run_reshare_driver(c, handle, reshare_tx, reshare_rx, mailbox, params, my_share)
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
    /// OPRF Evaluate channel — the merged actor's ONE channel (`"Q"`, `"S"` and `"C"`).
    eval: P2pChannel,
    /// GetEpoch directory channel.
    directory: P2pChannel,
    /// The dedup-plane channels for the unified FS engine.
    dedup: DedupChannels,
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
    // `MgmtRestore::Skip`: the management snapshot is written every commit, but this binary does
    // not read it back yet. It re-runs the gen-0 DKG unconditionally and never persists its share,
    // so a restored directory would hold the previous run's sharing while the fresh DKG produces a
    // different one — the `Finalize` is rejected as a split brain and the node comes up stuck
    // instead of merely empty. Flipping this to `Restore` is the last step of making the share
    // durable, not a separate decision.
    let fs_engine = FsEngine::new(
        ctx.child("fs"),
        node_pk,
        scheme_fs,
        fs_state,
        MgmtRestore::Skip, // see the note above: written, not yet read back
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

/// Phase 3: run the distributed generation-0 DKG over p2p, agreed through the always-on FS
/// consensus (the boot agreement seam), and return this node's share.
async fn run_boot_dkg(
    ctx: &Ctx,
    cfg: &Config,
    node_key: PrivateKey,
    node_set: &Set<PublicKey>,
    fs_handle: &FsHandle<Suite>,
    dkg: P2pChannel,
) -> anyhow::Result<DkgShare> {
    // The committee size is the participant set — the same number in both addressing modes.
    let n = node_set.len();
    let agreement =
        FsConsensusAgreement::new(
        fs_handle.clone(),
        ctx.child("boot_agree"),
        Duration::from_secs(cfg.committee.boot_agreement_timeout_secs),
    );

    tracing::info!(n, "running distributed DKG over p2p — no party ever holds k_e…");
    let (dkg_tx, dkg_rx) = dkg;
    dkg_run(
        dkg_tx,
        dkg_rx,
        ctx.child("dkg"),
        node_key,
        node_set.clone(),
        node_set.clone(),
        None,
        0,
        P2P_NAMESPACE.to_vec(),
        None,
        Duration::from_secs(cfg.committee.dkg_phase_timeout_secs),
        agreement,
    )
    .await
    .map_err(|e| anyhow::anyhow!("distributed DKG failed: {e}"))
}

/// The recorded generation-0 directory picture (phase 3b output).
struct Gen0Directory {
    /// Canonical window-open day for the epoch.
    opens_day: u64,
    /// Canonical window-expiry day for the epoch.
    expires_day: u64,
    /// `(share index, endpoint, node PK)` per member — byte-identical on every process;
    /// reused by the reshare driver for `Finalize{g+1}`.
    members: Vec<(u32, String, PublicKey)>,
}

/// Phase 3b: record the epoch directory THROUGH consensus: submit a generation-0 Finalize.
/// It is byte-identical on every node (PK_e + Y_i from the DKG, sorted members, pure window),
/// so the N submissions are command-id-deduped to one; the leader's copy lands, every node
/// applies it, and the finalized (PK_e, committee, window) becomes readable via
/// `FsHandle::epoch_status`. The secret share stays local (never in the log). The keyring
/// bridge that consumes this status to gate Pending→Live→Expired is step 5d.
fn submit_gen0_finalize(
    fs_handle: &FsHandle<Suite>,
    epoch: u32,
    node_set: &Set<PublicKey>,
    endpoint_of: &HashMap<PublicKey, String>,
    sharing: Sharing<Var>,
) -> Gen0Directory {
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
        members: finalize_members.clone(), // reused by the reshare driver for `Finalize{g+1}`
    });
    tracing::info!(epoch, "submitted generation-0 Finalize — recording the epoch directory through consensus");
    Gen0Directory { opens_day, expires_day, members: finalize_members }
}

/// Phase 3c: serve the GetEpoch directory (spec-0004 §6) so a storage-less light node can
/// fetch this epoch's (PK_e, committee incl. ed25519 keys, window, sharing) and gateway to
/// the committee. The served directory REFRESHES as generations advance: after a reshare
/// finalizes generation g+1, a re-snapshot is pushed to the serving actor, so a light node
/// fetching post-reshare sees the new-generation committee (PK_e unchanged, refreshed Y_i).
/// Actor + channels (the refresh mpsc), not a shared lock. Never aborted.
fn spawn_directory_server(
    ctx: &Ctx,
    handle: FsHandle<Suite>,
    epoch: u32,
    opens_day: u64,
    boot_start: Instant,
    directory: P2pChannel,
) {
    let (dir_tx, dir_rx) = directory;
    ctx.child("directory").spawn(move |c| async move {
        // Poll until the gen-0 Finalize lands in the directory, then snapshot it as the
        // initial served record.
        loop {
            if handle.epoch_status(epoch, opens_day).await.is_some() {
                break;
            }
            c.sleep(Duration::from_millis(200)).await;
        }
        tracing::info!(epoch, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch directory finalized in the FS log (time-to-directory)");
        let Some(initial) = handle.directory().await else { return };
        let mut last_gen = initial.latest_generation(epoch);
        let (mut refresh_tx, refresh_rx) = directory_refresh_channel();
        tracing::info!(epoch, "serving GetEpoch directory for light nodes (reshare-aware)");
        // The refreshing GetEpoch server owns the p2p channels + the refresh inbox.
        drop(c.child("dir_serve").spawn(move |_| {
            directory_serve_refreshing(dir_tx, dir_rx, initial, refresh_rx)
        }));
        // Refresh feed: on each applied-height ping, if the directory's latest generation
        // advanced (a reshare finalized g+1), re-snapshot and hand the fresh directory to
        // the serving actor. Only pushes on a real generation change.
        let Some(mut pings) = handle.subscribe().await else { return };
        while pings.recv().await.is_some() {
            if let Some(dir) = handle.directory().await {
                let g = dir.latest_generation(epoch);
                if g != last_gen && refresh_tx.refresh(dir) {
                    last_gen = g;
                }
            }
        }
    });
}

/// The ONE Evaluate plane (phase 4 output).
struct EvalPlane {
    /// The gRPC OPRF backend: front door → in-process gather → p2p `"Q"`/`"S"` to the rest of
    /// the committee, with this host's own shard produced in-process.
    backend: DirectGateway<lookup::Sender<PublicKey, Ctx>, Ctx>,
    /// The actor's single lifecycle control surface — keyring status verdicts (from the bridge
    /// spawned below) and the reshare driver's `install_generation` / `install_view`. One
    /// identity, one mailbox.
    mailbox: EvalMailbox,
}

/// Phase 4: start this host's ONE Evaluate actor over its ONE `Evaluate` channel, and build
/// the gRPC OPRF backend on top of it.
///
/// The actor holds THIS node's own DKG share, so it both answers peers' `"Q"` and contributes
/// its own shard in-process to the rounds it gathers — the two roles that used to need two p2p
/// identities and a loopback self-dial. The epoch is installed `Pending`; the lifecycle bridge
/// spawned here promotes it Pending→Live→Expired from the consensus directory (`epoch_status`).
/// The secret share stays local — only the STATUS is gated on consensus.
///
/// `members` is deterministic: each node's share index is the sorted position of its pubkey in
/// the participant set, so this is identical on every process with no cross-node exchange. The
/// actor retains it, so a reshare's `install_view` need only carry the new `Sharing`.
#[allow(clippy::too_many_arguments)]
fn spawn_eval_plane(
    ctx: &Ctx,
    cfg: &Config,
    boot_start: Instant,
    me: PublicKey,
    share: Share,
    node_set: &Set<PublicKey>,
    sharing: Sharing<Var>,
    pk_e: GroupKey<Suite>,
    need: usize,
    eval: P2pChannel,
    fs_handle: &FsHandle<Suite>,
) -> EvalPlane {
    let epoch = cfg.node.epoch;
    let active_generations = cfg.dedup.active_generations as usize;
    let mut node = FpNode::<Suite>::with_generations_retained(active_generations);
    node.install_epoch(epoch, 0, share, EpochStatus::Pending);
    let members: Vec<(PublicKey, u32)> =
        node_set.iter().cloned().enumerate().map(|(i, pk)| (pk, i as u32)).collect();
    let (ev_tx, ev_rx) = eval;
    // The actor owns the receiver, the share ring, the generation views and the round table —
    // no lock, no `Arc<Mutex>`. It runs on a cooperative worker and offloads every CPU-bound
    // step (`"Q"` decode+eval, shard verifies, the combined-σ verify) to the blocking pool, so
    // it stays free to route the `"S"` frames its own in-flight rounds are waiting on.
    let (mailbox, combine) = eval_spawn(
        ctx.child("eval"),
        ev_tx,
        ev_rx,
        me,
        node,
        sharing,
        members,
        need,
        Duration::from_millis(cfg.committee.combine_timeout_ms),
        active_generations, // the SAME N as the FS directory + node ring (all three aligned)
    );
    let backend = DirectGateway::new(epoch, pk_e, combine);
    // The keyring lifecycle bridge: on each finalized-height ping, read the epoch's consensus
    // directory status as of that height's day and feed the verdict to the actor (Pending→Live
    // at window open; Expired erases the share — S4). Until the DKG Finalize lands
    // (`epoch_status` is `None`), no verdict is sent and the host stays Pending.
    {
        let handle = fs_handle.clone();
        let anchor = TimeAnchor::new(cfg.dedup.genesis_secs, cfg.dedup.block_interval_secs);
        let status_mailbox = mailbox.clone();
        ctx.child("lifecycle").spawn(move |_| async move {
            let Some(mut pings) = handle.subscribe().await else { return };
            let mut logged_live = false;
            while let Some(h) = pings.recv().await {
                let day = anchor.current_day(h);
                if let Some(status) = handle.epoch_status(epoch, day).await {
                    if status == EpochStatus::Live && !logged_live {
                        tracing::info!(epoch, boot_ms = boot_start.elapsed().as_millis() as u64, "epoch went Live (time-to-Live — node now serves Evaluate)");
                        logged_live = true;
                    }
                    status_mailbox.apply_status(epoch, status);
                }
            }
        });
    }
    EvalPlane { backend, mailbox }
}
