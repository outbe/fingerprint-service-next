//! # node-light — a storage-less **light** FS node (gRPC front door only).
//!
//! Serves the gRPC `FingerprintService` **without** running any DKG, consensus, or storage
//! of its own. It (1) joins the committee's p2p mesh as an authenticated peer, (2) fetches
//! the canonical epoch directory (`GetEpoch`) from a full node — learning `PK_e`, the
//! committee (`node_id`, endpoint, **ed25519 p2p key**, `Y_{e,i}`), and the finalized public
//! `Sharing` — and (3) runs the same merged Evaluate actor a full node runs, fanning blinded
//! points out to the **remote** committee nodes over p2p and Lagrange-combining their shards.
//! The result is the same `F` a full node computes, but this process holds no key material and
//! no dedup store.
//!
//! **Share-less by construction.** The actor is built with an empty [`FpNode`], so this host is
//! not a committee member: it is never in the round's membership, contributes no in-process
//! shard, and an inbound `"Q"` finds no live share and is answered with **nothing** — not an
//! error frame, not a malformed shard — so a light node can never be counted toward another
//! host's threshold. Only the gather half of the actor does any work here.
//!
//! Compute-only: it serves with [`NoDedup`]. Claim-forwarding (a light node that participates
//! in cross-SRA dedup by relaying claims to a full node's consensus) is a documented
//! follow-up — not required for the compute path.
//!
//! Identities are derived from the shared `seed` **exactly** as `node-full` does — one per
//! host: node keys `0..n`, light-node keys `n..n+light_nodes` — so a light node with the same
//! seed is already an authenticated peer in the committee's mesh (the committee reserves those
//! slots via `node.light_nodes`). This process selects its own light slot by `index`.
//!
//! **Multi-epoch serving.** After the required config-epoch fetch, it probes the rest of the
//! D5 in-window set (`epoch-3..epoch`) and installs whatever the committee already serves for
//! them (best-effort — a light node has no consensus height, so it cannot derive the boot set
//! itself the way `node-full` does; it only knows what the directory tells it). A
//! directory-sync actor (`fp_bin::light_sync::run_directory_sync`) then keeps that set current
//! as the committee reshares and rolls over — see that module for the rules.

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::Context as _;
use commonware_p2p::authenticated::lookup::Network;
use commonware_p2p::{AddressableManager, Receiver as _};
use commonware_runtime::{Clock, Handle, Quota, Spawner, Supervisor};

use fp_core::{ed25519::PublicKey, N3f1};
use fp_grpc::ComputeService;
use fp_node::FpNode;
use fp_p2p::{DirectGateway, DirectoryClient, EvalActor, EvalConfig};
use fp_state::management::canonical_window;
use fp_types::Suite;

use fp_bin::config::{Config, IdentityMode};
use fp_bin::init_tracing;
use fp_bin::light_sync;
use fp_bin::mesh::{resolve, Resolved, Role};

// Shared p2p namespace + channel ids + framing consts now live in `fp-types` (single source
// of truth; the "MUST match `node-full`" invariant is a compile-time fact).
use fp_types::{
    BACKLOG, DIRECTORY_CHANNEL, EVAL_CHANNEL, FS_BACKFILL_CHANNEL, FS_BROADCAST_CHANNEL,
    FS_CERT_CHANNEL, FS_RESOLVER_CHANNEL, FS_VOTE_CHANNEL, MAX_MSG, P2P_NAMESPACE,
};


fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).context("usage: node-light <config.toml>")?;
    // Bypass `Config::load`'s committee-index validation (in SEED mode a light node's `index` is
    // a light-slot index, not a committee index); validate the light-node invariants here.
    // `Config::mode` still runs, on both arms, so a half-configured document is rejected here
    // exactly as it is for `node-full`.
    let cfg: Config = fp_config::load(&path)?;
    match cfg.mode()? {
        IdentityMode::Seed(seed) => {
            if seed.size < 4 {
                anyhow::bail!("node.size must be >= 4 (3f+1), got {}", seed.size);
            }
            if seed.light_nodes == 0 {
                anyhow::bail!(
                    "node.light_nodes must be >= 1 for a light node (reserves its mesh slot)"
                );
            }
            if cfg.node.index >= seed.light_nodes {
                anyhow::bail!(
                    "node.index {} out of range for light_nodes {}",
                    cfg.node.index,
                    seed.light_nodes
                );
            }
        }
        // Mesh mode: this host is identified by `mesh.private_key_file`, whose public half must
        // be in `mesh.light_peers` — `resolve_mesh` checks that (and the whole peer list) below.
        // `node.index` is a log label only here, so there is no range to check.
        IdentityMode::Mesh(_) => {}
    }
    init_tracing(&cfg.log.level);

    let runner = commonware_runtime::tokio::Runner::new(
        commonware_runtime::tokio::Config::default().with_worker_threads(fp_types::RUNTIME_WORKER_THREADS),
    );
    commonware_runtime::Runner::start(runner, |ctx| async move { run(ctx, cfg).await })
}

async fn run(ctx: commonware_runtime::tokio::Context, cfg: Config) -> anyhow::Result<()> {
    let me = cfg.node.index; // seed mode: this process's light-slot index; mesh mode: a log label
    let epoch = cfg.node.epoch;
    // Per-channel quotas — the shared `fp_types::*_QUOTA_PER_S` values (single source of truth
    // with `node-full`): the hot OPRF Evaluate fan-out stays high; the occasional GetEpoch
    // directory fetch gets an alto-style lower steady quota.
    let eval_quota = Quota::per_second(fp_types::EVAL_QUOTA_PER_S);
    let dir_quota = Quota::per_second(fp_types::DIRECTORY_QUOTA_PER_S);

    // ----- 1. The SAME identities + mesh as node-full — the ONE shared resolver
    // (`fp_bin::mesh::resolve`), so the two binaries can never diverge on it. In seed mode this
    // host is the light slot `me`; in mesh mode it is whichever `mesh.light_peers` entry matches
    // `mesh.private_key_file`. -----
    let Resolved { my_key, my_pk, listen, mesh, node_set, directory_server, p2p, .. } =
        resolve(&cfg, Role::Light)?;
    let n = node_set.len();

    // ----- 2. This light node's p2p peer: Evaluate (fan-out to nodes) + directory (fetch). -----
    let node_cfg = p2p.lookup_config(my_key, P2P_NAMESPACE, listen, MAX_MSG);
    let (mut net, mut oracle) = Network::new(ctx.child("light_net"), node_cfg);
    let _ = oracle.track(0, mesh);
    let (ev_tx, ev_rx) = net.register(EVAL_CHANNEL, eval_quota, BACKLOG);
    let (dir_tx, dir_rx) = net.register(DIRECTORY_CHANNEL, dir_quota, BACKLOG);
    // A light node is a full member of the committee's ONE tracked mesh — that is the only way
    // it can dial or be dialed — so every full node's always-on FS plane reaches it: Simplex
    // emits votes (5) and certificates (6) and the marshal proposes blocks (9) with
    // `Recipients::All`, which the router fans out to every *connected* peer with no
    // primary/secondary filter, and the marshal's resolver (7) / backfill (8) address peers
    // drawn from the same `Provider` (the p2p oracle), which knows the light node too.
    // A receiving peer builds its rate-limiter map ONLY from the channels it registered, so an
    // unregistered channel is `Error::InvalidChannel` and tears down the WHOLE connection —
    // taking the Evaluate link with it, at the Simplex vote rate, forever. Registering the five
    // dedup-plane channels as no-op DRAIN sinks lets a stray frame be discarded instead. The
    // quotas mirror `node-full`'s so a burst is throttled identically rather than dropped.
    // (DKG 0 / reshare 10 / directory 2 are addressed with `Recipients::One`/`Some` to committee
    // members only, so they never reach a light node and need no drain.)
    for (label, channel, quota) in [
        ("drain_vote", FS_VOTE_CHANNEL, Quota::per_second(fp_types::VOTE_QUOTA_PER_S)),
        ("drain_cert", FS_CERT_CHANNEL, Quota::per_second(fp_types::CERT_QUOTA_PER_S)),
        ("drain_resolver", FS_RESOLVER_CHANNEL, Quota::per_second(fp_types::RESOLVER_QUOTA_PER_S)),
        ("drain_backfill", FS_BACKFILL_CHANNEL, Quota::per_second(fp_types::BACKFILL_QUOTA_PER_S)),
        ("drain_broadcast", FS_BROADCAST_CHANNEL, Quota::per_second(fp_types::BROADCAST_QUOTA_PER_S)),
    ] {
        let (_drain_tx, mut drain_rx) = net.register(channel, quota, BACKLOG);
        ctx.child(label).spawn(move |_| async move {
            while drain_rx.recv().await.is_ok() {}
        });
    }
    let net_handles: Vec<Handle<()>> = vec![net.start()];
    // `pk` is what identifies this process in mesh mode: `light` is only a log label there, so
    // the public key is the field an operator matches against a `mesh.light_peers` entry.
    tracing::info!(light = me, pk = %my_pk, n, addr = %listen, "node-light peer up");

    // ----- 3. Warm up the mesh, then fetch the epoch directory from a full node (node 0). -----
    ctx.sleep(Duration::from_secs(cfg.committee.mesh_warmup_secs)).await;

    let client =
        DirectoryClient::start(
        ctx.child("dir_client"),
        directory_server,
        Duration::from_secs(cfg.committee.directory_fetch_timeout_secs),
        dir_tx,
        dir_rx,
    );
    let (opens_day, _) = canonical_window(epoch);
    let mut fetched = None;
    for _ in 0..cfg.committee.directory_fetch_attempts {
        match client.fetch(epoch, opens_day).await {
            Ok(Some(f)) => {
                fetched = Some(f);
                break;
            }
            // `Ok(None)` = epoch not finalized on the server yet; `Err` = transport not ready.
            _ => ctx.sleep(Duration::from_millis(500)).await,
        }
    }
    let fetched = fetched.context("directory never served the epoch (is the committee up?)")?;
    let need = fetched.sharing.required::<N3f1>() as usize;
    tracing::info!(
        epoch,
        members = fetched.members.len(),
        t = need,
        "fetched epoch directory — starting the Evaluate actor over the remote committee"
    );

    // ----- 4. Start this host's ONE Evaluate actor over the fetched committee: each member's
    // ed25519 p2p key addresses/authenticates it over the mesh (share index = node_id), and the
    // fetched public `Sharing` drives the Lagrange combine + per-shard verify. `FpNode::new()`
    // is the empty ring — this host holds no share, so it answers no `"Q"` and contributes no
    // in-process shard; only the gather half is exercised. The config epoch seeds the actor's
    // view; every other fetched epoch rides `install_view` below. -----
    let members: Vec<(PublicKey, u32)> = fetched.members.iter().map(|m| (m.p2p_key.clone(), m.node_id)).collect();
    // The erased-share feed is unused (this host holds no shares to erase) — the returned
    // receiver is dropped DELIBERATELY: the eval actor sends with `let _ = unbounded_send(..)`,
    // so a send into the closed channel is ignored. Unbounded (were it live): at most 1 event
    // per (epoch, node) per process lifetime.
    let (mailbox, combine, _erased_rx) = EvalActor::start(
        ctx.child("eval"),
        EvalConfig {
            sender: ev_tx,
            receiver: ev_rx,
            me: my_pk,
            node: FpNode::<Suite>::new(),
            epoch,
            sharing: fetched.sharing.clone(),
            members,
            need,
            timeout: Duration::from_millis(cfg.committee.combine_timeout_ms),
            active_generations: cfg.dedup.active_generations as usize,
        },
    );
    // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
    // returns (`combine` re-derives it from the installed sharing).
    let backend = DirectGateway::new(combine);

    // ----- 4b. Best-effort boot probe of the rest of the D5 in-window set (epoch-3..epoch):
    // install whatever the committee already serves for them. The config epoch is required
    // (already fetched above); the rest are opportunistic — a light node has no consensus
    // height, so it cannot derive the true boot set itself the way `node-full` does. -----
    let mut held: BTreeMap<u32, u32> = BTreeMap::from([(epoch, fetched.generation)]);
    for e in epoch.saturating_sub(3)..epoch {
        if let Ok(Some(f)) = client.fetch(e, canonical_window(e).0).await {
            mailbox.install_view(e, f.generation, f.sharing);
            held.insert(e, f.generation);
        }
    }
    tracing::info!(epochs = ?held.keys().collect::<Vec<_>>(), "light node serving the fetched in-window epochs");

    // ----- 4c. The directory-sync actor: every `committee.directory_refresh_secs`, re-probe
    // held-epochs ∪ {max_held + 1} — a reshare bumps a generation (fixing the old
    // no-refresh-after-reshare gap), a rollover appears as exactly the next epoch (epochs are
    // dense) — and retire `e` once `e + 4` is held (clock-free: `expires_day(e) = 7e+27 <
    // 7(e+4) = opens_day(e+4)`). Decision rules + the actor body live in `fp_bin::light_sync`,
    // so the deterministic-runtime test drives the SAME code this binary runs. -----
    {
        let sync_client = client.clone();
        let sync_mailbox = mailbox.clone();
        let period = Duration::from_secs(cfg.committee.directory_refresh_secs.max(1));
        ctx.child("dir_sync").spawn(move |c| {
            light_sync::run_directory_sync(c, sync_client, sync_mailbox, held, period)
        });
    }

    // ----- 5. Serve the gRPC front door (v1 compute-only). -----
    let schemes = cfg.fingerprint.scheme_policy()?;
    tracing::info!(listen = %cfg.grpc.listen, financial_institution_id_schemes = %schemes, "node-light ready — serving FingerprintService v1 (compute-only)");
    let service = ComputeService::new(backend).with_scheme_policy(schemes);
    let result = fp_grpc::serve_compute(cfg.grpc.listen, service).await;
    drop(net_handles); // keep the p2p peer alive until the server returns
    result.map_err(|e| anyhow::anyhow!("gRPC server: {e}"))
}
