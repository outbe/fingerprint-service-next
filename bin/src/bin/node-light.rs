//! # node-light — a storage-less **light** FS node (gRPC front door only).
//!
//! Serves the gRPC `FingerprintService` **without** running any DKG, consensus, or storage
//! of its own. It (1) joins the committee's p2p mesh as an authenticated peer, (2) fetches
//! the canonical epoch directory (`GetEpoch`) from a full node — learning `PK_e`, the
//! committee (`node_id`, endpoint, **ed25519 p2p key**, `Y_{e,i}`), and the finalized public
//! `Sharing` — and (3) builds a co-located gateway that fans blinded points out to the
//! **remote** committee nodes over p2p and Lagrange-combines their shards. The result is the
//! same `F` a full node computes, but this process holds no key material and no dedup store.
//!
//! Compute-only: it serves with [`NoDedup`]. Claim-forwarding (a light node that participates
//! in cross-SRA dedup by relaying claims to a full node's consensus) is a documented
//! follow-up — not required for the compute path.
//!
//! Identities are derived from the shared `seed` **exactly** as `node-full` does (node
//! keys `0..n`, co-located-gateway keys `n..2n`, light-node keys `2n..2n+light_nodes`), so a
//! light node with the same seed is already an authenticated peer in the committee's mesh
//! (the committee reserves those slots via `node.light_nodes`). This process selects its own
//! light slot by `index`.

use std::time::Duration;

use anyhow::Context as _;
use commonware_p2p::authenticated::lookup::{self, Network};
use commonware_p2p::AddressableManager;
use commonware_runtime::{Clock, Handle, Quota, Spawner, Supervisor};

use std::collections::BTreeMap;

use fp_core::{ed25519::PublicKey, N3f1};
use fp_grpc::ComputeService;
use fp_p2p::{DirectGateway, DirectoryClient, LocalGateway};
use fp_state::management::canonical_window;

use fp_bin::config::Config;
use fp_bin::init_tracing;
use fp_bin::light_sync;
use fp_bin::mesh::{derive_mesh, Mesh};

// Shared p2p namespace + channel ids + framing consts now live in `fp-types` (single source
// of truth; the "MUST match `node-full`" invariant is a compile-time fact).
use fp_types::{BACKLOG, DIRECTORY_CHANNEL, EVAL_CHANNEL, MAX_MSG, P2P_NAMESPACE};


fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).context("usage: node-light <config.toml>")?;
    // Bypass `Config::load`'s committee-index validation (a light node's `index` is a
    // light-slot index, not a committee index); validate the light-node invariants here.
    let cfg: Config = fp_config::load(&path)?;
    if cfg.node.size < 4 {
        anyhow::bail!("node.size must be >= 4 (3f+1), got {}", cfg.node.size);
    }
    if cfg.node.light_nodes == 0 {
        anyhow::bail!("node.light_nodes must be >= 1 for a light node (reserves its mesh slot)");
    }
    if cfg.node.index >= cfg.node.light_nodes {
        anyhow::bail!("node.index {} out of range for light_nodes {}", cfg.node.index, cfg.node.light_nodes);
    }
    init_tracing(&cfg.log.level);

    let runner = commonware_runtime::tokio::Runner::new(
        commonware_runtime::tokio::Config::default().with_worker_threads(fp_types::RUNTIME_WORKER_THREADS),
    );
    commonware_runtime::Runner::start(runner, |ctx| async move { run(ctx, cfg).await })
}

async fn run(ctx: commonware_runtime::tokio::Context, cfg: Config) -> anyhow::Result<()> {
    let n = cfg.node.size;
    let light = cfg.node.light_nodes;
    let me = cfg.node.index; // this process's light-slot index
    let epoch = cfg.node.epoch;
    // Per-channel quotas — the shared `fp_types::*_QUOTA_PER_S` values (single source of truth
    // with `node-full`): the hot OPRF Evaluate fan-out stays high; the occasional GetEpoch
    // directory fetch gets an alto-style lower steady quota.
    let eval_quota = Quota::per_second(fp_types::EVAL_QUOTA_PER_S);
    let dir_quota = Quota::per_second(fp_types::DIRECTORY_QUOTA_PER_S);

    // ----- 1. The SAME identities + mesh as node-full — the ONE shared derivation
    // (`fp_bin::mesh`), so the two binaries can never diverge on it. This light node is
    // `light_keys[me]`. -----
    let Mesh { light_keys, node_pks, light_addrs, mesh, .. } =
        derive_mesh(cfg.node.seed, n, light, cfg.node.base_port)?;

    // ----- 2. This light node's p2p peer: Evaluate (fan-out to nodes) + directory (fetch). -----
    let my_key = light_keys[me].clone();
    let node_cfg = lookup::Config::local(my_key, P2P_NAMESPACE, light_addrs[me], MAX_MSG);
    let (mut net, mut oracle) = Network::new(ctx.child("light_net"), node_cfg);
    let _ = oracle.track(0, mesh.clone());
    let (ev_tx, ev_rx) = net.register(EVAL_CHANNEL, eval_quota, BACKLOG);
    let (dir_tx, dir_rx) = net.register(DIRECTORY_CHANNEL, dir_quota, BACKLOG);
    let net_handles: Vec<Handle<()>> = vec![net.start()];
    tracing::info!(light = me, n, addr = %light_addrs[me], "node-light peer up");

    // ----- 3. Warm up the mesh, then fetch the epoch directory from a full node (node 0):
    // the CONFIG epoch (required — the committee serves it by construction) plus a probe of
    // the rest of its D5 in-window set (epoch−3..epoch; best-effort — install what exists). -----
    ctx.sleep(Duration::from_secs(cfg.committee.mesh_warmup_secs)).await;

    let directory_server = node_pks[0].clone();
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
        "fetched epoch directory — building gateway to the remote committee"
    );

    // ----- 4. Build a co-located gateway over the fetched committee: each member's ed25519
    // p2p key addresses/authenticates it over the mesh (share index = node_id), and the
    // fetched public `Sharing` drives the Lagrange combine + per-shard verify. The config
    // epoch seeds it; every other fetched epoch rides the installer. -----
    let members: Vec<(PublicKey, u32)> = fetched.members.iter().map(|m| (m.p2p_key.clone(), m.node_id)).collect();
    let gateway = LocalGateway::new(
        ctx.child("gateway"),
        ev_tx,
        ev_rx,
        epoch,
        fetched.sharing.clone(),
        members,
        need,
        Duration::from_millis(cfg.committee.combine_timeout_ms),
        cfg.dedup.active_generations as usize,
    );
    let installer = gateway.installer();
    // Epoch-agnostic backend (D3): each round verifies against the PK_e its pinned view
    // returns (`combine` re-derives it from the installed sharing).
    let backend = DirectGateway::new(gateway);

    // The held map (epoch → latest installed generation) seeds with the config epoch, then
    // the boot probe fills in whatever else of the in-window set the committee serves.
    let mut held: BTreeMap<u32, u32> = BTreeMap::from([(epoch, fetched.generation)]);
    for e in epoch.saturating_sub(3)..epoch {
        if let Ok(Some(f)) = client.fetch(e, canonical_window(e).0).await {
            let ms: Vec<(PublicKey, u32)> = f.members.iter().map(|m| (m.p2p_key.clone(), m.node_id)).collect();
            installer.install_generation(e, f.generation, f.sharing, ms);
            held.insert(e, f.generation);
        }
    }
    tracing::info!(epochs = ?held.keys().collect::<Vec<_>>(), "light node serving the fetched in-window epochs");

    // ----- 4b. The directory-sync actor: every `directory_refresh_secs`, probe every held
    // epoch (a reshare bumps its generation — fixes the old no-refresh-after-reshare gap)
    // plus `max_held + 1` (a rollover appears as exactly the next epoch; epochs are dense),
    // install the news, and retire `e` once `e + 4` is held — the CLOCK-FREE expiry rule
    // (`expires_day(e) = 7e + 27 < 7(e + 4) = opens_day(e + 4)`); a light node has no
    // consensus height to derive a day from. Decision rules live in `fp_bin::light_sync`. -----
    {
        let sync_client = client.clone();
        let sync_installer = installer.clone();
        let period = Duration::from_secs(cfg.committee.directory_refresh_secs.max(1));
        ctx.child("dir_sync").spawn(move |c| async move {
            loop {
                c.sleep(period).await;
                for e in light_sync::sync_targets(&held) {
                    let Ok(Some(f)) = sync_client.fetch(e, canonical_window(e).0).await else {
                        continue; // unknown epoch / transport hiccup — probe again next round
                    };
                    if light_sync::should_install(&held, e, f.generation) {
                        tracing::info!(epoch = e, generation = f.generation, "directory sync: installing");
                        let ms: Vec<(PublicKey, u32)> =
                            f.members.iter().map(|m| (m.p2p_key.clone(), m.node_id)).collect();
                        sync_installer.install_generation(e, f.generation, f.sharing, ms);
                        held.insert(e, f.generation);
                    }
                }
                for e in light_sync::retirees(&held) {
                    tracing::info!(epoch = e, "directory sync: retiring expired epoch");
                    sync_installer.retire_epoch(e);
                    held.remove(&e);
                }
            }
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
