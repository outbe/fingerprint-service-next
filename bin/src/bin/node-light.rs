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
//! The binary is CLI/config parsing (plus the light-slot validation `Config::load` skips)
//! and the runtime bring-up; the boot flow lives in [`fp_bin::engine`]
//! ([`Engine::run_light`]), with the boot fetch/probe steps in [`fp_bin::light_sync`].
//!
//! **Share-less by construction.** The actor is built with an empty `FpNode`, so this host is
//! not a committee member: it is never in the round's membership, contributes no in-process
//! shard, and an inbound `"Q"` finds no live share and is answered with **nothing** — not an
//! error frame, not a malformed shard — so a light node can never be counted toward another
//! host's threshold. Only the gather half of the actor does any work here.
//!
//! Compute-only: it serves with `NoDedup`. Claim-forwarding (a light node that participates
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

use anyhow::Context as _;

use fp_bin::config::{Config, IdentityMode};
use fp_bin::engine::Engine;
use fp_bin::init_tracing;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).context("usage: node-light <config.toml>")?;
    if path == "--print-default-config" {
        print!("{}", fp_bin::config::DEFAULT_CONFIG);
        return Ok(());
    }
    // Bypass `Config::load`'s committee-index validation (in SEED mode a light node's `index` is
    // a light-slot index, not a committee index); validate the light-node invariants here.
    // `Config::mode` still runs, on both arms, so a half-configured document is rejected here
    // exactly as it is for `node-full`.
    let cfg = Config::parse(&path)?;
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
        // be in `mesh.light_peers` — `resolve_mesh` checks that (and the whole peer list) inside
        // the engine. `node.index` is a log label only here, so there is no range to check.
        IdentityMode::Mesh(_) => {}
    }
    init_tracing(&cfg.log.level);

    let runner = commonware_runtime::tokio::Runner::new(
        commonware_runtime::tokio::Config::default()
            .with_worker_threads(fp_types::RUNTIME_WORKER_THREADS),
    );
    commonware_runtime::Runner::start(runner, |ctx| async move { Engine::run_light(ctx, cfg).await })
}
