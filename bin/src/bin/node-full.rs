//! # node-full — one FS committee node per process (the deployment target).
//!
//! Runs a **single** node: a real authenticated-p2p peer that participates in the
//! distributed DKG, serves `Evaluate`, runs the always-on dedup Simplex, and exposes
//! the gRPC `FingerprintService`. N such processes (indices `0..size`) form the FS —
//! one dedup engine per process, so the always-on dedup path carries **no all-in-one
//! runtime contention**.
//!
//! The binary is CLI/config parsing plus the runtime bring-up; the whole boot flow lives
//! in [`fp_bin::engine`] ([`Engine::run_full`]) — §6.1 ordering: p2p peer → the always-on
//! FS engine (FIRST, before any ceremony) → Evaluate plane → keyring driver (which owns
//! the gen-0 boot rounds: height-anchored, retryable, fail-safe) → wait-for-boot gate →
//! directory server → gRPC serve.
//!
//! **One host, one identity.** This process runs exactly ONE p2p peer. Its single
//! `Evaluate` channel is owned by the merged actor, which answers peers' `"Q"`, routes
//! `"S"` for its own rounds, and gathers the rounds its gRPC front door opens —
//! contributing this host's own shard **in-process**, because a p2p send addressed to
//! oneself is silently discarded.
//!
//! **Multi-epoch serving (D5).** A committee serves every epoch whose 28-day window is
//! open, not just one: at cold boot the keyring driver runs one gen-0 DKG per in-window
//! epoch (the current settlement week plus up to 3 past ones), and thereafter rolls
//! forward automatically ahead of each new week. `node.epoch` names the epoch current AT
//! GENESIS — bootstrap-only, validated in-window at config load — never the whole served
//! set.
//!
//! Identities are derived deterministically from the shared `seed` (draws `0..n` are the
//! node keys, `n..n+light` the light-node slots); each process selects its own by
//! `index`. Share indices are the sorted position of a node's pubkey in the participant
//! set, so every process builds the committee `members` list identically with no
//! cross-node exchange.

use anyhow::Context as _;

use fp_bin::config::Config;
use fp_bin::engine::Engine;
use fp_bin::init_tracing;

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).context("usage: node-full <config.toml>")?;
    if path == "--print-default-config" {
        print!("{}", fp_bin::config::DEFAULT_CONFIG);
        return Ok(());
    }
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
    let mut rt_cfg = commonware_runtime::tokio::Config::default()
        .with_worker_threads(fp_types::RUNTIME_WORKER_THREADS);
    // Optional durable storage root (`$FP_STORAGE_DIR/node{index}` — a bind mount in the
    // deploy image, a RAM disk for the co-located throughput probe, a per-test dir in the
    // restart e2e), per-node subdir so N processes don't collide. Derived by
    // `Config::storage_dir` — the ONE derivation the engine's share files share, so the DKG
    // share files always sit beside the FS partitions they must stay consistent with (the
    // boot decision halts on half a node). Unset ⇒ commonware default temp dir (unchanged):
    // nothing survives a restart, every boot is the fresh-network case.
    if let Some(dir) = cfg.storage_dir() {
        rt_cfg = rt_cfg.with_storage_directory(dir);
    }
    let runner = commonware_runtime::tokio::Runner::new(rt_cfg);
    commonware_runtime::Runner::start(runner, |ctx| async move { Engine::run_full(ctx, cfg).await })
}
