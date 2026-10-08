//! # fp-bin — the consolidated FS-node + CLI crate.
//!
//! Shared library half for the three binaries:
//! - `node-full` (`src/bin/node-full.rs`): one FS committee node per process
//!   (the deployment target — real p2p mesh, distributed DKG, always-on FS engine,
//!   co-located gateway, gRPC `FingerprintService`).
//! - `node-light` (`src/bin/node-light.rs`): a storage-less light node — joins the mesh,
//!   fetches the epoch directory from a full node, and serves compute-only fingerprints
//!   through a co-located gateway (no key material, no dedup store).
//! - `cli` (`src/bin/cli.rs`): a thin gRPC client for the `FingerprintService`.
//!
//! Both binaries are thin — CLI/config parsing plus one call into [`engine`] (the
//! assembly layer, plan §6: `Engine::run_full` / `Engine::run_light`). This library
//! exposes what the binaries and the e2e tests build against: [`engine`] (channel
//! registration + the `Engine` composition type + the named bridge actors), [`config`]
//! (per-process HOCON config), the three seam adapters — [`fs_adapter`] (FS handle → gRPC
//! `DedupBackend`), [`oprf_adapter`] (`DirectGateway` → gRPC `OprfBackend`), and
//! [`keyring_adapter`] (`EvalMailbox`/`Ceremony` → the keyring driver's
//! `GenerationSink`/`DkgRound`) — [`keyfile`] (an ed25519 private key on disk), [`sharefile`]
//! (this host's durable DKG shares, one file per `(epoch, generation)`), [`boot`] (the pure
//! share-vs-directory boot decision + the S4 disk-before-memory expiry ordering), [`mesh`]
//! (identity/address derivation and resolution), [`light_sync`] (`node-light`'s boot
//! fetch/probe + directory-sync actor + decision rules), [`telemetry`] (the Prometheus
//! `/metrics` endpoint), and [`init_tracing`].

pub mod boot;
pub mod config;
pub mod engine;
pub mod fs_adapter;
pub mod keyfile;
pub mod keyring_adapter;
pub mod light_sync;
pub mod mesh;
pub mod oprf_adapter;
pub mod sharefile;
pub mod telemetry;

/// Install the tracing subscriber both binaries boot with. `RUST_LOG` wins when set (so a
/// traced benchmark can dial in per-component targets like
/// `fp_p2p=debug,fp_consensus=debug,commonware_consensus=info` without touching the config);
/// otherwise fall back to the config `level` with `commonware_consensus` and `volo`'s
/// hot-restart bookkeeping quieted. Spawned
/// children inherit this process's env, so `RUST_LOG=…` propagates to every node.
/// `with_target(true)` surfaces the emitting module.
///
/// No span events: `FmtSpan::CLOSE` would log every `commonware_runtime` blob write, sync and
/// mutex acquisition as an INFO line (98% of a node's output at the default level — ~10 MB per
/// node per minute on a loopback cluster). The two instrumented spans this workspace owns
/// (the gather round and the DKG ceremony) already log their own timing as events.
pub fn init_tracing(level: &str) {
    use tracing_subscriber::{fmt, EnvFilter};
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| {
        let directive = format!("commonware_consensus=warn,volo=warn,{level}");
        EnvFilter::try_new(&directive).unwrap_or_else(|_| EnvFilter::new("info"))
    });
    fmt().with_env_filter(filter).with_target(true).init();
}
