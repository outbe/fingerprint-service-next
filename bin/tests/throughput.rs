//! 5-node throughput + fault-tolerance load test — the "100 batches × 1000 tx / sec" goal.
//!
//! Spawns N=5 real `node-full` OS processes, boots the distributed DKG, then drives
//! concurrent **full compute+dedup** batch claims (each request = `BATCH` unique tx →
//! distributed OPRF `F` + a dedup `ClaimBatch` finalized by the dedup Simplex) and
//! measures sustained throughput. Then it **kills 1 node** — the maximum a 5-node
//! `N3f1` committee tolerates (4 live = the quorum/`t`) — and verifies the service keeps
//! serving, measuring the post-fault rate.
//!
//! The 100k tx/s target is **reported against**, not asserted (the achievable rate is
//! bounded by the distributed OPRF + the consensus finalize round; the test prints what
//! the cluster actually sustains). The assertions are liveness + dedup correctness:
//! claims succeed with all 5 up AND with only 4 up, and a re-claim is a DUPLICATE.
//!
//! Heavy + long; `#[ignore]`. Run:
//!   cargo test -p fp-bin --test throughput -- --ignored --nocapture
//! Tunables (env): FP_TP_PHASE_SECS (default 15), FP_TP_CONCURRENCY (default 16).
//!
//! The concurrency default sits on the measured-good side of the overload knee: past it
//! phase 1 itself collapses (48 workers → 546 tx/s with failed batches vs 16 → ~920 with
//! none), and phase 2's liveness assertion then reports client overload as a consensus
//! stall. Raise it to drive the box into saturation on purpose.
//!
//! ## Resource requirement (important)
//!
//! This co-locates N full committee nodes — each an always-on dedup Simplex + ONE merged
//! OPRF Evaluate actor — as N OS processes on one host, then drives concurrent
//! OPRF+consensus load on top. It needs a healthy, **cool, unloaded, multi-core** box
//! (ideally ≥ N+ physical cores). On a thermally-throttled or CPU-contended host the
//! nodes can't gather a threshold (`t`) of evaluation shards within `combine_timeout`,
//! and every batch times out (0 tx/s) — a measurement of the host, not the service. The
//! service itself is proven healthy by `multiprocess.rs` (cross-process dedup) and the
//! deterministic `fp-consensus` suite. For a true peak number, run one node per host.

mod common;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use pilota::{Bytes, FastStr};

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use common::ClusterOpts;

const N: usize = 5; // committee size (N3f1: t = quorum = 4, tolerates f=1)
const KILL: usize = N - 1; // the node we kill mid-run (4 remain = the fault limit)
const SEED: u64 = 7;
const BASE_PORT: u16 = 18_100; // ONE identity per host: node i → +i (below the ephemeral range)
const GRPC_BASE: u16 = 18_000; // node i's gRPC → +i (below the ephemeral range)
const TARGET_TX_PER_S: u64 = 100_000; // the goal: 100 batches/s × 1000 tx

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: SEED,
    genesis_secs: 0, // the gate sets the spawn instant (`common::now_secs`) per cluster
    base_port: BASE_PORT,
    grpc_base: GRPC_BASE,
    combine_timeout_ms: 8000,
    log_level: "warn",
    reshare_interval_blocks: None,
    active_generations: None,
    epoch_len_secs: None,
    // Kill switch, as in `multiprocess.rs`: keep rollover inert (with real 86 400-s days
    // the consensus day never leaves 0 mid-test anyway).
    rollover_lead_days: Some(0),
    log_to_files: true, // node logs land in the temp dir for post-mortems
    rust_log: None,
    client_name: "fp-tp",
    // The statically provisioned attester list (`attesters.addresses`) — this gate is not
    // about where the set comes from. The L2 read is exercised by `multiprocess.rs`.
    l2_rpc_port: None,
    metrics_base: None,
};

fn env_u64(key: &str, default: u64) -> u64 {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// tx per `ComputeBatchFingerprint` call — env-tunable via `FP_TP_BATCH` (default 1000). Each
/// batch is ONE OPRF round + ONE consensus claim, so smaller batches amortize those fixed
/// per-round costs over fewer tx (lower tx/s); larger batches amortize over more.
fn batch() -> u64 {
    env_u64("FP_TP_BATCH", 1_000)
}

fn tx_data(units: u64, settle: u64) -> pb::TransactionFingerprintData {
    common::tx_data(units, 0, settle)
}

fn tx_data_v2(units: u64, settle: u64) -> pbv2::TransactionFingerprintData {
    common::tx_data_v2(units, 0, settle)
}

/// A `batch()`-item request of unique tx (units `base..base+batch()`) claimed under `ctx`
/// (v2 dedup path).
fn batch_req(base: u64, settle: u64, ctx: [u8; 32]) -> pbv2::ComputeBatchFingerprintRequest {
    let transaction_batch = (0..batch())
        .map(|j| pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new(format!("{}", base + j)),
            transaction_data: Some(tx_data_v2(base + j, settle)),
        })
        .collect();
    pbv2::ComputeBatchFingerprintRequest {
        transaction_batch,
        loader_context: Bytes::copy_from_slice(&ctx),
        page_sig: Bytes::new(),
        attester_sig: Bytes::new(),
        attester: Bytes::new(),
        _unknown_fields: Default::default(),
    }
}

/// A single compute-only fingerprint, surfacing the failure reason (so a boot that
/// hangs tells us *why* — timeout vs rpc error vs empty fingerprint).
async fn probe(c: &FingerprintServiceClient, settle: u64) -> Result<usize, String> {
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(tx_data(1, settle)),
        _unknown_fields: Default::default(),
    };
    match tokio::time::timeout(Duration::from_secs(25), c.compute_single_fingerprint(req)).await {
        Err(_) => Err("client timeout (25s)".into()),
        Ok(Err(e)) => Err(format!("rpc error: {e}")),
        Ok(Ok(r)) => match r.into_inner().fingerprint {
            Some(f) => Ok(f.fingerprint.len()),
            None => Err("response carried no fingerprint".into()),
        },
    }
}

/// One claim of a single tx under `ctx` → its dedup status (for the correctness check).
async fn claim_one(
    c: &FingerprintServiceClientV2,
    units: u64,
    settle: u64,
    ctx: [u8; 32],
) -> Option<pbv2::DedupStatus> {
    let resp = tokio::time::timeout(
        Duration::from_secs(30),
        c.compute_batch_fingerprint(batch_req_one(units, settle, ctx)),
    )
    .await
    .ok()?
    .ok()?;
    Some(resp.into_inner().results.into_iter().next()?.dedup_status)
}

fn batch_req_one(units: u64, settle: u64, ctx: [u8; 32]) -> pbv2::ComputeBatchFingerprintRequest {
    pbv2::ComputeBatchFingerprintRequest {
        transaction_batch: vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new(format!("{units}")),
            transaction_data: Some(tx_data_v2(units, settle)),
        }],
        loader_context: Bytes::copy_from_slice(&ctx),
        page_sig: Bytes::new(),
        attester_sig: Bytes::new(),
        attester: Bytes::new(),
        _unknown_fields: Default::default(),
    }
}

/// Shared load state across the worker pool.
struct Load {
    clients: Vec<FingerprintServiceClientV2>,
    dead: Vec<AtomicBool>,
    settle: u64, // the settlement every generated tx carries (the cluster's genesis → epoch 0)
    units: AtomicU64, // global unique-tx cursor (every tx is a fresh FIRST claim)
    claimed: AtomicU64, // tx successfully claimed this phase
    errors: AtomicU64, // failed/timed-out batch calls this phase
}

/// Drive `concurrency` workers against the live nodes for `secs`, returning
/// `(tx_claimed, batch_errors, elapsed)`.
async fn run_phase(load: Arc<Load>, concurrency: u64, secs: u64) -> (u64, u64, Duration) {
    load.claimed.store(0, Ordering::Relaxed);
    load.errors.store(0, Ordering::Relaxed);
    let ctx = [0x5A_u8; 32];
    let deadline = Instant::now() + Duration::from_secs(secs);
    let started = Instant::now();
    let mut workers = Vec::with_capacity(concurrency as usize);
    for w in 0..concurrency {
        let load = load.clone();
        workers.push(tokio::spawn(async move {
            let mut node = (w as usize) % N;
            while Instant::now() < deadline {
                // Advance to the next live node.
                let mut hops = 0;
                loop {
                    node = (node + 1) % N;
                    if !load.dead[node].load(Ordering::Relaxed) {
                        break;
                    }
                    hops += 1;
                    if hops > N {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        break;
                    }
                }
                let base = load.units.fetch_add(batch(), Ordering::Relaxed);
                let req = batch_req(base, load.settle, ctx);
                match tokio::time::timeout(
                    Duration::from_secs(30),
                    load.clients[node].compute_batch_fingerprint(req),
                )
                .await
                {
                    Ok(Ok(resp)) => {
                        let n = resp.into_inner().results.len() as u64;
                        load.claimed.fetch_add(n, Ordering::Relaxed);
                    }
                    _ => {
                        load.errors.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }));
    }
    for w in workers {
        let _ = w.await;
    }
    (
        load.claimed.load(Ordering::Relaxed),
        load.errors.load(Ordering::Relaxed),
        started.elapsed(),
    )
}

fn report(phase: &str, tx: u64, errors: u64, elapsed: Duration) -> u64 {
    let secs = elapsed.as_secs_f64();
    let rate = (tx as f64 / secs).round() as u64;
    eprintln!(
        "[{phase}] {tx} tx claimed in {secs:.1}s → {rate} tx/s ({} batches/s of {}), {errors} failed batches — {:.1}% of the {TARGET_TX_PER_S} tx/s goal",
        (rate as f64 / batch() as f64).round() as u64,
        batch(),
        100.0 * rate as f64 / TARGET_TX_PER_S as f64,
    );
    rate
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "heavy 5-process load test; run with --ignored --nocapture"]
async fn throughput_100_batches_1000_tx_kill_one_of_five() {
    let concurrency = env_u64("FP_TP_CONCURRENCY", 16);
    let phase_secs = env_u64("FP_TP_PHASE_SECS", 15);

    let dir = std::env::temp_dir().join(format!("fp-tp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0 and every generated tx settles at it (epoch 0).
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..OPTS
    };
    let mut cluster = common::spawn_cluster(&dir, &opts);

    // Boot: probe ONE node until it computes (mirrors the proven multiprocess test).
    // Probing all N nodes here keeps every host's Evaluate actor busy, so on a slow machine none ever
    // gets a clean threshold window — one node succeeding means DKG is done cluster-wide.
    eprintln!("[boot] waiting for {N}-node distributed DKG…");
    let boot = Instant::now();
    let boot_client = opts.client(0);
    loop {
        if boot.elapsed() > Duration::from_secs(150) {
            panic!(
                "cluster never booted (multi-process DKG did not complete); node logs in {}",
                dir.display()
            );
        }
        match probe(&boot_client, genesis).await {
            Ok(_) => break,
            Err(e) => {
                eprintln!(
                    "[boot] t={:.0}s · node0 not ready: {e}",
                    boot.elapsed().as_secs_f64()
                );
                tokio::time::sleep(Duration::from_millis(400)).await;
            }
        }
    }
    eprintln!(
        "[boot] cluster serving (node0 computed F) after {:.0}s",
        boot.elapsed().as_secs_f64()
    );

    // Canary: claim a known tx under ctx_a now, so we can prove dedup still holds across
    // the fault by re-claiming it under a different ctx (→ DUPLICATE) on a survivor later.
    const CANARY: u64 = 42;
    const CTX_A: [u8; 32] = [0xA1; 32];
    const CTX_B: [u8; 32] = [0xB2; 32];
    let canary = claim_one(&opts.client_v2(0), CANARY, genesis, CTX_A).await;
    assert!(
        matches!(
            canary,
            Some(
                pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT
            )
        ),
        "canary claim should hold F, got {canary:?}"
    );

    let load = Arc::new(Load {
        clients: (0..N).map(|i| opts.client_v2(i)).collect(),
        dead: (0..N).map(|_| AtomicBool::new(false)).collect(),
        settle: genesis,
        units: AtomicU64::new(1_000_000),
        claimed: AtomicU64::new(0),
        errors: AtomicU64::new(0),
    });

    // Phase 1 — all 5 nodes live: measure peak sustained throughput.
    eprintln!("[phase1] driving full compute+dedup load, {concurrency} workers, {phase_secs}s, all {N} nodes…");
    let (tx1, err1, el1) = run_phase(load.clone(), concurrency, phase_secs).await;
    let rate1 = report("phase1 (5/5 live)", tx1, err1, el1);
    assert!(tx1 > 0, "no claims finalized with all {N} nodes up");

    // Kill 1 node — the max a 5-node N3f1 committee tolerates (4 live = quorum = t).
    eprintln!(
        "[fault] killing node {KILL} (→ {} live, the f=1 fault limit)…",
        N - 1
    );
    load.dead[KILL].store(true, Ordering::Relaxed);
    let _ = cluster.0[KILL].kill();
    let _ = cluster.0[KILL].wait();
    tokio::time::sleep(Duration::from_secs(3)).await; // let consensus notice + re-elect

    // Phase 2 — 4 nodes live: the service must keep serving (liveness under f=1).
    eprintln!(
        "[phase2] driving load on the surviving {} nodes, {phase_secs}s…",
        N - 1
    );
    let (tx2, err2, el2) = run_phase(load.clone(), concurrency, phase_secs).await;
    let _rate2 = report("phase2 (4/5 live)", tx2, err2, el2);
    assert!(
        tx2 > 0,
        "service did NOT survive killing 1 of {N} (no claims finalized with 4 live)"
    );

    // Dedup correctness still holds under the reduced committee: re-claim the canary tx
    // (claimed under CTX_A before the fault) under CTX_B on a SURVIVING node → DUPLICATE,
    // proving its F is in the replicated set even after losing a node.
    let live = (0..N).find(|&i| i != KILL).unwrap();
    let status = claim_one(&load.clients[live], CANARY, genesis, CTX_B).await;
    assert_eq!(
        status,
        Some(pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE),
        "the canary must be a DUPLICATE under a new ctx on a surviving node, got {status:?}"
    );

    eprintln!(
        "[result] peak {rate1} tx/s ({} batches/s of {}) with 5 nodes; survived killing 1 (4 live) with dedup intact. \
         Goal was {TARGET_TX_PER_S} tx/s (100 batches/s × 1000).",
        (rate1 as f64 / batch() as f64).round() as u64,
        batch(),
    );
    let _ = std::fs::remove_dir_all(&dir);
}
