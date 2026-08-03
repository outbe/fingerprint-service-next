//! Multi-process e2e for the **production p2p profile**: the committee of `mesh_mode.rs` with
//! `mesh.profile = "recommended"` instead of `"local"`.
//!
//! Every other mesh test runs `"local"`, which upstream documents as *not recommended in
//! production*. It is used because four nodes on one box share one source IP, and `recommended()`
//! is built for hosts that do not:
//!
//! | knob | `local` | `recommended` |
//! |---|---|---|
//! | `allowed_handshake_rate_per_ip` | 16/s | **1 per 5 s** |
//! | `peer_connection_cooldown` | 1 s | **60 s** |
//! | `dial_frequency` | 500 ms | 1 s |
//!
//! On shared loopback those two combine into a hard, quantised cost. Each listener admits ONE
//! inbound handshake per 5 s from `127.0.0.1`, so of the three peers dialing a given host inside
//! the first seconds, two are turned away before the handshake
//! (`.../lookup/actors/listener.rs:250`, `ip exceeded handshake rate limit`). A turned-away dial
//! releases its reservation, and `Record::reserve` has already pushed `next_reservable_at` out by
//! the 60 s cooldown — so the retry is a full **round** later, not a second later. A four-node
//! clique needs six links and gets ~4 in round 1, so it costs two or three rounds.
//!
//! That matters because the boot DKG is **one-shot**: `run_boot_dkg` is not retried, and a node
//! whose mesh is still incomplete when it fires exits with `distributed DKG failed`. So the
//! question this test answers is not "is `recommended` slower" but "is `committee.mesh_warmup_secs`
//! enough to absorb it, or is shared loopback simply outside the profile's envelope".
//!
//! # Measured, on this box, before the constant below was chosen
//!
//! Mesh completion (every node holding all three peers), 13 runs of four `node-full` processes on
//! `127.0.0.1` under `recommended`: **78, 86, 88, 93, 101, 102, 106, 109, 109, 114, 115, 115,
//! 118 s** — i.e. two to three 60–90 s rounds, never the sub-2 s that `local` gives.
//!
//! End-to-end (all four processes serving a fingerprint) by `mesh_warmup_secs`:
//!
//! | warmup | result |
//! |---|---|
//! | 30 s | **0/1** — all four exited: `distributed DKG failed` (fired at ~30 s, on a 2-link mesh) |
//! | 120 s | 1/1, serving at 129 s |
//! | 135 s | 1/1, serving at 143 s |
//! | 150 s | **4/5** — one run: all four exited `player finalize: DkgFailed` |
//! | 240 s | 1/1, serving at 249 s |
//! | **300 s** | **6/6**, serving at 312–317 s (plus 3/3 for this test itself, 313–318 s) |
//!
//! So: `recommended` DOES boot on shared loopback, and it is the warmup alone that decides
//! whether it does. 150 s is NOT enough — it is above every formation time observed, and it still
//! lost a run, which is the whole reason this is stated as a measurement and not as arithmetic.
//! [`WARMUP_SECS`] is 300: ~2.5× the observed worst formation and enough for three full 90 s
//! rounds. A future flake here means a fourth round was needed, not that the profile is broken —
//! raise the warmup.
//!
//! The table above measures the **pre-barrier** boot, where the warmup was a blind sleep and the
//! run at 150 s lost by dealing into a mesh that was not up yet. `mesh_warmup_secs` is now the
//! upper bound on a readiness barrier instead: the node deals as soon as every peer confirms it
//! can hear the committee, and a mesh that never converges fails the bound rather than dealing
//! into the dark. That is why this test now asserts the boot tracks mesh FORMATION and not the
//! constant — the numbers in the table are the cost of the profile, not of the timer.
//!
//! # Why this test cannot pass vacuously
//!
//! A `profile` typo, or a harness that quietly fell back to `local`, would make this test *faster*
//! and still green. Three assertions close that off before any behaviour is asserted:
//!   * the config each node is running resolves to `P2pPolicy::Mesh { profile: Recommended, .. }`;
//!   * the cluster logged `ip exceeded handshake rate limit` — a line the 16/s `local` quota
//!     cannot produce here;
//!   * mesh completion took longer than [`MIN_FORMATION_SECS`], read out of the nodes' own log
//!     timestamps. This cluster, run with the single word `recommended` changed to `local`,
//!     completes in **1.6 s** (per-node 0.5–1.6) against **115 s** under `recommended` — the
//!     threshold sits in a two-order-of-magnitude gap, so it discriminates the profiles without
//!     pinning any timing.
//!
//! Slow by construction (a >300 s warmup, then a DKG), so `#[ignore]`d — run with
//! `cargo test -p fp-bin --test mesh_recommended --release -- --ignored`.

mod common;

use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, Instant};

use pilota::{Bytes, FastStr};

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use fp_bin::config::Config;
use fp_bin::mesh::{resolve, MeshProfile, P2pPolicy, Role};

use common::{ClusterOpts, MeshOpts};

const N: usize = 4;
const EPOCH: u32 = 2907;
const SECS: u64 = 1_758_628_800; // a settlement instant in epoch 2907
// Clear of multiprocess.rs (29_000), light_multiprocess.rs (29_100), mesh_mode.rs (29_200) and
// mesh_dns.rs (29_400).
const BASE_PORT: u16 = 29_500;
const GRPC_BASE: u16 = 53_500;

/// See the measurement table in the module docs. Not a guess: 150 s is above every observed mesh
/// formation time and still lost a run.
const WARMUP_SECS: u64 = 300;

/// How long after the warmup the committee gets to finish its DKG and open the gRPC door. The
/// measured gap is ~12–17 s; this is deliberate slack for a loaded box, not a second warmup.
const SERVE_BUDGET: Duration = Duration::from_secs(120);

/// The mesh must take LONGER than this to form, or the profile under test is not the one being
/// exercised. Well above `local`'s sub-2 s and well below every `recommended` measurement (78 s
/// was the fastest of 13), so it discriminates the two profiles without pinning the timing.
const MIN_FORMATION_SECS: f64 = 30.0;

const RECOMMENDED_MESH: MeshOpts = MeshOpts {
    // IP-addressed peers, exactly as `mesh_mode.rs` writes them: `profile` is the ONE variable
    // this test changes. (Names are `mesh_dns.rs`'s subject, and `localhost` resolving to both
    // `127.0.0.1` and `::1` would put half of all dials on a dead address — under a 60 s cooldown
    // that would confound the measurement above with a second, unrelated cost.)
    peer_host: "127.0.0.1",
    egress: None,
    profile: "recommended",
    warmup_secs: WARMUP_SECS,
};

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 0,
    epoch: EPOCH,
    genesis_secs: SECS,
    base_port: BASE_PORT,
    grpc_base: GRPC_BASE,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: None,
    active_generations: None,
    block_interval_secs: None,
    // Kill switch, as in `multiprocess.rs`: genesis day 20354 == opens_day(2908) − 2, so
    // the default lead would roll mid-test.
    rollover_lead_days: Some(0),
    // The handshake quota and every connection event are `debug!`-only in `commonware_p2p`, and
    // they are what proves this test ran the profile it claims to.
    log_to_files: true,
    rust_log: Some("warn,commonware_p2p=debug"),
    client_name: "fp-mesh-recommended",
};

/// Compute-only fingerprint; `None` if the node isn't answering yet.
async fn try_fp(client: &FingerprintServiceClient, units: u64) -> Option<Vec<u8>> {
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(common::tx_data(units, 340_000_000_000_000_000, SECS)),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(Duration::from_secs(15), client.compute_single_fingerprint(req))
        .await
        .ok()?
        .ok()?;
    Some(resp.into_inner().fingerprint?.fingerprint.to_vec())
}

/// Poll `client` until it serves a fingerprint, giving up at `deadline`.
///
/// Deadline-based rather than attempt-based because the budget here has to straddle a 300 s
/// warmup, and it fails the moment a node process has exited — a mesh that did not form in time
/// kills the node, and reporting *that* is far more useful than "never served a fingerprint".
async fn fp_until(
    cluster: &mut common::KillAll,
    client: &FingerprintServiceClient,
    units: u64,
    budget: Duration,
    label: &str,
) -> Vec<u8> {
    let start = Instant::now();
    loop {
        if let Some(v) = try_fp(client, units).await {
            return v;
        }
        cluster.assert_all_running(label);
        assert!(
            start.elapsed() < budget,
            "{label}: never served a fingerprint within {budget:?} — the node is still alive, so \
             it is not a DKG failure; check the mesh formation time in the node logs"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Compute + claim a one-item batch under `ctx` (v2 dedup path).
async fn try_claim(
    client: &FingerprintServiceClientV2,
    units: u64,
    ctx: [u8; 32],
) -> Option<(Vec<u8>, pbv2::DedupStatus, Vec<u8>)> {
    let req = pbv2::ComputeBatchFingerprintRequest {
        transaction_batch: vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new("x"),
            transaction_data: Some(common::tx_data_v2(units, 340_000_000_000_000_000, SECS)),
        }],
        loader_context: Bytes::copy_from_slice(&ctx),
        bdp_sig: Bytes::new(),
        page_sig: Bytes::new(),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(Duration::from_secs(25), client.compute_batch_fingerprint(req))
        .await
        .ok()?
        .ok()?;
    let item = resp.into_inner().results.into_iter().next()?;
    Some((item.fingerprint?.fingerprint.to_vec(), item.dedup_status, item.winning_context.to_vec()))
}

async fn claim_until(
    client: &FingerprintServiceClientV2,
    units: u64,
    ctx: [u8; 32],
    label: &str,
) -> (Vec<u8>, pbv2::DedupStatus, Vec<u8>) {
    for _ in 0..60 {
        if let Some(r) = try_claim(client, units, ctx).await {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: dedup claim never finalized");
}

/// Seconds-of-day from a `tracing` RFC 3339 log prefix (`2026-07-30T11:22:22.421893Z`), or `None`
/// for a continuation line. Only differences within one run are ever taken, so a bare
/// seconds-of-day is enough (and pulls in no date library).
fn log_seconds(line: &str) -> Option<f64> {
    // The timestamp is the first whitespace-delimited field of a new event line.
    let time = line.split_whitespace().next()?.split_once('T')?.1.strip_suffix('Z')?;
    let mut parts = time.split(':');
    let h: f64 = parts.next()?.parse().ok()?;
    let m: f64 = parts.next()?.parse().ok()?;
    let s: f64 = parts.next()?.parse().ok()?;
    Some(h * 3600.0 + m * 60.0 + s)
}

/// How long after its own first log line node `name` held all `N - 1` of its peers — i.e. when its
/// view of the mesh became complete. `None` if it never did.
///
/// Read from `commonware_p2p`'s own `peer ready peer=<hex>` lines, which are emitted once per
/// established connection (inbound or outbound), so this counts LINKS and not dial attempts.
fn mesh_complete_after(dir: &Path, name: &str) -> Option<f64> {
    let log = common::read_log(dir, name);
    let mut first = None;
    let mut seen: HashSet<&str> = HashSet::new();
    for line in log.lines() {
        let Some(t) = log_seconds(line) else { continue };
        let t0 = *first.get_or_insert(t);
        if !line.contains("peer ready") {
            continue;
        }
        let Some(peer) = line.split("peer=").nth(1).map(|s| s.split_whitespace().next().unwrap_or(s))
        else {
            continue;
        };
        seen.insert(peer);
        if seen.len() == N - 1 {
            // Log timestamps are monotonic within a process, so this is the completion instant.
            return Some(((t - t0) + 86_400.0) % 86_400.0);
        }
    }
    None
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "very slow multi-process e2e: a 300s p2p warmup under the production handshake profile; run with --ignored"]
async fn the_production_handshake_profile_boots_on_shared_loopback_given_enough_warmup() {
    let dir = std::env::temp_dir().join(format!("fp-mesh-recommended-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut cluster = common::spawn_mesh_cluster_with(&dir, &OPTS, &RECOMMENDED_MESH);

    // 0. Before anything else: every node really is running the production profile. A `profile`
    // typo is a load error, but a harness that wrote `"local"` would be a green test proving
    // nothing, so this is read back out of the file each node is running.
    for i in 0..N {
        let path = dir.join(format!("node{i}.conf"));
        let cfg = Config::load(path.to_str().unwrap()).expect("the node's own config");
        assert_eq!(
            resolve(&cfg, Role::Full).expect("resolution").p2p,
            P2pPolicy::Mesh {
                profile: MeshProfile::Recommended,
                allow_private_ips: true,
                bypass_ip_check: false,
            },
            "node {i} is not running the production profile"
        );
    }

    // 1. The committee boots. `assert_all_running` inside the poll turns the failure this test
    // exists to detect — a mesh that did not form before the one-shot DKG fired — into an
    // immediate, named panic rather than a silent wait.
    let started = Instant::now();
    let budget = Duration::from_secs(WARMUP_SECS) + SERVE_BUDGET;
    let c0 = OPTS.client(0);
    let fp_a = fp_until(&mut cluster, &c0, 12, budget, "node0 (recommended)").await;
    let boot = started.elapsed();
    assert_eq!(fp_a.len(), 32, "F is a 32-byte field element");
    assert_eq!(fp_a, try_fp(&c0, 12).await.expect("second"), "same tx ⇒ same F");
    assert_ne!(fp_a, try_fp(&c0, 99).await.expect("third"), "different tx ⇒ different F");
    for i in 1..N {
        let ci = OPTS.client(i);
        let fp_i = fp_until(&mut cluster, &ci, 12, SERVE_BUDGET, &format!("node{i} (recommended)")).await;
        assert_eq!(fp_i, fp_a, "node {i} computed a different F — the committee did not agree");
    }
    // The boot timing is asserted against measured mesh formation in step 4, where the per-node
    // `peer ready` timestamps are available.

    // 2. Cross-process dedup over the production profile: only possible if all four agreed on one
    // log, i.e. the whole clique authenticated despite the per-IP handshake quota.
    let ctx_a = [0xAA_u8; 32];
    let ctx_b = [0xBB_u8; 32];
    let (f_a, status_a, _) = claim_until(&OPTS.client_v2(0), 12, ctx_a, "first@node0").await;
    assert!(
        matches!(status_a, pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT),
        "ctx_a must hold F, got {status_a:?}"
    );
    let (f_b, status_b, winner) = claim_until(&OPTS.client_v2(1), 12, ctx_b, "duplicate@node1").await;
    assert_eq!(f_a, f_b, "same tx yields the same F on every node");
    assert_eq!(
        status_b,
        pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE,
        "same F under a different cursor, seen on a DIFFERENT process, must be a duplicate"
    );
    assert_eq!(winner.as_slice(), &ctx_a[..], "the winning cursor is node 0's first claim");

    // 3. **The quota really bit.** Under `local`'s 16 handshakes/s per IP this cluster connects in
    // under two seconds and never logs a rate-limit rejection; under `recommended` the shared
    // `127.0.0.1` is throttled to one per 5 s. If this assertion ever stops holding, the test has
    // stopped exercising the thing it is named after.
    let rejected: usize = (0..N)
        .map(|i| {
            common::read_log(&dir, &format!("node{i}"))
                .matches("ip exceeded handshake rate limit")
                .count()
        })
        .sum();
    assert!(
        rejected > 0,
        "no node turned away an inbound handshake on the per-source-IP quota — four hosts sharing \
         127.0.0.1 under `recommended` must, so this run did not use that profile's limits"
    );

    // 4. …and the cost it imposes is the one the warmup exists for: the mesh took a multiple of a
    // dial round to complete, not the sub-second `local` takes. Read from each node's own
    // `peer ready` timestamps, so it measures links established and not merely elapsed time.
    let formation: Vec<f64> = (0..N)
        .map(|i| {
            mesh_complete_after(&dir, &format!("node{i}"))
                .unwrap_or_else(|| panic!("node {i} never held all {} peers", N - 1))
        })
        .collect();
    let slowest = formation.iter().copied().fold(f64::MIN, f64::max);
    assert!(
        slowest > MIN_FORMATION_SECS,
        "the mesh completed in {slowest:.1}s (per-node {formation:?}), faster than \
         {MIN_FORMATION_SECS}s — that is `local` timing, so the 60 s cooldown and the per-IP \
         handshake quota were not in force and this test proves nothing about `recommended`"
    );
    assert!(
        slowest < WARMUP_SECS as f64,
        "the mesh completed at {slowest:.1}s, after the {WARMUP_SECS}s bound — the readiness \
         barrier would have timed out; raise committee.mesh_warmup_secs"
    );
    // 5. The barrier's two halves. Serving cannot begin before the mesh was complete — that
    // ordering is the bug this replaced, where a blind timer let a node deal into links that were
    // still coming up. And it must not wait out the bound either: the boot cost is formation plus
    // the DKG, so a boot at `WARMUP_SECS` or later would mean the barrier had degraded back into a
    // sleep.
    assert!(
        boot >= Duration::from_secs_f64(slowest),
        "served at {boot:?}, before the mesh was complete at {slowest:.1}s — the readiness \
         barrier released early and the DKG dealt into an unformed mesh"
    );
    assert!(
        boot < Duration::from_secs(WARMUP_SECS),
        "served at {boot:?} with the mesh complete at {slowest:.1}s, at or past the \
         {WARMUP_SECS}s bound — the barrier is behaving like the blind warmup it replaced"
    );
    // Not an assertion, a record: this is the number the constant above was chosen from, so a
    // future flake can be read against it.
    eprintln!(
        "recommended profile on shared loopback: mesh complete at {slowest:.1}s (per-node \
         {formation:?}), {rejected} inbound handshakes turned away by the per-IP quota, serving at \
         {boot:?} with mesh_warmup_secs = {WARMUP_SECS}"
    );

    drop(cluster);
    let _ = std::fs::remove_dir_all(&dir);
}
