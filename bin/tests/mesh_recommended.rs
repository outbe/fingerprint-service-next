//! Multi-process e2e for the **production p2p profile under a throttled mesh**: the committee
//! of `mesh_mode.rs` with `mesh.profile = "recommended"`, plus the handshake quota pinned to
//! its tightest expressible value through the config-governed tuning keys.
//!
//! The handshake quota and peer cooldown are CONFIG-governed now (`P2pTuning`; shipped
//! defaults 128/s per IP, 30 s cooldown — sized so peers sharing a source IP never throttle),
//! so the `recommended` profile alone no longer serialises a shared-loopback clique the way
//! upstream's built-ins (1 handshake per IP per 5 s, 60 s cooldown) used to. This test pins
//! that adversarial posture back on deliberately:
//!
//! | knob | shipped default | pinned here |
//! |---|---|---|
//! | `handshakes_per_ip_per_sec` | 128 | **1** |
//! | `peer_connection_cooldown_secs` | 30 | **60** |
//!
//! On shared loopback those two combine into a hard, quantised cost. Four nodes start
//! simultaneously and each listener sees several handshakes from `127.0.0.1` in the same
//! first second, so all but one are turned away before the handshake
//! (`.../lookup/actors/listener.rs`, `ip exceeded handshake rate limit`). A turned-away dial
//! releases its reservation, and `Record::reserve` has already pushed `next_reservable_at` out
//! by the 60 s cooldown — so the retry is a full **round** later, not a second later. A
//! four-node clique needs six links, so it costs one or more rounds. That serialised-then-
//! converged boot is exactly the shape a mis-set production topology (e.g. every peer arriving
//! through one load-balancer source IP) produces — and pinning it through the config keys also
//! proves, end-to-end in real processes, that the tuning keys reach the transport.
//!
//! The boot DKG used to be **one-shot** behind a `mesh_warmup_secs` sleep, and this test's
//! original job was measuring how much warmup the profile needed (300 s, measured). That
//! knob is DELETED (refactoring plan §6.1): gen-0 boot ceremonies are keyring-driver
//! rounds now — height-anchored, retried fail-safe until the whole committee is connected
//! — so the question this test answers became "does a committee CONVERGE on shared loopback
//! through those retries while the handshake quota really bites".
//!
//! # Measured, on this box (pre-§6.1, still the formation-cost reference)
//!
//! Mesh completion (every node holding all three peers), 13 runs of four `node-full` processes
//! on `127.0.0.1` under upstream `recommended`'s built-in 1-per-5 s quota: **78, 86, 88, 93,
//! 101, 102, 106, 109, 109, 114, 115, 115, 118 s** — i.e. two to three 60–90 s rounds, never
//! the sub-2 s an unthrottled clique gives. The pinned reconstruction (1/s instead of
//! 1-per-5 s, same 60 s cooldown) is quantised by the same cooldown rounds, so it lands in
//! the same order of magnitude; the serve budget below is that worst formation plus generous
//! slack for the retry cadence (a failed boot attempt is bounded by its phase deadlines and
//! re-anchors on a later finalized height) and the four serialized DKGs themselves.
//!
//! # Why this test cannot pass vacuously
//!
//! A tuning-key typo, or a harness that quietly dropped the pinned quota, would make this test
//! *faster* and still green. Three assertions close that off before any behaviour is asserted:
//!   * the config each node is running resolves to `P2pPolicy::Mesh` with the Recommended
//!     profile AND the pinned tuning (1 handshake/s per IP, 60 s cooldown) — proving the keys
//!     travelled config → resolve → policy;
//!   * the cluster logged `ip exceeded handshake rate limit` — a line the shipped 128/s
//!     default cannot produce from four loopback hosts;
//!   * mesh completion took longer than [`MIN_FORMATION_SECS`], read out of the nodes' own log
//!     timestamps. This cluster, run without the pinned quota keys, completes in under 2 s
//!     (measured 1.6 s under `local`'s 16/s, and the shipped default is 8× looser still)
//!     against ~2 min throttled — the threshold sits in a two-order-of-magnitude gap, so it
//!     discriminates throttled from unthrottled without pinning any timing.
//!
//! Slow by construction (a ~2 min mesh formation under the production profile, then the
//! DKGs), so `#[ignore]`d — run with
//! `cargo test -p fp-bin --test mesh_recommended --profile ci -- --ignored` (the profile CI builds
//! the gates with — see `[profile.ci]` in the root `Cargo.toml`).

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
// Clear of multiprocess.rs (29_000), light_multiprocess.rs (29_100), mesh_mode.rs (29_200) and
// mesh_dns.rs (29_400).
const BASE_PORT: u16 = 29_500;
const GRPC_BASE: u16 = 53_500;

/// The whole-boot budget: the measured worst mesh formation (118 s of 13 runs) plus wide
/// slack for the fail-safe boot-round retry cadence, the four serialized DKGs and a loaded
/// box. A budget only costs wall clock when the test is already failing; on success this
/// returns as soon as the committee serves.
const SERVE_BUDGET: Duration = Duration::from_secs(420);

/// The mesh must take LONGER than this to form, or the pinned throttling posture is not the
/// one being exercised. Well above an unthrottled clique's sub-2 s and well below every
/// throttled measurement (78 s was the fastest of 13 under upstream's tighter 1-per-5 s), so
/// it discriminates throttled from unthrottled without pinning the timing.
const MIN_FORMATION_SECS: f64 = 30.0;

const RECOMMENDED_MESH: MeshOpts = MeshOpts {
    // IP-addressed peers, exactly as `mesh_mode.rs` writes them. (Names are `mesh_dns.rs`'s
    // subject, and `localhost` resolving to both `127.0.0.1` and `::1` would put half of all
    // dials on a dead address — under a 60 s cooldown that would confound the measurement
    // above with a second, unrelated cost.)
    peer_host: "127.0.0.1",
    egress: None,
    profile: "recommended",
    // The adversarial posture this test exists for (see the module doc): the tightest
    // expressible per-IP quota plus upstream `recommended`'s original 60 s cooldown — the
    // shipped defaults (128/s, 30 s) deliberately never throttle a shared-source clique.
    handshakes_per_ip_per_sec: Some(1),
    peer_connection_cooldown_secs: Some(60),
};

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 0,
    genesis_secs: 0, // the gate sets the spawn instant (`common::now_secs`) per cluster
    base_port: BASE_PORT,
    grpc_base: GRPC_BASE,
    combine_timeout_ms: 5000,
    log_level: "warn",
    reshare_interval_blocks: None,
    active_generations: None,
    epoch_len_secs: None,
    // Kill switch, as in `multiprocess.rs`: keep rollover inert (with real 86 400-s days
    // the consensus day never leaves 0 mid-test anyway).
    rollover_lead_days: Some(0),
    log_to_files: true,
    rust_log: Some("warn,commonware_p2p=debug"),
    client_name: "fp-mesh-recommended",
    // Authentication off (`enclaves { authenticate = false }`) — this gate is not about who
    // may claim or seal. The L2-authenticated path is exercised by `multiprocess.rs`.
    l2_rpc_port: None,
    metrics_base: None,
};

/// Compute-only fingerprint of a tx settled at `settle`; `None` if the node isn't answering yet.
async fn try_fp(client: &FingerprintServiceClient, units: u64, settle: u64) -> Option<Vec<u8>> {
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(common::tx_data(units, 340_000_000_000_000_000, settle)),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(
        Duration::from_secs(15),
        client.compute_single_fingerprint(req),
    )
    .await
    .ok()?
    .ok()?;
    Some(resp.into_inner().fingerprint?.fingerprint.to_vec())
}

/// Poll `client` until it serves a fingerprint, giving up at `deadline`.
///
/// Deadline-based rather than attempt-based because the budget here has to straddle a ~2 min
/// mesh formation plus the retrying boot rounds, and it fails the moment a node process has
/// exited — a startup rejection or storage halt kills a node, and reporting *that* is far
/// more useful than "never served a fingerprint".
async fn fp_until(
    cluster: &mut common::KillAll,
    client: &FingerprintServiceClient,
    units: u64,
    settle: u64,
    budget: Duration,
    label: &str,
) -> Vec<u8> {
    let start = Instant::now();
    loop {
        if let Some(v) = try_fp(client, units, settle).await {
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
    settle: u64,
    ctx: [u8; 32],
) -> Option<(Vec<u8>, pbv2::DedupStatus, Vec<u8>)> {
    let req = pbv2::ComputeBatchFingerprintRequest {
        transaction_batch: vec![pbv2::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new("x"),
            transaction_data: Some(common::tx_data_v2(units, 340_000_000_000_000_000, settle)),
        }],
        loader_context: Bytes::copy_from_slice(&ctx),
        page_sig: Bytes::new(),
        attester: Bytes::new(),
        enclave_pk: Bytes::new(),
        _unknown_fields: Default::default(),
    };
    let resp = tokio::time::timeout(
        Duration::from_secs(25),
        client.compute_batch_fingerprint(req),
    )
    .await
    .ok()?
    .ok()?;
    let item = resp.into_inner().results.into_iter().next()?;
    Some((
        item.fingerprint?.fingerprint.to_vec(),
        item.dedup_status,
        item.winning_context.to_vec(),
    ))
}

async fn claim_until(
    client: &FingerprintServiceClientV2,
    units: u64,
    settle: u64,
    ctx: [u8; 32],
    label: &str,
) -> (Vec<u8>, pbv2::DedupStatus, Vec<u8>) {
    for _ in 0..60 {
        if let Some(r) = try_claim(client, units, settle, ctx).await {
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
    let time = line
        .split_whitespace()
        .next()?
        .split_once('T')?
        .1
        .strip_suffix('Z')?;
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
        let Some(peer) = line
            .split("peer=")
            .nth(1)
            .map(|s| s.split_whitespace().next().unwrap_or(s))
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
#[ignore = "very slow multi-process e2e: ~2 min of mesh formation under the production handshake profile; run with --ignored"]
async fn the_production_handshake_profile_converges_on_shared_loopback() {
    let dir = std::env::temp_dir().join(format!("fp-mesh-recommended-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0 and every settlement below derives from it.
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..OPTS
    };
    let mut cluster = common::spawn_mesh_cluster_with(&dir, &opts, &RECOMMENDED_MESH);

    // 0. Before anything else: every node really is running the production profile WITH the
    // pinned throttling posture. A key typo is a load error, but a harness that quietly
    // dropped the tuning keys would be a green test proving nothing, so this is read back out
    // of the file each node is running.
    for i in 0..N {
        let path = dir.join(format!("node{i}.conf"));
        let cfg = Config::load(path.to_str().unwrap()).expect("the node's own config");
        assert_eq!(
            resolve(&cfg, Role::Full).expect("resolution").p2p,
            P2pPolicy::Mesh {
                profile: MeshProfile::Recommended,
                allow_private_ips: true,
                bypass_ip_check: false,
                tuning: fp_bin::mesh::P2pTuning {
                    handshakes_per_ip_per_sec: std::num::NonZeroU32::new(1).unwrap(),
                    peer_connection_cooldown_secs: 60,
                    ..fp_bin::mesh::P2pTuning::default()
                },
            },
            "node {i} is not running the production profile with the pinned quota"
        );
    }

    // 1. The committee converges: the boot rounds keep failing fail-safe while the per-IP
    // handshake quota serialises the clique, then complete once the mesh does.
    // `assert_all_running` inside the poll turns a node death (startup rejection, storage
    // halt) into an immediate, named panic rather than a silent wait.
    let started = Instant::now();
    let c0 = opts.client(0);
    let fp_a = fp_until(
        &mut cluster,
        &c0,
        12,
        genesis,
        SERVE_BUDGET,
        "node0 (recommended)",
    )
    .await;
    let boot = started.elapsed();
    assert_eq!(fp_a.len(), 32, "F is a 32-byte field element");
    assert_eq!(
        fp_a,
        try_fp(&c0, 12, genesis).await.expect("second"),
        "same tx ⇒ same F"
    );
    assert_ne!(
        fp_a,
        try_fp(&c0, 99, genesis).await.expect("third"),
        "different tx ⇒ different F"
    );
    for i in 1..N {
        let ci = opts.client(i);
        let fp_i = fp_until(
            &mut cluster,
            &ci,
            12,
            genesis,
            SERVE_BUDGET,
            &format!("node{i} (recommended)"),
        )
        .await;
        assert_eq!(
            fp_i, fp_a,
            "node {i} computed a different F — the committee did not agree"
        );
    }

    // 2. Cross-process dedup over the production profile: only possible if all four agreed on one
    // log, i.e. the whole clique authenticated despite the per-IP handshake quota.
    let ctx_a = [0xAA_u8; 32];
    let ctx_b = [0xBB_u8; 32];
    let (f_a, status_a, _) =
        claim_until(&opts.client_v2(0), 12, genesis, ctx_a, "first@node0").await;
    assert!(
        matches!(
            status_a,
            pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT
        ),
        "ctx_a must hold F, got {status_a:?}"
    );
    let (f_b, status_b, winner) =
        claim_until(&opts.client_v2(1), 12, genesis, ctx_b, "duplicate@node1").await;
    assert_eq!(f_a, f_b, "same tx yields the same F on every node");
    assert_eq!(
        status_b,
        pbv2::DedupStatus::DEDUP_STATUS_DUPLICATE,
        "same F under a different cursor, seen on a DIFFERENT process, must be a duplicate"
    );
    assert_eq!(
        winner.as_slice(),
        &ctx_a[..],
        "the winning cursor is node 0's first claim"
    );

    // 3. **The quota really bit.** Under the shipped 128/s default this cluster connects in
    // under two seconds and never logs a rate-limit rejection; with the pinned 1/s the shared
    // `127.0.0.1` throttles the clique. If this assertion ever stops holding, the test has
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
         127.0.0.1 under the pinned 1/s quota must, so this run did not apply the tuning keys"
    );

    // 4. …and the cost it imposes is the one the fail-safe boot retries absorb: the mesh took
    // a multiple of a dial round to complete, not the sub-second `local` takes. Read from each
    // node's own `peer ready` timestamps, so it measures links established and not merely
    // elapsed time.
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
         {MIN_FORMATION_SECS}s — that is unthrottled timing, so the pinned 60 s cooldown and \
         1/s per-IP quota were not in force and this test proves nothing about a throttled boot"
    );
    // Not an assertion, a record: the number the serve budget was chosen from, so a future
    // flake can be read against it.
    eprintln!(
        "recommended profile on shared loopback: mesh complete at {slowest:.1}s (per-node \
         {formation:?}), {rejected} inbound handshakes turned away by the per-IP quota, serving at \
         {boot:?} via fail-safe boot-round retries (no warmup knob)"
    );

    drop(cluster);
    let _ = std::fs::remove_dir_all(&dir);
}
