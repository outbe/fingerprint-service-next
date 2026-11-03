//! Multi-process e2e for the **light node** over the REAL transport: 4 `node-full` processes
//! plus one `node-light` process, all in the committee's one authenticated mesh.
//!
//! `light_node.rs` covers the same wiring on the simulated network, but it cannot see this
//! test's subject: a light node shares the mesh with full nodes that run an always-on Simplex,
//! and Simplex broadcasts votes (channel 3) and certificates (4) — and the marshal proposes
//! blocks (7) — with `Recipients::All`, which the router fans out to every *connected* peer
//! with no primary/secondary filter. The marshal's resolver (5) and backfill (6) address peers
//! drawn from the p2p oracle, which likewise knows the light node. A receiving peer builds its
//! rate-limiter map only from the channels it registered, so an unregistered channel is
//! `Error::InvalidChannel` and tears the WHOLE connection down — including the Evaluate link
//! the light node needs. Before `node-light` registered drain sinks on the FS ids its links churned at
//! the Simplex vote rate; the simulated network in `light_node.rs` runs no Simplex at all, so
//! nothing caught it.
//!
//! Two assertions, both of which the churn breaks:
//!   1. the light node's `F` equals a full node's, **repeatedly** over a sustained window, and
//!   2. its p2p log shows one connection per committee peer, not a reconnect loop.
//!
//! Heavy (spawns 5 binaries + p2p mesh formation + live DKG), so `#[ignore]`d like the other
//! multi-process tests — run with `cargo test -p fp-bin --test light_multiprocess --release --
//! --ignored`.

mod common;

use std::time::Duration;

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;

use common::ClusterOpts;

const N: usize = 4;
const LIGHT: usize = 1;
const SEED: u64 = 7;
const BASE_PORT: u16 = 29_100; // node i → +i, light slot i → +N+i (clear of multiprocess.rs)
const GRPC_BASE: u16 = 53_100; // node i → +i, light slot i → +N+i

/// `warn` everywhere plus the one p2p module that logs a connection coming up ("peer started",
/// `authenticated::lookup::actors::spawner`), which is how the churn assertion counts links.
const RUST_LOG: &str = "warn,commonware_p2p::authenticated::lookup::actors::spawner=debug";

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: LIGHT,
    seed: SEED,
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
    log_to_files: true, // the churn assertion reads light0.log
    rust_log: Some(RUST_LOG),
    client_name: "fp-lmp",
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

/// Poll `client` until it serves a fingerprint, up to `attempts` × 200 ms.
async fn fp_until(
    client: &FingerprintServiceClient,
    units: u64,
    settle: u64,
    attempts: usize,
    label: &str,
) -> Vec<u8> {
    for _ in 0..attempts {
        if let Some(v) = try_fp(client, units, settle).await {
            return v;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: never served a fingerprint");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full + a node-light process; run with --ignored"]
async fn light_node_joins_a_real_committee_and_keeps_its_links() {
    let dir = std::env::temp_dir().join(format!("fp-lmp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0 and every settlement below derives from it.
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..OPTS
    };
    let _cluster = common::spawn_cluster(&dir, &opts);

    // The committee boots (mesh formation + the gen-0 driver rounds + the Finalize a light
    // node fetches). Budget: 4 serialized gen-0 rounds (~12 s each) plus one boot-retry
    // grid wave (~30-60 s) if the first round catches the 5-process mesh still forming.
    let full = opts.client(0);
    let fp_full = fp_until(&full, 12, genesis, 900, "node0").await;
    assert_eq!(fp_full.len(), 32, "F is a 32-byte field element");

    // The light node fetches the epoch directory from a full node and gathers `t` shards over
    // the REAL mesh. Its F must equal the committee's — it holds no share, so every shard came
    // over the wire.
    let light = opts.light_client(0);
    let fp_light = fp_until(&light, 12, genesis, 400, "light0").await;
    assert_eq!(
        fp_light, fp_full,
        "light-node F must equal the committee's F"
    );

    // Sustained: an Evaluate link that is torn down by a stray consensus frame re-forms on a
    // dial cooldown, so a churning light node answers intermittently at best. Every call in
    // this window must succeed.
    for round in 0..10 {
        let units = 100 + round as u64;
        let want = try_fp(&full, units, genesis)
            .await
            .expect("committee still serving");
        let got = try_fp(&light, units, genesis).await.unwrap_or_else(|| {
            panic!("light node stopped serving at round {round} — its Evaluate links are churning")
        });
        assert_eq!(
            got, want,
            "light-node F diverged from the committee's at round {round}"
        );
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    // The link-churn assertion. One "peer started" per committee peer is the healthy steady
    // state; a torn-down connection re-dials and logs another. The bound is generous (2 per
    // link) so a boot-time dial race cannot fail the test, while the broken behaviour — a
    // teardown at the Simplex vote rate over a ~60 s run — is orders of magnitude above it.
    let log = std::fs::read_to_string(dir.join("light0.log")).expect("light0.log");
    let started = log.matches("peer started").count();
    assert!(
        started >= N,
        "light node never connected to all {N} committee peers (saw {started} 'peer started')"
    );
    assert!(
        started <= 2 * N,
        "light node's p2p links are churning: {started} 'peer started' for {N} peers \
         (expected one per peer). An unregistered channel tears the whole connection down."
    );

    let _ = std::fs::remove_dir_all(&dir);
}
