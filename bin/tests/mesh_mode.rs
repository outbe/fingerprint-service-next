//! Multi-process e2e for **explicit mesh mode**: the same four-node committee shape
//! `multiprocess.rs` runs, but with every identity and address DECLARED instead of derived.
//!
//! This is the strongest regression guard available without real hosts. Mesh mode's whole point
//! is to span hosts, and the one thing a loopback box cannot reproduce is distinct IPs — but
//! everything else that mode changes is exercised here for real: keys minted by the operator's
//! own `cli keygen` binary and read off disk at boot, a declared `committee_peers` list driving
//! the tracked p2p map and the share-index basis, a per-host `mesh.listen`, and the p2p profile
//! knobs. Nothing in the boot path after `fp_bin::mesh::resolve` can tell the two modes apart, so
//! a committee that completes a live DKG, serves a fingerprint and dedups across processes here
//! has exercised every line mesh mode added.
//!
//! Three things are asserted, in increasing order of specificity:
//!   1. the committee boots — four processes find each other over declared addresses, complete a
//!      distributed DKG, and serve a correct OPRF;
//!   2. dedup replicates across processes, which is only possible if all four agreed on one log;
//!   3. every host's generation-0 `Finalize` `members` vector is byte-identical. That is the
//!      property the "copy the cluster-wide block verbatim" rule exists to protect: the N
//!      submissions dedup to one command *only* if those bytes agree, and the endpoint text in
//!      them comes straight from each host's own copy of `committee_peers`.
//!
//! Heavy (spawns 4 binaries + p2p mesh formation + live DKG + dedup finalization), so `#[ignore]`d like
//! the other multi-process tests — run with
//! `cargo test -p fp-bin --test mesh_mode --profile ci -- --ignored` (the profile CI builds the
//! gates with: `release` optimisation without its fat-LTO link — see `[profile.ci]` in the root
//! `Cargo.toml`).
//!
//! The startup-rejection test at the bottom is NOT ignored: it is fast, and it is the one that
//! proves a half-configured mesh dies at boot with a message naming the offending key rather than
//! coming up as a host no peer will ever authenticate.

mod common;

use std::path::Path;
use std::time::Duration;

use pilota::{Bytes, FastStr};

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use fp_bin::config::Config;
use fp_bin::mesh::{resolve, Role};

use common::ClusterOpts;

const N: usize = 4;
const BASE_PORT: u16 = 29_200; // clear of multiprocess.rs (29_000) and light_multiprocess.rs (29_100)
const GRPC_BASE: u16 = 53_200;

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    // `seed` / `light_nodes` are seed-mode only and are ignored by `spawn_mesh_cluster` — there
    // is no `node.seed` in any config this test writes (it would be a hard load error).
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
    log_to_files: false,
    rust_log: None,
    client_name: "fp-mesh",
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
    for _ in 0..30 {
        if let Some(r) = try_claim(client, units, settle, ctx).await {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("{label}: dedup claim never finalized");
}

/// The `(share index, endpoint text, p2p key)` vector host `i` will submit in its generation-0
/// `Finalize`, rebuilt from the config file that host is actually running — the same two lines
/// the engine builds `KeyringParams::finalize_members` from (`node_set` enumerated,
/// `endpoint_of`; `fp_bin::engine::wiring`).
fn gen0_members(cfg_path: &Path) -> Vec<(u32, String, String)> {
    let cfg = Config::load(cfg_path.to_str().expect("utf8 path")).expect("the node's own config");
    let r = resolve(&cfg, Role::Full).expect("the node's own resolution");
    r.node_set
        .iter()
        .enumerate()
        .map(|(i, pk)| {
            let endpoint = r
                .endpoint_of
                .get(pk)
                .cloned()
                .expect("every member has an endpoint");
            (i as u32, endpoint, pk.to_string())
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes in mesh mode; run with --ignored"]
async fn a_declared_mesh_committee_boots_and_dedups_across_processes() {
    let dir = std::env::temp_dir().join(format!("fp-mesh-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0 and every settlement below derives from it.
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..OPTS
    };
    let _cluster = common::spawn_mesh_cluster(&dir, &opts);

    // 1. The committee boots over DECLARED addresses: four processes that know each other only
    // through `mesh.committee_peers` complete the distributed DKG.
    let c0 = opts.client(0);
    // 1200 attempts = 240 s, against a boot measured at ~65 s under the OLD 12 s fixed warmup
    // + one-shot DKG shape (the warmup is gone — boot rounds now start as soon as consensus
    // finalizes, so the boot should only get faster; the margin stays because CI once burned
    // an 80 s budget exactly, on a runner with a fraction of the cores). A budget only costs
    // wall clock when the test is already failing; on success this returns as soon as the
    // committee serves.
    let fp_a = fp_until(&c0, 12, genesis, 1200, "node0 (mesh mode)").await;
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

    // Every host serves the SAME F, which it can only do if all four agreed on one `PK_e` — i.e.
    // the declared peer list produced one committee, not two mutually-unauthenticated halves.
    for i in 1..N {
        let ci = opts.client(i);
        let fp_i = fp_until(&ci, 12, genesis, 400, &format!("node{i} (mesh mode)")).await;
        assert_eq!(
            fp_i, fp_a,
            "node {i} computed a different F — the committee did not agree"
        );
    }

    // 2. Cross-process dedup: claim F under ctx_a on node 0's process, then the same F under a
    // different cursor on node 1's — a duplicate, resolved by the finalized consensus order.
    let ctx_a = [0xAA_u8; 32];
    let ctx_b = [0xBB_u8; 32];
    let c0v2 = opts.client_v2(0);
    let (f_a, status_a, _) = claim_until(&c0v2, 12, genesis, ctx_a, "first@node0").await;
    assert!(
        matches!(
            status_a,
            pbv2::DedupStatus::DEDUP_STATUS_FIRST | pbv2::DedupStatus::DEDUP_STATUS_IDEMPOTENT
        ),
        "ctx_a must hold F, got {status_a:?}"
    );
    let c1v2 = opts.client_v2(1);
    let (f_b, status_b, winner) = claim_until(&c1v2, 12, genesis, ctx_b, "duplicate@node1").await;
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

    // 3. Every host's gen-0 `Finalize` members are byte-identical. The N submissions dedup to one
    // command only if they are — a per-host peer list (say, each host naming the others but not
    // itself) would produce N different commands and N directory entries, which is exactly the
    // silent divergence the cluster-wide-block rule prevents.
    let node0 = gen0_members(&dir.join("node0.conf"));
    assert_eq!(node0.len(), N, "the committee is the declared peer list");
    for i in 1..N {
        assert_eq!(
            gen0_members(&dir.join(format!("node{i}.conf"))),
            node0,
            "node {i}'s gen-0 Finalize members differ from node 0's — the N submissions would \
             not dedup to one command"
        );
    }
    // And the share index really is the SORTED position of the key, not the declared order: the
    // members list is sorted by public key, whatever order `cli keygen` emitted them in.
    let keys: Vec<&String> = node0.iter().map(|(_, _, pk)| pk).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(
        keys, sorted,
        "share index must be the sorted position of a host's public key"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// A mesh-mode host whose key is not in the peer list must DIE AT STARTUP naming the offending
/// key — never boot into a process that looks healthy but that no peer will ever authenticate,
/// whose only other symptom is a `debug!` log on four other machines.
///
/// This runs the real binary rather than calling `resolve_mesh`, because the unit tests cannot
/// see the thing that actually matters to an operator: that the failure reaches stderr and the
/// process exits non-zero, instead of being swallowed somewhere in the boot path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_is_not_in_the_peer_list_kills_the_process_at_startup() {
    let dir = std::env::temp_dir().join(format!("fp-mesh-reject-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Four listed hosts, plus a fifth identity that is deliberately NOT published.
    let peers: Vec<String> = (0..N)
        .map(|i| {
            common::keygen(
                &dir.join(format!("node{i}.key")),
                &format!("127.0.0.1:{}", 29_300 + i),
            )
        })
        .collect();
    let stranger = dir.join("stranger.key");
    common::keygen(&stranger, "127.0.0.1:29399");

    let cfg_path = dir.join("stranger.conf");
    std::fs::write(
        &cfg_path,
        format!(
            "node {{ index = 0 }}\n\
             mesh {{\n  listen = \"127.0.0.1:29399\"\n  private_key_file = \"{}\"\n  \
             committee_peers = [\n    {}\n  ]\n  \
             profile = \"local\"\n  allow_private_ips = true\n}}\n\
             dedup {{ genesis_secs = {} }}\n\
             grpc {{ listen = \"127.0.0.1:53299\" }}\n\
             log {{ level = \"warn\" }}\n",
            stranger.display(),
            peers.join("\n    "),
            common::now_secs(),
        ),
    )
    .unwrap();

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_node-full"))
        .arg(&cfg_path)
        .output()
        .expect("spawn node-full");
    assert!(
        !out.status.success(),
        "an unlisted key must not boot a node"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("mesh.committee_peers"),
        "the failure must name the list the key is missing from, got: {err}"
    );
    assert!(
        err.contains(&stranger.display().to_string()),
        "the failure must name the key file, got: {err}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
