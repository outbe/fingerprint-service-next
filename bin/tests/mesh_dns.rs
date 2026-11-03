//! Multi-process e2e for a **DNS-addressed** mesh: the committee of `mesh_mode.rs`, but with
//! every peer declared by NAME (`localhost:PORT` + an explicit `egress = "127.0.0.1"`) instead of
//! by `ip:port`.
//!
//! That one substitution changes what the transport does at three points that `mesh_mode.rs`
//! cannot reach, because an `ip:port` peer is an [`Ingress::Socket`] and never touches any of
//! them:
//!
//! 1. **The address variant.** A DNS peer is structurally always
//!    `Address::Asymmetric { ingress: Ingress::Dns { host, port }, egress }` — `Address::Symmetric`
//!    holds a bare `SocketAddr` and maps unconditionally to `Ingress::Socket`, so `Ingress::Dns`
//!    can only appear as `Asymmetric.ingress`.
//! 2. **Resolution, per dial, inside the dialer.** Nothing resolves the name at load time. The
//!    dialer calls `Ingress::resolve_filtered` on every single dial attempt
//!    (`commonware-p2p/src/authenticated/lookup/actors/dialer.rs:110`) and a failure is a
//!    `debug!("failed to resolve or no valid addresses")` and nothing else — no error, no metric an
//!    operator watches, no effect on the process's exit code.
//! 3. **`egress`, the pre-handshake source-IP filter.** A name carries no IP, so the operator must
//!    supply the source IP inbound connections will arrive from. The listener drops a connection
//!    whose source IP is not a registered egress BEFORE the handshake
//!    (`.../actors/listener.rs:233`), so a wrong `egress` is a cluster that dials fine and
//!    authenticates nobody.
//!
//! `Hostname` validation is the load-time half of the same feature and is covered by the two
//! cheap tests at the bottom, which need no cluster.
//!
//! **What makes this a DNS test and not a re-run of `mesh_mode.rs`** — three independent proofs,
//! because "peers were written as names" would otherwise be consistent with something normalising
//! them to `127.0.0.1` on the way in:
//!   * from the resolved config, in-process: every tracked address is the `Ingress::Dns` variant,
//!     carrying the `Hostname` the config text spelled (`the_declared_names_survive_as_dns_ingresses`);
//!   * from the dialer's own log: it prints `address=127.0.0.1:<peer port>` for peers whose
//!     configured address is `localhost:<peer port>`. That socket exists nowhere in the config —
//!     resolution produced it. Counted cluster-wide and not per host: a node can end up fully
//!     connected with every link inbound and so never log a successful dial at all (observed), but
//!     no host takes part in more than `N - 1` of the six links, so at least two must have
//!     resolved and dialed;
//!   * from two negative probes that make the DNS-only machinery the *cause* of a visible
//!     failure: an unresolvable name (`*.invalid`) logs the dialer's DNS-branch miss with the
//!     `Dns { host, port }` it was handed, and a wrong `egress` produces dials that connect and
//!     handshakes that are refused pre-handshake.
//!
//! Heavy (spawns 4 binaries per case), so `#[ignore]`d like the other multi-process tests — run
//! with `cargo test -p fp-bin --test mesh_dns --profile ci -- --ignored` (the profile CI builds
//! the gates with — see `[profile.ci]` in the root `Cargo.toml`).

mod common;

use std::path::Path;
use std::time::Duration;

use pilota::{Bytes, FastStr};

use commonware_p2p::{Address, Ingress};

use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintServiceClient as FingerprintServiceClientV2;

use fp_bin::config::Config;
use fp_bin::mesh::{parse_ingress, resolve, Role};

use common::{ClusterOpts, MeshOpts};

const N: usize = 4;
// Clear of mesh_mode.rs (29_200), multiprocess.rs (29_000), light_multiprocess.rs (29_100) and
// mesh_recommended.rs (29_500): three cases here, 4 ports each.
const BASE_PORT: u16 = 29_400;
const GRPC_BASE: u16 = 53_400;

/// The log filter the log-reading assertions need. `commonware_p2p` is where the DNS branch and
/// the source-IP filter live and both only ever speak at `debug!`; `fp_bin=info` keeps the
/// resolved-peer-table line (`committee_fp`) that a boot otherwise emits and drops.
const NODE_LOG_FILTER: &str = "warn,fp_bin=info,commonware_p2p=debug";

/// The DNS-addressed committee: peers named `localhost:PORT`, each with the source IP its
/// inbound connections really do arrive from on a loopback box.
///
/// `localhost` resolves to BOTH `127.0.0.1` and `::1` here, and the dialer picks one resolved
/// address at random — so roughly half of all dial attempts land on `[::1]:PORT`, where nothing
/// listens, and are retried. That is not a flaw in the test: it is the multi-address resolution
/// path, and `profile = "local"`'s 1 s peer cooldown absorbs it. It is also the reason this case
/// keeps `local` — the profile question is `mesh_recommended.rs`'s, and mixing the two would
/// leave a failure attributable to either.
const DNS_MESH: MeshOpts = MeshOpts {
    peer_host: "localhost",
    egress: Some("127.0.0.1"),
    profile: "local",
    handshakes_per_ip_per_sec: None,
    // The ~half of dials that land on `[::1]` (see above) are absorbed by retrying in
    // seconds — the timing this DNS case has always assumed.
    peer_connection_cooldown_secs: Some(1),
};

const OPTS: ClusterOpts = ClusterOpts {
    n: N,
    light_nodes: 0,
    seed: 0,
    genesis_secs: 0, // each gate sets the spawn instant (`common::now_secs`) per cluster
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
    rust_log: Some(NODE_LOG_FILTER),
    client_name: "fp-mesh-dns",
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

/// Poll `client` until it serves a fingerprint, up to `attempts` × 200 ms, failing loudly the
/// moment a node process has exited instead of waiting out the whole budget.
async fn fp_until(
    cluster: &mut common::KillAll,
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
        cluster.assert_all_running(label);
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

/// The peer table host `i` resolved from the config file it is actually running — read back
/// through `Config::load` + `resolve`, the same two calls the binary boots from.
fn resolved(cfg_path: &Path) -> fp_bin::mesh::Resolved {
    let cfg = Config::load(cfg_path.to_str().expect("utf8 path")).expect("the node's own config");
    resolve(&cfg, Role::Full).expect("the node's own resolution")
}

/// **The load-time half of the proof.** Every host must track every peer as an `Ingress::Dns`
/// carrying the exact `Hostname` the config spelled, paired with the declared `egress` — because
/// that struct, verbatim, is what `oracle.register` hands the tracker and what the dialer later
/// reads back with `Address::ingress()`. If anything on the path from HOCON text to the tracked
/// map turned `localhost:PORT` into `127.0.0.1:PORT`, the whole cluster below would still boot and
/// dedup while testing nothing about DNS, and this is the assertion that would catch it.
fn assert_dns_peer_table(dir: &Path) {
    for i in 0..N {
        let r = resolved(&dir.join(format!("node{i}.conf")));
        assert_eq!(r.mesh.len(), N, "node {i} tracks one entry per host");
        for (pk, address) in r.mesh.iter_pairs() {
            let Ingress::Dns { host, port } = address.ingress() else {
                panic!(
                    "node {i} resolved {pk} to {:?} — a peer declared as `localhost:PORT` was \
                     normalised to an IP somewhere, so nothing below exercises DNS at all",
                    address.ingress()
                );
            };
            assert_eq!(
                host.as_str(),
                "localhost",
                "node {i} lost the declared hostname for {pk}"
            );
            assert!(
                (BASE_PORT..BASE_PORT + N as u16).contains(&port),
                "node {i}: unexpected peer port {port}"
            );
            // The variant is forced, not incidental: `Symmetric` holds a bare `SocketAddr` and
            // cannot express a `Dns` ingress at all.
            assert_eq!(
                address,
                &Address::Asymmetric {
                    ingress: Ingress::Dns { host, port },
                    egress: format!("127.0.0.1:{port}").parse().unwrap(),
                },
                "node {i}: a DNS peer must be Asymmetric with the declared egress source IP"
            );
        }
        // The published gen-0 endpoint text keeps the NAME, so the epoch directory a light node
        // reads describes the deployment the operator wrote.
        for endpoint in r.endpoint_of.values() {
            assert!(
                endpoint.starts_with("localhost:"),
                "the published endpoint must round-trip as a hostname, got {endpoint:?}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
#[ignore = "heavy multi-process e2e: spawns N node-full processes with DNS-addressed peers; run with --ignored"]
async fn a_committee_declared_by_hostname_boots_and_dedups_across_processes() {
    let dir = std::env::temp_dir().join(format!("fp-mesh-dns-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Consensus days are leader-stamped real-clock timestamps, so genesis is the spawn
    // instant — the cluster boots at day 0 and every settlement below derives from it.
    let genesis = common::now_secs();
    let opts = ClusterOpts {
        genesis_secs: genesis,
        ..OPTS
    };
    let mut cluster = common::spawn_mesh_cluster_with(&dir, &opts, &DNS_MESH);

    // 0. Before anything is asserted about behaviour: the peers really are DNS peers.
    assert_dns_peer_table(&dir);

    // 1. The committee boots over NAMES: four processes that know each other only as
    // `localhost:PORT` complete the distributed DKG and serve one agreed `PK_e`.
    let c0 = opts.client(0);
    // Budget: 4 serialized gen-0 driver rounds (~12 s each), plus slack for a fail-safe
    // retry — the DNS mesh links slower than the IP one, so an early round can catch a
    // 3-of-4 mesh, fail at the full-committee boot gate, and be retried a height later.
    let fp_a = fp_until(&mut cluster, &c0, 12, genesis, 900, "node0 (dns mesh)").await;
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
            400,
            &format!("node{i} (dns mesh)"),
        )
        .await;
        assert_eq!(
            fp_i, fp_a,
            "node {i} computed a different F — the committee did not agree"
        );
    }

    // 2. Cross-process dedup, which is only possible if all four agreed on one log — i.e. the
    // DNS-addressed peer list produced ONE committee, not two unauthenticated halves.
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

    // 3. Every host resolved the same committee table, and it is the DNS one. `committee_fp` is
    // computed over the canonical resolved rows (key | ingress | egress IP), so an all-`localhost`
    // table cannot collide with the all-`127.0.0.1` table `mesh_mode.rs` runs.
    let fp0 = resolved(&dir.join("node0.conf")).committee_fingerprint();
    for i in 1..N {
        assert_eq!(
            resolved(&dir.join(format!("node{i}.conf"))).committee_fingerprint(),
            fp0,
            "node {i} resolved a different committee table"
        );
    }
    for i in 0..N {
        let log = common::read_log(&dir, &format!("node{i}"));
        assert!(
            log.contains(&format!("committee_fp={fp0}")),
            "node {i} must LOG the fingerprint it resolved"
        );
    }

    // 4. **The runtime half of the proof.** The dialer logs the socket it actually dialed. A
    // config declares its peers ONLY by name (`localhost:<port>`) plus a bare
    // `egress = "127.0.0.1"` with no port — the one place a `127.0.0.1:<port>` socket does appear
    // is `mesh.listen`, which is this host's OWN port. So a `dialed peer … address=127.0.0.1:<port>`
    // line for a port that is NOT this host's own can only have come from resolving the name at
    // dial time; a node never dials itself, and self-exclusion is asserted separately below.
    //
    // Counted CLUSTER-wide, not per host, because a node can finish fully connected without ever
    // dialing successfully: every one of its links may have been inbound. What cannot happen is
    // one node accounting for all of them — a host takes part in only `N - 1` of the six links a
    // four-node clique needs, so whichever links it did not dial were dialed by somebody else.
    // Hence at least TWO hosts must have resolved a name and dialed the result.
    let mut dialers: Vec<usize> = Vec::new();
    for i in 0..N {
        let log = common::read_log(&dir, &format!("node{i}"));
        let conf = std::fs::read_to_string(dir.join(format!("node{i}.conf"))).unwrap();
        assert!(
            !conf.contains("address = \"127.0.0.1:"),
            "node {i}'s config must not declare ANY peer by IP, or the log below proves nothing"
        );
        // Only OTHER hosts' ports count: this host's own socket is in its `mesh.listen`, so a
        // dial to it would not be evidence of resolution. (It also never happens — a node does
        // not dial itself — which is why the emptiness of `self_dialed` is asserted, not assumed.)
        let own = BASE_PORT + i as u16;
        let dialed_socket = |port: u16| {
            let socket = format!("address=127.0.0.1:{port}");
            log.lines()
                .any(|l| l.contains("dialed peer") && l.contains(&socket))
        };
        let dialed: Vec<u16> = (0..N as u16)
            .map(|j| BASE_PORT + j)
            .filter(|p| *p != own)
            .filter(|p| dialed_socket(*p))
            .collect();
        assert!(
            !dialed_socket(own),
            "node {i} logged a dial to its OWN socket, so `mesh.listen` — not resolution — could \
             explain a 127.0.0.1 dial line"
        );
        if !dialed.is_empty() {
            dialers.push(i);
        }
        assert!(
            !log.contains("failed to resolve or no valid addresses"),
            "node {i}: `localhost` must resolve — a resolution miss here would mean the cluster \
             connected some other way"
        );
    }
    assert!(
        dialers.len() >= 2,
        "only {} host(s) ({dialers:?}) logged a dial to a resolved peer socket; a four-node clique \
         needs six links, no host takes part in more than three, so at least two hosts must have \
         resolved `localhost:PORT` and dialed the result",
        dialers.len()
    );

    drop(cluster);
    let _ = std::fs::remove_dir_all(&dir);
}

/// **Negative probe: resolution happens per dial, inside the dialer, and a miss is silent.**
///
/// Every peer is declared under the RFC 2606 `.invalid` TLD, which is guaranteed never to
/// resolve. The claim being tested is not "the cluster fails" — it is *where* and *how loudly* it
/// fails: nothing rejects the config, no process exits non-zero on the resolution itself, and the
/// only trace is the dialer's own `debug!`, printing back the `Dns { host, port }` it was handed.
/// That log line is the load-bearing evidence that the tracked address reached the dialer as a
/// DNS ingress built from the config text and took the resolving branch — which is exactly what
/// the positive test cannot show, since a successful dial only ever logs the resolved socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "spawns N node-full processes that can never connect; run with --ignored"]
async fn an_unresolvable_peer_name_is_only_a_debug_log_in_the_dialer() {
    const PROBE_BASE: u16 = BASE_PORT + 4;
    let dir = std::env::temp_dir().join(format!("fp-mesh-dns-nx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // The boot DKG cannot exit the process anymore (gen-0 rounds are fail-safe driver
    // rounds), so the window observed below is pure p2p by construction: with no consensus
    // quorum ever forming, the boot rounds just WARN and idle.
    let mesh = MeshOpts {
        peer_host: "fp-node.invalid",
        egress: Some("127.0.0.1"),
        profile: "local",
        handshakes_per_ip_per_sec: None,
        peer_connection_cooldown_secs: Some(1),
    };
    let opts = ClusterOpts {
        base_port: PROBE_BASE,
        grpc_base: GRPC_BASE + 4,
        genesis_secs: common::now_secs(),
        ..OPTS
    };
    let mut cluster = common::spawn_mesh_cluster_with(&dir, &opts, &mesh);

    // Wait for the dialer to have taken a swing at every peer rather than guessing how long that
    // takes: the first dial lands seconds after boot, so a fixed sleep races the last one.
    common::wait_for_logs(&dir, N, Duration::from_secs(45), |i, log| {
        (0..N as u16).filter(|j| *j != i as u16).all(|j| {
            log.contains(&format!(
                "ingress=Dns {{ host: Hostname(\"fp-node.invalid\"), port: {} }}",
                PROBE_BASE + j
            ))
        })
    })
    .await;
    // Nothing rejected the config and nothing died: an unresolvable peer list is not a startup
    // error, which is precisely why it is dangerous.
    cluster.assert_all_running("unresolvable peer names");

    for i in 0..N {
        let log = common::read_log(&dir, &format!("node{i}"));
        assert!(
            log.contains("failed to resolve or no valid addresses"),
            "node {i}: the dialer must report the resolution miss"
        );
        // The whole point: the ingress the dialer was handed, printed back by the dialer itself.
        for j in 0..N as u16 {
            let port = PROBE_BASE + j;
            if port == PROBE_BASE + i as u16 {
                continue; // this host's own entry is inert and never dialed
            }
            assert!(
                log.contains(&format!(
                    "ingress=Dns {{ host: Hostname(\"fp-node.invalid\"), port: {port} }}"
                )),
                "node {i}: the dialer must have taken the DNS branch for peer {port} with the \
                 hostname from the config — got no such line"
            );
        }
        // Silent: `debug!` and nothing above it. If a resolution miss ever became a WARN/ERROR,
        // the doc comments on `parse_peer` that call this failure invisible would be stale.
        for line in log
            .lines()
            .filter(|l| l.contains("failed to resolve or no valid addresses"))
        {
            assert!(
                line.contains("DEBUG"),
                "a resolution miss is debug-level only, got: {line}"
            );
        }
        assert!(
            !log.contains("upgraded connection"),
            "node {i} must not have connected to anyone"
        );
    }

    drop(cluster);
    let _ = std::fs::remove_dir_all(&dir);
}

/// **Negative probe: `egress` is a real, pre-handshake source-IP filter.**
///
/// This is the reason a DNS peer is rejected at startup without an `egress`, so it needs to be
/// more than a documented intention. Every peer keeps the resolvable `localhost` name but declares
/// its source IP as `127.0.0.2`, which no loopback connection here arrives from.
///
/// The signature is what matters: dials SUCCEED (`dialed peer` — the name resolved, TCP connected)
/// and yet not one connection is upgraded, because the listener compares the accepted source IP
/// against the registered egress set before the handshake and drops the socket. A cluster
/// configured this way is fully "reachable" and authenticates nobody.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "spawns N node-full processes that can never authenticate; run with --ignored"]
async fn a_wrong_egress_is_refused_before_the_handshake() {
    const PROBE_BASE: u16 = BASE_PORT + 8;
    let dir = std::env::temp_dir().join(format!("fp-mesh-dns-eg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mesh = MeshOpts {
        peer_host: "localhost",
        egress: Some("127.0.0.2"), // loopback, so `allow_private_ips` accepts it — just not ours
        profile: "local",
        handshakes_per_ip_per_sec: None,
        peer_connection_cooldown_secs: Some(1),
    };
    let opts = ClusterOpts {
        base_port: PROBE_BASE,
        grpc_base: GRPC_BASE + 8,
        genesis_secs: common::now_secs(),
        ..OPTS
    };
    let mut cluster = common::spawn_mesh_cluster_with(&dir, &opts, &mesh);

    common::wait_for_logs(&dir, N, Duration::from_secs(45), |_, log| {
        log.contains("dialed peer") && log.contains("rejecting unregistered address")
    })
    .await;
    cluster.assert_all_running("wrong egress");

    for i in 0..N {
        let log = common::read_log(&dir, &format!("node{i}"));
        assert!(
            log.contains("dialed peer"),
            "node {i}: the name still resolves and TCP still connects — that is what makes this \
             failure mode invisible"
        );
        assert!(
            log.contains("rejecting unregistered address"),
            "node {i}: the listener must drop a source IP that is not a declared egress"
        );
        assert!(
            !log.contains("upgraded connection") && !log.contains("completed handshake"),
            "node {i}: no connection may survive the source-IP filter, so no handshake can \
             complete — a mesh that dials fine and authenticates nobody"
        );
    }

    drop(cluster);
    let _ = std::fs::remove_dir_all(&dir);
}

/// **`Hostname` validation, the load-time half.** Cheap, so not ignored.
///
/// These are the three mistakes an operator actually makes in a peer address, and each has to be
/// a startup rejection naming the config key rather than a peer that is silently never dialed
/// (`Hostname::new` is called from `parse_ingress`, and a hostname is only resolved per dial, so
/// there is no later opportunity to complain). Every case is checked through the field name
/// callers pass, because that string is the whole value of the rejection.
#[test]
fn a_hostname_our_config_must_reject_is_rejected_by_name() {
    const FIELD: &str = "mesh.committee_peers[2].address";
    let reject = |label: &str, address: &str| -> String {
        let Err(e) = parse_ingress(address, FIELD) else {
            panic!(
                "{label}: {address:?} must be rejected — a hostname is only ever resolved per \
                 dial, so nothing later will complain"
            );
        };
        let msg = format!("{e:#}");
        assert!(
            msg.contains(FIELD),
            "{label}: the error must name the config key, got: {msg}"
        );
        assert!(
            msg.contains(address),
            "{label}: the error must quote the value, got: {msg}"
        );
        msg
    };

    // The three `Hostname` rules, each identified by the upstream reason text our message embeds —
    // so this also fails if a dependency bump silently loosens one of them. (Asserting on our own
    // wording would be vacuous: the hint naming `fp_node_0` is a constant in every case.)
    let long_label = format!("{}.example.net:18100", "a".repeat(64));
    for (label, address, reason) in [
        // A docker-compose service name: `_` is not a legal hostname character, and this is the
        // single most likely bad peer address in a containerised deployment.
        ("an underscore", "fp_node_0:18100", "invalid character"),
        // One label over RFC 1035's 63-character ceiling.
        (
            "an over-long label",
            long_label.as_str(),
            "label exceeds maximum length",
        ),
        // A fully-qualified name written with the root dot, which is an EMPTY final label.
        ("a trailing dot", "fp0.example.net.:18100", "empty label"),
    ] {
        let msg = reject(label, address);
        assert!(
            msg.contains(reason),
            "{label}: the error must give the reason, got: {msg}"
        );
    }
    // The neighbouring shape errors, so a name is not being rejected for the wrong reason.
    for (label, address) in [
        ("no port at all", "fp0.example.net"),
        ("a non-numeric port", "fp0.example.net:http"),
    ] {
        let msg = reject(label, address);
        assert!(msg.contains("port"), "{label}: got: {msg}");
    }

    // The over-long label is rejected for its LENGTH and nothing else: one character shorter is
    // the same name and is accepted.
    let ok = format!("{}.example.net:18100", "a".repeat(63));
    assert!(matches!(
        parse_ingress(&ok, "f").expect("63 characters is the limit, not over it"),
        Ingress::Dns { .. }
    ));

    // And the names a loopback cluster and a container deployment legitimately use must PASS —
    // otherwise the rules above could be satisfied by rejecting everything.
    for good in [
        "localhost:18100",
        "fp-node-0:18100",
        "fp0.example.net:18100",
    ] {
        assert!(
            matches!(parse_ingress(good, "f").expect(good), Ingress::Dns { .. }),
            "{good} must parse as a DNS ingress, not a socket"
        );
    }
    // An `ip:port` is still a socket and must NOT be routed through hostname validation.
    assert!(matches!(
        parse_ingress("127.0.0.1:18100", "f").expect("ip"),
        Ingress::Socket(_)
    ));
}

/// The same three rejections through the WHOLE operator path — `cli keygen --address`, which is
/// where a bad peer address should die: at the moment the key is minted, on the host that will
/// publish the line, rather than in four other hosts' `debug!` logs.
#[test]
fn cli_keygen_refuses_an_address_the_peer_list_could_not_load() {
    let dir = std::env::temp_dir().join(format!("fp-mesh-dns-keygen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    for (label, address) in [
        ("an underscore", "fp_node_0:18100".to_string()),
        (
            "an over-long label",
            format!("{}.example.net:18100", "a".repeat(64)),
        ),
        ("a trailing dot", "fp0.example.net.:18100".to_string()),
    ] {
        let key = dir.join("node.key");
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_cli"))
            .args(["keygen", "--out"])
            .arg(&key)
            .args(["--address", &address])
            .output()
            .expect("spawn cli");
        assert!(
            !out.status.success(),
            "{label}: `cli keygen --address {address}` must fail"
        );
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("--address"),
            "{label}: the error must name the flag, got: {err}"
        );
        assert!(
            !key.exists(),
            "{label}: a rejected keygen must leave no key file behind — an operator who retries \
             would otherwise hit the never-overwrite guard"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
