//! Shared scaffolding for the multi-process e2e tests (`multiprocess.rs`, `throughput.rs`,
//! `light_multiprocess.rs`): spawn a cluster of `node-full` (and optionally `node-light`) OS
//! processes from per-node HOCON configs, kill it on drop, and build gRPC clients /
//! transaction payloads against it. Each test states its own numbers via [`ClusterOpts`];
//! nothing here decides ports, sizes, or timeouts.

// `mod common;` compiles this file separately into EVERY test binary, so anything one of them
// does not use (the v2 dedup client in the light-node test, the light client in the
// committee-only tests) reads as dead code there. The scaffolding is shared on purpose.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use pilota::FastStr;

use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as pbc;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::{
    FingerprintServiceClient, FingerprintServiceClientBuilder,
};
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::{
    FingerprintServiceClient as FingerprintServiceClientV2,
    FingerprintServiceClientBuilder as FingerprintServiceClientBuilderV2,
};

/// The e2e enclave's Ed25519 seed — the ONE enclave a cluster on the L2 source accepts claims
/// and seals from (the stub registry below answers it as a deployment of [`E2E_ATTESTER`]).
///
/// A write is authenticated by verifying its signature under the request's `enclave_pk` and
/// asking L2 about that key, so a gate that wants a real claim or seal must sign with THIS
/// key; anything else is `PERMISSION_DENIED`, which is itself worth testing
/// (`multiprocess.rs`). The public key is derived, never written down, so the harness and the
/// node cannot disagree about the derivation.
pub const E2E_ENCLAVE_SEED: [u8; 32] = [0x5A; 32];

/// The attester the stub registry records the e2e enclave under.
pub const E2E_ATTESTER: [u8; 20] = [0xA7; 20];

/// The Ed25519 public key of [`E2E_ENCLAVE_SEED`].
pub fn e2e_enclave_pk() -> [u8; 32] {
    fp_core::enclave::enclave_public_key(&E2E_ENCLAVE_SEED)
}

/// A v2 claim page over `items` under `ctx`, signed by `seed`'s enclave for `attester` — the
/// producer's side of the page contract, built from the items' own wire values.
pub fn signed_page(
    seed: &[u8; 32],
    attester: [u8; 20],
    ctx: [u8; 32],
    items: Vec<pbv2::compute_batch_fingerprint_request::Item>,
) -> pbv2::ComputeBatchFingerprintRequest {
    let page = items.iter().map(|item| {
        let data = item
            .transaction_data
            .as_ref()
            .expect("e2e items carry data");
        let amount = data.amount.as_ref().expect("e2e items carry an amount");
        fp_core::PageItem {
            item_id: item.item_id.as_ref(),
            bank_identifier: data.bank_identifier.as_ref(),
            currency: amount.currency.inner() as u32,
            units: amount.units,
            atto: amount.atto,
            settlement_date: data.settlement_date,
            direction: data.direction.inner() as u8,
        }
    });
    let message = fp_core::claim_page_message(&attester, &ctx, page);
    pbv2::ComputeBatchFingerprintRequest {
        transaction_batch: items,
        loader_context: pilota::Bytes::copy_from_slice(&ctx),
        page_sig: pilota::Bytes::copy_from_slice(&fp_core::enclave::sign_as_enclave(
            seed, &message,
        )),
        attester: pilota::Bytes::copy_from_slice(&attester),
        enclave_pk: pilota::Bytes::copy_from_slice(&fp_core::enclave::enclave_public_key(seed)),
        _unknown_fields: Default::default(),
    }
}

/// A stand-in for the co-located L2 node's JSON-RPC port: answers
/// `eth_getBlockByNumber("finalized")` and `eth_call` of `EnclaveRegistry`'s three views, with
/// the e2e enclave registered to [`E2E_ATTESTER`], active or not, flippable mid-test.
///
/// A raw tokio listener speaking just enough HTTP/1.1 and JSON-RPC, for the same reason the
/// crate-level tests use one: the whole point is to control the answer — not to run a chain.
/// The nodes reach it over real loopback TCP, so what the e2e exercises is the production
/// path (`fp_l2::L2EnclaveRegistry` reading a socket), not a test seam.
pub struct StubL2Registry {
    /// Whether `isActive` answers `true` for the e2e enclave. Read on every request.
    active: Arc<AtomicBool>,
    /// The finalized height served, bumped on every flip so the nodes see the chain move.
    height: Arc<AtomicU64>,
}

impl StubL2Registry {
    /// Bind `127.0.0.1:port` and serve until the test process exits.
    pub async fn spawn(port: u16) -> Self {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap_or_else(|e| panic!("stub L2 registry cannot bind 127.0.0.1:{port}: {e}"));
        let stub = Self {
            active: Arc::new(AtomicBool::new(true)),
            height: Arc::new(AtomicU64::new(1)),
        };
        let (active, height) = (stub.active.clone(), stub.height.clone());
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let (active, height) = (active.clone(), height.clone());
                tokio::spawn(async move { serve_l2_connection(stream, active, height).await });
            }
        });
        stub
    }

    /// Flip what `isActive` says about the e2e enclave, and move the finalized height so the
    /// change is a new finalized read.
    pub fn set_active(&self, active: bool) {
        self.height.fetch_add(1, Ordering::Relaxed);
        self.active.store(active, Ordering::Relaxed);
    }
}

/// A big-endian ABI word holding `value`.
fn abi_word(value: u64) -> Vec<u8> {
    let mut w = vec![0u8; 32];
    w[24..].copy_from_slice(&value.to_be_bytes());
    w
}

/// The stub's answer to one `eth_call`: `getDeployment` (the dynamic `Deployment` tuple — the
/// e2e enclave's record, or all-zero for any other key), `isActive`, or `enclaveCount`.
fn eth_call_result(data: &[u8], active: bool) -> Vec<u8> {
    let (selector, argument) = data.split_at(4.min(data.len()));
    let registered = argument == e2e_enclave_pk();
    match selector {
        [0x8f, 0xc7, 0xbd, 0xc6] => {
            let (attester, status) = if registered {
                (E2E_ATTESTER, if active { 1 } else { 2 })
            } else {
                ([0u8; 20], 0)
            };
            let mut out = abi_word(0x20);
            out.extend_from_slice(&[0u8; 12]);
            out.extend_from_slice(&attester);
            for _ in 0..5 {
                out.extend_from_slice(&abi_word(0));
            }
            out.extend_from_slice(&abi_word(status));
            out.extend_from_slice(&abi_word(0)); // tcb
            out.extend_from_slice(&abi_word(0)); // product
            out.extend_from_slice(&abi_word(11 * 32)); // measurements offset
            out.extend_from_slice(&abi_word(12 * 32)); // chipIds offset
            out.extend_from_slice(&abi_word(0)); // measurements = []
            out.extend_from_slice(&abi_word(0)); // chipIds = []
            out
        }
        [0x5c, 0x36, 0x90, 0x1c] => abi_word(u64::from(registered && active)),
        [0x33, 0x2b, 0xff, 0x42] => abi_word(1),
        _ => Vec::new(),
    }
}

/// One connection: read requests (headers + `Content-Length` body) until the peer closes,
/// answering each from the current state. The client keeps the connection alive, so this
/// loops rather than answering once.
async fn serve_l2_connection(
    mut stream: tokio::net::TcpStream,
    active: Arc<AtomicBool>,
    height: Arc<AtomicU64>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let head_end = loop {
            if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break at + 4;
            }
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).to_ascii_lowercase();
        let length: usize = head
            .split("\r\n")
            .find_map(|line| line.strip_prefix("content-length:"))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        while buf.len() < head_end + length {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let request: serde_json::Value =
            serde_json::from_slice(&buf[head_end..head_end + length]).unwrap_or_default();
        buf.drain(..head_end + length);
        let result = match request["method"].as_str() {
            Some("eth_getBlockByNumber") => serde_json::json!({
                "number": format!("{:#x}", height.load(Ordering::Relaxed))
            }),
            Some("eth_call") => {
                let data = request["params"][0]["data"].as_str().unwrap_or("0x");
                let data = hex::decode(data.trim_start_matches("0x")).unwrap_or_default();
                let ret = eth_call_result(&data, active.load(Ordering::Relaxed));
                serde_json::json!(format!("0x{}", hex::encode(ret)))
            }
            _ => serde_json::Value::Null,
        };
        let body = serde_json::json!({ "jsonrpc": "2.0", "id": request["id"], "result": result })
            .to_string();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        if stream.write_all(response.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// Kills every child process on drop so the test never leaks a cluster.
pub struct KillAll(pub Vec<Child>);
impl Drop for KillAll {
    fn drop(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

impl KillAll {
    /// Panic if any child has already exited, naming it and its status.
    ///
    /// Boot-DKG failure no longer exits a node (gen-0 rounds are fail-safe keyring-driver
    /// rounds, retried at later finalized heights), but a node still dies at startup on a
    /// config/identity rejection, a storage-recovery halt, or the P2 boot decision's
    /// share-vs-directory HALT. Checking here turns that into an immediate, named panic
    /// instead of an N-second poll that ends in "never served a fingerprint" and says
    /// nothing about why.
    pub fn assert_all_running(&mut self, label: &str) {
        for (i, c) in self.0.iter_mut().enumerate() {
            if let Some(status) = c.try_wait().expect("try_wait") {
                panic!("{label}: node {i} exited with {status} — see the node log for the reason");
            }
        }
    }

    /// Kill (and reap) child `i` only — the restart tests' "one member goes down". The slot
    /// keeps the dead child so indices stay stable; hand its successor to [`Self::replace`].
    pub fn kill_one(&mut self, i: usize) {
        let c = &mut self.0[i];
        let _ = c.kill();
        let _ = c.wait();
    }

    /// Put a respawned child into slot `i` (killing whatever still occupies it, normally a
    /// corpse from [`Self::kill_one`]), so drop-cleanup covers the successor too.
    pub fn replace(&mut self, i: usize, child: Child) {
        let mut old = std::mem::replace(&mut self.0[i], child);
        let _ = old.kill();
        let _ = old.wait();
    }

    /// Child `i`'s exit status if it has exited — the halt tests' "it really refused to
    /// boot" probe (`None` = still running).
    pub fn exited(&mut self, i: usize) -> Option<std::process::ExitStatus> {
        self.0[i].try_wait().expect("try_wait")
    }

    /// Kill (and reap) every child now, keeping the value alive — for tests that stop a
    /// whole cluster mid-test and respawn members against the same storage.
    pub fn kill_all(&mut self) {
        for c in &mut self.0 {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Block until every one of `count` nodes has written a log satisfying `ready`, or `timeout`
/// elapses. Returns either way: the caller's assertions are what report the failure, this only
/// removes the race between a fixed sleep and whenever the node under test gets around to
/// logging. A negative assertion ("this line must never appear") stays sound — waiting longer
/// can only give it more chances to fail.
pub async fn wait_for_logs(
    dir: &Path,
    count: usize,
    timeout: Duration,
    ready: impl Fn(usize, &str) -> bool,
) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if (0..count).all(|i| ready(i, &read_log(dir, &format!("node{i}")))) {
            return;
        }
        if std::time::Instant::now() >= deadline {
            return;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A spawned node's log file with ANSI escapes stripped (`tracing` colourises when writing to a
/// file too, and the codes sit between the fields an assertion wants to match).
///
/// Requires `ClusterOpts::log_to_files`.
pub fn read_log(dir: &Path, name: &str) -> String {
    let raw = std::fs::read_to_string(dir.join(format!("{name}.log")))
        .unwrap_or_else(|e| panic!("reading {name}.log (is log_to_files set?): {e}"));
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        // A CSI sequence is `ESC [ <params> <final>`, with `<final>` in `@`..=`~`. Anything else
        // after an ESC is left alone rather than guessed at.
        if c != '\u{1b}' || chars.peek() != Some(&'[') {
            out.push(c);
            continue;
        }
        chars.next(); // the '['
        for c in chars.by_ref() {
            if ('@'..='~').contains(&c) {
                break;
            }
        }
    }
    out
}

/// The cluster shape one e2e test asks for — [`spawn_cluster`] turns it into `n` per-node
/// HOCON configs + `node-full` processes.
///
/// [`spawn_mesh_cluster`] reuses the same shape for an explicit-`mesh { }` cluster and simply
/// ignores the seed-mode-only fields (`seed`, `light_nodes`): in mesh mode identities come from
/// key files and the committee is the declared peer list.
pub struct ClusterOpts {
    /// Committee size (one `node-full` process per index `0..n`).
    pub n: usize,
    /// How many storage-less `node-light` processes to spawn alongside (slots `0..light_nodes`).
    /// `0` (the default shape for the committee-only tests) writes no `node.light_nodes` key at
    /// all, so those configs stay byte-identical to what they were before light slots existed.
    pub light_nodes: usize,
    /// Deterministic identity seed shared by every node.
    pub seed: u64,
    /// Dedup-plane genesis instant (`dedup.genesis_secs`) — the origin the key epochs AND
    /// consensus days count from (epoch 0 opens here). Consensus time is the blocks'
    /// leader-stamped real-clock timestamps now, so a gate must set this to ≈ the cluster's
    /// spawn instant ([`now_secs`]); a fixed past instant would boot the cluster hundreds
    /// of days past genesis with every boot epoch already expired. `0` in a `const` base
    /// template means "the gate overrides it at spawn".
    pub genesis_secs: u64,
    /// P2p base port. ONE identity per host: node `i` listens on `+i`, and light slot `i` (if
    /// any) on `+n+i`. Port budget `n + light`, contiguous.
    pub base_port: u16,
    /// gRPC base port: node `i` serves on `+i`.
    pub grpc_base: u16,
    /// `committee.combine_timeout_ms` for every node.
    pub combine_timeout_ms: u64,
    /// `log.level` for every node.
    pub log_level: &'static str,
    /// `dedup.reshare_interval_blocks`, when the test exercises resharing.
    pub reshare_interval_blocks: Option<u64>,
    /// `dedup.active_generations`, when the test exercises resharing.
    pub active_generations: Option<u64>,
    /// `dedup.epoch_len_secs` — `None` = the production 604 800 (7 real days). A rollover
    /// gate compresses the CALENDAR through this (a small multiple of 7, e.g. 84 → 12 s
    /// days) so an epoch boundary crosses in seconds of real time; block production is
    /// not load-bearing for the calendar (`docs/consensus-time.md` §8).
    pub epoch_len_secs: Option<u64>,
    /// `dedup.rollover_lead_days` — `None` = the binary's default (2). The non-rollover
    /// gates pass `Some(0)` (the kill switch) so no rollover DKG can interleave with the
    /// behavior under test, whatever the calendar.
    pub rollover_lead_days: Option<u64>,
    /// `true` → each node's stdout/stderr goes to `dir/node{i}.log` / `dir/light{i}.log`;
    /// `false` → discarded.
    pub log_to_files: bool,
    /// `RUST_LOG` for every spawned child (`init_tracing` prefers it over `log.level`). `None`
    /// leaves the child to inherit this process's environment, which is the default.
    pub rust_log: Option<&'static str>,
    /// volo caller name for [`ClusterOpts::client`].
    pub client_name: &'static str,
    /// `Some(port)` ⇒ every FULL node is configured with `l2 { rpc_url =
    /// "http://127.0.0.1:{port}" }`, i.e. it authenticates every claim and seal against the
    /// L2 read of a [`StubL2Registry`] bound on that port. `None` (the default shape) runs
    /// `enclaves { authenticate = false }`: the gate is not about authentication, and its
    /// unsigned claims and seals are accepted as-is.
    pub l2_rpc_port: Option<u16>,
    /// `Some(base)` ⇒ every process serves `metrics { }` on the gRPC port layout re-based at
    /// `base` (node `i` → `+i`, light slot `i` → `+n+i`). `None` writes no `metrics` block.
    pub metrics_base: Option<u16>,
}

impl ClusterOpts {
    /// The `metrics { }` line for port slot `slot`, or nothing when [`Self::metrics_base`]
    /// is unset.
    fn metrics_block(&self, slot: usize) -> String {
        self.metrics_base
            .map(|base| {
                format!(
                    "metrics {{ listen = \"127.0.0.1:{}\" }}\n",
                    base + slot as u16
                )
            })
            .unwrap_or_default()
    }

    /// The line that decides whether a FULL node authenticates claims and seals: the L2 read
    /// against the gate's stub registry when [`Self::l2_rpc_port`] is set, authentication off
    /// otherwise. Light nodes get neither: they serve neither.
    fn enclave_block(&self) -> String {
        match self.l2_rpc_port {
            // `cache_secs = 1` so a revocation is visible to the assertion a second later;
            // `boot_wait_secs` is generous because the probe happens at the very end of a slow
            // multi-process boot and a stub that is up answers it immediately.
            Some(port) => format!(
                "l2 {{ rpc_url = \"http://127.0.0.1:{port}\", cache_secs = 1, \
                 max_stale_secs = 30, boot_wait_secs = 60 }}\n"
            ),
            None => "enclaves { authenticate = false }\n".to_string(),
        }
    }

    /// v1 (compute-only) gRPC client for node `i`.
    pub fn client(&self, i: usize) -> FingerprintServiceClient {
        let addr: SocketAddr = ([127, 0, 0, 1], self.grpc_base + i as u16).into();
        FingerprintServiceClientBuilder::new(self.client_name)
            .address(addr)
            .build()
    }

    /// v2 (dedup + seal) gRPC client for node `i`.
    pub fn client_v2(&self, i: usize) -> FingerprintServiceClientV2 {
        let addr: SocketAddr = ([127, 0, 0, 1], self.grpc_base + i as u16).into();
        FingerprintServiceClientBuilderV2::new(self.client_name)
            .address(addr)
            .build()
    }

    /// v1 (compute-only — the only surface a light node serves) gRPC client for light slot `i`,
    /// which serves on `grpc_base + n + i` (the same `+n+i` re-basing the p2p ports use).
    pub fn light_client(&self, i: usize) -> FingerprintServiceClient {
        let addr: SocketAddr = ([127, 0, 0, 1], self.grpc_base + (self.n + i) as u16).into();
        FingerprintServiceClientBuilder::new(self.client_name)
            .address(addr)
            .build()
    }
}

/// Spawn one node process: `bin` with `cfg_path`, output to `dir/{name}.log` or discarded.
///
/// `storage` is the durable-state root the share-persistence tests hand every child as
/// `FP_STORAGE_DIR` (each node then derives its own `node{index}` subdirectory —
/// `Config::storage_dir`, the same derivation the FS store and the DKG share files share).
/// `None` (every pre-existing test) leaves the child on commonware's per-process temp dir:
/// nothing survives a restart, every boot is the fresh-network case.
///
/// `append_log` is the respawn flavor: a restarted node APPENDS to its predecessor's log, so
/// a test can assert over both boots of one node (e.g. "the DKG line appears once ACROSS the
/// two boots") without racing a truncation.
fn spawn_node(
    bin: &str,
    dir: &Path,
    name: &str,
    cfg_path: &Path,
    opts: &ClusterOpts,
    storage: Option<&Path>,
    append_log: bool,
) -> Child {
    // Both binaries' tracing goes to stdout.
    let (stdout, stderr) = if opts.log_to_files {
        let path = dir.join(format!("{name}.log"));
        let log = if append_log {
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .unwrap()
        } else {
            std::fs::File::create(&path).unwrap()
        };
        let log2 = log.try_clone().unwrap();
        (Stdio::from(log), Stdio::from(log2))
    } else {
        (Stdio::null(), Stdio::null())
    };
    let mut cmd = Command::new(bin);
    cmd.arg(cfg_path).stdout(stdout).stderr(stderr);
    if let Some(filter) = opts.rust_log {
        cmd.env("RUST_LOG", filter);
    }
    if let Some(root) = storage {
        cmd.env("FP_STORAGE_DIR", root);
    }
    cmd.spawn().unwrap_or_else(|e| panic!("spawn {name}: {e}"))
}

/// Re-spawn full node `i` against the config [`spawn_cluster_in`] already wrote — the
/// restart tests' second boot. Same `storage` root as the first boot (that is the point);
/// the log is APPENDED, never truncated. Hand the child to [`KillAll::replace`].
pub fn respawn_full_node(
    dir: &Path,
    opts: &ClusterOpts,
    i: usize,
    storage: Option<&Path>,
) -> Child {
    let cfg_path = dir.join(format!("node{i}.conf"));
    assert!(
        cfg_path.exists(),
        "respawn_full_node: no config was ever written for node {i}"
    );
    spawn_node(
        env!("CARGO_BIN_EXE_node-full"),
        dir,
        &format!("node{i}"),
        &cfg_path,
        opts,
        storage,
        true,
    )
}

/// [`spawn_cluster_in`] on commonware's default per-process temp storage (nothing durable —
/// the shape every pre-existing e2e test uses).
pub fn spawn_cluster(dir: &Path, opts: &ClusterOpts) -> KillAll {
    spawn_cluster_in(dir, opts, None)
}

/// Spawn `opts.n` `node-full` processes (indices `0..n`) plus `opts.light_nodes` `node-light`
/// processes (light slots `0..light_nodes`), one config each — with `storage` (if given)
/// exported to every child as `FP_STORAGE_DIR`, the durable root the share-persistence tests
/// `GET /metrics` on a local node; `None` while nothing listens yet.
pub async fn scrape(port: u16) -> Option<String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .ok()?;
    stream
        .write_all(b"GET /metrics HTTP/1.1\r\nHost: x\r\n\r\n")
        .await
        .ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).await.ok()?;
    Some(response)
}

/// The wall clock as Unix seconds — what a gate sets `genesis_secs` to at spawn, so the
/// cluster's consensus calendar opens at ≈ day 0 (see [`ClusterOpts::genesis_secs`]).
pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// restart against.
pub fn spawn_cluster_in(dir: &Path, opts: &ClusterOpts, storage: Option<&Path>) -> KillAll {
    // Only emitted when there really are light nodes, so a committee-only cluster's config is
    // byte-identical to what it was before this field existed.
    let light_key = if opts.light_nodes > 0 {
        format!(", light_nodes = {}", opts.light_nodes)
    } else {
        String::new()
    };
    let mut kids = Vec::with_capacity(opts.n + opts.light_nodes);
    for i in 0..opts.n {
        let mut dedup = format!(
            "enabled = true, genesis_secs = {}, epoch_len_secs = {}",
            opts.genesis_secs,
            opts.epoch_len_secs.unwrap_or(604_800),
        );
        if let Some(blocks) = opts.reshare_interval_blocks {
            dedup.push_str(&format!(", reshare_interval_blocks = {blocks}"));
        }
        if let Some(generations) = opts.active_generations {
            dedup.push_str(&format!(", active_generations = {generations}"));
        }
        if let Some(lead) = opts.rollover_lead_days {
            dedup.push_str(&format!(", rollover_lead_days = {lead}"));
        }
        let cfg_path = dir.join(format!("node{i}.conf"));
        let enclave_source = opts.enclave_block();
        let metrics = opts.metrics_block(i);
        std::fs::write(
            &cfg_path,
            format!(
                "node {{ seed = {}, size = {}, index = {i}, base_port = {}{light_key} }}\n\
                 committee {{ combine_timeout_ms = {} }}\n\
                 dedup {{ {dedup} }}\n\
                 {enclave_source}\
                 grpc {{ listen = \"127.0.0.1:{}\" }}\n\
                 {metrics}\
                 log {{ level = \"{}\" }}\n",
                opts.seed,
                opts.n,
                opts.base_port,
                opts.combine_timeout_ms,
                opts.grpc_base + i as u16,
                opts.log_level,
            ),
        )
        .unwrap();
        kids.push(spawn_node(
            env!("CARGO_BIN_EXE_node-full"),
            dir,
            &format!("node{i}"),
            &cfg_path,
            opts,
            storage,
            false,
        ));
    }
    // Light slots: `node.index` selects the light slot (p2p `base_port + n + i`), and the gRPC
    // front door mirrors that re-basing at `grpc_base + n + i` so it never collides with a
    // committee node's.
    for i in 0..opts.light_nodes {
        let cfg_path = dir.join(format!("light{i}.conf"));
        let metrics = opts.metrics_block(opts.n + i);
        std::fs::write(
            &cfg_path,
            format!(
                "node {{ seed = {}, size = {}, index = {i}, base_port = {}{light_key} }}\n\
                 committee {{ combine_timeout_ms = {} }}\n\
                 dedup {{ genesis_secs = {}, epoch_len_secs = {} }}\n\
                 grpc {{ listen = \"127.0.0.1:{}\" }}\n\
                 {metrics}\
                 log {{ level = \"{}\" }}\n",
                opts.seed,
                opts.n,
                opts.base_port,
                opts.combine_timeout_ms,
                // Epochs are genesis-relative, so even a compute-only light node needs the
                // network's calendar to map settlement timestamps to key epochs.
                opts.genesis_secs,
                opts.epoch_len_secs.unwrap_or(604_800),
                opts.grpc_base + (opts.n + i) as u16,
                opts.log_level,
            ),
        )
        .unwrap();
        kids.push(spawn_node(
            env!("CARGO_BIN_EXE_node-light"),
            dir,
            &format!("light{i}"),
            &cfg_path,
            opts,
            // A light node holds no durable state — no key material, no store — so it never
            // gets the durable root even when the committee does.
            None,
            false,
        ));
    }
    KillAll(kids)
}

/// Mint one host's p2p identity by running the real `cli keygen` binary, and return the peer
/// line it prints.
///
/// Deliberately the BINARY and not `fp_bin::keyfile` directly: `cli keygen` is the operator's
/// only supported way to create a key, so a test that reimplemented it could pass while the
/// documented flow was broken. The printed line is pasted verbatim into the peer list below,
/// exactly as the runbook tells an operator to do.
pub fn keygen(key_path: &Path, address: &str) -> String {
    keygen_with_egress(key_path, address, None)
}

/// [`keygen`] with an explicit `--egress <ip>` — the peer's expected inbound source IP.
///
/// Mandatory for a DNS-addressed peer (a name carries no IP, and the listener filters inbound
/// connections by source IP before the handshake), so this is the flow a hostname-addressed
/// cluster is provisioned through.
pub fn keygen_with_egress(key_path: &Path, address: &str, egress: Option<&str>) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_cli"));
    cmd.args(["keygen", "--out"])
        .arg(key_path)
        .args(["--address", address]);
    if let Some(ip) = egress {
        cmd.args(["--egress", ip]);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("running cli keygen: {e}"));
    assert!(
        out.status.success(),
        "cli keygen failed for {address}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let line = String::from_utf8(out.stdout)
        .expect("keygen printed non-UTF8")
        .trim()
        .to_owned();
    assert!(
        line.starts_with("{ public_key = \""),
        "unexpected keygen output: {line}"
    );
    if egress.is_some() {
        assert!(
            line.contains("egress = \""),
            "--egress must reach the peer line: {line}"
        );
    }
    line
}

/// The cluster-wide `mesh { }` knobs a mesh-mode e2e test varies. Everything else about a mesh
/// cluster (one `cli keygen` identity per host, a byte-identical peer list, per-host `listen`)
/// is fixed by [`spawn_mesh_cluster_with`].
pub struct MeshOpts {
    /// The HOST PART written into every peer's `address`. `"127.0.0.1"` produces an
    /// `Ingress::Socket`; a NAME (`"localhost"`) produces an `Ingress::Dns` that the dialer
    /// resolves fresh on every dial attempt.
    pub peer_host: &'static str,
    /// Every peer's `egress` — its expected inbound source IP. `None` is only legal for an
    /// IP-addressed peer; a DNS-addressed one is rejected at startup without it, because a name
    /// carries no IP and the listener filters inbound connections by source IP BEFORE the
    /// handshake.
    pub egress: Option<&'static str>,
    /// `mesh.profile`: `"local"` (upstream's demo timings) or `"recommended"` (production).
    /// A slow profile only delays serving now — the gen-0 boot rounds are height-anchored,
    /// fail-safe keyring-driver rounds that retry until the mesh completes (there is no
    /// warmup knob to absorb it, and no one-shot DKG to kill a node).
    pub profile: &'static str,
    /// `mesh.handshakes_per_ip_per_sec` when `Some` — the config-governed per-source-IP
    /// handshake quota. `None` ships the production default (128/s), which four hosts
    /// sharing `127.0.0.1` never touch; `mesh_recommended.rs` pins `1` to reconstruct the
    /// serialised-clique boot the old upstream quota used to force.
    pub handshakes_per_ip_per_sec: Option<u32>,
    /// `mesh.peer_connection_cooldown_secs` when `Some`. `None` ships the production
    /// default (30 s); loopback clusters pin `1` — a dial that races a peer's bind (or
    /// lands on `::1` in the DNS cases) must retry in seconds, not sit out a
    /// production-length cooldown.
    pub peer_connection_cooldown_secs: Option<u64>,
}

impl MeshOpts {
    /// The shape every mesh test used before any of them varied it: IP-addressed loopback peers,
    /// upstream's demo profile, and the 1 s cooldown loopback timing has always relied on
    /// (it was `local`'s value before the cooldown became config-governed).
    pub const LOOPBACK: Self = Self {
        peer_host: "127.0.0.1",
        egress: None,
        profile: "local",
        handshakes_per_ip_per_sec: None,
        peer_connection_cooldown_secs: Some(1),
    };
}

/// [`spawn_mesh_cluster_with`] on [`MeshOpts::LOOPBACK`].
pub fn spawn_mesh_cluster(dir: &Path, opts: &ClusterOpts) -> KillAll {
    spawn_mesh_cluster_with(dir, opts, &MeshOpts::LOOPBACK)
}

/// Spawn `opts.n` `node-full` processes in **explicit mesh mode** on loopback: one `cli keygen`
/// identity per host, one cluster-wide `mesh { }` block byte-identical in every config, and
/// per-host `listen` / `private_key_file`. No `node.seed` / `size` / `base_port` anywhere — the
/// committee is the declared peer list.
///
/// `allow_private_ips = true` is REQUIRED on loopback and is not incidental: `is_global` excludes
/// loopback, so under the default every peer would be undialable. The handshake quota and peer
/// cooldown are config-governed (`P2pTuning`; the defaults are shared-source-IP-safe), so the
/// profile no longer decides them — a test that needs upstream's old serialised-clique behaviour
/// pins the quota keys explicitly (`mesh_recommended.rs`), and loopback clusters pin the 1 s
/// cooldown their timing has always assumed (`MeshOpts::LOOPBACK`).
///
/// Writes `dir/node{i}.conf` and `dir/node{i}.key`; the configs are readable back through
/// `fp_bin::config::Config` so a test can assert what each host resolved.
pub fn spawn_mesh_cluster_with(dir: &Path, opts: &ClusterOpts, mesh: &MeshOpts) -> KillAll {
    // One identity per host, minted by the operator-facing binary. The peer line is pasted
    // verbatim into every host's list, exactly as the runbook says — so if `peer_host` is a name,
    // a NAME is what the whole cluster tracks.
    let peers: Vec<String> = (0..opts.n)
        .map(|i| {
            keygen_with_egress(
                &dir.join(format!("node{i}.key")),
                &format!("{}:{}", mesh.peer_host, opts.base_port + i as u16),
                mesh.egress,
            )
        })
        .collect();
    // The cluster-wide half: byte-identical in every host's config, which is the property the
    // gen-0 `Finalize` members bytes depend on.
    let mut cluster_block = format!(
        "  committee_peers = [\n    {}\n  ]\n  \
         profile           = \"{}\"\n  \
         allow_private_ips = true\n",
        peers.join("\n    "),
        mesh.profile,
    );
    if let Some(rate) = mesh.handshakes_per_ip_per_sec {
        cluster_block.push_str(&format!("  handshakes_per_ip_per_sec = {rate}\n"));
    }
    if let Some(secs) = mesh.peer_connection_cooldown_secs {
        cluster_block.push_str(&format!("  peer_connection_cooldown_secs = {secs}\n"));
    }

    let mut kids = Vec::with_capacity(opts.n);
    for i in 0..opts.n {
        let mut dedup = format!(
            "enabled = true, genesis_secs = {}, epoch_len_secs = {}",
            opts.genesis_secs,
            opts.epoch_len_secs.unwrap_or(604_800),
        );
        if let Some(blocks) = opts.reshare_interval_blocks {
            dedup.push_str(&format!(", reshare_interval_blocks = {blocks}"));
        }
        if let Some(generations) = opts.active_generations {
            dedup.push_str(&format!(", active_generations = {generations}"));
        }
        if let Some(lead) = opts.rollover_lead_days {
            dedup.push_str(&format!(", rollover_lead_days = {lead}"));
        }
        let cfg_path = dir.join(format!("node{i}.conf"));
        let enclave_source = opts.enclave_block();
        let metrics = opts.metrics_block(i);
        std::fs::write(
            &cfg_path,
            format!(
                "node {{ index = {i} }}\n\
                 mesh {{\n  \
                   listen           = \"127.0.0.1:{}\"\n  \
                   private_key_file = \"{}\"\n\
                 {cluster_block}}}\n\
                 committee {{ combine_timeout_ms = {} }}\n\
                 dedup {{ {dedup} }}\n\
                 fingerprint {{ financial_institution_id_schemes = [\"dbc\", \"aba\"] }}\n\
                 {enclave_source}\
                 grpc {{ listen = \"127.0.0.1:{}\" }}\n\
                 {metrics}\
                 log {{ level = \"{}\" }}\n",
                opts.base_port + i as u16,
                dir.join(format!("node{i}.key")).display(),
                opts.combine_timeout_ms,
                opts.grpc_base + i as u16,
                opts.log_level,
            ),
        )
        .unwrap();
        kids.push(spawn_node(
            env!("CARGO_BIN_EXE_node-full"),
            dir,
            &format!("node{i}"),
            &cfg_path,
            opts,
            // The mesh-mode tests exercise addressing, not durability — per-process temp
            // storage, as before.
            None,
            false,
        ));
    }
    KillAll(kids)
}

/// The canonical test transaction (a GBP debit at `dbc:GB:NWBK`), parameterized on the
/// fields the tests vary: `units`, `atto`, and the settlement instant.
pub fn tx_data(units: u64, atto: u64, settlement_date: u64) -> pb::TransactionFingerprintData {
    pb::TransactionFingerprintData {
        bank_identifier: FastStr::new("dbc:GB:NWBK"),
        amount: Some(pbc::Money {
            currency: pbc::Currency::CURRENCY_GBP,
            units,
            atto,
            _unknown_fields: Default::default(),
        }),
        settlement_date,
        direction: pb::Direction::DIRECTION_DEBIT,
        _unknown_fields: Default::default(),
    }
}

/// The same demo transaction in the v2 message shape (distinct generated type) — used by
/// the dedup/seal path.
pub fn tx_data_v2(
    units: u64,
    atto: u64,
    settlement_date: u64,
) -> fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::TransactionFingerprintData {
    use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2 as pbv2;
    pbv2::TransactionFingerprintData {
        bank_identifier: FastStr::new("dbc:GB:NWBK"),
        amount: Some(pbc::Money {
            currency: pbc::Currency::CURRENCY_GBP,
            units,
            atto,
            _unknown_fields: Default::default(),
        }),
        settlement_date,
        direction: pbv2::Direction::DIRECTION_DEBIT,
        _unknown_fields: Default::default(),
    }
}
