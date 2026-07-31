//! Shared scaffolding for the multi-process e2e tests (`multiprocess.rs`, `throughput.rs`):
//! spawn a cluster of `node-full` OS processes from per-node HOCON configs, kill it on drop,
//! and build gRPC clients / transaction payloads against it. Each test states its own
//! numbers via [`ClusterOpts`]; nothing here decides ports, sizes, or timeouts.

use std::net::SocketAddr;
use std::path::Path;
use std::process::{Child, Command, Stdio};

use pilota::FastStr;

use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as pbc;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::{
    FingerprintServiceClient, FingerprintServiceClientBuilder,
};
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2::{
    FingerprintServiceClient as FingerprintServiceClientV2,
    FingerprintServiceClientBuilder as FingerprintServiceClientBuilderV2,
};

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

/// The cluster shape one e2e test asks for — [`spawn_cluster`] turns it into `n` per-node
/// HOCON configs + `node-full` processes.
pub struct ClusterOpts {
    /// Committee size (one `node-full` process per index `0..n`).
    pub n: usize,
    /// Deterministic identity seed shared by every node.
    pub seed: u64,
    /// Key epoch the committee serves.
    pub epoch: u32,
    /// Dedup-plane genesis instant (`dedup.genesis_secs`).
    pub genesis_secs: u64,
    /// P2p base port: node `i` listens on `+i`, its co-located gateway on `+n+i`.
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
    /// `dedup.block_interval_secs` — `None` = the 1 s default. A rollover gate compresses
    /// consensus time through this (hours of "day math" per block) so an epoch boundary
    /// crosses in seconds of real block production.
    pub block_interval_secs: Option<u64>,
    /// `dedup.rollover_lead_days` — `None` = the binary's default (2). The pre-rollover
    /// gates pass `Some(0)` (the kill switch) to stay behavior-identical: their genesis
    /// day 20354 is exactly `opens_day(2908) − 2`, so the default lead would roll
    /// mid-test at ANY block interval.
    pub rollover_lead_days: Option<u64>,
    /// `true` → each node's stdout/stderr goes to `dir/node{i}.log`; `false` → discarded.
    pub log_to_files: bool,
    /// volo caller name for [`ClusterOpts::client`].
    pub client_name: &'static str,
}

impl ClusterOpts {
    /// v1 (compute-only) gRPC client for node `i`.
    pub fn client(&self, i: usize) -> FingerprintServiceClient {
        let addr: SocketAddr = ([127, 0, 0, 1], self.grpc_base + i as u16).into();
        FingerprintServiceClientBuilder::new(self.client_name).address(addr).build()
    }

    /// v2 (dedup + seal) gRPC client for node `i`.
    pub fn client_v2(&self, i: usize) -> FingerprintServiceClientV2 {
        let addr: SocketAddr = ([127, 0, 0, 1], self.grpc_base + i as u16).into();
        FingerprintServiceClientBuilderV2::new(self.client_name).address(addr).build()
    }
}

/// Spawn `opts.n` `node-full` processes (indices `0..n`), one config each.
pub fn spawn_cluster(dir: &Path, opts: &ClusterOpts) -> KillAll {
    let mut kids = Vec::with_capacity(opts.n);
    for i in 0..opts.n {
        let mut dedup = format!(
            "enabled = true, genesis_secs = {}, block_interval_secs = {}",
            opts.genesis_secs,
            opts.block_interval_secs.unwrap_or(1),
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
        std::fs::write(
            &cfg_path,
            format!(
                "node {{ seed = {}, size = {}, index = {i}, epoch = {}, base_port = {} }}\n\
                 committee {{ combine_timeout_ms = {}, mesh_warmup_secs = 12 }}\n\
                 dedup {{ {dedup} }}\n\
                 fingerprint {{ financial_institution_id_schemes = [\"dbc\", \"aba\"] }}\n\
                 grpc {{ listen = \"127.0.0.1:{}\" }}\n\
                 log {{ level = \"{}\" }}\n",
                opts.seed,
                opts.n,
                opts.epoch,
                opts.base_port,
                opts.combine_timeout_ms,
                opts.grpc_base + i as u16,
                opts.log_level,
            ),
        )
        .unwrap();
        let (stdout, stderr) = if opts.log_to_files {
            // node-full's tracing goes to stdout.
            let log = std::fs::File::create(dir.join(format!("node{i}.log"))).unwrap();
            let log2 = log.try_clone().unwrap();
            (Stdio::from(log), Stdio::from(log2))
        } else {
            (Stdio::null(), Stdio::null())
        };
        let child = Command::new(env!("CARGO_BIN_EXE_node-full"))
            .arg(&cfg_path)
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .expect("spawn node-full");
        kids.push(child);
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
