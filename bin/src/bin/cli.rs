//! # cli — a thin gRPC client for the `FingerprintService`.
//!
//! Points a `FingerprintServiceClient` at a running `node-full` (or any node serving
//! the `FingerprintService`) and drives it from the command line. The client
//! construction + call pattern is lifted from the multiprocess e2e harness
//! (`bin/tests/multiprocess.rs`), so it compiles against the real generated API.
//!
//! Usage:
//!   cli compute <grpc-addr> <units>
//!   cli batch   <grpc-addr> <units> [ctx-hex-32-bytes]
//!
//! `<grpc-addr>` is a socket address, e.g. `127.0.0.1:53000`. `<units>` is the whole-unit
//! amount of the demo `dbc:GB:NWBK` GBP debit that gets fingerprinted. `compute` runs a
//! single compute-only fingerprint; `batch` runs a one-item claim — with a 32-byte
//! `ctx-hex` cursor it records/deduplicates F (printing the dedup status + winning
//! cursor), and without it, it is compute-only.

use std::net::SocketAddr;

use anyhow::{bail, Context as _};

use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as common;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClient;
use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintServiceClientBuilder;

/// A settlement instant in epoch 2907 (matches the e2e harness), so a demo tx lands in
/// the same key epoch the reference test cluster serves.
const SECS: u64 = 1_758_628_800;

fn client(addr: SocketAddr) -> FingerprintServiceClient {
    FingerprintServiceClientBuilder::new("cli").address(addr).build()
}

/// The demo `dbc:GB:NWBK` GBP debit of `units` whole units in epoch 2907.
fn tx_data(units: u64) -> pb::TransactionFingerprintData {
    pb::TransactionFingerprintData {
        bank_identifier: "dbc:GB:NWBK".into(),
        amount: Some(common::Money {
            currency: common::Currency::CURRENCY_GBP,
            units,
            atto: 340_000_000_000_000_000,
            _unknown_fields: Default::default(),
        }),
        settlement_date: SECS,
        direction: pb::Direction::DIRECTION_DEBIT,
        _unknown_fields: Default::default(),
    }
}

/// `compute <grpc-addr> <units>`: one compute-only fingerprint, printed as hex.
async fn compute(addr: SocketAddr, units: u64) -> anyhow::Result<()> {
    let client = client(addr);
    let req = pb::ComputeSingleFingerprintRequest {
        transaction_data: Some(tx_data(units)),
        _unknown_fields: Default::default(),
    };
    let resp = client
        .compute_single_fingerprint(req)
        .await
        .map_err(|e| anyhow::anyhow!("compute_single_fingerprint: {e:?}"))?;
    let fp = resp.into_inner().fingerprint.context("response carried no fingerprint")?;
    println!("{}", hex::encode(fp.fingerprint.as_ref()));
    Ok(())
}

/// `batch <grpc-addr> <units> [ctx-hex]`: a one-item batch claim. With a 32-byte `ctx-hex`
/// cursor it records/deduplicates F (printing the dedup status + winning cursor); without
/// it, it is compute-only.
async fn batch(addr: SocketAddr, units: u64, ctx_hex: Option<&str>) -> anyhow::Result<()> {
    let loader_context: Vec<u8> = match ctx_hex {
        Some(h) => {
            let bytes = hex::decode(h).context("ctx-hex is not valid hex")?;
            if bytes.len() != 32 {
                bail!("ctx-hex must be exactly 32 bytes (64 hex chars), got {}", bytes.len());
            }
            bytes
        }
        None => Vec::new(),
    };
    let client = client(addr);
    let req = pb::ComputeBatchFingerprintRequest {
        transaction_batch: vec![pb::compute_batch_fingerprint_request::Item {
            item_id: "x".into(),
            transaction_data: Some(tx_data(units)),
        }],
        loader_context: loader_context.into(),
        _unknown_fields: Default::default(),
    };
    let resp = client
        .compute_batch_fingerprint(req)
        .await
        .map_err(|e| anyhow::anyhow!("compute_batch_fingerprint: {e:?}"))?;
    let item = resp
        .into_inner()
        .results
        .into_iter()
        .next()
        .context("batch response carried no results")?;
    let fp = item.fingerprint.context("batch item carried no fingerprint")?;
    println!("fingerprint: {}", hex::encode(fp.fingerprint.as_ref()));
    println!("dedup_status: {:?}", item.dedup_status);
    if !item.winning_context.is_empty() {
        println!("winning_context: {}", hex::encode(item.winning_context.as_ref()));
    }
    Ok(())
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         cli compute <grpc-addr> <units>\n  \
         cli batch   <grpc-addr> <units> [ctx-hex-32-bytes]\n\n\
         <grpc-addr> e.g. 127.0.0.1:53000"
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("compute") => {
            let addr: SocketAddr =
                args.get(2).context("missing <grpc-addr>")?.parse().context("bad <grpc-addr>")?;
            let units: u64 = args.get(3).context("missing <units>")?.parse().context("bad <units>")?;
            compute(addr, units).await
        }
        Some("batch") => {
            let addr: SocketAddr =
                args.get(2).context("missing <grpc-addr>")?.parse().context("bad <grpc-addr>")?;
            let units: u64 = args.get(3).context("missing <units>")?.parse().context("bad <units>")?;
            batch(addr, units, args.get(4).map(String::as_str)).await
        }
        _ => usage(),
    }
}
