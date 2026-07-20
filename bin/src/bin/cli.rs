//! # cli — a thin gRPC client for the fingerprint service.
//!
//! Points a client at a running `node-full` (or any node serving the fingerprint
//! service) and drives it from the command line. Compute paths use the **v1**
//! compute-only service; the dedup path (`batch` with a cursor) uses the **v2**
//! trust-surface service.
//!
//! Usage:
//!   cli compute <grpc-addr> <units>
//!   cli batch   <grpc-addr> <units> [ctx-hex-32-bytes]
//!
//! `<grpc-addr>` is a socket address, e.g. `127.0.0.1:53000`. `<units>` is the whole-unit
//! amount of the demo `dbc:GB:NWBK` GBP debit that gets fingerprinted. `compute` runs a
//! single compute-only fingerprint (v1); `batch` runs a one-item call — with a 32-byte
//! `ctx-hex` cursor it records/deduplicates F via v2 (printing the dedup status + winning
//! cursor), and without it, it is compute-only via v1.

use std::net::SocketAddr;

use anyhow::{bail, Context as _};

use fp_client::{common, v1, v2};

/// A settlement instant in epoch 2907 (matches the e2e harness), so a demo tx lands in
/// the same key epoch the reference test cluster serves.
const SECS: u64 = 1_758_628_800;

/// The demo `dbc:GB:NWBK` GBP debit of `units` whole units in epoch 2907 (v1 shape).
fn tx_data_v1(units: u64) -> v1::TransactionFingerprintData {
    v1::TransactionFingerprintData {
        bank_identifier: "dbc:GB:NWBK".into(),
        amount: Some(common::Money {
            currency: common::Currency::CURRENCY_GBP,
            units,
            atto: 340_000_000_000_000_000,
            _unknown_fields: Default::default(),
        }),
        settlement_date: SECS,
        direction: v1::Direction::DIRECTION_DEBIT,
        _unknown_fields: Default::default(),
    }
}

/// The same demo debit in the v2 message shape (distinct generated type).
fn tx_data_v2(units: u64) -> v2::TransactionFingerprintData {
    v2::TransactionFingerprintData {
        bank_identifier: "dbc:GB:NWBK".into(),
        amount: Some(common::Money {
            currency: common::Currency::CURRENCY_GBP,
            units,
            atto: 340_000_000_000_000_000,
            _unknown_fields: Default::default(),
        }),
        settlement_date: SECS,
        direction: v2::Direction::DIRECTION_DEBIT,
        _unknown_fields: Default::default(),
    }
}

/// `compute <grpc-addr> <units>`: one v1 compute-only fingerprint, printed as hex.
async fn compute(addr: SocketAddr, units: u64) -> anyhow::Result<()> {
    let client = fp_client::connect_v1("cli", addr);
    let req = v1::ComputeSingleFingerprintRequest {
        transaction_data: Some(tx_data_v1(units)),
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

/// `batch <grpc-addr> <units> [ctx-hex]`: a one-item call. With a 32-byte `ctx-hex`
/// cursor it records/deduplicates F via v2 (printing dedup status + winning cursor);
/// without it, a v1 compute-only batch.
async fn batch(addr: SocketAddr, units: u64, ctx_hex: Option<&str>) -> anyhow::Result<()> {
    match ctx_hex {
        // Dedup path → v2.
        Some(h) => {
            let bytes = hex::decode(h).context("ctx-hex is not valid hex")?;
            if bytes.len() != 32 {
                bail!("ctx-hex must be exactly 32 bytes (64 hex chars), got {}", bytes.len());
            }
            let client = fp_client::connect_v2("cli", addr);
            let req = v2::ComputeBatchFingerprintRequest {
                transaction_batch: vec![v2::compute_batch_fingerprint_request::Item {
                    item_id: "x".into(),
                    transaction_data: Some(tx_data_v2(units)),
                }],
                loader_context: bytes.into(),
                bdp_sig: Default::default(),
                page_sig: Default::default(),
                _unknown_fields: Default::default(),
            };
            let resp = client
                .compute_batch_fingerprint(req)
                .await
                .map_err(|e| anyhow::anyhow!("compute_batch_fingerprint (v2): {e:?}"))?;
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
        }
        // Compute-only path → v1.
        None => {
            let client = fp_client::connect_v1("cli", addr);
            let req = v1::ComputeBatchFingerprintRequest {
                transaction_batch: vec![v1::compute_batch_fingerprint_request::Item {
                    item_id: "x".into(),
                    transaction_data: Some(tx_data_v1(units)),
                }],
                _unknown_fields: Default::default(),
            };
            let resp = client
                .compute_batch_fingerprint(req)
                .await
                .map_err(|e| anyhow::anyhow!("compute_batch_fingerprint (v1): {e:?}"))?;
            let item = resp
                .into_inner()
                .results
                .into_iter()
                .next()
                .context("batch response carried no results")?;
            let fp = item.fingerprint.context("batch item carried no fingerprint")?;
            println!("fingerprint: {}", hex::encode(fp.fingerprint.as_ref()));
        }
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
