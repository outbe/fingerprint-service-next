//! # cli — a thin gRPC client for the fingerprint service.
//!
//! Points a client at a running `node-full` (or any node serving the fingerprint
//! service) and drives it from the command line. Compute paths use the **v1**
//! compute-only service; the dedup path (`batch` with a cursor) uses the **v2**
//! trust-surface service.
//!
//! It also carries the one operator-side command that is not a gRPC call: `keygen`, which mints
//! a host's p2p identity for an explicit `mesh { }` deployment.
//!
//! Usage:
//!   cli compute <grpc-addr> <units>
//!   cli batch   <grpc-addr> <units> [ctx-hex-32-bytes]
//!   cli keygen  --out <key-file> --address <host:port> [--egress <ip>]
//!
//! `<grpc-addr>` is a socket address, e.g. `127.0.0.1:53000`. `<units>` is the whole-unit
//! amount of the demo `dbc:GB:NWBK` GBP debit that gets fingerprinted. `compute` runs a
//! single compute-only fingerprint (v1); `batch` runs a one-item call — with a 32-byte
//! `ctx-hex` cursor it records/deduplicates F via v2 (printing the dedup status + winning
//! cursor), and without it, it is compute-only via v1.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{bail, Context as _};
use commonware_cryptography::Signer as _;
use commonware_math::algebra::Random as _;

use fp_client::{common, v1, v2};
use fp_core::ed25519::PrivateKey;

/// The e2e harness genesis instant; a settlement at it lands in epoch 0 (genesis-relative), so a demo tx lands in
/// the same key epoch the reference test cluster serves.
const SECS: u64 = 1_758_628_800;

/// The demo `dbc:GB:NWBK` GBP debit of `units` whole units (v1 shape).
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
    let fp = resp
        .into_inner()
        .fingerprint
        .context("response carried no fingerprint")?;
    println!("{}", hex::encode(fp.fingerprint.as_ref()));
    Ok(())
}

/// `batch <grpc-addr> <units> [ctx-hex]`: a one-item call. With a 32-byte `ctx-hex`
/// cursor it records/deduplicates F via v2 (printing dedup status + winning cursor);
/// without it, a v1 compute-only batch.
///
/// The v2 page is sent **unsigned**: a claim must carry a BDP enclave's signature, and this
/// tool is no enclave, so the v2 path only works against a node running
/// `enclaves { authenticate = false }` (an authenticating node answers `INVALID_ARGUMENT`).
async fn batch(addr: SocketAddr, units: u64, ctx_hex: Option<&str>) -> anyhow::Result<()> {
    match ctx_hex {
        // Dedup path → v2.
        Some(h) => {
            let bytes = hex::decode(h).context("ctx-hex is not valid hex")?;
            if bytes.len() != 32 {
                bail!(
                    "ctx-hex must be exactly 32 bytes (64 hex chars), got {}",
                    bytes.len()
                );
            }
            let client = fp_client::connect_v2("cli", addr);
            let req = v2::ComputeBatchFingerprintRequest {
                transaction_batch: vec![v2::compute_batch_fingerprint_request::Item {
                    item_id: "x".into(),
                    transaction_data: Some(tx_data_v2(units)),
                }],
                loader_context: bytes.into(),
                // No enclave identity: see the function docs.
                page_sig: Default::default(),
                attester: Default::default(),
                enclave_pk: Default::default(),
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
            let fp = item
                .fingerprint
                .context("batch item carried no fingerprint")?;
            println!("fingerprint: {}", hex::encode(fp.fingerprint.as_ref()));
            println!("dedup_status: {:?}", item.dedup_status);
            if !item.winning_context.is_empty() {
                println!(
                    "winning_context: {}",
                    hex::encode(item.winning_context.as_ref())
                );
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
            let fp = item
                .fingerprint
                .context("batch item carried no fingerprint")?;
            println!("fingerprint: {}", hex::encode(fp.fingerprint.as_ref()));
        }
    }
    Ok(())
}

/// `keygen --out <key-file> --address <host:port> [--egress <ip>]`: mint this host's p2p
/// identity and return the peer line to publish.
///
/// Both halves are printed by the ONE invocation that creates the key, and that is not a
/// convenience: the public half cannot be recovered from anything the operator still holds once
/// this process exits (`PrivateKey`'s `Debug`/`Display` are `[REDACTED]`, so it cannot even be
/// logged back out), and the key file itself never leaves the host. Generate on each host;
/// only the printed line travels.
///
/// `--address` and `--egress` are validated by exactly the code that will later load them from
/// `mesh.committee_peers`, so a typo fails here rather than as a peer that never authenticates.
fn keygen(out: &Path, address: &str, egress: Option<&str>) -> anyhow::Result<String> {
    fp_bin::mesh::parse_ingress(address, "--address")?;
    if let Some(text) = egress {
        text.parse::<IpAddr>().map_err(|_| {
            anyhow::anyhow!(
                "--egress {text:?} is not an IP address — it is the source IP this host's \
                 outbound connections arrive from, not a socket (the port is never examined)"
            )
        })?;
    }
    // Key generation — a host identity must not be derivable from anything but the OS entropy
    // pool. `fp_core::csprng()` is a ChaCha20 stream freshly seeded from `SysRng` on this call
    // (see `fp_core::rng`); never a seeded or reused generator.
    let key = PrivateKey::random(fp_core::csprng());
    // Written before anything is printed, so a refused overwrite never emits a peer line for a
    // key the operator does not actually hold.
    fp_bin::keyfile::write_private_key(out, &key)?;
    let public_key = key.public_key();
    Ok(match egress {
        Some(ip) => format!(
            "{{ public_key = \"{public_key}\", address = \"{address}\", egress = \"{ip}\" }},"
        ),
        None => format!("{{ public_key = \"{public_key}\", address = \"{address}\" }},"),
    })
}

/// The value of `--name` in a hand-rolled argv, or `None`.
fn flag<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let i = args.iter().position(|a| a == name)?;
    args.get(i + 1).map(String::as_str)
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         cli compute <grpc-addr> <units>\n  \
         cli batch   <grpc-addr> <units> [ctx-hex-32-bytes]\n  \
         cli keygen  --out <key-file> --address <host:port> [--egress <ip>]\n\n\
         <grpc-addr> e.g. 127.0.0.1:53000\n\
         keygen writes this host's p2p private key (0600, never overwritten) and prints the\n\
         `mesh.committee_peers` / `mesh.light_peers` entry to publish to every other host."
    );
    std::process::exit(2);
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("compute") => {
            let addr: SocketAddr = args
                .get(2)
                .context("missing <grpc-addr>")?
                .parse()
                .context("bad <grpc-addr>")?;
            let units: u64 = args
                .get(3)
                .context("missing <units>")?
                .parse()
                .context("bad <units>")?;
            compute(addr, units).await
        }
        Some("batch") => {
            let addr: SocketAddr = args
                .get(2)
                .context("missing <grpc-addr>")?
                .parse()
                .context("bad <grpc-addr>")?;
            let units: u64 = args
                .get(3)
                .context("missing <units>")?
                .parse()
                .context("bad <units>")?;
            batch(addr, units, args.get(4).map(String::as_str)).await
        }
        Some("keygen") => {
            let out = flag(&args, "--out").context("missing --out <key-file>")?;
            let address = flag(&args, "--address").context(
                "missing --address <host:port> — the address OTHER hosts dial, which is not \
                 necessarily what this host binds (`mesh.listen` may be 0.0.0.0:PORT)",
            )?;
            let line = keygen(Path::new(out), address, flag(&args, "--egress"))?;
            println!("{line}");
            eprintln!(
                "wrote {out} (mode 0600). Publish the line above in `mesh.committee_peers` (or \
                 `mesh.light_peers`) on EVERY host, full and light, byte-identically."
            );
            Ok(())
        }
        _ => usage(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The printed public key must be the public half of the key that was actually written —
    /// this is the one moment the operator learns it, so a mismatch would publish a peer entry
    /// no host can authenticate as.
    #[test]
    fn keygen_prints_the_public_half_of_the_key_it_wrote() {
        let dir = std::env::temp_dir().join(format!("fp-keygen-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("node.key");

        let line = keygen(&path, "fp0.example.net:18100", Some("203.0.113.10")).expect("keygen");
        let on_disk = fp_bin::keyfile::read_private_key(&path).expect("read back");
        let expected = hex::encode(on_disk.public_key().as_ref());
        assert!(
            line.contains(&format!("public_key = \"{expected}\"")),
            "printed line must carry the written key's public half, got: {line}"
        );
        assert!(
            line.contains("address = \"fp0.example.net:18100\""),
            "got: {line}"
        );
        assert!(line.contains("egress = \"203.0.113.10\""), "got: {line}");
        // And the line is exactly what the peer list parses.
        let cfg: fp_bin::config::PeerConfig = fp_config::load_str(&format!("peers = [{line}]"))
            .map(|w: Wrapper| w.peers.into_iter().next().expect("one peer"))
            .expect("the printed line parses as a peer entry");
        assert_eq!(cfg.public_key, expected);

        // Re-running refuses rather than silently replacing this host's identity.
        let Err(e) = keygen(&path, "fp0.example.net:18100", None) else {
            panic!("a second keygen must be refused")
        };
        assert!(e.to_string().contains("refusing to overwrite"), "got: {e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Only used to parse the printed peer line back through the real config types.
    #[derive(serde::Deserialize)]
    struct Wrapper {
        peers: Vec<fp_bin::config::PeerConfig>,
    }

    /// A typo in `--address` fails at keygen, not at the first boot of a four-host cluster.
    #[test]
    fn keygen_rejects_an_address_that_the_peer_list_could_not_load() {
        let dir = std::env::temp_dir().join(format!("fp-keygen-bad-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("node.key");

        // An underscore is not a legal hostname label character (a docker-compose service name).
        let Err(e) = keygen(&path, "fp_node_0:18100", None) else {
            panic!("must be rejected")
        };
        assert!(
            e.to_string().contains("--address"),
            "error should name the flag, got: {e}"
        );
        assert!(
            !path.exists(),
            "no key file may be left behind by a rejected keygen"
        );

        let Err(e) = keygen(&path, "203.0.113.10:18100", Some("203.0.113.10:18100")) else {
            panic!("an egress with a port must be rejected")
        };
        assert!(
            e.to_string().contains("--egress"),
            "error should name the flag, got: {e}"
        );
        assert!(
            !path.exists(),
            "no key file may be left behind by a rejected keygen"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
