//! # cli — a thin gRPC client for the fingerprint service.
//!
//! Points a client at a running `node-full` and drives the blinded path from the command
//! line: the demo transaction is canonicalized and blinded here, the node evaluates the
//! blinded point, and the fingerprint is unblinded here.
//!
//! It also carries the one operator-side command that is not a gRPC call: `keygen`, which mints
//! a host's p2p identity for an explicit `mesh { }` deployment.
//!
//! Usage:
//!   cli compute <grpc-addr> <units> [fs-epoch]
//!   cli batch   <grpc-addr> <units> <ctx-hex-32-bytes> [fs-epoch]
//!   cli keygen  --out <key-file> --address <host:port> [--egress <ip>]
//!
//! `<grpc-addr>` is a socket address, e.g. `127.0.0.1:53000`. `<units>` is the whole-unit
//! amount of the demo `dbc:GB:NWBK` GBP debit that gets fingerprinted. `fs-epoch` is the key
//! epoch its settlement falls in on the node's calendar (default `0`). `compute` prints the
//! fingerprint; `batch` also records it under the 32-byte `ctx-hex` cursor and prints the dedup
//! status and winning cursor.
//!
//! Requests are sent **unsigned**: this tool is no enclave, so it only works against a node
//! running `enclaves { authenticate = false }` (an authenticating node answers
//! `INVALID_ARGUMENT`).

use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use anyhow::{bail, Context as _};
use commonware_cryptography::Signer as _;
use commonware_math::algebra::Random as _;

use fp_client::{canonical, v2, BlindedClient};
use fp_core::ed25519::PrivateKey;

/// The demo transaction's settlement instant. `[fs-epoch]` must be the key epoch this instant
/// falls in on the node's calendar: `0` for a network whose genesis is at or after it.
const SECS: u64 = 1_758_628_800;

/// The fingerprint of the demo `dbc:GB:NWBK` GBP debit of `units` whole units, under `epoch`.
async fn fingerprint(client: &BlindedClient, units: u64, epoch: u32) -> anyhow::Result<[u8; 32]> {
    let preimage = canonical::canonical(
        &canonical::bank_identifier_hash("dbc:GB:NWBK")?,
        826,
        units,
        340_000_000_000_000_000,
        canonical::Direction::Debit,
        SECS,
    );
    let fps = client
        .fingerprint(epoch, &[preimage])
        .await
        .map_err(|e| anyhow::anyhow!("evaluate_blinded: {e:?}"))?
        .map_err(|refusal| anyhow::anyhow!("fs-epoch {epoch} refused: {refusal:?}"))?;
    Ok(fps[0])
}

/// `compute <grpc-addr> <units> [fs-epoch]`: one fingerprint, printed as hex.
async fn compute(addr: SocketAddr, units: u64, epoch: u32) -> anyhow::Result<()> {
    let client = BlindedClient::connect("cli", addr, None);
    println!("{}", hex::encode(fingerprint(&client, units, epoch).await?));
    Ok(())
}

/// `batch <grpc-addr> <units> <ctx-hex> [fs-epoch]`: fingerprint one item and record it under
/// the cursor, printing the dedup status and winning cursor.
async fn batch(addr: SocketAddr, units: u64, ctx_hex: &str, epoch: u32) -> anyhow::Result<()> {
    let bytes = hex::decode(ctx_hex).context("ctx-hex is not valid hex")?;
    let Ok(ctx) = <[u8; 32]>::try_from(bytes.as_slice()) else {
        bail!(
            "ctx-hex must be exactly 32 bytes (64 hex chars), got {}",
            bytes.len()
        );
    };
    let client = BlindedClient::connect("cli", addr, None);
    let f = fingerprint(&client, units, epoch).await?;
    let resp = client
        .claim(ctx, epoch, &[("x", f)])
        .await
        .map_err(|e| anyhow::anyhow!("claim_batch: {e:?}"))?;
    if resp.refusal != v2::EpochRefusal::EPOCH_REFUSAL_UNSPECIFIED {
        bail!("fs-epoch {epoch} refused: {:?}", resp.refusal);
    }
    let item = resp
        .results
        .into_iter()
        .next()
        .context("claim response carried no results")?;
    println!("fingerprint: {}", hex::encode(f));
    println!("dedup_status: {:?}", item.dedup_status);
    if !item.winning_context.is_empty() {
        println!(
            "winning_context: {}",
            hex::encode(item.winning_context.as_ref())
        );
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

/// The optional `[fs-epoch]` at position `i` (default `0`).
fn epoch_arg(args: &[String], i: usize) -> anyhow::Result<u32> {
    args.get(i)
        .map_or(Ok(0), |e| e.parse().context("bad [fs-epoch]"))
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         cli compute <grpc-addr> <units> [fs-epoch]\n  \
         cli batch   <grpc-addr> <units> <ctx-hex-32-bytes> [fs-epoch]\n  \
         cli keygen  --out <key-file> --address <host:port> [--egress <ip>]\n\n\
         <grpc-addr> e.g. 127.0.0.1:53000\n\
         keygen writes this host's p2p private key (0600, never overwritten) and prints the\n\
         `mesh.committee_peers` entry to publish to every other host."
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
            compute(addr, units, epoch_arg(&args, 4)?).await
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
            let ctx = args.get(4).context("missing <ctx-hex-32-bytes>")?;
            batch(addr, units, ctx, epoch_arg(&args, 5)?).await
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
                "wrote {out} (mode 0600). Publish the line above in `mesh.committee_peers` on \
                 EVERY host, byte-identically."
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
