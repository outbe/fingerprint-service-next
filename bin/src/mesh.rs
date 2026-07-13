//! Deterministic identity + address + mesh derivation — the **single implementation** both
//! binaries boot from.
//!
//! Every process (each `node-full`, each `node-light`) derives the identical picture of the
//! deployment from `(seed, n, light_nodes, base_port)` alone: the ed25519 identities (RNG
//! draws `0..n` = node keys, `n..2n` = co-located gateway keys, `2n..2n+light` = light-node
//! slots), the loopback addresses (node `i` → `base_port + i`, gateway `i` → `base_port+n+i`,
//! light `i` → `base_port+2n+i`), and the full static mesh every peer tracks. Under
//! `authenticated::lookup` a peer must be known on BOTH sides to authenticate, so the two
//! binaries deriving this identically is a **correctness invariant** — which is why it is one
//! function here rather than a hand-synced copy in each binary.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use commonware_cryptography::ed25519;
use commonware_cryptography::Signer;
use commonware_math::algebra::Random as _;
use commonware_p2p::Address;
use commonware_utils::ordered::{Map, Set};
use rand::{rngs::StdRng, SeedableRng};

use fp_core::ed25519::PublicKey;

/// The derived deployment picture: identities, addresses, and the full tracked mesh.
pub struct Mesh {
    /// Committee node private keys (RNG draws `0..n`) — `node-full` index `i` signs with `[i]`.
    pub node_keys: Vec<ed25519::PrivateKey>,
    /// Co-located gateway private keys (draws `n..2n`).
    pub gw_keys: Vec<ed25519::PrivateKey>,
    /// Light-node private keys (draws `2n..2n+light`) — `node-light` slot `i` signs with `[i]`.
    pub light_keys: Vec<ed25519::PrivateKey>,
    /// Node public keys, index-aligned with `node_keys`.
    pub node_pks: Vec<PublicKey>,
    /// Gateway public keys, index-aligned with `gw_keys`.
    pub gw_pks: Vec<PublicKey>,
    /// Light-node public keys, index-aligned with `light_keys`.
    pub light_pks: Vec<PublicKey>,
    /// Node p2p addresses (`base_port + i`).
    pub node_addrs: Vec<SocketAddr>,
    /// Gateway p2p addresses (`base_port + n + i`).
    pub gw_addrs: Vec<SocketAddr>,
    /// Light-node p2p addresses (`base_port + 2n + i`).
    pub light_addrs: Vec<SocketAddr>,
    /// The full static mesh every peer tracks (nodes + gateways + light slots).
    pub mesh: Map<PublicKey, Address>,
    /// The committee node set (sorted, deduped) — DKG participants / share-index order.
    pub node_set: Set<PublicKey>,
}

/// Derive the deployment [`Mesh`] from the shared config scalars. Deterministic: same inputs
/// ⇒ byte-identical identities/mesh in every process (`light = 0` draws no light identities,
/// so a committee with no light nodes has a mesh identical to before light slots existed).
pub fn derive_mesh(seed: u64, n: usize, light: usize, base_port: u16) -> anyhow::Result<Mesh> {
    let mut id_rng = StdRng::seed_from_u64(seed);
    let node_keys: Vec<ed25519::PrivateKey> = (0..n).map(|_| ed25519::PrivateKey::random(&mut id_rng)).collect();
    let gw_keys: Vec<ed25519::PrivateKey> = (0..n).map(|_| ed25519::PrivateKey::random(&mut id_rng)).collect();
    let light_keys: Vec<ed25519::PrivateKey> = (0..light).map(|_| ed25519::PrivateKey::random(&mut id_rng)).collect();
    let node_pks: Vec<PublicKey> = node_keys.iter().map(|k| k.public_key()).collect();
    let gw_pks: Vec<PublicKey> = gw_keys.iter().map(|k| k.public_key()).collect();
    let light_pks: Vec<PublicKey> = light_keys.iter().map(|k| k.public_key()).collect();

    let host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let node_addrs: Vec<SocketAddr> = (0..n).map(|i| SocketAddr::new(host, base_port + i as u16)).collect();
    let gw_addrs: Vec<SocketAddr> = (0..n).map(|i| SocketAddr::new(host, base_port + (n + i) as u16)).collect();
    let light_addrs: Vec<SocketAddr> =
        (0..light).map(|i| SocketAddr::new(host, base_port + (2 * n + i) as u16)).collect();

    let mut mesh: Vec<(PublicKey, Address)> = Vec::with_capacity(2 * n + light);
    for i in 0..n {
        mesh.push((node_pks[i].clone(), Address::Symmetric(node_addrs[i])));
    }
    for i in 0..n {
        mesh.push((gw_pks[i].clone(), Address::Symmetric(gw_addrs[i])));
    }
    for i in 0..light {
        mesh.push((light_pks[i].clone(), Address::Symmetric(light_addrs[i])));
    }
    let mesh = Map::try_from(mesh).map_err(|e| anyhow::anyhow!("building peer mesh: {e:?}"))?;
    let node_set: Set<PublicKey> = Set::from_iter_dedup(node_pks.iter().cloned());

    Ok(Mesh {
        node_keys,
        gw_keys,
        light_keys,
        node_pks,
        gw_pks,
        light_pks,
        node_addrs,
        gw_addrs,
        light_addrs,
        mesh,
        node_set,
    })
}
