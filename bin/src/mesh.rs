//! Deterministic identity + address + mesh derivation — the **single implementation** both
//! binaries boot from.
//!
//! Every process (each `node-full`, each `node-light`) derives the identical picture of the
//! deployment from `(seed, n, light_nodes, base_port)` alone: the ed25519 identities (RNG
//! draws `0..n` = node keys, `n..n+light` = light-node slots), the loopback addresses (node
//! `i` → `base_port + i`, light `i` → `base_port + n + i`), and the full static mesh every
//! peer tracks. Under `authenticated::lookup` a peer must be known on BOTH sides to
//! authenticate, so the two binaries deriving this identically is a **correctness invariant** —
//! which is why it is one function here rather than a hand-synced copy in each binary.
//!
//! **One host, one identity.** There is exactly one key and one address per host: a committee
//! node's `Evaluate` plane and its gRPC front door are the same peer (see `fp_p2p::eval_spawn`),
//! so the port budget is `n + light`, not `2n + light`.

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
    /// Light-node private keys (draws `n..n+light`) — `node-light` slot `i` signs with `[i]`.
    pub light_keys: Vec<ed25519::PrivateKey>,
    /// Node public keys, index-aligned with `node_keys`.
    pub node_pks: Vec<PublicKey>,
    /// Light-node public keys, index-aligned with `light_keys`.
    pub light_pks: Vec<PublicKey>,
    /// Node p2p addresses (`base_port + i`).
    pub node_addrs: Vec<SocketAddr>,
    /// Light-node p2p addresses (`base_port + n + i`).
    pub light_addrs: Vec<SocketAddr>,
    /// The full static mesh every peer tracks (nodes + light slots) — one entry per host.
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
    let light_keys: Vec<ed25519::PrivateKey> = (0..light).map(|_| ed25519::PrivateKey::random(&mut id_rng)).collect();
    let node_pks: Vec<PublicKey> = node_keys.iter().map(|k| k.public_key()).collect();
    let light_pks: Vec<PublicKey> = light_keys.iter().map(|k| k.public_key()).collect();

    let host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let node_addrs: Vec<SocketAddr> = (0..n).map(|i| SocketAddr::new(host, base_port + i as u16)).collect();
    let light_addrs: Vec<SocketAddr> =
        (0..light).map(|i| SocketAddr::new(host, base_port + (n + i) as u16)).collect();

    let mut mesh: Vec<(PublicKey, Address)> = Vec::with_capacity(n + light);
    for i in 0..n {
        mesh.push((node_pks[i].clone(), Address::Symmetric(node_addrs[i])));
    }
    for i in 0..light {
        mesh.push((light_pks[i].clone(), Address::Symmetric(light_addrs[i])));
    }
    let mesh = Map::try_from(mesh).map_err(|e| anyhow::anyhow!("building peer mesh: {e:?}"))?;
    let node_set: Set<PublicKey> = Set::from_iter_dedup(node_pks.iter().cloned());

    Ok(Mesh { node_keys, light_keys, node_pks, light_pks, node_addrs, light_addrs, mesh, node_set })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The mesh derivation is a **cross-process correctness invariant**: under
    /// `authenticated::lookup` a peer must be known, with the same key AND the same address, on
    /// both sides of every link, and every process derives it independently from the config
    /// scalars alone. So this pins the whole contract — draw order, port arithmetic, mesh
    /// membership, share-index order — including golden pubkeys for a fixed seed, so an
    /// accidental change to the RNG draw order (which would silently split the cluster into two
    /// mutually-unauthenticated halves) fails HERE instead of in a deployment.
    #[test]
    fn derive_mesh_pins_the_identity_and_port_contract() {
        const SEED: u64 = 42;
        const N: usize = 4;
        const LIGHT: usize = 2;
        const BASE: u16 = 30000;
        let m = derive_mesh(SEED, N, LIGHT, BASE).expect("derive");

        // One identity per host, and nothing else in the mesh.
        assert_eq!(m.node_keys.len(), N);
        assert_eq!(m.light_keys.len(), LIGHT);
        assert_eq!(m.mesh.len(), N + LIGHT, "the mesh must hold exactly one entry per host");

        // Ports: node i → base+i, light slot i → base+n+i. Contiguous, no 2n gap.
        for i in 0..N {
            assert_eq!(m.node_addrs[i].port(), BASE + i as u16);
        }
        for i in 0..LIGHT {
            assert_eq!(m.light_addrs[i].port(), BASE + (N + i) as u16);
        }

        // Every host is in the mesh at exactly its derived address.
        for i in 0..N {
            assert_eq!(m.mesh.get_value(&m.node_pks[i]), Some(&Address::Symmetric(m.node_addrs[i])));
        }
        for i in 0..LIGHT {
            assert_eq!(m.mesh.get_value(&m.light_pks[i]), Some(&Address::Symmetric(m.light_addrs[i])));
        }

        // All identities distinct (a collision would make two hosts unaddressable).
        let mut all: Vec<&PublicKey> = m.node_pks.iter().chain(m.light_pks.iter()).collect();
        all.sort();
        all.dedup();
        assert_eq!(all.len(), N + LIGHT, "derived pubkeys are not all distinct");

        // `node_set` is the committee in sorted order — share index i is a node's position in
        // it, so this ordering is what every process's `members` list agrees on.
        let mut sorted = m.node_pks.clone();
        sorted.sort();
        assert_eq!(m.node_set.iter().cloned().collect::<Vec<_>>(), sorted);

        // Goldens for SEED = 42. `light_pks[0]` is drawn at index N (immediately after the node
        // keys): if a second per-host identity ever creeps back into the draw order, this is
        // the assertion that catches it.
        assert_eq!(hex::encode(m.node_pks[0].as_ref()), NODE0_PK_SEED42);
        assert_eq!(hex::encode(m.light_pks[0].as_ref()), LIGHT0_PK_SEED42);
    }

    /// `light = 0` derives no light identities, so the mesh is exactly the committee.
    #[test]
    fn derive_mesh_without_light_nodes_is_the_committee_alone() {
        let m = derive_mesh(42, 4, 0, 30000).expect("derive");
        assert!(m.light_keys.is_empty());
        assert!(m.light_addrs.is_empty());
        assert_eq!(m.mesh.len(), 4);
        // The node identities are unaffected by `light` — the node draws come first.
        let with_light = derive_mesh(42, 4, 2, 30000).expect("derive");
        assert_eq!(m.node_pks, with_light.node_pks);
    }

    const NODE0_PK_SEED42: &str = "9bdb607f02802cdd126290cfa1e025e4c13bbdbb347a70edeace584159303454";
    const LIGHT0_PK_SEED42: &str = "15af09cb0da1f3d47f9993db45102e1f8ea2d93d90c4ca33efe255ed28f9abc2";
}
