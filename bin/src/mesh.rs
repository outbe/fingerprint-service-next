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
//! node's `Evaluate` plane and its gRPC front door are the same peer (see `fp_p2p::EvalActor`),
//! so the port budget is `n + light`, not `2n + light`.
//!
//! # Two modes, one [`Resolved`]
//!
//! That seed derivation is the DEFAULT and is unchanged. When the config carries a `mesh { }`
//! section instead, identities and addresses are DECLARED — each host holds one private key on
//! disk and every host holds the same peer list — so the deployment can span hosts.
//! [`resolve_seed`] and [`resolve_mesh`] both produce a [`Resolved`], so everything after boot
//! phase 1 is a single code path, and the share index means the same thing in both: a key's
//! sorted position in the committee set, derived and never configured.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroU32;
use std::path::Path;
use std::time::Duration;

/// Default cap on distinct identities at one peer-set index (`node.max_peers_per_set`).
///
/// The transport PANICS on a peer set that exceeds this, and the mesh's set is the live node
/// directory, which grows as operators join — so it wants to be a ceiling, not today's
/// membership. It can no longer be set generously by default. commonware 2026.9 dropped
/// `Channels::register`'s explicit `backlog` argument and now PREALLOCATES each channel's
/// inbound mailbox at `max_peers_per_set × quota.burst_size()`, summing them for the router's
/// own mailbox. At 1024 that is `1024 × 11_584` slots ≈ 14 GiB of mailbox per process before a
/// single frame arrives; four co-located nodes then OOM any 8 GiB-class host.
///
/// Measured on a four-node cluster, same test and host: 1024 peaks at 19.2 GiB, 64 at 6.0 GiB.
/// 64 is the largest power of two that fits such a cluster on an 8 GiB-class host, so it is the
/// default a small committee gets for free. A deployment with the RAM for a bigger mesh raises
/// `node.max_peers_per_set`, budgeting ~14 MiB of mailbox per peer per node.
pub const DEFAULT_MAX_PEERS_PER_SET: usize = 64;

use anyhow::Context as _;
use commonware_codec::DecodeExt as _;
use commonware_cryptography::ed25519;
use commonware_cryptography::{Hasher as _, Sha256, Signer};
use commonware_math::algebra::Random as _;
use commonware_p2p::authenticated::lookup;
use commonware_p2p::{Address, Ingress};
use commonware_runtime::Quota;
use commonware_utils::ordered::{Map, Set};
use commonware_utils::{Hostname, IpAddrExt};
use rand::{rngs::StdRng, SeedableRng};

use fp_core::ed25519::PublicKey;

use crate::config::{Config, IdentityMode, MeshConfig, PeerConfig};
use crate::keyfile;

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
    let node_keys: Vec<ed25519::PrivateKey> = (0..n)
        .map(|_| ed25519::PrivateKey::random(&mut id_rng))
        .collect();
    let light_keys: Vec<ed25519::PrivateKey> = (0..light)
        .map(|_| ed25519::PrivateKey::random(&mut id_rng))
        .collect();
    let node_pks: Vec<PublicKey> = node_keys.iter().map(|k| k.public_key()).collect();
    let light_pks: Vec<PublicKey> = light_keys.iter().map(|k| k.public_key()).collect();

    let host = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let node_addrs: Vec<SocketAddr> = (0..n)
        .map(|i| SocketAddr::new(host, base_port + i as u16))
        .collect();
    let light_addrs: Vec<SocketAddr> = (0..light)
        .map(|i| SocketAddr::new(host, base_port + (n + i) as u16))
        .collect();

    let mut mesh: Vec<(PublicKey, Address)> = Vec::with_capacity(n + light);
    for i in 0..n {
        mesh.push((node_pks[i].clone(), Address::Symmetric(node_addrs[i])));
    }
    for i in 0..light {
        mesh.push((light_pks[i].clone(), Address::Symmetric(light_addrs[i])));
    }
    let mesh = Map::try_from(mesh).map_err(|e| anyhow::anyhow!("building peer mesh: {e:?}"))?;
    let node_set: Set<PublicKey> = Set::from_iter_dedup(node_pks.iter().cloned());

    Ok(Mesh {
        node_keys,
        light_keys,
        node_pks,
        light_pks,
        node_addrs,
        light_addrs,
        mesh,
        node_set,
    })
}

/// Which binary this process is. It selects which of the derived identities is *this* host's,
/// so the two binaries share one derivation and one resolver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// `node-full`: a committee member — signs the FS Simplex, holds a DKG share.
    Full,
    /// `node-light`: a storage-less host — in the mesh, but never in the committee.
    Light,
}

/// The base timing/limits profile a host's p2p peer is built from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshProfile {
    /// Upstream's production profile (`lookup::Config::recommended`): 1 s dial frequency,
    /// 4 h blocks. (Its handshake quotas and peer cooldown are superseded by [`P2pTuning`],
    /// whose config-governed defaults replace upstream's one-handshake-per-IP-per-5 s /
    /// 60 s-cooldown values — those serialised any committee whose peers share a source IP,
    /// e.g. behind a load balancer without client-IP preservation.)
    Recommended,
    /// Upstream's demo profile (`lookup::Config::local`): 500 ms dial, 1 h blocks, demo
    /// timings throughout. Upstream documents it as **not recommended in production**.
    /// (Handshake quotas and peer cooldown are superseded by [`P2pTuning`] here too.)
    Local,
}

/// The three transport values mesh mode governs by CONFIG rather than by profile — always
/// applied on top of the base [`MeshProfile`], so the profiles' own values for these three
/// are superseded (every other profile value is untouched).
///
/// Why they left the profiles: upstream's quotas assume each peer arrives from its own
/// source IP. Behind a load balancer without client-IP preservation (or any shared NAT),
/// every peer's inbound handshakes arrive from the same few source addresses and serialise
/// behind ONE per-IP quota (upstream `recommended`: one handshake per IP per 5 s, plus a
/// 60 s per-peer retry cooldown). The visible symptom is a PARTIAL mesh: consensus limps on
/// through relayed certificates, while the full-pairwise DKG boot fails every retry wave
/// with "gathered k of n dealer logs". The defaults below are sized so a whole committee
/// arriving through a handful of shared source IPs never throttles, while still bounding a
/// handshake flood.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2pTuning {
    /// Inbound handshakes allowed per source IP per second
    /// (`lookup::Config::allowed_handshake_rate_per_ip`).
    pub handshakes_per_ip_per_sec: NonZeroU32,
    /// Inbound handshakes allowed per source subnet (/24 v4, /48 v6) per second
    /// (`lookup::Config::allowed_handshake_rate_per_subnet`).
    pub handshakes_per_subnet_per_sec: NonZeroU32,
    /// Seconds between connection attempts to the same peer
    /// (`lookup::Config::peer_connection_cooldown`).
    pub peer_connection_cooldown_secs: u64,
}

impl P2pTuning {
    /// Default `handshakes_per_ip_per_sec`: comfortably above a whole committee's handshake
    /// traffic funneled through one shared source IP, still a real flood bound.
    pub const DEFAULT_HANDSHAKES_PER_IP_PER_SEC: u32 = 128;
    /// Default `handshakes_per_subnet_per_sec` (/24 v4, /48 v6): the same headroom one
    /// aggregation level up.
    pub const DEFAULT_HANDSHAKES_PER_SUBNET_PER_SEC: u32 = 256;
    /// Default `peer_connection_cooldown_secs`: half upstream `recommended`'s 60 s — a
    /// throttled or flapping link heals in tens of seconds, not minutes, without hot-looping
    /// (the dialer's own `dial_frequency` still paces attempts).
    pub const DEFAULT_PEER_CONNECTION_COOLDOWN_SECS: u64 = 30;
}

impl Default for P2pTuning {
    fn default() -> Self {
        Self {
            handshakes_per_ip_per_sec: NonZeroU32::new(Self::DEFAULT_HANDSHAKES_PER_IP_PER_SEC)
                .expect("non-zero const"),
            handshakes_per_subnet_per_sec: NonZeroU32::new(
                Self::DEFAULT_HANDSHAKES_PER_SUBNET_PER_SEC,
            )
            .expect("non-zero const"),
            peer_connection_cooldown_secs: Self::DEFAULT_PEER_CONNECTION_COOLDOWN_SECS,
        }
    }
}

/// How this host builds its `lookup::Config` — the p2p timing profile and IP posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum P2pPolicy {
    /// Seed mode: `lookup::Config::local` **verbatim**, exactly as both binaries have always
    /// called it. The only policy [`resolve_seed`] produces.
    Local,
    /// Explicit mesh mode: a base profile plus the two IP-posture flags an operator sets,
    /// plus the config-governed [`P2pTuning`] values.
    Mesh {
        /// Base timing/limits profile.
        profile: MeshProfile,
        /// Whether non-global source/destination IPs are usable (`is_global` excludes far more
        /// than loopback: RFC1918, CGNAT, link-local, …).
        allow_private_ips: bool,
        /// Whether to skip the inbound source-IP check for every peer on this host. It does
        /// NOT weaken key authentication.
        bypass_ip_check: bool,
        /// The handshake-quota / cooldown values, always applied on top of `profile`.
        tuning: P2pTuning,
    },
}

impl P2pPolicy {
    /// Build this host's `lookup::Config`. The [`P2pPolicy::Local`] arm is literally the call
    /// both binaries made before this type existed, so seed mode is byte-identical.
    pub fn lookup_config(
        self,
        key: ed25519::PrivateKey,
        namespace: &[u8],
        listen: SocketAddr,
        max_message_size: u32,
        max_peers_per_set: std::num::NonZeroUsize,
    ) -> lookup::Config<ed25519::PrivateKey> {
        match self {
            Self::Local => {
                lookup::Config::local(key, namespace, listen, max_peers_per_set, max_message_size)
            }
            Self::Mesh {
                profile,
                allow_private_ips,
                bypass_ip_check,
                tuning,
            } => {
                let mut cfg = match profile {
                    MeshProfile::Recommended => lookup::Config::recommended(
                        key,
                        namespace,
                        listen,
                        max_peers_per_set,
                        max_message_size,
                    ),
                    MeshProfile::Local => lookup::Config::local(
                        key,
                        namespace,
                        listen,
                        max_peers_per_set,
                        max_message_size,
                    ),
                };
                cfg.allow_private_ips = allow_private_ips;
                cfg.bypass_ip_check = bypass_ip_check;
                cfg.allowed_handshake_rate_per_ip =
                    Quota::per_second(tuning.handshakes_per_ip_per_sec);
                cfg.allowed_handshake_rate_per_subnet =
                    Quota::per_second(tuning.handshakes_per_subnet_per_sec);
                cfg.peer_connection_cooldown =
                    Duration::from_secs(tuning.peer_connection_cooldown_secs);
                cfg
            }
        }
    }
}

/// What a booting process actually needs: **this host's** identity and listen address, the one
/// tracked peer map, the committee set, and the cluster-wide facts derived from them.
///
/// Both addressing modes resolve to this one struct, so everything after boot phase 1 is a
/// single code path. Seed mode fills it from [`derive_mesh`] ([`resolve_seed`]).
pub struct Resolved {
    /// This host's ed25519 private key — the ONE p2p identity it runs.
    pub my_key: ed25519::PrivateKey,
    /// Its public half.
    pub my_pk: PublicKey,
    /// Where this host's p2p listener binds.
    pub listen: SocketAddr,
    /// The single tracked peer map: committee ∪ light. A peer must be tracked on BOTH sides to
    /// authenticate, so a light host is in here too.
    pub mesh: Map<PublicKey, Address>,
    /// The committee, sorted — the FS Simplex participant set, the DKG dealer/player set, and
    /// the **share-index basis** (share index = a key's position in this set).
    pub node_set: Set<PublicKey>,
    /// The endpoint TEXT published for each committee member in the generation-0 `Finalize`.
    /// Advisory (nothing dials it) but it must agree cluster-wide, because the N identical
    /// submissions dedup to one only if these bytes agree.
    pub endpoint_of: HashMap<PublicKey, String>,
    /// Which committee member a light node fetches the epoch directory from.
    pub directory_server: PublicKey,
    /// The p2p timing/IP posture this host's peer is built with.
    pub p2p: P2pPolicy,
}

/// **The one entry point both binaries boot from.** Turn a loaded [`Config`] into this host's
/// [`Resolved`] picture, dispatching on [`Config::mode`] — the presence of `mesh { }` and nothing
/// else.
///
/// Every rejection happens here, at startup, before a socket is opened:
/// [`Config::mode`] rejects a half-configured *document* (a
/// seed-mode scalar beside a `mesh { }` block, or a missing one without it) and [`resolve_mesh`]
/// rejects a half-configured *mesh* (a key that is not in this role's peer list, a duplicate peer,
/// an unparseable address). Nothing downstream can tell the two modes apart, so the share index,
/// the tracked peer map and the published endpoint text mean exactly the same thing in both.
///
/// It also emits the one diagnostic that a peer-table disagreement otherwise never produces:
/// a fingerprint of the resolved committee table ([`Resolved::committee_fingerprint`]). Nothing
/// signs that table, so hosts that disagree still boot and then stall in a DKG that never
/// completes; comparing this one field across two nodes' logs settles whether they agree.
pub fn resolve(cfg: &Config, role: Role) -> anyhow::Result<Resolved> {
    let resolved = match cfg.mode()? {
        // `node.index` is the seed-mode identity selector: this process's position in `0..size`
        // (full) or `0..light_nodes` (light).
        IdentityMode::Seed(s) => resolve_seed(
            s.seed,
            s.size,
            s.light_nodes,
            s.base_port,
            cfg.node.index,
            role,
        )?,
        // In mesh mode `node.index` is storage identity only — the identity comes from the key
        // file, and the share index from the sorted committee.
        IdentityMode::Mesh(m) => resolve_mesh(m, role)?,
    };
    tracing::info!(
        committee_fp = %resolved.committee_fingerprint(),
        committee_n = resolved.node_set.len(),
        mesh_fp = %resolved.mesh_fingerprint(),
        mesh_n = resolved.mesh.len(),
        "resolved peer table — every host in one cluster MUST print the same committee_fp; a \
         differing one is a divergent peer list, which presents as a DKG that never completes",
    );
    Ok(resolved)
}

/// Resolve **seed mode**: derive the whole deployment from `(seed, n, light, base_port)` and
/// pick out this host by `index` and `role`. A thin wrapper over the untouched [`derive_mesh`] —
/// it adds no derivation of its own, so the seed-mode identity/port contract is exactly what
/// `derive_mesh`'s golden test pins.
pub fn resolve_seed(
    seed: u64,
    n: usize,
    light: usize,
    base_port: u16,
    index: usize,
    role: Role,
) -> anyhow::Result<Resolved> {
    let m = derive_mesh(seed, n, light, base_port)?;
    let (my_key, my_pk, listen) = match role {
        Role::Full => {
            if index >= n {
                anyhow::bail!("node.index {index} out of range for size {n}");
            }
            (
                m.node_keys[index].clone(),
                m.node_pks[index].clone(),
                m.node_addrs[index],
            )
        }
        Role::Light => {
            if index >= light {
                anyhow::bail!("node.index {index} out of range for light_nodes {light}");
            }
            (
                m.light_keys[index].clone(),
                m.light_pks[index].clone(),
                m.light_addrs[index],
            )
        }
    };
    // Committee members only — the `Finalize` directory is the committee. `addr.to_string()` is
    // the text seed mode has always published.
    let endpoint_of: HashMap<PublicKey, String> = m
        .node_pks
        .iter()
        .cloned()
        .zip(m.node_addrs.iter().map(|a| a.to_string()))
        .collect();
    let directory_server = m
        .node_pks
        .first()
        .cloned()
        .context("a committee needs at least one node")?;
    Ok(Resolved {
        my_key,
        my_pk,
        listen,
        mesh: m.mesh,
        node_set: m.node_set,
        endpoint_of,
        directory_server,
        p2p: P2pPolicy::Local,
    })
}

impl Role {
    /// The peer list a host of this role must appear in.
    const fn list_key(self) -> &'static str {
        match self {
            Self::Full => "mesh.committee_peers",
            Self::Light => "mesh.light_peers",
        }
    }

    /// The other role's peer list — named when a host is provisioned with the wrong key.
    const fn other_list_key(self) -> &'static str {
        match self {
            Self::Full => "mesh.light_peers",
            Self::Light => "mesh.committee_peers",
        }
    }

    /// The binary that runs this role.
    const fn binary(self) -> &'static str {
        match self {
            Self::Full => "node-full",
            Self::Light => "node-light",
        }
    }
}

impl MeshProfile {
    /// Parse `mesh.profile`. Two values only — anything else is a load error rather than a
    /// silent fall-back to a profile the operator did not choose.
    fn parse(text: &str) -> anyhow::Result<Self> {
        match text {
            "recommended" => Ok(Self::Recommended),
            "local" => Ok(Self::Local),
            other => anyhow::bail!(
                "mesh.profile must be \"recommended\" (production) or \"local\" (DEV/TEST ONLY — \
                 upstream's demo timings, needed when every host shares one source IP), got \
                 {other:?}"
            ),
        }
    }
}

/// One peer entry after parsing — the pieces the rest of the resolution needs, each still
/// carrying the config path it came from so every later rejection can name it.
struct ParsedPeer {
    /// `mesh.committee_peers[i]` / `mesh.light_peers[i]`.
    field: String,
    /// The declared p2p identity.
    pk: PublicKey,
    /// What we dial (kept separately from `address` for the duplicate-ingress check).
    ingress: Ingress,
    /// The tracked address: ingress plus the expected inbound source IP.
    address: Address,
    /// The `address` TEXT, verbatim — this is what gets published in the gen-0 `Finalize`.
    endpoint: String,
}

/// Parse a 64-hex ed25519 public key.
///
/// The decode is genuinely validating — it decompresses the Edwards point — so a mistyped key
/// fails here rather than becoming a peer that can never authenticate.
fn parse_public_key(text: &str, field: &str) -> anyhow::Result<PublicKey> {
    if text.len() != 64 {
        anyhow::bail!(
            "{field} must be exactly 64 hex characters (a 32-byte ed25519 public key, as printed \
             by `cli keygen`), got {} characters",
            text.len()
        );
    }
    let raw = hex::decode(text).map_err(|_| anyhow::anyhow!("{field} is not hex: {text:?}"))?;
    PublicKey::decode(raw.as_slice()).map_err(|_| {
        anyhow::anyhow!(
            "{field} = {text:?} is not a valid ed25519 public key — it is well-formed hex but \
             does not decode to a curve point, so no host could ever authenticate as it"
        )
    })
}

/// Parse a peer's dial address: `"ip:port"` (an [`Ingress::Socket`]) or `"hostname:port"` (an
/// [`Ingress::Dns`], resolved fresh on every dial attempt).
///
/// Shared with `cli keygen`, so the address an operator is told to publish is validated by the
/// same code that will later load it.
pub fn parse_ingress(text: &str, field: &str) -> anyhow::Result<Ingress> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(Ingress::Socket(addr));
    }
    let (host, port) = text.rsplit_once(':').ok_or_else(|| {
        anyhow::anyhow!("{field} = {text:?} must be \"ip:port\" or \"hostname:port\"")
    })?;
    let port: u16 = port.parse().map_err(|_| {
        anyhow::anyhow!(
            "{field} = {text:?} has no valid port — expected \"ip:port\" or \"hostname:port\""
        )
    })?;
    let host = Hostname::new(host).map_err(|e| {
        anyhow::anyhow!(
            "{field} = {text:?} is neither an ip:port socket nor a valid hostname:port ({e}). A \
             hostname label may hold only ASCII letters, digits and hyphens, may not start or end \
             with a hyphen, and there is no trailing dot — so a docker-compose service named \
             `fp_node_0` is not a legal peer address, but `fp-node-0` is."
        )
    })?;
    Ok(Ingress::Dns { host, port })
}

/// Parse one peer entry into the tracked `(public key, address)` pair.
///
/// The four address cases, and why:
/// * IP, no `egress` → [`Address::Symmetric`]: one address is both what we dial and the source
///   IP we expect inbound from.
/// * IP + `egress` → [`Address::Asymmetric`]: the peer dials out from a different IP than it is
///   dialed on (NAT, a multi-homed box, an egress proxy). `Symmetric` structurally cannot
///   express that.
/// * hostname + `egress` → [`Address::Asymmetric`] with an [`Ingress::Dns`]. A DNS peer is
///   *always* asymmetric: `Symmetric` holds a bare `SocketAddr` and maps unconditionally to
///   `Ingress::Socket`, so `Ingress::Dns` can only appear as `Asymmetric.ingress`.
/// * hostname, no `egress` → rejected, unless `bypass_ip_check` is set. A name carries no IP,
///   yet `Asymmetric.egress` is a non-optional `SocketAddr` and inbound connections are filtered
///   by source IP before the handshake.
///
/// The egress PORT is synthesised from the ingress port: `Address::egress()` (the whole socket)
/// has zero non-test callers in the p2p crate — every production path reads `egress_ip()` — so
/// the port is dead weight, and reusing the ingress port keeps logs legible.
fn parse_peer(
    peer: &PeerConfig,
    field: String,
    allow_private_ips: bool,
    bypass_ip_check: bool,
) -> anyhow::Result<ParsedPeer> {
    let pk = parse_public_key(&peer.public_key, &format!("{field}.public_key"))?;
    let ingress = parse_ingress(&peer.address, &format!("{field}.address"))?;
    let egress_ip: Option<IpAddr> = match &peer.egress {
        Some(text) => Some(text.parse().map_err(|_| {
            anyhow::anyhow!(
                "{field}.egress = {text:?} is not an IP address. `egress` is the source IP a \
                 peer's inbound connections arrive from, not a socket — the port is never \
                 examined — so write \"203.0.113.10\", not \"203.0.113.10:18100\"."
            )
        })?),
        None => None,
    };

    let address = match (&ingress, egress_ip) {
        (Ingress::Socket(addr), None) => Address::Symmetric(*addr),
        (Ingress::Socket(addr), Some(ip)) => Address::Asymmetric {
            ingress: ingress.clone(),
            egress: SocketAddr::new(ip, addr.port()),
        },
        (Ingress::Dns { port, .. }, Some(ip)) => Address::Asymmetric {
            ingress: ingress.clone(),
            egress: SocketAddr::new(ip, *port),
        },
        (Ingress::Dns { port, .. }, None) => {
            if !bypass_ip_check {
                anyhow::bail!(
                    "{field} ({}) is a DNS address and needs `egress = \"<ip>\"`: a hostname \
                     carries no IP, and inbound connections are filtered by source IP before the \
                     handshake. Set the peer's expected source IP, or set \
                     mesh.bypass_ip_check = true cluster-wide.",
                    peer.address
                );
            }
            // Never read: under `bypass_ip_check` the listener skips the allowlist and the
            // per-key egress equality short-circuits before the address is looked at.
            Address::Asymmetric {
                ingress: ingress.clone(),
                egress: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), *port),
            }
        }
    };

    // A non-global IP under `allow_private_ips = false` is not a degraded peer, it is a dead one,
    // and the only symptom would be `debug!` logs. `is_global` excludes far more than loopback:
    // RFC1918, CGNAT (Tailscale), link-local, documentation, benchmarking and reserved ranges.
    if !allow_private_ips {
        if let Ingress::Socket(addr) = &ingress {
            if !IpAddrExt::is_global(&addr.ip()) {
                anyhow::bail!(
                    "{field}.address = {:?} is not a globally routable IP, and \
                     mesh.allow_private_ips is false — this peer would never be dialed. Set \
                     mesh.allow_private_ips = true (required for ANY VPC-internal, VPN, Tailscale \
                     or loopback deployment), or publish a routable address.",
                    peer.address
                );
            }
        }
        // `egress` is the peer's EXPECTED SOURCE IP, and the listener drops a non-global source
        // IP on `allow_private_ips` ALONE — `bypass_ip_check` does not rescue it. The two flags
        // gate different gates: `allow_private_ips` gates the pre-handshake globality test on the
        // real source IP (lookup/actors/listener.rs:227), while `bypass_ip_check` only skips the
        // registered-IP allowlist and the per-key `egress_ip() == source_ip` equality (the
        // tracker). So whenever the operator has told us the source IP, check it here whether or
        // not the equality test is bypassed.
        if peer.egress.is_some() && !IpAddrExt::is_global(&address.egress_ip()) {
            anyhow::bail!(
                "{field}.egress = {} is not a globally routable IP, and mesh.allow_private_ips \
                 is false — this peer's inbound connections would be dropped before the \
                 handshake, whatever mesh.bypass_ip_check says (it skips the address allowlist, \
                 not the globality test). Set mesh.allow_private_ips = true.",
                address.egress_ip()
            );
        }
        // A hostname carries no IP until it is dialed, and resolution happens per dial inside the
        // transport — so this is the one case load-time validation genuinely cannot cover. If the
        // name resolves privately, every resolved address is filtered out on the dial side and the
        // peer is silently undialable, with only `debug!` symptoms. Say so at startup rather than
        // passing quietly.
        if matches!(ingress, Ingress::Dns { .. }) {
            tracing::warn!(
                peer = %field,
                address = %peer.address,
                "mesh.allow_private_ips is false and this peer is a DNS name: its resolved IPs \
                 cannot be checked at startup. If the name resolves to a private address (VPC, \
                 VPN, Tailscale, container network) the peer will never be dialed and the only \
                 symptom is a debug-level 'failed to resolve or no valid addresses'."
            );
        }
    }

    Ok(ParsedPeer {
        field,
        pk,
        ingress,
        address,
        endpoint: peer.address.clone(),
    })
}

/// Resolve **mesh mode**: interpret an explicit `mesh { }` section into the same [`Resolved`]
/// seed mode produces.
///
/// Pure apart from reading `mesh.private_key_file`: no socket is opened and no address is
/// resolved, so every rejection below lands in milliseconds at startup — before any p2p
/// bring-up — rather than looking like a network fault minutes later.
/// That matters because a mesh mismatch is otherwise INVISIBLE: each process builds its own peer
/// map locally, nothing is gossiped, and a link that never authenticates is logged at `debug!`.
///
/// What it rejects, all naming the offending key: a committee smaller than `3f+1`; an
/// unparseable key, address, egress or profile; a key that is well-formed hex but not a curve
/// point; a duplicate public key or duplicate dial address anywhere across both lists; a DNS peer
/// with no `egress` (unless `bypass_ip_check`); a non-global address under
/// `allow_private_ips = false`; a `directory_server` that is not a committee member; a key file
/// that is missing, group/other-readable or malformed; and — the load-bearing one — a key whose
/// public half is absent from this role's peer list, or present in the other role's.
pub fn resolve_mesh(cfg: &MeshConfig, role: Role) -> anyhow::Result<Resolved> {
    // --- shape and policy, before anything expensive ---
    if cfg.committee_peers.len() < 4 {
        anyhow::bail!(
            "mesh.committee_peers must list at least 4 hosts (3f+1), got {}",
            cfg.committee_peers.len()
        );
    }
    let profile = MeshProfile::parse(&cfg.profile)?;
    // A zero rate is not "off", it is a listener that accepts nobody — reject it by name
    // rather than let the mesh die with `debug!`-only symptoms.
    let handshake_rate = |v: u32, key: &str| -> anyhow::Result<NonZeroU32> {
        NonZeroU32::new(v).ok_or_else(|| {
            anyhow::anyhow!(
                "mesh.{key} = 0 would refuse every inbound handshake. Omit it to keep the \
                 default, or set it to at least 1."
            )
        })
    };
    let tuning = P2pTuning {
        handshakes_per_ip_per_sec: handshake_rate(
            cfg.handshakes_per_ip_per_sec,
            "handshakes_per_ip_per_sec",
        )?,
        handshakes_per_subnet_per_sec: handshake_rate(
            cfg.handshakes_per_subnet_per_sec,
            "handshakes_per_subnet_per_sec",
        )?,
        peer_connection_cooldown_secs: cfg.peer_connection_cooldown_secs,
    };
    let listen: SocketAddr = cfg.listen.parse().map_err(|_| {
        anyhow::anyhow!(
            "mesh.listen = {:?} is not a socket address. It is BIND-only (`0.0.0.0:18100` is \
             normal); what peers dial is this host's own entry in {}.",
            cfg.listen,
            role.list_key()
        )
    })?;

    // --- every peer, both lists ---
    let parse_list = |peers: &[PeerConfig], key: &str| -> anyhow::Result<Vec<ParsedPeer>> {
        peers
            .iter()
            .enumerate()
            .map(|(i, p)| {
                parse_peer(
                    p,
                    format!("{key}[{i}]"),
                    cfg.allow_private_ips,
                    cfg.bypass_ip_check,
                )
            })
            .collect()
    };
    let committee = parse_list(&cfg.committee_peers, "mesh.committee_peers")?;
    let light = parse_list(&cfg.light_peers, "mesh.light_peers")?;
    let all: Vec<&ParsedPeer> = committee.iter().chain(light.iter()).collect();

    // --- one host, one identity, one address ---
    // A duplicate key would make two hosts indistinguishable; `Map::try_from` below would catch
    // it, but only as "duplicate key" with no idea which. Upstream additionally names asserting
    // uniqueness of the ingress socket at registration as THE application-side mitigation for the
    // documented IP-poisoning class, so a duplicate ADDRESS is rejected too.
    for (i, a) in all.iter().enumerate() {
        for b in &all[..i] {
            if a.pk == b.pk {
                anyhow::bail!(
                    "{}.public_key {} is already listed at {}.public_key — every host appears \
                     exactly once across mesh.committee_peers and mesh.light_peers",
                    a.field,
                    a.pk,
                    b.field,
                );
            }
            if a.ingress == b.ingress {
                anyhow::bail!(
                    "{}.address {:?} is already listed at {}.address — two hosts cannot share one \
                     dial address (they would draw each other's dials and share one inbound \
                     handshake quota)",
                    a.field,
                    a.endpoint,
                    b.field,
                );
            }
        }
    }

    // --- the directory server (a committee member, by public key) ---
    let directory_server = match &cfg.directory_server {
        Some(text) => {
            let pk = parse_public_key(text, "mesh.directory_server")?;
            if !committee.iter().any(|p| p.pk == pk) {
                anyhow::bail!(
                    "mesh.directory_server {pk} is not in mesh.committee_peers — a light node \
                     fetches the epoch directory from a committee member"
                );
            }
            pk
        }
        // Deterministic everywhere, because the list is byte-identical everywhere.
        None => committee[0].pk.clone(),
    };

    // --- THIS host: the one secret it holds, and where it must appear ---
    let key_path = Path::new(&cfg.private_key_file);
    let my_key = keyfile::read_private_key(key_path)
        .with_context(|| format!("mesh.private_key_file = {:?}", cfg.private_key_file))?;
    let my_pk = my_key.public_key();
    let (mine, theirs) = match role {
        Role::Full => (&committee, &light),
        Role::Light => (&light, &committee),
    };
    if !mine.iter().any(|p| p.pk == my_pk) {
        // Safe to print the public half: `PrivateKey`'s Debug/Display are `[REDACTED]`, and this
        // is exactly the value the operator needs in order to fix the config.
        if theirs.iter().any(|p| p.pk == my_pk) {
            anyhow::bail!(
                "the key in {} has public key {my_pk}, which is listed in {}, not {} — {} needs a \
                 {} key. Run the other binary with this config, or provision the right key.",
                cfg.private_key_file,
                role.other_list_key(),
                role.list_key(),
                role.binary(),
                role.list_key(),
            );
        }
        anyhow::bail!(
            "the key in {} has public key {my_pk}, which is not in {}. Every host's own entry \
             must be listed there, with its externally reachable address (not mesh.listen) — \
             peers dial that entry, and the gen-0 epoch directory publishes it.",
            cfg.private_key_file,
            role.list_key(),
        );
    }

    // A loopback bind with routable peers is legal (a reverse proxy or an SSH tunnel could sit in
    // front) but it is far more often a copy-paste of the devnet template, so say so once.
    if listen.ip().is_loopback() && all.iter().any(|p| !is_loopback_ingress(&p.ingress)) {
        tracing::warn!(
            listen = %listen,
            "mesh.listen is a loopback address while peers are declared at non-loopback \
             addresses — no other host can reach this one",
        );
    }

    // --- the two collections every consumer downstream reads ---
    // Committee ∪ light: one tracked map, because a peer that is not tracked can neither dial
    // nor be dialed. This host's own entry is in it and is inert — upstream pre-inserts a
    // `Record::myself()` that is never dialed, accepted or blocked.
    let mesh: Vec<(PublicKey, Address)> = all
        .iter()
        .map(|p| (p.pk.clone(), p.address.clone()))
        .collect();
    let mesh = Map::try_from(mesh).map_err(|e| anyhow::anyhow!("building peer mesh: {e:?}"))?;
    // Committee ONLY, sorted — the share index is a key's position here, so `Set` (not the
    // declared order) defines it. An explicit peer list therefore cannot renumber anything.
    let node_set = Set::try_from(committee.iter().map(|p| p.pk.clone()).collect::<Vec<_>>())
        .map_err(|e| anyhow::anyhow!("building the committee set: {e:?}"))?;
    // The published endpoint TEXT, verbatim, so a hostname round-trips as a hostname.
    let endpoint_of: HashMap<PublicKey, String> = committee
        .iter()
        .map(|p| (p.pk.clone(), p.endpoint.clone()))
        .collect();

    Ok(Resolved {
        my_key,
        my_pk,
        listen,
        mesh,
        node_set,
        endpoint_of,
        directory_server,
        p2p: P2pPolicy::Mesh {
            profile,
            allow_private_ips: cfg.allow_private_ips,
            bypass_ip_check: cfg.bypass_ip_check,
            tuning,
        },
    })
}

impl Resolved {
    /// A stable fingerprint of the **committee** peer table — the one table a stalled DKG is
    /// usually blamed on. Two hosts print the same value iff they resolved the same committee.
    ///
    /// Nothing signs the peer table (each host builds it locally from its own config file and
    /// none of it is gossiped), so hosts that disagree cannot be *stopped*: an unauthenticated
    /// link is a `debug!` line, and the visible symptom is a DKG that never completes. This
    /// makes the disagreement diagnosable in one line — compare the fingerprints of two nodes'
    /// startup logs and the question "do these hosts agree?" is answered immediately.
    pub fn committee_fingerprint(&self) -> String {
        peer_table_fingerprint(
            self.node_set
                .iter()
                .filter_map(|pk| self.mesh.get_value(pk).map(|a| (pk, a))),
        )
    }

    /// The same fingerprint over the WHOLE tracked mesh (committee ∪ light). A light host that
    /// is mis-declared authenticates with nobody in exactly the same silent way; it just does
    /// not stall the DKG, so it is reported separately rather than folded into the committee
    /// value.
    pub fn mesh_fingerprint(&self) -> String {
        peer_table_fingerprint(self.mesh.iter_pairs())
    }
}

/// Hash a resolved peer table into a short, comparable hex string.
///
/// Over the CANONICAL RESOLVED form, never the config text, so the value answers "will these
/// hosts behave as one mesh?" rather than "are these files byte-identical?":
/// * sorted by public key — the declared order is not part of the table;
/// * one row per host: the key, the dial target, and the expected source IP. Those are the only
///   two address fields the transport reads (`Address::egress()`'s port is synthesised from the
///   ingress port and no production path looks at it), so a `Symmetric` peer and an `Asymmetric`
///   one that dials the same target and expects the same source IP — which behave identically —
///   fingerprint identically;
/// * hostnames lowercased, since DNS resolution is case-insensitive.
///
/// Both halves of that contract — same table ⇒ same value, different behaviour ⇒ different value
/// — are pinned by `the_fingerprint_is_stable_and_sensitive`.
fn peer_table_fingerprint<'a>(
    peers: impl IntoIterator<Item = (&'a PublicKey, &'a Address)>,
) -> String {
    let mut rows: Vec<String> = peers
        .into_iter()
        .map(|(pk, address)| {
            let ingress = match address.ingress() {
                Ingress::Socket(addr) => format!("socket:{addr}"),
                Ingress::Dns { host, port } => {
                    format!("dns:{}:{port}", host.as_str().to_ascii_lowercase())
                }
            };
            format!("{pk}|{ingress}|{}", address.egress_ip())
        })
        .collect();
    rows.sort();
    // 2026.9 dropped `Sha256::new()`; the multi-part one-shot hashes the same bytes.
    let parts: Vec<&[u8]> = rows
        .iter()
        .flat_map(|r| [r.as_bytes(), b"\n".as_slice()])
        .collect();
    let digest = Sha256::hash(&parts);
    // 8 bytes is far more than enough to eyeball two logs apart, and short enough to read.
    hex::encode(&digest.as_ref()[..8])
}

/// Whether a dial address is loopback. A hostname is never treated as loopback: it is resolved
/// per dial and could point anywhere.
fn is_loopback_ingress(ingress: &Ingress) -> bool {
    match ingress {
        Ingress::Socket(addr) => addr.ip().is_loopback(),
        Ingress::Dns { .. } => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The default cap, as a config-validated `NonZeroUsize` — what `Config::load` hands the
    /// engine for a deployment that does not set `node.max_peers_per_set`.
    fn test_max_peers() -> std::num::NonZeroUsize {
        std::num::NonZeroUsize::new(DEFAULT_MAX_PEERS_PER_SET).expect("nonzero default")
    }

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
        assert_eq!(
            m.mesh.len(),
            N + LIGHT,
            "the mesh must hold exactly one entry per host"
        );

        // Ports: node i → base+i, light slot i → base+n+i. Contiguous, no 2n gap.
        for i in 0..N {
            assert_eq!(m.node_addrs[i].port(), BASE + i as u16);
        }
        for i in 0..LIGHT {
            assert_eq!(m.light_addrs[i].port(), BASE + (N + i) as u16);
        }

        // Every host is in the mesh at exactly its derived address.
        for i in 0..N {
            assert_eq!(
                m.mesh.get_value(&m.node_pks[i]),
                Some(&Address::Symmetric(m.node_addrs[i]))
            );
        }
        for i in 0..LIGHT {
            assert_eq!(
                m.mesh.get_value(&m.light_pks[i]),
                Some(&Address::Symmetric(m.light_addrs[i]))
            );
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

    /// `resolve_seed` must be a pure re-projection of `derive_mesh` — it is the seam every
    /// later addressing mode plugs into, so if it ever drifts from the derivation the golden
    /// test above pins, seed mode has silently changed. Checks BOTH roles' identity selection,
    /// the shared cluster-wide fields, and that the published endpoint text is still
    /// `addr.to_string()` (the bytes the N gen-0 `Finalize` submissions dedup on).
    #[test]
    fn resolve_seed_reprojects_derive_mesh_exactly() {
        const SEED: u64 = 42;
        const N: usize = 4;
        const LIGHT: usize = 2;
        const BASE: u16 = 30000;
        let m = derive_mesh(SEED, N, LIGHT, BASE).expect("derive");

        for i in 0..N {
            let r = resolve_seed(SEED, N, LIGHT, BASE, i, Role::Full).expect("resolve full");
            assert_eq!(
                r.my_pk, m.node_pks[i],
                "node {i} resolved the wrong identity"
            );
            assert_eq!(
                r.my_key.public_key(),
                m.node_pks[i],
                "node {i}'s key is not its identity"
            );
            assert_eq!(
                r.listen, m.node_addrs[i],
                "node {i} resolved the wrong listen address"
            );
            // Cluster-wide fields are identical for every host.
            assert_eq!(r.mesh, m.mesh);
            assert_eq!(r.node_set, m.node_set);
            assert_eq!(
                r.directory_server, m.node_pks[0],
                "seed mode's directory server is node 0"
            );
            assert_eq!(
                r.p2p,
                P2pPolicy::Local,
                "seed mode keeps upstream's local profile"
            );
            // The published endpoint text is exactly what the engine builds the gen-0
            // `Finalize.members` from (the (pubkey, address) pair, enumerated sorted).
            assert_eq!(
                r.endpoint_of.len(),
                N,
                "only committee members are published"
            );
            for j in 0..N {
                assert_eq!(
                    r.endpoint_of.get(&m.node_pks[j]).map(String::as_str),
                    Some(m.node_addrs[j].to_string().as_str()),
                );
            }
        }
        for i in 0..LIGHT {
            let r = resolve_seed(SEED, N, LIGHT, BASE, i, Role::Light).expect("resolve light");
            assert_eq!(
                r.my_pk, m.light_pks[i],
                "light slot {i} resolved the wrong identity"
            );
            assert_eq!(
                r.listen, m.light_addrs[i],
                "light slot {i} resolved the wrong address"
            );
            assert_eq!(r.mesh, m.mesh, "a light host tracks the same one mesh");
            assert_eq!(r.directory_server, m.node_pks[0]);
        }
    }

    /// An out-of-range index is an error naming the offending config key, never a panic on a
    /// slice index.
    #[test]
    fn resolve_seed_rejects_an_out_of_range_index() {
        let Err(full) = resolve_seed(42, 4, 2, 30000, 4, Role::Full) else {
            panic!("index 4 is out of range for a committee of 4");
        };
        assert!(
            full.to_string().contains("node.index"),
            "error should name the key, got: {full}"
        );
        let Err(light) = resolve_seed(42, 4, 2, 30000, 2, Role::Light) else {
            panic!("light slot 2 is out of range for light_nodes = 2");
        };
        assert!(
            light.to_string().contains("light_nodes"),
            "error should name the bound, got: {light}"
        );
    }

    const NODE0_PK_SEED42: &str =
        "9bdb607f02802cdd126290cfa1e025e4c13bbdbb347a70edeace584159303454";
    const LIGHT0_PK_SEED42: &str =
        "15af09cb0da1f3d47f9993db45102e1f8ea2d93d90c4ca33efe255ed28f9abc2";

    // ================================ mesh mode =================================

    /// A per-test directory under the system temp dir (no dev-dependency on `tempfile`).
    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("fp-mesh-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// Write `key` into `dir/node.key` (0o600) and return the path, as an operator's
    /// `mesh.private_key_file` would be.
    fn key_file(dir: &Path, key: &ed25519::PrivateKey) -> String {
        let path = dir.join("node.key");
        keyfile::write_private_key(&path, key).expect("write key");
        path.display().to_string()
    }

    fn peer(pk: &PublicKey, address: &str) -> PeerConfig {
        PeerConfig {
            public_key: hex::encode(pk.as_ref()),
            address: address.into(),
            egress: None,
        }
    }

    fn peer_with_egress(pk: &PublicKey, address: &str, egress: &str) -> PeerConfig {
        PeerConfig {
            public_key: hex::encode(pk.as_ref()),
            address: address.into(),
            egress: Some(egress.into()),
        }
    }

    /// A mesh config over the seed-42 identities, addressed on loopback exactly as `derive_mesh`
    /// addresses them. `allow_private_ips` is on because loopback is not globally routable, and
    /// the profile is `local` because four hosts sharing 127.0.0.1 would otherwise serialise
    /// behind `recommended`'s one-inbound-handshake-per-IP-per-5s quota.
    fn loopback_mesh(m: &Mesh, key_file: String) -> MeshConfig {
        MeshConfig {
            listen: m.node_addrs[1].to_string(),
            private_key_file: key_file,
            committee_peers: (0..m.node_pks.len())
                .map(|i| peer(&m.node_pks[i], &m.node_addrs[i].to_string()))
                .collect(),
            light_peers: (0..m.light_pks.len())
                .map(|i| peer(&m.light_pks[i], &m.light_addrs[i].to_string()))
                .collect(),
            directory_server: None,
            profile: "local".into(),
            allow_private_ips: true,
            bypass_ip_check: false,
            handshakes_per_ip_per_sec: P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC,
            handshakes_per_subnet_per_sec: P2pTuning::DEFAULT_HANDSHAKES_PER_SUBNET_PER_SEC,
            peer_connection_cooldown_secs: P2pTuning::DEFAULT_PEER_CONNECTION_COOLDOWN_SECS,
        }
    }

    /// **The equivalence proof.** An explicit peer list that declares exactly what seed mode
    /// derives must resolve to exactly what seed mode resolves: same tracked mesh, same committee
    /// set in the same sorted order (so no share index is renumbered), same published endpoint
    /// text (the bytes the N gen-0 `Finalize` submissions dedup on), same directory server. Only
    /// the p2p policy differs, because that is the one thing mesh mode exists to let an operator
    /// choose.
    #[test]
    fn an_explicit_mesh_resolves_to_the_same_shape_as_seed_mode() {
        const SEED: u64 = 42;
        const N: usize = 4;
        const LIGHT: usize = 2;
        const BASE: u16 = 30000;
        let m = derive_mesh(SEED, N, LIGHT, BASE).expect("derive");
        let dir = scratch("equivalence");
        let cfg = loopback_mesh(&m, key_file(&dir, &m.node_keys[1]));

        let seed = resolve_seed(SEED, N, LIGHT, BASE, 1, Role::Full).expect("seed");
        let mesh = resolve_mesh(&cfg, Role::Full).expect("mesh");

        assert_eq!(
            mesh.my_pk, seed.my_pk,
            "the key file selects the same host as index 1"
        );
        assert_eq!(mesh.my_key.public_key(), seed.my_pk);
        assert_eq!(mesh.listen, seed.listen);
        assert_eq!(
            mesh.mesh, seed.mesh,
            "same tracked peer map, entry for entry"
        );
        assert_eq!(
            mesh.mesh.len(),
            N + LIGHT,
            "one entry per host, committee ∪ light"
        );
        assert_eq!(
            mesh.node_set, seed.node_set,
            "same committee, same SORTED share-index order"
        );
        assert_eq!(
            mesh.endpoint_of, seed.endpoint_of,
            "same published endpoint bytes"
        );
        assert_eq!(mesh.directory_server, seed.directory_server);
        assert_eq!(
            mesh.p2p,
            P2pPolicy::Mesh {
                profile: MeshProfile::Local,
                allow_private_ips: true,
                bypass_ip_check: false,
                tuning: P2pTuning::default(),
            },
        );

        // The light host resolves the same cluster-wide picture from the same block.
        let light_dir = scratch("equivalence-light");
        let mut light_cfg = cfg.clone();
        light_cfg.private_key_file = key_file(&light_dir, &m.light_keys[0]);
        light_cfg.listen = m.light_addrs[0].to_string();
        let light = resolve_mesh(&light_cfg, Role::Light).expect("mesh light");
        let light_seed = resolve_seed(SEED, N, LIGHT, BASE, 0, Role::Light).expect("seed light");
        assert_eq!(light.my_pk, light_seed.my_pk);
        assert_eq!(light.listen, light_seed.listen);
        assert_eq!(
            light.mesh, light_seed.mesh,
            "a light host tracks the same one mesh"
        );
        assert_eq!(light.directory_server, light_seed.directory_server);

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&light_dir);
    }

    /// The whole chain an operator actually exercises: HOCON text → [`crate::config::Config`] →
    /// [`Config::mode`](crate::config::Config::mode) → `resolve_mesh`. The struct-level tests
    /// above would all still pass if a field were named differently in HOCON than in the struct,
    /// or if the mode dispatch never reached the mesh arm.
    #[test]
    fn a_hocon_document_resolves_end_to_end() {
        use crate::config::{Config, IdentityMode};

        let m = derive_mesh(42, 4, 1, 30000).expect("derive");
        let dir = scratch("hocon");
        let key_file = key_file(&dir, &m.node_keys[2]);
        let peers = |pks: &[PublicKey], addrs: &[SocketAddr]| -> String {
            pks.iter()
                .zip(addrs)
                .map(|(pk, a)| format!("{{ public_key = \"{pk}\", address = \"{a}\" }},"))
                .collect::<Vec<_>>()
                .join("\n    ")
        };
        let src = format!(
            "node {{ index = 2 }}\n\
             mesh {{\n  \
               listen = \"{}\"\n  \
               private_key_file = \"{key_file}\"\n  \
               committee_peers = [\n    {}\n  ]\n  \
               light_peers = [\n    {}\n  ]\n  \
               profile = \"local\"\n  \
               allow_private_ips = true\n  \
               handshakes_per_ip_per_sec = 16\n  \
               handshakes_per_subnet_per_sec = 128\n  \
               peer_connection_cooldown_secs = 5\n\
             }}\n\
             grpc {{ listen = \"127.0.0.1:53000\" }}\n",
            m.node_addrs[2],
            peers(&m.node_pks, &m.node_addrs),
            peers(&m.light_pks, &m.light_addrs),
        );

        let cfg: Config = fp_config::load_str(&src).expect("the document parses");
        let IdentityMode::Mesh(mesh_cfg) = cfg.mode().expect("mode") else {
            panic!("a `mesh {{ }}` section selects mesh mode");
        };
        let r = resolve_mesh(mesh_cfg, Role::Full).expect("resolve");
        assert_eq!(
            r.my_pk, m.node_pks[2],
            "the key file, not node.index, chose the identity"
        );
        assert_eq!(r.listen, m.node_addrs[2]);
        assert_eq!(
            r.mesh, m.mesh,
            "the tracked map matches the derivation it transcribes"
        );
        assert_eq!(r.node_set, m.node_set);
        assert_eq!(r.directory_server, m.node_pks[0]);
        // The tuning keys spelled in HOCON above landed as the resolved overrides.
        assert_eq!(
            r.p2p,
            P2pPolicy::Mesh {
                profile: MeshProfile::Local,
                allow_private_ips: true,
                bypass_ip_check: false,
                tuning: P2pTuning {
                    handshakes_per_ip_per_sec: NonZeroU32::new(16).unwrap(),
                    handshakes_per_subnet_per_sec: NonZeroU32::new(128).unwrap(),
                    peer_connection_cooldown_secs: 5,
                },
            },
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// [`resolve`] is what both binaries call, so the dispatch itself needs pinning: a document
    /// with no `mesh { }` must reach `resolve_seed` with `node.index` as the identity selector,
    /// one with `mesh { }` must reach `resolve_mesh` with the KEY FILE as the identity selector,
    /// and a half-configured document must be rejected on this path too (a binary that only ever
    /// called `resolve_seed`/`resolve_mesh` directly could skip `Config::mode`'s exclusion).
    #[test]
    fn resolve_dispatches_on_the_presence_of_a_mesh_section() {
        use crate::config::Config;

        // --- seed mode: no `mesh { }`, identity selected by `node.index`. ---
        let seed_src = "node { seed = 42, size = 4, index = 1, base_port = 30000, \
                        light_nodes = 2 }\n\
                        grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(seed_src).expect("seed document parses");
        let got = resolve(&cfg, Role::Full).expect("seed dispatch");
        let want = resolve_seed(42, 4, 2, 30000, 1, Role::Full).expect("resolve_seed");
        assert_eq!(
            got.my_pk, want.my_pk,
            "seed mode still selects the identity by node.index"
        );
        assert_eq!(got.listen, want.listen);
        assert_eq!(got.mesh, want.mesh);
        assert_eq!(got.node_set, want.node_set);
        assert_eq!(got.endpoint_of, want.endpoint_of);
        assert_eq!(
            got.p2p,
            P2pPolicy::Local,
            "seed mode keeps upstream's local profile"
        );
        // The light role goes through the same dispatch and picks the light SLOT `node.index`.
        let light = resolve(&cfg, Role::Light).expect("seed dispatch, light");
        let want_light = resolve_seed(42, 4, 2, 30000, 1, Role::Light).expect("resolve_seed light");
        assert_eq!(light.my_pk, want_light.my_pk);
        assert_eq!(light.listen, want_light.listen);

        // --- mesh mode: `mesh { }` present, identity selected by the KEY FILE, not node.index. ---
        let m = derive_mesh(42, 4, 0, 30000).expect("derive");
        let dir = scratch("dispatch");
        let key_file = key_file(&dir, &m.node_keys[2]);
        let peer_lines = (0..4)
            .map(|i| {
                format!(
                    "{{ public_key = \"{}\", address = \"{}\" }},",
                    m.node_pks[i], m.node_addrs[i]
                )
            })
            .collect::<Vec<_>>()
            .join("\n    ");
        // `node.index = 0` while the key file is node 2's: in mesh mode the index is storage
        // identity and must NOT select the identity.
        let mesh_src = format!(
            "node {{ index = 0 }}\n\
             mesh {{\n  listen = \"{}\"\n  private_key_file = \"{key_file}\"\n  \
             committee_peers = [\n    {peer_lines}\n  ]\n  \
             profile = \"local\"\n  allow_private_ips = true\n}}\n\
             grpc {{ listen = \"127.0.0.1:53000\" }}\n",
            m.node_addrs[2],
        );
        let cfg: Config = fp_config::load_str(&mesh_src).expect("mesh document parses");
        let got = resolve(&cfg, Role::Full).expect("mesh dispatch");
        assert_eq!(
            got.my_pk, m.node_pks[2],
            "the key file, not node.index, chose the identity"
        );
        assert_eq!(got.listen, m.node_addrs[2]);
        assert_eq!(
            got.node_set, m.node_set,
            "the committee is the declared list, sorted"
        );
        assert_eq!(
            got.p2p,
            P2pPolicy::Mesh {
                profile: MeshProfile::Local,
                allow_private_ips: true,
                bypass_ip_check: false,
                tuning: P2pTuning::default(),
            },
        );

        // --- a half-configured document is rejected by the dispatch, not silently resolved. ---
        let half: Config =
            fp_config::load_str(&mesh_src.replace("index = 0", "index = 0, seed = 42"))
                .expect("it still parses — serde cannot express the exclusion");
        let Err(e) = resolve(&half, Role::Full) else {
            panic!("a seed scalar beside `mesh {{ }}` must be rejected on the resolve path too")
        };
        assert!(
            e.to_string().contains("node.seed"),
            "error should name the key, got: {e}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The declared ORDER of `committee_peers` must not matter: the share index is the sorted
    /// position of a key, so reversing the list renumbers nothing.
    #[test]
    fn the_declared_peer_order_does_not_renumber_the_committee() {
        let m = derive_mesh(42, 4, 0, 30000).expect("derive");
        let dir = scratch("order");
        let cfg = loopback_mesh(&m, key_file(&dir, &m.node_keys[1]));
        let mut reversed = cfg.clone();
        reversed.committee_peers.reverse();

        let a = resolve_mesh(&cfg, Role::Full).expect("declared order");
        let b = resolve_mesh(&reversed, Role::Full).expect("reversed order");
        assert_eq!(
            a.node_set, b.node_set,
            "share-index order is sorted, not declared"
        );
        assert_eq!(a.mesh, b.mesh);
        assert_eq!(a.endpoint_of, b.endpoint_of);
        // The directory server DOES follow the list, which is why the list must be byte-identical
        // cluster-wide (or `mesh.directory_server` set explicitly).
        assert_ne!(a.directory_server, b.directory_server);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **The peer-table fingerprint contract.** Nothing signs the peer table, so hosts that
    /// disagree boot happily and then stall in a DKG that never completes; the fingerprint is
    /// the one line that makes that diagnosable. It is only worth logging if BOTH halves hold:
    /// every host that resolved the same table prints the same value (whatever its own config
    /// text, declared order or identity), and any change to what the transport will actually do
    /// changes it.
    #[test]
    fn the_fingerprint_is_stable_and_sensitive() {
        let m = derive_mesh(42, 4, 2, 30000).expect("derive");
        let dir_a = scratch("fp-a");
        let dir_b = scratch("fp-b");

        // Two DIFFERENT hosts of one cluster: different key file, different bind, and one of
        // them declares the very same peers in the opposite order.
        let a_cfg = loopback_mesh(&m, key_file(&dir_a, &m.node_keys[1]));
        let mut b_cfg = loopback_mesh(&m, key_file(&dir_b, &m.node_keys[3]));
        b_cfg.committee_peers.reverse();
        b_cfg.light_peers.reverse();
        b_cfg.listen = m.node_addrs[3].to_string();
        let a = resolve_mesh(&a_cfg, Role::Full).expect("host a");
        let b = resolve_mesh(&b_cfg, Role::Full).expect("host b");
        assert_eq!(
            a.committee_fingerprint(),
            b.committee_fingerprint(),
            "one committee declared in two orders on two hosts is ONE table"
        );
        assert_eq!(a.mesh_fingerprint(), b.mesh_fingerprint());

        // A seed-mode process derives that same committee, so it prints the same value: the
        // fingerprint describes the resolved table, not the file it came from.
        let seeded = resolve_seed(42, 4, 2, 30000, 0, Role::Full).expect("seed");
        assert_eq!(seeded.committee_fingerprint(), a.committee_fingerprint());

        // Normalisation, both cases that are the same table written two ways: an explicit
        // `egress` equal to the peer's own IP is what `Symmetric` already means, and DNS
        // resolution is case-insensitive.
        let mut written_differently = a_cfg.clone();
        written_differently.committee_peers[0].egress = Some("127.0.0.1".into());
        let r = resolve_mesh(&written_differently, Role::Full).expect("resolve");
        assert_eq!(
            r.committee_fingerprint(),
            a.committee_fingerprint(),
            "a redundant egress does not change what the transport does"
        );
        let mut lower = a_cfg.clone();
        lower.committee_peers[2] = peer_with_egress(&m.node_pks[2], "fp-node-2:30002", "127.0.0.1");
        let mut upper = lower.clone();
        upper.committee_peers[2] = peer_with_egress(&m.node_pks[2], "FP-NODE-2:30002", "127.0.0.1");
        assert_eq!(
            resolve_mesh(&lower, Role::Full)
                .expect("lower")
                .committee_fingerprint(),
            resolve_mesh(&upper, Role::Full)
                .expect("upper")
                .committee_fingerprint(),
            "hostname case is not a difference DNS can see"
        );
        // …and that DNS table is genuinely a different one from the all-IP table.
        assert_ne!(
            resolve_mesh(&lower, Role::Full)
                .expect("lower")
                .committee_fingerprint(),
            a.committee_fingerprint(),
        );

        // Sensitivity — each of these is a peer list that silently splits a cluster.
        let mut moved = a_cfg.clone(); // a peer dialed at the wrong address
        moved.committee_peers[2].address = m.node_addrs[2].to_string().replace(":30002", ":30099");
        assert_ne!(
            resolve_mesh(&moved, Role::Full)
                .expect("resolve")
                .committee_fingerprint(),
            a.committee_fingerprint(),
        );
        let mut wrong_key = a_cfg.clone(); // a peer with a stale/other identity
        wrong_key.committee_peers[2].public_key =
            hex::encode(derive_mesh(7, 4, 0, 30000).unwrap().node_pks[0].as_ref());
        assert_ne!(
            resolve_mesh(&wrong_key, Role::Full)
                .expect("resolve")
                .committee_fingerprint(),
            a.committee_fingerprint(),
        );
        let mut wrong_egress = a_cfg.clone(); // inbound filtered on the wrong source IP
        wrong_egress.committee_peers[2].egress = Some("127.0.0.2".into());
        assert_ne!(
            resolve_mesh(&wrong_egress, Role::Full)
                .expect("resolve")
                .committee_fingerprint(),
            a.committee_fingerprint(),
        );
        let mut short = a_cfg.clone(); // a host missing from one node's list entirely
        short.committee_peers.remove(2);
        // (still 4 hosts, so the `3f+1` floor does not reject it first)
        short
            .committee_peers
            .push(peer(&m.light_pks[0], &m.light_addrs[0].to_string()));
        short.light_peers.remove(0);
        assert_ne!(
            resolve_mesh(&short, Role::Full)
                .expect("resolve")
                .committee_fingerprint(),
            a.committee_fingerprint(),
        );

        // The light half is tracked separately: it cannot stall a DKG, so it moves `mesh_fp`
        // without moving `committee_fp`.
        let mut no_light = a_cfg.clone();
        no_light.light_peers.clear();
        let r = resolve_mesh(&no_light, Role::Full).expect("resolve");
        assert_eq!(r.committee_fingerprint(), a.committee_fingerprint());
        assert_ne!(r.mesh_fingerprint(), a.mesh_fingerprint());

        let _ = std::fs::remove_dir_all(&dir_a);
        let _ = std::fs::remove_dir_all(&dir_b);
    }

    /// All four `Address` cases, and why each is the only representable one.
    #[test]
    fn the_four_address_cases_map_as_documented() {
        let m = derive_mesh(7, 4, 0, 30000).expect("derive");
        let pks = &m.node_pks;
        let dir = scratch("addresses");
        let cfg = MeshConfig {
            listen: "0.0.0.0:18100".into(),
            private_key_file: key_file(&dir, &m.node_keys[0]),
            committee_peers: vec![
                // IP, no egress → Symmetric: one address is both dial target and expected source.
                peer(&pks[0], "8.8.8.10:18100"),
                // IP + egress → Asymmetric: the peer dials out from a different IP (NAT).
                peer_with_egress(&pks[1], "8.8.8.11:18100", "8.8.4.11"),
                // hostname + egress → Asymmetric with a DNS ingress.
                peer_with_egress(&pks[2], "fp2.example.net:18100", "8.8.8.12"),
                peer(&pks[3], "8.8.8.13:18100"),
            ],
            light_peers: vec![],
            directory_server: None,
            profile: "recommended".into(),
            allow_private_ips: false,
            bypass_ip_check: false,
            handshakes_per_ip_per_sec: P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC,
            handshakes_per_subnet_per_sec: P2pTuning::DEFAULT_HANDSHAKES_PER_SUBNET_PER_SEC,
            peer_connection_cooldown_secs: P2pTuning::DEFAULT_PEER_CONNECTION_COOLDOWN_SECS,
        };
        let r = resolve_mesh(&cfg, Role::Full).expect("resolve");

        assert_eq!(
            r.mesh.get_value(&pks[0]),
            Some(&Address::Symmetric("8.8.8.10:18100".parse().unwrap())),
        );
        assert_eq!(
            r.mesh.get_value(&pks[1]),
            Some(&Address::Asymmetric {
                ingress: Ingress::Socket("8.8.8.11:18100".parse().unwrap()),
                // The egress PORT is synthesised from the ingress port: nothing in the p2p crate
                // reads it, only `egress_ip()`.
                egress: "8.8.4.11:18100".parse().unwrap(),
            }),
        );
        assert_eq!(
            r.mesh.get_value(&pks[2]),
            Some(&Address::Asymmetric {
                ingress: Ingress::Dns {
                    host: Hostname::new("fp2.example.net").unwrap(),
                    port: 18100
                },
                egress: "8.8.8.12:18100".parse().unwrap(),
            }),
        );
        // The endpoint text is verbatim, so a hostname round-trips as a hostname.
        assert_eq!(
            r.endpoint_of.get(&pks[2]).map(String::as_str),
            Some("fp2.example.net:18100")
        );
        assert_eq!(
            r.p2p,
            P2pPolicy::Mesh {
                profile: MeshProfile::Recommended,
                allow_private_ips: false,
                bypass_ip_check: false,
                tuning: P2pTuning::default(),
            }
        );

        // Fourth case: a hostname with no egress is rejected — unless `bypass_ip_check`, and then
        // the never-read egress is synthesised.
        let mut no_egress = cfg.clone();
        no_egress.committee_peers[2].egress = None;
        let Err(e) = resolve_mesh(&no_egress, Role::Full) else {
            panic!("a DNS peer with no egress must be rejected")
        };
        let msg = e.to_string();
        assert!(msg.contains("mesh.committee_peers[2]"), "got: {msg}");
        assert!(msg.contains("egress"), "got: {msg}");

        let mut bypass = no_egress.clone();
        bypass.bypass_ip_check = true;
        let r = resolve_mesh(&bypass, Role::Full).expect("bypass allows a DNS peer with no egress");
        assert_eq!(
            r.mesh.get_value(&pks[2]),
            Some(&Address::Asymmetric {
                ingress: Ingress::Dns {
                    host: Hostname::new("fp2.example.net").unwrap(),
                    port: 18100
                },
                egress: "0.0.0.0:18100".parse().unwrap(),
            }),
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The [`P2pTuning`] contract, at the seam where it becomes transport behaviour: the three
    /// governed values land in the built `lookup::Config` — the defaults on BOTH profiles
    /// (superseding upstream's shared-source-hostile quotas), an explicit value verbatim —
    /// while every non-governed profile value stays the profile's own.
    #[test]
    fn p2p_tuning_governs_exactly_its_three_values() {
        let m = derive_mesh(7, 1, 0, 30000).expect("derive");
        let key = || m.node_keys[0].clone();
        let listen: SocketAddr = "0.0.0.0:18100".parse().unwrap();
        let build = |profile: MeshProfile, tuning: P2pTuning| {
            P2pPolicy::Mesh {
                profile,
                allow_private_ips: true,
                bypass_ip_check: true,
                tuning,
            }
            .lookup_config(key(), b"ns", listen, 1 << 20, test_max_peers())
        };

        // The defaults land regardless of profile: 128/s per IP, 256/s per subnet, 30 s cooldown.
        for profile in [MeshProfile::Recommended, MeshProfile::Local] {
            let cfg = build(profile, P2pTuning::default());
            assert_eq!(
                cfg.allowed_handshake_rate_per_ip,
                Quota::per_second(NonZeroU32::new(128).unwrap()),
            );
            assert_eq!(
                cfg.allowed_handshake_rate_per_subnet,
                Quota::per_second(NonZeroU32::new(256).unwrap()),
            );
            assert_eq!(cfg.peer_connection_cooldown, Duration::from_secs(30));
        }

        // An explicit tuning lands verbatim…
        let tuned = build(
            MeshProfile::Recommended,
            P2pTuning {
                handshakes_per_ip_per_sec: NonZeroU32::new(1).unwrap(),
                handshakes_per_subnet_per_sec: NonZeroU32::new(64).unwrap(),
                peer_connection_cooldown_secs: 60,
            },
        );
        assert_eq!(
            tuned.allowed_handshake_rate_per_ip,
            Quota::per_second(NonZeroU32::new(1).unwrap())
        );
        assert_eq!(
            tuned.allowed_handshake_rate_per_subnet,
            Quota::per_second(NonZeroU32::new(64).unwrap()),
        );
        assert_eq!(tuned.peer_connection_cooldown, Duration::from_secs(60));

        // …and the values the tuning does NOT govern stay the profile's own.
        let reference =
            lookup::Config::recommended(key(), b"ns", listen, test_max_peers(), 1 << 20);
        assert_eq!(tuned.dial_frequency, reference.dial_frequency);
        assert_eq!(tuned.block_duration, reference.block_duration);
        assert_eq!(tuned.handshake_timeout, reference.handshake_timeout);
        assert_eq!(
            tuned.max_concurrent_handshakes,
            reference.max_concurrent_handshakes
        );
    }

    /// A zero handshake rate is a listener that accepts nobody: rejected at resolve, naming
    /// the key, instead of surfacing as a silently-dead mesh.
    #[test]
    fn a_zero_handshake_rate_is_rejected_by_name() {
        let m = derive_mesh(42, 4, 0, 30000).expect("derive");
        let dir = scratch("zero-rate");
        let cfg = loopback_mesh(&m, key_file(&dir, &m.node_keys[1]));
        for key in ["handshakes_per_ip_per_sec", "handshakes_per_subnet_per_sec"] {
            let mut zeroed = cfg.clone();
            match key {
                "handshakes_per_ip_per_sec" => zeroed.handshakes_per_ip_per_sec = 0,
                _ => zeroed.handshakes_per_subnet_per_sec = 0,
            }
            let Err(e) = resolve_mesh(&zeroed, Role::Full) else {
                panic!("mesh.{key} = 0 must be rejected")
            };
            let msg = e.to_string();
            assert!(msg.contains(key), "the error must name the key, got: {msg}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Find a 32-byte string that is well-formed hex but is NOT a valid ed25519 point encoding.
    /// About half of all 32-byte strings decompress, so this terminates immediately; the panic
    /// documents that we really did find a non-point rather than silently testing nothing.
    fn a_non_curve_point() -> String {
        for i in 0u8..=255 {
            let raw = [i; 32];
            if PublicKey::decode(raw.as_slice()).is_err() {
                return hex::encode(raw);
            }
        }
        panic!("no non-curve-point found");
    }

    /// **The validation matrix.** Every one of these is a config an operator can plausibly write
    /// and that would otherwise fail SILENTLY — a link that never authenticates, logged at
    /// `debug!` on one host, which in a 3f+1 committee of four is the entire fault budget. Each
    /// case asserts the rejection names the offending key.
    #[test]
    fn every_half_configured_mesh_is_rejected_by_name() {
        let m = derive_mesh(42, 4, 1, 30000).expect("derive");
        let dir = scratch("matrix");
        let base = loopback_mesh(&m, key_file(&dir, &m.node_keys[1]));

        // (label, mutation, the substrings the error must contain)
        type Case = (
            &'static str,
            Box<dyn Fn(&mut MeshConfig)>,
            Vec<&'static str>,
        );
        let cases: Vec<Case> = vec![
            (
                "a committee of three is not 3f+1",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers.truncate(3);
                }),
                vec!["mesh.committee_peers", "4"],
            ),
            (
                "a 63-hex public key",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].public_key.pop();
                }),
                vec!["mesh.committee_peers[2].public_key", "64 hex"],
            ),
            (
                "a non-hex public key",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].public_key.replace_range(0..2, "zz");
                }),
                vec!["mesh.committee_peers[2].public_key", "not hex"],
            ),
            (
                "well-formed hex that is not a curve point",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].public_key = a_non_curve_point();
                }),
                vec!["mesh.committee_peers[2].public_key", "curve point"],
            ),
            (
                "a duplicate public key inside the committee",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[3].public_key = c.committee_peers[0].public_key.clone();
                }),
                vec![
                    "mesh.committee_peers[3].public_key",
                    "mesh.committee_peers[0]",
                ],
            ),
            (
                "a key listed in BOTH the committee and the light list",
                Box::new(|c: &mut MeshConfig| {
                    c.light_peers[0].public_key = c.committee_peers[0].public_key.clone();
                }),
                vec!["mesh.light_peers[0].public_key", "mesh.committee_peers[0]"],
            ),
            (
                "two hosts sharing one dial address",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[3].address = c.committee_peers[0].address.clone();
                }),
                vec!["mesh.committee_peers[3].address", "mesh.committee_peers[0]"],
            ),
            (
                "an address with no port",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].address = "fp2.example.net".into();
                }),
                vec!["mesh.committee_peers[2].address", "hostname:port"],
            ),
            (
                "an underscore in a hostname (a docker-compose service name)",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].address = "fp_node_2:18100".into();
                    c.committee_peers[2].egress = Some("127.0.0.1".into());
                }),
                vec!["mesh.committee_peers[2].address", "hostname"],
            ),
            (
                "a trailing dot in a hostname",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].address = "fp2.example.net.:18100".into();
                    c.committee_peers[2].egress = Some("127.0.0.1".into());
                }),
                vec!["mesh.committee_peers[2].address", "hostname"],
            ),
            (
                "an egress written as a socket instead of an IP",
                Box::new(|c: &mut MeshConfig| {
                    c.committee_peers[2].egress = Some("127.0.0.1:30002".into());
                }),
                vec!["mesh.committee_peers[2].egress", "not a socket"],
            ),
            (
                "a profile that is neither value",
                Box::new(|c: &mut MeshConfig| c.profile = "production".into()),
                vec!["mesh.profile", "recommended", "local"],
            ),
            (
                "a listen address that is not a socket",
                Box::new(|c: &mut MeshConfig| c.listen = "0.0.0.0".into()),
                vec!["mesh.listen"],
            ),
            (
                "a directory server that is not a committee member",
                Box::new(|c: &mut MeshConfig| {
                    c.directory_server = Some(c.light_peers[0].public_key.clone());
                }),
                vec!["mesh.directory_server", "mesh.committee_peers"],
            ),
            (
                "loopback peers with allow_private_ips off",
                Box::new(|c: &mut MeshConfig| c.allow_private_ips = false),
                vec!["mesh.allow_private_ips", "mesh.committee_peers[0].address"],
            ),
            (
                "a private-key file that does not exist",
                Box::new(|c: &mut MeshConfig| c.private_key_file = "/nonexistent/node.key".into()),
                vec!["mesh.private_key_file", "/nonexistent/node.key"],
            ),
        ];

        for (label, mutate, wants) in cases {
            let mut cfg = base.clone();
            mutate(&mut cfg);
            let Err(e) = resolve_mesh(&cfg, Role::Full) else {
                panic!("{label}: must be rejected")
            };
            let msg = format!("{e:#}");
            for want in wants {
                assert!(
                    msg.contains(want),
                    "{label}: error should name {want:?}, got: {msg}"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The load-bearing self-identity check: a key whose public half is absent from this role's
    /// list, or present in the OTHER role's list, must fail at startup rather than boot a host
    /// that no peer will ever authenticate. The message carries the public key, which is safe —
    /// `PrivateKey`'s Debug/Display are `[REDACTED]` — and is exactly what the operator needs.
    #[test]
    fn a_key_that_is_not_in_this_roles_peer_list_is_a_startup_failure() {
        let m = derive_mesh(42, 4, 1, 30000).expect("derive");
        let dir = scratch("identity");
        let cfg = loopback_mesh(&m, key_file(&dir, &m.node_keys[1]));

        // A key that belongs to no listed host at all.
        let stranger_dir = scratch("identity-stranger");
        let stranger = ed25519::PrivateKey::random(StdRng::seed_from_u64(99));
        let mut absent = cfg.clone();
        absent.private_key_file = key_file(&stranger_dir, &stranger);
        let Err(e) = resolve_mesh(&absent, Role::Full) else {
            panic!("an unlisted key must fail")
        };
        let msg = e.to_string();
        assert!(
            msg.contains(&absent.private_key_file),
            "must name the key file, got: {msg}"
        );
        assert!(
            msg.contains(&stranger.public_key().to_string()),
            "must name the pubkey: {msg}"
        );
        assert!(
            msg.contains("mesh.committee_peers"),
            "must name the list, got: {msg}"
        );

        // A LIGHT key handed to node-full (and the mirror image).
        let light_dir = scratch("identity-light");
        let mut crossed = cfg.clone();
        crossed.private_key_file = key_file(&light_dir, &m.light_keys[0]);
        let Err(e) = resolve_mesh(&crossed, Role::Full) else {
            panic!("a light key must fail")
        };
        let msg = e.to_string();
        assert!(
            msg.contains("mesh.light_peers"),
            "must name where it IS listed, got: {msg}"
        );
        assert!(
            msg.contains("mesh.committee_peers"),
            "must name where it should be: {msg}"
        );
        assert!(
            msg.contains("node-full"),
            "must name the binary, got: {msg}"
        );

        let Err(e) = resolve_mesh(&cfg, Role::Light) else {
            panic!("a committee key must fail")
        };
        let msg = e.to_string();
        assert!(
            msg.contains("mesh.committee_peers"),
            "must name where it IS listed: {msg}"
        );
        assert!(
            msg.contains("node-light"),
            "must name the binary, got: {msg}"
        );

        for d in [&dir, &stranger_dir, &light_dir] {
            let _ = std::fs::remove_dir_all(d);
        }
    }

    /// A group-readable key file is refused before the mesh is even considered — the key file is
    /// the one secret a mesh-mode host holds.
    #[test]
    #[cfg(unix)]
    fn a_group_readable_key_file_stops_the_boot() {
        use std::os::unix::fs::PermissionsExt as _;
        let m = derive_mesh(42, 4, 0, 30000).expect("derive");
        let dir = scratch("perms");
        let cfg = loopback_mesh(&m, key_file(&dir, &m.node_keys[1]));
        std::fs::set_permissions(
            &cfg.private_key_file,
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod");
        let Err(e) = resolve_mesh(&cfg, Role::Full) else {
            panic!("0644 must be refused")
        };
        let msg = format!("{e:#}");
        assert!(msg.contains("readable beyond its owner"), "got: {msg}");
        assert!(
            msg.contains(&cfg.private_key_file),
            "must name the path, got: {msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
