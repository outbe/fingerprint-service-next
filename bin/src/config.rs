//! Per-process node config: this process's identity (`node { … }`) plus the shared FS knobs
//! ([`fp_config`]), parsed from HOCON. Used by both `node-full` and `node-light`.
//!
//! # Two addressing modes, selected by the PRESENCE of `mesh { }`
//!
//! * **Seed mode** (`mesh { }` absent — the default, and what every existing config uses):
//!   every identity and address in the deployment is derived from `(seed, size, light_nodes,
//!   base_port)` onto loopback. One box only. See [`crate::mesh::derive_mesh`].
//! * **Mesh mode** (`mesh { }` present): identities and addresses are declared. Each host holds
//!   one private key on disk and every host holds the same peer list, so the deployment can
//!   span hosts.
//!
//! Nothing else selects the mode — no precedence, no fallback, no partial override. A config
//! that half-derives and half-declares its identities is rejected outright by [`Config::mode`],
//! because there is no cross-node agreement protocol on the mesh at all: each process builds its
//! own peer map locally, and a divergence surfaces only as a connection that never
//! authenticates, logged at `debug!`.
//!
//! CHANGE (2026-08, fresh-genesis): `committee.mesh_warmup_secs` is DELETED — gen-0 boot
//! DKGs are keyring-driver rounds now (height-anchored, retryable, fail-safe; plan §6.1),
//! so there is no warmup constant to tune. A config still carrying the key is rejected
//! (`deny_unknown_fields`) — remove it.
//!
//! DECISION (Phase 6, settled): the top-level [`Config`] stays bin-side. Its mode dispatch
//! (`mesh { }` presence, `node { }` identity, committee peers) is binary-specific assembly
//! policy with no consumer outside the two binaries; `fp-config` owns the shared sections
//! (`dedup`/`fingerprint`/`grpc`/`log`, re-exported above) plus the HOCON loader.

use std::path::PathBuf;

use serde::Deserialize;

pub use fp_config::{
    AttestersConfig, DedupConfig, FingerprintConfig, GrpcConfig, L2Config, LogConfig, MetricsConfig,
};

/// One validator process's config.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This process's node identity (`node { … }`).
    pub node: NodeConfig,
    /// The explicit peer mesh (`mesh { … }`). **Its presence selects mesh mode**; absent (the
    /// default) is seed mode, unchanged.
    #[serde(default)]
    pub mesh: Option<MeshConfig>,
    /// Committee timing (`committee { … }`; identity lives in `node`).
    #[serde(default)]
    pub committee: CommitteeConfig,
    /// Dedup / FS-consensus knobs (`dedup { … }`).
    #[serde(default)]
    pub dedup: DedupConfig,
    /// SRA-facing canonicalization policy (`fingerprint { … }`) — the accepted
    /// financial-institution identifier schemes.
    #[serde(default)]
    pub fingerprint: FingerprintConfig,
    /// A statically provisioned attester set (`attesters { … }`) — compute-only and dev
    /// deployments. Omitted ⇒ none, so a node that does not name its attesters refuses every
    /// seal (`PERMISSION_DENIED`). Mutually exclusive with `l2 { }`.
    #[serde(default)]
    pub attesters: AttestersConfig,
    /// The L2 attester-registry read (`l2 { … }`). **Its presence selects the L2 source**:
    /// the node polls the co-located L2 node's `attesters_snapshot` and answers the seal
    /// path's membership test from that snapshot. See [`Config::attester_source`].
    #[serde(default)]
    pub l2: Option<L2Config>,
    /// The gRPC front door (`grpc { … }`).
    pub grpc: GrpcConfig,
    /// The Prometheus scrape endpoint (`metrics { … }`). Absent ⇒ not served.
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    /// Tracing (`log { … }`).
    #[serde(default)]
    pub log: LogConfig,
}

/// This process's identity — per-process, so it carries its own `index`.
///
/// `index` is required in BOTH modes. The other four are **seed-mode only**: each
/// of them is a hard load error when `mesh { }` is present (see [`Config::mode`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// This process's index.
    ///
    /// In **seed mode** it is this process's position in `0..size` (`node-full`) or in
    /// `0..light_nodes` (`node-light`), and so it also selects the identity.
    ///
    /// In **mesh mode** it is **storage identity only**: it names `$FP_STORAGE_DIR/node{index}`
    /// and the FS partitions `fs-{index}` / `fs-st-{index}`. It is NOT this host's share index —
    /// the share index is the sorted position of this host's public key in
    /// `mesh.committee_peers`, derived and never configured. Keep it stable for the life of this
    /// host's data directory; changing it orphans the existing store.
    pub index: usize,
    /// **Per-host, both modes.** Cap on distinct identities at one p2p peer-set index
    /// (default 64, [`crate::mesh::DEFAULT_MAX_PEERS_PER_SET`]).
    ///
    /// This is a REAL ceiling, not a hint: the transport panics on a peer set above it, and
    /// [`Config::load`] rejects a value below this deployment's declared peer count so that
    /// panic becomes a config error. It is also a memory knob — commonware preallocates each
    /// p2p channel's inbound mailbox at `max_peers_per_set × quota.burst_size()`, about
    /// 14 MiB of mailbox per peer per node — so raise it deliberately, with the RAM to match.
    /// Every host should carry the same value; a host that sets it lower panics where its
    /// peers do not.
    #[serde(default = "NodeConfig::default_max_peers_per_set")]
    pub max_peers_per_set: usize,
    /// **Seed mode only.** Deterministic seed for the committee's ed25519 identities.
    #[serde(default)]
    pub seed: Option<u64>,
    /// **Seed mode only.** Committee size `n` (`≥ 4`, i.e. `3f+1`). In mesh mode the committee
    /// size is `mesh.committee_peers.len()`.
    #[serde(default)]
    pub size: Option<usize>,
    /// **Seed mode only.** Base p2p port; node `i` binds `base_port + i`. In mesh mode each host
    /// declares its own `mesh.listen`.
    #[serde(default)]
    pub base_port: Option<u16>,
    /// **Seed mode only.** How many storage-less **light nodes** (`node-light`) the deployment
    /// reserves p2p mesh slots for (identities drawn `n..n+light_nodes`, ports
    /// `base_port + n + i`). Defaults to `0` — a committee with no light nodes has a mesh
    /// identical to before this field existed (so it never perturbs the committee's consensus).
    /// In mesh mode light hosts are declared in `mesh.light_peers`.
    #[serde(default)]
    pub light_nodes: Option<usize>,
}

/// One host in the explicit peer list — the `(public key, address)` pair every other host needs
/// in order to dial it and to accept its inbound connections.
///
/// Deserialized as `String`s and converted in [`crate::mesh`]: neither `commonware_p2p::Address`
/// nor `commonware_utils::Hostname` nor `ed25519::PublicKey` implements serde (neither crate
/// even depends on it), so the validation is explicit and its errors name the offending key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerConfig {
    /// This host's ed25519 p2p public key: 64 lowercase hex characters, exactly what
    /// `cli keygen` prints and what `Display for PublicKey` emits.
    pub public_key: String,
    /// What we DIAL: `"ip:port"` or `"hostname:port"`. A hostname is resolved fresh on every
    /// dial attempt, so a peer can DNS-fail-over without anyone restarting.
    pub address: String,
    /// The source **IP** (not a socket — the port is never examined) that this peer's INBOUND
    /// connections are expected to arrive from. It is never dialed; it gates inbound traffic
    /// only.
    ///
    /// Omit it when `address` is an IP and the peer dials out from that same IP (the common
    /// case). It is REQUIRED when `address` is a hostname (a name carries no IP), and whenever
    /// the peer's outbound IP differs from its dial IP (NAT, a multi-homed box, an egress proxy).
    #[serde(default)]
    pub egress: Option<String>,
}

/// The explicit peer mesh (`mesh { … }`) — present ⇒ mesh mode.
///
/// `listen` and `private_key_file` are per-host; **everything else is cluster-wide and must be
/// byte-identical on every host, full and light.** Two independent reasons: every full node
/// stringifies each member's `address` into the generation-0 `Finalize` command and the N
/// submissions dedup to one only if those bytes agree; and a p2p link forms only if BOTH sides
/// hold the other's `(public_key, address)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeshConfig {
    /// **Per-host.** Where this host's p2p listener BINDS — bind-only. `authenticated::lookup`
    /// has no self-advertisement mechanism: this address is never signed, advertised or
    /// compared. What peers dial is this host's own entry in `committee_peers` /
    /// `light_peers`, so `"0.0.0.0:PORT"` is correct and normal here.
    pub listen: String,
    /// **Per-host.** Path to the ONE secret this host holds: 64 hex characters (a 32-byte
    /// ed25519 seed), owner-readable only. Produced by `cli keygen`. Its public half must
    /// appear exactly once in the peer list for this host's role.
    pub private_key_file: String,
    /// **Cluster-wide.** The FS committee: the Simplex participant set, the DKG dealer/player
    /// set, and the share-index basis (share index = a key's sorted position here). At least 4
    /// (`3f+1`).
    pub committee_peers: Vec<PeerConfig>,
    /// **Cluster-wide.** Storage-less `node-light` hosts. A separate list, not a flag on the
    /// committee list: a light key inside `committee_peers` would be dealt a share it cannot
    /// hold. Both lists nevertheless feed ONE tracked p2p map — a light peer must be tracked by
    /// the committee or it cannot connect in either direction.
    #[serde(default)]
    pub light_peers: Vec<PeerConfig>,
    /// **Cluster-wide.** Which committee member a light node fetches the epoch directory from,
    /// as a 64-hex public key. Defaults to the first entry of `committee_peers` (deterministic,
    /// because that list is byte-identical everywhere).
    #[serde(default)]
    pub directory_server: Option<String>,
    /// **Cluster-wide.** The base p2p timing/limits profile: `"recommended"` (the default —
    /// upstream's production profile) or `"local"` (upstream's demo profile; **dev/test only**).
    #[serde(default = "MeshConfig::default_profile")]
    pub profile: String,
    /// **Cluster-wide.** Whether non-global source/destination IPs are usable. `is_global`
    /// excludes far more than loopback — RFC1918, CGNAT (Tailscale's range), link-local,
    /// documentation, benchmarking, reserved — so this is required for ANY VPC-internal, VPN or
    /// Tailscale deployment, not just for a loopback devnet.
    #[serde(default)]
    pub allow_private_ips: bool,
    /// **Cluster-wide.** Escape hatch for a peer whose source IP genuinely cannot be known up
    /// front. GLOBAL, not per-peer: it disables the inbound source-IP check for EVERY peer on
    /// this host. It does NOT weaken key authentication — an unknown, blocked or
    /// already-connected peer is still refused. Prefer a correct `egress`.
    #[serde(default)]
    pub bypass_ip_check: bool,
    /// **Cluster-wide.** Inbound handshakes allowed per source IP per second (≥ 1; default
    /// 128, [`P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC`]). Applied over the profile,
    /// whose upstream quota (`recommended`: ONE per 5 s) assumed each peer arrives from its
    /// own source IP — behind shared NAT or a load balancer without client-IP preservation,
    /// the whole mesh's handshakes serialise behind one per-IP quota. The visible symptom is
    /// a PARTIAL mesh: consensus limps on through relayed certificates while the
    /// full-pairwise DKG boot fails every wave with "gathered k of n dealer logs". The
    /// default is sized so a whole committee behind one source IP never throttles.
    ///
    /// [`P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC`]: crate::mesh::P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC
    #[serde(default = "MeshConfig::default_handshakes_per_ip_per_sec")]
    pub handshakes_per_ip_per_sec: u32,
    /// **Cluster-wide.** Inbound handshakes allowed per source /24 (v4) / /48 (v6) subnet per
    /// second (≥ 1; default 256) — the same shared-source headroom as
    /// `handshakes_per_ip_per_sec`, one aggregation level up.
    #[serde(default = "MeshConfig::default_handshakes_per_subnet_per_sec")]
    pub handshakes_per_subnet_per_sec: u32,
    /// **Cluster-wide.** Seconds a failed or closed peer connection waits before the next
    /// attempt to the SAME peer (default 30; upstream `recommended` used 60). Applied over
    /// the profile: a throttled or flapping mesh heals in tens of seconds instead of
    /// minutes, while the dialer's own frequency still paces attempts.
    #[serde(default = "MeshConfig::default_peer_connection_cooldown_secs")]
    pub peer_connection_cooldown_secs: u64,
}

impl MeshConfig {
    /// Default mesh profile (`recommended` — upstream's production timings).
    fn default_profile() -> String {
        "recommended".to_string()
    }

    /// Default `handshakes_per_ip_per_sec` — the one value, owned by [`crate::mesh::P2pTuning`].
    fn default_handshakes_per_ip_per_sec() -> u32 {
        crate::mesh::P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC
    }

    /// Default `handshakes_per_subnet_per_sec` — the one value, owned by [`crate::mesh::P2pTuning`].
    fn default_handshakes_per_subnet_per_sec() -> u32 {
        crate::mesh::P2pTuning::DEFAULT_HANDSHAKES_PER_SUBNET_PER_SEC
    }

    /// Default `peer_connection_cooldown_secs` — the one value, owned by [`crate::mesh::P2pTuning`].
    fn default_peer_connection_cooldown_secs() -> u64 {
        crate::mesh::P2pTuning::DEFAULT_PEER_CONNECTION_COOLDOWN_SECS
    }
}

/// The seed-mode scalars, once [`Config::mode`] has confirmed all of them are present.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeedParams {
    /// `node.seed`.
    pub seed: u64,
    /// `node.size` — the committee size `n`.
    pub size: usize,
    /// `node.base_port`.
    pub base_port: u16,
    /// `node.light_nodes` (absent ⇒ `0`).
    pub light_nodes: usize,
}

impl NodeConfig {
    /// Default `max_peers_per_set` — the one value, owned by [`crate::mesh`].
    fn default_max_peers_per_set() -> usize {
        crate::mesh::DEFAULT_MAX_PEERS_PER_SET
    }
}

/// Which addressing mode a config selects. Chosen by the PRESENCE of `mesh { }` — nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityMode<'a> {
    /// `mesh { }` absent: identities and loopback addresses derived from these scalars.
    Seed(SeedParams),
    /// `mesh { }` present: identities and addresses declared.
    Mesh(&'a MeshConfig),
}

/// Where the attester set comes from — chosen by the PRESENCE of `l2 { }`, by whether
/// `attesters.addresses` is non-empty, and by `attesters.authenticate`, and nothing else.
/// Built by [`Config::attester_source`], which rejects a config that names more than one.
///
/// The first three arms are the three registries behind `fp_grpc::AttesterRegistry`:
/// `fp_l2::L2AttesterRegistry`, `fp_grpc::ConfigAttesterRegistry`, `fp_grpc::NoAttesters`.
/// The fourth is no registry at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttesterSource<'a> {
    /// `l2 { }` present: poll the L2 node's finalized registry (the source of record).
    L2(&'a L2Config),
    /// `attesters.addresses` non-empty: the statically provisioned set, already parsed to
    /// 20-byte addresses.
    List(Vec<[u8; 20]>),
    /// Neither: **no seals are accepted**. Correct for a compute-only deployment, and a
    /// misconfiguration a sealing node must see in its startup log.
    None,
    /// `attesters.authenticate = false`: **every seal is accepted unauthenticated** — no
    /// signature check, no registry. Dev only.
    Unauthenticated,
}

/// Committee timing (identity is in `node`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitteeConfig {
    /// Gateway combine deadline per round.
    #[serde(default = "CommitteeConfig::default_combine_timeout_ms")]
    pub combine_timeout_ms: u64,
    /// Per-phase deadline of a DKG / reshare round (deal, ack, log, gather, fetch, serve).
    #[serde(default = "CommitteeConfig::default_dkg_phase_timeout_secs")]
    pub dkg_phase_timeout_secs: u64,
    /// A gen-0 boot round's agreement outer bound (`BootParams::agreement_timeout`):
    /// generous — a boot round that times out is retried fail-safe at a later finalized
    /// height, so this only bounds each single attempt, never the boot itself.
    #[serde(default = "CommitteeConfig::default_boot_agreement_timeout_secs")]
    pub boot_agreement_timeout_secs: u64,
    /// The recurring reshare agreement's outer bound: a boundary that wedges surfaces a
    /// retryable `Timeout` (retried at the next boundary) rather than hanging generation
    /// rollover forever. Margin over one real agreement round, padded for a slow box.
    #[serde(default = "CommitteeConfig::default_reshare_agreement_timeout_secs")]
    pub reshare_agreement_timeout_secs: u64,
    /// How many times a light node retries the initial `GetEpoch` directory fetch (spaced
    /// 500 ms apart) before giving up. Full nodes ignore this.
    #[serde(default = "CommitteeConfig::default_directory_fetch_attempts")]
    pub directory_fetch_attempts: usize,
    /// Per-lookup deadline of a light node's directory fetch. Full nodes ignore this.
    #[serde(default = "CommitteeConfig::default_directory_fetch_timeout_secs")]
    pub directory_fetch_timeout_secs: u64,
    /// How often a light node's directory-sync actor re-probes the committee for reshares
    /// (newer generations) and rollovers (new epochs). Full nodes ignore this.
    #[serde(default = "CommitteeConfig::default_directory_refresh_secs")]
    pub directory_refresh_secs: u64,
}

impl CommitteeConfig {
    /// Default gateway combine deadline in ms (`5_000`).
    fn default_combine_timeout_ms() -> u64 {
        5_000
    }
    /// Default DKG/reshare per-phase deadline (`5`s).
    fn default_dkg_phase_timeout_secs() -> u64 {
        5
    }
    /// Default boot-DKG agreement outer bound (`300`s).
    fn default_boot_agreement_timeout_secs() -> u64 {
        300
    }
    /// Default reshare agreement outer bound (`30`s).
    fn default_reshare_agreement_timeout_secs() -> u64 {
        30
    }
    /// Default light-node directory-fetch attempts (`120`).
    fn default_directory_fetch_attempts() -> usize {
        120
    }
    /// Default light-node directory-fetch per-lookup deadline (`10`s).
    fn default_directory_fetch_timeout_secs() -> u64 {
        10
    }
    /// Default light-node directory-sync period (`30`s).
    fn default_directory_refresh_secs() -> u64 {
        30
    }
}

impl Default for CommitteeConfig {
    fn default() -> Self {
        Self {
            combine_timeout_ms: Self::default_combine_timeout_ms(),
            dkg_phase_timeout_secs: Self::default_dkg_phase_timeout_secs(),
            boot_agreement_timeout_secs: Self::default_boot_agreement_timeout_secs(),
            reshare_agreement_timeout_secs: Self::default_reshare_agreement_timeout_secs(),
            directory_fetch_attempts: Self::default_directory_fetch_attempts(),
            directory_fetch_timeout_secs: Self::default_directory_fetch_timeout_secs(),
            directory_refresh_secs: Self::default_directory_refresh_secs(),
        }
    }
}

/// The complete effective default configuration — the embedded reference defaults layered
/// UNDER the operator's config file by [`Config::parse`] (user values win). Printed
/// verbatim by both binaries' `--print-default-config`; the tests below pin its written
/// values to the serde-level defaults, so the reference cannot drift from the code.
pub const DEFAULT_CONFIG: &str = include_str!("../resources/default.conf");

impl Config {
    /// Parse the HOCON config at `path` with the embedded [`DEFAULT_CONFIG`] layered
    /// underneath — **no validation**. The one load seam both binaries share:
    /// `node-full` goes through [`Config::load`]; `node-light` calls this directly
    /// because seed mode reads `node.index` as a light-slot index, which
    /// [`Config::load`]'s committee-index check would reject.
    pub fn parse(path: &str) -> anyhow::Result<Self> {
        fp_config::load_with_defaults(path, DEFAULT_CONFIG)
    }

    /// Parse + validate the HOCON config at `path`.
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let cfg = Self::parse(path)?;
        // Committee shape: mode-aware, because `size`/`index` mean different things (and are
        // absent) under an explicit `mesh { }` block.
        cfg.validate_committee_index()?;
        // A peer set above the cap PANICS inside the transport, so turn the operator-visible
        // case — a mesh declared larger than the cap allows — into a load error instead.
        cfg.validate_max_peers_per_set()?;
        // Reject a malformed scheme list here rather than at the first request.
        cfg.fingerprint.scheme_policy()?;
        // Reject an invalid calendar (epoch_len_secs not a positive multiple of 7) at load,
        // so the engine's `calendar()` reads can never fail on a booted node.
        cfg.dedup.calendar().map_err(|e| anyhow::anyhow!(e))?;
        // Reject a malformed attester address, an unusable `l2 { }` section, or a config that
        // names TWO attester sources: an operator's typo must be a boot failure, not a
        // production seal refused for a reason invisible from the config file.
        cfg.attester_source()?;
        Ok(cfg)
    }

    /// Where this node's attester set comes from, rejecting the half-configured state.
    ///
    /// Serde cannot express this either (a document carrying both `l2 { }` and a non-empty
    /// `attesters.addresses` parses cleanly), so the mutual exclusion lives here and it
    /// **rejects** rather than picking a winner: which of the two a node silently preferred
    /// is exactly the question an operator cannot answer from the config file, and getting
    /// it wrong means either honouring a revoked attester or refusing a live one.
    ///
    /// Cheap and side-effect-free (it re-parses the address list), so both `Config::load`
    /// and the engine's phase 8 call it.
    pub fn attester_source(&self) -> anyhow::Result<AttesterSource<'_>> {
        let addresses = self.attesters.addresses()?;
        if !self.attesters.authenticate {
            if self.l2.is_some() || !addresses.is_empty() {
                anyhow::bail!(
                    "`attesters.authenticate = false` next to `l2 {{ }}` or `attesters.addresses` \
                     names attesters and then ignores them. Delete the flag, or delete the source."
                );
            }
            return Ok(AttesterSource::Unauthenticated);
        }
        match (&self.l2, addresses.is_empty()) {
            (Some(_), false) => anyhow::bail!(
                "`l2 {{ }}` and `attesters.addresses` both name an attester source, and one node \
                 cannot have two answers to who may seal here. Keep `l2 {{ }}` (a sealing node \
                 reads the registry from L2, which is the only source that carries suspension) \
                 and delete `attesters.addresses`, or keep the list for a compute-only / dev \
                 deployment and delete `l2 {{ }}`."
            ),
            (Some(l2), true) => {
                l2.validate()?;
                Ok(AttesterSource::L2(l2))
            }
            (None, false) => Ok(AttesterSource::List(addresses)),
            (None, true) => Ok(AttesterSource::None),
        }
    }

    /// Which addressing mode this config selects, rejecting every half-configured state.
    ///
    /// Serde cannot express this: a document carrying BOTH `mesh { }` and `node.seed` parses
    /// cleanly. So the mutual exclusion lives here, and it **rejects** rather than ignores —
    /// silently ignoring a stale `node.seed` next to a `mesh { }` block is exactly how a
    /// cluster ends up in two mutually-unauthenticated halves with nothing but `debug!` logs to
    /// show for it.
    ///
    /// Cheap and side-effect-free, so both binaries can call it before opening a socket.
    pub fn mode(&self) -> anyhow::Result<IdentityMode<'_>> {
        match &self.mesh {
            Some(mesh) => {
                for (key, present) in [
                    ("node.seed", self.node.seed.is_some()),
                    ("node.size", self.node.size.is_some()),
                    ("node.base_port", self.node.base_port.is_some()),
                    ("node.light_nodes", self.node.light_nodes.is_some()),
                ] {
                    if present {
                        anyhow::bail!(
                            "{key} is a seed-mode key and must be removed when `mesh {{ }}` is \
                             present: identities come from mesh.private_key_file and \
                             mesh.committee_peers, and a config that half-derives and \
                             half-declares its identities silently splits the cluster into two \
                             mutually-unauthenticated halves."
                        );
                    }
                }
                Ok(IdentityMode::Mesh(mesh))
            }
            None => {
                /// Every seed-mode scalar names itself and both escape routes, because a
                /// missing one is equally likely to mean "I meant to write a `mesh { }` block".
                fn missing(key: &str) -> anyhow::Error {
                    anyhow::anyhow!(
                        "{key} is required in seed mode (no `mesh {{ }}` section). Add \
                         `seed`/`size`/`base_port`, or declare an explicit mesh with a \
                         `mesh {{ }}` section."
                    )
                }
                Ok(IdentityMode::Seed(SeedParams {
                    seed: self.node.seed.ok_or_else(|| missing("node.seed"))?,
                    size: self.node.size.ok_or_else(|| missing("node.size"))?,
                    base_port: self
                        .node
                        .base_port
                        .ok_or_else(|| missing("node.base_port"))?,
                    light_nodes: self.node.light_nodes.unwrap_or(0),
                }))
            }
        }
    }

    /// This node's durable storage directory — `$FP_STORAGE_DIR/node{index}` — or `None`
    /// when the variable is unset (every store is then per-process-temporary and nothing
    /// survives a restart).
    ///
    /// **The single home of that derivation.** Two consumers must agree on it byte-for-byte:
    /// `node-full` roots the commonware runtime's storage here (the `fs-*` partitions,
    /// including the `*_ckpt` management snapshot), and the engine roots
    /// [`crate::sharefile`]'s DKG share files here. The share files live BESIDE the FS
    /// partitions deliberately — the boot decision ([`crate::boot`]) halts when exactly one
    /// of the two artifacts is present, so an operator backup/restore of one directory is a
    /// backup/restore of both, never half of a node. With the variable unset both artifacts
    /// are equally ephemeral (a fresh temp directory per process), so every boot is the
    /// fresh-network case — the same posture as before shares were durable.
    ///
    /// Environment-derived rather than a `[node]` key so a config file can be byte-identical
    /// across hosts while the deployment (container image, e2e harness) decides where
    /// `/data` is mounted — exactly how the FS store has always been rooted.
    pub fn storage_dir(&self) -> Option<PathBuf> {
        std::env::var_os("FP_STORAGE_DIR")
            .map(|base| PathBuf::from(base).join(format!("node{}", self.node.index)))
    }

    /// The seed-mode scalars, or an error if this config is in mesh mode.
    ///
    /// The single place the seed-mode `Option`s are unwrapped, so a reader can never turn a
    /// required check into a silently skipped one.
    pub fn seed_params(&self) -> anyhow::Result<SeedParams> {
        match self.mode()? {
            IdentityMode::Seed(params) => Ok(params),
            IdentityMode::Mesh(_) => {
                anyhow::bail!("`mesh {{ }}` is present, so there are no seed-mode scalars to read")
            }
        }
    }

    /// Seed mode's committee-shape checks (`size >= 4`, `index < size`), unchanged. In mesh mode
    /// there is nothing to check here: the committee size is `mesh.committee_peers.len()` (
    /// checked when the mesh is resolved) and `node.index` is storage identity, not a position
    /// in the committee.
    /// `node.max_peers_per_set` must be non-zero and at least this deployment's declared peer
    /// count (committee + light hosts). Both modes: the tracked p2p map is one set.
    fn validate_max_peers_per_set(&self) -> anyhow::Result<()> {
        let cap = self.node.max_peers_per_set;
        if cap == 0 {
            anyhow::bail!("node.max_peers_per_set must be >= 1");
        }
        let declared = match self.mesh.as_ref() {
            Some(mesh) => mesh.committee_peers.len() + mesh.light_peers.len(),
            None => match self.mode()? {
                IdentityMode::Seed(seed) => seed.size + seed.light_nodes,
                IdentityMode::Mesh(_) => 0,
            },
        };
        if cap < declared {
            anyhow::bail!(
                "node.max_peers_per_set {cap} is below the {declared} peers this config \
                 declares; the p2p transport panics on a peer set above the cap"
            );
        }
        Ok(())
    }

    fn validate_committee_index(&self) -> anyhow::Result<()> {
        let IdentityMode::Seed(seed) = self.mode()? else {
            return Ok(());
        };
        if seed.size < 4 {
            anyhow::bail!("node.size must be >= 4 (3f+1), got {}", seed.size);
        }
        if self.node.index >= seed.size {
            anyhow::bail!(
                "node.index {} out of range for size {}",
                self.node.index,
                seed.size
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HOCON template the multiprocess harness writes parses into `Config` with the
    /// reshare knobs defaulting (R disabled, N=3).
    #[test]
    fn parses_hocon_node_template() {
        let src = "node { seed = 7, size = 4, index = 2, base_port = 29000 }\n\
                   committee { combine_timeout_ms = 5000 }\n\
                   dedup { enabled = true, genesis_secs = 1758628800 }\n\
                   grpc { listen = \"127.0.0.1:53000\" }\n\
                   log { level = \"warn\" }\n";
        let cfg: Config = fp_config::load_str(src).unwrap();
        assert!(cfg.mesh.is_none(), "no `mesh {{ }}` section ⇒ seed mode");
        assert_eq!(cfg.node.size, Some(4));
        assert_eq!(cfg.node.index, 2);
        assert_eq!(
            cfg.mode().expect("seed mode"),
            IdentityMode::Seed(SeedParams {
                seed: 7,
                size: 4,
                base_port: 29000,
                light_nodes: 0
            }),
        );
        assert_eq!(cfg.committee.combine_timeout_ms, 5000);
        assert!(cfg.dedup.enabled);
        assert_eq!(cfg.dedup.genesis_secs, 1_758_628_800);
        assert_eq!(cfg.dedup.reshare_interval_blocks, 0);
        assert_eq!(
            cfg.dedup.rollover_lead_days, 2,
            "rollover defaults ON with a 2-day lead"
        );
        assert_eq!(cfg.dedup.active_generations, 3);
        assert_eq!(cfg.committee.directory_refresh_secs, 30);
        assert_eq!(cfg.grpc.listen.port(), 53000);
        assert_eq!(cfg.log.level, "warn");
    }

    #[test]
    fn metrics_block_is_optional_and_parses_listen() {
        let base = "node { seed = 7, size = 4, index = 0, base_port = 18100 }\n\
                    grpc { listen = \"127.0.0.1:18000\" }\n";
        let cfg: Config = fp_config::load_str(base).unwrap();
        assert_eq!(cfg.metrics, None);

        let with = format!("{base}metrics {{ listen = \"0.0.0.0:19000\" }}\n");
        let cfg: Config = fp_config::load_str(&with).unwrap();
        assert_eq!(
            cfg.metrics,
            Some(fp_config::MetricsConfig {
                listen: "0.0.0.0:19000".parse().unwrap()
            })
        );
    }

    /// Every `committee { }` default VALUE pinned — the config-default packing (free fns →
    /// associated fns, including the two that used to reach back into `fp_config`) must not
    /// move a single number. An omitted section and an omitted key take the same path.
    #[test]
    fn committee_defaults_pin_every_value() {
        let src = "node { seed = 7, size = 4, index = 2, base_port = 29000 }\n\
                   grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(src).unwrap();
        let c = &cfg.committee;
        assert_eq!(c.combine_timeout_ms, 5_000);
        assert_eq!(c.dkg_phase_timeout_secs, 5);
        assert_eq!(c.boot_agreement_timeout_secs, 300);
        assert_eq!(c.reshare_agreement_timeout_secs, 30);
        assert_eq!(c.directory_fetch_attempts, 120);
        assert_eq!(c.directory_fetch_timeout_secs, 10);
        assert_eq!(c.directory_refresh_secs, 30);
    }

    /// The `fingerprint { … }` section is optional (defaults to `dbc` + `aba`) and overrides
    /// the accepted schemes when present.
    #[test]
    fn parses_financial_institution_id_schemes() {
        let base = "node { seed = 7, size = 4, index = 2, base_port = 29000 }\n\
                    grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(base).unwrap();
        assert_eq!(
            cfg.fingerprint.financial_institution_id_schemes,
            ["dbc", "aba"]
        );

        let src = format!("{base}fingerprint {{ financial_institution_id_schemes = [\"dbc\"] }}\n");
        let cfg: Config = fp_config::load_str(&src).unwrap();
        let policy = cfg.fingerprint.scheme_policy().unwrap();
        assert!(policy.accepts("dbc") && !policy.accepts("aba"));
    }

    /// A typo'd key must be a parse error, not a silent fall-through to the serde default —
    /// the timing knobs (`combine_timeout_ms`, `dkg_phase_timeout_secs`, …) are exactly the
    /// fields where a silently-defaulted misspelling would look like a live-config mystery.
    #[test]
    fn typoed_key_is_rejected_not_defaulted() {
        let src = "node { seed = 7, size = 4, index = 2, base_port = 29000 }\n\
                   committee { combine_timeout_m = 5000 }\n\
                   grpc { listen = \"127.0.0.1:53000\" }\n";
        let err = fp_config::load_str::<Config>(src).unwrap_err().to_string();
        assert!(
            err.contains("combine_timeout_m"),
            "error should name the unknown key, got: {err}"
        );
    }

    /// The cluster-wide half of a mesh-mode config, shared by the tests below.
    const MESH_BLOCK: &str = r#"
        committee_peers = [
          { public_key = "1f0a3d5c7e9b0246810a3c5e7092b4d6f8103a5c7e91b3d5f7092a4c6e8013f5a",
            address    = "fp0.example.net:18100",
            egress     = "203.0.113.10" },
          { public_key = "6b31c8f20a4e6d8093b5d7f911a3c5e709b2d4f6081a3c5e7092b4d6f80193ea",
            address    = "fp1.example.net:18100",
            egress     = "203.0.113.11" },
          { public_key = "a70d4b8e12c6a0f4e8215d9b3f7c1a5e90d4b8e2c6a0f4e8215d9b3f7c1a5e952",
            address    = "203.0.113.12:18100" },
          { public_key = "d914e73b06a5c8f2d1049b3e7c5a2f80d914e73b06a5c8f2d1049b3e7c5a2f807",
            address    = "203.0.113.13:18100" },
        ]
        light_peers = [
          { public_key = "3c88b1f5079e2d4a6c8e0b3d5f7192a4c6e8003c88b1f5079e2d4a6c8e0b3d5f",
            address = "203.0.113.90:18100" },
        ]
    "#;

    /// A mesh-mode document: `node { }` without any seed scalar, plus a `mesh { }` block.
    fn mesh_doc(mesh_extra: &str, node_extra: &str) -> String {
        format!(
            "node {{ index = 0{node_extra} }}\n\
             mesh {{\n  listen = \"0.0.0.0:18100\"\n  \
             private_key_file = \"/etc/fp/node.key\"\n{MESH_BLOCK}\n{mesh_extra}\n}}\n\
             grpc {{ listen = \"0.0.0.0:18000\" }}\n"
        )
    }

    /// The worked operator example parses, and its optional knobs default the documented way.
    #[test]
    fn the_mesh_worked_example_parses() {
        let cfg: Config = fp_config::load_str(&mesh_doc("", "")).expect("mesh config");
        let mesh = cfg.mesh.as_ref().expect("mesh section");
        assert_eq!(mesh.committee_peers.len(), 4);
        assert_eq!(mesh.light_peers.len(), 1);
        assert_eq!(mesh.committee_peers[0].address, "fp0.example.net:18100");
        assert_eq!(
            mesh.committee_peers[0].egress.as_deref(),
            Some("203.0.113.10")
        );
        assert_eq!(
            mesh.committee_peers[2].egress, None,
            "a plain IP peer omits egress"
        );
        // The optional cluster-wide knobs and their documented defaults.
        assert_eq!(
            mesh.profile, "recommended",
            "the production profile is the mesh-mode default"
        );
        assert!(!mesh.allow_private_ips);
        assert!(!mesh.bypass_ip_check);
        assert_eq!(mesh.directory_server, None);
        // The p2p tuning defaults are the one set of values `P2pTuning` owns — pinned here so
        // the serde attributes cannot drift from the constants (or from `default.conf`'s text).
        assert_eq!(
            mesh.handshakes_per_ip_per_sec,
            crate::mesh::P2pTuning::DEFAULT_HANDSHAKES_PER_IP_PER_SEC,
        );
        assert_eq!(
            mesh.handshakes_per_ip_per_sec, 128,
            "default.conf documents 128"
        );
        assert_eq!(
            mesh.handshakes_per_subnet_per_sec,
            crate::mesh::P2pTuning::DEFAULT_HANDSHAKES_PER_SUBNET_PER_SEC,
        );
        assert_eq!(
            mesh.handshakes_per_subnet_per_sec, 256,
            "default.conf documents 256"
        );
        assert_eq!(
            mesh.peer_connection_cooldown_secs,
            crate::mesh::P2pTuning::DEFAULT_PEER_CONNECTION_COOLDOWN_SECS,
        );
        assert_eq!(
            mesh.peer_connection_cooldown_secs, 30,
            "default.conf documents 30"
        );
        assert!(matches!(
            cfg.mode().expect("mesh mode"),
            IdentityMode::Mesh(_)
        ));
        // `node.index` survives as storage identity; the seed scalars are simply absent.
        assert_eq!(cfg.node.index, 0);
        assert_eq!(cfg.node.seed, None);
    }

    /// The mutual exclusion serde cannot express: EVERY seed-mode key is a hard error next to a
    /// `mesh { }` block, naming itself, rather than being silently ignored. Silently ignoring one
    /// is how a cluster ends up half-derived and half-declared — two mutually-unauthenticated
    /// halves whose only symptom is a `debug!` log.
    #[test]
    fn a_seed_mode_key_beside_a_mesh_section_is_rejected_by_name() {
        for (key, text) in [
            ("node.seed", ", seed = 7"),
            ("node.size", ", size = 4"),
            ("node.base_port", ", base_port = 29000"),
            ("node.light_nodes", ", light_nodes = 1"),
        ] {
            let cfg: Config = fp_config::load_str(&mesh_doc("", text)).expect("parses");
            let Err(e) = cfg.mode() else {
                panic!("{key} beside `mesh {{ }}` must be rejected")
            };
            let msg = e.to_string();
            assert!(msg.contains(key), "error should name {key}, got: {msg}");
            assert!(
                msg.contains("mesh"),
                "error should name the other half too, got: {msg}"
            );
        }
    }

    /// The other direction: seed mode with a scalar missing names the field AND both escape
    /// routes, so an operator who meant to write `mesh { }` is told so.
    #[test]
    fn a_missing_seed_scalar_names_the_field_and_both_modes() {
        for (key, doc) in [
            (
                "node.seed",
                "node { size = 4, index = 0, base_port = 29000 }",
            ),
            (
                "node.size",
                "node { seed = 7, index = 0, base_port = 29000 }",
            ),
            ("node.base_port", "node { seed = 7, size = 4, index = 0 }"),
        ] {
            let src = format!("{doc}\ngrpc {{ listen = \"127.0.0.1:53000\" }}\n");
            let cfg: Config = fp_config::load_str(&src).expect("parses");
            let Err(e) = cfg.mode() else {
                panic!("a seed config without {key} must be rejected")
            };
            let msg = e.to_string();
            assert!(msg.contains(key), "error should name {key}, got: {msg}");
            assert!(
                msg.contains("mesh"),
                "error should offer mesh mode, got: {msg}"
            );
        }
    }

    /// `light_nodes` is the one seed scalar that is genuinely optional (default `0`).
    #[test]
    fn seed_mode_light_nodes_defaults_to_zero() {
        let src = "node { seed = 7, size = 4, index = 0, base_port = 29000 }\n\
                   grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(src).expect("parses");
        assert_eq!(cfg.seed_params().expect("seed mode").light_nodes, 0);
    }

    /// A typo inside a peer entry must be a path-qualified parse error, not a silent default —
    /// a silently-dropped `egress` is a peer that cannot connect inbound, with `debug!` logs as
    /// the only symptom.
    #[test]
    fn a_typo_inside_a_peer_entry_is_path_qualified() {
        let src =
            mesh_doc("", "").replace("egress     = \"203.0.113.10\"", "egres = \"203.0.113.10\"");
        let err = fp_config::load_str::<Config>(&src).unwrap_err().to_string();
        assert!(
            err.contains("egres"),
            "error should name the unknown key, got: {err}"
        );
        assert!(
            err.contains("committee_peers"),
            "error should be path-qualified to the peer list, got: {err}"
        );
    }

    /// `node.max_peers_per_set` is a real ceiling — the transport panics above it — so a
    /// config declaring more peers than the cap allows must fail at LOAD, not at the first
    /// oversized peer set. The default admits a normal committee without being set at all.
    #[test]
    fn max_peers_per_set_must_cover_the_declared_peers() {
        let with_cap = |cap: &str, extra: &str| {
            format!(
                "node {{ seed = 7, size = 4, index = 0, base_port = 29000{cap}{extra} }}\n\
                 grpc {{ listen = \"127.0.0.1:53000\" }}\n"
            )
        };

        // Defaulted: a 4-node committee plus 2 light slots is well inside 64.
        let cfg: Config =
            fp_config::load_str(&with_cap("", ", light_nodes = 2")).expect("parses");
        assert_eq!(cfg.node.max_peers_per_set, crate::mesh::DEFAULT_MAX_PEERS_PER_SET);
        cfg.validate_max_peers_per_set().expect("the default covers a small committee");

        // Below the declared peer count (4 committee + 2 light = 6) ⇒ rejected by name.
        let cfg: Config =
            fp_config::load_str(&with_cap(", max_peers_per_set = 5", ", light_nodes = 2"))
                .expect("parses");
        let Err(e) = cfg.validate_max_peers_per_set() else {
            panic!("a cap below the declared peers must be rejected")
        };
        let msg = e.to_string();
        assert!(msg.contains("max_peers_per_set"), "got: {msg}");
        assert!(msg.contains('6'), "the error must name the declared count, got: {msg}");

        // Zero is rejected outright — it cannot become a `NonZeroUsize` for the transport.
        let cfg: Config =
            fp_config::load_str(&with_cap(", max_peers_per_set = 0", "")).expect("parses");
        assert!(cfg.validate_max_peers_per_set().is_err(), "zero must be rejected");

        // Raising it is allowed: that is the knob a bigger mesh with the RAM turns.
        let cfg: Config =
            fp_config::load_str(&with_cap(", max_peers_per_set = 1024", "")).expect("parses");
        cfg.validate_max_peers_per_set().expect("a raised cap is accepted");
        assert_eq!(cfg.node.max_peers_per_set, 1024);
    }

    /// A typo'd `mesh { }` key is likewise rejected rather than defaulted.
    #[test]
    fn a_typoed_mesh_key_is_rejected() {
        let src = mesh_doc("", "").replace("private_key_file", "privatekeyfile");
        let err = fp_config::load_str::<Config>(&src).unwrap_err().to_string();
        assert!(
            err.contains("privatekeyfile"),
            "error should name the unknown key, got: {err}"
        );
    }

    /// Seed mode's committee-shape checks are unchanged, and they must NOT fire in mesh mode
    /// (where `node.index` is storage identity, not a committee position, and the committee size
    /// is the length of `mesh.committee_peers`).
    #[test]
    fn committee_shape_checks_are_seed_mode_only() {
        let too_small = "node { seed = 7, size = 3, index = 0, base_port = 29000 }\n\
                         grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(too_small).expect("parses");
        let Err(e) = cfg.validate_committee_index() else {
            panic!("size 3 is not 3f+1")
        };
        assert!(e.to_string().contains("node.size"), "got: {e}");

        let out_of_range = "node { seed = 7, size = 4, index = 4, base_port = 29000 }\n\
                            grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(out_of_range).expect("parses");
        let Err(e) = cfg.validate_committee_index() else {
            panic!("index 4 is out of range")
        };
        assert!(e.to_string().contains("node.index"), "got: {e}");

        // Mesh mode: `index = 9` with a 4-host committee is legal — it names node9's store.
        let cfg: Config = fp_config::load_str(&mesh_doc("", "")).expect("parses");
        let mut cfg = cfg;
        cfg.node.index = 9;
        cfg.validate_committee_index()
            .expect("mesh mode does not range-check node.index");
    }

    /// The minimal document every reference-layer test needs: the fields the reference
    /// deliberately leaves REQUIRED (commented out), so they must come from the user file.
    const REQUIRED: &str = "node { seed = 7, size = 4, index = 0, base_port = 29000 }\n\
                            grpc { listen = \"127.0.0.1:53000\" }\n";

    /// The three attester sources, selected exactly as documented: `l2 { }` present, a
    /// non-empty list, or neither.
    #[test]
    fn the_attester_source_is_selected_by_the_config() {
        let l2: Config = fp_config::load_str(&format!(
            "{REQUIRED}l2 {{ rpc_url = \"http://127.0.0.1:8546\" }}\n"
        ))
        .unwrap();
        match l2.attester_source().expect("valid") {
            AttesterSource::L2(cfg) => assert_eq!(cfg.rpc_url, "http://127.0.0.1:8546"),
            other => panic!("expected the L2 source, got {other:?}"),
        }

        let list: Config = fp_config::load_str(&format!(
            "{REQUIRED}attesters {{ addresses = [\"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf\"] }}\n"
        ))
        .unwrap();
        match list.attester_source().expect("valid") {
            AttesterSource::List(addresses) => assert_eq!(addresses.len(), 1),
            other => panic!("expected the configured list, got {other:?}"),
        }

        let none: Config = fp_config::load_str(REQUIRED).unwrap();
        assert_eq!(none.attester_source().expect("valid"), AttesterSource::None);

        let off: Config =
            fp_config::load_str(&format!("{REQUIRED}attesters {{ authenticate = false }}\n"))
                .unwrap();
        assert_eq!(
            off.attester_source().expect("valid"),
            AttesterSource::Unauthenticated
        );
    }

    /// `authenticate = false` next to a source is a REJECTION — never a silent bypass.
    #[test]
    fn authentication_off_next_to_a_source_is_rejected() {
        for source in [
            "attesters { addresses = [\"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf\"], authenticate = false }",
            "attesters { authenticate = false }\nl2 { rpc_url = \"http://127.0.0.1:8546\" }",
        ] {
            let cfg: Config = fp_config::load_str(&format!("{REQUIRED}{source}\n")).unwrap();
            let err = cfg.attester_source().expect_err("must reject").to_string();
            assert!(err.contains("attesters.authenticate"), "the error names the flag: {err}");
        }
    }

    /// Both sources at once is a REJECTION naming both keys — never a silent preference.
    #[test]
    fn two_attester_sources_are_rejected_by_name() {
        let src = format!(
            "{REQUIRED}attesters {{ addresses = [\"0x7e5f4552091a69125d5dfcb7b8c2659029395bdf\"] }}\n\
             l2 {{ rpc_url = \"http://127.0.0.1:8546\" }}\n"
        );
        let cfg: Config = fp_config::load_str(&src).unwrap();
        let err = cfg.attester_source().expect_err("must reject").to_string();
        assert!(err.contains("l2 {"), "the error names `l2 {{ }}`: {err}");
        assert!(
            err.contains("attesters.addresses"),
            "the error names the list: {err}"
        );
    }

    /// An unusable `l2 { }` fails the LOAD, not the first poll — and the message names the
    /// key an operator has to fix.
    #[test]
    fn an_unusable_l2_section_fails_the_load() {
        for (body, expected) in [
            (r#"rpc_url = "ws://127.0.0.1:8546""#, "l2.rpc_url"),
            (
                r#"rpc_url = "http://127.0.0.1:8546", poll_secs = 0"#,
                "l2.poll_secs",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", poll_secs = 30, max_stale_secs = 30"#,
                "l2.max_stale_secs",
            ),
        ] {
            let cfg: Config = fp_config::load_str(&format!("{REQUIRED}l2 {{ {body} }}\n")).unwrap();
            let err = cfg.attester_source().expect_err("must reject").to_string();
            assert!(err.contains(expected), "expected `{expected}`, got: {err}");
        }
    }

    /// The reference (`--print-default-config` output) is one of the two places a default
    /// lives — the other is a serde attribute. Pin them to each other so neither can drift:
    /// a config parsed WITH the reference layer and one parsed with serde defaults alone
    /// must be equal, and the printed reference fed back through the loader AS a user
    /// config must be a no-op override.
    #[test]
    fn reference_defaults_match_the_serde_defaults() {
        let eff: Config =
            fp_config::load_str_with_defaults(REQUIRED, DEFAULT_CONFIG).expect("layered config");
        let bare: Config = fp_config::load_str(REQUIRED).expect("bare config");
        assert_eq!(
            eff, bare,
            "a reference default drifted from its serde attribute"
        );

        // Mode-selecting shapes must survive the layer untouched: no active `mesh { }`
        // (presence would flip every config to mesh mode), no active `l2 { }` (presence
        // would put every config on the L2 attester source, boot gate and all), and no
        // active seed scalar (each is rejected by name beside an operator's `mesh { }`
        // block).
        assert!(
            eff.l2.is_none(),
            "the reference must never activate `l2 {{ }}`"
        );
        assert!(
            eff.mesh.is_none(),
            "the reference must never activate `mesh {{ }}`"
        );
        let mesh: Config = fp_config::load_str_with_defaults(&mesh_doc("", ""), DEFAULT_CONFIG)
            .expect("a mesh-mode config still parses over the reference layer");
        mesh.mode()
            .expect("the reference must not inject seed scalars beside `mesh {{ }}`");

        // The printed reference, fed back through the loader AS a user config, must be a
        // pure default set — its active values are exactly the layer underneath.
        let roundtrip: Config = fp_config::load_str_with_defaults(
            &format!("{DEFAULT_CONFIG}\n{REQUIRED}"),
            DEFAULT_CONFIG,
        )
        .expect("the printed reference must parse as a user config");
        assert_eq!(
            roundtrip, eff,
            "the printed reference is not a pure default set"
        );
    }

    /// The layer's merge direction: a user value wins over the reference, and the rest of
    /// the section still fills from it (deep merge, not section replacement).
    #[test]
    fn a_user_value_overrides_the_reference_and_the_rest_still_fills() {
        let src = format!("{REQUIRED}committee {{ combine_timeout_ms = 1234 }}\n");
        let cfg: Config =
            fp_config::load_str_with_defaults(&src, DEFAULT_CONFIG).expect("layered config");
        assert_eq!(
            cfg.committee.combine_timeout_ms, 1234,
            "the user file must win"
        );
        assert_eq!(
            cfg.committee.dkg_phase_timeout_secs, 5,
            "siblings fill from the reference"
        );
        assert_eq!(
            cfg.log.level, "info",
            "an omitted section fills from the reference"
        );
    }

    /// Every field of the config surface must appear in the reference — an option added to
    /// a struct without documenting it there fails the build.
    #[test]
    fn reference_documents_every_field() {
        const FIELDS: &[&str] = &[
            // node { … }
            "index",
            "seed",
            "size",
            "base_port",
            "light_nodes",
            // mesh { … } (+ peer entries) — documentation-only, commented out
            "listen",
            "private_key_file",
            "committee_peers",
            "light_peers",
            "directory_server",
            "profile",
            "allow_private_ips",
            "bypass_ip_check",
            "handshakes_per_ip_per_sec",
            "handshakes_per_subnet_per_sec",
            "peer_connection_cooldown_secs",
            "public_key",
            "address",
            "egress",
            // committee { … }
            "combine_timeout_ms",
            "dkg_phase_timeout_secs",
            "boot_agreement_timeout_secs",
            "reshare_agreement_timeout_secs",
            "directory_fetch_attempts",
            "directory_fetch_timeout_secs",
            "directory_refresh_secs",
            // dedup { … }
            "enabled",
            "genesis_secs",
            "epoch_len_secs",
            "blocks_per_epoch",
            "reshare_interval_blocks",
            "rollover_lead_days",
            "active_generations",
            // fingerprint / attesters / grpc / log
            "financial_institution_id_schemes",
            "addresses",
            "level",
            // l2 { … } — documentation-only, commented out (presence selects the source)
            "rpc_url",
            "poll_secs",
            "max_stale_secs",
            "boot_wait_secs",
        ];
        for f in FIELDS {
            assert!(
                DEFAULT_CONFIG.contains(f),
                "the reference config does not document `{f}`"
            );
        }
    }
}
