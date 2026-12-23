//! Shared, HOCON-parsed configuration for the FS binaries.
//!
//! `node-full` reads the bin crate's single
//! top-level `Config` (`node { }` identity, `committee { }` timing, plus the sections
//! defined here: `dedup { }`, `fingerprint { }`, `grpc { }`, `log { }`). Everything
//! reusable (the dedup / FS-consensus knobs, the accepted financial-institution identifier schemes, the
//! enclave check — `enclaves { }` and `outbe_bdp_registry { }` — the gRPC listener, the log level) lives in this
//! crate, and the node loads via [`load`] (HOCON, not TOML).

use std::net::SocketAddr;

use serde::de::DeserializeOwned;
use serde::Deserialize;

use fp_canonical::{SchemePolicy, DEFAULT_SCHEMES};

/// The dedup + FS-consensus plane knobs (shared cluster-wide).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DedupConfig {
    /// Serve evaluations, claims and seals. The unified FS engine runs regardless
    /// (it carries the DKG agreement + epoch lifecycle); this only gates the client-facing
    /// calls. Defaults **off** — they answer `FAILED_PRECONDITION` until it is set.
    #[serde(default)]
    pub enabled: bool,
    /// UTC seconds at consensus genesis — epoch 0 / day 0 open here. **Consensus-binding**:
    /// it stamps the genesis block's timestamp and is folded into the genesis digest, so
    /// every node of a deployment must share it (a mismatched node cannot join). Operators
    /// must set it to the real launch instant; it also anchors the gRPC settlement→epoch
    /// mapping.
    #[serde(default)]
    pub genesis_secs: u64,
    /// Key-epoch length in seconds (default 604 800 = 7 real days). **Consensus-binding**
    /// like `genesis_secs` (folded into the genesis digest). Must be a positive multiple of
    /// 7 — the calendar's day is `epoch_len_secs / 7`. Non-default values are a test lever
    /// (compressed calendars for e2e); every party of a deployment must share it.
    #[serde(default = "DedupConfig::default_epoch_len_secs")]
    pub epoch_len_secs: u64,
    /// Marshal/cert epoch length in blocks (the `FixedEpocher` window).
    #[serde(default = "DedupConfig::default_blocks_per_epoch")]
    pub blocks_per_epoch: u64,
    /// Proactive-reshare cadence in blocks (`0` = disabled). Every `R` blocks the committee
    /// reshares (same `k_e` / `PK_e`, refreshed `Y_i`) → a new generation.
    #[serde(default)]
    pub reshare_interval_blocks: u64,
    /// How many days BEFORE an epoch's `opens_day` its rollover DKG runs (a fresh `k_{e+1}`
    /// for the next settlement week, finalized + installed Pending so it flips Live exactly
    /// at the boundary). `0` = **kill switch**: no automatic rollover, the pre-rollover
    /// single-epoch behavior. The trigger is a pure function of the finalized block's
    /// consensus timestamp through the deployment calendar — never a node's wall clock.
    #[serde(default = "DedupConfig::default_rollover_lead_days")]
    pub rollover_lead_days: u64,
    /// How many reshare generations to keep live concurrently (`≥ 1`). Aligns the directory
    /// (`keep_generations`), the node share-ring, and the gateway's pinned-generation window.
    #[serde(default = "DedupConfig::default_active_generations")]
    pub active_generations: u32,
}

impl DedupConfig {
    /// Key-epoch length in seconds (default 7 real days).
    fn default_epoch_len_secs() -> u64 {
        fp_canonical::EPOCH_LEN_DAYS as u64 * fp_canonical::SECS_PER_DAY
    }

    /// The deployment [`fp_canonical::Calendar`] these settings describe. Errors when
    /// `epoch_len_secs` is not a positive multiple of 7 (the day length would not be whole).
    pub fn calendar(&self) -> Result<fp_canonical::Calendar, String> {
        let l = fp_canonical::EPOCH_LEN_DAYS as u64;
        if self.epoch_len_secs == 0 || !self.epoch_len_secs.is_multiple_of(l) {
            return Err(format!(
                "dedup.epoch_len_secs must be a positive multiple of {l} (got {})",
                self.epoch_len_secs
            ));
        }
        Ok(fp_canonical::Calendar::new(
            self.genesis_secs,
            self.epoch_len_secs / l,
        ))
    }
    /// Blocks per marshal epoch (default `1_000_000`).
    fn default_blocks_per_epoch() -> u64 {
        1_000_000
    }
    /// Live reshare generations retained (default `3`).
    fn default_active_generations() -> u32 {
        3
    }
    /// Days of rollover lead before an epoch opens (default `2`; `0` disables rollover).
    fn default_rollover_lead_days() -> u64 {
        2
    }
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            genesis_secs: 0,
            epoch_len_secs: Self::default_epoch_len_secs(),
            blocks_per_epoch: Self::default_blocks_per_epoch(),
            reshare_interval_blocks: 0,
            rollover_lead_days: Self::default_rollover_lead_days(),
            active_generations: Self::default_active_generations(),
        }
    }
}

/// The SRA-facing canonicalization policy (`fingerprint { … }`), applied to the raw
/// `ComputeBatchFingerprint` page.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintConfig {
    /// Bank-identifier schemes accepted as fingerprintable — the `{scheme}` half of a
    /// `{scheme}:{value}` identifier (spec-0001 §4.1). Anything else takes the exception
    /// path. Defaults to [`DEFAULT_SCHEMES`] (`dbc`, `aba`).
    ///
    /// **Every node on a network MUST carry the same list**: it gates what enters
    /// `canonical(tx)`, so a mismatch silently splits one bank across dedup buckets
    /// rather than failing loudly.
    #[serde(default = "FingerprintConfig::default_financial_institution_id_schemes")]
    pub financial_institution_id_schemes: Vec<String>,
}

impl Default for FingerprintConfig {
    fn default() -> Self {
        Self {
            financial_institution_id_schemes: Self::default_financial_institution_id_schemes(),
        }
    }
}

impl FingerprintConfig {
    /// Default accepted financial-institution identifier schemes ([`DEFAULT_SCHEMES`] —
    /// `dbc`, `aba`).
    fn default_financial_institution_id_schemes() -> Vec<String> {
        DEFAULT_SCHEMES.iter().map(|s| s.to_string()).collect()
    }

    /// The validated [`SchemePolicy`] — errors on an empty list or a malformed entry, so
    /// a mistyped config fails at startup instead of rejecting every transaction.
    pub fn scheme_policy(&self) -> anyhow::Result<SchemePolicy> {
        SchemePolicy::new(&self.financial_institution_id_schemes)
            .map_err(|e| anyhow::anyhow!("fingerprint.financial_institution_id_schemes: {e}"))
    }
}

/// Whether claim pages and seals are authenticated (`enclaves { authenticate = … }`).
///
/// Both writes on the v2 surface are signed by a BDP enclave, and a node checks each one
/// against Outbe's `BdpEnclaveRegistry` (`outbe_bdp_registry { }`): the signature must verify under the request's
/// `enclave_pk`, and that key must be an active deployment of the attester the request
/// declares. There is no config-listed set of enclaves — a key written into a config file would
/// skip every check Outbe makes (the SEV-SNP report, the measurement allowlist, the TCB floor,
/// revoked chips) and could only be revoked by editing every node.
///
/// **Authenticated (the default) and no `outbe_bdp_registry { }` means no claim or seal is accepted at all.**
/// A node that was never told where its enclaves come from cannot authenticate one, and
/// failing open on a missing section would silently turn an authenticated surface into an
/// unauthenticated one.
///
/// **`authenticate = false` switches the check off** — for a dev deployment whose client is no
/// enclave. It is rejected next to `outbe_bdp_registry { }`, so a config cannot both name a source and ignore
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnclavesConfig {
    /// Whether claims and seals are authenticated at all (default `true`). `false` skips the
    /// signatures AND the registry: a seal's declared `attester` is recorded as-is and a claim
    /// page's identity fields are ignored. **Dev only** — every write is anonymous.
    #[serde(default = "EnclavesConfig::default_authenticate")]
    pub authenticate: bool,
}

impl Default for EnclavesConfig {
    fn default() -> Self {
        Self { authenticate: true }
    }
}

impl EnclavesConfig {
    fn default_authenticate() -> bool {
        true
    }
}

/// The Outbe BDP enclave-registry read (`outbe_bdp_registry { rpc_url = "…", … }`) — **the** source of the enclave
/// check for an authenticating node.
///
/// The co-located Outbe Chain node serves its finalized state over JSON-RPC; this node looks each
/// enclave key a request names up in the `BdpEnclaveRegistry` contract (`getDeployment` +
/// `isActive`, both at the latest finalized block) and caches the answer per key
/// (`fp_outbe::OutbeBdpEnclaveRegistry`).
///
/// Every value is validated at load ([`Self::validate`]), so a typo is a boot failure and
/// never a production request refused for a reason invisible from the config file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutbeBdpRegistryConfig {
    /// REQUIRED. The Outbe node's JSON-RPC endpoint (e.g. `http://127.0.0.1:8545` for the
    /// co-located node), which serves `eth_getBlockByNumber` and `eth_call` against the Outbe
    /// native precompiles. Must be an `http`/`https` URL with a host.
    pub rpc_url: String,
    /// The `BdpEnclaveRegistry` contract address, 20-byte hex with or without `0x` (default
    /// `0x000000000000000000000000000000000000ee17`, the Outbe native precompile).
    #[serde(
        default = "OutbeBdpRegistryConfig::default_bdp_enclave_registry",
        alias = "enclave_registry"
    )]
    pub bdp_enclave_registry: String,
    /// How long one key's answer is served before it is re-read, in seconds (default 5,
    /// minimum 1). This is the worst-case lag between an Outbe revocation and this node refusing
    /// that enclave. An unknown key is never cached, so a new registration is seen at once.
    #[serde(default = "OutbeBdpRegistryConfig::default_cache_secs")]
    pub cache_secs: u64,
    /// How old a cached answer may be and still be served while Outbe cannot be read, in seconds
    /// (default 600). Past it the answer is **unavailable** (`UNAVAILABLE`, retryable) rather
    /// than a guess — a node that keeps honouring a deployment Outbe revoked ten minutes ago is
    /// worse than one that asks its callers to retry. Must be greater than `cache_secs`.
    #[serde(default = "OutbeBdpRegistryConfig::default_max_stale_secs")]
    pub max_stale_secs: u64,
    /// How long the boot waits for Outbe to answer a probe (a finalized block, and the registry
    /// contract at the configured address), in seconds (default 30). No answer in that window
    /// ⇒ the node refuses to start, rather than coming up healthy and answering `UNAVAILABLE`
    /// to every claim and seal. `0` means "probe once", which only makes sense against an Outbe
    /// node that is already serving.
    #[serde(default = "OutbeBdpRegistryConfig::default_boot_wait_secs")]
    pub boot_wait_secs: u64,
}

impl OutbeBdpRegistryConfig {
    /// The Outbe `BdpEnclaveRegistry` native precompile.
    fn default_bdp_enclave_registry() -> String {
        "0x000000000000000000000000000000000000ee17".to_string()
    }
    /// Cache lifetime in seconds (default `5`).
    fn default_cache_secs() -> u64 {
        5
    }
    /// Staleness horizon in seconds (default `600`).
    fn default_max_stale_secs() -> u64 {
        600
    }
    /// Boot wait for the first successful probe in seconds (default `30`).
    fn default_boot_wait_secs() -> u64 {
        30
    }

    /// Reject an unusable section at load — an `rpc_url` that is not an http(s) URL, a
    /// registry address that is not 20 bytes of hex, a cache lifetime of zero (a read of Outbe
    /// on every request), or a staleness horizon at or below the cache lifetime.
    pub fn validate(&self) -> anyhow::Result<()> {
        let url = url::Url::parse(&self.rpc_url).map_err(|e| {
            anyhow::anyhow!(
                "outbe_bdp_registry.rpc_url: `{}` is not a URL ({e})",
                self.rpc_url
            )
        })?;
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!(
                "outbe_bdp_registry.rpc_url: `{}` must be an http or https URL (got scheme `{}`)",
                self.rpc_url,
                url.scheme()
            );
        }
        if url.host().is_none() {
            anyhow::bail!("outbe_bdp_registry.rpc_url: `{}` has no host", self.rpc_url);
        }
        self.bdp_enclave_registry_address()?;
        if self.cache_secs < 1 {
            anyhow::bail!(
                "outbe_bdp_registry.cache_secs must be at least 1 (got {})",
                self.cache_secs
            );
        }
        if self.max_stale_secs <= self.cache_secs {
            anyhow::bail!(
                "outbe_bdp_registry.max_stale_secs ({}) must be greater than outbe_bdp_registry.cache_secs ({}) — otherwise an \
                 Outbe outage makes every cached answer unusable the moment it is due for a re-read",
                self.max_stale_secs,
                self.cache_secs
            );
        }
        Ok(())
    }

    /// The parsed `bdp_enclave_registry` address. Compared as bytes; an EIP-55 checksum is neither
    /// required nor verified.
    pub fn bdp_enclave_registry_address(&self) -> anyhow::Result<[u8; 20]> {
        let entry = &self.bdp_enclave_registry;
        let digits = entry
            .strip_prefix("0x")
            .or_else(|| entry.strip_prefix("0X"))
            .unwrap_or(entry);
        let bytes = hex::decode(digits).map_err(|e| {
            anyhow::anyhow!("outbe_bdp_registry.bdp_enclave_registry: `{entry}` is not hex ({e})")
        })?;
        bytes.try_into().map_err(|_| {
            anyhow::anyhow!(
                "outbe_bdp_registry.bdp_enclave_registry: `{entry}` is not a 20-byte address"
            )
        })
    }

    /// The cache lifetime.
    pub fn cache_ttl(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.cache_secs)
    }

    /// The staleness horizon.
    pub fn max_stale(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.max_stale_secs)
    }

    /// The boot wait for the first successful probe.
    pub fn boot_wait(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.boot_wait_secs)
    }
}

/// The gRPC front-door listener.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcConfig {
    /// `host:port` the `FingerprintService` binds.
    pub listen: SocketAddr,
    /// Optional `host:port` for the TLS 1.3 mutually-authenticated BDP listener (`fp-authorization`).
    #[serde(default)]
    pub tls_listen: Option<SocketAddr>,
}

/// Outbe Chain contracts configuration (`outbe { ... }`): `BdpEnclaveRegistry` (`0x...EE17`),
/// `FsCommitteeRegistry` (`0x...EE18`), and `FsSnapshot` (`0x...EE19`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutbeConfig {
    /// Outbe JSON-RPC endpoint (`http://` or `https://`).
    pub rpc_url: String,
    /// Expected Outbe chain ID bound in BDP SNP `REPORT_DATA`.
    #[serde(default = "OutbeConfig::default_chain_id")]
    pub chain_id: u64,
    /// `IBdpEnclaveRegistry` contract address (default `0x000000000000000000000000000000000000EE17`).
    #[serde(
        default = "OutbeConfig::default_bdp_enclave_registry",
        alias = "enclave_registry"
    )]
    pub bdp_enclave_registry: String,
    /// `IFsCommitteeRegistry` contract address (default `0x000000000000000000000000000000000000EE18`).
    #[serde(default = "OutbeConfig::default_committee_registry")]
    pub committee_registry: String,
    /// `IFsSnapshot` contract address (default `0x000000000000000000000000000000000000EE19`).
    #[serde(default = "OutbeConfig::default_snapshot_contract")]
    pub snapshot_contract: String,
    /// Maximum age (in finalized Outbe blocks) accepted for a BDP SNP report block challenge.
    #[serde(default = "OutbeConfig::default_max_block_age")]
    pub max_block_age: u64,
    /// Cache TTL in seconds for `BdpEnclaveRegistry` and `FsCommitteeRegistry` reads.
    #[serde(default = "OutbeConfig::default_cache_secs")]
    pub cache_secs: u64,
    /// Maximum staleness horizon in seconds when Outbe RPC is unreachable.
    #[serde(default = "OutbeConfig::default_max_stale_secs")]
    pub max_stale_secs: u64,
}

impl OutbeConfig {
    fn default_chain_id() -> u64 {
        1
    }
    fn default_bdp_enclave_registry() -> String {
        "0x000000000000000000000000000000000000EE17".to_string()
    }
    fn default_committee_registry() -> String {
        "0x000000000000000000000000000000000000EE18".to_string()
    }
    fn default_snapshot_contract() -> String {
        "0x000000000000000000000000000000000000EE19".to_string()
    }
    fn default_max_block_age() -> u64 {
        128
    }
    fn default_cache_secs() -> u64 {
        5
    }
    fn default_max_stale_secs() -> u64 {
        600
    }

    fn parse_addr(field: &str, raw: &str) -> anyhow::Result<[u8; 20]> {
        let digits = raw
            .strip_prefix("0x")
            .or_else(|| raw.strip_prefix("0X"))
            .unwrap_or(raw);
        let bytes = hex::decode(digits)
            .map_err(|e| anyhow::anyhow!("outbe.{field}: `{raw}` is not hex ({e})"))?;
        bytes
            .try_into()
            .map_err(|_| anyhow::anyhow!("outbe.{field}: `{raw}` is not a 20-byte address"))
    }

    /// Parsed `BdpEnclaveRegistry` address.
    pub fn bdp_enclave_registry_address(&self) -> anyhow::Result<[u8; 20]> {
        Self::parse_addr("bdp_enclave_registry", &self.bdp_enclave_registry)
    }

    /// Parsed `FsCommitteeRegistry` address.
    pub fn committee_registry_address(&self) -> anyhow::Result<[u8; 20]> {
        Self::parse_addr("committee_registry", &self.committee_registry)
    }

    /// Parsed `FsSnapshot` address.
    pub fn snapshot_contract_address(&self) -> anyhow::Result<[u8; 20]> {
        Self::parse_addr("snapshot_contract", &self.snapshot_contract)
    }

    /// Validate URL, addresses, and cache/stale bounds.
    pub fn validate(&self) -> anyhow::Result<()> {
        let url = url::Url::parse(&self.rpc_url)
            .map_err(|e| anyhow::anyhow!("outbe.rpc_url: `{}` is not a URL ({e})", self.rpc_url))?;
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!("outbe.rpc_url must be http or https");
        }
        if url.host().is_none() {
            anyhow::bail!("outbe.rpc_url has no host");
        }
        self.bdp_enclave_registry_address()?;
        self.committee_registry_address()?;
        self.snapshot_contract_address()?;
        if self.cache_secs < 1 {
            anyhow::bail!("outbe.cache_secs must be at least 1");
        }
        if self.max_stale_secs <= self.cache_secs {
            anyhow::bail!("outbe.max_stale_secs must be greater than outbe.cache_secs");
        }
        Ok(())
    }
}

/// The Prometheus scrape listener.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// `host:port` serving `GET /metrics`.
    pub listen: SocketAddr,
}

/// Tracing verbosity.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// `error` | `warn` | `info` | `debug` | `trace`.
    #[serde(default = "LogConfig::default_level")]
    pub level: String,
}

impl LogConfig {
    /// Default log level (`info`).
    fn default_level() -> String {
        "info".to_string()
    }
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: Self::default_level(),
        }
    }
}

/// Parse the HOCON config file at `path` into `T` (any serde `Deserialize`). HOCON is a
/// superset of JSON — `key = value` and `section { ... }` blocks (note: NOT TOML's
/// `[section]` table headers, which HOCON reads as arrays).
pub fn load<T: DeserializeOwned>(path: &str) -> anyhow::Result<T> {
    let cfg = hocon::parse_file(std::path::Path::new(path))
        .map_err(|e| anyhow::anyhow!("read config {path}: {e}"))?;
    deserialize_qualified(&cfg).map_err(|e| anyhow::anyhow!("parse config {path}: {e}"))
}

/// Parse an in-memory HOCON string into `T` (for tests / embedded configs).
pub fn load_str<T: DeserializeOwned>(src: &str) -> anyhow::Result<T> {
    let cfg = hocon::parse(src).map_err(|e| anyhow::anyhow!("read config: {e}"))?;
    deserialize_qualified(&cfg).map_err(|e| anyhow::anyhow!("parse config: {e}"))
}

/// [`load`], with `defaults` (a HOCON string — an embedded reference config) layered
/// UNDERNEATH the user file: a deep object merge in which every user value wins and a
/// missing key is filled from `defaults`. Same organization as pso-chain-next's
/// `default.conf` layer.
pub fn load_with_defaults<T: DeserializeOwned>(path: &str, defaults: &str) -> anyhow::Result<T> {
    let user = hocon::parse_file(std::path::Path::new(path))
        .map_err(|e| anyhow::anyhow!("read config {path}: {e}"))?;
    deserialize_qualified(&user.with_fallback(&parse_defaults(defaults)?))
        .map_err(|e| anyhow::anyhow!("parse config {path}: {e}"))
}

/// [`load_str`] with the same defaults layer as [`load_with_defaults`].
pub fn load_str_with_defaults<T: DeserializeOwned>(src: &str, defaults: &str) -> anyhow::Result<T> {
    let user = hocon::parse(src).map_err(|e| anyhow::anyhow!("read config: {e}"))?;
    deserialize_qualified(&user.with_fallback(&parse_defaults(defaults)?))
        .map_err(|e| anyhow::anyhow!("parse config: {e}"))
}

/// The defaults layer is compiled in, so a parse failure is a build defect, not an
/// operator error — but surface it by name rather than panicking, since [`load`]'s
/// callers are binaries' top-level error paths.
fn parse_defaults(defaults: &str) -> anyhow::Result<hocon::Config> {
    hocon::parse(defaults).map_err(|e| anyhow::anyhow!("parse embedded defaults: {e}"))
}

/// Deserialize a parsed HOCON document with **path-qualified** errors: a failure names
/// the offending location (`mesh.committee_peers[0].egres: unknown field …`), not just
/// the leaf message. `Config::deserialize` reports only the leaf, and the root map is
/// crate-private, so the root object is rebuilt from the public `keys()`/`get()`
/// surface and the raw deserializer is wrapped in `serde_path_to_error`.
fn deserialize_qualified<T: DeserializeOwned>(cfg: &hocon::Config) -> Result<T, String> {
    let mut root = indexmap::IndexMap::new();
    for key in cfg.keys() {
        // `get` is a dot-separated path lookup, so a quoted top-level key containing a
        // literal dot is not addressable — refuse it rather than silently drop it.
        let value = cfg
            .get(key)
            .ok_or_else(|| {
                format!("top-level key `{key}` is not addressable (quoted dotted key?)")
            })?
            .clone();
        root.insert(key.to_string(), value);
    }
    let value = hocon::HoconValue::Object(root);
    serde_path_to_error::deserialize(hocon::serde::HoconDeserializer::new(&value))
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Deserialize)]
    struct Sample {
        #[serde(default)]
        dedup: DedupConfig,
        #[serde(default)]
        fingerprint: FingerprintConfig,
        #[serde(default)]
        enclaves: EnclavesConfig,
        #[serde(default, alias = "outbe_registry")]
        outbe_bdp_registry: Option<OutbeBdpRegistryConfig>,
        #[serde(default)]
        outbe: Option<OutbeConfig>,
        grpc: GrpcConfig,
        #[serde(default)]
        log: LogConfig,
    }

    /// HOCON parses `section { … }` blocks, `SocketAddr` strings, the new reshare knobs, and
    /// honors serde field/struct defaults for omitted keys/sections.
    #[test]
    fn hocon_sections_defaults_and_reshare_knobs() {
        let src = r#"
            grpc { listen = "127.0.0.1:50051" }
            dedup { enabled = true, genesis_secs = 1758628800, reshare_interval_blocks = 64, active_generations = 4, rollover_lead_days = 3 }
        "#;
        let s: Sample = load_str(src).unwrap();
        assert_eq!(s.grpc.listen.port(), 50051);
        assert!(s.dedup.enabled);
        assert_eq!(s.dedup.genesis_secs, 1_758_628_800);
        assert_eq!(s.dedup.reshare_interval_blocks, 64);
        assert_eq!(s.dedup.active_generations, 4);
        assert_eq!(s.dedup.rollover_lead_days, 3);
        // Field-level defaults honored for omitted dedup keys.
        assert_eq!(s.dedup.epoch_len_secs, 604_800);
        assert_eq!(s.dedup.blocks_per_epoch, 1_000_000);
        // Whole [log] section omitted → LogConfig::default().
        assert_eq!(s.log.level, "info");
    }

    /// `fingerprint.financial_institution_id_schemes` overrides the accepted set; an omitted section (or key)
    /// keeps the `dbc` + `aba` default.
    #[test]
    fn hocon_financial_institution_id_schemes() {
        let s: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }, fingerprint { financial_institution_id_schemes = ["dbc", "BIC"] }"#).unwrap();
        let policy = s.fingerprint.scheme_policy().unwrap();
        assert!(policy.accepts("bic"), "configured schemes are lowercased");
        assert!(
            !policy.accepts("aba"),
            "the default set is replaced, not extended"
        );

        let d: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert_eq!(
            d.fingerprint.financial_institution_id_schemes,
            ["dbc", "aba"]
        );
        let policy = d.fingerprint.scheme_policy().unwrap();
        assert!(policy.accepts("dbc") && policy.accepts("aba"));
    }

    /// An empty or malformed list is a config error, surfaced with the offending key.
    #[test]
    fn empty_financial_institution_id_schemes_is_an_error() {
        let s: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }, fingerprint { financial_institution_id_schemes = [] }"#).unwrap();
        let err = s.fingerprint.scheme_policy().unwrap_err().to_string();
        assert!(
            err.contains("fingerprint.financial_institution_id_schemes"),
            "error should name the key, got: {err}"
        );
    }

    /// `enclaves { }` holds one switch, on unless written off; the retired attester list is a
    /// load error rather than a silently ignored key.
    #[test]
    fn hocon_enclaves_section() {
        let none: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(
            none.enclaves.authenticate,
            "authenticated unless switched off"
        );
        let off: Sample =
            load_str(r#"grpc { listen = "0.0.0.0:1" }, enclaves { authenticate = false }"#)
                .unwrap();
        assert!(!off.enclaves.authenticate);
        let err = load_str::<Sample>(
            r#"grpc { listen = "0.0.0.0:1" }, enclaves { addresses = ["0x7e5f4552091a69125d5dfcb7b8c2659029395bdf"] }"#,
        )
        .expect_err("there is no config-listed source")
        .to_string();
        assert!(err.contains("addresses"), "names the key: {err}");
    }

    /// `outbe_bdp_registry { }` parses, defaults every knob but `rpc_url`, and is ABSENT unless written —
    /// its presence is what selects the Outbe enclave source. Legacy aliases (`outbe_registry`,
    /// `enclave_registry`) also parse cleanly.
    #[test]
    fn hocon_outbe_section() {
        let s: Sample = load_str(
            r#"grpc { listen = "0.0.0.0:1" }, outbe_bdp_registry { rpc_url = "http://127.0.0.1:8546" }"#,
        )
        .unwrap();
        let outbe_bdp_registry = s.outbe_bdp_registry.expect("the section is present");
        assert_eq!(outbe_bdp_registry.rpc_url, "http://127.0.0.1:8546");
        assert_eq!(
            outbe_bdp_registry
                .bdp_enclave_registry_address()
                .expect("default address"),
            [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xee, 0x17]
        );
        assert_eq!(outbe_bdp_registry.cache_secs, 5);
        assert_eq!(outbe_bdp_registry.max_stale_secs, 600);
        assert_eq!(outbe_bdp_registry.boot_wait_secs, 30);
        assert_eq!(
            outbe_bdp_registry.cache_ttl(),
            std::time::Duration::from_secs(5)
        );
        assert_eq!(
            outbe_bdp_registry.max_stale(),
            std::time::Duration::from_secs(600)
        );
        assert_eq!(
            outbe_bdp_registry.boot_wait(),
            std::time::Duration::from_secs(30)
        );
        outbe_bdp_registry
            .validate()
            .expect("the default shape is valid");

        let overridden: Sample = load_str(
            r#"grpc { listen = "0.0.0.0:1" }
               outbe_bdp_registry { rpc_url = "https://outbe.example.net/rpc", bdp_enclave_registry = "0xA7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7A7", cache_secs = 2, max_stale_secs = 60, boot_wait_secs = 5 }"#,
        )
        .unwrap();
        let outbe_bdp_registry = overridden.outbe_bdp_registry.expect("present");
        assert_eq!(
            (
                outbe_bdp_registry.cache_secs,
                outbe_bdp_registry.max_stale_secs,
                outbe_bdp_registry.boot_wait_secs
            ),
            (2, 60, 5)
        );
        assert_eq!(
            outbe_bdp_registry
                .bdp_enclave_registry_address()
                .expect("valid"),
            [0xA7; 20]
        );
        outbe_bdp_registry.validate().expect("valid");

        // Backward-compatible serde aliases: `outbe_registry` and `enclave_registry`.
        let legacy: Sample = load_str(
            r#"grpc { listen = "0.0.0.0:1" }
               outbe_registry { rpc_url = "https://outbe.example.net/rpc", enclave_registry = "0xB8B8B8B8B8B8B8B8B8B8B8B8B8B8B8B8B8B8B8B8" }
               outbe { rpc_url = "https://outbe.example.net/rpc", enclave_registry = "0xC9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9" }"#,
        )
        .unwrap();
        assert_eq!(
            legacy
                .outbe_bdp_registry
                .expect("alias")
                .bdp_enclave_registry_address()
                .expect("valid"),
            [0xB8; 20]
        );
        assert_eq!(
            legacy
                .outbe
                .expect("outbe")
                .bdp_enclave_registry_address()
                .expect("valid"),
            [0xC9; 20]
        );

        let none: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(
            none.outbe_bdp_registry.is_none(),
            "no section ⇒ no Outbe source"
        );
    }

    /// Every rejected `outbe_bdp_registry { }` shape names the key it rejected — at load, not at the first
    /// request.
    #[test]
    fn bad_outbe_settings_are_errors() {
        let cases = [
            (
                r#"rpc_url = "ws://127.0.0.1:8546""#,
                "outbe_bdp_registry.rpc_url",
            ),
            (
                r#"rpc_url = "127.0.0.1:8546""#,
                "outbe_bdp_registry.rpc_url",
            ),
            (r#"rpc_url = "http://""#, "outbe_bdp_registry.rpc_url"),
            (
                r#"rpc_url = "http://127.0.0.1:8546", cache_secs = 0"#,
                "outbe_bdp_registry.cache_secs",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", cache_secs = 60, max_stale_secs = 60"#,
                "outbe_bdp_registry.max_stale_secs",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", cache_secs = 60, max_stale_secs = 30"#,
                "outbe_bdp_registry.max_stale_secs",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", bdp_enclave_registry = "0x52""#,
                "outbe_bdp_registry.bdp_enclave_registry",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", bdp_enclave_registry = "nothex""#,
                "outbe_bdp_registry.bdp_enclave_registry",
            ),
        ];
        for (body, expected) in cases {
            let src =
                format!(r#"grpc {{ listen = "0.0.0.0:1" }}, outbe_bdp_registry {{ {body} }}"#);
            let s: Sample = load_str(&src).unwrap_or_else(|e| panic!("{body} should parse: {e}"));
            let err = s
                .outbe_bdp_registry
                .expect("present")
                .validate()
                .expect_err("must reject")
                .to_string();
            assert!(
                err.contains(expected),
                "error should name `{expected}`, got: {err}"
            );
        }
    }

    /// An unknown key inside `outbe_bdp_registry { }` is refused (`deny_unknown_fields`) — a mistyped knob
    /// must not silently keep its default, and the retired `poll_secs` (the attester-snapshot
    /// cadence) must not be read as if it still meant something.
    #[test]
    fn an_unknown_outbe_key_is_refused() {
        let err = load_str::<Sample>(
            r#"grpc { listen = "0.0.0.0:1" }, outbe_bdp_registry { rpc_url = "http://127.0.0.1:8546", poll_secs = 2 }"#,
        )
        .expect_err("must reject")
        .to_string();
        assert!(
            err.contains("poll_secs"),
            "the error names the offending key, got: {err}"
        );
    }

    /// Every default VALUE pinned on a default-constructed section — the config-default
    /// packing (free fns → associated fns) must not move a single number.
    #[test]
    fn default_constructed_sections_pin_every_value() {
        let dedup = DedupConfig::default();
        assert!(!dedup.enabled);
        assert_eq!(dedup.genesis_secs, 0);
        assert_eq!(dedup.epoch_len_secs, 604_800);
        assert_eq!(dedup.blocks_per_epoch, 1_000_000);
        assert_eq!(dedup.reshare_interval_blocks, 0);
        assert_eq!(dedup.rollover_lead_days, 2);
        assert_eq!(dedup.active_generations, 3);
        assert_eq!(
            FingerprintConfig::default().financial_institution_id_schemes,
            ["dbc", "aba"]
        );
        assert!(
            EnclavesConfig::default().authenticate,
            "claims and seals are authenticated unless switched off"
        );
        assert_eq!(LogConfig::default().level, "info");
    }

    /// An omitted `[dedup]` section falls back to `DedupConfig::default()` (dedup off, R off).
    #[test]
    fn hocon_omitted_dedup_is_default_off() {
        let s: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(!s.dedup.enabled);
        assert_eq!(s.dedup.reshare_interval_blocks, 0);
        assert_eq!(
            s.dedup.rollover_lead_days, 2,
            "rollover defaults ON with a 2-day lead"
        );
        assert_eq!(s.dedup.active_generations, 3);
    }
}
