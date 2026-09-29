//! Shared, HOCON-parsed configuration for the FS binaries.
//!
//! Both binaries — `node-full` and `node-light` — share the bin crate's single
//! top-level `Config` (`node { }` identity, `committee { }` timing, plus the sections
//! defined here: `dedup { }`, `fingerprint { }`, `grpc { }`, `log { }`). Everything
//! reusable (the dedup / FS-consensus knobs, the accepted financial-institution identifier schemes, the
//! attester source — `attesters { }` or `l2 { }` — the gRPC listener, the log level) lives in this
//! crate, and both binaries load via [`load`] (HOCON, not TOML).

use std::net::SocketAddr;

use serde::de::DeserializeOwned;
use serde::Deserialize;

use fp_canonical::{SchemePolicy, DEFAULT_SCHEMES};

/// The dedup + FS-consensus plane knobs (shared by both binaries).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DedupConfig {
    /// Expose the dedup gRPC surface (Claim / Seal). The unified FS engine runs regardless
    /// (it carries the DKG agreement + epoch lifecycle); this only gates the client-facing
    /// dedup calls. Defaults **off** — a node is compute-only until dedup is opted in.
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

/// The SRA-facing canonicalization policy (`fingerprint { … }`), applied by both the
/// v1 compute and v2 dedup/seal services.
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

/// A statically provisioned attester set (`attesters { addresses = [...] }`) — for
/// **compute-only and dev deployments**; a sealing node reads L2 ([`L2Config`]).
///
/// An attester is one per SRA infrastructure: the organisation's secp256k1 wallet key, named
/// by its **Ethereum address**. The set of record is L2's `AttesterRegistry`, and a node that
/// configures `l2 { }` reads it there; this list is the same set written down by hand, which
/// changes only where it comes from — never the check the front door performs (recover the
/// signer of a seal request, require the recovered address to be listed and to equal the one
/// the request declares). What it cannot express is **suspension**: a list has no way to say
/// "registered, but not right now", so a revocation here is an edit plus a restart.
///
/// **Mutually exclusive with `l2 { }`** — one node cannot have two answers to who may seal.
///
/// **Empty (the default) means no seals are accepted at all.** A node that was never told its
/// attesters cannot authenticate one, and failing open on a missing section would silently turn
/// an authenticated surface into an unauthenticated one. A compute-only deployment wants
/// exactly this; a sealing node configures `l2 { }` (or, off-chain, lists its attesters here).
///
/// **`authenticate = false` switches the check off** — for a dev deployment whose client cannot
/// sign. It must be the explicit, lone setting: it is rejected next to `l2 { }` or a non-empty
/// list, so a config cannot both name attesters and ignore them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestersConfig {
    /// The accepted attester addresses, as 20-byte hex — with or without the `0x` prefix, in
    /// any case (they are compared as bytes; EIP-55 checksums are neither required nor
    /// verified). Every node of a network should carry the same list.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Whether `SealBatch` authenticates its attester at all (default `true`). `false` skips
    /// the signature recovery AND the registry check: the request's declared `attester` is
    /// recorded as-is and `attester_sig` is ignored. **Dev only** — every seal is anonymous.
    #[serde(default = "AttestersConfig::default_authenticate")]
    pub authenticate: bool,
}

impl Default for AttestersConfig {
    fn default() -> Self {
        Self {
            addresses: Vec::new(),
            authenticate: true,
        }
    }
}

impl AttestersConfig {
    fn default_authenticate() -> bool {
        true
    }

    /// The parsed 20-byte addresses, or an error naming the offending entry.
    ///
    /// Validated at startup so a mistyped address is a boot failure rather than a seal that is
    /// refused in production for a reason nobody can see. Duplicates are refused too: a list
    /// that names one attester twice is a config someone edited without reading, and silently
    /// deduplicating it would hide that.
    pub fn addresses(&self) -> anyhow::Result<Vec<[u8; 20]>> {
        let mut out = Vec::with_capacity(self.addresses.len());
        for entry in &self.addresses {
            let hex = entry
                .strip_prefix("0x")
                .or_else(|| entry.strip_prefix("0X"))
                .unwrap_or(entry);
            let bytes = hex::decode(hex)
                .map_err(|e| anyhow::anyhow!("attesters.addresses: `{entry}` is not hex ({e})"))?;
            let address: [u8; 20] = bytes.try_into().map_err(|_| {
                anyhow::anyhow!("attesters.addresses: `{entry}` is not a 20-byte address")
            })?;
            if out.contains(&address) {
                anyhow::bail!("attesters.addresses: `{entry}` is listed twice");
            }
            out.push(address);
        }
        Ok(out)
    }
}

/// The L2 attester-registry read (`l2 { rpc_url = "…", … }`) — **the** source of the
/// attester set for a sealing node.
///
/// The co-located PSO L2 node exposes its finalized `AttesterRegistry` over JSON-RPC on its
/// attester port (`attesters_snapshot`); this node polls it, keeps a snapshot, and answers
/// the seal path's membership test from that (`fp_l2::L2AttesterRegistry`).
///
/// **The presence of this section selects the L2 source**, and it is mutually exclusive with
/// a non-empty [`AttestersConfig::addresses`] — one node cannot have two answers to "who may
/// seal here". The binary rejects a config carrying both, naming both keys.
///
/// Every value is validated at load ([`Self::validate`]), so a typo is a boot failure and
/// never a production seal refused for a reason invisible from the config file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct L2Config {
    /// REQUIRED. The L2 node's attester JSON-RPC endpoint — `http://127.0.0.1:8546` for the
    /// co-located node. Must be an `http`/`https` URL with a host.
    pub rpc_url: String,
    /// How often to call `attesters_snapshot`, in seconds (default 5, minimum 1). This is
    /// the worst-case lag between an L2 revocation and this node refusing that attester.
    #[serde(default = "L2Config::default_poll_secs")]
    pub poll_secs: u64,
    /// How old the installed snapshot may be and still admit anyone, in seconds (default
    /// 600). Past it the node **admits nobody** — a registry that keeps honouring an
    /// attester L2 revoked ten minutes ago is worse than one that refuses everyone, because
    /// the revocation is the urgent half of the set. Must be greater than `poll_secs`, so a
    /// single slow poll cannot age the snapshot out.
    #[serde(default = "L2Config::default_max_stale_secs")]
    pub max_stale_secs: u64,
    /// How long the boot waits for the FIRST snapshot, in seconds (default 30). None in that
    /// window ⇒ the node refuses to start, rather than coming up healthy and answering
    /// `PERMISSION_DENIED` to every seal. `0` means "do not wait at all", which only makes
    /// sense against an L2 node that is already serving.
    #[serde(default = "L2Config::default_boot_wait_secs")]
    pub boot_wait_secs: u64,
}

impl L2Config {
    /// Poll cadence in seconds (default `5`).
    fn default_poll_secs() -> u64 {
        5
    }
    /// Staleness horizon in seconds (default `600`).
    fn default_max_stale_secs() -> u64 {
        600
    }
    /// Boot wait for the first snapshot in seconds (default `30`).
    fn default_boot_wait_secs() -> u64 {
        30
    }

    /// Reject an unusable section at load — an `rpc_url` that is not an http(s) URL, a poll
    /// cadence of zero (a hot loop against the L2 node), or a staleness horizon at or below
    /// the cadence (one slow poll would then age the snapshot out and stop every seal).
    pub fn validate(&self) -> anyhow::Result<()> {
        let url = url::Url::parse(&self.rpc_url)
            .map_err(|e| anyhow::anyhow!("l2.rpc_url: `{}` is not a URL ({e})", self.rpc_url))?;
        if !matches!(url.scheme(), "http" | "https") {
            anyhow::bail!(
                "l2.rpc_url: `{}` must be an http or https URL (got scheme `{}`)",
                self.rpc_url,
                url.scheme()
            );
        }
        if url.host().is_none() {
            anyhow::bail!("l2.rpc_url: `{}` has no host", self.rpc_url);
        }
        if self.poll_secs < 1 {
            anyhow::bail!("l2.poll_secs must be at least 1 (got {})", self.poll_secs);
        }
        if self.max_stale_secs <= self.poll_secs {
            anyhow::bail!(
                "l2.max_stale_secs ({}) must be greater than l2.poll_secs ({}) — otherwise one \
                 slow poll ages the snapshot out and every seal is refused",
                self.max_stale_secs,
                self.poll_secs
            );
        }
        Ok(())
    }

    /// The poll cadence.
    pub fn poll(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.poll_secs)
    }

    /// The staleness horizon.
    pub fn max_stale(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.max_stale_secs)
    }

    /// The boot wait for the first snapshot.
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
        attesters: AttestersConfig,
        #[serde(default)]
        l2: Option<L2Config>,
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

    /// `attesters { addresses = [...] }` parses hex with or without `0x`, in any case, and an
    /// omitted section means NO attesters — a node that cannot name its attesters accepts no
    /// seals rather than accepting everyone.
    #[test]
    fn hocon_attester_addresses() {
        let src = r#"
            grpc { listen = "0.0.0.0:1" }
            attesters { addresses = [
              "0x7e5f4552091a69125d5dfcb7b8c2659029395bdf",
              "2B5AD5C4795C026514F8317C7A215E218DCCD6CF",
            ] }
        "#;
        let s: Sample = load_str(src).unwrap();
        let parsed = s.attesters.addresses().expect("valid addresses");
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            hex::encode(parsed[0]),
            "7e5f4552091a69125d5dfcb7b8c2659029395bdf",
            "0x stripped"
        );
        assert_eq!(
            hex::encode(parsed[1]),
            "2b5ad5c4795c026514f8317c7a215e218dccd6cf",
            "case-insensitive"
        );

        let none: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(
            none.attesters.addresses.is_empty(),
            "no section ⇒ no attesters"
        );
        assert!(none.attesters.addresses().unwrap().is_empty());
    }

    /// A malformed or repeated address is a config error naming the offending entry — at
    /// startup, not at the first refused seal.
    #[test]
    fn bad_attester_addresses_are_errors() {
        let cases = [
            (
                r#"["0xzz5f4552091a69125d5dfcb7b8c2659029395bdf"]"#,
                "not hex",
            ),
            (
                r#"["0x7e5f4552091a69125d5dfcb7b8c2659029395b"]"#,
                "not a 20-byte address",
            ),
            (
                r#"["0x7e5f4552091a69125d5dfcb7b8c2659029395bdfaa"]"#,
                "not a 20-byte address",
            ),
            (
                r#"["0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", "7E5F4552091A69125D5DFCB7B8C2659029395BDF"]"#,
                "listed twice",
            ),
        ];
        for (addresses, expected) in cases {
            let src = format!(
                r#"grpc {{ listen = "0.0.0.0:1" }}, attesters {{ addresses = {addresses} }}"#
            );
            let s: Sample = load_str(&src).unwrap();
            let err = s
                .attesters
                .addresses()
                .expect_err("must reject")
                .to_string();
            assert!(
                err.contains("attesters.addresses"),
                "error should name the key, got: {err}"
            );
            assert!(
                err.contains(expected),
                "error should say `{expected}`, got: {err}"
            );
        }
    }

    /// `l2 { }` parses, defaults every knob but `rpc_url`, and is ABSENT unless written —
    /// its presence is what selects the L2 attester source.
    #[test]
    fn hocon_l2_section() {
        let s: Sample =
            load_str(r#"grpc { listen = "0.0.0.0:1" }, l2 { rpc_url = "http://127.0.0.1:8546" }"#)
                .unwrap();
        let l2 = s.l2.expect("the section is present");
        assert_eq!(l2.rpc_url, "http://127.0.0.1:8546");
        assert_eq!(l2.poll_secs, 5);
        assert_eq!(l2.max_stale_secs, 600);
        assert_eq!(l2.boot_wait_secs, 30);
        assert_eq!(l2.poll(), std::time::Duration::from_secs(5));
        assert_eq!(l2.max_stale(), std::time::Duration::from_secs(600));
        assert_eq!(l2.boot_wait(), std::time::Duration::from_secs(30));
        l2.validate().expect("the default shape is valid");

        let overridden: Sample = load_str(
            r#"grpc { listen = "0.0.0.0:1" }
               l2 { rpc_url = "https://l2.example.net/rpc", poll_secs = 2, max_stale_secs = 60, boot_wait_secs = 5 }"#,
        )
        .unwrap();
        let l2 = overridden.l2.expect("present");
        assert_eq!(
            (l2.poll_secs, l2.max_stale_secs, l2.boot_wait_secs),
            (2, 60, 5)
        );
        l2.validate().expect("valid");

        let none: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(none.l2.is_none(), "no section ⇒ no L2 source");
    }

    /// Every rejected `l2 { }` shape names the key it rejected — at load, not at the first
    /// poll.
    #[test]
    fn bad_l2_settings_are_errors() {
        let cases = [
            (r#"rpc_url = "ws://127.0.0.1:8546""#, "l2.rpc_url"),
            (r#"rpc_url = "127.0.0.1:8546""#, "l2.rpc_url"),
            (r#"rpc_url = "http://""#, "l2.rpc_url"),
            (
                r#"rpc_url = "http://127.0.0.1:8546", poll_secs = 0"#,
                "l2.poll_secs",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", poll_secs = 60, max_stale_secs = 60"#,
                "l2.max_stale_secs",
            ),
            (
                r#"rpc_url = "http://127.0.0.1:8546", poll_secs = 60, max_stale_secs = 30"#,
                "l2.max_stale_secs",
            ),
        ];
        for (body, expected) in cases {
            let src = format!(r#"grpc {{ listen = "0.0.0.0:1" }}, l2 {{ {body} }}"#);
            let s: Sample = load_str(&src).unwrap_or_else(|e| panic!("{body} should parse: {e}"));
            let err =
                s.l2.expect("present")
                    .validate()
                    .expect_err("must reject")
                    .to_string();
            assert!(
                err.contains(expected),
                "error should name `{expected}`, got: {err}"
            );
        }
    }

    /// An unknown key inside `l2 { }` is refused (`deny_unknown_fields`) — a mistyped knob
    /// must not silently keep its default.
    #[test]
    fn an_unknown_l2_key_is_refused() {
        let err = load_str::<Sample>(
            r#"grpc { listen = "0.0.0.0:1" }, l2 { rpc_url = "http://127.0.0.1:8546", pol_secs = 2 }"#,
        )
        .expect_err("must reject")
        .to_string();
        assert!(
            err.contains("pol_secs"),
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
            AttestersConfig::default().addresses.is_empty(),
            "no attesters unless configured"
        );
        assert!(
            AttestersConfig::default().authenticate,
            "seals are authenticated unless switched off"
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
