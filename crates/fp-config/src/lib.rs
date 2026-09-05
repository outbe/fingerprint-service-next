//! Shared, HOCON-parsed configuration for the FS binaries.
//!
//! Both binaries — `node-full` and `node-light` — share the bin crate's single
//! top-level `Config` (`node { }` identity, `committee { }` timing, plus the sections
//! defined here: `dedup { }`, `fingerprint { }`, `grpc { }`, `log { }`). Everything
//! reusable (the dedup / FS-consensus knobs, the accepted financial-institution identifier schemes, the
//! accepted attester addresses, the gRPC listener, the log level) lives in this crate, and both
//! binaries load via [`load`] (HOCON, not TOML).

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
        Ok(fp_canonical::Calendar::new(self.genesis_secs, self.epoch_len_secs / l))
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
        Self { financial_institution_id_schemes: Self::default_financial_institution_id_schemes() }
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

/// The attesters this node accepts seals from (`attesters { addresses = [...] }`).
///
/// An attester is one per SRA infrastructure: the organisation's secp256k1 wallet key, named
/// by its **Ethereum address**. That address set is L2's `AttesterRegistry` to own; until the
/// L2 read exists in this repo the set is provisioned here, which changes where it comes from
/// and nothing about the check the front door performs (recover the signer of a seal request,
/// require the recovered address to be listed and to equal the one the request declares).
///
/// **Empty (the default) means no seals are accepted at all.** A node that was never told its
/// attesters cannot authenticate one, and failing open on a missing section would silently turn
/// an authenticated surface into an unauthenticated one. A compute-only deployment wants
/// exactly this; a sealing node must list its attesters.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttestersConfig {
    /// The accepted attester addresses, as 20-byte hex — with or without the `0x` prefix, in
    /// any case (they are compared as bytes; EIP-55 checksums are neither required nor
    /// verified). Every node of a network should carry the same list.
    #[serde(default)]
    pub addresses: Vec<String>,
}

impl AttestersConfig {
    /// The parsed 20-byte addresses, or an error naming the offending entry.
    ///
    /// Validated at startup so a mistyped address is a boot failure rather than a seal that is
    /// refused in production for a reason nobody can see. Duplicates are refused too: a list
    /// that names one attester twice is a config someone edited without reading, and silently
    /// deduplicating it would hide that.
    pub fn addresses(&self) -> anyhow::Result<Vec<[u8; 20]>> {
        let mut out = Vec::with_capacity(self.addresses.len());
        for entry in &self.addresses {
            let hex = entry.strip_prefix("0x").or_else(|| entry.strip_prefix("0X")).unwrap_or(entry);
            let bytes = hex::decode(hex).map_err(|e| {
                anyhow::anyhow!("attesters.addresses: `{entry}` is not hex ({e})")
            })?;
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

/// The gRPC front-door listener.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrpcConfig {
    /// `host:port` the `FingerprintService` binds.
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
        Self { level: Self::default_level() }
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
            .ok_or_else(|| format!("top-level key `{key}` is not addressable (quoted dotted key?)"))?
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
        assert!(!policy.accepts("aba"), "the default set is replaced, not extended");

        let d: Sample =
            load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert_eq!(d.fingerprint.financial_institution_id_schemes, ["dbc", "aba"]);
        let policy = d.fingerprint.scheme_policy().unwrap();
        assert!(policy.accepts("dbc") && policy.accepts("aba"));
    }

    /// An empty or malformed list is a config error, surfaced with the offending key.
    #[test]
    fn empty_financial_institution_id_schemes_is_an_error() {
        let s: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }, fingerprint { financial_institution_id_schemes = [] }"#).unwrap();
        let err = s.fingerprint.scheme_policy().unwrap_err().to_string();
        assert!(err.contains("fingerprint.financial_institution_id_schemes"), "error should name the key, got: {err}");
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
        assert_eq!(hex::encode(parsed[0]), "7e5f4552091a69125d5dfcb7b8c2659029395bdf", "0x stripped");
        assert_eq!(hex::encode(parsed[1]), "2b5ad5c4795c026514f8317c7a215e218dccd6cf", "case-insensitive");

        let none: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(none.attesters.addresses.is_empty(), "no section ⇒ no attesters");
        assert!(none.attesters.addresses().unwrap().is_empty());
    }

    /// A malformed or repeated address is a config error naming the offending entry — at
    /// startup, not at the first refused seal.
    #[test]
    fn bad_attester_addresses_are_errors() {
        let cases = [
            (r#"["0xzz5f4552091a69125d5dfcb7b8c2659029395bdf"]"#, "not hex"),
            (r#"["0x7e5f4552091a69125d5dfcb7b8c2659029395b"]"#, "not a 20-byte address"),
            (r#"["0x7e5f4552091a69125d5dfcb7b8c2659029395bdfaa"]"#, "not a 20-byte address"),
            (
                r#"["0x7e5f4552091a69125d5dfcb7b8c2659029395bdf", "7E5F4552091A69125D5DFCB7B8C2659029395BDF"]"#,
                "listed twice",
            ),
        ];
        for (addresses, expected) in cases {
            let src = format!(r#"grpc {{ listen = "0.0.0.0:1" }}, attesters {{ addresses = {addresses} }}"#);
            let s: Sample = load_str(&src).unwrap();
            let err = s.attesters.addresses().expect_err("must reject").to_string();
            assert!(err.contains("attesters.addresses"), "error should name the key, got: {err}");
            assert!(err.contains(expected), "error should say `{expected}`, got: {err}");
        }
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
        assert_eq!(FingerprintConfig::default().financial_institution_id_schemes, ["dbc", "aba"]);
        assert!(AttestersConfig::default().addresses.is_empty(), "no attesters unless configured");
        assert_eq!(LogConfig::default().level, "info");
    }

    /// An omitted `[dedup]` section falls back to `DedupConfig::default()` (dedup off, R off).
    #[test]
    fn hocon_omitted_dedup_is_default_off() {
        let s: Sample = load_str(r#"grpc { listen = "0.0.0.0:1" }"#).unwrap();
        assert!(!s.dedup.enabled);
        assert_eq!(s.dedup.reshare_interval_blocks, 0);
        assert_eq!(s.dedup.rollover_lead_days, 2, "rollover defaults ON with a 2-day lead");
        assert_eq!(s.dedup.active_generations, 3);
    }
}
