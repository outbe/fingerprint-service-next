//! Per-process node config: this process's identity (`node { … }`) plus the shared FS knobs
//! ([`fp_config`]), parsed from HOCON. Used by both `node-full` and `node-light`.

use serde::Deserialize;

pub use fp_config::{DedupConfig, FingerprintConfig, GrpcConfig, LogConfig};

/// One validator process's config.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// This process's node identity (`node { … }`).
    pub node: NodeConfig,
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
    /// The gRPC front door (`grpc { … }`).
    pub grpc: GrpcConfig,
    /// Tracing (`log { … }`).
    #[serde(default)]
    pub log: LogConfig,
}

/// This process's identity — per-process, so it carries its own `index`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Deterministic seed for the committee's ed25519 identities.
    pub seed: u64,
    /// Committee size `n` (`≥ 4`, i.e. `3f+1`).
    pub size: usize,
    /// This process's index in `0..size`.
    pub index: usize,
    /// The settlement key epoch this deployment serves.
    pub epoch: u32,
    /// Base p2p port; node `i` binds `base_port + i`.
    pub base_port: u16,
    /// How many storage-less **light nodes** (`node-light`) the deployment reserves p2p
    /// mesh slots for (identities drawn `2n..2n+light_nodes`, ports `base_port + 2n + i`).
    /// Default `0` — a committee with no light nodes has a mesh identical to before this
    /// field existed (so it never perturbs the committee's consensus). For `node-light`
    /// itself, `index` selects which of these light slots this process is.
    #[serde(default)]
    pub light_nodes: usize,
}

/// Committee timing (identity is in `node`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitteeConfig {
    /// Gateway combine deadline per round.
    #[serde(default = "fp_config::default_combine_timeout_ms")]
    pub combine_timeout_ms: u64,
    /// p2p mesh warmup before the DKG runs.
    #[serde(default = "fp_config::default_mesh_warmup_secs")]
    pub mesh_warmup_secs: u64,
    /// Per-phase deadline of a DKG / reshare round (deal, ack, log, gather, fetch, serve).
    #[serde(default = "default_dkg_phase_timeout_secs")]
    pub dkg_phase_timeout_secs: u64,
    /// The gen-0 boot DKG agreement's outer bound: generous (one-shot, behind mesh warmup) so
    /// it keeps the effectively-unbounded boot behavior while still not hanging forever.
    #[serde(default = "default_boot_agreement_timeout_secs")]
    pub boot_agreement_timeout_secs: u64,
    /// The recurring reshare agreement's outer bound: a boundary that wedges surfaces a
    /// retryable `Timeout` (retried at the next boundary) rather than hanging generation
    /// rollover forever. Margin over one real agreement round, padded for a slow box.
    #[serde(default = "default_reshare_agreement_timeout_secs")]
    pub reshare_agreement_timeout_secs: u64,
    /// How many times a light node retries the initial `GetEpoch` directory fetch (spaced
    /// 500 ms apart) before giving up. Full nodes ignore this.
    #[serde(default = "default_directory_fetch_attempts")]
    pub directory_fetch_attempts: usize,
    /// Per-lookup deadline of a light node's directory fetch. Full nodes ignore this.
    #[serde(default = "default_directory_fetch_timeout_secs")]
    pub directory_fetch_timeout_secs: u64,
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

impl Default for CommitteeConfig {
    fn default() -> Self {
        Self {
            combine_timeout_ms: fp_config::default_combine_timeout_ms(),
            mesh_warmup_secs: fp_config::default_mesh_warmup_secs(),
            dkg_phase_timeout_secs: default_dkg_phase_timeout_secs(),
            boot_agreement_timeout_secs: default_boot_agreement_timeout_secs(),
            reshare_agreement_timeout_secs: default_reshare_agreement_timeout_secs(),
            directory_fetch_attempts: default_directory_fetch_attempts(),
            directory_fetch_timeout_secs: default_directory_fetch_timeout_secs(),
        }
    }
}

impl Config {
    /// Parse + validate the HOCON config at `path`.
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let cfg: Config = fp_config::load(path)?;
        if cfg.node.size < 4 {
            anyhow::bail!("node.size must be >= 4 (3f+1), got {}", cfg.node.size);
        }
        if cfg.node.index >= cfg.node.size {
            anyhow::bail!("node.index {} out of range for size {}", cfg.node.index, cfg.node.size);
        }
        // Reject a malformed scheme list here rather than at the first request.
        cfg.fingerprint.scheme_policy()?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HOCON template the multiprocess harness writes parses into `Config` with the
    /// reshare knobs defaulting (R disabled, N=3).
    #[test]
    fn parses_hocon_node_template() {
        let src = "node { seed = 7, size = 4, index = 2, epoch = 2907, base_port = 29000 }\n\
                   committee { combine_timeout_ms = 5000, mesh_warmup_secs = 12 }\n\
                   dedup { enabled = true, genesis_secs = 1758628800, block_interval_secs = 1 }\n\
                   grpc { listen = \"127.0.0.1:53000\" }\n\
                   log { level = \"warn\" }\n";
        let cfg: Config = fp_config::load_str(src).unwrap();
        assert_eq!(cfg.node.size, 4);
        assert_eq!(cfg.node.index, 2);
        assert_eq!(cfg.node.epoch, 2907);
        assert_eq!(cfg.committee.combine_timeout_ms, 5000);
        assert!(cfg.dedup.enabled);
        assert_eq!(cfg.dedup.genesis_secs, 1_758_628_800);
        assert_eq!(cfg.dedup.reshare_interval_blocks, 0);
        assert_eq!(cfg.dedup.active_generations, 3);
        assert_eq!(cfg.grpc.listen.port(), 53000);
        assert_eq!(cfg.log.level, "warn");
    }

    /// The `fingerprint { … }` section is optional (defaults to `dbc` + `aba`) and overrides
    /// the accepted schemes when present.
    #[test]
    fn parses_financial_institution_id_schemes() {
        let base = "node { seed = 7, size = 4, index = 2, epoch = 2907, base_port = 29000 }\n\
                    grpc { listen = \"127.0.0.1:53000\" }\n";
        let cfg: Config = fp_config::load_str(base).unwrap();
        assert_eq!(cfg.fingerprint.financial_institution_id_schemes, ["dbc", "aba"]);

        let src = format!("{base}fingerprint {{ financial_institution_id_schemes = [\"dbc\"] }}\n");
        let cfg: Config = fp_config::load_str(&src).unwrap();
        let policy = cfg.fingerprint.scheme_policy().unwrap();
        assert!(policy.accepts("dbc") && !policy.accepts("aba"));
    }

    /// A typo'd key must be a parse error, not a silent fall-through to the serde default —
    /// the timing knobs (`combine_timeout_ms`, `mesh_warmup_secs`, …) are exactly the fields
    /// where a silently-defaulted misspelling would look like a live-config mystery.
    #[test]
    fn typoed_key_is_rejected_not_defaulted() {
        let src = "node { seed = 7, size = 4, index = 2, epoch = 2907, base_port = 29000 }\n\
                   committee { combine_timeout_m = 5000 }\n\
                   grpc { listen = \"127.0.0.1:53000\" }\n";
        let err = fp_config::load_str::<Config>(src).unwrap_err().to_string();
        assert!(err.contains("combine_timeout_m"), "error should name the unknown key, got: {err}");
    }
}
