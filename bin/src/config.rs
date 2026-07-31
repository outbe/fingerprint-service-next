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
    /// The settlement key epoch current at genesis — **bootstrap-only**: the SERVED set is
    /// the derived in-window set (`{e : opens_day(e) ≤ genesis_day ≤ expires_day(e)}`, the
    /// current week + up to 3 past weeks), and rollover extends it forward automatically.
    /// Validated at load: `canonical_window(epoch)` must contain `dedup.genesis_secs`'s day.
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
    /// How often a light node's directory-sync actor re-probes the committee for reshares
    /// (newer generations) and rollovers (new epochs). Full nodes ignore this.
    #[serde(default = "default_directory_refresh_secs")]
    pub directory_refresh_secs: u64,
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
            directory_refresh_secs: default_directory_refresh_secs(),
        }
    }
}

impl Config {
    /// Parse + validate the HOCON config at `path`.
    pub fn load(path: &str) -> anyhow::Result<Self> {
        let cfg: Config = fp_config::load(path)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Full-node config invariants (split from [`Config::load`] so tests can exercise them
    /// on an in-memory config; `node-light` deliberately bypasses this — its `index` is a
    /// light-slot index and its dedup section may be defaulted).
    fn validate(&self) -> anyhow::Result<()> {
        if self.node.size < 4 {
            anyhow::bail!("node.size must be >= 4 (3f+1), got {}", self.node.size);
        }
        if self.node.index >= self.node.size {
            anyhow::bail!("node.index {} out of range for size {}", self.node.index, self.node.size);
        }
        // `node.epoch` is bootstrap-only, but it must be one of the epochs the derived
        // in-window boot set actually contains — i.e. its window must cover genesis day —
        // or boot would look up a share the D5 cold boot never created.
        let genesis_day = self.dedup.genesis_secs / 86_400;
        let (opens, expires) = fp_state::management::canonical_window(self.node.epoch);
        if genesis_day < opens || genesis_day > expires {
            anyhow::bail!(
                "node.epoch {} window [{opens}, {expires}] does not contain dedup.genesis_secs' day {genesis_day}",
                self.node.epoch
            );
        }
        // Reject a malformed scheme list here rather than at the first request.
        self.fingerprint.scheme_policy()?;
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
        assert_eq!(cfg.dedup.rollover_lead_days, 2, "rollover defaults ON with a 2-day lead");
        assert_eq!(cfg.dedup.active_generations, 3);
        assert_eq!(cfg.grpc.listen.port(), 53000);
        assert_eq!(cfg.log.level, "warn");
    }

    /// `node.epoch` must be in-window at `dedup.genesis_secs`'s day (bootstrap validation):
    /// the harness pair `(epoch 2907, genesis day 20354)` passes, a stale epoch is rejected
    /// with the window in the error.
    #[test]
    fn epoch_window_must_contain_genesis_day() {
        let ok = r#"
            node { seed = 7, size = 4, index = 2, epoch = 2907, base_port = 29000 }
            dedup { genesis_secs = 1758628800 }
            grpc { listen = "127.0.0.1:53000" }
        "#;
        let cfg: Config = fp_config::load_str(ok).unwrap();
        cfg.validate().expect("epoch 2907 is in-window at genesis day 20354");

        // Epoch 2902 expired weeks before this genesis instant.
        let stale = ok.replace("epoch = 2907", "epoch = 2902");
        let cfg: Config = fp_config::load_str(&stale).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("node.epoch 2902"), "error should name the epoch, got: {err}");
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
