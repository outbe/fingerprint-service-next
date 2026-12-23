//! Production wiring between Outbe contracts (`BdpEnclaveRegistry`, `FsCommitteeRegistry`,
//! `FsSnapshot`), the 62h/10m [`SnapshotStore`], anti-rollback self-verification, and the
//! TLS 1.3 mutually-authenticated BDP front door ([`FsSessionAuthorizer`]).

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use fp_config::OutbeConfig;
use fp_core::snp::SnpPolicyRequirements;
use fp_grpc::tls_auth::{build_grpc_service, FsSessionAuthorizer};
use fp_grpc::{DedupBackend, FingerprintService, HealthReporter, OprfBackend};
use fp_outbe::{OutbeAdmissionAdapter, OutbeContractsClient, OutbeOptions};
use fp_state::snapshot::{RollbackError, SnapshotStore};

/// Build an [`OutbeContractsClient`] from a validated [`OutbeConfig`].
pub fn build_outbe_client(cfg: &OutbeConfig) -> anyhow::Result<Arc<OutbeContractsClient>> {
    cfg.validate()?;
    let opts = OutbeOptions {
        rpc_url: cfg.rpc_url.clone(),
        bdp_enclave_registry: cfg.bdp_enclave_registry_address()?,
        committee_registry: cfg.committee_registry_address()?,
        snapshot_contract: cfg.snapshot_contract_address()?,
        cache_ttl: Duration::from_secs(cfg.cache_secs),
        max_stale: Duration::from_secs(cfg.max_stale_secs),
    };
    OutbeContractsClient::new(&opts)
        .map_err(|e| anyhow::anyhow!("build Outbe contracts client: {e}"))
}

/// Build the node's TLS 1.3 [`FsSessionAuthorizer`] backed by Outbe `BdpEnclaveRegistry` and
/// finalized Outbe block challenges.
pub fn build_tls_authorizer(
    cfg: &OutbeConfig,
    outbe_client: Arc<OutbeContractsClient>,
    fs_node_sk_seed: &[u8; 32],
    trusted_ark_der: Option<Vec<u8>>,
    snp_policy: SnpPolicyRequirements,
    serving_blocked: Arc<AtomicBool>,
) -> anyhow::Result<Arc<FsSessionAuthorizer>> {
    let admission = Arc::new(OutbeAdmissionAdapter::new(
        outbe_client,
        cfg.chain_id,
        cfg.max_block_age,
    ));
    FsSessionAuthorizer::new(
        fs_node_sk_seed,
        cfg.chain_id,
        trusted_ark_der,
        snp_policy,
        admission,
        Duration::from_secs(60),
        serving_blocked,
    )
    .map_err(|e| anyhow::anyhow!("build TLS 1.3 session authorizer: {e}"))
}

/// Build the node's TLS 1.3 [`FsSessionAuthorizer`] wired directly to the Volo HTTP/2 gRPC
/// services (`EvaluationService`, `FingerprintService`, and `grpc.health.v1.Health`).
///
/// After `AuthResponse::Accepted`, clients that begin an HTTP/2 connection preface (`PRI `)
/// transition the same `TlsStream` directly into HTTP/2 gRPC serving with per-request
/// revocation and anti-rollback checks.
#[allow(clippy::too_many_arguments)]
pub fn build_tls_authorizer_with_grpc<B: OprfBackend, D: DedupBackend>(
    cfg: &OutbeConfig,
    outbe_client: Arc<OutbeContractsClient>,
    fs_node_sk_seed: &[u8; 32],
    trusted_ark_der: Option<Vec<u8>>,
    snp_policy: SnpPolicyRequirements,
    serving_blocked: Arc<AtomicBool>,
    fingerprint: FingerprintService<B, D>,
    health: HealthReporter,
) -> anyhow::Result<Arc<FsSessionAuthorizer>> {
    let admission = Arc::new(OutbeAdmissionAdapter::new(
        outbe_client,
        cfg.chain_id,
        cfg.max_block_age,
    ));
    let grpc_service = build_grpc_service(fingerprint, health);
    FsSessionAuthorizer::new_with_grpc(
        fs_node_sk_seed,
        cfg.chain_id,
        trusted_ark_der,
        snp_policy,
        admission,
        Duration::from_secs(60),
        serving_blocked,
        grpc_service,
    )
    .map_err(|e| anyhow::anyhow!("build TLS 1.3 gRPC session authorizer: {e}"))
}

/// Synchronize `FsSnapshot.lastFsCheckpoint()` from Outbe and run the anti-rollback self-check
/// against `snapshot_store`.
///
/// On rollback or shadow-fork divergence, sets `serving_blocked = true` so the TLS 1.3
/// front door immediately stops serving traffic, and returns the [`RollbackError`].
pub async fn sync_and_verify_anti_rollback(
    outbe_client: &OutbeContractsClient,
    snapshot_store: &mut SnapshotStore,
    serving_blocked: &AtomicBool,
) -> Result<(), anyhow::Error> {
    let head = outbe_client
        .latest_snapshot_checkpoint()
        .await
        .map_err(|e| anyhow::anyhow!("read Outbe FsSnapshot.lastFsCheckpoint: {e}"))?;
    if let Err(err) = snapshot_store.verify_outbe_checkpoint(head.sequence, head.checkpoint_hash) {
        serving_blocked.store(true, Ordering::Release);
        return Err(anyhow::Error::new(err));
    }
    Ok(())
}

/// Check if an error returned by [`sync_and_verify_anti_rollback`] is a critical [`RollbackError`].
pub fn is_rollback_error(err: &anyhow::Error) -> bool {
    err.downcast_ref::<RollbackError>().is_some()
}
