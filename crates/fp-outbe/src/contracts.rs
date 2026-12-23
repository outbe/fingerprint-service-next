//! [`OutbeContractsClient`] reads three Outbe Chain contracts.
//!
//! - `IBdpEnclaveRegistry` (`0x...EE17`) provides admission and revocation for
//!   `(platform, measurement, binary_hash)`, with TTL caching and an optional `releases.json` fallback.
//! - `IFsCommitteeRegistry` (`0x...EE18`) provides active FS node public keys (`fs_node_pk`)
//!   used by TLS 1.3 server verification and committee checks.
//! - `IFsSnapshot` (`0x...EE19`) provides `(sequence, checkpoint_hash)` for the anti-rollback self-check.
//!
//! The client also verifies finalized Outbe blocks for SNP challenges.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing::{debug, warn};

use fp_grpc::tls_auth::{BinaryAdmissionPolicy, BlockChallengeError};
use fp_grpc::RegistryUnavailable;

use crate::abi;
use crate::outbe_abi;
use crate::releases::{BinaryHashStatus, ReleaseAllowlist, TeePlatform};
use crate::rpc::{JsonRpcClient, OutbeBlockHeader};
use crate::OutbeError;

/// Default Outbe `BdpEnclaveRegistry` precompile address (`0x...EE17`, matches `outbe-chain-reforge`).
pub const DEFAULT_OUTBE_BDP_ENCLAVE_REGISTRY: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xEE, 0x17,
];

/// Default Outbe `FsCommitteeRegistry` precompile address (`0x...EE18`).
pub const DEFAULT_OUTBE_COMMITTEE_REGISTRY: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xEE, 0x18,
];

/// Default Outbe `FsSnapshot` precompile address (`0x...EE19`).
pub const DEFAULT_OUTBE_SNAPSHOT_CONTRACT: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xEE, 0x19,
];

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Configuration for the unified Outbe contracts client (`BdpEnclaveRegistry`, `FsCommitteeRegistry`, `FsSnapshot`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutbeOptions {
    /// Outbe JSON-RPC endpoint URL (`http://` or `https://`).
    pub rpc_url: String,
    /// `IBdpEnclaveRegistry` contract address (default `0x...EE17`).
    pub bdp_enclave_registry: [u8; 20],
    /// `IFsCommitteeRegistry` contract address (default `0x...EE18`).
    pub committee_registry: [u8; 20],
    /// `IFsSnapshot` contract address (default `0x...EE19`).
    pub snapshot_contract: [u8; 20],
    /// Cache TTL for registry reads.
    pub cache_ttl: Duration,
    /// Maximum staleness horizon when Outbe is temporarily unreachable.
    pub max_stale: Duration,
}

impl OutbeOptions {
    /// Construct with the canonical default Outbe Chain precompile addresses.
    pub fn with_defaults(rpc_url: impl Into<String>) -> Self {
        Self {
            rpc_url: rpc_url.into(),
            bdp_enclave_registry: DEFAULT_OUTBE_BDP_ENCLAVE_REGISTRY,
            committee_registry: DEFAULT_OUTBE_COMMITTEE_REGISTRY,
            snapshot_contract: DEFAULT_OUTBE_SNAPSHOT_CONTRACT,
            cache_ttl: Duration::from_secs(5),
            max_stale: Duration::from_secs(600),
        }
    }
}

/// Latest checkpoint state recorded on Outbe in `FsSnapshot.lastFsCheckpoint()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutbeCheckpointHead {
    /// Last finalized checkpoint sequence number recorded on Outbe.
    pub sequence: u64,
    /// Last finalized checkpoint hash recorded on Outbe.
    pub checkpoint_hash: [u8; 32],
    /// Unix timestamp (seconds) of the last finalized checkpoint recorded on Outbe.
    pub timestamp: u64,
}

/// Cached entry for a `(measurement, binary_hash)` query.
#[derive(Debug, Clone, Copy)]
struct CachedBinaryHashStatus {
    status: BinaryHashStatus,
    fetched_at: Instant,
}

/// Cached snapshot of the active FS committee member keys.
#[derive(Debug, Clone)]
struct CachedCommittee {
    epoch: u64,
    members: HashSet<[u8; 32]>,
    fetched_at: Instant,
}

type BinaryCacheMap = HashMap<([u8; 48], [u8; 32]), CachedBinaryHashStatus>;

/// Unified Outbe contracts client for `BdpEnclaveRegistry`, `FsCommitteeRegistry`, `FsSnapshot`,
/// and finalized block challenge verification.
#[derive(Debug)]
pub struct OutbeContractsClient {
    rpc: JsonRpcClient,
    bdp_enclave_registry: [u8; 20],
    committee_registry: [u8; 20],
    snapshot_contract: [u8; 20],
    cache_ttl: Duration,
    max_stale: Duration,
    binary_cache: Mutex<BinaryCacheMap>,
    committee_cache: Mutex<Option<CachedCommittee>>,
    /// Optional local seed allowlist parsed from `releases.json`.
    seed_releases: Option<ReleaseAllowlist>,
}

impl OutbeContractsClient {
    /// Build a new Outbe contracts client.
    pub fn new(options: &OutbeOptions) -> Result<Arc<Self>, OutbeError> {
        Ok(Arc::new(Self {
            rpc: JsonRpcClient::new(&options.rpc_url, REQUEST_TIMEOUT)?,
            bdp_enclave_registry: options.bdp_enclave_registry,
            committee_registry: options.committee_registry,
            snapshot_contract: options.snapshot_contract,
            cache_ttl: options.cache_ttl,
            max_stale: options.max_stale,
            binary_cache: Mutex::new(HashMap::new()),
            committee_cache: Mutex::new(None),
            seed_releases: None,
        }))
    }

    /// Attach a `releases.json` seed allowlist (used for local bootstrap checks or offline testing).
    pub fn with_seed_releases(mut self, allowlist: ReleaseAllowlist) -> Self {
        self.seed_releases = Some(allowlist);
        self
    }

    /// Query the Outbe chain ID (`eth_chainId`).
    pub async fn chain_id(&self) -> Result<u64, OutbeError> {
        self.rpc.chain_id().await
    }

    /// Query the latest finalized Outbe block header `(number, hash, timestamp)`.
    pub async fn finalized_block(&self) -> Result<OutbeBlockHeader, OutbeError> {
        self.rpc.finalized_block().await
    }

    /// Verify that `(block_height, block_hash)` is a canonical Outbe block and within
    /// `max_block_age` blocks of the current finalized head.
    pub async fn verify_block_challenge(
        &self,
        block_height: u64,
        block_hash: &[u8; 32],
        max_block_age: u64,
    ) -> Result<OutbeBlockHeader, OutbeError> {
        let finalized = self.rpc.finalized_block().await?;
        if block_height > finalized.number {
            return Err(OutbeError::Decode {
                method: "eth_getBlockByNumber",
                reason: format!(
                    "challenge block height {block_height} is ahead of finalized head {}",
                    finalized.number
                ),
            });
        }
        if finalized.number.saturating_sub(block_height) > max_block_age {
            return Err(OutbeError::Decode {
                method: "eth_getBlockByNumber",
                reason: format!(
                    "challenge block height {block_height} is stale (finalized head {}, max age {max_block_age})",
                    finalized.number
                ),
            });
        }
        let header = if block_height == finalized.number {
            finalized
        } else {
            self.rpc
                .block_by_number(block_height)
                .await?
                .ok_or_else(|| OutbeError::Decode {
                    method: "eth_getBlockByNumber",
                    reason: format!("block {block_height} not found on Outbe"),
                })?
        };
        if &header.hash != block_hash {
            return Err(OutbeError::Decode {
                method: "eth_getBlockByNumber",
                reason: format!(
                    "non-canonical block hash at height {block_height}: expected 0x{}, got 0x{}",
                    hex::encode(header.hash),
                    hex::encode(block_hash)
                ),
            });
        }
        Ok(header)
    }

    /// Query `IBdpEnclaveRegistry.binaryHashStatus(Platform.Snp, measurement, binary_hash)`
    /// with TTL caching and stale-while-error fallback bounded by `max_stale`.
    pub async fn get_binary_status(
        &self,
        measurement: &[u8; 48],
        binary_hash: &[u8; 32],
    ) -> Result<BinaryHashStatus, OutbeError> {
        let key = (*measurement, *binary_hash);
        let cached = self
            .binary_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .copied();

        if let Some(c) = cached.filter(|c| c.fetched_at.elapsed() <= self.cache_ttl) {
            return Ok(c.status);
        }

        match self
            .read_binary_status_outbe(measurement, binary_hash)
            .await
        {
            Ok(status) => {
                if status != BinaryHashStatus::Unknown {
                    self.binary_cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .insert(
                            key,
                            CachedBinaryHashStatus {
                                status,
                                fetched_at: Instant::now(),
                            },
                        );
                } else {
                    self.binary_cache
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .remove(&key);
                }
                Ok(status)
            }
            Err(e) => {
                if let Some(c) = cached.filter(|c| c.fetched_at.elapsed() <= self.max_stale) {
                    warn!(error = %e, "Outbe BdpEnclaveRegistry read failed; serving cached binary status");
                    return Ok(c.status);
                }
                Err(e)
            }
        }
    }

    /// Determine whether the binary is allowed using the cached `binaryHashStatus` lookup.
    pub async fn is_binary_allowed(
        &self,
        measurement: &[u8; 48],
        binary_hash: &[u8; 32],
    ) -> Result<bool, OutbeError> {
        Ok(self.get_binary_status(measurement, binary_hash).await? == BinaryHashStatus::Allowed)
    }

    /// Direct uncached `eth_call` to `IBdpEnclaveRegistry.binaryHashAllowed(Platform.Snp, measurement, binary_hash)`.
    pub async fn is_binary_allowed_direct(
        &self,
        measurement: &[u8; 48],
        binary_hash: &[u8; 32],
    ) -> Result<bool, OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let calldata = outbe_abi::encode_platform_measurement_binary(
            outbe_abi::sel_binary_hash_allowed(),
            TeePlatform::Snp,
            measurement,
            binary_hash,
        );
        let data = self
            .rpc
            .eth_call(&self.bdp_enclave_registry, &calldata, height)
            .await?;
        abi::decode_bool(&data, "BdpEnclaveRegistry.binaryHashAllowed")
    }

    async fn read_binary_status_outbe(
        &self,
        measurement: &[u8; 48],
        binary_hash: &[u8; 32],
    ) -> Result<BinaryHashStatus, OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let calldata = outbe_abi::encode_platform_measurement_binary(
            outbe_abi::sel_binary_hash_status(),
            TeePlatform::Snp,
            measurement,
            binary_hash,
        );
        let data = self
            .rpc
            .eth_call(&self.bdp_enclave_registry, &calldata, height)
            .await?;
        outbe_abi::decode_binary_hash_status(&data)
    }

    /// Query `IBdpEnclaveRegistry.measurementAllowed(Platform.Snp, measurement)`.
    pub async fn is_measurement_allowed(&self, measurement: &[u8; 48]) -> Result<bool, OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let calldata = outbe_abi::encode_platform_measurement(
            outbe_abi::sel_measurement_allowed(),
            TeePlatform::Snp,
            measurement,
        );
        let data = self
            .rpc
            .eth_call(&self.bdp_enclave_registry, &calldata, height)
            .await?;
        abi::decode_bool(&data, "BdpEnclaveRegistry.measurementAllowed")
    }

    /// Query `IBdpEnclaveRegistry.measurementCount()`.
    pub async fn measurement_count(&self) -> Result<u32, OutbeError> {
        const METHOD: &str = "BdpEnclaveRegistry.measurementCount";
        let height = self.rpc.finalized_height().await?;
        let data = self
            .rpc
            .eth_call(
                &self.bdp_enclave_registry,
                &abi::call_no_args(outbe_abi::sel_measurement_count()),
                height,
            )
            .await?;
        let count = abi::decode_u64(&data, METHOD)?;
        u32::try_from(count).map_err(|_| OutbeError::Decode {
            method: METHOD,
            reason: format!("count {count} does not fit uint32"),
        })
    }

    /// Fetch and cache the active FS committee member public keys (`fs_node_pk`) from
    /// `IFsCommitteeRegistry`.
    pub async fn active_committee_members(&self) -> Result<(u64, HashSet<[u8; 32]>), OutbeError> {
        let cached = self
            .committee_cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();

        if let Some(c) = cached
            .as_ref()
            .filter(|c| c.fetched_at.elapsed() <= self.cache_ttl)
        {
            return Ok((c.epoch, c.members.clone()));
        }

        match self.read_committee_outbe().await {
            Ok((epoch, members)) => {
                debug!(
                    epoch,
                    count = members.len(),
                    "refreshed FsCommitteeRegistry from Outbe"
                );
                *self
                    .committee_cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(CachedCommittee {
                    epoch,
                    members: members.clone(),
                    fetched_at: Instant::now(),
                });
                Ok((epoch, members))
            }
            Err(e) => {
                if let Some(c) = cached.filter(|c| c.fetched_at.elapsed() <= self.max_stale) {
                    warn!(error = %e, "Outbe FsCommitteeRegistry read failed; serving cached committee");
                    return Ok((c.epoch, c.members));
                }
                Err(e)
            }
        }
    }

    /// Check whether `fs_node_pk` is an active member of `FsCommitteeRegistry`.
    pub async fn is_active_committee_member(
        &self,
        fs_node_pk: &[u8; 32],
    ) -> Result<bool, OutbeError> {
        let (_, members) = self.active_committee_members().await?;
        Ok(members.contains(fs_node_pk))
    }

    /// Direct uncached `eth_call` to `IFsCommitteeRegistry.fsCommitteeMember(bytes32)`.
    pub async fn is_active_committee_member_direct(
        &self,
        fs_node_pk: &[u8; 32],
    ) -> Result<bool, OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let data = self
            .rpc
            .eth_call(
                &self.committee_registry,
                &abi::call_bytes32(outbe_abi::sel_fs_committee_member(), fs_node_pk),
                height,
            )
            .await?;
        abi::decode_bool(&data, "FsCommitteeRegistry.fsCommitteeMember")
    }

    async fn read_committee_outbe(&self) -> Result<(u64, HashSet<[u8; 32]>), OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let rev_data = self
            .rpc
            .eth_call(
                &self.committee_registry,
                &abi::call_no_args(outbe_abi::sel_fs_committee_revision()),
                height,
            )
            .await?;
        let revision = abi::decode_u64(&rev_data, "FsCommitteeRegistry.fsCommitteeRevision")?;

        let members_data = self
            .rpc
            .eth_call(
                &self.committee_registry,
                &abi::call_no_args(outbe_abi::sel_fs_committee_members()),
                height,
            )
            .await?;
        let list = outbe_abi::decode_bytes32_array(
            &members_data,
            "FsCommitteeRegistry.fsCommitteeMembers",
        )?;
        Ok((revision, list.into_iter().collect()))
    }

    /// Query `IFsSnapshot.lastFsCheckpoint()` on Outbe for anti-rollback verification.
    pub async fn latest_snapshot_checkpoint(&self) -> Result<OutbeCheckpointHead, OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let data = self
            .rpc
            .eth_call(
                &self.snapshot_contract,
                &abi::call_no_args(outbe_abi::sel_last_fs_checkpoint()),
                height,
            )
            .await?;
        let (sequence, checkpoint_hash, timestamp) = outbe_abi::decode_last_fs_checkpoint(&data)?;
        Ok(OutbeCheckpointHead {
            sequence,
            checkpoint_hash,
            timestamp,
        })
    }

    /// Query `IFsSnapshot.fsCheckpointRootValid(uint64 sequence, bytes32 windowRoot)` on Outbe.
    pub async fn is_valid_snapshot_root(
        &self,
        sequence: u64,
        window_root: &[u8; 32],
    ) -> Result<bool, OutbeError> {
        let height = self.rpc.finalized_height().await?;
        let calldata = outbe_abi::encode_u64_bytes32(
            outbe_abi::sel_fs_checkpoint_root_valid(),
            sequence,
            window_root,
        );
        let data = self
            .rpc
            .eth_call(&self.snapshot_contract, &calldata, height)
            .await?;
        abi::decode_bool(&data, "FsSnapshot.fsCheckpointRootValid")
    }

    /// Check the local `releases.json` seed allowlist if configured.
    pub fn seed_releases(&self) -> Option<&ReleaseAllowlist> {
        self.seed_releases.as_ref()
    }
}

/// Adapter implementing [`BinaryAdmissionPolicy`] over [`OutbeContractsClient`] with a fixed
/// expected Outbe `chain_id` and maximum block challenge age (`max_block_age`).
#[derive(Debug, Clone)]
pub struct OutbeAdmissionAdapter {
    client: Arc<OutbeContractsClient>,
    expected_chain_id: u64,
    max_block_age: u64,
}

impl OutbeAdmissionAdapter {
    /// Wrap an [`OutbeContractsClient`] as a [`BinaryAdmissionPolicy`] for [`fp_grpc::tls_auth::FsSessionAuthorizer`].
    pub fn new(
        client: Arc<OutbeContractsClient>,
        expected_chain_id: u64,
        max_block_age: u64,
    ) -> Self {
        Self {
            client,
            expected_chain_id,
            max_block_age,
        }
    }
}

impl BinaryAdmissionPolicy for OutbeAdmissionAdapter {
    fn is_binary_allowed<'a>(
        &'a self,
        measurement: &'a [u8; 48],
        binary_hash: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<bool, RegistryUnavailable>> + Send + 'a>> {
        Box::pin(async move {
            self.client
                .is_binary_allowed(measurement, binary_hash)
                .await
                .map_err(|e| RegistryUnavailable(e.to_string()))
        })
    }

    fn verify_outbe_block<'a>(
        &'a self,
        chain_id: u64,
        block_height: u64,
        block_hash: &'a [u8; 32],
    ) -> Pin<Box<dyn Future<Output = Result<(), BlockChallengeError>> + Send + 'a>> {
        Box::pin(async move {
            if chain_id != self.expected_chain_id {
                return Err(BlockChallengeError::ChainIdMismatch {
                    expected: self.expected_chain_id,
                    actual: chain_id,
                });
            }
            self.client
                .verify_block_challenge(block_height, block_hash, self.max_block_age)
                .await
                .map(|_| ())
                .map_err(|e| match e {
                    OutbeError::Decode { reason, .. } if reason.contains("non-canonical") => {
                        BlockChallengeError::NonCanonicalBlockHash {
                            height: block_height,
                        }
                    }
                    OutbeError::Decode { reason, .. } => {
                        BlockChallengeError::StaleOrNotFinalized(reason)
                    }
                    other => BlockChallengeError::Unavailable(other.to_string()),
                })
        })
    }
}
