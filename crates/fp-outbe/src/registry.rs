//! [`OutbeBdpEnclaveRegistry`] — enclave deployments, looked up in Outbe's `BdpEnclaveRegistry` per key and
//! cached.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};

use fp_grpc::{BdpEnclaveRegistry, EnclaveStatus, LookupFuture, RegistryUnavailable};

use crate::abi;
use crate::rpc::JsonRpcClient;
use crate::{OutbeBdpRegistryOptions, OutbeError};

/// How often a degraded answer (served from a stale cache, or unavailable) may say so at
/// `warn`.
///
/// The degradation is per REQUEST, so an unrate-limited line would turn one unreachable Outbe
/// node into a log flood exactly when an operator needs to read the log. One line every 30 s
/// names the error and the age, which is all a diagnosis needs.
const WARN_EVERY: Duration = Duration::from_secs(30);

/// The longest one JSON-RPC request may take. A lookup sits on the request path of a claim
/// or a seal, so an Outbe node that hangs must cost that request seconds, not the producer's
/// whole deadline.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// How long the boot probe waits between attempts.
const PROBE_RETRY: Duration = Duration::from_secs(1);

/// One answer Outbe gave about a key, and when this node took it. Only registered keys
/// (`Active` / `Inactive`) are ever cached.
#[derive(Debug, Clone, Copy)]
struct Cached {
    status: EnclaveStatus,
    /// The finalized Outbe height the answer was read at — the number an operator matches against
    /// the Outbe node's own head.
    finalized_height: u64,
    /// Monotonic — never the wall clock, which a step or an NTP correction would move under
    /// the staleness rule.
    fetched_at: Instant,
}

/// What the boot probe established about Outbe: that the node answers, has a finalized block,
/// and holds a `BdpEnclaveRegistry` at the configured address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Probe {
    /// The finalized height the probe read at.
    pub finalized_height: u64,
    /// `BdpEnclaveRegistry.enclaveCount()` there — registrations ever made, for the boot log.
    pub enclave_count: u64,
}

/// Enclave deployments, looked up in the co-located Outbe node's finalized `BdpEnclaveRegistry`
/// when a request names a key, and cached per key.
///
/// ## What one lookup reads
///
/// At the latest finalized block: `getDeployment(pk)` for the deployment's attester and
/// status, then — if there is a deployment at all — `isActive(pk)`, which is the contract's
/// own statement of everything that can make a registered deployment untrustworthy. The
/// status word decides only "is there a record"; activity is never re-derived here from the
/// record's fields, because the contract's rule (grace periods, TCB floors, allowlists) is
/// the contract's to keep.
///
/// ## Fail closed, and say which way
///
/// * no record ⇒ [`EnclaveStatus::Unknown`] (refused), **never cached**: a deployment
///   registered a moment ago is admitted on the very next request;
/// * a record ⇒ cached for `cache_ttl`, then re-read;
/// * Outbe unreadable ⇒ the cached answer while it is younger than `max_stale` (logged,
///   rate-limited), else [`RegistryUnavailable`] — which the front door returns as
///   `UNAVAILABLE`, never as a denial.
///
/// ## Per-node skew is acceptable, because this is admission and not consensus
///
/// Two FS nodes may read Outbe at different instants and briefly disagree about one key. Nothing
/// is decided by majority here: each node decides, alone, whether to accept the request in its
/// hands, and what consensus then replicates is the attester the *admitting* node
/// established. A revocation is therefore visible within one `cache_ttl` on every node, and a
/// node lagging is a node that admits a request a peer would also have admitted a moment
/// earlier — never a fork.
#[derive(Debug)]
pub struct OutbeBdpEnclaveRegistry {
    client: JsonRpcClient,
    /// The `BdpEnclaveRegistry` contract.
    contract: [u8; 20],
    cache_ttl: Duration,
    max_stale: Duration,
    /// The answers this node holds, by key. Never locked across an `.await`.
    cache: Mutex<HashMap<[u8; 32], Cached>>,
    /// The origin the rate limiter measures against (a monotonic base, so the limiter is
    /// two atomics rather than a mutex around an `Instant`).
    since: Instant,
    /// Milliseconds since [`Self::since`] of the last degraded-answer warning; `0` = never.
    last_warn_ms: AtomicU64,
}

impl OutbeBdpEnclaveRegistry {
    /// Build the registry. **Nothing is read until a request or [`Self::probe`] asks**, so a
    /// node that skips the boot probe learns that Outbe is unreachable from its first request.
    ///
    /// Errors only on an unusable `rpc_url` or an unbuildable HTTP client; both are config
    /// faults and both are already refused at config load (`fp_config::OutbeBdpRegistryConfig::validate`).
    pub fn new(options: &OutbeBdpRegistryOptions) -> Result<Arc<Self>, OutbeError> {
        Ok(Arc::new(Self {
            client: JsonRpcClient::new(&options.rpc_url, REQUEST_TIMEOUT)?,
            contract: options.bdp_enclave_registry,
            cache_ttl: options.cache_ttl,
            max_stale: options.max_stale,
            cache: Mutex::new(HashMap::new()),
            since: Instant::now(),
            last_warn_ms: AtomicU64::new(0),
        }))
    }

    /// The endpoint this registry reads, as it may be logged (no userinfo).
    pub fn rpc_url(&self) -> &str {
        self.client.display_url()
    }

    /// One read that proves the source works end to end: the node answers, it has a
    /// finalized block, and the configured address answers `enclaveCount()` as the contract
    /// would (an address holding no contract answers empty return data, which fails here).
    pub async fn probe(&self) -> Result<Probe, OutbeError> {
        let finalized_height = self.client.finalized_height().await?;
        let data = self
            .client
            .eth_call(
                &self.contract,
                &abi::call_no_args(abi::ENCLAVE_COUNT),
                finalized_height,
            )
            .await?;
        Ok(Probe {
            finalized_height,
            enclave_count: abi::decode_u64(&data, "BdpEnclaveRegistry.enclaveCount")?,
        })
    }

    /// [`Self::probe`] until it succeeds or `timeout` has passed; the last error otherwise.
    ///
    /// The boot gate: a node that starts without a working source would serve
    /// `UNAVAILABLE` to every claim and seal until Outbe answered, which is a node that looks
    /// healthy and stalls production traffic. Refusing to start says it once, at boot, where
    /// a supervisor and an operator both see it.
    pub async fn wait_until_reachable(&self, timeout: Duration) -> Result<Probe, OutbeError> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.probe().await {
                Ok(probe) => return Ok(probe),
                Err(e) => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        return Err(e);
                    }
                    debug!(rpc_url = %self.rpc_url(), error = %e, "Outbe enclave registry not reachable yet");
                    tokio::time::sleep(remaining.min(PROBE_RETRY)).await;
                }
            }
        }
    }

    /// Read what Outbe says about `enclave_pk` now, at one finalized block.
    async fn read(&self, enclave_pk: &[u8; 32]) -> Result<Cached, OutbeError> {
        let finalized_height = self.client.finalized_height().await?;
        let data = self
            .client
            .eth_call(
                &self.contract,
                &abi::call_bytes32(abi::GET_DEPLOYMENT, enclave_pk),
                finalized_height,
            )
            .await?;
        let deployment = abi::decode_deployment(&data)?;
        let status = if deployment.status == abi::STATUS_NONE {
            EnclaveStatus::Unknown
        } else {
            let data = self
                .client
                .eth_call(
                    &self.contract,
                    &abi::call_bytes32(abi::IS_ACTIVE, enclave_pk),
                    finalized_height,
                )
                .await?;
            let attester = deployment.attester;
            if abi::decode_bool(&data, "BdpEnclaveRegistry.isActive")? {
                EnclaveStatus::Active { attester }
            } else {
                EnclaveStatus::Inactive { attester }
            }
        };
        Ok(Cached {
            status,
            finalized_height,
            fetched_at: Instant::now(),
        })
    }

    /// The answer for `enclave_pk`: the cache while fresh, else Outbe, else the cache while not
    /// stale, else unavailable.
    async fn resolve(&self, enclave_pk: &[u8; 32]) -> Result<EnclaveStatus, RegistryUnavailable> {
        let cached = self.cached(enclave_pk);
        if let Some(c) = cached.filter(|c| c.fetched_at.elapsed() <= self.cache_ttl) {
            return Ok(c.status);
        }
        match self.read(enclave_pk).await {
            Ok(fresh) => {
                self.install(enclave_pk, cached, fresh);
                Ok(fresh.status)
            }
            Err(e) => match cached {
                Some(c) if c.fetched_at.elapsed() <= self.max_stale => {
                    self.warn_rate_limited(|| {
                        warn!(
                            rpc_url = %self.rpc_url(),
                            error = %e,
                            enclave_pk = %hex::encode(enclave_pk),
                            finalized_height = c.finalized_height,
                            age_secs = c.fetched_at.elapsed().as_secs(),
                            max_stale_secs = self.max_stale.as_secs(),
                            "Outbe enclave registry read failed — answering from the cached read \
                             until it is max_stale_secs old"
                        );
                    });
                    Ok(c.status)
                }
                _ => {
                    if cached.is_some() {
                        self.forget(enclave_pk);
                    }
                    self.warn_rate_limited(|| {
                        warn!(
                            rpc_url = %self.rpc_url(),
                            error = %e,
                            enclave_pk = %hex::encode(enclave_pk),
                            "Outbe enclave registry unavailable — claims and seals by this key are \
                             answered UNAVAILABLE until Outbe can be read"
                        );
                    });
                    Err(RegistryUnavailable(format!(
                        "the Outbe enclave registry cannot be read: {e}"
                    )))
                }
            },
        }
    }

    fn cached(&self, enclave_pk: &[u8; 32]) -> Option<Cached> {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(enclave_pk)
            .copied()
    }

    fn forget(&self, enclave_pk: &[u8; 32]) {
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(enclave_pk);
    }

    /// Record a fresh read, logging a change of answer — the first sight of a key, a
    /// deployment going inactive or coming back, a revocation — at `info`, and a re-read that
    /// changed nothing at `debug` (it happens every `cache_secs` for every calling key, and an
    /// `info` line that often would bury the ones that matter).
    fn install(&self, enclave_pk: &[u8; 32], previous: Option<Cached>, fresh: Cached) {
        let enclave_pk_hex = hex::encode(enclave_pk);
        let changed = previous.map(|p| p.status) != Some(fresh.status);
        match fresh.status {
            EnclaveStatus::Unknown => {
                if previous.is_some() {
                    self.forget(enclave_pk);
                    info!(
                        enclave_pk = %enclave_pk_hex,
                        finalized_height = fresh.finalized_height,
                        "Outbe enclave registry: the deployment is no longer registered (revoked)"
                    );
                } else {
                    debug!(
                        enclave_pk = %enclave_pk_hex,
                        finalized_height = fresh.finalized_height,
                        "Outbe enclave registry: no deployment under this key"
                    );
                }
                return;
            }
            EnclaveStatus::Active { attester } | EnclaveStatus::Inactive { attester } => {
                let active = matches!(fresh.status, EnclaveStatus::Active { .. });
                if changed {
                    info!(
                        enclave_pk = %enclave_pk_hex,
                        attester = %format!("0x{}", hex::encode(attester)),
                        active,
                        finalized_height = fresh.finalized_height,
                        "Outbe enclave registry: deployment status read"
                    );
                } else {
                    debug!(
                        enclave_pk = %enclave_pk_hex,
                        active,
                        finalized_height = fresh.finalized_height,
                        "Outbe enclave registry: deployment re-read"
                    );
                }
            }
        }
        self.cache
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(*enclave_pk, fresh);
    }

    /// Run `emit` at most once per [`WARN_EVERY`].
    fn warn_rate_limited(&self, emit: impl FnOnce()) {
        let now = self.since.elapsed().as_millis() as u64;
        let last = self.last_warn_ms.load(Ordering::Relaxed);
        if last != 0 && now.saturating_sub(last) < WARN_EVERY.as_millis() as u64 {
            return;
        }
        // A lost race means another thread is emitting this same line right now, so
        // dropping ours is exactly right.
        if self
            .last_warn_ms
            .compare_exchange(last, now.max(1), Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            emit();
        }
    }
}

impl BdpEnclaveRegistry for OutbeBdpEnclaveRegistry {
    fn lookup<'a>(&'a self, enclave_pk: &'a [u8; 32]) -> LookupFuture<'a> {
        Box::pin(self.resolve(enclave_pk))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry() -> Arc<OutbeBdpEnclaveRegistry> {
        OutbeBdpEnclaveRegistry::new(&OutbeBdpRegistryOptions {
            rpc_url: "http://127.0.0.1:1/".into(),
            bdp_enclave_registry: crate::DEFAULT_BDP_ENCLAVE_REGISTRY,
            cache_ttl: Duration::from_secs(5),
            max_stale: Duration::from_secs(600),
        })
        .expect("valid options")
    }

    /// The degraded-answer warning is rate-limited: an unreachable Outbe cannot flood the log,
    /// one line per request.
    #[test]
    fn the_degraded_answer_warning_is_rate_limited() {
        let reg = registry();
        let mut emitted = 0;
        for _ in 0..1_000 {
            reg.warn_rate_limited(|| emitted += 1);
        }
        assert_eq!(
            emitted, 1,
            "one line per {WARN_EVERY:?} window, not one per request"
        );
    }

    /// Only registered keys are cached; a revocation drops the cached answer.
    #[test]
    fn unknown_keys_are_never_cached() {
        let reg = registry();
        let at = |status| Cached {
            status,
            finalized_height: 1,
            fetched_at: Instant::now(),
        };
        reg.install(&[1; 32], None, at(EnclaveStatus::Unknown));
        assert!(reg.cached(&[1; 32]).is_none());
        let active = at(EnclaveStatus::Active {
            attester: [0xA7; 20],
        });
        reg.install(&[2; 32], None, active);
        assert!(reg.cached(&[2; 32]).is_some());
        reg.install(&[2; 32], Some(active), at(EnclaveStatus::Unknown));
        assert!(reg.cached(&[2; 32]).is_none(), "revoked ⇒ forgotten");
    }
}
