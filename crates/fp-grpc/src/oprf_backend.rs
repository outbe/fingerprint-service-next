//! The OPRF seam the front door drives — co-located with the dedup seam
//! ([`crate::dedup`], refactoring plan §3.5) so this transport crate depends only
//! on type crates. The trait lives beside its consumers (the v1/v2 handlers);
//! the binary adapts whichever committee backend it assembled (fp-p2p's
//! `DirectGateway` on a full node, `GatewayClient` on a remote front door) to
//! this trait at wiring time, the same move the binary already makes for
//! [`DedupBackend`](crate::dedup::DedupBackend) over an `FsHandle`.
//!
//! ## Seam contract
//!
//! [`OprfBackend::fingerprint_batch`] is **one OPRF round**: given spec-0001
//! canonical preimages all keyed by one `epoch`, it returns **exactly one `F` per
//! preimage, in input order** (the handlers zip the results back onto wire items
//! positionally). `F` is deterministic per `(epoch key, preimage)` and
//! blind-agnostic — the backend blinds with its own fresh `rho`, so the committee
//! only ever sees blinded points. The backend must verify each combined signature
//! against the epoch's finalized `PK_e` **before** returning (the aggregator is
//! untrusted; a shard it cannot verify is an error, never a wrong `F`).
//!
//! ## Error mapping (the BDP pattern, see [`crate::error`])
//!
//! [`OprfBackendError`] is **typed** so the central [`FpError`](crate::error::FpError)
//! funnel maps each class to its own gRPC status instead of a blanket `Aborted`:
//! [`UnknownEpoch`](OprfBackendError::UnknownEpoch) → `FailedPrecondition`
//! (`KeyUnavailableError`: no key serves the epoch — not yet born, or destroyed
//! past `W`; don't retry with the same tx), [`Unavailable`](OprfBackendError::Unavailable)
//! → `Unavailable` (`CommitteeUnavailableError`: transport/quorum failure —
//! retryable), [`Failed`](OprfBackendError::Failed) → `Aborted`
//! (`ComputationAbortedError`: combine/verify/finalize failure).

use std::future::Future;

use ark_bn254::Fr;

/// Why an OPRF evaluation failed — **typed** so the service maps each class to its
/// own gRPC status code (see the module docs for the exact mapping).
#[derive(Debug, Clone, thiserror::Error)]
pub enum OprfBackendError {
    /// No committee key serves this epoch (not yet dealt, or destroyed past `W`):
    /// permanent for this tx until the key material changes.
    #[error("no committee serving epoch {epoch}")]
    UnknownEpoch {
        /// The unserved key epoch.
        epoch: u32,
    },
    /// The threshold committee could not be reached or could not gather a quorum
    /// of `t` shards: retryable.
    #[error("committee unreachable: {0}")]
    Unavailable(String),
    /// The evaluation could not complete (combine / `PK_e` verification /
    /// finalize failure), stringified at this transport boundary.
    #[error("{0}")]
    Failed(String),
}

/// The async OPRF seam the front door drives: evaluate a batch of canonical
/// preimages (all in one epoch) to their fingerprints `F`. Implemented over the
/// in-process committee and the distributed gateway by the binary's wiring (and by
/// the test-only `InProcessOprf` reference here). See the module docs for the
/// batch/ordering/verification contract.
pub trait OprfBackend: Send + Sync + 'static {
    /// Fingerprint a batch of preimages keyed by `epoch`. One OPRF round; one `F`
    /// per preimage, in input order.
    fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> impl Future<Output = Result<Vec<Fr>, OprfBackendError>> + Send;
}
