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
//! ## The seal certificate
//!
//! [`OprfBackend::sign_seal_handle`] is the same committee and the same gather round over
//! the epoch's **attestation key** `s_e` (`PK_att`) — the second polynomial of the epoch's
//! DKG ceremony, independent of the OPRF key `k_e` — under the hash-to-curve domain
//! [`FpSuite::DST_SEAL`](fp_core::FpSuite::DST_SEAL). The certificate's `group_key` is
//! `PK_att`. It signs under the sealed pool's **own** epoch, `PK_att(pool_epoch)` (RFC-0019):
//! that key is dealt in the same ceremony as the pool's OPRF key and retained exactly as long,
//! so every pool the service can still claim into can be certified, and a pool past its
//! retention cannot be. Like `fingerprint_batch`, the backend **must verify its own result**
//! before returning it (`FpSuite::verify_handle`): a certificate this service cannot verify
//! is one the BDP enclave would refuse a network hop later, and there is nothing to gain by
//! discovering that there. The service re-checks the wire bytes on top of that.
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
use fp_core::{Point, PsoFpV1};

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

/// A committee signature over a seal handle, in the exact form the seal response carries it
/// — the three values the BDP enclave verifies under and then discloses on the wire, bound
/// into its own signature (`bank-data-provider`, `docs/rfc/0015-batch-seal.md`).
///
/// The key and the tag travel per seal because the BDP configures no committee: it pins no
/// group key, no committee id and no tag, and verifies under exactly what it was handed.
/// Whether that key is the committee's real key for the epoch is L2's question, answered
/// against the on-chain epoch directory.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct HandleCertificate {
    /// The committee's attestation public key `PK_att` for the pool epoch: BLS12-381
    /// **G2, compressed, 96 bytes**. Never the OPRF key `PK_e`.
    pub group_key: Vec<u8>,
    /// The RFC 9380 hash-to-curve domain separation tag the signature verifies under —
    /// non-empty ASCII, the service's own protocol constant, delivered so the BDP hardcodes
    /// nothing.
    pub dst: String,
    /// The threshold BLS signature over the handle message: BLS12-381 **G1, compressed,
    /// 48 bytes**.
    pub signature: Vec<u8>,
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

    /// Evaluate already-blinded points under `epoch`'s key: `σ_j = [k_e]·B_j`, index-aligned
    /// with `blinded` and verified against `PK_e`. The blinded path's committee round — the
    /// backend sees neither a preimage nor a fingerprint.
    fn evaluate_blinded(
        &self,
        epoch: u32,
        blinded: Vec<Point<PsoFpV1>>,
    ) -> impl Future<Output = Result<Vec<Point<PsoFpV1>>, OprfBackendError>> + Send;

    /// Threshold-sign the seal handle of the batch `ctx`'s `pool_epoch` pool under that pool
    /// epoch's attestation key, returning the certificate the seal response carries.
    ///
    /// `ctx`, `pool_epoch` and `seal_id` are what travel to the committee: each node rebuilds
    /// the handle message from its own finalized record of that attempt (a node cannot be asked
    /// to sign bytes its state does not establish), and signs only with the pool epoch's share.
    /// `message` is the CALLER's rendering of those same bytes — the frozen `bdp-fs-handle-v4`
    /// layout, [`fp_core::seal::handle_message`] — used locally to derive the point the
    /// gathered shards are verified against, and to check the result. The two agree exactly
    /// when the caller and the committee agree about the batch, which is the property being
    /// relied on rather than assumed.
    ///
    /// One committee round per seal. The implementation MUST verify the combined signature
    /// under the pool epoch's `PK_att` before returning it (see the module docs), so an `Ok`
    /// here means "this certificate verifies", never "the nodes said so". A pool epoch the
    /// deployment does not serve — not dealt yet, or erased past its retention — is
    /// [`OprfBackendError::UnknownEpoch`].
    fn sign_seal_handle(
        &self,
        ctx: [u8; 32],
        pool_epoch: u32,
        seal_id: [u8; 32],
        message: Vec<u8>,
    ) -> impl Future<Output = Result<HandleCertificate, OprfBackendError>> + Send;
}
