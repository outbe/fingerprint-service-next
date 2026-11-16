//! Adapts the in-process OPRF gateway ([`DirectGateway`]) to the gRPC
//! [`fp_grpc::OprfBackend`] seam (refactoring plan §3.5) — the same move [`crate::fs_adapter`]
//! makes for `FsMailbox` → `DedupBackend`, keeping `fp-grpc` free of an fp-p2p dependency.
//! The passthrough is inherent-method to trait-method; the only logic here is the error
//! mapping onto the seam's typed [`OprfBackendError`] classes (each of which the central
//! `FpError` funnel maps to its own gRPC status).

use ark_bn254::Fr;
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::Sender;
use commonware_runtime::{Clock, Spawner};

use fp_core::{FpSuite, Point, PsoFpV1};
use fp_grpc::{HandleCertificate, OprfBackend, OprfBackendError};
use fp_p2p::{DirectGateway, OprfError};

/// An [`OprfBackend`] over the host's in-process [`DirectGateway`] (both binaries' one
/// production eval path: blind → gather+combine → verify σ vs `PK_e` → unblind → finalize).
pub struct OprfBackendAdapter<S, E>(DirectGateway<S, E>);

impl<S, E> OprfBackendAdapter<S, E> {
    /// Wrap the assembled gateway as the gRPC seam's backend.
    pub fn new(gateway: DirectGateway<S, E>) -> Self {
        Self(gateway)
    }
}

/// Map fp-p2p's transport-level [`OprfError`] onto the seam's three status classes:
/// `UnknownEpoch` stays typed (`FailedPrecondition` upstream — don't retry with the same tx),
/// `Transport` becomes `Unavailable` (retryable), and the computation failures
/// (`Combine`/`VerificationFailed`/`Finalize`) stringify into `Failed` (`Aborted` upstream)
/// at this transport boundary.
fn to_backend_error(e: OprfError) -> OprfBackendError {
    match e {
        OprfError::UnknownEpoch(epoch) => OprfBackendError::UnknownEpoch { epoch },
        OprfError::Transport(msg) => OprfBackendError::Unavailable(msg),
        other => OprfBackendError::Failed(other.to_string()),
    }
}

impl<S, E> OprfBackend for OprfBackendAdapter<S, E>
where
    S: Sender<PublicKey = PublicKey>,
    E: Spawner + Clock + Send + Sync + 'static,
{
    async fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> Result<Vec<Fr>, OprfBackendError> {
        self.0
            .fingerprint_batch(epoch, preimages)
            .await
            .map_err(to_backend_error)
    }

    async fn evaluate_blinded(
        &self,
        epoch: u32,
        blinded: Vec<Point<PsoFpV1>>,
    ) -> Result<Vec<Point<PsoFpV1>>, OprfBackendError> {
        self.0
            .evaluate(epoch, blinded)
            .await
            .map_err(to_backend_error)
    }

    /// The seal certificate: one committee round over the batch's handle under the pool
    /// epoch's attestation key, already verified against `PK_att` inside
    /// [`DirectGateway::sign_seal_handle`] (the seam's contract). Only
    /// the compression to wire bytes happens here — `PK_att` as compressed G2, the signature as
    /// compressed G1, and the service's own `DST_SEAL`, delivered so the BDP hardcodes no
    /// committee constant.
    ///
    /// `ctx`, `pool_epoch` and `seal_id` are what go on the wire (each node rebuilds the message
    /// from its own record of that attempt);
    /// `message` is this host's rendering, used locally to derive the point the shards are
    /// verified against.
    async fn sign_seal_handle(
        &self,
        ctx: [u8; 32],
        pool_epoch: u32,
        seal_id: [u8; 32],
        message: Vec<u8>,
    ) -> Result<HandleCertificate, OprfBackendError> {
        let (signature, pk_att) = self
            .0
            .sign_seal_handle(&ctx, pool_epoch, &seal_id, &message)
            .await
            .map_err(to_backend_error)?;
        Ok(HandleCertificate {
            group_key: PsoFpV1::compress_key(&pk_att),
            dst: String::from_utf8(PsoFpV1::DST_SEAL.to_vec()).expect("DST_SEAL is ASCII"),
            signature: PsoFpV1::compress(&signature),
        })
    }
}
