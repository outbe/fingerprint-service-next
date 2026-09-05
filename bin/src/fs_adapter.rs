//! Adapts the unified [`FsMailbox`] to the gRPC [`fp_grpc::DedupBackend`] seam — forwards
//! `claim`/`seal` to this node's always-on FS mailbox (the FS engine subsumes the dedup
//! plane), keeping `fp-grpc` free of a consensus dependency.

use fp_consensus::{FsMailbox, FsSubmitError};
use fp_core::PsoFpV1;
use fp_grpc::{DedupBackend, DedupBackendError};
use fp_state::dedup::{ClaimEntry, ClaimOutcome, LoaderContext, SealHandle, SealRecord};

/// A [`DedupBackend`] backed by this node's [`FsMailbox`]. `[dedup] enabled = false` gates the
/// client-facing claim/seal calls here (mirroring [`fp_grpc::NoDedup`]'s compute-only behavior)
/// — the FS engine itself always runs, since it also carries the management plane.
#[derive(Clone)]
pub struct FsBackendAdapter {
    handle: FsMailbox<PsoFpV1>,
    enabled: bool,
}

impl FsBackendAdapter {
    /// Wrap a node's FS mailbox as a gRPC dedup backend; `enabled = false` rejects claim/seal
    /// (compute-only service) without touching the consensus log.
    pub fn new(handle: FsMailbox<PsoFpV1>, enabled: bool) -> Self {
        Self { handle, enabled }
    }
}

/// Map the consensus layer's typed [`FsSubmitError`] to the gRPC seam's
/// [`DedupBackendError`] — overload stays typed (`Busy` → `ResourceExhausted` upstream);
/// rejections/closure stringify here, at the transport boundary.
///
/// The catch-all arm is deliberate: EVERY deterministic `FsRejection` — the `PL-255`
/// `SealCountMismatch` and the Phase-7 seal sum binding's `SealSumMismatch` /
/// `SealPoolUnsound` alike — rides `FsSubmitError::Rejected` and becomes
/// [`DedupBackendError::Failed`] here (→ `DedupRejectedError` / `Aborted` in fp-grpc's BDP
/// error module). A new rejection variant therefore needs NO change in this adapter or on
/// the wire: the gRPC API is frozen, and the seal bindings run server-side inside the apply
/// fold, so the client sees a coded rejection whose message carries the variant's Display.
fn to_backend_error(e: FsSubmitError) -> DedupBackendError {
    match e {
        FsSubmitError::Busy => DedupBackendError::Busy,
        other => DedupBackendError::Failed(other.to_string()),
    }
}

impl DedupBackend for FsBackendAdapter {
    async fn claim(&self, fs_epoch: u32, entries: Vec<ClaimEntry>) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        self.handle.claim(fs_epoch, entries).await.map_err(to_backend_error)
    }

    async fn seal(
        &self,
        ctx: LoaderContext,
        count: u64,
        f_fold: [u8; 32],
        attester: [u8; 20],
        seal_id: [u8; 32],
    ) -> Result<SealHandle, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        // `attester`/`seal_id` were verified at the front door (the signature recovered that
        // address and the registry holds it); this adapter only forwards them into the log.
        self.handle.seal(ctx, count, f_fold, attester, seal_id).await.map_err(to_backend_error)
    }

    async fn get_sealed_batch(&self, ctx: LoaderContext) -> Result<Option<SealRecord>, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        // A pure read of finalized state via the FS handle — no consensus submission.
        Ok(self.handle.seal_of(ctx).await)
    }
}
