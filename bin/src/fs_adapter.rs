//! Adapts the unified [`FsHandle`] to the gRPC [`fp_grpc::DedupBackend`] seam — forwards
//! `claim`/`seal` to this node's always-on FS handle (the FS engine subsumes the dedup
//! plane), keeping `fp-grpc` free of a consensus dependency.

use fp_consensus::marshal::{FsHandle, FsSubmitError};
use fp_core::PsoFpV1;
use fp_grpc::{DedupBackend, DedupBackendError};
use fp_state::dedup::{ClaimEntry, ClaimOutcome, LoaderContext, SealHandle, SealRecord};

/// A [`DedupBackend`] backed by this node's [`FsHandle`]. `[dedup] enabled = false` gates the
/// client-facing claim/seal calls here (mirroring [`fp_grpc::NoDedup`]'s compute-only behavior)
/// — the FS engine itself always runs, since it also carries the management plane.
#[derive(Clone)]
pub struct FsBackendAdapter {
    handle: FsHandle<PsoFpV1>,
    enabled: bool,
}

impl FsBackendAdapter {
    /// Wrap a node's FS handle as a gRPC dedup backend; `enabled = false` rejects claim/seal
    /// (compute-only service) without touching the consensus log.
    pub fn new(handle: FsHandle<PsoFpV1>, enabled: bool) -> Self {
        Self { handle, enabled }
    }
}

/// Map the consensus layer's typed [`FsSubmitError`] to the gRPC seam's
/// [`DedupBackendError`] — overload stays typed (`Busy` → `ResourceExhausted` upstream);
/// rejections/closure stringify here, at the transport boundary.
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
        cfold: [u8; 32],
        total_c: [u8; 32],
        count: u64,
    ) -> Result<SealHandle, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        self.handle.seal(ctx, cfold, total_c, count).await.map_err(to_backend_error)
    }

    async fn get_sealed_batch(&self, ctx: LoaderContext) -> Result<Option<SealRecord>, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        // A pure read of finalized state via the FS handle — no consensus submission.
        Ok(self.handle.seal_of(ctx).await)
    }
}
