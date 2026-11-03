//! Adapts the unified [`FsMailbox`] to the gRPC [`fp_grpc::DedupBackend`] seam — forwards
//! `claim`/`seal`/`certify` to this node's always-on FS mailbox (the FS engine subsumes the
//! dedup plane), keeping `fp-grpc` free of a consensus dependency.
//!
//! The same mailbox backs [`SealReader`], the fp-p2p `SealLookup` seam: the Evaluate actor
//! answers a `"H"` frame only from finalized seal state and a `"N"` frame only from the
//! finalized epoch directory, and these are the reads it uses — the very ones
//! `GetSealedBatch` and `GetEpoch` serve, so a signer and a reader can never disagree about
//! what this node's state says.

use fp_consensus::{FsMailbox, FsSubmitError};
use fp_core::{FpSuite, PsoFpV1};
use fp_grpc::{DedupBackend, DedupBackendError, SignedEpochEntry};
use fp_state::dedup::{ClaimEntry, ClaimOutcome, LoaderContext, SealHandle, SealRecord};
use futures::future::BoxFuture;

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
    async fn claim(
        &self,
        fs_epoch: u32,
        entries: Vec<ClaimEntry>,
    ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        self.handle
            .claim(fs_epoch, entries)
            .await
            .map_err(to_backend_error)
    }

    async fn seal(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        count: u64,
        f_fold: [u8; 32],
        attester: [u8; 20],
        seal_id: [u8; 32],
    ) -> Result<SealHandle, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        // `attester`/`seal_id` were verified at the front door (the enclave signed them and L2
        // holds the enclave as an active deployment of that attester); this adapter only
        // forwards them into the log.
        self.handle
            .seal(ctx, fs_epoch, count, f_fold, attester, seal_id)
            .await
            .map_err(to_backend_error)
    }

    async fn certify(
        &self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
        fs_epoch: u32,
        group_key: [u8; 96],
        signature: [u8; 48],
    ) -> Result<SealHandle, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        self.handle
            .certify(ctx, pool_epoch, seal_id, fs_epoch, group_key, signature)
            .await
            .map_err(to_backend_error)
    }

    async fn get_sealed_batch(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: Option<[u8; 32]>,
    ) -> Result<Option<SealRecord>, DedupBackendError> {
        if !self.enabled {
            return Err(DedupBackendError::NotConfigured);
        }
        // A pure read of finalized state via the FS handle — no consensus submission.
        Ok(match seal_id {
            Some(id) => self.handle.attempt_of(ctx, fs_epoch, id).await,
            None => self.handle.seal_of(ctx, fs_epoch).await,
        })
    }

    /// Deliberately NOT gated on `dedup.enabled`: the directory exists on every full node
    /// (the FS engine always carries the management plane), and a compute-only deployment
    /// still has a chain worth reading.
    async fn get_epoch(&self, epoch: u32) -> Result<Option<SignedEpochEntry>, DedupBackendError> {
        let Some(record) = self.handle.epoch_entry(epoch).await else {
            return Err(DedupBackendError::Failed("FS state closed".into()));
        };
        Ok(record.map(|r| SignedEpochEntry {
            entry: r.entry,
            sig_prev: r
                .sig_prev
                .map(|s| PsoFpV1::compress(&s).try_into().expect("a compressed G1 is 48 bytes")),
        }))
    }
}

/// The Evaluate actor's read side of finalized state ([`fp_p2p::SealLookup`]) — seal records
/// and the epoch directory — over the same FS mailbox the dedup seam uses.
///
/// A newtype rather than an impl on `FsMailbox` because both the trait and the type are
/// foreign to this crate — the same reason [`FsBackendAdapter`] exists. It is deliberately NOT
/// gated on `dedup.enabled`: that flag governs the client-facing surface, while this is the
/// node's own signing rule, and a node that answered `"H"` from an empty view would be
/// declining to sign a batch its state does in fact establish.
#[derive(Clone)]
pub struct SealReader(FsMailbox<PsoFpV1>);

impl SealReader {
    /// Wrap a node's FS mailbox as the seal-state read the `"H"` path signs from.
    pub fn new(handle: FsMailbox<PsoFpV1>) -> Self {
        Self(handle)
    }
}

impl fp_p2p::SealLookup for SealReader {
    fn attempt_of(
        &self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
    ) -> BoxFuture<'_, Option<SealRecord>> {
        Box::pin(self.0.attempt_of(ctx, pool_epoch, seal_id))
    }

    fn entry_digest(&self, epoch: u32) -> BoxFuture<'_, Option<[u8; 32]>> {
        Box::pin(async move { self.0.epoch_entry(epoch).await?.map(|r| r.entry.digest()) })
    }
}
