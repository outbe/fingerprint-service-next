//! The dedup seam the single [`FingerprintService`](crate::FingerprintService) uses
//! to record computed fingerprints into the replicated dedup store — in the batch's
//! context — and await the finalized first/duplicate outcome.
//!
//! Defined as a trait here (beside its OPRF sibling, [`crate::oprf_backend`] —
//! plan §3.5's co-location) so this transport crate has no dependency on the
//! consensus engine: the binary adapts a `fp_consensus::FsMailbox` to this trait
//! (avoiding an `fp-grpc → fp-consensus` cycle). The outcome vocabulary comes from
//! the `fp_types::dedup` leaf, so no storage/runtime subtree rides along.

use std::future::Future;

use fp_core::EpochEntry;
use fp_types::dedup::{
    ClaimCheck, ClaimEntry, ClaimOutcome, ClaimRefusal, LoaderContext, SealHandle, SealRecord,
};

/// One epoch of the self-certifying directory as replicated state holds it: the canonical
/// entry and, once the previous committee's `CertifyEpoch` has applied, its signature over
/// the entry digest (BLS12-381 G1, compressed — the wire converts it to EIP-2537).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedEpochEntry {
    /// The canonical entry.
    pub entry: EpochEntry,
    /// The epoch `e−1` committee's signature over `entry.digest()`; `None` for epoch 0 and
    /// until it is recovered.
    pub sig_prev: Option<[u8; 48]>,
}

/// Why a dedup backend could not produce an outcome — **typed** so the service maps each
/// class to its own gRPC status code instead of a blanket `Aborted`:
/// [`NotConfigured`](DedupBackendError::NotConfigured) → `FailedPrecondition` (permanent for
/// this node — don't retry here), [`Busy`](DedupBackendError::Busy) → `ResourceExhausted`
/// (retryable — shed load, NFR-6), [`Failed`](DedupBackendError::Failed) → `Aborted`.
/// [`ClaimRefused`](DedupBackendError::ClaimRefused) is the one rejection kept typed, because
/// the claim path answers it per record instead of failing the page.
#[derive(Debug, Clone, thiserror::Error)]
pub enum DedupBackendError {
    /// This deployment does not expose dedup (compute-only): permanent for this node.
    #[error("dedup not configured on this service")]
    NotConfigured,
    /// The node is overloaded (consensus mempool at capacity): retryable.
    #[error("dedup overloaded (retry later)")]
    Busy,
    /// The claim/seal could not complete (a consensus rejection or closure), stringified at
    /// this transport boundary. Every deterministic `FsRejection` value lands here — the
    /// `PL-255` `SealCountMismatch` and the Phase-7 seal sum binding's `SealSumMismatch` /
    /// `SealPoolUnsound` alike (all `Aborted` + `DedupRejectedError` detail downstream) —
    /// so a new server-side rejection never needs a new variant or a proto change.
    #[error("{0}")]
    Failed(String),
    /// The claim rule refused the whole claim into `fs_epoch` on the applying block's day —
    /// the epoch is past its retention, or ahead of the network's clock. Deterministic on every
    /// node, like [`Self::Failed`], but typed: it is a fact about the page's records in that
    /// epoch, which `ComputeBatchFingerprint` reports per record, not a failed request.
    #[error("claim into fs_epoch {fs_epoch} refused: {refusal:?}")]
    ClaimRefused {
        /// The refused epoch.
        fs_epoch: u32,
        /// Why.
        refusal: ClaimRefusal,
    },
}

/// A consensus-backed dedup backend. `claim`/`seal` **submit to the log and await
/// finalization**, returning the finalized outcome (the synchronous single-service
/// model).
pub trait DedupBackend: Send + Sync + 'static {
    /// Claim a page of fingerprints (all in `fs_epoch`) under one cursor; await
    /// finalization; return the per-entry first/duplicate outcome, in entry order. A claim the
    /// rule refuses for its epoch (past retention, or ahead of the clock) is
    /// [`DedupBackendError::ClaimRefused`].
    fn claim(
        &self,
        fs_epoch: u32,
        entries: Vec<ClaimEntry>,
    ) -> impl Future<Output = Result<Vec<ClaimOutcome>, DedupBackendError>> + Send;

    /// Whether a claim into `fs_epoch` would be refused, judged by the claim rule on the day of
    /// the last block this node applied — or [`ClaimCheck::NoAppliedDay`] while this node has
    /// applied none since it started, which is not "claimable": it cannot yet tell a live epoch
    /// from an erased one. A pure read of finalized state, asked before an epoch's OPRF round
    /// is spent: the clock only moves forward, so an epoch refused as expired here is refused
    /// by any later apply too. An epoch reported ahead is not final (the read's day lags the
    /// applying block's), so the apply stays the authority for it and for everything else.
    fn claim_refusal(
        &self,
        fs_epoch: u32,
    ) -> impl Future<Output = Result<ClaimCheck, DedupBackendError>> + Send;

    /// Seal one of a batch's claim pools (`fs_epoch`); await finalization; return the handle.
    /// A cursor whose records settled in two epochs is sealed once per pool (PL-408).
    ///
    /// Only what the FS can check crosses this seam. `count` is bound to the cursor's finalized
    /// first-claim pool, and `f_fold` ranges over the `(F, ctx)` pairs the FS finalized itself, so
    /// the apply **recomputes and compares** it (all-zero ⇒ not declared; the binding is gated on
    /// a configured height). The seal carries no amount aggregate at all: the FS could not check
    /// one, so `Σ C_j` stays in the BDP enclave and reaches L2 through its per-batch quote.
    ///
    /// `attester` and `seal_id` are ESTABLISHED FACTS by the time they cross this seam: the
    /// handler verified the enclave's signature over them and found the enclave an active
    /// deployment of that attester in the [`EnclaveRegistry`](crate::EnclaveRegistry) before
    /// calling, and a request that failed either check never gets here. They are replicated with
    /// the seal so the record can carry them — they are the remaining inputs to the handle
    /// message the committee signs, and holding them is what lets `get_sealed_batch` return a
    /// certificate too.
    fn seal(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        count: u64,
        f_fold: [u8; 32],
        attester: [u8; 20],
        seal_id: [u8; 32],
    ) -> impl Future<Output = Result<SealHandle, DedupBackendError>> + Send;

    /// Attach the committee's certificate to the proposed attempt `seal_id` at the cursor's
    /// `pool_epoch` pool; await finalization; return the record as replicated state now holds
    /// it.
    ///
    /// A second command rather than part of `seal`, because the signature covers the record
    /// the seal produces (its count, fold and pool epoch). The signing epoch is `pool_epoch`:
    /// each pool is certified under its own epoch's attestation key, so no other epoch is
    /// named. The apply verifies the certificate on every replica — the key must be the one
    /// the finalized directory holds for `pool_epoch`, and the signature must verify over the
    /// handle message rebuilt from the record — so a certificate that cannot pass comes back
    /// as a rejection and nothing is stored. A record that already holds one is an idempotent
    /// no-op returning the original.
    fn certify(
        &self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
        group_key: [u8; 96],
        signature: [u8; 48],
    ) -> impl Future<Output = Result<SealHandle, DedupBackendError>> + Send;

    /// Read a finalized seal record (`GetSealedBatch`): the attempt `seal_id` names, or with
    /// `None` the pool's current attempt (the `Confirmed` one, else the latest proposal); `None`
    /// if there is no such record. A pure read of finalized state (no consensus submission),
    /// so a lost seal response is recoverable (`FR-3`).
    fn get_sealed_batch(
        &self,
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: Option<[u8; 32]>,
    ) -> impl Future<Output = Result<Option<SealRecord>, DedupBackendError>> + Send;

    /// Read `epoch`'s canonical directory entry and predecessor signature (`GetEpoch`, and
    /// the `epoch_entry` every certified seal response carries), or `None` if this node's
    /// finalized directory holds no entry for it. A pure read of finalized state.
    fn get_epoch(
        &self,
        epoch: u32,
    ) -> impl Future<Output = Result<Option<SignedEpochEntry>, DedupBackendError>> + Send;
}

/// A dedup backend that is not wired to a consensus instance: the compute-only
/// path (empty `loader_context`) never calls it, and it errors if asked to. Used by
/// tests and by a deployment that only exposes the fingerprint-compute API.
#[derive(Clone, Copy, Default, Debug)]
pub struct NoDedup;

impl DedupBackend for NoDedup {
    async fn claim(
        &self,
        _fs_epoch: u32,
        _entries: Vec<ClaimEntry>,
    ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
        Err(DedupBackendError::NotConfigured)
    }

    async fn claim_refusal(&self, _fs_epoch: u32) -> Result<ClaimCheck, DedupBackendError> {
        Err(DedupBackendError::NotConfigured)
    }

    async fn seal(
        &self,
        _ctx: LoaderContext,
        _fs_epoch: u32,
        _count: u64,
        _f_fold: [u8; 32],
        _attester: [u8; 20],
        _seal_id: [u8; 32],
    ) -> Result<SealHandle, DedupBackendError> {
        Err(DedupBackendError::NotConfigured)
    }

    async fn certify(
        &self,
        _ctx: LoaderContext,
        _pool_epoch: u32,
        _seal_id: [u8; 32],
        _group_key: [u8; 96],
        _signature: [u8; 48],
    ) -> Result<SealHandle, DedupBackendError> {
        Err(DedupBackendError::NotConfigured)
    }

    async fn get_sealed_batch(
        &self,
        _ctx: LoaderContext,
        _fs_epoch: u32,
        _seal_id: Option<[u8; 32]>,
    ) -> Result<Option<SealRecord>, DedupBackendError> {
        Err(DedupBackendError::NotConfigured)
    }

    async fn get_epoch(&self, _epoch: u32) -> Result<Option<SignedEpochEntry>, DedupBackendError> {
        Err(DedupBackendError::NotConfigured)
    }
}
