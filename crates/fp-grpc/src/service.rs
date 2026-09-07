//! The **v2** trust-surface [`FingerprintService`]: compute + in-context dedup +
//! two-step seal. Per `ComputeBatchFingerprint` it builds the spec-0001
//! `canonical(tx)`, drives the OPRF to `F`, and records/deduplicates each `F` in the
//! batch's `loader_context` through consensus (returning the first/duplicate
//! outcome); `SealBatch` finalizes the batch, binding its declared `count` and `f_fold`
//! to the cursor's finalized claim pool. The optional
//! `attester_sig`/`attester`/`page_sig`/`attestation` fields are carried on the wire but
//! not yet verified (the identity-enforcement milestone): when the check lands,
//! `attester_sig` is verified against the **L2 `AttesterRegistry`** by the request's
//! attester address — the organisation's attester key, never a per-enclave key. Error
//! handling mirrors the BDP pattern via `crate::error`.
//!
//! Likewise the seal certificate on `SealBatchResponse`/`GetSealedBatchResponse`
//! (`fs_epoch`, `worldwide_day`, `group_key`, `dst`, `handle_sig`) is part of the wire
//! contract but not yet produced: this service returns those fields empty, and an empty
//! `handle_sig` means *no certificate* — the BDP's `NotServedYet` path, not an error.
//! Signing them is sealing plan phase 3.
//!
//! The FS is amount-blind and stays that way: the seal carries no amount aggregate, because
//! the FS could not check one. `Σ C_j` is computed in the BDP enclave and travels to L2 through
//! its per-batch quote.

use std::collections::BTreeMap;
use std::sync::Arc;

use pilota::{Bytes, FastStr};
use tracing::{info, warn};
use volo_grpc::{Request, Response, Status};

use fp_canonical::{Calendar, SchemePolicy};
use fp_core::fr_to_be32;
use fp_types::dedup::{ClaimEntry, ClaimStatus};

use crate::convert::{fingerprint_parts, fixed32, preimage_from, require_loader_context};
use crate::dedup::DedupBackend;
use crate::error::{fp_error_to_status, invalid_argument, FpError};
use crate::oprf_backend::OprfBackend;
use crate::net::pso::transaction_fingerprinting::fingerprint::v2 as pb;

/// The v2 service: computes fingerprints over any [`OprfBackend`] AND
/// records/deduplicates them (in the batch's `loader_context`) via any
/// [`DedupBackend`], plus finalizes seals. Cheap to clone (backends behind `Arc`).
pub struct FingerprintService<B, D> {
    oprf: Arc<B>,
    dedup: Arc<D>,
    schemes: Arc<SchemePolicy>,
    /// The deployment calendar (`dedup.genesis_secs` + `dedup.epoch_len_secs`) — the
    /// settlement-timestamp → key-epoch mapping.
    calendar: Calendar,
}

impl<B, D> Clone for FingerprintService<B, D> {
    fn clone(&self) -> Self {
        Self {
            oprf: self.oprf.clone(),
            dedup: self.dedup.clone(),
            schemes: self.schemes.clone(),
            calendar: self.calendar,
        }
    }
}

impl<B: OprfBackend, D: DedupBackend> FingerprintService<B, D> {
    /// Build the service over a committee backend + a dedup backend, accepting the
    /// default financial-institution identifier schemes ([`SchemePolicy::default`]).
    pub fn new(oprf: B, dedup: D) -> Self {
        Self::from_arc(Arc::new(oprf), dedup)
    }

    /// Build over an already-shared OPRF backend (so v1 and v2 can share one committee).
    /// The calendar defaults to production days at genesis 0; production wiring sets the
    /// deployment calendar via [`Self::with_calendar`].
    pub fn from_arc(oprf: Arc<B>, dedup: D) -> Self {
        Self { oprf, dedup: Arc::new(dedup), schemes: Arc::new(SchemePolicy::default()), calendar: Calendar::production(0) }
    }

    /// Accept the given financial-institution identifier schemes instead of the default set — the
    /// configured (`fingerprint.financial_institution_id_schemes`) policy. Must match every other node
    /// on the network, and the v1 service sharing this committee.
    pub fn with_scheme_policy(mut self, schemes: SchemePolicy) -> Self {
        self.schemes = Arc::new(schemes);
        self
    }

    /// Use the deployment calendar (`dedup.genesis_secs` + `dedup.epoch_len_secs`) —
    /// epochs are genesis-relative, so every node (and every client picking a `PK_e`)
    /// must use the same calendar, and the v1 service sharing this committee must too.
    pub fn with_calendar(mut self, calendar: Calendar) -> Self {
        self.calendar = calendar;
        self
    }

    /// The accepted-scheme policy this service enforces.
    pub fn scheme_policy(&self) -> &SchemePolicy {
        &self.schemes
    }

    fn to_fingerprint(be: [u8; 32]) -> pb::Fingerprint {
        let (fingerprint, compact_fingerprint) = fingerprint_parts(be);
        pb::Fingerprint { fingerprint, compact_fingerprint, _unknown_fields: Default::default() }
    }
}

/// Map a dedup [`ClaimStatus`] to the wire `(DedupStatus, winning_context)` pair.
fn dedup_status(status: &ClaimStatus) -> (pb::DedupStatus, Bytes) {
    match status {
        ClaimStatus::Claimed => (pb::DedupStatus::DEDUP_STATUS_FIRST, Bytes::new()),
        ClaimStatus::Idempotent => (pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT, Bytes::new()),
        ClaimStatus::Duplicate { winning_ctx } => {
            (pb::DedupStatus::DEDUP_STATUS_DUPLICATE, Bytes::copy_from_slice(winning_ctx.as_bytes()))
        }
    }
}

impl<B: OprfBackend, D: DedupBackend> pb::FingerprintService for FingerprintService<B, D> {
    async fn compute_batch_fingerprint(
        &self,
        req: Request<pb::ComputeBatchFingerprintRequest>,
    ) -> Result<Response<pb::ComputeBatchFingerprintResponse>, Status> {
        let inner = req.into_inner();
        let batch = inner.transaction_batch;
        // v2 always dedups: the batch cursor is required.
        let ctx = require_loader_context(inner.loader_context.as_ref()).map_err(fp_error_to_status)?;
        info!(items = batch.len(), "gRPC v2 ComputeBatchFingerprint");

        // Build every preimage, grouping by key epoch so each epoch is one committee
        // fan-out round (the gateway combines all its points at once).
        let mut by_epoch: BTreeMap<u32, Vec<(FastStr, Vec<u8>)>> = BTreeMap::new();
        for item in &batch {
            let data = item
                .transaction_data
                .as_ref()
                .ok_or_else(|| invalid_argument("transaction_data missing"))?;
            let (epoch, preimage) = preimage_from(
                &self.schemes,
                &self.calendar,
                data.bank_identifier.as_ref(),
                data.amount.as_ref(),
                data.settlement_date,
                data.direction.inner(),
            )
            .map_err(fp_error_to_status)?;
            by_epoch.entry(epoch).or_default().push((item.item_id.clone(), preimage));
        }

        let mut results = Vec::with_capacity(batch.len());
        for (epoch, items) in by_epoch {
            let (ids, preimages): (Vec<FastStr>, Vec<Vec<u8>>) = items.into_iter().unzip();
            let fingerprints = self.oprf.fingerprint_batch(epoch, preimages).await.map_err(|e| {
                warn!(epoch, error = %e, "v2 ComputeBatchFingerprint OPRF failed");
                fp_error_to_status(FpError::from(e))
            })?;
            let fps: Vec<[u8; 32]> = fingerprints.iter().map(fr_to_be32).collect();

            // Record/deduplicate this epoch's F's in context (submit → await
            // finalization). `claim` returns exactly one outcome per entry in entry
            // order, so `ids` / `fps` / `applied` are index-aligned — map POSITIONALLY.
            // We must NOT key the outcome by F: two items in one batch can share an F
            // (identical tx fields), and the store reports them distinctly (the first
            // Claimed, the second Idempotent under the same cursor). An F-keyed map
            // would collapse those two into one entry and mis-report both.
            let entries: Vec<ClaimEntry> = fps.iter().map(|f| ClaimEntry::new(*f, ctx)).collect();
            let applied = self.dedup.claim(epoch, entries).await.map_err(|e| {
                warn!(epoch, error = %e, "v2 ComputeBatchFingerprint dedup failed");
                fp_error_to_status(FpError::from(e))
            })?;
            debug_assert_eq!(applied.len(), fps.len(), "dedup returns one outcome per entry");

            for ((item_id, f), outcome) in ids.into_iter().zip(fps).zip(applied) {
                let (status, winning_context) = dedup_status(&outcome.status);
                results.push(pb::compute_batch_fingerprint_response::ItemFingerprint {
                    item_id,
                    fingerprint: Some(Self::to_fingerprint(f)),
                    dedup_status: status,
                    winning_context,
                });
            }
        }
        Ok(Response::new(pb::ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }

    /// `SealBatch`: submit the batch's declared contents and await the finalized handle.
    ///
    /// The seal declares only what the FS can check — `count` and `f_fold`. The pre-plan
    /// `cfold`/`total_c` are gone: they ranged over `C`, which the FS does not hold, so it could
    /// only relay them. The batch's amount aggregate is computed in the BDP enclave and reaches L2
    /// through the enclave's per-batch quote, not through here.
    ///
    /// Server-side validation happens INSIDE the consensus apply, not in this handler: the seal's
    /// `(ctx, fs_epoch)` pool must pass all three bindings — the count binding (`PL-255`), the
    /// pool-sum binding (decomposition sound and consistent with the bucket's indexed claims), and
    /// the fold binding (the declared `f_fold` equals the pool's own accumulator, once activated) —
    /// before a `SealRecord` is cut. Any failed binding surfaces through the one
    /// [`DedupBackendError::Failed`](crate::dedup::DedupBackendError::Failed) →
    /// `DedupRejectedError` / `Aborted` path, deterministic on every node.
    async fn seal_batch(
        &self,
        req: Request<pb::SealBatchRequest>,
    ) -> Result<Response<pb::SealBatchResponse>, Status> {
        let r = req.into_inner();
        let ctx = require_loader_context(r.loader_context.as_ref()).map_err(fp_error_to_status)?;
        // REQUIRED: the fold binding always runs, so an omitted `f_fold` could only fail as a
        // mismatch against zeros. Rejecting it here names the actual problem instead.
        let f_fold = fixed32(r.f_fold.as_ref(), "f_fold").map_err(fp_error_to_status)?;
        info!(count = r.count, "gRPC v2 SealBatch");
        let handle = self.dedup.seal(ctx, r.count, f_fold).await.map_err(|e| {
            warn!(count = r.count, error = %e, "v2 SealBatch failed");
            fp_error_to_status(FpError::from(e))
        })?;
        Ok(Response::new(pb::SealBatchResponse {
            sealed: true,
            applied_height: handle.record.applied_height,
            // The seal certificate is phase 3: the committee does not threshold-sign handles
            // yet, so these stay empty. An empty `handle_sig` is the contracted "no
            // certificate" answer (the BDP's `NotServedYet` path), not an error.
            fs_epoch: 0,
            worldwide_day: 0,
            group_key: Bytes::new(),
            dst: FastStr::empty(),
            handle_sig: Bytes::new(),
            _unknown_fields: Default::default(),
        }))
    }

    async fn get_sealed_batch(
        &self,
        req: Request<pb::GetSealedBatchRequest>,
    ) -> Result<Response<pb::GetSealedBatchResponse>, Status> {
        let ctx = require_loader_context(req.into_inner().loader_context.as_ref()).map_err(fp_error_to_status)?;
        let resp = match self.dedup.get_sealed_batch(ctx).await.map_err(|e| {
            warn!(error = %e, "v2 GetSealedBatch failed");
            fp_error_to_status(FpError::from(e))
        })? {
            Some(r) => pb::GetSealedBatchResponse {
                sealed: true,
                count: r.count,
                applied_height: r.applied_height,
                f_fold: Bytes::copy_from_slice(&r.f_fold),
                // Empty for the same reason as on `SealBatchResponse`: the finalized record
                // holds no certificate to recover until the committee signs handles (phase 3).
                fs_epoch: 0,
                worldwide_day: 0,
                group_key: Bytes::new(),
                dst: FastStr::empty(),
                handle_sig: Bytes::new(),
                // The two values a reader needs to rebuild the handle message from this
                // response alone. Empty here for the same reason: the record does not carry
                // them yet — recording the front door's verified attester and the attempt id
                // is the seal-time identity check (phase 2).
                attester: Bytes::new(),
                seal_id: Bytes::new(),
                _unknown_fields: Default::default(),
            },
            // Unsealed cursor: a normal negative answer, not an error.
            None => pb::GetSealedBatchResponse { sealed: false, ..Default::default() },
        };
        Ok(Response::new(resp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, VecDeque};
    use std::sync::Mutex;

    use rand::{rngs::StdRng, SeedableRng};
    use volo_grpc::Code;

    use fp_state::management::dkg::LocalCommittee;
    use fp_types::dedup::{ClaimOutcome, LoaderContext, SealHandle, SealRecord};
    use fp_core::PsoFpV1;

    use crate::dedup::{DedupBackend, DedupBackendError, NoDedup};
    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintService as _;
    use crate::oprf::InProcessOprf;

    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;

    /// The captured argument tuple of a `seal` call (so a test can assert the handler
    /// extracted the wire fields correctly, since the response echoes none of them).
    type SealArgs = (LoaderContext, u64, [u8; 32]);

    /// A dedup backend that replays a scripted sequence of [`ClaimStatus`] (one per
    /// claimed entry, in order) so the wire-mapping is tested independently of real
    /// consensus; `seal` records its args (shared handle) and echoes the aggregates at
    /// a fixed height.
    struct MockDedup {
        statuses: Mutex<VecDeque<ClaimStatus>>,
        seals: Arc<Mutex<Vec<SealArgs>>>,
        /// The record `get_sealed_batch` returns (None ⇒ unsealed).
        stored_seal: Option<SealRecord>,
    }
    impl MockDedup {
        fn new(statuses: impl IntoIterator<Item = ClaimStatus>) -> Self {
            Self {
                statuses: Mutex::new(statuses.into_iter().collect()),
                seals: Arc::new(Mutex::new(Vec::new())),
                stored_seal: None,
            }
        }
        /// The mock plus a shared handle to inspect the seal args it captured.
        fn with_seal_capture() -> (Self, Arc<Mutex<Vec<SealArgs>>>) {
            let m = Self::new([]);
            let seals = m.seals.clone();
            (m, seals)
        }
        /// A mock whose `get_sealed_batch` returns `record`.
        fn with_stored_seal(record: SealRecord) -> Self {
            Self { stored_seal: Some(record), ..Self::new([]) }
        }
    }
    impl DedupBackend for MockDedup {
        async fn claim(
            &self,
            _fs_epoch: u32,
            entries: Vec<ClaimEntry>,
        ) -> Result<Vec<ClaimOutcome>, DedupBackendError> {
            let mut q = self.statuses.lock().unwrap();
            Ok(entries
                .iter()
                .map(|e| ClaimOutcome { f: e.f, status: q.pop_front().expect("scripted status") })
                .collect())
        }
        async fn seal(
            &self,
            ctx: LoaderContext,
            count: u64,
            f_fold: [u8; 32],
        ) -> Result<SealHandle, DedupBackendError> {
            self.seals.lock().unwrap().push((ctx, count, f_fold));
            Ok(SealHandle { ctx, record: SealRecord { f_fold, count, applied_height: 7 } })
        }
        async fn get_sealed_batch(&self, _ctx: LoaderContext) -> Result<Option<SealRecord>, DedupBackendError> {
            Ok(self.stored_seal)
        }
    }

    fn oprf() -> InProcessOprf {
        let mut rng = StdRng::seed_from_u64(0x5e);
        let dealt = LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7).unwrap().dealt_key();
        InProcessOprf::from_dealt(EPOCH_V1, &dealt)
    }

    fn item(id: &str, units: u64) -> pb::compute_batch_fingerprint_request::Item {
        pb::compute_batch_fingerprint_request::Item {
            item_id: FastStr::new(id),
            transaction_data: Some(pb::TransactionFingerprintData {
                bank_identifier: FastStr::new("dbc:GB:NWBK"),
                amount: Some(common::Money {
                    currency: common::Currency::CURRENCY_GBP,
                    units,
                    atto: 0,
                    _unknown_fields: Default::default(),
                }),
                settlement_date: SECS_V1,
                direction: pb::Direction::DIRECTION_DEBIT,
                _unknown_fields: Default::default(),
            }),
        }
    }

    // v2 compute_batch maps each dedup outcome to the wire (DedupStatus, winning_context).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_maps_dedup_outcomes() {
        let winner = LoaderContext::new([0x77; 32]);
        // Distinct units ⇒ distinct F, so each item maps to its own scripted status.
        let svc = FingerprintService::new(
            oprf(),
            MockDedup::new([
                ClaimStatus::Claimed,
                ClaimStatus::Duplicate { winning_ctx: winner },
                ClaimStatus::Idempotent,
            ]),
        );
        let req = pb::ComputeBatchFingerprintRequest {
            transaction_batch: vec![item("a", 11), item("b", 22), item("c", 33)],
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            page_sig: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let resp = svc.compute_batch_fingerprint(Request::new(req)).await.expect("v2 batch").into_inner();
        let by_id: HashMap<_, _> = resp.results.into_iter().map(|r| (r.item_id.to_string(), r)).collect();
        assert_eq!(by_id["a"].dedup_status, pb::DedupStatus::DEDUP_STATUS_FIRST);
        assert_eq!(by_id["b"].dedup_status, pb::DedupStatus::DEDUP_STATUS_DUPLICATE);
        assert_eq!(by_id["b"].winning_context.as_ref(), winner.as_bytes(), "duplicate echoes winning cursor");
        assert_eq!(by_id["c"].dedup_status, pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT);
        assert!(by_id["a"].winning_context.is_empty(), "first claim has no winner");
    }

    // Two items in ONE batch sharing an F (identical tx fields ⇒ identical F) must keep
    // DISTINCT dedup verdicts by position — the first Claimed (FIRST), the second
    // Idempotent (IDEMPOTENT). A regression to an F-keyed map would collapse both to the
    // last verdict; this pins the positional mapping.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_same_fingerprint_items_do_not_collapse() {
        let svc = FingerprintService::new(
            oprf(),
            MockDedup::new([ClaimStatus::Claimed, ClaimStatus::Idempotent]),
        );
        let req = pb::ComputeBatchFingerprintRequest {
            transaction_batch: vec![item("a", 11), item("b", 11)], // same units ⇒ same F
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            page_sig: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let resp = svc.compute_batch_fingerprint(Request::new(req)).await.expect("v2 batch").into_inner();
        let by_id: HashMap<_, _> = resp.results.iter().map(|r| (r.item_id.to_string(), r)).collect();
        assert_eq!(by_id["a"].dedup_status, pb::DedupStatus::DEDUP_STATUS_FIRST);
        assert_eq!(by_id["b"].dedup_status, pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT);
        assert_eq!(
            by_id["a"].fingerprint.as_ref().unwrap().fingerprint,
            by_id["b"].fingerprint.as_ref().unwrap().fingerprint,
            "same tx ⇒ same F on both items"
        );
    }

    // v2 requires a loader_context (it always dedups) — empty is rejected.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_batch_requires_loader_context() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([]));
        let req = pb::ComputeBatchFingerprintRequest {
            transaction_batch: vec![item("a", 11)],
            loader_context: Bytes::new(),
            page_sig: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let status = svc.compute_batch_fingerprint(Request::new(req)).await.expect_err("must reject");
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    // v2 seal_batch echoes the finalized handle AND extracts the wire fields correctly
    // (cursor, count, f_fold) — verified via the captured backend args, since the
    // response echoes none of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_handle_and_forwards_fields() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = FingerprintService::new(oprf(), mock);
        let req = pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            count: 5,
            f_fold: Bytes::copy_from_slice(&[3; 32]),
            attestation: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::new(),
            seal_id: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        let resp = svc.seal_batch(Request::new(req)).await.expect("seal").into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.applied_height, 7);
        let captured = seals.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let (ctx, count, f_fold) = captured[0];
        assert_eq!(ctx.as_bytes(), &[0x33; 32], "cursor forwarded");
        assert_eq!(count, 5, "count forwarded");
        assert_eq!(f_fold, [3; 32], "f_fold forwarded");
    }


    // seal_batch rejects malformed input: an empty cursor, and a present-but-wrong-length f_fold.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_rejects_bad_input() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([]));
        let base = || pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            count: 5,
            f_fold: Bytes::copy_from_slice(&[3; 32]),
            attestation: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::new(),
            seal_id: Bytes::new(),
            _unknown_fields: Default::default(),
        };
        // Empty cursor → InvalidArgument.
        let mut r = base();
        r.loader_context = Bytes::new();
        assert_eq!(svc.seal_batch(Request::new(r)).await.expect_err("empty ctx").code(), Code::InvalidArgument);

        // A malformed `f_fold` IS rejected — the FS reads it, so a producer's encoder bug should
        // surface here rather than as a binding that fails for no visible reason.
        let mut r = base();
        r.f_fold = Bytes::copy_from_slice(&[3; 16]);
        assert_eq!(
            svc.seal_batch(Request::new(r)).await.expect_err("short f_fold").code(),
            Code::InvalidArgument
        );
    }

    // GetSealedBatch returns the finalized record for a sealed cursor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_returns_record() {
        let record = SealRecord { f_fold: [1; 32], count: 9, applied_height: 42 };
        let svc = FingerprintService::new(oprf(), MockDedup::with_stored_seal(record));
        let req = pb::GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            _unknown_fields: Default::default(),
        };
        let resp = svc.get_sealed_batch(Request::new(req)).await.expect("read").into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.f_fold.as_ref(), &[1; 32], "the read returns the stored, FS-computed fold");
        assert_eq!(resp.count, 9);
        assert_eq!(resp.applied_height, 42);
    }

    // GetSealedBatch on an unsealed cursor is a normal negative answer (sealed=false), not an error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_unsealed_is_negative() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([]));
        let req = pb::GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            _unknown_fields: Default::default(),
        };
        let resp = svc.get_sealed_batch(Request::new(req)).await.expect("read").into_inner();
        assert!(!resp.sealed);
        assert_eq!(resp.count, 0);
        assert_eq!(resp.applied_height, 0);
        assert!(resp.f_fold.is_empty());
    }

    // GetSealedBatch requires a cursor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_requires_loader_context() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([]));
        let req = pb::GetSealedBatchRequest { loader_context: Bytes::new(), _unknown_fields: Default::default() };
        let status = svc.get_sealed_batch(Request::new(req)).await.expect_err("must reject");
        assert_eq!(status.code(), Code::InvalidArgument);
    }

    // On a compute-only deployment (NoDedup) GetSealedBatch is not configured →
    // FailedPrecondition (so a regression that reads FS state on a dedup-disabled node
    // would be caught).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_not_configured_without_dedup() {
        let svc = FingerprintService::new(oprf(), NoDedup);
        let req = pb::GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            _unknown_fields: Default::default(),
        };
        let status = svc.get_sealed_batch(Request::new(req)).await.expect_err("no dedup");
        assert_eq!(status.code(), Code::FailedPrecondition);
    }
}
