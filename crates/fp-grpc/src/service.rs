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
//! `SealBatch` also returns the **seal certificate** (`fs_epoch`, `worldwide_day`,
//! `group_key`, `dst`, `handle_sig`): the committee threshold-signs the batch's handle with
//! the epoch key `PK_e` it already holds as shares, under the seal-specific hash-to-curve
//! domain [`DST_SEAL`](fp_core::FpSuite::DST_SEAL) — no separate signing key, no `PK_att`
//! ceremony. `fs_epoch` and `worldwide_day` come from the finalized `SealRecord` (the pool
//! epoch the claims were made under, and the consensus day the seal applied at), so the
//! enclave certifies facts the **committee** established rather than values an untrusted host
//! put in a response; the key and the tag ride along because the BDP configures no committee.
//!
//! A certificate is produced only when the request carries both `attester` and `seal_id` —
//! they are inputs to the signed bytes and are optional until phase 2 enforces attester
//! identity — and only if the signature verifies here first. Otherwise the five fields stay
//! empty, and an empty `handle_sig` is the contracted *no certificate* answer (the BDP's
//! `NotServedYet` path), never an error: the seal itself is finalized either way.
//!
//! `GetSealedBatch` returns `fs_epoch`/`worldwide_day` from the record but **no** signature:
//! its request carries neither `attester` nor `seal_id`, and the FS does not store them (they
//! are not facts it verifies), so the signed message cannot be reconstructed on the read path.
//! The signature is deterministic, so re-signing would otherwise be free — recovering it needs
//! those two inputs on `GetSealedBatchRequest`, a cross-repo wire change not made here.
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
use fp_core::{fr_to_be32, handle_message, FpSuite, PsoFpV1};
use fp_types::dedup::{ClaimEntry, ClaimStatus, LoaderContext, SealRecord};

use crate::convert::{fingerprint_parts, fixed32, optional_fixed, preimage_from, require_loader_context};
use crate::dedup::DedupBackend;
use crate::error::{fp_error_to_status, invalid_argument, FpError};
use crate::oprf_backend::{HandleCertificate, OprfBackend};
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

    /// Ask the committee for the seal certificate over a finalized `record`, or `None` when
    /// there is none to produce.
    ///
    /// `None` is a normal answer, never an error, in three cases:
    ///
    /// - the request carried no `attester` or no `seal_id`. Both are inputs to the signed
    ///   bytes and both are optional on the wire until sealing plan phase 2 enforces attester
    ///   identity, so today's producers legitimately omit them.
    /// - the committee could not sign (no key for the epoch, no quorum, transport).
    /// - the certificate did not verify here.
    ///
    /// The seal is already finalized in replicated state by the time this runs, so failing the
    /// RPC would hide an established fact behind a transport error; the contract instead says
    /// an empty `handle_sig` means *no certificate*, which the BDP handles as its
    /// `NotServedYet` path. A caller that wants one retries `SealBatch` — the apply is
    /// idempotent and returns the committee's original epoch/day, so a retry re-signs the
    /// identical message.
    async fn seal_certificate(
        &self,
        attester: Option<[u8; 20]>,
        seal_id: Option<[u8; 32]>,
        ctx: LoaderContext,
        record: &SealRecord,
    ) -> Option<HandleCertificate> {
        let (Some(attester), Some(seal_id)) = (attester, seal_id) else {
            tracing::debug!(
                fs_epoch = record.fs_epoch,
                has_attester = attester.is_some(),
                has_seal_id = seal_id.is_some(),
                "SealBatch: no seal certificate — the request carries no attester and/or seal_id \
                 (both are inputs to the signed handle; optional until phase 2)"
            );
            return None;
        };
        // Exactly the bytes the BDP recomputes from what it sent (`bdp-fs-handle-v2`), over
        // the epoch and day the COMMITTEE established in `record`.
        let message =
            handle_message(&attester, ctx.as_bytes(), &seal_id, record.fs_epoch, record.worldwide_day);
        let certificate = match self.oprf.sign_seal_handle(record.fs_epoch, message.clone()).await {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    fs_epoch = record.fs_epoch, error = %e,
                    "SealBatch: the committee could not sign the seal handle; returning no certificate"
                );
                return None;
            }
        };
        // Re-verify the exact wire bytes under the exact rule the enclave will apply —
        // decode (which is the S2 validation) then `e(sig, G2) == e(H2C(msg, dst), PK_e)`.
        // The backend verified its own result too; this is the check over the octets that
        // actually leave the process, which is the artefact the other repo consumes.
        if !PsoFpV1::verify_handle_bytes(&certificate.group_key, &message, &certificate.signature) {
            warn!(
                fs_epoch = record.fs_epoch,
                "SealBatch: the committee's seal certificate did not verify under PK_e; withholding it"
            );
            return None;
        }
        Some(certificate)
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
        // The certificate's two request-side inputs, validated BEFORE anything is submitted:
        // they end up inside signed bytes, so a malformed one must be named here rather than
        // after the batch is already sealed. Absent is fine (phase 2 makes them mandatory).
        let attester = optional_fixed::<20>(r.attester.as_ref(), "attester").map_err(fp_error_to_status)?;
        let seal_id = optional_fixed::<32>(r.seal_id.as_ref(), "seal_id").map_err(fp_error_to_status)?;
        info!(count = r.count, "gRPC v2 SealBatch");
        let handle = self.dedup.seal(ctx, r.count, f_fold).await.map_err(|e| {
            warn!(count = r.count, error = %e, "v2 SealBatch failed");
            fp_error_to_status(FpError::from(e))
        })?;
        let record = handle.record;
        // The certificate is best-effort over an already-finalized seal; see
        // [`Self::seal_certificate`] for why `None` is an answer and not an error.
        let certificate = self.seal_certificate(attester, seal_id, ctx, &record).await;
        let (group_key, dst, handle_sig) = match certificate {
            Some(c) => (
                Bytes::from(c.group_key),
                FastStr::new(c.dst),
                Bytes::from(c.signature),
            ),
            None => (Bytes::new(), FastStr::empty(), Bytes::new()),
        };
        Ok(Response::new(pb::SealBatchResponse {
            sealed: true,
            applied_height: record.applied_height,
            // Both come from the finalized record, so they are the committee's statement
            // about the batch — and they are the two integers signed into `handle_sig`.
            fs_epoch: record.fs_epoch,
            worldwide_day: record.worldwide_day,
            group_key,
            dst,
            handle_sig,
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
                // The committee's epoch and day, recovered from the finalized record.
                fs_epoch: r.fs_epoch,
                worldwide_day: r.worldwide_day,
                // No signature on the read path — and not for cost reasons: the signature is
                // deterministic, so re-signing would be free. The signed message needs
                // `attester` and `seal_id`, which this request does not carry and the FS does
                // not store (they are not facts it verifies), so it cannot be reconstructed.
                // An empty `handle_sig` is the contracted "no certificate" answer; recovering
                // one needs those two inputs on `GetSealedBatchRequest`.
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
    use fp_types::dedup::{ClaimOutcome, SealHandle};
    use fp_core::{GroupKey, Point, PsoFpV1, Variant};

    use crate::dedup::{DedupBackend, DedupBackendError, NoDedup};
    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintService as _;
    use crate::oprf::InProcessOprf;

    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;
    /// The day the mock committee dates a sealed batch to (the record's `worldwide_day`).
    const SEAL_DAY: u64 = 20_354;
    const ATTESTER: [u8; 20] = [0xA7; 20];
    const SEAL_ID: [u8; 32] = [0x5D; 32];

    /// **The BDP's verification rule, written out over the response's own bytes** — the
    /// consumer's check (`bdp-sync-prover`'s `seal::verify_handle`) transliterated: decode the
    /// compressed key and signature (decoding IS the on-curve/subgroup validation), hash the
    /// message under the tag *the response delivered*, and pair. Deliberately built from
    /// commonware primitives rather than `FpSuite::verify_handle_bytes`, so it does not simply
    /// re-run the function the handler used.
    fn bdp_verify(group_key: &[u8], dst: &str, signature: &[u8], message: &[u8]) -> bool {
        use commonware_codec::DecodeExt;
        use commonware_math::algebra::HashToGroup;
        let (Ok(pk), Ok(sig)) =
            (<GroupKey<PsoFpV1>>::decode(group_key), <Point<PsoFpV1>>::decode(signature))
        else {
            return false;
        };
        let h = <Point<PsoFpV1> as HashToGroup>::hash_to_group(dst.as_bytes(), message);
        <PsoFpV1 as FpSuite>::Variant::verify(&pk, &h, &sig).is_ok()
    }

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
            Ok(SealHandle {
                ctx,
                record: SealRecord {
                    f_fold,
                    count,
                    applied_height: 7,
                    // The epoch the in-process committee actually serves, so the certificate
                    // path can sign; the day is the committee's own statement.
                    fs_epoch: EPOCH_V1,
                    worldwide_day: SEAL_DAY,
                },
            })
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


    // The seal certificate: a request carrying `attester` + `seal_id` comes back with a
    // threshold signature over the handle, and it verifies under the BDP's own rule, over the
    // response's own bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_a_verifiable_certificate() {
        let ctx = [0x33u8; 32];
        let svc = FingerprintService::new(oprf(), MockDedup::new([]));
        let req = pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&ctx),
            count: 5,
            f_fold: Bytes::copy_from_slice(&[3; 32]),
            attestation: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::copy_from_slice(&ATTESTER),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            _unknown_fields: Default::default(),
        };
        let resp = svc.seal_batch(Request::new(req)).await.expect("seal").into_inner();

        assert!(resp.sealed);
        // The two signed integers are the COMMITTEE's, taken from the finalized record.
        assert_eq!(resp.fs_epoch, EPOCH_V1, "the pool epoch the claims were made under");
        assert_eq!(resp.worldwide_day, SEAL_DAY, "the day the committee dated the batch to");
        assert_eq!(resp.group_key.len(), 96, "PK_e is a compressed G2 point");
        assert_eq!(resp.handle_sig.len(), 48, "the handle signature is a compressed G1 point");
        assert_eq!(
            resp.dst.as_str(),
            "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_",
            "the tag is delivered so the BDP hardcodes nothing"
        );
        assert!(resp.dst.is_ascii() && !resp.dst.is_empty(), "the BDP refuses any other shape");

        // The consumer's check, over exactly what the wire carries.
        let message = handle_message(&ATTESTER, &ctx, &SEAL_ID, resp.fs_epoch, resp.worldwide_day);
        assert!(
            bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &message),
            "e(handle_sig, G2) == e(H2C(handle_message, dst), group_key) must hold"
        );
        // ...and only over that message: a handle re-dated by an untrusted host does not verify.
        let tampered = handle_message(&ATTESTER, &ctx, &SEAL_ID, resp.fs_epoch, resp.worldwide_day + 1);
        assert!(
            !bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &tampered),
            "the signed day is bound"
        );
        // Nor under the OPRF tag — the domain separation the whole single-key design rests on.
        assert!(
            !bdp_verify(
                resp.group_key.as_ref(),
                "PSO-FP-v1-H2C_BLS12381G1_XMD:SHA-256_SSWU_RO_",
                resp.handle_sig.as_ref(),
                &message
            ),
            "a handle signature must not verify under the OPRF tag"
        );
    }

    // Without `attester` or without `seal_id` there is nothing to sign over: the seal still
    // succeeds and the response says so, but it carries NO certificate — the contracted
    // empty-`handle_sig` answer (the BDP's `NotServedYet` path), not an error. Both fields are
    // optional on the wire until sealing plan phase 2 enforces attester identity.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_without_attester_or_seal_id_has_no_certificate() {
        let base = || pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            count: 5,
            f_fold: Bytes::copy_from_slice(&[3; 32]),
            attestation: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::copy_from_slice(&ATTESTER),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            _unknown_fields: Default::default(),
        };
        for (name, req) in [
            ("neither", pb::SealBatchRequest { attester: Bytes::new(), seal_id: Bytes::new(), ..base() }),
            ("no attester", pb::SealBatchRequest { attester: Bytes::new(), ..base() }),
            ("no seal_id", pb::SealBatchRequest { seal_id: Bytes::new(), ..base() }),
        ] {
            let svc = FingerprintService::new(oprf(), MockDedup::new([]));
            let resp = svc.seal_batch(Request::new(req)).await.expect("seal still succeeds").into_inner();
            assert!(resp.sealed, "{name}: the batch is sealed regardless");
            assert_eq!(resp.applied_height, 7, "{name}");
            // The record's own facts are still returned...
            assert_eq!(resp.fs_epoch, EPOCH_V1, "{name}");
            assert_eq!(resp.worldwide_day, SEAL_DAY, "{name}");
            // ...but there is no certificate.
            assert!(resp.handle_sig.is_empty(), "{name}: empty handle_sig means no certificate");
            assert!(resp.group_key.is_empty(), "{name}");
            assert!(resp.dst.is_empty(), "{name}");
        }
    }

    // A present-but-wrong-length `attester`/`seal_id` is a producer bug that must be named,
    // not signed over: both go into the handle message, and the check happens BEFORE anything
    // is submitted to consensus.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_rejects_malformed_certificate_inputs() {
        let base = || pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            count: 5,
            f_fold: Bytes::copy_from_slice(&[3; 32]),
            attestation: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::copy_from_slice(&ATTESTER),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            _unknown_fields: Default::default(),
        };
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = FingerprintService::new(oprf(), mock);
        let mut r = base();
        r.attester = Bytes::copy_from_slice(&[0xA7; 19]);
        assert_eq!(
            svc.seal_batch(Request::new(r)).await.expect_err("short attester").code(),
            Code::InvalidArgument
        );
        let mut r = base();
        r.seal_id = Bytes::copy_from_slice(&[0x5D; 16]);
        assert_eq!(
            svc.seal_batch(Request::new(r)).await.expect_err("short seal_id").code(),
            Code::InvalidArgument
        );
        assert!(seals.lock().unwrap().is_empty(), "a malformed request must not reach consensus");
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
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
        };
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
        // The committee's epoch and day ARE recoverable from finalized state...
        assert_eq!(resp.fs_epoch, EPOCH_V1);
        assert_eq!(resp.worldwide_day, SEAL_DAY);
        // ...the signature is not: the read request carries neither `attester` nor `seal_id`,
        // and the FS stores neither (they are not facts it verifies), so the signed message
        // cannot be rebuilt here. Empty `handle_sig` is the contracted "no certificate".
        assert!(resp.handle_sig.is_empty(), "no certificate on the read path");
        assert!(resp.group_key.is_empty());
        assert!(resp.dst.is_empty());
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
