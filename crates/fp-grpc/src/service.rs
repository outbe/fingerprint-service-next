//! The **v2** trust-surface [`FingerprintService`]: compute + in-context dedup +
//! two-step seal. Per `ComputeBatchFingerprint` it builds the spec-0001
//! `canonical(tx)`, drives the OPRF to `F`, and records/deduplicates each `F` in the
//! batch's `loader_context` through consensus (returning the first/duplicate
//! outcome); `SealBatch` **authenticates the attester that asked for the seal**, then
//! finalizes the batch, binding its declared `count` and `f_fold` to the cursor's finalized
//! claim pool. Error handling mirrors the BDP pattern via `crate::error`.
//!
//! ## Who may seal
//!
//! `SealBatch` requires `attester`, `seal_id` and `attester_sig`, and verifies the signature
//! **before anything is submitted to consensus**: it rebuilds the canonical request bytes
//! ([`fp_core::seal_request_message`]), recovers the signer's Ethereum address from the
//! 65-byte recoverable secp256k1 signature ([`fp_core::recover_attester`]), and requires that
//! address to equal the request's `attester` AND to be active in this deployment's
//! [`AttesterRegistry`](crate::AttesterRegistry). A failure is `PERMISSION_DENIED` with an
//! `AttesterRejectedError` detail and the batch is **not sealed** — the check is an
//! authorisation gate, not an annotation. The registry's source of truth is L2's
//! `AttesterRegistry`; this deployment provisions the address set from config until that read
//! exists, which changes where the set comes from and nothing about the check.
//!
//! `ComputeBatchFingerprint`'s `attester_sig`/`page_sig`/`attestation` stay carried and
//! unverified: page authentication is a separate item whose canonical bytes are not frozen.
//!
//! ## The certificate, on both paths
//!
//! Both `SealBatch` and `GetSealedBatch` return the **seal certificate** (`fs_epoch`,
//! `worldwide_day`, `group_key`, `dst`, `handle_sig`), from one code path
//! ([`FingerprintService::seal_certificate`]): the committee threshold-signs the batch's
//! handle with the epoch key `PK_e` it already holds as shares, under the seal-specific
//! hash-to-curve domain [`DST_SEAL`](fp_core::FpSuite::DST_SEAL) — no separate signing key, no
//! `PK_att` ceremony. Every input to the signed message is read from the finalized
//! `SealRecord`: the pool epoch, the consensus day the seal applied at, and (since the seal
//! became authenticated) the attester address and the attempt id the front door verified. So
//! the enclave certifies facts the **committee** established, a replayed seal re-signs the
//! identical bytes, and the read path needs no new request fields and re-signs nothing that
//! was never verified. The key and the tag ride along because the BDP configures no committee.
//!
//! An empty `handle_sig` is the contracted *no certificate* answer (the BDP's `NotServedYet`
//! path), never an error: the seal is finalized either way. It means the committee could not
//! sign — no quorum, or, on a read of an old batch, an `fs_epoch` whose shares are gone.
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
use fp_core::{fr_to_be32, handle_message, recover_attester, seal_request_message, FpSuite, PsoFpV1};
use fp_types::dedup::{ClaimEntry, ClaimStatus, LoaderContext, SealRecord};

use crate::attester::{AttesterRegistry, NoAttesters};
use crate::convert::{fingerprint_parts, fixed, fixed32, preimage_from, require_loader_context};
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
    /// Who may seal here. Defaults to [`NoAttesters`] — a service that was never told its
    /// attesters cannot authenticate one, and failing closed is the only safe reading of a
    /// missing allowlist.
    attesters: Arc<dyn AttesterRegistry>,
}

impl<B, D> Clone for FingerprintService<B, D> {
    fn clone(&self) -> Self {
        Self {
            oprf: self.oprf.clone(),
            dedup: self.dedup.clone(),
            schemes: self.schemes.clone(),
            calendar: self.calendar,
            attesters: self.attesters.clone(),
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
        Self {
            oprf,
            dedup: Arc::new(dedup),
            schemes: Arc::new(SchemePolicy::default()),
            calendar: Calendar::production(0),
            attesters: Arc::new(NoAttesters),
        }
    }

    /// Accept seals from the attesters this registry holds, instead of from nobody.
    ///
    /// Production wiring passes the configured (`attesters { addresses = [...] }`) set; the L2
    /// `AttesterRegistry` read replaces the *source* here later, not the check. Without this
    /// call every `SealBatch` is refused `PERMISSION_DENIED`, which is the correct behavior for
    /// a compute-only deployment and a loud one for a misconfigured sealing node.
    pub fn with_attester_registry(mut self, attesters: impl AttesterRegistry) -> Self {
        self.attesters = Arc::new(attesters);
        self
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

    /// Ask the committee for the seal certificate over a finalized `record` — **the one
    /// certification path**, shared by `SealBatch` and `GetSealedBatch` so the two can never
    /// answer differently about the same seal.
    ///
    /// Every input to the signed message comes out of `record`: the attester address and the
    /// attempt id the front door verified at seal time, and the epoch and day the committee
    /// itself established. Nothing is taken from the calling request — which is exactly why
    /// the read path can certify at all, and why it needs no new wire fields.
    ///
    /// `None` is a normal answer, never an error:
    ///
    /// - the committee could not sign (no quorum, transport). On a READ this is also the
    ///   retired-epoch case: past the retention window every share of `record.fs_epoch` has
    ///   been erased (S4), so no committee can reproduce the signature any more, and the read
    ///   returns the record's facts without a certificate.
    /// - the certificate did not verify here.
    ///
    /// The seal is already finalized in replicated state by the time this runs, so failing the
    /// RPC would hide an established fact behind a transport error; the contract instead says
    /// an empty `handle_sig` means *no certificate*, which the BDP handles as its
    /// `NotServedYet` path. A caller that wants one simply retries — the signature is
    /// deterministic, so any later attempt reproduces the identical bytes.
    async fn seal_certificate(
        &self,
        ctx: LoaderContext,
        record: &SealRecord,
        rpc: &'static str,
    ) -> Option<HandleCertificate> {
        // Exactly the bytes the BDP recomputes from what it sent (`bdp-fs-handle-v2`), built
        // from the record's established facts alone.
        let message = handle_message(
            &record.attester,
            ctx.as_bytes(),
            &record.seal_id,
            record.fs_epoch,
            record.worldwide_day,
        );
        let certificate = match self.oprf.sign_seal_handle(record.fs_epoch, message.clone()).await {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    rpc, fs_epoch = record.fs_epoch, error = %e,
                    "no seal certificate — the committee could not sign the seal handle \
                     (on a read of an old batch, expect a retired epoch)"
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
                rpc,
                fs_epoch = record.fs_epoch,
                "the committee's seal certificate did not verify under PK_e; withholding it"
            );
            return None;
        }
        Some(certificate)
    }

    /// The certificate's three wire fields, or three empty values for the contracted
    /// *no certificate* answer. Both handlers build their response through this, so a
    /// certified seal and a certified read are byte-identical by construction.
    fn certificate_fields(certificate: Option<HandleCertificate>) -> (Bytes, FastStr, Bytes) {
        match certificate {
            Some(c) => (Bytes::from(c.group_key), FastStr::new(c.dst), Bytes::from(c.signature)),
            None => (Bytes::new(), FastStr::empty(), Bytes::new()),
        }
    }

    /// Authenticate a `SealBatch` request: recover the signer of `attester_sig` over the
    /// canonical request bytes and require it to be the declared attester AND an active one.
    ///
    /// Runs BEFORE the seal is submitted — a refused request must leave no trace in replicated
    /// state — and returns the typed [`FpError::AttesterRejected`] (→ `PERMISSION_DENIED` +
    /// `AttesterRejectedError`) for every way it can fail. The three failures are kept distinct
    /// in the `reason` because they call for different fixes: an unrecoverable signature is an
    /// encoder bug, a mismatch is the wrong key for the declared identity, and an unknown
    /// address is an organisation this deployment has not been told about.
    fn authenticate_seal(
        &self,
        ctx: LoaderContext,
        count: u64,
        f_fold: &[u8; 32],
        attester: &[u8; 20],
        seal_id: &[u8; 32],
        signature: &[u8; 65],
    ) -> Result<(), FpError> {
        let message = seal_request_message(ctx.as_bytes(), seal_id, count, f_fold);
        let recovered = recover_attester(&message, signature).map_err(|e| {
            warn!(attester = %hex(attester), error = %e, "SealBatch refused: unusable attester signature");
            FpError::AttesterRejected(format!("attester_sig does not recover a signer: {e}"))
        })?;
        if &recovered != attester {
            warn!(
                attester = %hex(attester), recovered = %hex(&recovered),
                "SealBatch refused: the signature recovers a different attester than the request declares"
            );
            return Err(FpError::AttesterRejected(
                "attester_sig recovers a different address than the request's attester".into(),
            ));
        }
        if !self.attesters.is_active(&recovered) {
            warn!(attester = %hex(&recovered), "SealBatch refused: not an active attester here");
            return Err(FpError::AttesterRejected(
                "the signing address is not an active attester of this network".into(),
            ));
        }
        Ok(())
    }
}

/// An address as lowercase hex, for log lines. Attester addresses are public identities (L2
/// lists them) — no key material and no user data, so logging one is safe and is what makes a
/// refusal diagnosable at all.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

    /// `SealBatch`: authenticate the attester, submit the batch's declared contents, await the
    /// finalized handle, and return the committee's certificate over it.
    ///
    /// The seal declares only what the FS can check — `count` and `f_fold`. The pre-plan
    /// `cfold`/`total_c` are gone: they ranged over `C`, which the FS does not hold, so it could
    /// only relay them. The batch's amount aggregate is computed in the BDP enclave and reaches L2
    /// through the enclave's per-batch quote, not through here.
    ///
    /// **The attester check runs in this handler, first.** `attester`, `seal_id` and
    /// `attester_sig` are required; the signature is verified over the canonical request bytes
    /// and the recovered address must be the declared, active attester (see
    /// [`Self::authenticate_seal`]). A failure is `PERMISSION_DENIED` and **nothing is
    /// submitted** — an unauthorised seal must not exist in replicated state, so this cannot be
    /// deferred into the apply, which has no signature to check by then anyway.
    ///
    /// Content validation, by contrast, happens INSIDE the consensus apply: the seal's
    /// `(ctx, fs_epoch)` pool must pass all three bindings — the count binding (`PL-255`), the
    /// pool-sum binding (decomposition sound and consistent with the bucket's indexed claims), and
    /// the fold binding (the declared `f_fold` equals the pool's own accumulator) — before a
    /// `SealRecord` is cut. Any failed binding surfaces through the one
    /// [`DedupBackendError::Failed`](crate::dedup::DedupBackendError::Failed) →
    /// `DedupRejectedError` / `Aborted` path, deterministic on every node. The split is the
    /// natural one: who may seal is a question about this request, what the seal contains is a
    /// question about replicated state.
    async fn seal_batch(
        &self,
        req: Request<pb::SealBatchRequest>,
    ) -> Result<Response<pb::SealBatchResponse>, Status> {
        let r = req.into_inner();
        let ctx = require_loader_context(r.loader_context.as_ref()).map_err(fp_error_to_status)?;
        // REQUIRED: the fold binding always runs, so an omitted `f_fold` could only fail as a
        // mismatch against zeros. Rejecting it here names the actual problem instead.
        let f_fold = fixed32(r.f_fold.as_ref(), "f_fold").map_err(fp_error_to_status)?;
        // The seal's identity inputs. All three are required and all three are checked for
        // shape BEFORE anything is verified or submitted: they enter the bytes the attester
        // signed and the bytes the committee will sign, so a mis-sized one is named as the
        // producer bug it is rather than surfacing as a signature that mysteriously fails.
        let attester = fixed::<20>(r.attester.as_ref(), "attester").map_err(fp_error_to_status)?;
        let seal_id = fixed::<32>(r.seal_id.as_ref(), "seal_id").map_err(fp_error_to_status)?;
        let signature = fixed::<65>(r.attester_sig.as_ref(), "attester_sig").map_err(fp_error_to_status)?;
        self.authenticate_seal(ctx, r.count, &f_fold, &attester, &seal_id, &signature)
            .map_err(fp_error_to_status)?;
        info!(count = r.count, attester = %hex(&attester), "gRPC v2 SealBatch");
        let handle = self.dedup.seal(ctx, r.count, f_fold, attester, seal_id).await.map_err(|e| {
            warn!(count = r.count, error = %e, "v2 SealBatch failed");
            fp_error_to_status(FpError::from(e))
        })?;
        let record = handle.record;
        // The certificate is best-effort over an already-finalized seal; see
        // [`Self::seal_certificate`] for why `None` is an answer and not an error.
        let certificate = self.seal_certificate(ctx, &record, "SealBatch").await;
        let (group_key, dst, handle_sig) = Self::certificate_fields(certificate);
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

    /// `GetSealedBatch`: recover a sealed batch's finalized record by cursor — **certificate
    /// included**, so a lost `SealBatch` response is fully recoverable from any replica.
    ///
    /// The read carries no inputs but the cursor and needs none: every value the handle message
    /// binds — the attester, the attempt id, the epoch, the day — is an established fact on the
    /// record, so this asks the committee to re-sign the message it already signed and returns
    /// the identical five fields `SealBatch` did (one code path,
    /// [`Self::seal_certificate`]). Nothing unverified is re-signed and no caller-supplied value
    /// enters the signature.
    ///
    /// An unsealed cursor is `sealed = false`, a normal negative answer. An empty `handle_sig`
    /// on a sealed one is the contracted *no certificate*: in practice the batch's `fs_epoch` is
    /// retired and its shares are erased, so the signature cannot be produced any more — the
    /// record's own facts still come back.
    async fn get_sealed_batch(
        &self,
        req: Request<pb::GetSealedBatchRequest>,
    ) -> Result<Response<pb::GetSealedBatchResponse>, Status> {
        let ctx = require_loader_context(req.into_inner().loader_context.as_ref()).map_err(fp_error_to_status)?;
        let record = self.dedup.get_sealed_batch(ctx).await.map_err(|e| {
            warn!(error = %e, "v2 GetSealedBatch failed");
            fp_error_to_status(FpError::from(e))
        })?;
        let resp = match record {
            Some(r) => {
                let certificate = self.seal_certificate(ctx, &r, "GetSealedBatch").await;
                let (group_key, dst, handle_sig) = Self::certificate_fields(certificate);
                pb::GetSealedBatchResponse {
                    sealed: true,
                    count: r.count,
                    applied_height: r.applied_height,
                    f_fold: Bytes::copy_from_slice(&r.f_fold),
                    // The committee's epoch and day, recovered from the finalized record.
                    fs_epoch: r.fs_epoch,
                    worldwide_day: r.worldwide_day,
                    group_key,
                    dst,
                    handle_sig,
                    _unknown_fields: Default::default(),
                }
            }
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
    use fp_core::attester::{attester_address, sign_as_attester};
    use fp_core::{GroupKey, Point, PsoFpV1, Variant};

    use crate::attester::ConfigAttesterRegistry;
    use crate::dedup::{DedupBackend, DedupBackendError, NoDedup};
    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    use crate::net::pso::transaction_fingerprinting::fingerprint::v2::FingerprintService as _;
    use crate::oprf::InProcessOprf;

    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;
    /// The day the mock committee dates a sealed batch to (the record's `worldwide_day`).
    const SEAL_DAY: u64 = 20_354;
    const SEAL_ID: [u8; 32] = [0x5D; 32];
    const CTX: [u8; 32] = [0x33; 32];

    /// The test attester's secp256k1 wallet key. Its address is DERIVED, never written down:
    /// a test that hardcoded both could pass while the derivation was wrong.
    const ATTESTER_SK: [u8; 32] = [0x5A; 32];
    /// A second key, so "signed by someone else" is a real signature by a real other party
    /// rather than corrupted bytes.
    const OTHER_SK: [u8; 32] = [0x7C; 32];

    /// The attester address the registry below holds.
    fn attester() -> [u8; 20] {
        attester_address(&ATTESTER_SK)
    }

    /// The configured registry every sealing test wires in — the address set a production node
    /// gets from `attesters { addresses = [...] }` (and, later, from the L2 registry).
    fn registry() -> ConfigAttesterRegistry {
        ConfigAttesterRegistry::new([attester()])
    }

    /// A `SealBatchRequest` signed by `sk` over the values it actually carries — the producer's
    /// side of the wire contract, exercised rather than restated.
    fn signed_seal(sk: &[u8; 32], ctx: [u8; 32], count: u64, f_fold: [u8; 32]) -> pb::SealBatchRequest {
        let message = fp_core::seal_request_message(&ctx, &SEAL_ID, count, &f_fold);
        pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&ctx),
            count,
            f_fold: Bytes::copy_from_slice(&f_fold),
            attestation: Bytes::new(),
            attester_sig: Bytes::copy_from_slice(&sign_as_attester(sk, &message)),
            attester: Bytes::copy_from_slice(&attester_address(sk)),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            _unknown_fields: Default::default(),
        }
    }

    /// The honest request the registry accepts: signed by the configured attester over
    /// `(CTX, SEAL_ID, 5, [3; 32])`.
    fn honest_seal() -> pb::SealBatchRequest {
        signed_seal(&ATTESTER_SK, CTX, 5, [3; 32])
    }

    /// A service whose registry holds the test attester (so a correctly signed seal passes).
    fn sealing_service(dedup: MockDedup) -> FingerprintService<InProcessOprf, MockDedup> {
        FingerprintService::new(oprf(), dedup).with_attester_registry(registry())
    }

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
    /// extracted the wire fields correctly, since the response echoes none of them):
    /// `(ctx, count, f_fold, attester, seal_id)`.
    type SealArgs = (LoaderContext, u64, [u8; 32], [u8; 20], [u8; 32]);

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
            attester: [u8; 20],
            seal_id: [u8; 32],
        ) -> Result<SealHandle, DedupBackendError> {
            self.seals.lock().unwrap().push((ctx, count, f_fold, attester, seal_id));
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
                    // The two facts the front door verified, recorded as the real state
                    // machine records them (they are what the certificate is built from).
                    attester,
                    seal_id,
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
    // (cursor, count, f_fold, attester, seal_id) — verified via the captured backend args,
    // since the response echoes none of them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_handle_and_forwards_fields() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = sealing_service(mock);
        let resp = svc.seal_batch(Request::new(honest_seal())).await.expect("seal").into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.applied_height, 7);
        let captured = seals.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let (ctx, count, f_fold, attester, seal_id) = captured[0];
        assert_eq!(ctx.as_bytes(), &CTX, "cursor forwarded");
        assert_eq!(count, 5, "count forwarded");
        assert_eq!(f_fold, [3; 32], "f_fold forwarded");
        // The attester reaches the state machine only after being VERIFIED here, which is what
        // makes it an established fact on the record rather than a relayed claim.
        assert_eq!(attester, attester_address(&ATTESTER_SK), "the verified attester forwarded");
        assert_eq!(seal_id, SEAL_ID, "seal_id forwarded");
    }

    // The seal certificate: a correctly signed request comes back with a threshold signature
    // over the handle, and it verifies under the BDP's own rule, over the response's own bytes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_a_verifiable_certificate() {
        let svc = sealing_service(MockDedup::new([]));
        let resp = svc.seal_batch(Request::new(honest_seal())).await.expect("seal").into_inner();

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
        let message =
            handle_message(&attester(), &CTX, &SEAL_ID, resp.fs_epoch, resp.worldwide_day);
        assert!(
            bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &message),
            "e(handle_sig, G2) == e(H2C(handle_message, dst), group_key) must hold"
        );
        // ...and only over that message: a handle re-dated by an untrusted host does not verify.
        let tampered =
            handle_message(&attester(), &CTX, &SEAL_ID, resp.fs_epoch, resp.worldwide_day + 1);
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

    // The three identity fields are REQUIRED. An omitted one is INVALID_ARGUMENT (a shape
    // problem, named), not PERMISSION_DENIED (an authorisation verdict) — and in every case
    // NOTHING reaches consensus: an unauthenticated seal must leave no trace in replicated state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_requires_attester_seal_id_and_signature() {
        for (name, mutate) in [
            ("attester", (|r: &mut pb::SealBatchRequest| r.attester = Bytes::new()) as fn(&mut _)),
            ("seal_id", |r: &mut pb::SealBatchRequest| r.seal_id = Bytes::new()),
            ("attester_sig", |r: &mut pb::SealBatchRequest| r.attester_sig = Bytes::new()),
        ] {
            let (mock, seals) = MockDedup::with_seal_capture();
            let svc = sealing_service(mock);
            let mut req = honest_seal();
            mutate(&mut req);
            let status = svc.seal_batch(Request::new(req)).await.expect_err("must reject");
            assert_eq!(status.code(), Code::InvalidArgument, "missing {name}");
            assert!(seals.lock().unwrap().is_empty(), "missing {name} must not reach consensus");
        }
    }

    // A present-but-wrong-length identity field is a producer bug that must be named, not
    // signed over or hashed into a message that then fails to authenticate for no visible
    // reason. Checked BEFORE anything is submitted.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_rejects_malformed_identity_fields() {
        for (name, mutate) in [
            (
                "attester",
                (|r: &mut pb::SealBatchRequest| r.attester = Bytes::copy_from_slice(&[0xA7; 19]))
                    as fn(&mut _),
            ),
            ("seal_id", |r: &mut pb::SealBatchRequest| r.seal_id = Bytes::copy_from_slice(&[0x5D; 16])),
            (
                "attester_sig",
                |r: &mut pb::SealBatchRequest| r.attester_sig = Bytes::copy_from_slice(&[0u8; 64]),
            ),
        ] {
            let (mock, seals) = MockDedup::with_seal_capture();
            let svc = sealing_service(mock);
            let mut req = honest_seal();
            mutate(&mut req);
            let status = svc.seal_batch(Request::new(req)).await.expect_err("must reject");
            assert_eq!(status.code(), Code::InvalidArgument, "short {name}");
            assert!(seals.lock().unwrap().is_empty(), "short {name} must not reach consensus");
        }
    }

    // An attester nobody registered cannot seal, however valid its signature: the signature
    // proves who signed, the REGISTRY decides who may. This is the whole ownership check.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_an_unknown_attester() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = sealing_service(mock);
        // Correctly signed, self-consistent — and by a party this deployment never heard of.
        let req = signed_seal(&OTHER_SK, CTX, 5, [3; 32]);
        let status = svc.seal_batch(Request::new(req)).await.expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(seals.lock().unwrap().is_empty(), "an unknown attester must not reach consensus");

        // ...and with NO registry at all (the `NoAttesters` default) even the honest attester
        // is refused: a node that was never told its attesters fails closed.
        let bare = FingerprintService::new(oprf(), MockDedup::new([]));
        let status = bare.seal_batch(Request::new(honest_seal())).await.expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied, "no registry ⇒ nobody may seal");
    }

    // The request declares one attester and the signature recovers another: refused. Without
    // this comparison a valid signature by ANY registered attester would seal under any name.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_an_address_mismatch() {
        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = sealing_service(mock);
        // Signed by the OTHER key, but claiming to be the registered attester.
        let mut req = signed_seal(&OTHER_SK, CTX, 5, [3; 32]);
        req.attester = Bytes::copy_from_slice(&attester());
        let status = svc.seal_batch(Request::new(req)).await.expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(seals.lock().unwrap().is_empty(), "a mismatch must not reach consensus");
    }

    // Every signed field is bound: tampering with the cursor, the attempt id, the count or the
    // fold after signing recovers a DIFFERENT address, so the seal is refused. This is what
    // makes the signature an authorisation of one specific batch rather than of the sealer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_a_tampered_request() {
        for (field, mutate) in [
            (
                "loader_context",
                (|r: &mut pb::SealBatchRequest| r.loader_context = Bytes::copy_from_slice(&[0x44; 32]))
                    as fn(&mut _),
            ),
            ("seal_id", |r: &mut pb::SealBatchRequest| r.seal_id = Bytes::copy_from_slice(&[0x11; 32])),
            ("count", |r: &mut pb::SealBatchRequest| r.count += 1),
            ("f_fold", |r: &mut pb::SealBatchRequest| r.f_fold = Bytes::copy_from_slice(&[4; 32])),
        ] {
            let (mock, seals) = MockDedup::with_seal_capture();
            let svc = sealing_service(mock);
            let mut req = honest_seal();
            mutate(&mut req);
            let status = svc.seal_batch(Request::new(req)).await.expect_err("must refuse");
            assert_eq!(status.code(), Code::PermissionDenied, "tampered {field}");
            assert!(seals.lock().unwrap().is_empty(), "tampered {field} must not reach consensus");
        }
    }

    // The same attacks stated from the other side: a signature the attester really made, but
    // over ANOTHER cursor or ANOTHER attempt, does not authorise this one. (A replay of an old
    // authorisation onto a new batch is exactly the case this refuses.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_a_signature_over_another_batch() {
        // Signed over a different cursor, transplanted onto this request.
        let elsewhere = signed_seal(&ATTESTER_SK, [0x99; 32], 5, [3; 32]);
        let mut req = honest_seal();
        req.attester_sig = elsewhere.attester_sig;
        let svc = sealing_service(MockDedup::new([]));
        assert_eq!(
            svc.seal_batch(Request::new(req)).await.expect_err("must refuse").code(),
            Code::PermissionDenied,
            "a signature over another cursor authorises nothing here"
        );

        // Signed over a different attempt id, same everything else.
        let other_attempt = fp_core::seal_request_message(&CTX, &[0x11; 32], 5, &[3; 32]);
        let mut req = honest_seal();
        req.attester_sig = Bytes::copy_from_slice(&sign_as_attester(&ATTESTER_SK, &other_attempt));
        let svc = sealing_service(MockDedup::new([]));
        assert_eq!(
            svc.seal_batch(Request::new(req)).await.expect_err("must refuse").code(),
            Code::PermissionDenied,
            "a signature over another seal_id authorises nothing here"
        );
    }

    // The malleable twin of an accepted signature (`s' = n - s`, `v` flipped) recovers the SAME
    // attester and is refused anyway: one authorisation, one byte string.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_refuses_a_high_s_signature() {
        use k256::ecdsa::Signature;
        use k256::elliptic_curve::PrimeField;

        let honest = honest_seal();
        let mut sig: [u8; 65] = honest.attester_sig.as_ref().try_into().expect("65 bytes");
        let parsed = Signature::from_slice(&sig[..64]).expect("the produced signature parses");
        sig[32..64].copy_from_slice(&(-*parsed.s()).to_repr());
        sig[64] = if sig[64] == 27 { 28 } else { 27 };

        let (mock, seals) = MockDedup::with_seal_capture();
        let svc = sealing_service(mock);
        let req = pb::SealBatchRequest { attester_sig: Bytes::copy_from_slice(&sig), ..honest };
        let status = svc.seal_batch(Request::new(req)).await.expect_err("must refuse");
        assert_eq!(status.code(), Code::PermissionDenied);
        assert!(seals.lock().unwrap().is_empty(), "a malleable signature must not reach consensus");
    }

    // seal_batch rejects malformed input: an empty cursor, and a present-but-wrong-length f_fold.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_rejects_bad_input() {
        let svc = sealing_service(MockDedup::new([]));
        // Empty cursor → InvalidArgument.
        let req = pb::SealBatchRequest { loader_context: Bytes::new(), ..honest_seal() };
        assert_eq!(
            svc.seal_batch(Request::new(req)).await.expect_err("empty ctx").code(),
            Code::InvalidArgument
        );

        // A malformed `f_fold` IS rejected — the FS reads it, so a producer's encoder bug should
        // surface here rather than as a binding that fails for no visible reason.
        let req = pb::SealBatchRequest { f_fold: Bytes::copy_from_slice(&[3; 16]), ..honest_seal() };
        assert_eq!(
            svc.seal_batch(Request::new(req)).await.expect_err("short f_fold").code(),
            Code::InvalidArgument
        );
    }

    // GetSealedBatch returns the finalized record for a sealed cursor — AND certifies it: the
    // record holds the attester and the attempt id the front door verified, so the read rebuilds
    // the same handle message, re-signs it (deterministically) and returns a certificate that
    // verifies under the BDP's own rule. No new request fields; nothing unverified re-signed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_returns_record_and_certificate() {
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
        };
        let svc = sealing_service(MockDedup::with_stored_seal(record));
        let req = pb::GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(&CTX),
            _unknown_fields: Default::default(),
        };
        let resp = svc.get_sealed_batch(Request::new(req)).await.expect("read").into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.f_fold.as_ref(), &[1; 32], "the read returns the stored, FS-computed fold");
        assert_eq!(resp.count, 9);
        assert_eq!(resp.applied_height, 42);
        assert_eq!(resp.fs_epoch, EPOCH_V1);
        assert_eq!(resp.worldwide_day, SEAL_DAY);
        // The certificate, checked exactly as the enclave would.
        assert_eq!(resp.group_key.len(), 96);
        assert_eq!(resp.handle_sig.len(), 48);
        assert_eq!(resp.dst.as_str(), "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_");
        let message = handle_message(&attester(), &CTX, &SEAL_ID, resp.fs_epoch, resp.worldwide_day);
        assert!(
            bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &message),
            "the read path's certificate must verify under the delivered PK_e"
        );
    }

    // The read returns the IDENTICAL five certificate fields `SealBatch` did, for the same
    // sealed batch — one code path, one deterministic signature, so a caller that lost the seal
    // response recovers it byte for byte rather than something merely equivalent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_returns_the_same_certificate_as_seal_batch() {
        let sealed = {
            let svc = sealing_service(MockDedup::new([]));
            svc.seal_batch(Request::new(honest_seal())).await.expect("seal").into_inner()
        };
        // The record the mock's `seal` cut, as the store would hold it.
        let record = SealRecord {
            f_fold: [3; 32],
            count: 5,
            applied_height: 7,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: attester(),
            seal_id: SEAL_ID,
        };
        let svc = sealing_service(MockDedup::with_stored_seal(record));
        let req = pb::GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(&CTX),
            _unknown_fields: Default::default(),
        };
        let read = svc.get_sealed_batch(Request::new(req)).await.expect("read").into_inner();

        assert_eq!(read.fs_epoch, sealed.fs_epoch);
        assert_eq!(read.worldwide_day, sealed.worldwide_day);
        assert_eq!(read.group_key, sealed.group_key, "the same committee key");
        assert_eq!(read.dst, sealed.dst, "the same tag");
        assert_eq!(read.handle_sig, sealed.handle_sig, "byte-identical signature");
        assert!(!read.handle_sig.is_empty(), "and it is a real certificate, not two empties");
    }

    // GetSealedBatch on an unsealed cursor is a normal negative answer (sealed=false), not an error.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_unsealed_is_negative() {
        let svc = sealing_service(MockDedup::new([]));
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
        let svc = sealing_service(MockDedup::new([]));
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
