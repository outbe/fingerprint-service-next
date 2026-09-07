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
//! ceremony.
//!
//! **Certified once, at seal time, into replicated state.** After the seal applies, this node
//! builds the `v3` handle message from the finalized record and the **live** signing epoch
//! (the epoch whose share it holds now — not the record's, whose shares may be gone by the
//! time a batch is sealed after a rollover), runs one committee round, verifies the bytes, and
//! submits a `Certify` command; every replica re-verifies it against the epoch directory and
//! stores it on the record. The response is then answered **from the stored certificate**, not
//! from the signature this node happens to hold.
//!
//! That is what makes the read path trivial and honest: `GetSealedBatch` returns the stored
//! certificate or nothing, and never signs. It also makes a retry's answer identical by
//! construction rather than by re-deriving a deterministic signature on each node that is
//! asked — and it survives the signing epoch's erasure, which a re-signing read could not.
//!
//! If the round or its apply fails, the seal still succeeded: the response carries an empty
//! `handle_sig`, the contracted *no certificate* answer (the BDP's `NotServedYet` path), and
//! the reason is logged. A replayed `SealBatch` for a record that carries no certificate runs
//! the certification again — which is how a failed round heals.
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
use fp_types::dedup::{ClaimEntry, ClaimStatus, LoaderContext, SealCertificate, SealRecord};

use crate::convert::{fingerprint_parts, fixed32, preimage_from, require_loader_context, required_fixed};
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

    /// Certify a freshly-sealed `record`: run one committee round over its handle, verify the
    /// bytes, and submit the certificate to consensus. Returns the certificate as **replicated
    /// state now holds it** — which is what the response must carry — or `None` when there is
    /// none to produce.
    ///
    /// `None` is a normal answer, never an error:
    ///
    /// - this node holds no live share, so it has no epoch to sign under;
    /// - the committee could not sign (no quorum, transport, an epoch it does not serve);
    /// - the certificate did not verify here;
    /// - the `Certify` apply refused it or the submission failed.
    ///
    /// The seal is already finalized in replicated state by the time this runs, so failing the
    /// RPC would hide an established fact behind a transport error; the contract instead says
    /// an empty `handle_sig` means *no certificate*, which the BDP handles as its
    /// `NotServedYet` path. A caller that wants one retries `SealBatch`: the seal apply is
    /// idempotent, and an uncertified record makes this run again.
    ///
    /// The epoch signed under is [`OprfBackend::signing_epoch`](crate::OprfBackend::signing_epoch),
    /// the LIVE one — deliberately not `record.fs_epoch`. A batch sealed after a rollover would
    /// otherwise need shares that are being erased precisely so they cannot be used later.
    async fn certify_seal(&self, ctx: LoaderContext, record: &SealRecord) -> Option<SealCertificate> {
        let Some(fs_epoch) = self.oprf.signing_epoch().await else {
            warn!(
                pool_epoch = record.fs_epoch,
                "SealBatch: no live signing epoch on this node; returning no certificate"
            );
            return None;
        };
        // Exactly the bytes the BDP recomputes from what it sent (`bdp-fs-handle-v3`), over the
        // count, fold, attester, attempt id and day the COMMITTEE established in `record`, and
        // the epoch about to sign. Only the cursor travels; every signer rebuilds these bytes
        // from its own copy of the record.
        let message = handle_message(
            &record.attester,
            ctx.as_bytes(),
            &record.seal_id,
            record.count,
            &record.f_fold,
            fs_epoch,
            record.worldwide_day,
        );
        let certificate =
            match self.oprf.sign_seal_handle(fs_epoch, *ctx.as_bytes(), message.clone()).await {
                Ok(c) => c,
                Err(e) => {
                    warn!(
                        fs_epoch, error = %e,
                        "SealBatch: the committee could not sign the seal handle; returning no certificate"
                    );
                    return None;
                }
            };
        // Re-verify the exact wire bytes under the exact rule the enclave will apply — decode
        // (which is the S2 validation) then `e(sig, G2) == e(H2C(msg, dst), PK_e)`. The backend
        // verified its own result too; this is the check over the octets that actually leave
        // the process, which is the artefact the other repo consumes. It also spares consensus
        // a command that its apply would only reject.
        if !PsoFpV1::verify_handle_bytes(&certificate.group_key, &message, &certificate.signature) {
            warn!(
                fs_epoch,
                "SealBatch: the committee's seal certificate did not verify under PK_e; withholding it"
            );
            return None;
        }
        let (Ok(group_key), Ok(signature)) = (
            <[u8; 96]>::try_from(certificate.group_key.as_slice()),
            <[u8; 48]>::try_from(certificate.signature.as_slice()),
        ) else {
            warn!(fs_epoch, "SealBatch: the backend returned a mis-sized key/signature; withholding it");
            return None;
        };
        // Into the log: replicated state, not this node's memory, is where a certificate has to
        // live — the node a later read reaches is not this one, and the signing epoch's shares
        // will be erased long before the record's retention ends. Await the apply exactly as the
        // seal's was awaited, and answer with what the apply stored (identical bytes, but read
        // back rather than assumed).
        match self.dedup.certify(ctx, fs_epoch, group_key, signature).await {
            Ok(handle) => handle.record.certificate,
            Err(e) => {
                warn!(fs_epoch, error = %e, "SealBatch: the certificate could not be recorded; returning none");
                None
            }
        }
    }
}

/// The wire form of a stored certificate: `(fs_epoch, group_key, dst, handle_sig)`.
///
/// `dst` is this service's protocol constant rather than a stored value — the tag is not a
/// per-seal fact, it is what `handle_sig` was made under and is delivered only because the BDP
/// configures no committee and must hardcode nothing.
fn certificate_fields(certificate: Option<SealCertificate>) -> (u32, Bytes, FastStr, Bytes) {
    match certificate {
        Some(c) => (
            c.fs_epoch,
            Bytes::copy_from_slice(&c.group_key),
            FastStr::new(std::str::from_utf8(PsoFpV1::DST_SEAL).expect("DST_SEAL is ASCII")),
            Bytes::copy_from_slice(&c.signature),
        ),
        // No certificate: an empty `handle_sig` IS the contracted answer, and `fs_epoch` 0 with
        // it — the response's `fs_epoch` is the certificate's signing epoch, so with no
        // certificate there is no epoch to state.
        None => (0, Bytes::new(), FastStr::empty(), Bytes::new()),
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
        // The two identity inputs, validated BEFORE anything is submitted: both are RECORDED
        // as facts about the seal and both end up inside signed bytes, so a missing or
        // malformed one must be named here rather than substituted with something plausible.
        let attester = required_fixed::<20>(r.attester.as_ref(), "attester").map_err(fp_error_to_status)?;
        let seal_id = required_fixed::<32>(r.seal_id.as_ref(), "seal_id").map_err(fp_error_to_status)?;
        info!(count = r.count, "gRPC v2 SealBatch");
        let handle = self.dedup.seal(ctx, r.count, f_fold, attester, seal_id).await.map_err(|e| {
            warn!(count = r.count, error = %e, "v2 SealBatch failed");
            fp_error_to_status(FpError::from(e))
        })?;
        let record = handle.record;
        // Certify unless the record already carries a certificate. That covers both shapes of
        // a repeat: an honest retry of a certified batch answers with the ORIGINAL bytes and
        // signs nothing, while a retry of a batch whose certification round failed runs it
        // again — which is how a failed round heals, and why this is keyed on the record's
        // state rather than on whether this call cut the record.
        let certificate = match record.certificate {
            Some(c) => Some(c),
            None => self.certify_seal(ctx, &record).await,
        };
        let (fs_epoch, group_key, dst, handle_sig) = certificate_fields(certificate);
        Ok(Response::new(pb::SealBatchResponse {
            sealed: true,
            applied_height: record.applied_height,
            // The certificate's OWN epoch — the one it was signed under, which is the live
            // epoch at certification time and not necessarily the record's pool epoch.
            fs_epoch,
            // The record's day: what the committee dated the batch to, and what it signed.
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
            Some(r) => {
                // A pure read: the certificate is whatever replicated state holds, and this
                // path NEVER signs. Any replica therefore answers identically, including one
                // that never served the seal and one whose signing shares for that epoch are
                // long erased — neither of which could re-derive a signature.
                let (fs_epoch, group_key, dst, handle_sig) = certificate_fields(r.certificate);
                pb::GetSealedBatchResponse {
                    sealed: true,
                    count: r.count,
                    applied_height: r.applied_height,
                    f_fold: Bytes::copy_from_slice(&r.f_fold),
                    fs_epoch,
                    worldwide_day: r.worldwide_day,
                    group_key,
                    dst,
                    handle_sig,
                    // The remaining two inputs of the signed message, so a reader can rebuild
                    // it from this response alone — the point of the read existing at all.
                    attester: Bytes::copy_from_slice(&r.attester),
                    seal_id: Bytes::copy_from_slice(&r.seal_id),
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
    type SealArgs = (LoaderContext, u64, [u8; 32], [u8; 20], [u8; 32]);

    /// A dedup backend that replays a scripted sequence of [`ClaimStatus`] (one per
    /// claimed entry, in order) so the wire-mapping is tested independently of real
    /// consensus.
    ///
    /// The seal half models the ONE property the handler depends on: a certificate lives on
    /// the record, `certify` writes it there (first write wins), and a later `seal`/read of the
    /// same cursor returns the record as it now stands. Without that the handler's "certify
    /// only an uncertified record, then answer from what was stored" could not be tested at
    /// all.
    struct MockDedup {
        statuses: Mutex<VecDeque<ClaimStatus>>,
        seals: Arc<Mutex<Vec<SealArgs>>>,
        /// The sealed records this backend holds, by cursor — the mock's replicated state.
        records: Mutex<HashMap<LoaderContext, SealRecord>>,
        /// Certification attempts, so a test can assert one happened (or did not).
        certifies: Arc<Mutex<Vec<(LoaderContext, u32)>>>,
        /// `certify` fails, standing in for a round whose apply was rejected.
        certify_fails: bool,
    }
    impl MockDedup {
        fn new(statuses: impl IntoIterator<Item = ClaimStatus>) -> Self {
            Self {
                statuses: Mutex::new(statuses.into_iter().collect()),
                seals: Arc::new(Mutex::new(Vec::new())),
                records: Mutex::new(HashMap::new()),
                certifies: Arc::new(Mutex::new(Vec::new())),
                certify_fails: false,
            }
        }
        /// The mock plus a shared handle to inspect the seal args it captured.
        fn with_seal_capture() -> (Self, Arc<Mutex<Vec<SealArgs>>>) {
            let m = Self::new([]);
            let seals = m.seals.clone();
            (m, seals)
        }
        /// A mock already holding `record` for every cursor — the read path's fixture, and the
        /// "another node serves it" one.
        fn with_stored_seal(record: SealRecord) -> Self {
            let m = Self::new([]);
            m.records.lock().unwrap().insert(LoaderContext::new([0x33; 32]), record);
            m
        }
        /// A mock whose `certify` always fails: the failed-round path.
        fn refusing_certificates() -> Self {
            Self { certify_fails: true, ..Self::new([]) }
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
            // Idempotent, like the real apply: a re-seal of a sealed cursor returns the record
            // as it stands, certificate included.
            let record = *self.records.lock().unwrap().entry(ctx).or_insert(SealRecord {
                f_fold,
                count,
                applied_height: 7,
                // The epoch the in-process committee actually serves, so the certificate
                // path can sign; the day is the committee's own statement.
                fs_epoch: EPOCH_V1,
                worldwide_day: SEAL_DAY,
                attester,
                seal_id,
                certificate: None,
            });
            Ok(SealHandle { ctx, record })
        }
        async fn certify(
            &self,
            ctx: LoaderContext,
            fs_epoch: u32,
            group_key: [u8; 96],
            signature: [u8; 48],
        ) -> Result<SealHandle, DedupBackendError> {
            self.certifies.lock().unwrap().push((ctx, fs_epoch));
            if self.certify_fails {
                return Err(DedupBackendError::Failed("certify refused".into()));
            }
            let mut records = self.records.lock().unwrap();
            let record = records.get_mut(&ctx).ok_or(DedupBackendError::Failed("not sealed".into()))?;
            // First write wins, exactly as the apply does.
            if record.certificate.is_none() {
                record.certificate = Some(SealCertificate { fs_epoch, group_key, signature });
            }
            Ok(SealHandle { ctx, record: *record })
        }
        async fn get_sealed_batch(&self, ctx: LoaderContext) -> Result<Option<SealRecord>, DedupBackendError> {
            Ok(self.records.lock().unwrap().get(&ctx).copied())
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
            attester: Bytes::copy_from_slice(&ATTESTER),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            _unknown_fields: Default::default(),
        };
        let resp = svc.seal_batch(Request::new(req)).await.expect("seal").into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.applied_height, 7);
        let captured = seals.lock().unwrap();
        assert_eq!(captured.len(), 1);
        let (ctx, count, f_fold, attester, seal_id) = captured[0];
        assert_eq!(ctx.as_bytes(), &[0x33; 32], "cursor forwarded");
        assert_eq!(count, 5, "count forwarded");
        assert_eq!(f_fold, [3; 32], "f_fold forwarded");
        assert_eq!(attester, ATTESTER, "attester recorded with the seal");
        assert_eq!(seal_id, SEAL_ID, "attempt id recorded with the seal");
    }


    /// The seal request every certificate test sends.
    fn seal_request() -> pb::SealBatchRequest {
        pb::SealBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            count: 5,
            f_fold: Bytes::copy_from_slice(&[3; 32]),
            attestation: Bytes::new(),
            attester_sig: Bytes::new(),
            attester: Bytes::copy_from_slice(&ATTESTER),
            seal_id: Bytes::copy_from_slice(&SEAL_ID),
            _unknown_fields: Default::default(),
        }
    }

    /// The `v3` handle message for the record a `seal_request()` produces, under `fs_epoch`.
    fn expected_message(fs_epoch: u32) -> Vec<u8> {
        handle_message(&ATTESTER, &[0x33; 32], &SEAL_ID, 5, &[3; 32], fs_epoch, SEAL_DAY)
    }

    // The seal certificate: the seal comes back with a threshold signature over the `v3`
    // handle, and it verifies under the BDP's own rule, over the response's own bytes — and
    // over a message built from the RECORD's count and fold, which is what `v3` added.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_returns_a_verifiable_certificate() {
        let svc = FingerprintService::new(oprf(), MockDedup::new([]));
        let resp = svc.seal_batch(Request::new(seal_request())).await.expect("seal").into_inner();

        assert!(resp.sealed);
        assert_eq!(resp.fs_epoch, EPOCH_V1, "the epoch the certificate was signed under");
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
        let message = expected_message(resp.fs_epoch);
        assert!(
            bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &message),
            "e(handle_sig, G2) == e(H2C(handle_message, dst), group_key) must hold"
        );
        // ...and only over that message: a handle re-dated by an untrusted host does not verify.
        let redated = handle_message(&ATTESTER, &[0x33; 32], &SEAL_ID, 5, &[3; 32], resp.fs_epoch, SEAL_DAY + 1);
        assert!(
            !bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &redated),
            "the signed day is bound"
        );
        // Nor over other CONTENTS — the `v3` binding: same cursor, same attempt, one more
        // record claimed. A certificate that did not commit to the batch's contents would
        // still verify here, which is exactly the defect `v3` closes.
        let restated = handle_message(&ATTESTER, &[0x33; 32], &SEAL_ID, 6, &[3; 32], resp.fs_epoch, SEAL_DAY);
        assert!(
            !bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &restated),
            "the signed count is bound"
        );
        let refolded = handle_message(&ATTESTER, &[0x33; 32], &SEAL_ID, 5, &[4; 32], resp.fs_epoch, SEAL_DAY);
        assert!(
            !bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &refolded),
            "the signed fold is bound"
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

    // The certificate goes into REPLICATED STATE, and the response is answered from what was
    // stored — so a read of the same cursor returns the identical bytes, and a retry signs
    // nothing at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_the_certificate_is_stored_and_a_retry_returns_the_same_bytes() {
        let mock = MockDedup::new([]);
        let certifies = mock.certifies.clone();
        let svc = FingerprintService::new(oprf(), mock);

        let first = svc.seal_batch(Request::new(seal_request())).await.expect("seal").into_inner();
        assert!(!first.handle_sig.is_empty(), "the seal certified");
        assert_eq!(certifies.lock().unwrap().len(), 1, "one certification round");

        // The lost-response retry: the identical tuple, answered from the stored certificate.
        let retry = svc.seal_batch(Request::new(seal_request())).await.expect("retry").into_inner();
        assert_eq!(retry.handle_sig, first.handle_sig, "the ORIGINAL certificate, byte for byte");
        assert_eq!(retry.group_key, first.group_key);
        assert_eq!(retry.fs_epoch, first.fs_epoch);
        assert_eq!(retry.worldwide_day, first.worldwide_day);
        assert_eq!(certifies.lock().unwrap().len(), 1, "a certified record is never re-signed");

        // And the read serves the same certificate — no signing on that path.
        let read = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                loader_context: Bytes::copy_from_slice(&[0x33; 32]),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();
        assert_eq!(read.handle_sig, first.handle_sig, "the read returns the stored certificate");
        assert_eq!(read.group_key, first.group_key);
        assert_eq!(read.dst, first.dst);
        assert_eq!(read.fs_epoch, first.fs_epoch);
        assert_eq!(read.attester.as_ref(), &ATTESTER, "and the two inputs needed to rebuild the message");
        assert_eq!(read.seal_id.as_ref(), &SEAL_ID);
        assert_eq!(certifies.lock().unwrap().len(), 1, "the read signed nothing");
    }

    // A certification that fails leaves the batch SEALED with no certificate — the contracted
    // empty-`handle_sig` answer, not an error — and a replayed `SealBatch` runs the round
    // again. That is how a failed round heals, and why the retry is keyed on the record's
    // state rather than on whether this call cut the record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_a_failed_certification_leaves_the_seal_and_heals_on_replay() {
        let failing = MockDedup::refusing_certificates();
        let attempts = failing.certifies.clone();
        let svc = FingerprintService::new(oprf(), failing);

        let resp = svc.seal_batch(Request::new(seal_request())).await.expect("seal succeeds").into_inner();
        assert!(resp.sealed, "the batch is sealed regardless");
        assert_eq!(resp.applied_height, 7);
        assert!(resp.handle_sig.is_empty(), "empty handle_sig means no certificate");
        assert!(resp.group_key.is_empty());
        assert!(resp.dst.is_empty());
        assert_eq!(resp.fs_epoch, 0, "no certificate ⇒ no signing epoch to state");
        assert_eq!(attempts.lock().unwrap().len(), 1);

        // The replay tries again (the record still carries none) — and here it is allowed to
        // succeed, standing in for the transient failure clearing.
        let healing = MockDedup::new([]);
        let attempts = healing.certifies.clone();
        let svc = FingerprintService::new(oprf(), healing);
        svc.seal_batch(Request::new(seal_request())).await.expect("seal").into_inner();
        let replay = svc.seal_batch(Request::new(seal_request())).await.expect("replay").into_inner();
        assert!(!replay.handle_sig.is_empty(), "an uncertified record is certified on replay");
        assert_eq!(attempts.lock().unwrap().len(), 1, "and once certified, never again");
    }

    // The certificate is signed under the LIVE epoch. The mock's record is pooled under a
    // different (older) epoch, so a handler that signed under `record.fs_epoch` would produce
    // a certificate this committee's key cannot make — and one whose shares may be erased.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_the_certificate_names_the_live_signing_epoch() {
        // A record pooled under an epoch the committee no longer serves.
        let pooled_earlier = SealRecord {
            f_fold: [3; 32],
            count: 5,
            applied_height: 7,
            fs_epoch: EPOCH_V1 - 1,
            worldwide_day: SEAL_DAY,
            attester: ATTESTER,
            seal_id: SEAL_ID,
            certificate: None,
        };
        let svc = FingerprintService::new(oprf(), MockDedup::with_stored_seal(pooled_earlier));
        let resp = svc.seal_batch(Request::new(seal_request())).await.expect("seal").into_inner();

        assert_eq!(resp.fs_epoch, EPOCH_V1, "signed under the epoch the node serves NOW");
        let message = handle_message(&ATTESTER, &[0x33; 32], &SEAL_ID, 5, &[3; 32], EPOCH_V1, SEAL_DAY);
        assert!(
            bdp_verify(resp.group_key.as_ref(), resp.dst.as_str(), resp.handle_sig.as_ref(), &message),
            "the message binds the SIGNING epoch, so it verifies under the live key"
        );
    }

    // Without `attester` or without `seal_id` the seal is refused outright: both are recorded
    // as facts about the seal and both are inside the bytes the committee signs, so there is
    // nothing sensible to substitute.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_seal_batch_requires_attester_and_seal_id() {
        for (name, req) in [
            ("neither", pb::SealBatchRequest { attester: Bytes::new(), seal_id: Bytes::new(), ..seal_request() }),
            ("no attester", pb::SealBatchRequest { attester: Bytes::new(), ..seal_request() }),
            ("no seal_id", pb::SealBatchRequest { seal_id: Bytes::new(), ..seal_request() }),
        ] {
            let (mock, seals) = MockDedup::with_seal_capture();
            let svc = FingerprintService::new(oprf(), mock);
            let status = svc.seal_batch(Request::new(req)).await.expect_err(name);
            assert_eq!(status.code(), Code::InvalidArgument, "{name}");
            assert!(seals.lock().unwrap().is_empty(), "{name}: nothing reached consensus");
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

    // GetSealedBatch returns the finalized record for a sealed cursor — **including the
    // certificate replicated state holds**, and including the attester and attempt id, so a
    // reader can rebuild the signed message from this response alone.
    //
    // This node never served the seal (it only holds the record) and never signs on this path,
    // which is the property the whole design turns on: any replica answers identically, and it
    // keeps answering after the signing epoch's shares are erased.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_returns_the_record_and_its_certificate() {
        let certificate = SealCertificate { fs_epoch: 12, group_key: [0x6B; 96], signature: [0x51; 48] };
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: ATTESTER,
            seal_id: SEAL_ID,
            certificate: Some(certificate),
        };
        let mock = MockDedup::with_stored_seal(record);
        let certifies = mock.certifies.clone();
        let svc = FingerprintService::new(oprf(), mock);
        let req = pb::GetSealedBatchRequest {
            loader_context: Bytes::copy_from_slice(&[0x33; 32]),
            _unknown_fields: Default::default(),
        };
        let resp = svc.get_sealed_batch(Request::new(req)).await.expect("read").into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.f_fold.as_ref(), &[1; 32], "the read returns the stored, FS-computed fold");
        assert_eq!(resp.count, 9);
        assert_eq!(resp.applied_height, 42);
        assert_eq!(resp.worldwide_day, SEAL_DAY);
        // The certificate, verbatim — epoch, key and signature as stored.
        assert_eq!(resp.fs_epoch, 12, "the CERTIFICATE's signing epoch, not the pool epoch");
        assert_eq!(resp.group_key.as_ref(), &[0x6B; 96]);
        assert_eq!(resp.handle_sig.as_ref(), &[0x51; 48]);
        assert_eq!(resp.dst.as_str(), "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_");
        // ...and the two remaining inputs of the signed message.
        assert_eq!(resp.attester.as_ref(), &ATTESTER);
        assert_eq!(resp.seal_id.as_ref(), &SEAL_ID);
        assert!(certifies.lock().unwrap().is_empty(), "the read path signs nothing");
    }

    /// A committee that can no longer sign anything: every share it held has been erased (S4
    /// forward secrecy), so it serves no epoch. The read path must not care.
    struct ErasedCommittee;
    impl OprfBackend for ErasedCommittee {
        async fn fingerprint_batch(
            &self,
            epoch: u32,
            _preimages: Vec<Vec<u8>>,
        ) -> Result<Vec<ark_bn254::Fr>, crate::oprf_backend::OprfBackendError> {
            Err(crate::oprf_backend::OprfBackendError::UnknownEpoch { epoch })
        }
        async fn signing_epoch(&self) -> Option<u32> {
            None
        }
        async fn sign_seal_handle(
            &self,
            _fs_epoch: u32,
            _ctx: [u8; 32],
            _message: Vec<u8>,
        ) -> Result<crate::oprf_backend::HandleCertificate, crate::oprf_backend::OprfBackendError> {
            Err(crate::oprf_backend::OprfBackendError::Failed("every share is erased".into()))
        }
    }

    // The certificate outlives the key that made it. This node holds NO shares at all — the
    // signing epoch's are erased — and the read still answers with the stored certificate,
    // because reading is not signing. A read that re-derived the signature could not do this,
    // which is the concrete reason the certificate lives in replicated state.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_a_certificate_survives_the_erasure_of_its_signing_epoch() {
        let certificate = SealCertificate { fs_epoch: 12, group_key: [0x6B; 96], signature: [0x51; 48] };
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: ATTESTER,
            seal_id: SEAL_ID,
            certificate: Some(certificate),
        };
        let svc = FingerprintService::new(ErasedCommittee, MockDedup::with_stored_seal(record));
        let resp = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                loader_context: Bytes::copy_from_slice(&[0x33; 32]),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();
        assert!(resp.sealed);
        assert_eq!(resp.fs_epoch, 12, "the certificate's own epoch, long retired");
        assert_eq!(resp.group_key.as_ref(), &[0x6B; 96]);
        assert_eq!(resp.handle_sig.as_ref(), &[0x51; 48], "served whole, with nothing re-signed");
    }

    // A sealed record with no certificate reads back as sealed with an empty `handle_sig` —
    // "no certificate available", never a re-signing attempt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn v2_get_sealed_batch_without_a_certificate_returns_none_and_does_not_sign() {
        let record = SealRecord {
            f_fold: [1; 32],
            count: 9,
            applied_height: 42,
            fs_epoch: EPOCH_V1,
            worldwide_day: SEAL_DAY,
            attester: ATTESTER,
            seal_id: SEAL_ID,
            certificate: None,
        };
        let mock = MockDedup::with_stored_seal(record);
        let certifies = mock.certifies.clone();
        let svc = FingerprintService::new(oprf(), mock);
        let resp = svc
            .get_sealed_batch(Request::new(pb::GetSealedBatchRequest {
                loader_context: Bytes::copy_from_slice(&[0x33; 32]),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("read")
            .into_inner();
        assert!(resp.sealed, "the batch is sealed");
        assert!(resp.handle_sig.is_empty(), "and simply has no certificate yet");
        assert!(resp.group_key.is_empty());
        assert!(resp.dst.is_empty());
        assert!(certifies.lock().unwrap().is_empty(), "the read must never certify");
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
