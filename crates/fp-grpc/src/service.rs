//! The `FingerprintService` gRPC implementation: per request it builds the
//! spec-0001 `canonical(tx)`, selects the tx's key epoch, and drives the OPRF to
//! `F`. Mirrors the deployed service's volo shape; the field/error conventions
//! match `pso-transaction-fingerprinting` (`Status` with `InvalidArgument` for
//! bad input, `Aborted` for a failed computation).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use pilota::{Bytes, FastStr};
use volo_grpc::{Code, Request, Response, Status};

use fp_canonical::{canonical_mandated, epoch_of, Direction};
use fp_p2p::{OprfBackend, OprfError};
use fp_state::dedup::{ClaimEntry, ClaimStatus, LoaderContext};

use crate::dedup::DedupBackend;
use crate::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use fp_core::fr_to_be32;

/// The single SRA-facing service: computes fingerprints over any [`OprfBackend`]
/// AND records/deduplicates them (in the batch's `loader_context`) via any
/// [`DedupBackend`] — one gRPC surface. Computing a fingerprint *is* recording it
/// into the replicated store; the dedup outcome is returned synchronously (the
/// claim is awaited through consensus). Compute-only (empty `loader_context`) keeps
/// the plain fingerprint API.
pub struct FingerprintService<B, D> {
    oprf: Arc<B>,
    dedup: Arc<D>,
}

impl<B, D> Clone for FingerprintService<B, D> {
    fn clone(&self) -> Self {
        Self { oprf: self.oprf.clone(), dedup: self.dedup.clone() }
    }
}

impl<B: OprfBackend, D: DedupBackend> FingerprintService<B, D> {
    /// Build the service over a committee backend + a dedup backend (use
    /// [`crate::dedup::NoDedup`] for the compute-only deployment).
    pub fn new(oprf: B, dedup: D) -> Self {
        Self { oprf: Arc::new(oprf), dedup: Arc::new(dedup) }
    }
}

impl<B: OprfBackend, D: DedupBackend> pb::FingerprintService for FingerprintService<B, D> {
    async fn compute_single_fingerprint(
        &self,
        req: Request<pb::ComputeSingleFingerprintRequest>,
    ) -> Result<Response<pb::ComputeSingleFingerprintResponse>, Status> {
        let data = req
            .into_inner()
            .transaction_data
            .ok_or_else(|| Status::new(Code::InvalidArgument, "transaction_data missing"))?;
        let (epoch, preimage) = build_preimage(&data)?;
        let f = self
            .oprf
            .fingerprint_batch(epoch, vec![preimage])
            .await
            .map_err(oprf_status)?
            .into_iter()
            .next()
            .ok_or_else(|| Status::new(Code::Internal, "empty fingerprint result"))?;
        Ok(Response::new(pb::ComputeSingleFingerprintResponse {
            fingerprint: Some(to_fingerprint(fr_to_be32(&f))),
            _unknown_fields: Default::default(),
        }))
    }

    async fn compute_batch_fingerprint(
        &self,
        req: Request<pb::ComputeBatchFingerprintRequest>,
    ) -> Result<Response<pb::ComputeBatchFingerprintResponse>, Status> {
        let inner = req.into_inner();
        let batch = inner.transaction_batch;
        // Empty loader_context ⇒ compute-only; 32 bytes ⇒ record/dedup in this context.
        let ctx = parse_loader_context(inner.loader_context.as_ref())?;

        // Build every preimage, grouping by key epoch so each epoch is one committee
        // fan-out round (the gateway combines all its points at once).
        let mut by_epoch: BTreeMap<u32, Vec<(FastStr, Vec<u8>)>> = BTreeMap::new();
        for item in &batch {
            let data = item
                .transaction_data
                .as_ref()
                .ok_or_else(|| Status::new(Code::InvalidArgument, "transaction_data missing"))?;
            let (epoch, preimage) = build_preimage(data)?;
            by_epoch.entry(epoch).or_default().push((item.item_id.clone(), preimage));
        }

        let mut results = Vec::with_capacity(batch.len());
        for (epoch, items) in by_epoch {
            // Move (not clone) the preimages out — `unzip` splits the owned pairs, keeping
            // `ids` index-aligned with the returned fingerprints.
            let (ids, preimages): (Vec<FastStr>, Vec<Vec<u8>>) = items.into_iter().unzip();
            let fingerprints =
                self.oprf.fingerprint_batch(epoch, preimages).await.map_err(oprf_status)?;
            let fps: Vec<[u8; 32]> = fingerprints.iter().map(fr_to_be32).collect();

            // Record/deduplicate this epoch's F's in context (submit → await
            // finalization). Map each F to its first/duplicate outcome; compute-only
            // (no cursor) leaves an empty map ⇒ UNSPECIFIED.
            let outcomes: HashMap<[u8; 32], (pb::DedupStatus, Bytes)> = match ctx {
                Some(ctx) => {
                    let entries: Vec<ClaimEntry> = fps.iter().map(|f| ClaimEntry::new(*f, ctx)).collect();
                    let applied = self.dedup.claim(epoch, entries).await.map_err(dedup_backend_status)?;
                    applied.into_iter().map(|o| (o.f, dedup_status(&o.status))).collect()
                }
                None => HashMap::new(),
            };

            for (item_id, f) in ids.into_iter().zip(fps) {
                let (dedup_status, winning_context) = outcomes
                    .get(&f)
                    .cloned()
                    .unwrap_or((pb::DedupStatus::DEDUP_STATUS_UNSPECIFIED, Bytes::new()));
                results.push(pb::compute_batch_fingerprint_response::ItemFingerprint {
                    item_id,
                    fingerprint: Some(to_fingerprint(f)),
                    dedup_status,
                    winning_context,
                });
            }
        }
        Ok(Response::new(pb::ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }

    async fn seal_batch(
        &self,
        req: Request<pb::SealBatchRequest>,
    ) -> Result<Response<pb::SealBatchResponse>, Status> {
        let r = req.into_inner();
        let ctx = parse_loader_context(r.loader_context.as_ref())?
            .ok_or_else(|| Status::new(Code::InvalidArgument, "loader_context required"))?;
        let cfold = fixed32(r.cfold.as_ref(), "cfold")?;
        let total_c = fixed32(r.total_c.as_ref(), "total_c")?;
        let handle = self
            .dedup
            .seal(ctx, cfold, total_c, r.count)
            .await
            .map_err(dedup_backend_status)?;
        Ok(Response::new(pb::SealBatchResponse {
            sealed: true,
            applied_height: handle.record.applied_height,
            _unknown_fields: Default::default(),
        }))
    }
}

/// Map a `TransactionFingerprintData` to `(key_epoch, canonical(tx))`. The
/// committee key is selected by the tx's settlement epoch (⌊secs/604800⌋); the
/// settlement instant (Unix seconds) enters the preimage at full precision.
fn build_preimage(data: &pb::TransactionFingerprintData) -> Result<(u32, Vec<u8>), Status> {
    let amount = data
        .amount
        .as_ref()
        .ok_or_else(|| Status::new(Code::InvalidArgument, "amount missing"))?;

    let ccy = u16::try_from(amount.currency.inner())
        .ok()
        .filter(|c| *c != 0)
        .ok_or_else(|| Status::new(Code::InvalidArgument, "currency unspecified or out of range"))?;
    let direction = Direction::from_u8(
        u8::try_from(data.direction.inner())
            .map_err(|_| Status::new(Code::InvalidArgument, "direction out of range"))?,
    )
    .map_err(|e| Status::new(Code::InvalidArgument, e.to_string()))?;
    // `settlement_date` is UTC Unix seconds (full precision, in the preimage); 0
    // (proto default) means unset → pending, not yet fingerprintable (§5).
    if data.settlement_date == 0 {
        return Err(Status::new(Code::InvalidArgument, "settlement_date missing (pending)"));
    }
    let secs = data.settlement_date;

    // Enforces the mandated `dbc` scheme (spec-0001 §7 #2); other schemes are
    // rejected to the exception path. The key epoch is derived from the same
    // seconds (⌊secs/604800⌋), independent of the preimage.
    let preimage =
        canonical_mandated(data.bank_identifier.as_ref(), ccy, amount.units, amount.atto, direction, secs)
            .map_err(|e| Status::new(Code::InvalidArgument, format!("not fingerprintable: {e}")))?;
    Ok((epoch_of(secs), preimage))
}

/// `F` (32-byte BE field element) → the wire `Fingerprint` (bytes + Base58 compact
/// form, matching the deployed service's compact encoding).
fn to_fingerprint(be: [u8; 32]) -> pb::Fingerprint {
    pb::Fingerprint {
        fingerprint: Bytes::copy_from_slice(&be),
        compact_fingerprint: FastStr::new(bs58::encode(be).into_string()),
        _unknown_fields: Default::default(),
    }
}

/// Parse the batch cursor: empty ⇒ `None` (compute-only), 32 bytes ⇒ the context.
fn parse_loader_context(bytes: &[u8]) -> Result<Option<LoaderContext>, Status> {
    if bytes.is_empty() {
        return Ok(None);
    }
    Ok(Some(LoaderContext::new(fixed32(bytes, "loader_context")?)))
}

/// A required fixed 32-byte wire field.
fn fixed32(bytes: &[u8], name: &str) -> Result<[u8; 32], Status> {
    bytes
        .try_into()
        .map_err(|_| Status::new(Code::InvalidArgument, format!("{name} must be 32 bytes")))
}

/// Map a dedup `ClaimStatus` to the wire `(DedupStatus, winning_context)` pair.
fn dedup_status(status: &ClaimStatus) -> (pb::DedupStatus, Bytes) {
    match status {
        ClaimStatus::Claimed => (pb::DedupStatus::DEDUP_STATUS_FIRST, Bytes::new()),
        ClaimStatus::Idempotent => (pb::DedupStatus::DEDUP_STATUS_IDEMPOTENT, Bytes::new()),
        ClaimStatus::Duplicate { winning_ctx } => {
            (pb::DedupStatus::DEDUP_STATUS_DUPLICATE, Bytes::copy_from_slice(winning_ctx.as_bytes()))
        }
    }
}

fn oprf_status(e: OprfError) -> Status {
    match e {
        // The epoch's key isn't served (not yet born, or destroyed past `W`).
        OprfError::UnknownEpoch(ep) => {
            Status::new(Code::FailedPrecondition, format!("no key for epoch {ep}"))
        }
        // The committee couldn't be reached / too few responders.
        OprfError::Transport(msg) => Status::new(Code::Unavailable, format!("committee unreachable: {msg}")),
        other => Status::new(Code::Aborted, other.to_string()),
    }
}

/// Map a typed [`DedupBackendError`](crate::dedup::DedupBackendError) to its gRPC status:
/// not-configured is a **permanent** condition on this node (`FailedPrecondition`, don't
/// retry here), overload is **retryable** (`ResourceExhausted`, NFR-6), and everything else
/// is the transaction-aborted class the API doc promises (`Aborted`).
fn dedup_backend_status(e: crate::dedup::DedupBackendError) -> Status {
    use crate::dedup::DedupBackendError as E;
    match e {
        E::NotConfigured => Status::new(Code::FailedPrecondition, e.to_string()),
        E::Busy => Status::new(Code::ResourceExhausted, e.to_string()),
        E::Failed(_) => Status::new(Code::Aborted, format!("dedup: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::NoDedup;
    use crate::net::pso::transaction_fingerprinting::common::v1 as common;
    // The generated trait (brings compute_* methods into scope); anonymous to
    // avoid clashing with our `FingerprintService` struct.
    use crate::net::pso::transaction_fingerprinting::fingerprint::v1::FingerprintService as _;
    use crate::oprf::InProcessOprf;
    use fp_state::management::dkg::{DealtKey, LocalCommittee};
    use fp_core::{FpSuite, PsoFpV1, N3f1};
    use rand::{rngs::StdRng, SeedableRng};

    // A V1-style settlement instant: 2025-09-23 00:00:00 UTC ⇒ key epoch 2907.
    const SECS_V1: u64 = 20_354 * 86_400;
    const EPOCH_V1: u32 = 2907;

    /// The reference fingerprint: run the OPRF directly over the committee with
    /// `rho = 1` (B = P). `F` is blind-agnostic, so this equals the service's `F`
    /// (which uses a random `rho`).
    fn reference_f(dealt: &DealtKey<PsoFpV1>, preimage: &[u8]) -> [u8; 32] {
        let p = PsoFpV1::h1(preimage);
        let t = dealt.sharing.required::<N3f1>() as usize;
        let parts: Vec<_> = dealt.shares.iter().take(t).map(|s| PsoFpV1::node_eval(s, &p)).collect();
        let kp = PsoFpV1::combine(&dealt.sharing, &parts).unwrap();
        fr_to_be32(&PsoFpV1::finalize(&kp).unwrap())
    }

    fn data(units: u64) -> pb::TransactionFingerprintData {
        pb::TransactionFingerprintData {
            bank_identifier: FastStr::new("dbc:GB:NWBK"),
            amount: Some(common::Money {
                currency: common::Currency::CURRENCY_GBP,
                units,
                atto: 340_000_000_000_000_000,
                _unknown_fields: Default::default(),
            }),
            settlement_date: SECS_V1,
            direction: pb::Direction::DIRECTION_DEBIT,
            _unknown_fields: Default::default(),
        }
    }

    fn committee(seed: u64) -> DealtKey<PsoFpV1> {
        let mut rng = StdRng::seed_from_u64(seed);
        LocalCommittee::<PsoFpV1>::generate(&mut rng, b"fp-grpc-dkg", 7).unwrap().dealt_key()
    }

    #[tokio::test]
    async fn single_fingerprint_matches_reference_oprf() {
        let dealt = committee(0xF1);
        let service = FingerprintService::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt), NoDedup);

        // The service builds canonical(V1) internally; reference uses the same bytes.
        let preimage =
            canonical_mandated("dbc:GB:NWBK", 826, 12, 340_000_000_000_000_000, Direction::Debit, SECS_V1).unwrap();
        let f_ref = reference_f(&dealt, &preimage);

        let resp = service
            .compute_single_fingerprint(Request::new(pb::ComputeSingleFingerprintRequest {
                transaction_data: Some(data(12)),
                _unknown_fields: Default::default(),
            }))
            .await
            .expect("compute_single ok");
        let fp = resp.into_inner().fingerprint.expect("fingerprint present");

        let got: &[u8] = fp.fingerprint.as_ref();
        assert_eq!(got, &f_ref[..], "service F != reference OPRF (blind-agnostic)");
        let compact: &str = fp.compact_fingerprint.as_ref();
        assert_eq!(compact, bs58::encode(f_ref).into_string().as_str(), "compact (Base58) form");
    }

    #[tokio::test]
    async fn batch_one_round_matches_reference() {
        let dealt = committee(0xB2);
        let service = FingerprintService::new(InProcessOprf::from_dealt(EPOCH_V1, &dealt), NoDedup);

        // Two same-epoch items (one fan-out round) differing only in amount.
        let pre_a =
            canonical_mandated("dbc:GB:NWBK", 826, 12, 340_000_000_000_000_000, Direction::Debit, SECS_V1).unwrap();
        let pre_b =
            canonical_mandated("dbc:GB:NWBK", 826, 99, 340_000_000_000_000_000, Direction::Debit, SECS_V1).unwrap();
        let f_a = reference_f(&dealt, &pre_a);
        let f_b = reference_f(&dealt, &pre_b);
        assert_ne!(f_a, f_b, "distinct transactions must have distinct F");

        let req = pb::ComputeBatchFingerprintRequest {
            transaction_batch: vec![
                pb::compute_batch_fingerprint_request::Item {
                    item_id: FastStr::new("a"),
                    transaction_data: Some(data(12)),
                },
                pb::compute_batch_fingerprint_request::Item {
                    item_id: FastStr::new("b"),
                    transaction_data: Some(data(99)),
                },
            ],
            loader_context: Bytes::new(), // compute-only (no dedup) in this test
            _unknown_fields: Default::default(),
        };
        let results = service
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect("batch ok")
            .into_inner()
            .results;
        assert_eq!(results.len(), 2);

        let got: std::collections::HashMap<String, Vec<u8>> = results
            .into_iter()
            .map(|r| {
                let id: &str = r.item_id.as_ref();
                (id.to_owned(), r.fingerprint.unwrap().fingerprint.to_vec())
            })
            .collect();
        assert_eq!(got["a"].as_slice(), &f_a[..]);
        assert_eq!(got["b"].as_slice(), &f_b[..]);
    }

    // A dedup backend that returns a fixed status for every claimed entry (records
    // nothing) — enough to test the service's compute→claim→outcome mapping.
    struct MockDedup {
        status: ClaimStatus,
    }
    impl DedupBackend for MockDedup {
        async fn claim(
            &self,
            _fs_epoch: u32,
            entries: Vec<ClaimEntry>,
        ) -> Result<Vec<fp_state::dedup::ClaimOutcome>, crate::dedup::DedupBackendError> {
            Ok(entries
                .into_iter()
                .map(|e| fp_state::dedup::ClaimOutcome { f: e.f, status: self.status })
                .collect())
        }
        async fn seal(
            &self,
            ctx: LoaderContext,
            cfold: [u8; 32],
            total_c: [u8; 32],
            count: u64,
        ) -> Result<fp_state::dedup::SealHandle, crate::dedup::DedupBackendError> {
            Ok(fp_state::dedup::SealHandle {
                ctx,
                record: fp_state::dedup::SealRecord { cfold, total_c, count, applied_height: 7 },
            })
        }
    }

    fn batch_req(id: &'static str, units: u64, ctx: [u8; 32]) -> pb::ComputeBatchFingerprintRequest {
        pb::ComputeBatchFingerprintRequest {
            transaction_batch: vec![pb::compute_batch_fingerprint_request::Item {
                item_id: FastStr::new(id),
                transaction_data: Some(data(units)),
            }],
            loader_context: Bytes::copy_from_slice(&ctx),
            _unknown_fields: Default::default(),
        }
    }

    // With a loader_context set, the batch RPC computes F AND records it, returning
    // the first-claim outcome alongside the (still-correct) fingerprint.
    #[tokio::test]
    async fn batch_with_context_returns_first_claim() {
        let dealt = committee(0xC3);
        let service = FingerprintService::new(
            InProcessOprf::from_dealt(EPOCH_V1, &dealt),
            MockDedup { status: ClaimStatus::Claimed },
        );
        let results = service
            .compute_batch_fingerprint(Request::new(batch_req("a", 12, [7; 32])))
            .await
            .expect("batch ok")
            .into_inner()
            .results;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].dedup_status, pb::DedupStatus::DEDUP_STATUS_FIRST);
        assert!(results[0].winning_context.is_empty());
        assert!(results[0].fingerprint.is_some(), "F is still returned");
    }

    // A duplicate is surfaced with the winning cursor.
    #[tokio::test]
    async fn batch_with_context_reports_duplicate_and_winner() {
        let dealt = committee(0xC4);
        let service = FingerprintService::new(
            InProcessOprf::from_dealt(EPOCH_V1, &dealt),
            MockDedup { status: ClaimStatus::Duplicate { winning_ctx: LoaderContext::new([9; 32]) } },
        );
        let results = service
            .compute_batch_fingerprint(Request::new(batch_req("a", 12, [7; 32])))
            .await
            .expect("batch ok")
            .into_inner()
            .results;
        assert_eq!(results[0].dedup_status, pb::DedupStatus::DEDUP_STATUS_DUPLICATE);
        assert_eq!(results[0].winning_context.as_ref(), &[9u8; 32][..]);
    }

    // Compute-only (empty loader_context) leaves the dedup status UNSPECIFIED even
    // with a real backend wired — the service never calls it.
    #[tokio::test]
    async fn batch_without_context_is_compute_only() {
        let dealt = committee(0xC5);
        let service = FingerprintService::new(
            InProcessOprf::from_dealt(EPOCH_V1, &dealt),
            MockDedup { status: ClaimStatus::Claimed },
        );
        let mut req = batch_req("a", 12, [0; 32]);
        req.loader_context = Bytes::new(); // empty ⇒ compute-only; the backend is never called
        let results = service
            .compute_batch_fingerprint(Request::new(req))
            .await
            .expect("batch ok")
            .into_inner()
            .results;
        assert_eq!(results[0].dedup_status, pb::DedupStatus::DEDUP_STATUS_UNSPECIFIED);
        assert!(results[0].fingerprint.is_some());
    }
}
