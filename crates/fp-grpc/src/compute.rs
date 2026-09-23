//! The **v1** compute-only [`ComputeService`]: blind → threshold OPRF → `F`, with no
//! dedup storage and no sealing. This is the surface the TP calls to fingerprint a
//! pulled batch (`ComputeSingleFingerprint` / unary `ComputeBatchFingerprint`); it
//! drives whichever [`OprfBackend`] it was built with. The dedup + seal trust surface
//! is the v2 [`FingerprintService`](crate::FingerprintService).

use std::collections::BTreeMap;
use std::sync::Arc;

use pilota::FastStr;
use tracing::{debug, warn};
use volo_grpc::{Request, Response, Status};

use crate::convert::{fingerprint_parts, preimage_from};
use crate::error::{fp_error_to_status, invalid_argument, FpError};
use crate::net::pso::transaction_fingerprinting::fingerprint::v1 as pb;
use crate::oprf_backend::OprfBackend;
use fp_canonical::{Calendar, SchemePolicy};
use fp_core::fr_to_be32;

/// The v1 compute-only service over any [`OprfBackend`]. Cheap to clone (the backend
/// and the scheme policy are behind `Arc`s), so a single backend can serve both v1
/// and v2.
pub struct ComputeService<B> {
    oprf: Arc<B>,
    schemes: Arc<SchemePolicy>,
    /// The deployment calendar (`dedup.genesis_secs` + `dedup.epoch_len_secs`) — the
    /// settlement-timestamp → key-epoch mapping.
    calendar: Calendar,
}

impl<B> Clone for ComputeService<B> {
    fn clone(&self) -> Self {
        Self {
            oprf: self.oprf.clone(),
            schemes: self.schemes.clone(),
            calendar: self.calendar,
        }
    }
}

impl<B: OprfBackend> ComputeService<B> {
    /// Build the service over a committee backend, accepting the default
    /// financial-institution identifier schemes ([`SchemePolicy::default`]).
    pub fn new(oprf: B) -> Self {
        Self::from_arc(Arc::new(oprf))
    }

    /// Build over an already-shared backend (so v1 and v2 can share one committee).
    /// The calendar defaults to production days at genesis 0; production wiring sets the
    /// deployment calendar via [`Self::with_calendar`].
    pub fn from_arc(oprf: Arc<B>) -> Self {
        Self {
            oprf,
            schemes: Arc::new(SchemePolicy::default()),
            calendar: Calendar::production(0),
        }
    }

    /// Accept the given financial-institution identifier schemes instead of the default set — the
    /// configured (`fingerprint.financial_institution_id_schemes`) policy. Must match every other node
    /// on the network.
    pub fn with_scheme_policy(mut self, schemes: SchemePolicy) -> Self {
        self.schemes = Arc::new(schemes);
        self
    }

    /// Use the deployment calendar (`dedup.genesis_secs` + `dedup.epoch_len_secs`) —
    /// epochs are genesis-relative, so every node (and every client picking a `PK_e`)
    /// must use the same calendar.
    pub fn with_calendar(mut self, calendar: Calendar) -> Self {
        self.calendar = calendar;
        self
    }

    /// The shared backend handle (lets the caller build a v2 service over the same one).
    pub fn oprf(&self) -> Arc<B> {
        self.oprf.clone()
    }

    /// The accepted-scheme policy this service enforces.
    pub fn scheme_policy(&self) -> &SchemePolicy {
        &self.schemes
    }

    fn to_fingerprint(be: [u8; 32]) -> pb::Fingerprint {
        let (fingerprint, compact_fingerprint) = fingerprint_parts(be);
        pb::Fingerprint {
            fingerprint,
            compact_fingerprint,
            _unknown_fields: Default::default(),
        }
    }
}

impl<B: OprfBackend> pb::FingerprintService for ComputeService<B> {
    async fn compute_single_fingerprint(
        &self,
        req: Request<pb::ComputeSingleFingerprintRequest>,
    ) -> Result<Response<pb::ComputeSingleFingerprintResponse>, Status> {
        let data = req
            .into_inner()
            .transaction_data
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
        debug!(epoch, "gRPC v1 ComputeSingleFingerprint");
        let f = self
            .oprf
            .fingerprint_batch(epoch, vec![preimage])
            .await
            .map_err(|e| {
                warn!(epoch, error = %e, "v1 ComputeSingleFingerprint failed");
                fp_error_to_status(FpError::from(e))
            })?
            .into_iter()
            .next()
            .ok_or_else(|| {
                fp_error_to_status(FpError::Internal("empty fingerprint result".into()))
            })?;
        Ok(Response::new(pb::ComputeSingleFingerprintResponse {
            fingerprint: Some(Self::to_fingerprint(fr_to_be32(&f))),
            _unknown_fields: Default::default(),
        }))
    }

    async fn compute_batch_fingerprint(
        &self,
        req: Request<pb::ComputeBatchFingerprintRequest>,
    ) -> Result<Response<pb::ComputeBatchFingerprintResponse>, Status> {
        let batch = req.into_inner().transaction_batch;
        debug!(items = batch.len(), "gRPC v1 ComputeBatchFingerprint");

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
            by_epoch
                .entry(epoch)
                .or_default()
                .push((item.item_id.clone(), preimage));
        }

        let mut results = Vec::with_capacity(batch.len());
        for (epoch, items) in by_epoch {
            let (ids, preimages): (Vec<FastStr>, Vec<Vec<u8>>) = items.into_iter().unzip();
            let fingerprints = self
                .oprf
                .fingerprint_batch(epoch, preimages)
                .await
                .map_err(|e| {
                    warn!(epoch, error = %e, "v1 ComputeBatchFingerprint failed");
                    fp_error_to_status(FpError::from(e))
                })?;
            for (item_id, f) in ids.into_iter().zip(fingerprints.iter()) {
                results.push(pb::compute_batch_fingerprint_response::ItemFingerprint {
                    item_id,
                    fingerprint: Some(Self::to_fingerprint(fr_to_be32(f))),
                });
            }
        }
        Ok(Response::new(pb::ComputeBatchFingerprintResponse {
            results,
            _unknown_fields: Default::default(),
        }))
    }
}
