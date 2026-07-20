//! gRPC error processing — ported from the Bank Data Provider's pattern
//! (`bdp-grpc`), adapted to the fingerprint service.
//!
//! The shape: one domain error enum ([`FpError`]) with no transport knowledge; one
//! central mapping function ([`fp_error_to_status`]) that is the *only* place a
//! `(Code, message, typed-detail)` triple is chosen; `From` funnels from the
//! backend error types ([`OprfError`], [`DedupBackendError`]); and thin
//! [`invalid_argument`]/[`internal`] constructors for the transport layer's own
//! input validation. There is deliberately **no** `From<FpError> for Status` and no
//! interceptor — handlers call [`fp_error_to_status`] explicitly inside `.map_err`,
//! logging at the boundary first.
//!
//! Each mapped status also carries a **typed error detail** — a generated
//! `common.v1.*Error` message packed as a `google.protobuf.Any` into the
//! `grpc-status-details-bin` trailer (like the BDP) — so a client can branch on the
//! concrete error type, not merely the numeric code.

use pilota::pb::{Message, PbMessage};
use pilota::pb::well_known_types::any::Any;
use pilota::FastStr;
use volo_grpc::codegen::Bytes;
use volo_grpc::{Code, Status};

use fp_p2p::OprfError;

use crate::dedup::DedupBackendError;
use crate::net::pso::transaction_fingerprinting::common::v1 as errpb;

/// The `type.googleapis.com/<fqmn>` prefix for the error-detail messages (all in
/// `common.v1`). Hardcoded rather than descriptor-derived — the package is fixed.
const TYPE_URL_PREFIX: &str = "type.googleapis.com/net.pso.transaction_fingerprinting.common.v1.";

/// A client-meaningful fingerprint-service failure. One variant per way a request
/// can fail that a caller should be able to tell apart; the transport code (`Code`
/// + typed detail) lives entirely in [`fp_error_to_status`].
#[derive(Debug, Clone, thiserror::Error)]
pub enum FpError {
    /// Malformed or unfingerprintable input.
    #[error("{0}")]
    InvalidArgument(String),
    /// The transaction's key epoch has no served key (not yet born, or destroyed past `W`).
    #[error("no key for epoch {epoch}")]
    KeyUnavailable {
        /// The unserved key epoch.
        epoch: u32,
    },
    /// The threshold committee could not be reached / too few responders.
    #[error("committee unreachable: {0}")]
    CommitteeUnavailable(String),
    /// A non-transport OPRF failure — the computation could not complete.
    #[error("fingerprint computation aborted: {0}")]
    ComputationAborted(String),
    /// Dedup/seal is not configured on this node (compute-only deployment).
    #[error("dedup not configured on this service")]
    DedupNotConfigured,
    /// The node is overloaded (consensus mempool at capacity); retryable.
    #[error("dedup overloaded (retry later)")]
    DedupOverloaded,
    /// A claim/seal was rejected or could not be finalized by consensus.
    #[error("dedup rejected: {0}")]
    DedupRejected(String),
    /// An unexpected internal failure.
    #[error("internal error: {0}")]
    Internal(String),
}

impl From<OprfError> for FpError {
    fn from(e: OprfError) -> Self {
        match e {
            OprfError::UnknownEpoch(epoch) => FpError::KeyUnavailable { epoch },
            OprfError::Transport(msg) => FpError::CommitteeUnavailable(msg),
            other => FpError::ComputationAborted(other.to_string()),
        }
    }
}

impl From<DedupBackendError> for FpError {
    fn from(e: DedupBackendError) -> Self {
        match e {
            DedupBackendError::NotConfigured => FpError::DedupNotConfigured,
            DedupBackendError::Busy => FpError::DedupOverloaded,
            DedupBackendError::Failed(msg) => FpError::DedupRejected(msg),
        }
    }
}

/// Pack a typed detail message as a `google.protobuf.Any` into the status trailer.
/// On the (unexpected) serialization failure we still return the coded status
/// without a detail rather than panic inside a handler.
fn build_status(code: Code, message: &str, type_name: &str, detail: &impl Message) -> Status {
    let value = detail.encode_to_vec(&mut Default::default());
    let any = Any { type_url: format!("{TYPE_URL_PREFIX}{type_name}"), value, ..Default::default() };
    match any.write_to_bytes() {
        Ok(bytes) => Status::with_details(code, message, Bytes::from(bytes)),
        Err(_) => Status::new(code, message),
    }
}

/// The single place a [`FpError`] becomes a gRPC [`Status`]: an exhaustive match to a
/// `(Code, typed detail)` pair. Every deterministic client-facing failure flows
/// through here.
pub fn fp_error_to_status(err: FpError) -> Status {
    let msg = err.to_string();
    let m = || FastStr::from(msg.clone());
    match err {
        FpError::InvalidArgument(_) => build_status(
            Code::InvalidArgument,
            &msg,
            "InvalidArgumentError",
            &errpb::InvalidArgumentError { message: m(), _unknown_fields: Default::default() },
        ),
        FpError::KeyUnavailable { epoch } => build_status(
            Code::FailedPrecondition,
            &msg,
            "KeyUnavailableError",
            &errpb::KeyUnavailableError { epoch, message: m(), _unknown_fields: Default::default() },
        ),
        FpError::CommitteeUnavailable(_) => build_status(
            Code::Unavailable,
            &msg,
            "CommitteeUnavailableError",
            &errpb::CommitteeUnavailableError { message: m(), _unknown_fields: Default::default() },
        ),
        FpError::ComputationAborted(_) => build_status(
            Code::Aborted,
            &msg,
            "ComputationAbortedError",
            &errpb::ComputationAbortedError { message: m(), _unknown_fields: Default::default() },
        ),
        FpError::DedupNotConfigured => build_status(
            Code::FailedPrecondition,
            &msg,
            "DedupNotConfiguredError",
            &errpb::DedupNotConfiguredError { message: m(), _unknown_fields: Default::default() },
        ),
        FpError::DedupOverloaded => build_status(
            Code::ResourceExhausted,
            &msg,
            "DedupOverloadedError",
            &errpb::DedupOverloadedError { message: m(), _unknown_fields: Default::default() },
        ),
        FpError::DedupRejected(_) => build_status(
            Code::Aborted,
            &msg,
            "DedupRejectedError",
            &errpb::DedupRejectedError { message: m(), _unknown_fields: Default::default() },
        ),
        FpError::Internal(_) => build_status(
            Code::Internal,
            &msg,
            "InternalError",
            &errpb::InternalError { message: m(), _unknown_fields: Default::default() },
        ),
    }
}

/// `INVALID_ARGUMENT` with an `InvalidArgumentError` typed detail — the transport
/// layer's own request-validation shortcut.
pub fn invalid_argument(message: impl Into<String>) -> Status {
    fp_error_to_status(FpError::InvalidArgument(message.into()))
}

/// `INTERNAL` with an `InternalError` typed detail.
pub fn internal(message: impl Into<String>) -> Status {
    fp_error_to_status(FpError::Internal(message.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Each domain error maps to its intended gRPC code (invariant: no client-visible code
    // regression). Calling `fp_error_to_status` also exercises the typed-`Any` detail
    // packing for every variant — a panic in `build_status` would fail here.
    #[test]
    fn every_variant_maps_to_its_code() {
        let cases = [
            (FpError::InvalidArgument("x".into()), Code::InvalidArgument),
            (FpError::KeyUnavailable { epoch: 7 }, Code::FailedPrecondition),
            (FpError::CommitteeUnavailable("x".into()), Code::Unavailable),
            (FpError::ComputationAborted("x".into()), Code::Aborted),
            (FpError::DedupNotConfigured, Code::FailedPrecondition),
            (FpError::DedupOverloaded, Code::ResourceExhausted),
            (FpError::DedupRejected("x".into()), Code::Aborted),
            (FpError::Internal("x".into()), Code::Internal),
        ];
        for (err, code) in cases {
            assert_eq!(fp_error_to_status(err.clone()).code(), code, "{err:?}");
        }
    }

    // OprfError → FpError → Status codes match the pre-split `oprf_status` mapping.
    #[test]
    fn oprf_error_conversions() {
        assert_eq!(fp_error_to_status(OprfError::UnknownEpoch(3).into()).code(), Code::FailedPrecondition);
        assert_eq!(fp_error_to_status(OprfError::Transport("x".into()).into()).code(), Code::Unavailable);
        // Every non-transport/non-epoch OPRF failure is the "aborted" class.
        for e in [OprfError::Combine("x".into()), OprfError::VerificationFailed, OprfError::Finalize("x".into())] {
            assert_eq!(fp_error_to_status(FpError::from(e)).code(), Code::Aborted);
        }
    }

    // DedupBackendError → FpError → Status codes match the pre-split `dedup_backend_status`.
    #[test]
    fn dedup_error_conversions() {
        assert_eq!(fp_error_to_status(DedupBackendError::NotConfigured.into()).code(), Code::FailedPrecondition);
        assert_eq!(fp_error_to_status(DedupBackendError::Busy.into()).code(), Code::ResourceExhausted);
        assert_eq!(
            fp_error_to_status(DedupBackendError::Failed("boom".into()).into()).code(),
            Code::Aborted
        );
    }
}
