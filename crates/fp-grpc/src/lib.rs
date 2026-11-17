//! # fp-grpc — SRA-facing fingerprint service (transport layer)
//!
//! The public gRPC edge of the threshold-OPRF fingerprint service, built with the
//! same **volo + pilota** approach as the deployed `pso-transaction-fingerprinting`.
//! It exposes the `fingerprint.v2` services on one socket, both implemented by
//! [`FingerprintService`]:
//!
//! - `EvaluationService` — `EvaluateBlinded`, the threshold OPRF over points the client
//!   blinded.
//! - `FingerprintService` — the trust surface: `ClaimBatch` and `ComputeBatchFingerprint`
//!   (dedup under a `loader_context`), and `SealBatch`. Every write is **authenticated**: it
//!   carries a BDP enclave's Ed25519 signature, verified and then checked against this
//!   deployment's [`EnclaveRegistry`] before anything is submitted, and the sealed batch
//!   comes back with the committee's certificate (as does `GetSealedBatch`) plus the pool
//!   epoch's self-certifying directory entry, which `GetEpoch` serves for any epoch.
//!
//! Beside them, the same socket serves the gRPC-standard **`grpc.health.v1.Health`**
//! (Check + Watch) fed by the engine lifecycle through a [`HealthReporter`] — see
//! [`health`].
//!
//! The OPRF is `canonical(tx) → H1 → blind → committee Evaluate → Combine → unblind →
//! finalize → F`. On the blinded path the client runs every step but the committee's, so this
//! front door sees only blinded points and fingerprints; on the raw page it is trusted with
//! the transaction and blinds it itself. Error handling follows the BDP pattern (see
//! [`error`]): a domain [`FpError`] mapped centrally to a `Status` with a typed detail.
//! Internode committee traffic rides commonware-p2p.

// gRPC `Status` is an inherently large error type; returning it in `Result` is
// idiomatic for a tonic/volo service, so the large-Err lint doesn't apply.
#![allow(clippy::result_large_err)]

// volo-generated bindings (private module, re-exported below).
#[allow(clippy::all, warnings, unreachable_pub)]
mod generator {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub use generator::proto_gen::*;

mod convert;
pub mod dedup;
pub mod enclave;
pub mod error;
pub mod health;
#[cfg(test)]
mod oprf;
pub mod oprf_backend;
mod server;
mod service;

pub use dedup::{DedupBackend, DedupBackendError, SignedEpochEntry};
pub use enclave::{EnclaveRegistry, EnclaveStatus, LookupFuture, NoEnclaves, RegistryUnavailable};
pub use error::{fp_error_to_status, FpError};
pub use health::HealthReporter;
pub use oprf_backend::{HandleCertificate, OprfBackend, OprfBackendError};
pub use server::serve;
#[cfg(feature = "tls")]
pub use server::serve_mtls;
pub use service::FingerprintService;
