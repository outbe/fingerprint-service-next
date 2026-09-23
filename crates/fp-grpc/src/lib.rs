//! # fp-grpc — SRA-facing fingerprint service (transport layer)
//!
//! The public gRPC edge of the threshold-OPRF fingerprint service, built with the
//! same **volo + pilota** approach as the deployed `pso-transaction-fingerprinting`.
//! It exposes **two versioned services** on one socket:
//!
//! - **v1** [`ComputeService`] — the compute-only API (`ComputeSingleFingerprint` +
//!   unary-batch `ComputeBatchFingerprint`), wire-compatible with the deployed
//!   service's package/messages. The TP's I0 path: fingerprint a pulled batch, no
//!   dedup, no sealing.
//! - **v2** [`FingerprintService`] — the trust surface: `ComputeBatchFingerprint`
//!   with an in-context dedup `loader_context`, and `SealBatch`. A seal is
//!   **authenticated**: its attester signature is verified against this deployment's
//!   [`AttesterRegistry`] before anything is submitted, and the sealed batch comes back
//!   with the committee's certificate (as does `GetSealedBatch`) plus the signing epoch's
//!   self-certifying directory entry, which `GetEpoch` serves for any epoch. The claim
//!   path's TEE/attester fields are still carried and unverified.
//!
//! Beside them, the same socket serves the gRPC-standard **`grpc.health.v1.Health`**
//! (Check + Watch) fed by the engine lifecycle through a [`HealthReporter`] — see
//! [`health`].
//!
//! Both drive the OPRF (`canonical(tx) → H1 → blind → committee Evaluate → Combine →
//! unblind → finalize → F`). Error handling follows the BDP pattern (see [`error`]):
//! a domain [`FpError`] mapped centrally to a `Status` with a typed detail. Internode
//! committee traffic rides commonware-p2p; this crate is the SRA-facing front door,
//! trusted with plaintext transaction data (it blinds, so the committee only ever
//! sees blinded points).

// gRPC `Status` is an inherently large error type; returning it in `Result` is
// idiomatic for a tonic/volo service, so the large-Err lint doesn't apply.
#![allow(clippy::result_large_err)]

// volo-generated bindings (private module, re-exported below).
#[allow(clippy::all, warnings, unreachable_pub)]
mod generator {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub use generator::proto_gen::*;

pub mod attester;
mod compute;
mod convert;
pub mod dedup;
pub mod error;
pub mod health;
#[cfg(test)]
mod oprf;
pub mod oprf_backend;
mod server;
mod service;

pub use attester::{AttesterRegistry, ConfigAttesterRegistry, NoAttesters};
pub use compute::ComputeService;
pub use dedup::{DedupBackend, DedupBackendError, NoDedup, SignedEpochEntry};
pub use error::{fp_error_to_status, FpError};
pub use health::HealthReporter;
pub use oprf_backend::{HandleCertificate, OprfBackend, OprfBackendError};
pub use server::{serve, serve_compute};
#[cfg(feature = "tls")]
pub use server::{serve_compute_mtls, serve_mtls};
pub use service::FingerprintService;

#[cfg(test)]
mod p2p_wiring;
