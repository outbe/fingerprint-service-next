//! # fp-grpc — SRA-facing fingerprint service (transport layer)
//!
//! The public gRPC edge of the v1 (threshold-OPRF) fingerprint service, built
//! with the same **volo + pilota** approach as the deployed
//! `pso-transaction-fingerprinting`. It exposes the wire-compatible
//! [`FingerprintService`] (`ComputeSingleFingerprint` + unary-batch
//! `ComputeBatchFingerprint`); the implementation drives the OPRF
//! (`canonical(tx) → H1 → blind → committee Evaluate → Combine → unblind →
//! finalize → F`) rather than the v0 keyed-Poseidon2.
//!
//! Internode committee traffic rides commonware-p2p (a later increment); this
//! crate is the SRA-facing front door, trusted with plaintext transaction data
//! (it performs the blinding, so the committee only ever sees blinded points).

// gRPC `Status` is an inherently large error type; returning it in `Result` is
// idiomatic for a tonic/volo service, so the large-Err lint doesn't apply.
#![allow(clippy::result_large_err)]

// volo-generated bindings (private module, re-exported below).
#[allow(clippy::all, warnings, unreachable_pub)]
mod generator {
    include!(concat!(env!("OUT_DIR"), "/proto_gen.rs"));
}

pub use generator::proto_gen::*;

pub mod dedup;
#[cfg(test)]
mod oprf;
mod server;
mod service;

pub use dedup::{DedupBackend, DedupBackendError, NoDedup};
pub use server::serve;
#[cfg(feature = "tls")]
pub use server::serve_mtls;
pub use service::FingerprintService;

#[cfg(test)]
mod p2p_wiring;
