//! # fp-client — client library for the PSO fingerprint service
//!
//! The client half of the blinded path (`BlindedClient`) over the generated v2 clients:
//! the caller canonicalizes its transactions ([`canonical`]), the client blinds them, has
//! the service evaluate the blinded points, unblinds and finalizes, and claims the
//! fingerprints. The service never sees a transaction.
//!
//! `BlindedClient` and the OPRF helpers sit behind the default `blind` feature. Without
//! it the crate is the contract alone (generated clients, [`canonical`], the signed-message
//! layouts in [`enclave`]) for a client that runs the OPRF on its own curve library.

// `volo_grpc::Status` is the transport's error type and is large by design.
#![allow(clippy::result_large_err)]

use std::net::SocketAddr;

#[cfg(feature = "blind")]
mod blinded;
#[cfg(feature = "blind")]
pub use blinded::{BlindedClient, Signer, Transaction};
#[cfg(feature = "blind")]
pub mod tls_auth;

/// The canonical transaction preimage and the epoch calendar.
pub use fp_canonical as canonical;
/// The bytes an enclave signs for each request, and the signature rule.
pub use fp_canonical::enclave;
/// The bytes an enclave signs for an evaluate page and a fingerprint claim.
pub use fp_canonical::enclave::{evaluate_page_message, fingerprint_claim_message};
/// The client half of the OPRF: blind a batch, then unblind + finalize the evaluation.
#[cfg(feature = "blind")]
pub use fp_core::oprf::{blind_batch, decode_points, unblind_finalize};

/// Shared message types (`Money`, `Currency`, `Timestamp`, and the typed error details).
pub use fp_proto::net::pso::transaction_fingerprinting::common::v1 as common;
/// The v2 (dedup + seal) messages, service trait, and generated client.
pub use fp_proto::net::pso::transaction_fingerprinting::fingerprint::v2;

/// The generated v2 client type (dedup + seal).
pub type FingerprintClient = v2::FingerprintServiceClient;
/// The generated v2 client type for the blinded evaluation.
pub type EvaluationClient = v2::EvaluationServiceClient;

/// Connect a **v2** blinded-evaluation client to `addr`.
pub fn connect_evaluation(caller: &'static str, addr: SocketAddr) -> EvaluationClient {
    v2::EvaluationServiceClientBuilder::new(caller)
        .address(addr)
        .build()
}

/// Connect a **v2** (dedup + seal) client to `addr`.
pub fn connect_v2(caller: &'static str, addr: SocketAddr) -> FingerprintClient {
    v2::FingerprintServiceClientBuilder::new(caller)
        .address(addr)
        .build()
}

