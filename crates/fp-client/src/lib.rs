//! # fp-client — client library for the PSO fingerprint service
//!
//! A thin, ergonomic wrapper over the generated volo clients so callers (the TP, tools,
//! tests) depend on a stable surface instead of reaching into `fp-grpc`'s generated
//! modules. Two versions:
//!
//! - [`v1`] — the **compute-only** API (`ComputeSingleFingerprint` /
//!   `ComputeBatchFingerprint`). The TP's I0 path: fingerprint a pulled batch, no dedup.
//! - [`v2`] — the **trust surface** (`ComputeBatchFingerprint` with a dedup
//!   `loader_context`, plus `SealBatch`).
//!
//! ```no_run
//! use std::net::SocketAddr;
//! # async fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! let addr: SocketAddr = "127.0.0.1:53000".parse()?;
//! let client = fp_client::connect_v1("my-tp", addr);
//! let req = fp_client::v1::ComputeBatchFingerprintRequest {
//!     transaction_batch: vec![],
//!     _unknown_fields: Default::default(),
//! };
//! let _resp = client.compute_batch_fingerprint(req).await?;
//! # Ok(()) }
//! ```

use std::net::SocketAddr;

/// The canonical transaction preimage and the epoch calendar.
pub use fp_canonical as canonical;
/// The client half of the OPRF: blind a batch, then unblind + finalize the evaluation.
pub use fp_core::oprf::{blind_batch, decode_points, unblind_finalize};
/// The bytes an enclave signs for an evaluate page and a fingerprint claim.
pub use fp_core::{evaluate_page_message, fingerprint_claim_message};

/// Shared message types (`Money`, `Currency`, `Timestamp`, and the typed error details).
pub use fp_grpc::net::pso::transaction_fingerprinting::common::v1 as common;
/// The v1 (compute-only) messages, service trait, and generated client.
pub use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v1;
/// The v2 (dedup + seal) messages, service trait, and generated client.
pub use fp_grpc::net::pso::transaction_fingerprinting::fingerprint::v2;

/// The generated v1 client type (compute-only).
pub type ComputeClient = v1::FingerprintServiceClient;
/// The generated v2 client type (dedup + seal).
pub type FingerprintClient = v2::FingerprintServiceClient;
/// The generated v2 client type for the blinded evaluation.
pub type EvaluationClient = v2::EvaluationServiceClient;

/// Connect a **v1** (compute-only) client to `addr`. `caller` is the volo caller name
/// used for tracing/routing (e.g. your service name).
pub fn connect_v1(caller: &'static str, addr: SocketAddr) -> ComputeClient {
    v1::FingerprintServiceClientBuilder::new(caller)
        .address(addr)
        .build()
}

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
