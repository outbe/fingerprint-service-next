//! **The L2 read**: the enclave deployments behind [`fp_grpc::EnclaveRegistry`], looked up in
//! the co-located PSO L2 node's finalized `EnclaveRegistry` contract over JSON-RPC.
//!
//! Every claim page and seal names the enclave key that signed it. This crate answers "is that
//! key an active deployment, and of which attester?" by reading L2 — the only place the answer
//! exists, because L2 is what verified the enclave's SEV-SNP report when the deployment was
//! registered, and what keeps the deployment's status, its attester's standing, the
//! measurement allowlist, the TCB floor and revoked chips current afterwards.
//!
//! ```text
//!   L2 node (co-located)                       this crate                       fp-grpc
//!   ────────────────────                       ──────────                       ───────
//!   eth_getBlockByNumber("finalized")  ──┐
//!   eth_call EnclaveRegistry             ├──▶  per-key cache       ──▶  EnclaveRegistry
//!     .getDeployment(pk) / .isActive(pk) ┘     (cache_secs, bounded        ::lookup
//!   (JSON-RPC, the node's SRA port)             by max_stale_secs)
//! ```
//!
//! # Why this is its own crate and not a module of `fp-grpc`
//!
//! `fp-grpc` is the front door's transport + type surface, and it is deliberately narrow:
//! its own manifest says the committee transport and the state machine are adapted onto
//! its seams by the binary rather than depended on, "keeping the commonware storage/runtime
//! and p2p subtrees out of this crate's normal cone". An HTTP client (and, with an
//! `https://` endpoint, a TLS stack) is exactly that kind of subtree, and `fp-grpc` is also
//! what [`fp-client`](https://docs.rs/fp-client) — the thin consumer-side client — is built
//! on: putting an HTTP client behind the trait would hand every client build a TLS stack it
//! never calls.
//!
//! So the **seam** stays where the call site is (`fp_grpc::EnclaveRegistry`) and the
//! **source** lives here, one crate that the binary wires in.
//!
//! # Why a lookup per key, and not a mirrored registry
//!
//! Enclave keys are many and change with every enclave upgrade, and the registry's
//! enumeration (`allEnclaves`) keeps every registration ever made, so mirroring it would cost
//! a read per registration per refresh, forever growing. A key is instead looked up when a
//! request first names it and kept for `cache_secs`: the keys a node holds are the keys that
//! actually call it.
//!
//! # The staleness rule, in one line
//!
//! A cached answer is served for `cache_secs`; past that it is re-read, and if L2 cannot be
//! read it is served until it is `max_stale_secs` old — after which the answer is
//! **unavailable**, never a guess. An unknown key is never cached, so a fresh registration
//! is visible on the next request.

use std::time::Duration;

mod abi;
mod l1;
mod l1_abi;
mod registry;
mod releases;
mod rpc;

pub use l1::{
    L1AdmissionAdapter, L1CheckpointHead, L1ContractsClient, L1Options,
    DEFAULT_L1_COMMITTEE_REGISTRY, DEFAULT_L1_ENCLAVE_REGISTRY, DEFAULT_L1_SNAPSHOT_CONTRACT,
};
pub use registry::{L2EnclaveRegistry, Probe};
pub use releases::{BinaryStatus, ReleaseAllowlist, TeePlatform};
pub use rpc::L1BlockHeader;

/// The `EnclaveRegistry` native precompile address on Outbe — the default for
/// `l2.enclave_registry`.
pub const DEFAULT_ENCLAVE_REGISTRY: [u8; 20] = [
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xee, 0x17,
];

/// What [`L2EnclaveRegistry::new`] needs: the endpoint, the contract, and the two durations.
///
/// Built by the binary from the `l2 { }` config section (`fp_config::L2Config`), which is
/// also where an operator's mistake is caught — this struct is already-validated values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2Options {
    /// The Outbe node's JSON-RPC endpoint (`l2.rpc_url`, e.g. `http://127.0.0.1:8545`).
    pub rpc_url: String,
    /// The `EnclaveRegistry` contract address (`l2.enclave_registry`).
    pub enclave_registry: [u8; 20],
    /// How long an answer is served before it is re-read (`l2.cache_secs`).
    pub cache_ttl: Duration,
    /// How old an answer may be and still be served while L2 cannot be read
    /// (`l2.max_stale_secs`).
    pub max_stale: Duration,
}

/// Why the L2 registry could not be built or read.
///
/// Only the construction variants and a failed boot probe ever reach an operator directly;
/// the rest are what one read failed with, and every one of them means the same thing to the
/// registry — *no fresh answer from this read*.
#[derive(Debug, thiserror::Error)]
pub enum L2Error {
    /// `l2.rpc_url` is not a usable http(s) URL.
    #[error("l2.rpc_url `{url}` is not a usable http(s) URL: {reason}")]
    BadUrl {
        /// The offending value, verbatim from the config.
        url: String,
        /// What was wrong with it.
        reason: String,
    },
    /// The HTTP client itself could not be built (e.g. no usable TLS backend).
    #[error("building the L2 JSON-RPC client: {0}")]
    Client(String),
    /// The request did not complete, or the endpoint answered a non-2xx status. The URL is
    /// carried **redacted** (no userinfo), because an error message ends up in a log.
    #[error("POST {url}: {reason}")]
    Transport {
        /// The endpoint, userinfo removed.
        url: String,
        /// The transport-level reason.
        reason: String,
    },
    /// The node answered a JSON-RPC error object — including a reverted call, and a node
    /// that is still starting.
    #[error("{method}: JSON-RPC error {code}: {message}")]
    Rpc {
        /// The method that failed.
        method: &'static str,
        /// The JSON-RPC error code.
        code: i64,
        /// The node's message.
        message: String,
    },
    /// The body was not the contracted answer (bad JSON, a missing result, return data that
    /// is not the contract's ABI — e.g. the configured address holds no contract).
    #[error("{method}: {reason}")]
    Decode {
        /// The method whose answer could not be read.
        method: &'static str,
        /// What was wrong with it.
        reason: String,
    },
}
