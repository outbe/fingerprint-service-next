//! **The L2 read**: the attester set behind [`fp_grpc::AttesterRegistry`], taken from the
//! co-located PSO L2 node's finalized `AttesterRegistry` over JSON-RPC.
//!
//! The sealing plan's "config-provisioned first; the L2 registry read replaces the
//! *source* later, **not the check**" — this crate is that source.
//! [`ConfigAttesterRegistry`](fp_grpc::ConfigAttesterRegistry) stays for compute-only and
//! dev deployments; a sealing node reads L2, which is the only source that carries
//! suspension state at all.
//!
//! ```text
//!   L2 node (co-located)                 this crate                    fp-grpc
//!   ────────────────────                 ──────────                    ───────
//!   attesters_snapshot  ──poll_secs──▶  Snapshot { height,     ──▶  AttesterRegistry
//!   (JSON-RPC, :8546)                     fetched_at, active }        ::is_active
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
//! on: putting a polling HTTP client behind the trait would hand every client build a TLS
//! stack it never calls.
//!
//! So the **seam** stays where the call site is (`fp_grpc::AttesterRegistry`, an
//! object-safe synchronous predicate) and the **source** lives here, one crate that the
//! binary wires in. Nothing on the wire, in the handler, or in the error surface changes:
//! [`L2AttesterRegistry`] is another `impl AttesterRegistry`.
//!
//! # The staleness rule, in one line
//!
//! No snapshot, or one older than `max_stale_secs` ⇒ **nobody may seal**. See
//! [`L2AttesterRegistry`] for why that is stated as a refusal rather than an error, and why
//! two nodes briefly disagreeing about one address is acceptable here.

use std::time::Duration;

mod registry;
mod rpc;

pub use registry::{L2AttesterRegistry, L2Poller};

/// What [`L2AttesterRegistry::start`] needs: the endpoint and the two durations.
///
/// Built by the binary from the `l2 { }` config section (`fp_config::L2Config`), which is
/// also where an operator's mistake is caught — this struct is already-validated values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L2Options {
    /// The L2 node's attester JSON-RPC endpoint (`l2.rpc_url`, e.g.
    /// `http://127.0.0.1:8546`).
    pub rpc_url: String,
    /// How often to call `attesters_snapshot` (`l2.poll_secs`).
    pub poll: Duration,
    /// How old an installed snapshot may be and still admit anyone (`l2.max_stale_secs`).
    pub max_stale: Duration,
}

/// Why the L2 registry could not be built or read.
///
/// Only the two construction variants ever reach an operator directly (as a boot failure);
/// the rest are what one poll failed with, and every one of them means the same thing to
/// the registry — *no snapshot from this poll*, keep the installed one and let it age.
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
    /// The node answered a JSON-RPC error object — including `-32000 … not ready` while its
    /// attester index is still building, which is the expected answer during an L2 restart.
    #[error("attesters_snapshot: JSON-RPC error {code}: {message}")]
    Rpc {
        /// The JSON-RPC error code.
        code: i64,
        /// The node's message.
        message: String,
    },
    /// The body was not the contracted answer (bad JSON, a missing field, an address that
    /// is not 20 bytes of hex).
    #[error("attesters_snapshot: {0}")]
    Decode(String),
}
