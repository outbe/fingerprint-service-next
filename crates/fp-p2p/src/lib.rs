//! # fp-p2p — the OPRF data plane over commonware-p2p (spec-0004 §6)
//!
//! The distributed `Evaluate`/`Combine` transport — **three tiers**, matching the
//! spec-0004 topology `front door → gateway → nodes`:
//!
//! - [`node_serve`] — a committee **node** actor (`Evaluate`): receives blinded
//!   points over p2p, computes its shards (S2-validating via
//!   [`FpNode::evaluate_wire`](fp_node::FpNode::evaluate_wire)), and replies to the gateway.
//! - [`gateway_serve`] — the **gateway** (`Combine`, untrusted aggregator, O3):
//!   receives a client's blinded batch, fans out to the nodes, gathers `t`
//!   **verified** shards (authenticating each by its p2p sender + per-shard
//!   verifying against `Y_{e,i}`, so a Byzantine node can't poison the round),
//!   Lagrange-combines, and replies with `[k_e]B` (or an error frame). It holds
//!   no key material and its `σ` is re-checked by the client.
//! - [`GatewayClient`] — the **front door**'s backend (the OPRF client): blinds,
//!   calls one gateway's `Combine`, **verifies `σ` against `PK_e`** (the trust
//!   anchor), unblinds, and finalizes. Implements [`OprfBackend`].
//! - [`directory_serve`] / [`DirectoryClient`] — the `GetEpoch` directory surface
//!   over p2p: peers read the canonical `(epoch → PK_e, committee, window)` record
//!   that bootstraps the gateway (node endpoints) and the front door (`PK_e`).
//! - [`LocalGateway`] / [`DirectGateway`] — the **co-located** variant: the gateway
//!   is invoked by a direct in-process call (no `"C"`/`"R"` frames) but still reaches
//!   the committee nodes over p2p. This is the all-in-one process's backend, where
//!   the gRPC front door and gateway live together but the nodes are real p2p peers.
//!
//! [`OprfBackend`] is the async seam the gRPC front door drives; the in-process
//! committee and this distributed `GatewayClient` both implement it, so the front
//! door is identical either way. The OPRF math (`combine`/`verify`/`unblind`/
//! `finalize`) is unchanged; only the fan-out becomes real network I/O.
//!
//! The tiers live in the named submodules (`frame`, `node`, `gateway`, `client`,
//! `local`, `oprf`); everything above is re-exported here at the crate root.

use std::future::Future;

use ark_bn254::Fr;
use thiserror::Error;

use fp_core::{FpSuite, PsoFpV1};

mod client;
mod frame;
mod gateway;
mod local;
mod node;
mod oprf;

pub mod directory;
pub use directory::{
    directory_refresh_channel, directory_serve, directory_serve_refreshing, DirMember,
    DirectoryClient, FetchedEpoch,
};

pub mod dkg;
pub use dkg::{dkg_run, DkgError, DkgOutput, DkgShare};
// The agreement seam lives in `fp-state-management` (a management-plane concept); re-export
// it here so `dkg_run`'s callers get it alongside the DKG API.
pub use fp_state::management::{DkgAgreement, LocalAgreement};

pub use client::GatewayClient;
pub use frame::POINT_LEN;
pub use gateway::gateway_serve;
pub use local::{DirectGateway, GatewayInstaller, LocalGateway};
pub use node::{node_control_channel, node_serve, NodeControl, NodeMailbox};

#[cfg(test)]
mod tests;

pub(crate) type Suite = PsoFpV1;
pub(crate) type Var = <Suite as FpSuite>::Variant;

/// Why an OPRF evaluation failed.
#[derive(Debug, Error)]
pub enum OprfError {
    /// No committee/key configured for this epoch.
    #[error("no committee serving epoch {0}")]
    UnknownEpoch(u32),
    /// The gateway could not gather/interpolate `t` shards.
    #[error("combine failed: {0}")]
    Combine(String),
    /// A combined `σ` failed the `e(σ,g₂)==e(B,PK_e)` check (faulty committee).
    #[error("combined signature failed PK_e verification")]
    VerificationFailed,
    /// `H2` finalization failed.
    #[error("finalize failed: {0}")]
    Finalize(String),
    /// p2p send/recv failure, or the channel closed before `t` responders.
    #[error("transport error: {0}")]
    Transport(String),
}

/// The async OPRF seam the front door drives: evaluate a batch of canonical
/// preimages (all in one epoch) to their fingerprints `F`. Implemented by both
/// the in-process committee ([`DirectGateway`]) and the distributed [`GatewayClient`].
pub trait OprfBackend: Send + Sync + 'static {
    /// Fingerprint a batch of preimages keyed by `epoch`. One OPRF round.
    fn fingerprint_batch(
        &self,
        epoch: u32,
        preimages: Vec<Vec<u8>>,
    ) -> impl Future<Output = Result<Vec<Fr>, OprfError>> + Send;
}
