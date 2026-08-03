//! # fp-p2p — the OPRF data plane over commonware-p2p (spec-0004 §6)
//!
//! The distributed `Evaluate`/`Combine` transport. A host has **one p2p identity**: one key,
//! one address, one `Evaluate` channel, one actor serving every role on it.
//!
//! - [`EvalActor`] / [`EvalMailbox`] / [`CombineHandle`] — the host's **one** Evaluate actor.
//!   On its single channel it answers a peer's `"Q"` (computing its shard, S2-validating via
//!   [`FpNode::evaluate_wire`](fp_node::FpNode::evaluate_wire)), routes inbound `"S"` shards to
//!   the round that asked for them, serves a peer's remote `"C"`, and gathers this host's own
//!   rounds — contributing its own shard **in-process**, since a self-addressed p2p send is
//!   silently discarded. [`EvalMailbox`] is its lifecycle surface (status verdicts, reshared
//!   shares, generation rolls); [`CombineHandle`] is the front door's gather seam.
//! - [`DirectGateway`] — the front door's **in-process** OPRF backend over a
//!   [`CombineHandle`]: blind → gather+combine → **verify `σ` against `PK_e`** (the trust
//!   anchor; the aggregator stays untrusted even though it is co-resident with a share holder)
//!   → unblind → finalize. Implements [`OprfBackend`].
//! - [`GatewayClient`] — the **remote** OPRF backend for a host that gathers nothing itself:
//!   blinds, sends `"C"` to one serving host, verifies the returned `σ` against `PK_e`,
//!   unblinds, finalizes. Also implements [`OprfBackend`], so the gRPC front door is identical
//!   either way.
//! - [`DirectoryServer`] / [`DirectoryClient`] — the `GetEpoch` directory surface over p2p:
//!   peers read the canonical `(epoch → PK_e, committee, window)` record that bootstraps the
//!   committee endpoints and the front door's `PK_e`.
//! - [`Ceremony`] — the initial DKG and each proactive reshare (no-dealer Feldman–Desmedt),
//!   over the same identity.
//!
//! Aggregation is untrusted (O3): every shard is authenticated by its p2p **sender** (never the
//! self-reported id) and per-shard verified against `Y_{e,i}`, so one Byzantine member can
//! neither impersonate another index nor poison a round; and every combined `σ` is re-checked
//! against `PK_e` by whoever asked for it. The OPRF math (`combine`/`verify`/`unblind`/
//! `finalize`) is unchanged; only the fan-out is network I/O.
//!
//! The pieces live in the named submodules (`frame`, `eval`, `gather`, `frontdoor`,
//! `directory`, `dkg`, `client`, `oprf`); everything above is re-exported here at the crate
//! root.

use std::future::Future;

use ark_bn254::Fr;
use thiserror::Error;

use fp_core::{FpSuite, PsoFpV1};

mod client;
mod frame;
mod frontdoor;
mod gather;
mod oprf;

pub mod directory;
pub use directory::{
    directory_refresh_channel, DirMember, DirectoryClient, DirectoryMessage, DirectoryRefresher,
    DirectoryServer, FetchedEpoch,
};

pub mod dkg;
pub use dkg::{Ceremony, DkgError, DkgOutput, DkgShare};
// The agreement seam lives in `fp-state-management` (a management-plane concept); re-export
// it here so the [`Ceremony`]'s callers get it alongside the DKG API.
pub use fp_state::management::{DkgAgreement, LocalAgreement};

pub mod eval;
pub use eval::{CombineHandle, EvalActor, EvalConfig, EvalMailbox, EvalMessage};

pub use client::{FrontdoorMessage, GatewayClient};
pub use frame::POINT_LEN;
pub use frontdoor::DirectGateway;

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
