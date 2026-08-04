//! # fp-node — FS data-plane node role
//!
//! The committee node that serves the `Evaluate` surface (spec-0004 §6,
//! `FingerprintData`): it holds per-epoch shares and, for a **LIVE** epoch,
//! returns the shards `σ_{i,j} = [s_{e,i}]B_j` for blinded points — only ever
//! seeing blinded points (S2) and never reconstructing `k_e`.
//!
//! This is a **role**, distinct from the [`fp_core`] crypto library: it owns
//! mutable operational state (the epoch keyring) and a lifecycle. The OPRF math
//! itself lives in `fp_core`'s suite; this crate adds the node's state machine.
//! The gRPC/mTLS transport lives in `fp-grpc`; the `node-full`/`node-light`
//! binaries (`bin/src/bin/`) wire [`FpNode`] into the p2p Evaluate actor.

mod error;
mod node;

pub use error::NodeError;
pub use fp_core::EpochStatus;
pub use node::{evaluate_wire_with, FpNode, Shards, DEFAULT_GENERATIONS_RETAINED};
