//! # fp-state::dedup — the FS fingerprint-dedup state machine + persistent store
//!
//! The authoritative **fingerprint-dedup** layer of the Fingerprint Service: it
//! enforces global uniqueness of fingerprints with retry-idempotency and records
//! sealed batches (spec `fs-requirements.md`). It is the counterpart to the OPRF
//! `Eval` half — where `Eval` *produces* a fingerprint `F`, this module decides
//! whether `F` is a first claim, an idempotent replay, or a duplicate, and commits
//! that decision to a deterministic, replicated state whose root every honest FS
//! node reproduces byte-identically.
//!
//! ## What lives here
//! - [`command`] — the [`ClaimEntry`] payload + decode bounds. The ordered inputs
//!   (Claim/Seal/Evict) themselves are variants of the unified `FsCommand`
//!   (`crate::fs::command`, the same log the management commands ride); there is no
//!   separate dedup command codec.
//! - [`context`] — [`LoaderContext`], the opaque 32-byte dedup discriminator.
//! - [`accumulator`] — the order-independent per-bucket state-root accumulator.
//! - [`decision`] — the **pure** claim/seal verdicts (claim status, `PL-255` seal count
//!   binding): table-tested, no storage runtime.
//! - [`error`] — [`DedupError`], the typed divergence signals.
//! - [`value`] — the persistent [`DedupValue`]/[`SealRecord`] records.
//! - [`window`] — height-deterministic time & retention arithmetic.
//! - `bloom` — the per-bucket negative cache (claim fast path) and its honesty contract.
//! - [`state`] — [`DedupState`], the deterministic state machine
//!   (`apply_claim_batch`/`apply_seal`/`apply_evict`, dispatched by `FsState::apply`)
//!   composing the disk-resident `freezer` store directly (generic over the
//!   runtime context `E`; no store-abstraction layer). Its per-block durability commit also
//!   carries an application [`SidecarRecord`] (the FS management half's snapshot) in the SAME
//!   atomic metadata commit, so the two halves of `FsState` are never durable at different
//!   heights.
//!
//! ## What is NOT here
//! The FS sees **only `F`** (a 32-byte BN254 `Fr`) and opaque `loader_context`s —
//! never raw transactions, plaintext amounts, `C`, or `ρ` (`SEC-2`). There is no
//! EVM, no ownership (`sraOf`), no `spent` set, and no indexed-Merkle tree here:
//! those live in L2, which reads this module's finalized state.

pub mod accumulator;
mod bloom;
pub mod command;
pub mod context;
pub mod decision;
pub mod error;
pub mod state;
pub mod value;
pub mod window;

pub use accumulator::{committed_root, BucketAccumulator, SumAccumulator};
pub use command::{ClaimEntry, MAX_CLAIMS_PER_BATCH};
pub use context::LoaderContext;
pub use decision::{claim_decision, seal_count_binding};
pub use error::DedupError;
pub use state::{
    ApplyError, ApplyResult, ClaimOutcome, ClaimStatus, DedupConfig, DedupState, SealHandle,
    SidecarRecord, StoreContext, MGMT_SNAPSHOT_SIDECAR,
};
pub use value::{DedupValue, SealRecord};
pub use window::TimeAnchor;
