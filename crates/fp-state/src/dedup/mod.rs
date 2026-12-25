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
//! - The **outcome vocabulary** — [`ClaimEntry`] (+ decode bounds), [`LoaderContext`],
//!   [`ClaimOutcome`]/[`ClaimStatus`]/[`ClaimRefusal`]/[`ClaimCheck`], [`SealHandle`], [`SealRecord`] — is
//!   defined in [`fp_types::dedup`] since Phase 6 (so transport crates can name it without
//!   this crate's storage cone) and re-exported here at the old paths ([`command`]/[`context`]
//!   are path-stability shims). The ordered inputs (Claim/Seal/Evict) themselves are
//!   variants of the unified `FsCommand` (`crate::fs::command`, the same log the
//!   management commands ride); there is no separate dedup command codec.
//! - [`accumulator`] — the order-independent per-bucket state-root accumulator.
//! - [`decision`] — the **pure** claim/seal verdicts (claim status, `PL-255` seal count
//!   binding, the Phase-7 seal sum binding + its [`PoolSum`] read model): table-tested, no
//!   storage runtime.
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
//! those live in Outbe, which reads this module's finalized state.

pub mod accumulator;
mod bloom;
pub mod decision;
pub mod error;
pub mod state;
pub mod value;
pub mod window;

/// Path-stability shim (Phase 6): the [`ClaimEntry`] payload + decode bound moved to
/// [`fp_types::dedup`]; the pre-move `dedup::command::*` paths keep resolving here.
pub mod command {
    pub use fp_types::dedup::{ClaimEntry, MAX_CLAIMS_PER_BATCH};
}
/// Path-stability shim (Phase 6): [`LoaderContext`] moved to [`fp_types::dedup`]; the
/// pre-move `dedup::context::*` paths keep resolving here.
pub mod context {
    pub use fp_types::dedup::{LoaderContext, CONTEXT_LEN};
}

pub use accumulator::{committed_root, BucketAccumulator, SumAccumulator};
pub use command::{ClaimEntry, MAX_CLAIMS_PER_BATCH};
pub use context::LoaderContext;
pub use decision::{claim_decision, seal_count_binding, seal_sum_binding, BucketSums, PoolSum};
pub use error::DedupError;
pub use state::{
    claim_check, claim_refusal, ApplyError, ApplyFailure, ApplyResult, ClaimCheck, ClaimOutcome,
    ClaimRefusal, ClaimStatus, DedupConfig, DedupState, SealHandle, SidecarRecord, StorageFault,
    StoreContext, MGMT_SNAPSHOT_SIDECAR,
};
pub use value::{DedupValue, SealCertificate, SealRecord, SealState};
