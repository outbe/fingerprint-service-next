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
//! - [`command`] — [`DedupCommand`], the totally-ordered inputs (Claim/Seal/Evict),
//!   carried inline in each FS consensus block as variants of the unified
//!   `FsCommand` (the same log the management commands ride).
//! - [`context`] — [`LoaderContext`], the opaque 32-byte dedup discriminator.
//! - [`accumulator`] — the order-independent per-bucket state-root accumulator.
//! - [`error`] — [`DedupError`], the typed divergence signals.
//! - [`value`] — the persistent [`DedupValue`]/[`SealRecord`] records.
//! - [`window`] — height-deterministic time & retention arithmetic.
//! - [`state`] — [`DedupState`], the deterministic [`DedupCommand`]-driven state
//!   machine composing the disk-resident `freezer` store directly (generic over the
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
pub mod command;
pub mod context;
pub mod error;
pub mod state;
pub mod value;
pub mod window;

pub use accumulator::{committed_root, BucketAccumulator, SumAccumulator};
pub use command::{ClaimEntry, DedupCommand, MAX_CLAIMS_PER_BATCH};
pub use context::LoaderContext;
pub use error::DedupError;
pub use state::{
    ApplyError, ApplyResult, ClaimOutcome, ClaimStatus, DedupConfig, DedupState, SealHandle,
    SidecarRecord, StoreContext,
};
pub use value::{DedupValue, SealRecord};
pub use window::TimeAnchor;
