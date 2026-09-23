//! # fp-state::fs — the unified FS command set + state
//!
//! The consensus-plane unification (`docs/unified-plane-architecture.md`) is done: the
//! FS runs **one** always-on ed25519 Simplex instance — fp-consensus' `FsEngine` — whose
//! single totally-ordered log carries both the **management** commands (DKG agreement +
//! epoch lifecycle) and the **dedup** commands (Claim/Seal/Evict) inline, as variants of
//! one [`FsCommand`]. That engine drives the unified [`FsState`], which dispatches each
//! ordered command to its mgmt ([`crate::management`]) or dedup ([`crate::dedup`]) half.
//!
//! The wire contract is nailed down here: the unified command's flat codec (wire tags
//! `0..=5`) is round-trip tested, so old logs keep decoding as the state machine
//! evolves.

pub mod command;
pub mod state;

pub use command::FsCommand;
pub use state::{
    BlockClock, FsApplyError, FsOutcome, FsRejection, FsState, MgmtRestore, UnrecoveredFsState,
};
