//! The FS state machines, consolidated into one crate:
//!
//! - [`management`] — the committee / directory / DKG-agreement plane.
//! - [`dedup`] — the disk-resident dedup store (`DedupState`, freezer buckets, accumulator).
//! - [`fs`] — the unified [`fs::FsState`]/[`fs::FsCommand`] composing both.

// The mutating APIs here consume the store and hand it back, and a deterministic rejection
// returns it inside the `Err` (see `dedup::ApplyFailure`) so the node can keep applying the
// block. That makes the `Err` variant large on purpose.
//
// The lint's remedy — boxing the error — does not apply: the `Ok` variant carries the SAME
// store, so boxing only the `Err` would add an allocation on the rejection path without
// making the `Result` any smaller.
#![allow(clippy::result_large_err)]

pub mod management;

pub mod dedup;

pub mod fs;

pub mod snapshot;

pub mod wire;
