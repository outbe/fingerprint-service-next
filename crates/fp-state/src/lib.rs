//! The FS state machines, consolidated into one crate:
//!
//! - [`management`] — the committee / directory / DKG-agreement plane.
//! - [`dedup`] — the disk-resident dedup store (`DedupState`, freezer buckets, accumulator).
//! - [`fs`] — the unified [`fs::FsState`]/[`fs::FsCommand`] composing both.

pub mod management;

pub mod dedup;

pub mod fs;

pub mod wire;
