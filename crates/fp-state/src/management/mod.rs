//! # fp-state::management — FS management / committee tier
//!
//! The mgmt / committee tier (spec-0004 §4/§5/§6):
//!
//! - [`dkg`] — the committee key lifecycle: initial DKG **and resharing** (the
//!   same `k_e` re-split to a changed committee, `PK_e` preserved). **Test-support
//!   simulation only** — production uses `fp_p2p::Ceremony` (see the module doc).
//! - [`EpochDirectory`] — the canonical `(epoch → PK_e, committee, window)` map
//!   (the S6 network-uniformity anchor) with the day-derived
//!   [`EpochStatus`](fp_core::EpochStatus) lifecycle.
//! - [`ManagementState`] — the replicated state machine consensus drives: a
//!   totally-ordered log of [`Command`]s deterministically `apply`ed to produce
//!   that directory (same log ⇒ same state = S6), plus destruction-ack tallying.
//! - [`MgmtSnapshot`] — that state as durable bytes. Marshal never re-delivers an acked block,
//!   so without a snapshot a restarted node's directory comes back EMPTY and it cannot serve
//!   `GetEpoch`, promote its epoch, or gather with its own `PK_e`. Written only when the half
//!   actually moved ([`Changed`]), and committed by `FsState::sync` in the same atomic metadata
//!   commit as the dedup half's checkpoints.
//!
//! These commands ride the unified always-on FS Simplex log alongside dedup (as
//! `FsCommand` variants): fp-consensus' `FsEngine` produces the order and feeds
//! `ManagementState::apply` through the unified `FsState`.

pub mod agreement;
mod directory;
pub mod dkg;
mod error;
mod snapshot;
mod state;

pub use agreement::{AgreementError, DkgAgreement, LocalAgreement};
// NOTE: the `EPOCH_LEN_DAYS`/`WINDOW_DAYS` constants live in `fp_canonical` (the single
// cross-repo window-arithmetic home) — this module deliberately re-exports no local twins.
pub use directory::{canonical_window, Changed, EpochDirectory, EpochEntryRecord, EpochInfo, Member};
pub use error::CommitteeError;
pub use snapshot::{
    MgmtSnapshot, SnapshotEpoch, SnapshotError, SnapshotGeneration, SNAPSHOT_FORMAT,
};
pub use state::{Command, ManagementState, QualifiedLogs};
