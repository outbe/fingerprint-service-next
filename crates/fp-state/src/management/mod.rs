//! # fp-state::management — FS management / committee tier
//!
//! The mgmt / committee tier (spec-0004 §4/§5/§6):
//!
//! - [`dkg`] — the committee key lifecycle: initial DKG **and resharing** (the
//!   same `k_e` re-split to a changed committee, `PK_e` preserved). **Test-support
//!   simulation only** — production uses `fp_p2p::dkg_run` (see the module doc).
//! - [`EpochDirectory`] — the canonical `(epoch → PK_e, committee, window)` map
//!   (the S6 network-uniformity anchor) with the day-derived
//!   [`EpochStatus`](fp_core::EpochStatus) lifecycle.
//! - [`ManagementState`] — the replicated state machine consensus drives: a
//!   totally-ordered log of [`Command`]s deterministically `apply`ed to produce
//!   that directory (same log ⇒ same state = S6), plus destruction-ack tallying.
//!
//! These commands ride the unified always-on FS Simplex log alongside dedup (as
//! `FsCommand` variants): fp-consensus' `FsEngine` produces the order and feeds
//! `ManagementState::apply` through the unified `FsState`.

pub mod agreement;
pub mod dkg;
mod directory;
mod error;
#[allow(clippy::module_inception)] // `management::management` holds ManagementState; the outer is the plane
mod management;

pub use agreement::{AgreementError, DkgAgreement, LocalAgreement};
pub use directory::{
    canonical_window, EpochDirectory, EpochInfo, Member, EPOCH_LEN_DAYS, WINDOW_DAYS,
};
pub use error::CommitteeError;
pub use management::{Command, ManagementState, QualifiedLogs};
