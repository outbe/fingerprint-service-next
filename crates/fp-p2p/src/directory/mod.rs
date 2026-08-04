//! # GetEpoch directory service over commonware-p2p (spec-0004 §6)
//!
//! The bootstrap surface of the data plane, alongside the Evaluate actor
//! ([`EvalActor`](crate::EvalActor)): the `FingerprintDirectory`'s
//! `GetEpoch` surface served over p2p. A client (a gathering host, to find committee
//! endpoints + the sharing to combine against; or the front door, for `PK_e` and
//! each `Y_{e,i}`) asks for `(epoch, day)` and receives the canonical
//! `EpochInfo` — `PK_e`, the committee (`node_id`, endpoint, `Y_{e,i}`), the
//! day-derived [`EpochStatus`](fp_core::EpochStatus), and the validity window.
//!
//! The directory itself is read-only mgmt-plane state
//! ([`EpochDirectory`](fp_state::management::EpochDirectory), finalized by the management
//! consensus); this module only puts its `GetEpoch` query/reply on the wire so peers can
//! read it without a shared process.
//!
//! Layout (the house `<name>/{actor.rs, ingress.rs}` convention): [`actor`] holds the
//! server ([`DirectoryServer`]); [`ingress`] holds the client-side surface —
//! [`DirectoryMessage`], [`DirectoryClient`], [`DirectoryRefresher`] — **and the `DirFrame`
//! wire codec**, which stays beside the messages it carries rather than in a separate
//! `frame` submodule (it is one enum shared by both halves).

pub mod actor;
pub mod ingress;

pub use actor::DirectoryServer;
pub use ingress::{
    directory_refresh_channel, DirMember, DirectoryClient, DirectoryMessage, DirectoryRefresher,
    FetchedEpoch,
};
