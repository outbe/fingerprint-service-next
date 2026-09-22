//! # Distributed Key Generation over commonware-p2p (spec-0004 §4 "Birth")
//!
//! The real, no-dealer DKG: every committee member runs **both a Dealer and a
//! Player** of commonware's Feldman–Desmedt protocol, exchanges the protocol
//! messages over p2p, and finalizes **only its own share** `s_{e,i}`. The group
//! key `k_e` is the sum of the dealers' secrets and is **never assembled
//! anywhere** — no process ever holds it (S1). Every ceremony runs the protocol
//! twice in lockstep — two **lanes** ([`KeyLane`]) over the one channel — so an
//! epoch is born with two independent keys: the OPRF key `k_e` and the attestation
//! key `s_e` that seal handles and epoch entries are signed with. This replaces the single-process
//! `fp_state::management::dkg::LocalCommittee::generate` (a trusted-dealer simulation)
//! for any real deployment.
//!
//! Each node's `ed25519` key is **both** its p2p identity and its DKG identity
//! (`IdentityPublic<PsoFpV1> = ed25519::PublicKey`), so messages route by their
//! authenticated p2p sender.
//!
//! ## Protocol (four deadline-bounded phases)
//!
//! 1. **Deal** — as a dealer: `Dealer::start` → broadcast `pub_msg` (`"P"`) +
//!    unicast each player its `priv_msg` (`"V"`). The dealer's *own* share is fed
//!    to its own player locally (not over the wire), so it never depends on p2p
//!    self-delivery.
//! 2. **Ack** — as a player: for each dealer's `(pub, priv)`, `dealer_message` →
//!    unicast a `PlayerAck` (`"A"`) back to that dealer.
//! 3. **Log** — as a dealer: collect acks (`receive_player_ack`), `finalize` →
//!    broadcast the `SignedDealerLog` (`"L"`).
//! 4. **Finalize** — as a player: collect + `check` signed logs into `Logs`, then
//!    `player.finalize` → `(sharing = PK_e + each Y_i, my own share)`.
//!
//! A demux reader task owns the p2p receiver and routes the four message kinds
//! into channels, so messages that arrive out of phase are buffered, not dropped.
//!
//! Faults: under `N3f1` the protocol completes from a quorum (`t = 2f+1`) of
//! qualified dealers; an absent or invalid dealer is simply excluded (its log
//! never enters `Logs`, or fails `player.finalize`'s verification).
//!
//! ## Agreement (important)
//!
//! Phase 4 gathers the dealer logs a node can verify, keyed by dealer with the
//! SHA-256 digest of each signed log. Phase 4.5 then runs them through the
//! [`DkgAgreement`](fp_state::management::DkgAgreement) seam: the node proposes its
//! `(dealer, digest)` set and adopts the **canonical** set the agreement returns; phase 5
//! finalizes over **exactly** that set, so `Logs::select` (deterministic, by dealer key)
//! yields the **same `PK_e`** on every honest node.
//!
//! Phase 4 keeps **all** distinct log variants per dealer (a `BTreeMap` keyed by
//! digest), so a dealer that **equivocates** — signs two different logs — is
//! *detected* (≥2 variants) and **excluded** from the proposed set: we refuse to
//! qualify a provably-Byzantine dealer rather than gamble on a variant (recording
//! the wrong one would be unsound, since `Player::finalize` pairs the selected
//! commitment with our own received share). The honest dealers still form a usable
//! threshold key.
//!
//! The seam's strength is the agreement impl. With [`LocalAgreement`](fp_state::management::LocalAgreement) a node
//! trusts its **own** gathered set — fine on the happy path (same logs ⇒ same
//! set), but a *silent fork* is still possible if a deadline fires before a slow
//! dealer's log arrives, so honest nodes finalize over **different** dealer sets;
//! such a fork is **detected, not prevented** (the caller, e.g. `fp-server`,
//! compares every node's `PK_e`). The consensus-backed impl (spec-0004 §5) closes
//! that gap by agreeing one canonical set through the management plane before
//! anyone finalizes. And a node that never received an agreed dealer's log
//! **fetches it by digest** (phase 5a): it requests the missing digest from its
//! peers; every node serves the logs it holds (inline, through phase 5 and a
//! post-finalize grace window) and the reply is verified end-to-end (`check` +
//! digest + membership), so a log that raced one node's deadline no longer drops
//! it below quorum. A fetch that still fails by the deadline fails the round
//! loudly (retryable) rather than finalizing a divergent key.
//!
//! ## Durability (pinned rounds survive round memory)
//!
//! The agreement's pin is forever (S6), so the ceremony guarantees **nothing pinned is
//! unreconstructible or unfinalizable**: a proposable log is persisted BEFORE it can be
//! proposed *and* must be statically finalizable ([`log_unfinalizable`] — e.g. at most `f`
//! reveals; the round refuses to propose rather than pin a set below the finalize floor),
//! a pinned/fetched log is persisted before finalize, and the completed `(share, output)`
//! before the round returns. A retry of an already-pinned round seeds its gathered set
//! from the store and serves peers' fetches from memory first, then the store; a pin that
//! a pre-gate deployment or Byzantine proposer poisoned below the finalize floor fails
//! with the diagnosable [`DkgError::PinnedUnfinalizable`] instead of spinning — see the
//! invariant list on [`ceremony`]'s module doc.
//!
//! Layout: [`ceremony`] holds the [`Ceremony`] round type (the former `dkg_run` free fn,
//! packed) plus the demux reader it owns; `phases` holds the per-phase fns; `frame` holds
//! the typed `DkgFrame` wire codec (byte-frozen `tag ‖ payload` layout — identical to the
//! original hand-rolled framing, pinned by golden-vector tests) and the log digest.

pub mod ceremony;
mod frame;
mod phases;

pub use ceremony::{Ceremony, DkgError, DkgOutput, DkgShare, ShareStore};
pub use frame::{decode_fetch_request, encode_fetch_response, KeyLane};
pub use phases::{log_unfinalizable, Unfinalizable};

#[cfg(test)]
pub(crate) use frame::digest32;

use fp_core::FpSuite;

use crate::Suite;

pub(crate) type Faults = <Suite as FpSuite>::Faults;
pub(crate) type IdBatch = <Suite as FpSuite>::IdentityBatch;
