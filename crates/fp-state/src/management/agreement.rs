//! The DKG↔consensus **agreement seam** (spec-0004 §5).
//!
//! A DKG round and the management consensus meet here: after a node gathers the
//! dealer logs it can verify, it proposes its **own** qualified set (each qualified
//! dealer's identity + the SHA-256 digest of its `SignedDealerLog`) and gets back
//! the **one** set consensus agreed for the round. Finalizing over exactly that set
//! is what makes every honest node compute the **same** `PK_e` even when a Byzantine
//! dealer equivocates or a slow log races a deadline.
//!
//! The trait lives here (not in the transport crate) because the qualified-log
//! agreement is a management-plane concept: `fp-p2p`'s DKG `Ceremony` **consumes** it,
//! and `fp-consensus` **provides** a Simplex-backed implementation — both depend on
//! this crate, so neither depends on the other.

use std::future::Future;

use fp_core::PsoFpV1;

use super::QualifiedLogs;

/// Why a DKG agreement round could not settle a canonical set.
#[derive(Debug, thiserror::Error)]
pub enum AgreementError {
    /// The agreement was abandoned — the consensus plane closed (its ping stream ended) or
    /// the driver shut down. Terminal for this process.
    #[error("dkg agreement abandoned: {0}")]
    Abandoned(String),
    /// The agreement did not finalize a canonical set for `round` before the caller's
    /// deadline. Unlike [`Abandoned`](AgreementError::Abandoned) this is **retryable** —
    /// the always-on consensus plane is still live, a later boundary (or a retry) may still
    /// settle it. The recurring proactive-reshare driver relies on this bound so a boundary
    /// consensus hiccup cannot hang generation rollover forever (the one-shot boot DKG could
    /// tolerate an unbounded wait; a recurring reshare cannot).
    #[error("dkg agreement timed out for round {0}")]
    Timeout(u64),
}

/// The seam between a DKG round and the management consensus that settles which
/// dealer logs are canonical. A node proposes its own qualified set for a round and
/// gets back the single set every honest node finalizes over.
///
/// Implementations:
/// - [`LocalAgreement`] — the **test-support** no-op: a node trusts its own set (a
///   fork is *detected* by the caller, not prevented).
/// - fp-consensus' `FsConsensusAgreement` — **production**: submits the set as a
///   `Command::AgreeQualifiedLogs` on the unified FS log and awaits the finalized
///   canonical set.
pub trait DkgAgreement: Send + Sync {
    /// Propose this node's qualified set for `round`; return the canonical set every
    /// honest node will finalize over. `mine` is sorted by dealer key.
    fn agree(
        &self,
        round: u64,
        mine: QualifiedLogs<PsoFpV1>,
    ) -> impl Future<Output = Result<QualifiedLogs<PsoFpV1>, AgreementError>> + Send;

    /// Learn the canonical set for `round` **without proposing one**: wait, under the same
    /// outer deadline as [`agree`](Self::agree), for a set some other node proposed to be
    /// agreed, and return it. A [`Timeout`](AgreementError::Timeout) means nothing was agreed
    /// in time — retryable, and nothing was submitted on this node's behalf.
    ///
    /// This is the path for a node whose own proposable set is below the round's finalize
    /// floor. An agreement is forever (S6), so proposing such a set would pin a round no node
    /// can ever finalize; learning instead lets the node adopt a full set its peers pin (it
    /// still holds this attempt's player state, so it can finalize over that set) and leaves
    /// the round clean when nobody reaches the floor.
    fn learn(
        &self,
        round: u64,
    ) -> impl Future<Output = Result<QualifiedLogs<PsoFpV1>, AgreementError>> + Send;
}

/// The **test-support** no-op agreement: each node finalizes over **its own**
/// gathered set. Used only by tests and fixtures — honest nodes still agree on the
/// happy path (same logs ⇒ same set), but a divergence is *detected* by the caller
/// comparing every node's `PK_e`, never *prevented*. Production wires fp-consensus'
/// `FsConsensusAgreement`, which settles the canonical set on the unified FS log
/// and closes the async/Byzantine fork.
#[derive(Clone, Copy, Debug, Default)]
pub struct LocalAgreement;

impl DkgAgreement for LocalAgreement {
    async fn agree(
        &self,
        _round: u64,
        mine: QualifiedLogs<PsoFpV1>,
    ) -> Result<QualifiedLogs<PsoFpV1>, AgreementError> {
        Ok(mine)
    }

    /// There is no shared log to learn from: nothing is ever agreed by another node.
    async fn learn(&self, round: u64) -> Result<QualifiedLogs<PsoFpV1>, AgreementError> {
        Err(AgreementError::Timeout(round))
    }
}
