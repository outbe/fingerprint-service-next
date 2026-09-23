//! Committee / mgmt-plane errors.

/// A directory or committee-management failure.
#[derive(Debug, Clone, thiserror::Error)]
pub enum CommitteeError {
    /// A split-brain attempt: a second, **different** `PK_e` was offered for an
    /// epoch already finalized with another. Rejecting this is the S6
    /// network-uniformity anchor — one canonical `(epoch → PK_e)` map, or dedup
    /// silently forks.
    #[error("epoch {0}: conflicting PK_e (split-brain rejected)")]
    SplitBrain(u32),

    /// The same `(epoch, generation)` was re-finalized with a **different** committee
    /// `Y_i` set. Distinct from [`SplitBrain`](CommitteeError::SplitBrain): `PK_e` is
    /// stable across reshare generations, so a conflicting *reshare* record for a
    /// generation already finalized is its own fault, not a `PK_e` fork.
    #[error("epoch {epoch} generation {generation}: conflicting reshare record")]
    GenerationConflict { epoch: u32, generation: u32 },

    /// A member node index has no verification key in the supplied sharing.
    #[error("epoch {epoch}: no Y_i for member node {node_id}")]
    UnknownMember { epoch: u32, node_id: u32 },

    /// A step of a DKG / reshare round failed (dealing, ack, log verification,
    /// or player finalization).
    #[error("DKG failed: {0}")]
    Dkg(String),

    /// A reshare was attempted with fewer than `t` continuing members, so the
    /// existing `k_e` cannot be re-split (you need a quorum of the old committee
    /// to carry the key forward).
    #[error("reshare needs {need} continuing members, only {have} available")]
    NotEnoughContinuingMembers { have: usize, need: usize },

    /// A second, **different** qualified-dealer-log set was offered for a DKG
    /// round already agreed with another. Rejecting this is the DKG analogue of
    /// [`SplitBrain`](CommitteeError::SplitBrain): one canonical qualified set per
    /// round, so all honest nodes finalize the **same** `PK_e`.
    #[error("dkg round {0}: conflicting qualified-log set (agreement split-brain rejected)")]
    DkgAgreementConflict(u64),

    /// A `CertifyEpoch` named an epoch with no canonical entry to sign — not finalized, epoch
    /// 0 (which has no predecessor), or an epoch whose chain back to 0 has a gap.
    #[error("epoch {0}: no canonical entry to certify")]
    EntryMissing(u32),

    /// A `CertifyEpoch` signature did not decode, or did not verify under the previous
    /// epoch's attestation key `PK_att` over the entry digest.
    #[error("epoch {0}: entry signature does not verify under the previous epoch's key")]
    EntryInvalidSignature(u32),
}
