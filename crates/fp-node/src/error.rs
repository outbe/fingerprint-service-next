//! Node-role errors. Crypto-core failures surface as [`fp_core::Error`]; these
//! are the data-plane's own rejections (epoch lifecycle + S2 point validation).

/// An `Evaluate` request rejection.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// The node holds no key for the requested epoch (never installed, or
    /// erased after expiry, S4).
    #[error("epoch {0} not held by this node")]
    UnknownEpoch(u32),

    /// The requested epoch is held but not `Live` (still `Pending`, or
    /// `Expired`) — evaluation is refused (spec-0004 §6).
    #[error("epoch {0} is not live")]
    EpochNotLive(u32),

    /// The epoch is `Live` but this node does not hold the requested reshare
    /// generation's share (it aged out of the ring, or hasn't installed yet). The
    /// gateway simply doesn't select this node for that generation's round.
    #[error("epoch {0} live but generation {1} not held")]
    UnknownGeneration(u32, u32),

    /// A blinded point failed S2 validation while decoding — non-canonical,
    /// off-curve, outside the G1 subgroup, or the identity. Carries the
    /// request-batch index of the offending point.
    #[error("invalid blinded point at index {0}: {1}")]
    InvalidPoint(usize, String),
}
