//! The crate error type.

/// Errors surfaced by the OPRF core. The hot-path steps (hash, blind, eval,
/// unblind) are infallible; only threshold recovery can fail (the pluggable
/// field hash keeps a `Result` signature, but the production sponge is total).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `threshold::recover` could not interpolate `[k_e]B` from the supplied
    /// partials (fewer than `t`, duplicate indices, or malformed shards).
    #[error("threshold recovery failed: {0}")]
    Recover(String),
    /// An evaluation answered a different number of points than were blinded.
    #[error("{evaluated} evaluated points for {blinded} blinded")]
    LengthMismatch {
        /// Points in the answer.
        evaluated: usize,
        /// Points that were blinded.
        blinded: usize,
    },
}
