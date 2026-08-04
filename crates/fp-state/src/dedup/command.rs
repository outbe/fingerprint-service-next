//! The dedup claim payload + decode bounds of the ordered command log.
//!
//! The totally-ordered dedup mutations (Claim/Seal/Evict) are variants of the unified
//! `FsCommand` (`crate::fs::command`) — the ONE wire codec, pinned by its golden vectors —
//! and the state machine applies them through `DedupState::{apply_claim_batch, apply_seal,
//! apply_evict}`. What lives here is the payload vocabulary those variants carry: the
//! fixed-layout [`ClaimEntry`] and the [`MAX_CLAIMS_PER_BATCH`] decode bound. Payloads are
//! **not** suite-generic: `F` and `loader_context` are opaque 32-byte values, so a single
//! entry type serves every suite.

use commonware_codec::{Error as CodecError, FixedSize, Read, ReadExt, Write};

use super::context::{LoaderContext, CONTEXT_LEN};

/// Decode-time bound on the number of claims in one `ClaimBatch` block — a
/// denial-of-service guard against a malicious frame advertising a huge length
/// (`NFR-6`). Blocks are page-batched; a very large bound still fits real load
/// (pages are ~10^3 claims and a block carries many pages) while refusing absurd
/// frames. Tune with the block/`MAX_MSG` budget.
pub const MAX_CLAIMS_PER_BATCH: usize = 4_000_000;

/// One claimed fingerprint plus the batch cursor it was claimed under. Fixed
/// 64-byte layout (`F ‖ loader_context`).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ClaimEntry {
    /// The fingerprint `F` (canonical 32-byte big-endian `Fr`; see
    /// [`fp_core::fr_to_be32`]).
    pub f: [u8; CONTEXT_LEN],
    /// The batch start cursor this `F` is claimed under.
    pub ctx: LoaderContext,
}

impl ClaimEntry {
    /// A claim of `f` under `ctx`.
    pub const fn new(f: [u8; CONTEXT_LEN], ctx: LoaderContext) -> Self {
        Self { f, ctx }
    }
}

impl Write for ClaimEntry {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.f.write(buf);
        self.ctx.write(buf);
    }
}

impl Read for ClaimEntry {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let f = <[u8; CONTEXT_LEN]>::read(buf)?;
        let ctx = LoaderContext::read(buf)?;
        Ok(Self { f, ctx })
    }
}

impl FixedSize for ClaimEntry {
    const SIZE: usize = CONTEXT_LEN + LoaderContext::SIZE;
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};

    /// `ClaimEntry` keeps its exact 64-byte `F ‖ loader_context` layout — the unit the
    /// `FsCommand::ClaimBatch` golden vectors (`crate::fs::command`) are built from.
    #[test]
    fn claim_entry_is_64_bytes_and_round_trips() {
        let e = ClaimEntry::new([1; 32], LoaderContext::new([9; 32]));
        let bytes = e.encode();
        assert_eq!(bytes.len(), ClaimEntry::SIZE);
        assert_eq!(ClaimEntry::SIZE, 64);
        assert_eq!(&bytes[..32], &[1u8; 32], "F first");
        assert_eq!(&bytes[32..], &[9u8; 32], "loader_context second");
        assert_eq!(ClaimEntry::decode(bytes).unwrap(), e);
    }
}
