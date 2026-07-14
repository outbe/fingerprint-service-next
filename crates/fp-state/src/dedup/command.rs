//! `DedupCommand` — the totally-ordered inputs to the dedup state machine.
//!
//! These are the only mutations to the canonical dedup set. The FS Simplex
//! carries them **inline in each block** (real dissemination), and the same
//! encoding is what the WAL persists, so `Write`/`Read`/`EncodeSize` must be
//! deterministic and self-describing (no host-endian, no map order). Commands are
//! **not** suite-generic: every payload is plain bytes (`F` and `loader_context`
//! are opaque 32-byte values, amounts are opaque commitments), so a single
//! `DedupCommand` type serves every suite.

use commonware_codec::{Error as CodecError, FixedSize, RangeCfg, Read, ReadExt, Write};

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

/// Command variant tags — fixed on the wire (a new variant appends a tag; never
/// renumber, or old logs mis-decode).
const TAG_CLAIM_BATCH: u8 = 0;
const TAG_SEAL: u8 = 1;
const TAG_EVICT: u8 = 2;

/// A dedup state mutation that FS consensus totally-orders.
///
/// `submit_height` is deliberately **not** a field: a claim's applied height is
/// the height of the finalized block carrying it, stamped by the applier — it is
/// not known when the command is built. `Hash`/`Eq` let the consensus actor
/// correlate a finalized command back to the request that submitted it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum DedupCommand {
    /// Claim a page of fingerprints under one batch cursor (`FR-2`, page-batched
    /// per `NFR-1`). Each `(fs_epoch, F)` is deduped independently; per-entry
    /// outcomes (claimed / idempotent / duplicate) are decided at apply time.
    ClaimBatch {
        /// The FS fingerprint-epoch bucket (`⌊settlement_secs / 604800⌋`).
        fs_epoch: u32,
        /// The page's claims `(F, loader_context)`.
        claims: Vec<ClaimEntry>,
    },
    /// Finalize a sealed batch (`FR-3`). `cfold`/`total_c` are BDP-attested and
    /// stored **opaquely** (the FS has no `C` and cannot recompute them).
    Seal {
        /// The batch cursor being sealed.
        ctx: LoaderContext,
        /// BDP-attested chained fold over the batch's records.
        cfold: [u8; 32],
        /// BDP-attested `ΣC` (opaque commitment).
        total_c: [u8; 32],
        /// BDP-attested record count. Apply requires it nonzero and equal to the
        /// ctx's finalized first-claim pool for a single fs-epoch (the count binding,
        /// `FR-3` weak form), else the deterministic `SealCountMismatch` rejection.
        count: u64,
    },
    /// Drop a whole fs-epoch bucket past its retention window (`ST-6`). Ordered so
    /// every node evicts the same bucket at the same height; primary eviction is
    /// height-driven in the applier, this makes an explicit drop orderable/testable.
    Evict {
        /// The fs-epoch bucket to drop.
        fs_epoch: u32,
    },
}

impl Write for DedupCommand {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        match self {
            DedupCommand::ClaimBatch { fs_epoch, claims } => {
                TAG_CLAIM_BATCH.write(buf);
                fs_epoch.write(buf);
                claims.write(buf);
            }
            DedupCommand::Seal { ctx, cfold, total_c, count } => {
                TAG_SEAL.write(buf);
                ctx.write(buf);
                cfold.write(buf);
                total_c.write(buf);
                count.write(buf);
            }
            DedupCommand::Evict { fs_epoch } => {
                TAG_EVICT.write(buf);
                fs_epoch.write(buf);
            }
        }
    }
}

impl commonware_codec::EncodeSize for DedupCommand {
    fn encode_size(&self) -> usize {
        1 + match self {
            DedupCommand::ClaimBatch { claims, .. } => 4 + claims.encode_size(),
            DedupCommand::Seal { .. } => LoaderContext::SIZE + 32 + 32 + 8,
            DedupCommand::Evict { .. } => 4,
        }
    }
}

impl Read for DedupCommand {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let tag = u8::read(buf)?;
        match tag {
            TAG_CLAIM_BATCH => {
                let fs_epoch = u32::read(buf)?;
                let range: RangeCfg<usize> = (0..=MAX_CLAIMS_PER_BATCH).into();
                let claims = Vec::<ClaimEntry>::read_cfg(buf, &(range, ()))?;
                Ok(DedupCommand::ClaimBatch { fs_epoch, claims })
            }
            TAG_SEAL => {
                let ctx = LoaderContext::read(buf)?;
                let cfold = <[u8; 32]>::read(buf)?;
                let total_c = <[u8; 32]>::read(buf)?;
                let count = u64::read(buf)?;
                Ok(DedupCommand::Seal { ctx, cfold, total_c, count })
            }
            TAG_EVICT => {
                let fs_epoch = u32::read(buf)?;
                Ok(DedupCommand::Evict { fs_epoch })
            }
            _ => Err(CodecError::Invalid("DedupCommand", "unknown variant tag")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode, EncodeSize};

    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }

    #[test]
    fn claim_batch_round_trips() {
        let cmd = DedupCommand::ClaimBatch {
            fs_epoch: 12345,
            claims: vec![ClaimEntry::new([1; 32], ctx(9)), ClaimEntry::new([2; 32], ctx(9))],
        };
        let bytes = cmd.encode();
        assert_eq!(bytes.len(), cmd.encode_size());
        assert_eq!(DedupCommand::decode(bytes).unwrap(), cmd);
    }

    #[test]
    fn seal_and_evict_round_trip() {
        for cmd in [
            DedupCommand::Seal { ctx: ctx(3), cfold: [7; 32], total_c: [8; 32], count: 42 },
            DedupCommand::Evict { fs_epoch: 99 },
        ] {
            let bytes = cmd.encode();
            assert_eq!(bytes.len(), cmd.encode_size());
            assert_eq!(DedupCommand::decode(bytes).unwrap(), cmd);
        }
    }

    #[test]
    fn empty_claim_batch_round_trips() {
        let cmd = DedupCommand::ClaimBatch { fs_epoch: 0, claims: vec![] };
        assert_eq!(DedupCommand::decode(cmd.encode()).unwrap(), cmd);
    }

    #[test]
    fn unknown_tag_is_rejected() {
        let bad = bytes::Bytes::from_static(&[0xff, 0x00]);
        assert!(DedupCommand::decode(bad).is_err());
    }
}
