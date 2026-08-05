//! The dedup **outcome vocabulary** — the types a dedup caller (the gRPC front, the
//! engine adapter) speaks, independent of the state machine that produces them.
//!
//! Moved here from `fp-state::dedup` (Phase 6 seam work) so `fp-grpc` can name
//! [`ClaimEntry`]/[`ClaimOutcome`]/[`ClaimStatus`]/[`LoaderContext`]/[`SealHandle`]/
//! [`SealRecord`] **without** depending on fp-state (and, transitively, on the
//! commonware storage/runtime subtree). fp-state re-exports everything here at the
//! old paths, so the state machine's callers and its golden vectors are unchanged.
//!
//! Codec discipline: only `commonware-codec` traits are used — fixed-layout,
//! big-endian, no storage types. The encodings are pinned by the `FsCommand`
//! golden vectors in fp-state (`fs::command`); the bytes moved here unchanged.

use commonware_codec::{Error as CodecError, FixedSize, Read, ReadExt, Write};

/// Length, in bytes, of a `loader_context` and of a fingerprint `F`.
pub const CONTEXT_LEN: usize = 32;

/// A per-batch start cursor: a fixed 32-byte opaque dedup discriminator.
///
/// A fixed **32-byte opaque** value the BDP supplies on every `Claim`/`Seal`. The
/// FS treats it purely as an equality token (spec `FR-6`/`FR-7`): two claims of the
/// same `(fs_epoch, F)` under the *same* `loader_context` are the same claim
/// (idempotent `ok`); under a *different* one they collide (duplicate). The FS
/// **never interprets its bytes** — ownership derivation (`sraOf`) is entirely L2's
/// concern (there is no EVM / ownership logic in the FS). Its exact 32-byte layout
/// is a cross-repo wire contract (BDP ↔ FS ↔ TP ↔ L2) owned by the BDP; here it is
/// opaque, which is all dedup needs.
///
/// Ordering/equality/hash are over the raw bytes, so it is a deterministic
/// `BTreeMap` key (no host-endian or pointer identity leaks into state).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct LoaderContext(pub [u8; CONTEXT_LEN]);

impl LoaderContext {
    /// Wrap 32 raw cursor bytes.
    pub const fn new(bytes: [u8; CONTEXT_LEN]) -> Self {
        Self(bytes)
    }

    /// The raw 32 bytes.
    pub const fn as_bytes(&self) -> &[u8; CONTEXT_LEN] {
        &self.0
    }
}

impl From<[u8; CONTEXT_LEN]> for LoaderContext {
    fn from(bytes: [u8; CONTEXT_LEN]) -> Self {
        Self(bytes)
    }
}

// Fixed 32-byte codec (no length prefix), matching the repo's big-endian,
// fixed-layout wire convention. `FixedSize` gives `EncodeSize`/`Encode`/`Codec`
// for free (blanket impls in commonware-codec).
impl Write for LoaderContext {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.0.write(buf);
    }
}

impl Read for LoaderContext {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        Ok(Self(<[u8; CONTEXT_LEN]>::read(buf)?))
    }
}

impl FixedSize for LoaderContext {
    const SIZE: usize = CONTEXT_LEN;
}

/// Decode-time bound on the number of claims in one `ClaimBatch` block — a
/// denial-of-service guard against a malicious frame advertising a huge length
/// (`NFR-6`). Blocks are page-batched; a very large bound still fits real load
/// (pages are ~10^3 claims and a block carries many pages) while refusing absurd
/// frames. Tune with the block/`MAX_MSG` budget.
pub const MAX_CLAIMS_PER_BATCH: usize = 4_000_000;

/// One claimed fingerprint plus the batch cursor it was claimed under. Fixed
/// 64-byte layout (`F ‖ loader_context`).
///
/// The totally-ordered dedup mutations (Claim/Seal/Evict) are variants of the
/// unified `FsCommand` (fp-state's `fs::command` — the ONE wire codec, pinned by
/// its golden vectors); this is the payload unit the `ClaimBatch` variant carries.
/// Payloads are **not** suite-generic: `F` and `loader_context` are opaque 32-byte
/// values, so a single entry type serves every suite.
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

/// A sealed-batch record (`FR-3`): what the FS established about a batch, plus the height it
/// finalized at. The sealed *handle* L2 reads is `(ctx, this record)`; the threshold attestation
/// is the FS block's finalization certificate (FS = the validators), not a separate signature.
///
/// **Every field here is a fact the FS verified itself** — the same principle as the plan's thin
/// handle, one layer down. `count` is bound to the cursor's finalized first-claim pool, and
/// `f_fold` is recomputed from the pool's own accumulator. The pre-plan `cfold`/`total_c` are
/// deliberately absent: they range over `C`, which the FS does not hold, so it could only ever
/// store them unchecked — and a record of unverifiable assertions is worse than no record, because
/// a reader cannot tell which of its fields mean anything. The batch's amount aggregate reaches L2
/// through the enclave's quote, not through here.
///
/// No `C`, `ρ`, or amount plaintext appears here (`SEC-2`/`T-9`) — the FS is amount-blind.
///
/// Fixed-layout, big-endian, codec-serializable (it is also a `freezer` value in
/// fp-state — the codec impl here is the one the store persists with).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealRecord {
    /// The batch's fold over its won records, as the FS recomputed it — `Σ Poseidon2(F ‖ ctx)`
    /// over the cursor's finalized first-claims.
    ///
    /// All-zero while the fold binding is inactive (`dedup.fold_binding_from_height` unset): the
    /// declared value is stored without being compared, so equivocation detection keys on `count`
    /// alone until activation.
    pub f_fold: [u8; 32],
    /// The batch's record count, bound to the cursor's finalized first-claim pool.
    pub count: u64,
    /// The finalized FS block height the seal was applied at.
    pub applied_height: u64,
}

impl Write for SealRecord {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.f_fold.write(buf);
        self.count.write(buf);
        self.applied_height.write(buf);
    }
}

impl Read for SealRecord {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let f_fold = <[u8; 32]>::read(buf)?;
        let count = u64::read(buf)?;
        let applied_height = u64::read(buf)?;
        Ok(Self { f_fold, count, applied_height })
    }
}

impl FixedSize for SealRecord {
    const SIZE: usize = 32 + 8 + 8;
}

/// The per-entry result of a claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClaimStatus {
    /// First claim of this `(fs_epoch, F)` — recorded under the given cursor.
    Claimed,
    /// Re-claimed under the **same** cursor — idempotent, no state change (`FR-7`).
    Idempotent,
    /// Claimed under a **different** cursor — a cross-batch duplicate (`FR-7`); the
    /// winning cursor is reported so the page can reject the record and continue.
    Duplicate {
        /// The cursor that already holds this `F`.
        winning_ctx: LoaderContext,
    },
}

/// The outcome for one fingerprint in a `ClaimBatch`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ClaimOutcome {
    /// The fingerprint (32-byte big-endian `F`).
    pub f: [u8; 32],
    /// Its dedup status.
    pub status: ClaimStatus,
}

/// The handle returned for a sealed batch (`FR-3`). L2 (same validators) verifies
/// it by reading FS-finalized state; the threshold attestation is the FS block's
/// finalization certificate, not a separate signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SealHandle {
    /// The sealed batch cursor.
    pub ctx: LoaderContext,
    /// The recorded aggregates + finalize height.
    pub record: SealRecord,
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_codec::{DecodeExt, Encode};

    #[test]
    fn loader_context_round_trip_and_size() {
        let ctx = LoaderContext::new([7u8; 32]);
        let bytes = ctx.encode();
        assert_eq!(bytes.len(), LoaderContext::SIZE);
        assert_eq!(LoaderContext::decode(bytes).unwrap(), ctx);
    }

    #[test]
    fn loader_context_ordering_is_byte_lexicographic() {
        let a = LoaderContext::new([0u8; 32]);
        let mut hi = [0u8; 32];
        hi[0] = 1;
        let b = LoaderContext::new(hi);
        assert!(a < b);
    }

    /// `ClaimEntry` keeps its exact 64-byte `F ‖ loader_context` layout — the unit the
    /// `FsCommand::ClaimBatch` golden vectors (fp-state's `fs::command`) are built from.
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

    #[test]
    fn seal_record_round_trips() {
        let r = SealRecord { f_fold: [1; 32], count: 9, applied_height: 100 };
        assert_eq!(r.encode().len(), SealRecord::SIZE);
        assert_eq!(SealRecord::decode(r.encode()).unwrap(), r);
    }
}
