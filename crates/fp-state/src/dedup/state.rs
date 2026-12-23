//! `DedupState` — the deterministic dedup state machine over a disk-resident
//! `freezer` store, composed **directly** (commonware-idiomatic: no app-defined
//! store trait, no in-memory mock — the state machine owns the storage primitives
//! and is generic over the runtime context `E`, and every async test runs on
//! `deterministic::Runner`).
//!
//! Shaped like `crate::management::ManagementState`: deterministic transitions —
//! [`apply_claim_batch`](DedupState::apply_claim_batch) / [`apply_seal`](DedupState::apply_seal)
//! / [`apply_evict`](DedupState::apply_evict), one per `FsCommand` dedup variant, dispatched by
//! the unified `FsState::apply` — over the consensus-ordered command log, so every
//! honest node reaches a byte-identical committed root (`FR-11`/`FR-12`/`T-4`). The pure
//! verdicts (claim status, seal count binding, seal sum binding) live in [`super::decision`];
//! this type owns the storage reads/writes around them.
//! Time enters only as the explicit finalized `height` (`NFR-3`); the small
//! per-bucket accumulators are in `BTreeMap`s; the heavy claim set lives on
//! `freezer` (disk-resident, bounded RAM, one bucket per fs-epoch — `NFR-7`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU16, NonZeroUsize};

use commonware_codec::varint::UInt;
use commonware_codec::{EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_cryptography::{Hasher, Sha256};
use commonware_parallel::Strategy as _;
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{Clock, Metrics, Storage};
use commonware_storage::freezer::{Checkpoint, Config as FreezerConfig, Freezer, Identifier};
use commonware_storage::metadata::{Config as MetadataConfig, Metadata};
use commonware_utils::sequence::{prefixed_u64::U64 as PrefixedU64, FixedBytes};

use fp_core::FpSuite;

use super::accumulator::{committed_root as fold_bucket_roots, BucketAccumulator, SumAccumulator};
use super::bloom::{absent_is_authoritative, ClaimBloom, NegativeCache};
use super::command::ClaimEntry;
use super::context::LoaderContext;
use super::decision::{
    claim_decision, seal_count_binding, seal_fold_binding, seal_sum_binding, BucketSums, PoolSum,
};
use super::error::DedupError;
use super::value::{DedupValue, SealCertificate, SealRecord, SealState};
use super::window::{epoch_of_day, is_expired};

/// The runtime context the store needs: storage + clock + metrics + a buffer pool
/// (for the freezer page cache). Buckets open on `child` contexts, so `Clone` is
/// not required. This is the commonware `Context` bundle.
pub trait StoreContext: Storage + Clock + Metrics + Send + Sync + 'static {}
impl<T: Storage + Clock + Metrics + Send + Sync + 'static> StoreContext for T {}

/// An `apply` failure: a **deterministic** rejection (`DedupError`, identical on
/// every node — record it and continue) or a **non-deterministic** local storage
/// fault (halt/retry this node, never fork).
#[derive(Debug, thiserror::Error)]
pub enum ApplyError {
    /// A deterministic rejection (divergence signal).
    #[error(transparent)]
    Rejected(#[from] DedupError),
    /// A local storage fault (freezer / codec).
    #[error("dedup storage failure: {0}")]
    Storage(StorageFault),
}

/// What actually went wrong underneath a storage fault.
///
/// Typed rather than a formatted string: this is the discriminant a halt/retry decision
/// turns on, and the one place a caller must never have to recover it by reading prose.
/// The `Display` bodies reproduce the strings these faults were previously formatted into,
/// so operator-facing messages are unchanged.
#[derive(Debug, thiserror::Error)]
pub enum StorageFault {
    /// A claim/seal freezer operation failed.
    #[error("freezer: {0}")]
    Freezer(#[from] commonware_storage::freezer::Error),
    /// The checkpoint metadata store failed.
    #[error("dedup checkpoint metadata: {0}")]
    Metadata(#[from] commonware_storage::metadata::Error),
    /// A runtime/partition operation failed.
    #[error("dedup partition: {0}")]
    Runtime(#[from] commonware_runtime::Error),
    /// A fault with no typed source — a refusal this crate raises itself, or a codec
    /// failure whose own error type is not carried out of the decoder.
    #[error("{0}")]
    Message(String),
}

impl From<String> for StorageFault {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

impl From<&str> for StorageFault {
    fn from(s: &str) -> Self {
        Self::Message(s.to_string())
    }
}

/// A failed apply, split by whether the store survives it.
///
/// The two halves of [`ApplyError`] have opposite recovery semantics, and once a method
/// consumes the store that difference has to be in the type: a deterministic rejection is
/// an ordinary, consensus-visible outcome that every node reaches identically and after
/// which the node keeps applying, so it MUST hand the store back. A local storage fault is
/// halt/retry, so it takes the store with it.
pub enum ApplyFailure<T, R = DedupError> {
    /// Deterministic rejection — the store is intact and comes back with it.
    Rejected(T, R),
    /// Local storage fault. The store is gone; the node halts and retries.
    Storage(StorageFault),
}

/// Run a fallible step inside a store-consuming method, handing the store back on a
/// deterministic rejection and dropping it on a storage fault.
///
/// Every fallible call in such a method has to make this choice explicitly — that is the
/// point of [`ApplyFailure`], and why the compiler asks at each one.
macro_rules! try_apply {
    ($store:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(ApplyError::Rejected(d)) => return Err(ApplyFailure::Rejected($store, d)),
            Err(ApplyError::Storage(s)) => return Err(ApplyFailure::Storage(s)),
        }
    };
}

/// As [`try_apply`], for a step whose error is already a bare [`DedupError`] — always a
/// rejection, so the store always comes back.
macro_rules! try_reject {
    ($store:expr, $e:expr) => {
        match $e {
            Ok(v) => v,
            Err(d) => return Err(ApplyFailure::Rejected($store, d)),
        }
    };
}

/// Written by hand rather than derived: the returned store is not `Debug` (and printing a
/// whole dedup store would be useless anyway), but `unwrap()` on these results needs the
/// error to be.
impl<T, R: core::fmt::Debug> core::fmt::Debug for ApplyFailure<T, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Rejected(_, r) => f
                .debug_tuple("Rejected")
                .field(&"<store>")
                .field(r)
                .finish(),
            Self::Storage(e) => f.debug_tuple("Storage").field(e).finish(),
        }
    }
}

/// Freezer fault in a store-consuming method.
fn store_fail<T, R>(e: commonware_storage::freezer::Error) -> ApplyFailure<T, R> {
    ApplyFailure::Storage(StorageFault::Freezer(e))
}

/// Checkpoint-metadata fault in a store-consuming method.
fn meta_fail<T, R>(e: commonware_storage::metadata::Error) -> ApplyFailure<T, R> {
    ApplyFailure::Storage(StorageFault::Metadata(e))
}

impl<T> From<ApplyFailure<T, DedupError>> for ApplyError {
    fn from(e: ApplyFailure<T, DedupError>) -> Self {
        match e {
            ApplyFailure::Rejected(_, d) => Self::Rejected(d),
            ApplyFailure::Storage(s) => Self::Storage(s),
        }
    }
}

fn store_err(e: commonware_storage::freezer::Error) -> ApplyError {
    ApplyError::Storage(StorageFault::Freezer(e))
}

fn meta_err(e: commonware_storage::metadata::Error) -> ApplyError {
    ApplyError::Storage(StorageFault::Metadata(e))
}

fn runtime_err(e: commonware_runtime::Error) -> ApplyError {
    ApplyError::Storage(StorageFault::Runtime(e))
}

/// Checkpoint-metadata key: `(kind, epoch)` in ONE flat ordered keyspace, so a claim
/// epoch can never alias a seal epoch and [`Metadata::keys`] enumerates exactly the
/// live bucket set (which is what [`DedupState::recover`] replays).
type CkptKey = PrefixedU64;

/// [`CkptKey`] prefix for a claim bucket.
const CKPT_CLAIM: u8 = 0;
/// [`CkptKey`] prefix for a seal bucket.
const CKPT_SEAL: u8 = 1;
/// [`CkptKey`] prefix for an application [`SidecarRecord`] — NOT a bucket, so
/// [`DedupState::recover`] must not try to open one (its dispatch ignores unknown prefixes).
const CKPT_SIDECAR: u8 = 2;
/// [`CkptKey`] prefix for a claim bucket's per-ctx **pool table** ([`PoolTable`], keyed by the
/// same fs-epoch as its `CKPT_CLAIM` sibling). Not a bucket either — [`DedupState::recover`]'s
/// dispatch ignores it; [`DedupState::open_claim_bucket`] reads it by key when it opens the
/// sibling.
const CKPT_POOLS: u8 = 3;

fn ckpt_key(kind: u8, epoch: u32) -> CkptKey {
    PrefixedU64::new(kind, epoch as u64)
}

fn sidecar_key(id: u64) -> CkptKey {
    PrefixedU64::new(CKPT_SIDECAR, id)
}

/// Sidecar id **0** — the FS management half's snapshot (see the registry table on
/// [`DedupState::stage_sidecar`]). **Never renumber**: it names durable bytes inside the
/// checkpoint metadata store. Declared beside the id allocator it indexes; `FsState` is the
/// owner that stages/reads it.
pub const MGMT_SNAPSHOT_SIDECAR: u64 = 0;

/// An application record committed in the **same atomic metadata commit** as the per-bucket
/// `BucketMeta`s, so a caller with state of its own (the FS management half) is durable at
/// exactly the height the dedup half is, with no window in which the two disagree.
///
/// Opaque here on purpose: the dedup half neither reads nor validates the body, it only makes it
/// durable atomically. `version` lets the owner refuse a body a newer build wrote.
///
/// The [`Read`] impl is TOTAL over `version` — the body is length-delimited, so ANY version byte
/// decodes structurally. That is load-bearing, not stylistic: `Metadata::load` does
/// `V::read_cfg(..).expect("unable to read value from blob")`, so a codec that rejected an unknown
/// version would PANIC inside `Metadata::init` — before the owner knows the resume height and
/// before it could print anything an operator can act on. Judging the version is the owner's job,
/// on the recovery path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SidecarRecord {
    /// The body's format version, interpreted only by the record's owner.
    pub version: u8,
    /// The opaque body bytes.
    pub body: bytes::Bytes,
}

impl Write for SidecarRecord {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.version.write(buf);
        UInt(self.body.len() as u64).write(buf);
        buf.put_slice(&self.body);
    }
}

impl EncodeSize for SidecarRecord {
    fn encode_size(&self) -> usize {
        self.version.encode_size() + UInt(self.body.len() as u64).encode_size() + self.body.len()
    }
}

impl Read for SidecarRecord {
    type Cfg = ();
    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        let version = u8::read(buf)?;
        let len: u64 = UInt::<u64>::read(buf)?.into();
        let len = usize::try_from(len).map_err(|_| CodecError::Invalid("SidecarRecord", "len"))?;
        if buf.remaining() < len {
            return Err(CodecError::Invalid("SidecarRecord", "body truncated"));
        }
        Ok(Self {
            version,
            body: buf.copy_to_bytes(len),
        })
    }
}

/// One durable per-`(ctx, fs_epoch)` pool row: the cursor's finalized first-claim count and
/// its pool accumulator root in one claim bucket. Fixed width (`72` bytes), so a stable pool
/// set keeps its [`PoolTable`]'s encoded length constant.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct PoolEntry {
    /// The batch cursor owning the pool.
    ctx: LoaderContext,
    /// The pool's finalized first-claim count.
    count: u64,
    /// The pool accumulator's root ([`SumAccumulator::root_bytes`]).
    sum: [u8; 32],
}

impl Write for PoolEntry {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.ctx.write(buf);
        self.count.write(buf);
        self.sum.write(buf);
    }
}

impl Read for PoolEntry {
    type Cfg = ();
    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        let ctx = LoaderContext::read(buf)?;
        let count = u64::read(buf)?;
        let sum = <[u8; 32]>::read(buf)?;
        Ok(Self { ctx, count, sum })
    }
}

impl FixedSize for PoolEntry {
    const SIZE: usize = LoaderContext::SIZE + 8 + 32;
}

/// A claim bucket's durable per-ctx pool decomposition — the recovery counterpart of the
/// in-memory `ClaimBucket::pools` map, committed under `ckpt_key(CKPT_POOLS, fs_epoch)` in the
/// SAME atomic metadata commit as the bucket's [`BucketMeta`] (Phase 7(a): a pool restored one
/// block apart from the claims it folds would permanently diverge, exactly like `acc`).
///
/// Rows are written in ascending `ctx` order (a `BTreeMap` iteration), so the encoding is a
/// pure function of the logical pool set. Variable-width by nature (one row per live cursor),
/// but its length only changes when a **new cursor** first claims in the bucket — every other
/// block updates counts/sums in place at constant width, which keeps the per-block metadata
/// commit on `Metadata`'s cheap in-place-overwrite branch (see [`BucketMeta`]'s rationale; the
/// [`CkptValue`] tag is this record's version hinge, like every value in the store).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
struct PoolTable {
    /// The bucket's pools, ascending by `ctx`.
    entries: Vec<PoolEntry>,
}

impl Write for PoolTable {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        UInt(self.entries.len() as u64).write(buf);
        for e in &self.entries {
            e.write(buf);
        }
    }
}

impl EncodeSize for PoolTable {
    fn encode_size(&self) -> usize {
        UInt(self.entries.len() as u64).encode_size() + self.entries.len() * PoolEntry::SIZE
    }
}

impl Read for PoolTable {
    type Cfg = ();
    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        let len: u64 = UInt::<u64>::read(buf)?.into();
        let len = usize::try_from(len).map_err(|_| CodecError::Invalid("PoolTable", "len"))?;
        if buf.remaining() < len.saturating_mul(PoolEntry::SIZE) {
            return Err(CodecError::Invalid("PoolTable", "entries truncated"));
        }
        let mut entries = Vec::with_capacity(len);
        for _ in 0..len {
            entries.push(PoolEntry::read(buf)?);
        }
        Ok(Self { entries })
    }
}

/// The one value type of the checkpoint metadata store, tagged so a value is self-describing
/// (commonware's `Metadata` decodes values positionally, with no access to the key).
///
/// Three shapes share the store so that a bucket checkpoint, its pool decomposition and an
/// application [`SidecarRecord`] land in ONE atomic commit. The [`CkptValue::Bucket`] arm stays
/// CONSTANT-WIDTH (`1 + BucketMeta::SIZE`), which is what keeps the per-block commit on
/// `Metadata`'s cheap in-place-overwrite branch; only a sidecar write (rare, by design) or a
/// pool table gaining its first row for a NEW cursor (once per batch cursor per bucket) can
/// change a value's length and trigger a full-blob rewrite.
#[derive(Clone, PartialEq, Eq, Debug)]
enum CkptValue {
    /// A bucket's durable recovery record.
    Bucket(BucketMeta),
    /// An application record made durable in the same commit.
    Sidecar(SidecarRecord),
    /// A claim bucket's per-ctx pool decomposition, committed with its [`CkptValue::Bucket`].
    Pools(PoolTable),
}

/// [`CkptValue`] wire tags — fixed (never renumber, or an existing store mis-decodes). Note
/// that the untagged, `BucketMeta`-only value shape that predates this enum is NOT readable:
/// both shapes only ever existed inside this unreleased change set, and a store written by one
/// of its intermediate commits must be wiped rather than migrated.
const CKPT_VALUE_BUCKET: u8 = 1;
const CKPT_VALUE_SIDECAR: u8 = 2;
const CKPT_VALUE_POOLS: u8 = 3;

impl CkptValue {
    /// The bucket record, or `None` for any other value shape.
    fn bucket(&self) -> Option<BucketMeta> {
        match self {
            CkptValue::Bucket(m) => Some(*m),
            _ => None,
        }
    }

    /// The sidecar record, or `None` for any other value shape.
    fn sidecar(&self) -> Option<&SidecarRecord> {
        match self {
            CkptValue::Sidecar(r) => Some(r),
            _ => None,
        }
    }

    /// The pool table, or `None` for any other value shape.
    fn pools(&self) -> Option<&PoolTable> {
        match self {
            CkptValue::Pools(t) => Some(t),
            _ => None,
        }
    }
}

impl Write for CkptValue {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        match self {
            CkptValue::Bucket(m) => {
                CKPT_VALUE_BUCKET.write(buf);
                m.write(buf);
            }
            CkptValue::Sidecar(r) => {
                CKPT_VALUE_SIDECAR.write(buf);
                r.write(buf);
            }
            CkptValue::Pools(t) => {
                CKPT_VALUE_POOLS.write(buf);
                t.write(buf);
            }
        }
    }
}

impl EncodeSize for CkptValue {
    fn encode_size(&self) -> usize {
        1 + match self {
            CkptValue::Bucket(m) => m.encode_size(),
            CkptValue::Sidecar(r) => r.encode_size(),
            CkptValue::Pools(t) => t.encode_size(),
        }
    }
}

impl Read for CkptValue {
    type Cfg = ();
    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            CKPT_VALUE_BUCKET => Ok(CkptValue::Bucket(BucketMeta::read(buf)?)),
            CKPT_VALUE_SIDECAR => Ok(CkptValue::Sidecar(SidecarRecord::read(buf)?)),
            CKPT_VALUE_POOLS => Ok(CkptValue::Pools(PoolTable::read(buf)?)),
            // Deliberately NOT total, and not an oversight. `Metadata::load` does
            // `V::read_cfg(..).expect(..)`, so this `Err` becomes a panic inside
            // `Metadata::init` — a loud abort at boot. That is the SAFE failure: values are a
            // flat stream, and an unknown tag belongs to a variable-length value whose length
            // this build cannot know, so there is no way to skip it and find the next key
            // boundary. Decoding it to an inert variant and continuing would mis-parse every
            // record after it into fabricated keys and checkpoints from a CRC-valid blob —
            // silent corruption in place of a crash. A store written by a newer build must stop
            // this one; the fix for that is a store-level version handshake, not a lenient
            // value codec.
            _ => Err(CodecError::Invalid(
                "CkptValue",
                "unknown value tag (store written by a newer build)",
            )),
        }
    }
}

/// The durable per-bucket recovery record.
///
/// The freezer [`Checkpoint`] restores the bucket's **bytes**; `acc_root`/`count`
/// restore the in-memory sidecars those bytes imply. All three MUST land in the SAME
/// atomic metadata commit: after a crash between the checkpoint commit and marshal's
/// ack, consensus replays the block over a freezer that already holds it, every claim
/// takes the (purely read-only) `Idempotent` arm, and an `acc` restored one block
/// behind its freezer would never be brought forward — permanently diverging
/// `committed_root` with no detection path.
///
/// Deliberately FIXED SIZE: [`Metadata::sync`] only takes its cheap in-place-overwrite
/// branch while a value's encoded length is unchanged, and this commit sits on the
/// per-block critical path. A variable-length field here silently turns every finalized
/// block into a full-blob rewrite.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct BucketMeta {
    /// The freezer checkpoint returned by the `sync` that made these bytes durable.
    checkpoint: Checkpoint,
    /// The bucket accumulator root at that checkpoint (zero for a seal bucket).
    acc_root: [u8; 32],
    /// The bucket's claimed-entry count at that checkpoint (zero for a seal bucket).
    count: u64,
}

impl Write for BucketMeta {
    fn write(&self, buf: &mut impl bytes::BufMut) {
        self.checkpoint.write(buf);
        self.acc_root.write(buf);
        self.count.write(buf);
    }
}

impl Read for BucketMeta {
    type Cfg = ();
    fn read_cfg(buf: &mut impl commonware_codec::Buf, _: &()) -> Result<Self, CodecError> {
        let checkpoint = Checkpoint::read(buf)?;
        let acc_root = <[u8; 32]>::read(buf)?;
        let count = u64::read(buf)?;
        Ok(Self {
            checkpoint,
            acc_root,
            count,
        })
    }
}

impl FixedSize for BucketMeta {
    const SIZE: usize = Checkpoint::SIZE + 32 + 8;
}

/// How many epochs past the applying block's own epoch a claim's `fs_epoch` may run
/// (`docs/consensus-time.md` §7): one — for a settlement landing just past an epoch
/// boundary a hair before the chain's clock crosses it. The consensus clock is bounded
/// ahead of real time by the verify drift bound (seconds), so a larger slack is never
/// honest; without any bound, a future-dated claim opens a bucket whose retention
/// outlives its seal bucket.
pub const FUTURE_EPOCH_SLACK: u32 = 1;

/// Whether the claim rule refuses a claim into `fs_epoch` on `current_day` (the applying block's
/// genesis-relative day), and why — the two epoch bounds [`DedupState::apply_claim_batch`]
/// enforces, as a pure function so a read can answer the same question the apply does:
///
/// * [`ClaimRefusal::EpochExpired`] — past retention (`current_day > 7e + 27`);
/// * [`ClaimRefusal::EpochAhead`] — beyond `epoch_of(current_day) + FUTURE_EPOCH_SLACK`.
///
/// `None` is "claimable on this day". The rule is per epoch, never per record: a page's other
/// epochs are judged on their own.
pub fn claim_refusal(fs_epoch: u32, current_day: u64) -> Option<ClaimRefusal> {
    if is_expired(fs_epoch, current_day) {
        Some(ClaimRefusal::EpochExpired)
    } else if fs_epoch > epoch_of_day(current_day).saturating_add(FUTURE_EPOCH_SLACK) {
        Some(ClaimRefusal::EpochAhead)
    } else {
        None
    }
}

/// The claim read's answer for `fs_epoch` given the day of the last block a node applied
/// (`None` until its first block applies after boot): [`claim_refusal`] on that day, or
/// [`ClaimCheck::NoAppliedDay`] when there is no day to judge on. Kept beside the rule so the
/// read cannot drift into reporting "claimable" for a node that has not judged anything yet.
pub fn claim_check(fs_epoch: u32, applied_day: Option<u64>) -> ClaimCheck {
    match applied_day {
        None => ClaimCheck::NoAppliedDay,
        Some(day) => {
            claim_refusal(fs_epoch, day).map_or(ClaimCheck::Claimable, ClaimCheck::Refused)
        }
    }
}

/// Freezer tuning + the partition-name prefix. Defaults are production-reasonable.
#[derive(Clone, Debug)]
pub struct DedupConfig {
    /// Partition-name prefix (`[A-Za-z0-9_-]`); distinct prefixes ⇒ isolated stores.
    pub base_partition: String,
    /// Freezer page-cache page size.
    pub page_size: NonZeroU16,
    /// Freezer page-cache size in pages.
    pub cache_pages: NonZeroUsize,
    /// Freezer journal write-buffer size.
    pub write_buffer: NonZeroUsize,
    /// Freezer value-journal section target size.
    pub value_target_size: u64,
    /// Freezer initial hash-table size (MUST be a power of 2).
    pub table_initial_size: u32,
    /// Freezer table resize frequency.
    pub table_resize_frequency: u8,
    /// Freezer items moved per resize step.
    pub table_resize_chunk_size: u32,
    /// Freezer table replay buffer size.
    pub table_replay_buffer: NonZeroUsize,
    /// Per-bucket negative-cache Bloom size, in `log2(bits)`. `2^21` ≈ 256 KiB/bucket holds
    /// ~160k claims at <1% false-positive; larger buckets saturate it and degrade to "always
    /// get" (still correct). `0` here would disable the fast path in effect (tiny filter).
    pub bloom_log2_bits: u32,
}

impl DedupConfig {
    /// Production-reasonable defaults under `base_partition`.
    pub fn new(base_partition: impl Into<String>) -> Self {
        Self {
            base_partition: base_partition.into(),
            page_size: NonZeroU16::new(1024).expect("nonzero"),
            // Per-bucket freezer tuning sized for a hot claim bucket (profiling showed the
            // dup-check `get` dominated claim-apply — a 64-page/64 KiB key cache missed to disk
            // on nearly every claim). 4096 pages × 1 KiB ≈ 4 MiB key-index cache keeps a large
            // bucket's hash table resident; a 64 KiB write buffer amortizes journal flushes; a
            // 64 Ki-slot initial table avoids the resize churn of growing from 1 Ki. ~4 live
            // buckets ⇒ ~16 MiB — negligible against the bounded-RAM budget.
            cache_pages: NonZeroUsize::new(4096).expect("nonzero"),
            write_buffer: NonZeroUsize::new(64 * 1024).expect("nonzero"),
            value_target_size: 10 * 1024 * 1024,
            table_initial_size: 64 * 1024,
            table_resize_frequency: 4,
            table_resize_chunk_size: 128,
            table_replay_buffer: NonZeroUsize::new(64 * 1024).expect("nonzero"),
            bloom_log2_bits: 21,
        }
    }
}

// The per-entry claim verdict, the per-fingerprint outcome, and the sealed-batch handle
// are caller-facing vocabulary; they moved to `fp_types::dedup` (Phase 6) and are
// re-exported at their pre-move paths here.
pub use fp_types::dedup::{ClaimCheck, ClaimOutcome, ClaimRefusal, ClaimStatus, SealHandle};

/// What a successfully-applied command produced.
///
/// `Sealed` is the big variant (a `SealRecord` is fixed-width and now carries the 144-byte
/// certificate slot), which `clippy::large_enum_variant` notices. Boxing it is refused
/// deliberately: this value is produced once per applied command and moved a couple of times
/// into a waiter's oneshot, so the box would buy a smaller discriminant at the cost of an
/// allocation on the apply path — and it would make `SealHandle`, a plain `Copy` record, into
/// something callers have to dereference.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyResult {
    /// Per-entry outcomes for a `ClaimBatch`.
    Claims(Vec<ClaimOutcome>),
    /// The sealed handle for a `Seal`.
    Sealed(SealHandle),
    /// The fs-epoch dropped by an `Evict`.
    Evicted {
        /// The evicted bucket.
        fs_epoch: u32,
    },
}

/// The seal freezer key of one `(ctx, fs_epoch)` pool's **head** — the copy of its current
/// attempt (the `Confirmed` one, else the latest proposal): `SHA-256(ctx ‖ u32be(fs_epoch))`.
/// A cursor is sealed once per pool it holds (PL-408), so the cursor alone no longer names a
/// record; hashing keeps the fixed 32-byte freezer key.
fn seal_key(ctx: &LoaderContext, fs_epoch: u32) -> FixedBytes<32> {
    // 2026.9 dropped `Sha256::new()`; the one-shot multi-part hash is the same
    // concatenation, so the key bytes are unchanged.
    let digest = Sha256::hash(&[ctx.as_bytes(), &fs_epoch.to_be_bytes()]);
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_ref());
    FixedBytes::new(key)
}

/// The seal freezer key of one ATTEMPT's record: `SHA-256(ctx ‖ u32be(fs_epoch) ‖ seal_id)`.
/// Attempts at a batch coexist (sealing protocol §8), each under its own key; the 68-byte
/// preimage can never equal a [`seal_key`] one, so the two key spaces share the freezer.
fn attempt_key(ctx: &LoaderContext, fs_epoch: u32, seal_id: &[u8; 32]) -> FixedBytes<32> {
    let digest = Sha256::hash(&[ctx.as_bytes(), &fs_epoch.to_be_bytes(), seal_id]);
    let mut key = [0u8; 32];
    key.copy_from_slice(digest.as_ref());
    FixedBytes::new(key)
}

type ClaimFreezer<E> = Freezer<E, FixedBytes<32>, DedupValue>;
type SealFreezer<E> = Freezer<E, FixedBytes<32>, SealRecord>;

/// One batch cursor's pool inside a claim bucket: its finalized first-claim count (the
/// `Seal` count binding's compared value, `FR-3` weak form / `PL-255`) and its own
/// order-independent accumulator over the pool's `(F, ctx)` leaves (the Phase-7 sum
/// binding's read model). Only a `Claimed` outcome moves either (`Idempotent` re-claims and
/// `Duplicate` losers do not): O(1) per claim, no `C`, no amounts (`SEC-2`-clean).
struct CtxPool<S: FpSuite> {
    /// The pool's finalized first-claim count.
    count: u64,
    /// The pool accumulator: `Σ leaf(F, ctx)` over the pool's first-claims. Every claim leaf
    /// lands in exactly one pool, so the union of a bucket's pool accumulators re-folds to
    /// the bucket accumulator — the consistency the sum binding checks.
    acc: SumAccumulator<S>,
}

/// A live fs-epoch claim bucket: its disk-resident freezer + its in-memory
/// order-independent accumulator + entry count + a negative-cache bloom.
struct ClaimBucket<S: FpSuite, E: StoreContext> {
    freezer: ClaimFreezer<E>,
    acc: SumAccumulator<S>,
    count: u64,
    /// The per-batch-cursor pools of this fs-epoch bucket (see [`CtxPool`]). Persisted as the
    /// bucket's [`PoolTable`] in the SAME atomic commit as its [`BucketMeta`] and restored on
    /// recovery; dropped with the bucket, so eviction needs no separate sweep.
    pools: BTreeMap<LoaderContext, CtxPool<S>>,
    /// Whether [`Self::pools`] is trustworthy — the `acc`-style honesty flag mirroring
    /// [`Self::bloom_sound`]. `true` for a bucket built from empty in this process or restored
    /// from a [`PoolTable`] whose decomposition re-folds to the committed
    /// `BucketMeta::{acc_root, count}`; `false` for a bucket recovered from durable state with
    /// no (or an inconsistent) pool table — pre-Phase-7 stores — in which pool membership is
    /// unknowable and every NEW seal must be refused fail-closed (`SealPoolUnsound`) rather
    /// than validated against garbage. Permanent for the bucket's life (the missing
    /// pre-restart claims can never be re-folded: the freezer has no scan API).
    pools_sound: bool,
    /// In-RAM Bloom over claimed `F`s: lets a FIRST claim skip the freezer dup-check `get`.
    bloom: ClaimBloom,
    /// Whether [`Self::bloom`] contains **every** `F` in [`Self::freezer`] (so an "absent" verdict
    /// is trustworthy). `true` for a bucket built from empty in this process (the bloom grows in
    /// lockstep with the freezer, exactly like `acc`); a recovery path that opens a bucket over
    /// pre-existing on-disk claims MUST leave this `false` until it rebuilds the bloom.
    bloom_sound: bool,
}

/// The replicated dedup state machine, generic over the suite and runtime context.
pub struct DedupState<S: FpSuite, E: StoreContext> {
    context: E,
    cfg: DedupConfig,
    claim_buckets: BTreeMap<u32, ClaimBucket<S, E>>,
    seal_buckets: BTreeMap<u32, SealFreezer<E>>,
    seal_epochs: BTreeSet<u32>,
    /// The durable per-bucket [`BucketMeta`] set — the ONLY thing that makes a bucket
    /// re-openable across a restart. Committed atomically at the end of [`Self::sync`].
    ckpt: Metadata<E, CkptKey, CkptValue>,
    /// The first block height the block source will deliver after this boot — marshal's durable
    /// processed cursor + 1, or `0` when it has never processed a block. Set once by
    /// [`Self::recover`] and then fixed for the life of the process.
    ///
    /// It is the ONLY thing that separates the two otherwise-indistinguishable readings of
    /// "on-disk bucket bytes that no [`BucketMeta`] vouches for" — see
    /// [`Self::reset_bucket_partitions`]. `0` (the value an un-recovered store keeps) means
    /// nothing was ever acked, which is exactly the case in which discarding those bytes is
    /// safe, so the default is the conservative one for a store that is used without recovery.
    resume_height: u64,
    applied_height: u64,
    live_entries: u64,
}

impl<S: FpSuite, E: StoreContext> DedupState<S, E> {
    /// Open the state machine over `context` with the given config, loading the durable
    /// checkpoint metadata. Buckets are NOT opened here — call [`Self::recover`] before
    /// applying any block so pre-restart buckets are live.
    pub async fn init(context: E, cfg: DedupConfig) -> Result<Self, ApplyError> {
        let ckpt = Metadata::init(
            context.child("dedup_ckpt"),
            MetadataConfig {
                partition: format!("{}_ckpt", cfg.base_partition),
                codec_config: (),
            },
        )
        .await
        .map_err(meta_err)?;
        Ok(Self {
            context,
            cfg,
            claim_buckets: BTreeMap::new(),
            seal_buckets: BTreeMap::new(),
            seal_epochs: BTreeSet::new(),
            ckpt,
            resume_height: 0,
            applied_height: 0,
            live_entries: 0,
        })
    }

    /// Re-open every bucket named in the durable checkpoint set. Run ONCE at startup,
    /// before the engine can dispatch a block: without it `is_claimed` answers `None`
    /// for every pre-restart fs-epoch, and an empty `seal_buckets` silently disables
    /// the `ClaimAfterConfirm` freeze, the idempotent-`Seal` arm and `SealConflict`.
    ///
    /// `resume_height` is the first height the block source will deliver after this boot:
    /// marshal's durable processed cursor + 1, or `0` if it has never processed a block
    /// (`marshal::core::Actor::init` returns that cursor, and marshal itself resumes at
    /// `cursor + 1`). It is recorded here and consulted for the rest of the process by
    /// [`Self::reset_bucket_partitions`], which cannot otherwise tell a crash before the
    /// first checkpoint (discard the bytes — consensus replays them) from lost checkpoint
    /// metadata (halt — consensus will never re-deliver those blocks).
    pub async fn recover(&mut self, resume_height: u64) -> Result<(), ApplyError> {
        self.resume_height = resume_height;
        let keys: Vec<CkptKey> = self.ckpt.keys().cloned().collect();
        for key in keys {
            let epoch = key.value() as u32;
            match key.prefix() {
                CKPT_CLAIM => self.open_claim_bucket(epoch).await?,
                CKPT_SEAL => self.open_seal_bucket(epoch).await?,
                // Not a bucket (a `CKPT_SIDECAR` record, a `CKPT_POOLS` table read by
                // `open_claim_bucket` itself, or a key a newer build wrote): structurally
                // inert here — its owner reads it by key.
                _ => {}
            }
        }
        Ok(())
    }

    /// Stage an application [`SidecarRecord`] under `id`, to be committed by the NEXT
    /// [`Self::sync`] — in the same atomic metadata commit as every bucket's `BucketMeta`.
    ///
    /// Pure memory (no I/O) and idempotent by key. Call it ONLY when the owner's state actually
    /// changed: a sidecar whose encoded length differs from the stored one takes `Metadata`'s
    /// full-blob-rewrite branch, and doing that per block would put it on the hot path that the
    /// fixed-width `BucketMeta` exists to keep cheap.
    ///
    /// ## Sidecar id registry
    ///
    /// `id` names **durable bytes** (it is suffixed into the checkpoint key), so ids are
    /// allocated append-only from this table and **never renumbered or reused** — a reused id
    /// would decode a foreign owner's bytes as one's own. To allocate: take the next free id,
    /// add its row here, and declare its `const` beside this table.
    ///
    /// | id | const | owner / contents |
    /// |---|---|---|
    /// | 0 | [`MGMT_SNAPSHOT_SIDECAR`] | the FS management half's [`MgmtSnapshot`](crate::management::MgmtSnapshot) body, staged by `FsState::sync` when that half moved |
    /// | 1… | *next free* | — |
    ///
    /// NOT sidecars, deliberately: the per-bucket pool tables (Phase 7(a)) live under their own
    /// epoch-keyed `CKPT_POOLS` prefix instead of a sidecar id — a pool table is bucket-scoped
    /// dedup state that must be retired atomically with its bucket's checkpoint key on eviction,
    /// which the `(kind, epoch)` keyspace gives structurally and a store-global id would not.
    pub fn stage_sidecar(&mut self, id: u64, record: SidecarRecord) {
        self.ckpt.put(sidecar_key(id), CkptValue::Sidecar(record));
    }

    /// The durable [`SidecarRecord`] stored under `id`, if any. Available as soon as the store is
    /// opened (`Metadata::init` loads the whole partition), so a caller can restore its own half
    /// before the first block applies.
    pub fn sidecar(&self, id: u64) -> Option<&SidecarRecord> {
        self.ckpt.get(&sidecar_key(id)).and_then(CkptValue::sidecar)
    }

    fn bucket_cfg(&self, kind: &str, epoch: u32) -> FreezerConfig<()> {
        let b = &self.cfg.base_partition;
        FreezerConfig {
            key_partition: format!("{b}_{kind}_{epoch}_key"),
            key_write_buffer: self.cfg.write_buffer,
            key_page_cache: CacheRef::new(self.cfg.page_size, self.cfg.cache_pages),
            value_partition: format!("{b}_{kind}_{epoch}_val"),
            value_compression: None,
            value_write_buffer: self.cfg.write_buffer,
            value_target_size: self.cfg.value_target_size,
            table_partition: format!("{b}_{kind}_{epoch}_tbl"),
            table_initial_size: self.cfg.table_initial_size,
            table_resize_frequency: self.cfg.table_resize_frequency,
            table_resize_chunk_size: self.cfg.table_resize_chunk_size,
            table_replay_buffer: self.cfg.table_replay_buffer,
            codec_config: (),
        }
    }

    /// Delete a bucket's three partitions, so a checkpoint-less open genuinely starts
    /// empty rather than resurrecting bytes no [`BucketMeta`] vouches for.
    ///
    /// Required on commonware-storage 2026.5, where `init_with_checkpoint(.., None)` over
    /// an existing table *recovers* it by scanning (a freezer `put` reaches the table blob
    /// and, once the write buffer fills, the journal — with no `sync`, so a crash can leave
    /// un-checkpointed entries on disk). Recovering those silently would break replay: the
    /// re-applied claim would see `Some(..)` and report `Idempotent`, so `acc` never counts
    /// it, and `committed_root` diverges from an uncrashed node forever. Deleting instead is
    /// safe by the ordering invariant — [`Self::sync`] commits the checkpoint BEFORE marshal
    /// acks, so anything consensus considers applied always has a [`BucketMeta`], and
    /// anything without one is un-acked and gets replayed. This is exactly what 2026.7's
    /// `Freezer::init` does internally for a `None` checkpoint, so the bump is a no-op here.
    ///
    /// That safety argument holds ONLY while the checkpoint metadata is intact, and a lost
    /// metadata partition is invisible: `Metadata::init` reports a corrupt or missing partition
    /// as an EMPTY map, not an error, so every bucket looks un-acked and every bucket's bytes
    /// look discardable — including claims consensus acked long ago and will NEVER re-deliver.
    /// [`Self::resume_height`] is what separates the two:
    ///
    /// * `0` — nothing was ever acked, so bytes with no [`BucketMeta`] are a crash before the
    ///   first checkpoint. Discard them; replay recreates them (the self-healing behaviour
    ///   above).
    /// * `> 0` with bytes on disk — blocks have been acked and will not be delivered again, so
    ///   these bytes may be acked claims whose metadata was lost. Deleting them would destroy
    ///   dedup state silently and permanently; halt instead and let an operator decide.
    ///
    /// A bucket that is genuinely NEW at a non-zero resume height (an fs-epoch opening mid-run)
    /// has no partitions at all, so it takes the ordinary path. The one false halt this can
    /// produce is a crash *while opening a brand-new bucket* — the bucket's first block was
    /// never acked, but its freezer already wrote bytes — which is why the message tells the
    /// operator exactly which partitions to clear if that is what happened. A false halt is
    /// loud and recoverable; the delete it replaces is neither.
    async fn reset_bucket_partitions(&self, kind: &str, epoch: u32) -> Result<(), ApplyError> {
        let b = &self.cfg.base_partition;
        if self.resume_height > 0 {
            if let Some(partition) = self.partition_holding_data(kind, epoch).await? {
                return Err(ApplyError::Storage(StorageFault::Message(format!(
                    "refusing to discard un-checkpointed dedup data: partition {partition} holds \
                     bytes, but no checkpoint vouches for the {kind} bucket of epoch {epoch}, and \
                     the block source resumes at height {resume} — consensus has already \
                     acknowledged blocks it will never deliver again, so these bytes may be acked \
                     claims. This is what a lost or corrupted {b}_ckpt metadata partition looks \
                     like (commonware `Metadata::init` reports it as an EMPTY map, not an error). \
                     OPERATOR: restore this node's storage directory (at least {b}_ckpt) from a \
                     backup and restart, or wipe the whole {b}_* dedup store and re-sync this node \
                     from a peer. Only if you are certain these bytes are debris from a crash \
                     while opening a brand-new bucket (a block that was never acknowledged) may \
                     you delete {b}_{kind}_{epoch}_{{key,val,tbl}} by hand and restart.",
                    resume = self.resume_height,
                ))));
            }
        }
        for suffix in ["key", "val", "tbl"] {
            match self
                .context
                .remove(&format!("{b}_{kind}_{epoch}_{suffix}"), None)
                .await
            {
                Ok(()) | Err(commonware_runtime::Error::PartitionMissing(_)) => {}
                Err(e) => return Err(runtime_err(e)),
            }
        }
        Ok(())
    }

    /// The first of a bucket's three partitions that holds real bytes (any blob of non-zero
    /// logical length), or `None` when the bucket has nothing on disk — a partition that is
    /// missing, empty, or holds only zero-length blobs left by an `init` that never wrote.
    ///
    /// Read-only: `scan` lists the partition and `open` reports each blob's logical length
    /// (the blobs already exist, so opening them creates nothing). Runs at most once per
    /// bucket, and only on the checkpoint-less open path — never on the per-block hot path.
    async fn partition_holding_data(
        &self,
        kind: &str,
        epoch: u32,
    ) -> Result<Option<String>, ApplyError> {
        let b = &self.cfg.base_partition;
        // `tbl` is DELIBERATELY not consulted. `Freezer::init` writes the hash-table skeleton the
        // moment a bucket is created, before any claim exists, so a crash during the very block
        // that first opens a bucket (a weekly fs-epoch rollover) would leave a non-empty `tbl`
        // with no `BucketMeta` — and treating that as "acked claims" would halt a node whose
        // correct behaviour is to delete the debris and let the replay recreate it. Records only
        // ever land in the oversized journals, so `key`/`val` are what distinguish a bucket that
        // holds claims from one that was merely opened. Erring the other way costs an operator
        // intervention on an ordinary crash; erring this way costs nothing, because a bucket with
        // no journal bytes has no claims to lose.
        for suffix in ["key", "val"] {
            let partition = format!("{b}_{kind}_{epoch}_{suffix}");
            let blobs = match self.context.scan(&partition).await {
                Ok(blobs) => blobs,
                Err(commonware_runtime::Error::PartitionMissing(_)) => continue,
                Err(e) => return Err(runtime_err(e)),
            };
            for name in blobs {
                let (_blob, len) = self
                    .context
                    .open(&partition, &name)
                    .await
                    .map_err(runtime_err)?;
                if len > 0 {
                    return Ok(Some(partition));
                }
            }
        }
        Ok(None)
    }

    /// Open a claim bucket against its persisted [`BucketMeta`], creating it if there is
    /// none. Idempotent. [`Self::recover`] calls this for every live fs-epoch at startup so
    /// `apply`/`is_claimed` see disk-resident claims.
    ///
    /// A RECOVERED bucket restores `acc`/`count` from the same atomic commit as the
    /// checkpoint and is marked `bloom_sound = false`: the freezer exposes no scan API, so
    /// the in-RAM bloom cannot be rebuilt and every lookup must fall through to the
    /// authoritative store. The per-ctx pools are restored from the bucket's [`PoolTable`]
    /// (Phase 7(a)) — committed by the same atomic commit — and cross-checked against the
    /// `BucketMeta` before they are trusted: the decomposition must re-fold to exactly
    /// `acc_root`/`count` ([`Self::verified_pools`]). A bucket with claims but no (or an
    /// inconsistent) pool table — a pre-Phase-7 store — recovers with `pools_sound = false`:
    /// its counts and sums are unknowable, so the seal bindings refuse rather than validate
    /// garbage (`SealPoolUnsound`), the honesty discipline `bloom_sound` set the pattern for.
    pub async fn open_claim_bucket(&mut self, fs_epoch: u32) -> Result<(), ApplyError> {
        if self.claim_buckets.contains_key(&fs_epoch) {
            return Ok(());
        }
        let stored = self
            .ckpt
            .get(&ckpt_key(CKPT_CLAIM, fs_epoch))
            .and_then(CkptValue::bucket);
        if stored.is_none() {
            self.reset_bucket_partitions("claim", fs_epoch).await?;
        }
        let cfg = self.bucket_cfg("claim", fs_epoch);
        let child = self
            .context
            .child("dedup_claim")
            .with_attribute("epoch", fs_epoch);
        let freezer = ClaimFreezer::<E>::init(child, cfg, stored.map(|m| m.checkpoint))
            .await
            .map_err(store_err)?;
        let (acc, count, bloom_sound, (pools, pools_sound)) = match stored {
            Some(m) => {
                self.live_entries += m.count;
                (
                    SumAccumulator::restore_from_bytes(&m.acc_root),
                    m.count,
                    false,
                    self.verified_pools(fs_epoch, &m),
                )
            }
            // A genuinely empty bucket: the bloom (and the pool table) grows in lockstep
            // with the freezer from here, so an "absent" verdict is trustworthy and the
            // fast path stays honest.
            None => (SumAccumulator::empty(), 0, true, (BTreeMap::new(), true)),
        };
        self.claim_buckets.insert(
            fs_epoch,
            ClaimBucket {
                freezer,
                acc,
                count,
                pools,
                pools_sound,
                bloom: ClaimBloom::new(self.cfg.bloom_log2_bits),
                bloom_sound,
            },
        );
        Ok(())
    }

    /// Restore a recovered claim bucket's per-ctx pools from its durable [`PoolTable`] —
    /// but ONLY if the decomposition re-folds to the [`BucketMeta`] it was committed with:
    /// `Σ row counts == meta.count` and `⊕(field) row sums == meta.acc_root`. The two records
    /// land in one atomic commit, so an honest store always passes; a table that is absent
    /// (a pre-Phase-7 store) or inconsistent (foreign/corrupt bytes) yields
    /// `(empty, sound = false)` — never a partially-trusted map, because the seal count
    /// binding would silently validate a partial pool as if it were the whole one.
    ///
    /// An empty bucket (`meta.count == 0`) with no table is vacuously sound: there is
    /// nothing a pool table could describe.
    fn verified_pools(
        &self,
        fs_epoch: u32,
        meta: &BucketMeta,
    ) -> (BTreeMap<LoaderContext, CtxPool<S>>, bool) {
        let table = self
            .ckpt
            .get(&ckpt_key(CKPT_POOLS, fs_epoch))
            .and_then(CkptValue::pools);
        let Some(table) = table else {
            return (BTreeMap::new(), meta.count == 0);
        };
        let mut pools = BTreeMap::new();
        let mut total: u64 = 0;
        let mut fold = SumAccumulator::<S>::empty();
        for row in &table.entries {
            // A zero-count row is malformed (a live pool is always ≥ 1 — only `Claimed`
            // outcomes populate one) and would let `seal_count_binding` accept a zero-count
            // seal; a duplicate ctx row is malformed too, and its map-overwrite would skew
            // `total`/`fold` off the meta. Reject the whole table for either.
            let malformed = row.count == 0 || pools.contains_key(&row.ctx);
            if malformed {
                return (BTreeMap::new(), false);
            }
            let acc = SumAccumulator::<S>::restore_from_bytes(&row.sum);
            fold.merge(&acc);
            total = total.saturating_add(row.count);
            pools.insert(
                row.ctx,
                CtxPool {
                    count: row.count,
                    acc,
                },
            );
        }
        if total == meta.count && fold.root_bytes() == meta.acc_root {
            (pools, true)
        } else {
            (BTreeMap::new(), false)
        }
    }

    async fn open_seal_bucket(&mut self, seal_epoch: u32) -> Result<(), ApplyError> {
        if self.seal_buckets.contains_key(&seal_epoch) {
            return Ok(());
        }
        let stored = self
            .ckpt
            .get(&ckpt_key(CKPT_SEAL, seal_epoch))
            .and_then(CkptValue::bucket);
        if stored.is_none() {
            self.reset_bucket_partitions("seal", seal_epoch).await?;
        }
        let cfg = self.bucket_cfg("seal", seal_epoch);
        let child = self
            .context
            .child("dedup_seal")
            .with_attribute("epoch", seal_epoch);
        let freezer = SealFreezer::<E>::init(child, cfg, stored.map(|m| m.checkpoint))
            .await
            .map_err(store_err)?;
        self.seal_buckets.insert(seal_epoch, freezer);
        self.seal_epochs.insert(seal_epoch);
        Ok(())
    }

    /// Apply a consensus-ordered `ClaimBatch` (`FsCommand::ClaimBatch`) at finalized `height`:
    /// claim a page of fingerprints under their batch cursors. Deterministic: a rejection
    /// ([`ApplyError::Rejected`]) is produced identically on every node and leaves state
    /// unchanged; a duplicate claim is a normal per-entry outcome. The per-entry verdict is
    /// [`claim_decision`]; this method owns the reads/writes around it.
    pub async fn apply_claim_batch(
        mut self,
        fs_epoch: u32,
        claims: Vec<ClaimEntry>,
        height: u64,
        current_day: u64,
    ) -> Result<(Self, ApplyResult), ApplyFailure<Self>> {
        // The two epoch bounds ([`claim_refusal`]). The future bound
        // (`docs/consensus-time.md` §7): a batch is fingerprinted after it settles, so an
        // honest `fs_epoch` never exceeds the applying block's epoch + the one-epoch slack (a
        // settlement landing just past a boundary a hair before the chain's clock crosses it).
        // Unbounded, a future-dated claim would open a bucket whose retention outlives its
        // seal bucket.
        match claim_refusal(fs_epoch, current_day) {
            None => {}
            Some(ClaimRefusal::EpochExpired) => {
                return Err(ApplyFailure::Rejected(
                    self,
                    DedupError::ClaimEpochExpired {
                        fs_epoch,
                        current_day,
                    },
                ))
            }
            Some(ClaimRefusal::EpochAhead) => {
                return Err(ApplyFailure::Rejected(
                    self,
                    DedupError::ClaimEpochFuture {
                        fs_epoch,
                        max_epoch: epoch_of_day(current_day).saturating_add(FUTURE_EPOCH_SLACK),
                        current_day,
                    },
                ))
            }
        }
        try_apply!(self, self.open_claim_bucket(fs_epoch).await);

        // ClaimAfterConfirm freeze: a CONFIRMED pool's claim set is immutable, so a NEW
        // first-claim under a ctx confirmed for THIS epoch is rejected (a seal is per
        // `(ctx, fs_epoch)` pool; the cursor's other pools are untouched). Only a pool
        // whose head is `SealState::Confirmed` freezes: a `Seal` request cuts a `Proposed`
        // attempt, and a proposed pool keeps accepting first-claims until settlement confirms
        // one (the two-step seal). Done BEFORE the mutation loop so the rejection
        // leaves state unchanged. Idempotent re-claims (the F is already claimed under this
        // ctx) and Duplicates (the F is held by another cursor) are not new claims — they add
        // nothing to the pool — so a full replay of a confirmed batch passes as harmless
        // no-ops. Cost on the common open path: one `seal_lookup` per DISTINCT ctx (usually
        // one), and no freezer probe; the per-entry freezer probe runs only under a confirmed
        // ctx.
        //
        // Durability: the freeze holds as long as its seal record is live. For an
        // honestly-dated batch (`fs_epoch = ⌊settlement/604800⌋ ≤` the seal's apply
        // epoch, since a batch is fingerprinted after it settles) the seal bucket
        // expires no earlier than the claim bucket, so the freeze covers the claim
        // bucket's whole live window, and past that the `is_expired` guard above
        // rejects (`ClaimEpochExpired`). A *future-dated* `fs_epoch` (the seal bucket
        // evicting before the claim bucket) can lift the freeze early — but that is the
        // documented no-upper-bound-on-`fs_epoch` claim-path gap (see the `PL-255` note
        // in docs/sealing-implementation-plan.md), deterministic on every node, and
        // closed by the claim-epoch upper-bound check, not here.
        let mut confirmed_ctxs = BTreeSet::new();
        {
            let mut checked = BTreeSet::new();
            for entry in &claims {
                if !checked.insert(entry.ctx) {
                    continue;
                }
                if try_apply!(self, self.seal_lookup(&entry.ctx, fs_epoch).await)
                    .is_some_and(|(_, record)| record.state.freezes())
                {
                    confirmed_ctxs.insert(entry.ctx);
                }
            }
            if !confirmed_ctxs.is_empty() {
                let bucket = self.claim_buckets.get(&fs_epoch).expect("just opened");
                for entry in &claims {
                    if confirmed_ctxs.contains(&entry.ctx) {
                        let key = FixedBytes::new(entry.f);
                        // A brand-new (would-be-`Claimed`) F under a confirmed ctx is frozen —
                        // the `claim_decision` freeze arm, evaluated pre-mutation.
                        let existing = match bucket.freezer.get(Identifier::Key(&key)).await {
                            Ok(v) => v,
                            Err(e) => return Err(store_fail(e)),
                        };
                        // Pre-mutation: the store is untouched, so a rejection hands it back.
                        if let Err(d) = claim_decision(existing, entry.ctx, true) {
                            return Err(ApplyFailure::Rejected(self, d));
                        }
                    }
                }
            }
        }

        let mut outcomes = Vec::with_capacity(claims.len());
        // The bucket is held BY VALUE for the whole batch: `Freezer::put` consumes the
        // freezer, which cannot be reached through a map entry. It goes back into the map
        // after the loop; an error path returns instead, consuming the store, so no caller
        // can observe a map that is missing this bucket.
        let mut bucket = self.claim_buckets.remove(&fs_epoch).expect("just opened");
        // One Poseidon2 leaf per claim feeds both the bucket's and the pool's accumulator. It is
        // the costliest CPU step of a claim, so a batch hashes its leaves across cores first.
        let leaf_of = |e: &ClaimEntry| SumAccumulator::<S>::leaf(&e.f, &e.ctx);
        let leaves: Vec<S::Field> = if claims.len() < fp_core::OPRF_PARALLEL_THRESHOLD {
            claims.iter().map(leaf_of).collect()
        } else {
            fp_core::oprf_pool().map_collect_vec(claims.iter(), leaf_of)
        };
        for (entry, leaf) in claims.into_iter().zip(leaves) {
            let key = FixedBytes::new(entry.f);
            // Bloom fast-path: a *sound* bloom that reports the F absent is authoritative
            // (Bloom filters have no false negatives), so we skip the freezer dup-check
            // `get` entirely — the common FIRST-claim case, ~40µs/claim saved (profiled).
            // A "maybe" (or an unsound bloom, i.e. a bucket that recovered on-disk claims
            // its in-RAM bloom hasn't been rebuilt from — see `open_claim_bucket`) falls
            // back to the freezer, so the outcome is *always* decided by the true on-disk
            // state. Intra-batch duplicates need no special handling: a Claimed F is
            // inserted into the bloom immediately, so a later same-F entry reports "maybe"
            // → `get` → sees its just-written value → Idempotent/Duplicate.
            let existing =
                if absent_is_authoritative(bucket.bloom_sound, bucket.bloom.contains(&entry.f)) {
                    None
                } else {
                    bucket
                        .freezer
                        .get(Identifier::Key(&key))
                        .await
                        .map_err(store_fail)?
                };
            // The freeze pre-scan above already rejected any would-be-`Claimed` entry under a
            // confirmed ctx, so this cannot reject mid-mutation (nothing is removed from a
            // freezer within a block): under a confirmed ctx `existing` is always `Some` here.
            // The bucket is held by value for the batch, so a rejection has to put it back
            // before handing the store over — otherwise the caller would get a store that
            // is silently missing this epoch.
            let status =
                match claim_decision(existing, entry.ctx, confirmed_ctxs.contains(&entry.ctx)) {
                    Ok(s) => s,
                    Err(d) => {
                        self.claim_buckets.insert(fs_epoch, bucket);
                        return Err(ApplyFailure::Rejected(self, d));
                    }
                };
            if status == ClaimStatus::Claimed {
                let (freezer, _) = bucket
                    .freezer
                    .put(key, &DedupValue::claimed(entry.ctx, height))
                    .await
                    .map_err(store_fail)?;
                bucket.freezer = freezer;
                bucket.bloom.insert(&entry.f);
                bucket.acc.add_leaf(leaf);
                bucket.count += 1;
                // The cursor's pool grows in lockstep with `acc` — same leaf, one pool per
                // claim — so the bucket's pool decomposition always re-folds to `acc`.
                let pool = bucket.pools.entry(entry.ctx).or_insert_with(|| CtxPool {
                    count: 0,
                    acc: SumAccumulator::empty(),
                });
                pool.count += 1;
                pool.acc.add_leaf(leaf);
                self.live_entries += 1;
            }
            outcomes.push(ClaimOutcome { f: entry.f, status });
        }
        self.claim_buckets.insert(fs_epoch, bucket);
        self.advance_height(height);
        Ok((self, ApplyResult::Claims(outcomes)))
    }

    /// Apply a consensus-ordered `Seal` (`FsCommand::Seal`) at finalized `height`: propose an
    /// **attempt** at the batch under `ctx`, identified by its `seal_id` (sealing protocol §8,
    /// Step 3). Every attempt at a batch shares the cursor's one `(ctx, fs_epoch)` claim pool, and
    /// each finalizes as its own `Proposed` record next to its siblings; a proposal does not
    /// freeze the pool, so a later attempt can claim more and propose again.
    ///
    /// Check 2, in the design's terms, against the attempt's own record and the pool head:
    ///
    /// * the **identical** `(attester, seal_id, count, f_fold)` of a stored attempt is an
    ///   idempotent replay returning that attempt's record (its certificate included);
    /// * the same `seal_id` with other aggregates or another attester is a
    ///   [`DedupError::SealConflict`] — an attempt is immutable once proposed;
    /// * a fresh `seal_id` is a new attempt, unless the pool is already `Confirmed` (no attempt is
    ///   proposed after settlement, and only the chosen attempt still replays) or its attester
    ///   is not the one the pool's first proposal bound (the ctx → attester binding of check 1;
    ///   claims carry no attester, so the first proposal makes it). Both are `SealConflict`.
    ///
    /// Conflicts are checked FIRST, so equivocation is never masked as a benign count mismatch.
    /// A new attempt must then pass BOTH bindings against the cursor's single live epoch pool —
    /// the whole pool, so attempt n's set is every earlier attempt's plus what it added: the
    /// [`seal_sum_binding`] (Phase 7 — pool accumulator sound + consistent with the bucket's
    /// indexed claims; runs first so the unsound-recovery refusal is never masked as a zero-pool
    /// count mismatch, while its pool-shape arm rejects with the identical `SealCountMismatch`,
    /// keeping the count binding's observable behavior), the [`seal_count_binding`] (check 3 —
    /// `declared == n_claims(ctx, fs_epoch)`) and the fold binding (check 4).
    ///
    /// A new attempt at a pool whose epoch is past its retention on this block's day is refused
    /// first ([`DedupError::SealEpochExpired`]): the pool is certified under its own epoch's
    /// attestation key, which is erased with the epoch, so a pool the service can no longer claim
    /// into cannot be sealed either.
    ///
    /// The cut record also carries the facts the committee later **signs** into the
    /// attempt's handle besides its count and fold: `fs_epoch`, the pool the seal names and the
    /// sum binding just established the batch against (a cursor is sealed once per pool it
    /// holds, and the pool's epoch key certifies it), and the `attester`/`seal_id` pair the
    /// front door established by verifying the request's enclave signature and finding the
    /// enclave an active deployment of that attester (a request that failed that check never
    /// becomes a command). All three are recorded rather than recomputed at response time, so a
    /// replayed `Seal` returns the committee's ORIGINAL statement — and so the certificate a
    /// later [`Self::apply_certify`] attaches is about exactly those established facts,
    /// whichever node produced it and whichever node serves it afterwards.
    ///
    /// **Two records per attempt's write.** The attempt's own record, keyed by
    /// `(ctx, fs_epoch, seal_id)`, and the pool **head**, keyed by `(ctx, fs_epoch)`: a copy of
    /// the pool's current attempt — the `Confirmed` one once there is one, otherwise the latest
    /// proposal. The head is what the claim freeze, the attester binding and a `GetSealedBatch`
    /// that names no attempt read, so none of them needs to enumerate siblings.
    // The command's six fields plus the apply context; a struct-of-fields would only rename them.
    #[allow(clippy::too_many_arguments)]
    pub async fn apply_seal(
        mut self,
        ctx: LoaderContext,
        fs_epoch: u32,
        count: u64,
        f_fold: [u8; 32],
        attester: [u8; 20],
        seal_id: [u8; 32],
        height: u64,
        current_day: u64,
    ) -> Result<(Self, ApplyResult), ApplyFailure<Self>> {
        let head = try_apply!(self, self.seal_lookup(&ctx, fs_epoch).await);
        let attempt = try_apply!(self, self.attempt_lookup(&ctx, fs_epoch, &seal_id).await);
        // The pool's chosen attempt, once settlement has chosen one.
        let chosen = head
            .as_ref()
            .filter(|(_, h)| h.state.freezes())
            .map(|(_, h)| h.seal_id);
        match attempt {
            // Equivocation detection keys on what the FS ESTABLISHED — the fold, the count, the
            // verified attester address and the attempt id it signed. Every one is a value this
            // node verified rather than relayed, so only the identical tuple is a retry. Once the
            // pool is confirmed, only the chosen attempt still replays: the design deletes its
            // siblings at confirmation.
            Some((_, existing))
                if existing.f_fold == f_fold
                    && existing.count == count
                    && existing.attester == attester
                    && chosen.is_none_or(|id| id == seal_id) =>
            {
                self.advance_height(height);
                return Ok((
                    self,
                    ApplyResult::Sealed(SealHandle {
                        ctx,
                        record: existing,
                    }),
                ));
            }
            Some(_) => {
                return Err(ApplyFailure::Rejected(
                    self,
                    DedupError::SealConflict { ctx },
                ))
            }
            None => {
                if let Some((_, h)) = &head {
                    if h.state.freezes() || h.attester != attester {
                        return Err(ApplyFailure::Rejected(
                            self,
                            DedupError::SealConflict { ctx },
                        ));
                    }
                }
            }
        }
        // A new attempt, at a pool whose key still exists: past retention the pool's
        // attestation key is erased, so no certificate could ever be made for it.
        if is_expired(fs_epoch, current_day) {
            return Err(ApplyFailure::Rejected(
                self,
                DedupError::SealEpochExpired {
                    fs_epoch,
                    current_day,
                },
            ));
        }
        // The two bindings — pure decisions in `super::decision` (see their
        // rustdoc for the fail-closed rationale); this only feeds them the cursor's live
        // per-epoch pools. Not reached by the idempotent-replay arm above, so a re-delivered
        // `Seal` stays a no-op even after its claim buckets evict. Sum binding first: an
        // untrustworthily-recovered bucket must refuse as `SealPoolUnsound`, not be masked by the
        // count binding reading the same unknowable pools as "zero".
        // Both bindings run on the NAMED pool alone: a cursor whose records settled in two
        // epochs holds two pools and is sealed once per pool, so the seal names which one and
        // the other pools are neither summed in nor substituted.
        let sums: Vec<BucketSums> = self
            .bucket_sums_for(&ctx)
            .into_iter()
            .filter(|b| b.fs_epoch == fs_epoch)
            .collect();
        // All three bindings are pre-mutation, so a rejection hands the store back untouched.
        try_reject!(self, seal_sum_binding(ctx, count, sums.iter().copied()));
        let pool_count = self
            .claim_buckets
            .get(&fs_epoch)
            .and_then(|b| b.pools.get(&ctx))
            .map(|p| p.count);
        try_reject!(self, seal_count_binding(ctx, count, pool_count));
        // Check 4. Last of the three: it needs the pool the sum binding established, and that
        // binding has just confirmed the pool's decomposition re-folds to the committed truth —
        // so the value compared here is vouched for rather than merely present.
        let pool_fold = sums
            .iter()
            .find_map(|b| b.pool.map(|(_, fold)| fold))
            .expect("the sum binding returns Ok only with exactly one visible pool");
        try_reject!(self, seal_fold_binding(ctx, f_fold, pool_fold));
        let record = SealRecord {
            f_fold,
            count,
            // The attempt's `h_propose`: its snapshot of the pool is pinned at this height.
            applied_height: height,
            fs_epoch,
            attester,
            seal_id,
            // No certificate yet, and none is possible here: the committee signs a message that
            // binds this very record's count, fold and pool epoch, so the signature can only be
            // gathered after this apply. `Certify` attaches it.
            certificate: None,
            // A request proposes; it does not freeze the pool. Only settlement (`ConfirmSeal`,
            // not wired yet) moves an attempt to `Confirmed`.
            state: SealState::Proposed,
        };
        let seal_epoch = epoch_of_day(current_day);
        try_apply!(self, self.open_seal_bucket(seal_epoch).await);
        let mut this = self
            .put_seal(seal_epoch, attempt_key(&ctx, fs_epoch, &seal_id), record)
            .await?;
        // The head goes into the bucket that HOLDS the previous head: the lookup returns the
        // first bucket with the key, so a copy in a newer bucket would never be read.
        let head_epoch = head.map_or(seal_epoch, |(epoch, _)| epoch);
        this = this
            .put_seal(head_epoch, seal_key(&ctx, fs_epoch), record)
            .await?;
        this.advance_height(height);
        Ok((this, ApplyResult::Sealed(SealHandle { ctx, record })))
    }

    /// Attach a committee `certificate` to the attempt `seal_id` at the cursor's `pool_epoch`
    /// pool — the write half of `FsCommand::Certify`, applied identically on every replica.
    ///
    /// **The certificate is validated by the caller, not here.** `FsState::apply` checks it
    /// against the epoch directory and the record before calling this, because the group key
    /// for an epoch lives in the management half; this method owns only the record I/O and the
    /// two rules that are about the record itself:
    ///
    /// * the attempt must be proposed — [`DedupError::CertifyUnsealed`] otherwise, since there
    ///   is no record to certify and no handle message to have signed;
    /// * **first write wins** — a record already holding a certificate is left exactly as it
    ///   is, and this is an idempotent no-op rather than an error (two nodes may certify the
    ///   same seal concurrently, and a replayed `SealBatch` re-runs certification; neither is
    ///   misbehaviour). An attempt therefore never trades one committee statement for another.
    ///
    /// The pool head is a copy of one attempt; when it is this one, it is certified with it.
    ///
    /// Returns the record as it now stands — the freshly-certified one, or the existing one on
    /// the no-op arm — so a waiting `SealBatch` gets the certificate it will answer with.
    pub async fn apply_certify(
        mut self,
        ctx: LoaderContext,
        pool_epoch: u32,
        seal_id: [u8; 32],
        certificate: SealCertificate,
        height: u64,
    ) -> Result<(Self, ApplyResult), ApplyFailure<Self>> {
        let Some((seal_epoch, record)) =
            try_apply!(self, self.attempt_lookup(&ctx, pool_epoch, &seal_id).await)
        else {
            return Err(ApplyFailure::Rejected(
                self,
                DedupError::CertifyUnsealed { ctx },
            ));
        };
        if record.certificate.is_some() {
            self.advance_height(height);
            return Ok((self, ApplyResult::Sealed(SealHandle { ctx, record })));
        }
        let certified = SealRecord {
            certificate: Some(certificate),
            ..record
        };
        let head = try_apply!(self, self.seal_lookup(&ctx, pool_epoch).await);
        // Into the buckets that HOLD the records — the ones the lookups found them in, not the
        // bucket of the day this block applies on. A certification that crossed a bucket
        // boundary would otherwise write a second copy into a newer bucket and leave the first
        // behind.
        let mut this = self
            .put_seal(
                seal_epoch,
                attempt_key(&ctx, pool_epoch, &seal_id),
                certified,
            )
            .await?;
        if let Some((head_epoch, h)) = head {
            if h.seal_id == seal_id {
                this = this
                    .put_seal(head_epoch, seal_key(&ctx, pool_epoch), certified)
                    .await?;
            }
        }
        this.advance_height(height);
        Ok((
            this,
            ApplyResult::Sealed(SealHandle {
                ctx,
                record: certified,
            }),
        ))
    }

    /// Test stand-in for the not-yet-wired `ConfirmSeal`: move the attempt `seal_id` to
    /// [`SealState::Confirmed`] and make it the pool head, which attaches the `ClaimAfterConfirm`
    /// freeze. Siblings are left in place (deleting them is `ConfirmSeal`'s); the head is what
    /// marks the pool confirmed. Lets the freeze's tests exercise a `Confirmed` record before
    /// anything on a live network can produce one.
    #[cfg(test)]
    pub(crate) async fn confirm_for_test(
        self,
        ctx: LoaderContext,
        fs_epoch: u32,
        seal_id: [u8; 32],
    ) -> Result<(Self, ApplyResult), ApplyFailure<Self>> {
        let (seal_epoch, record) =
            try_apply!(self, self.attempt_lookup(&ctx, fs_epoch, &seal_id).await)
                .expect("only a proposed attempt can be confirmed");
        let (head_epoch, _) = try_apply!(self, self.seal_lookup(&ctx, fs_epoch).await)
            .expect("a proposed attempt has a pool head");
        let sealed = SealRecord {
            state: SealState::Confirmed,
            ..record
        };
        let this = self
            .put_seal(seal_epoch, attempt_key(&ctx, fs_epoch, &seal_id), sealed)
            .await?
            .put_seal(head_epoch, seal_key(&ctx, fs_epoch), sealed)
            .await?;
        Ok((
            this,
            ApplyResult::Sealed(SealHandle {
                ctx,
                record: sealed,
            }),
        ))
    }

    /// Write `record` under `key` into the seal bucket of `seal_epoch`, which must be open.
    async fn put_seal(
        mut self,
        seal_epoch: u32,
        key: FixedBytes<32>,
        record: SealRecord,
    ) -> Result<Self, ApplyFailure<Self>> {
        // `Freezer::put` consumes the freezer, so it is taken out of the map by value and the
        // returned one put back.
        let Some(fz) = self.seal_buckets.remove(&seal_epoch) else {
            return Err(ApplyFailure::Storage(StorageFault::Message(format!(
                "seal: seal bucket {seal_epoch} is not open"
            ))));
        };
        let (fz, _) = fz.put(key, &record).await.map_err(store_fail)?;
        self.seal_buckets.insert(seal_epoch, fz);
        Ok(self)
    }

    /// Apply a consensus-ordered `Evict` (`FsCommand::Evict`) at finalized `height`: drop a
    /// whole fs-epoch bucket past its retention window. Refused ([`DedupError::EvictNotExpired`])
    /// while the bucket is live, so eviction stays height-deterministic (`ST-6`).
    pub async fn apply_evict(
        mut self,
        fs_epoch: u32,
        height: u64,
        current_day: u64,
    ) -> Result<(Self, ApplyResult), ApplyFailure<Self>> {
        if !is_expired(fs_epoch, current_day) {
            return Err(ApplyFailure::Rejected(
                self,
                DedupError::EvictNotExpired { fs_epoch },
            ));
        }
        self = self.drop_claim_bucket(fs_epoch).await?;
        self.advance_height(height);
        Ok((self, ApplyResult::Evicted { fs_epoch }))
    }

    /// Auto-eviction (`ST-6`): drop every live claim/seal bucket past its retention window
    /// on `current_day` (the applying block's consensus day) — same buckets, same block,
    /// every node (`NFR-5`). The day is quorum-verified monotone (the block timestamp), so
    /// a dropped bucket can never re-open. Returns the evicted claim buckets.
    pub async fn evict_expired(
        mut self,
        height: u64,
        current_day: u64,
    ) -> Result<(Self, Vec<u32>), ApplyFailure<Self>> {
        let expired: Vec<u32> = self
            .claim_buckets
            .keys()
            .copied()
            .filter(|e| is_expired(*e, current_day))
            .collect();
        for e in &expired {
            self = self.drop_claim_bucket(*e).await?;
        }
        let expired_seals: Vec<u32> = self
            .seal_epochs
            .iter()
            .copied()
            .filter(|e| is_expired(*e, current_day))
            .collect();
        for e in &expired_seals {
            if let Some(fz) = self.seal_buckets.remove(e) {
                // Retire the key BEFORE the destroy — see `drop_claim_bucket`.
                self.ckpt.remove(&ckpt_key(CKPT_SEAL, *e));
                self.ckpt = self.ckpt.sync().await.map_err(meta_fail)?;
                fz.destroy().await.map_err(store_fail)?;
            }
            self.seal_epochs.remove(e);
        }
        self.advance_height(height);
        Ok((self, expired))
    }

    /// The cursor's live claim buckets as [`seal_sum_binding`] sees them, ascending by
    /// fs-epoch: each bucket's honesty flag, the cursor's pool (if visible), and the
    /// decomposition facts (`⊕ pool sums` re-folded via [`SumAccumulator::merge`], against the
    /// bucket accumulator's root). O(total live pools) — off the claim hot path (seals only).
    fn bucket_sums_for(&self, ctx: &LoaderContext) -> Vec<BucketSums> {
        self.claim_buckets
            .iter()
            .map(|(fs_epoch, b)| {
                let mut fold = SumAccumulator::<S>::empty();
                for pool in b.pools.values() {
                    fold.merge(&pool.acc);
                }
                BucketSums {
                    fs_epoch: *fs_epoch,
                    pools_sound: b.pools_sound,
                    pool: b.pools.get(ctx).map(|p| (p.count, p.acc.root_bytes())),
                    pools_root: fold.root_bytes(),
                    bucket_root: b.acc.root_bytes(),
                }
            })
            .collect()
    }

    /// The `fs_epoch` pool's head (its current attempt), and the fs-epoch of the seal bucket
    /// holding it.
    async fn seal_lookup(
        &self,
        ctx: &LoaderContext,
        fs_epoch: u32,
    ) -> Result<Option<(u32, SealRecord)>, ApplyError> {
        self.seal_record_lookup(&seal_key(ctx, fs_epoch)).await
    }

    /// The attempt `seal_id`'s record at the `fs_epoch` pool, and the fs-epoch of the seal
    /// bucket holding it.
    async fn attempt_lookup(
        &self,
        ctx: &LoaderContext,
        fs_epoch: u32,
        seal_id: &[u8; 32],
    ) -> Result<Option<(u32, SealRecord)>, ApplyError> {
        self.seal_record_lookup(&attempt_key(ctx, fs_epoch, seal_id))
            .await
    }

    async fn seal_record_lookup(
        &self,
        key: &FixedBytes<32>,
    ) -> Result<Option<(u32, SealRecord)>, ApplyError> {
        for (epoch, fz) in &self.seal_buckets {
            if let Some(r) = fz.get(Identifier::Key(key)).await.map_err(store_err)? {
                return Ok(Some((*epoch, r)));
            }
        }
        Ok(None)
    }

    async fn drop_claim_bucket(mut self, fs_epoch: u32) -> Result<Self, ApplyFailure<Self>> {
        if let Some(bucket) = self.claim_buckets.remove(&fs_epoch) {
            self.live_entries = self.live_entries.saturating_sub(bucket.count);
            // Retire the checkpoint key and COMMIT it before destroying the partitions —
            // not merely as part of the trailing commit in `sync`. A key that outlives its
            // partitions is unrecoverable: on 2026.5 the `(table_len = 0, Some(checkpoint))`
            // arm of `Freezer::init_with_checkpoint` runs `assert_eq!(checkpoint.epoch, 0)`
            // and PANICS the node — there is no `CheckpointMismatch` error to catch, and the
            // replayed `Evict` cannot self-heal (`drop_claim_bucket` no-ops on an absent
            // bucket). This ordering makes that state unreachable; the reverse residual —
            // key gone, partitions orphaned — is a bounded disk leak on an already-expired
            // epoch, and only a leak: every drop path (`Evict`, `evict_expired`) requires the
            // epoch to be EXPIRED, and the claim path rejects an expired epoch before it opens
            // a bucket, so those partitions are never looked at again (in particular they never
            // reach `reset_bucket_partitions`, whose halt is therefore not reachable from here).
            self.ckpt.remove(&ckpt_key(CKPT_CLAIM, fs_epoch));
            // The pool table lives and dies with its bucket (same commit both ways).
            self.ckpt.remove(&ckpt_key(CKPT_POOLS, fs_epoch));
            // `Metadata::sync` consumes the store and returns it (commonware 2026.9), so it
            // is moved out of the owned `self` and the returned one put back.
            self.ckpt = self.ckpt.sync().await.map_err(meta_fail)?;
            bucket.freezer.destroy().await.map_err(store_fail)?;
        }
        Ok(self)
    }

    fn advance_height(&mut self, height: u64) {
        if height > self.applied_height {
            self.applied_height = height;
        }
    }

    /// The committed state root (`FR-12`/`FR-14`): a deterministic Poseidon2 fold
    /// over the live claim buckets' roots in fs-epoch order. A pure function of the
    /// logical dedup set (`NFR-4`), recomputable from the set alone (`FR-13`).
    pub fn committed_root(&self) -> [u8; 32] {
        fold_bucket_roots::<S>(self.claim_buckets.iter().map(|(e, b)| (*e, b.acc.root())))
    }

    /// The per-bucket root — a test guard on bucket recovery/eviction. The public read is
    /// [`Self::committed_root`] (the fold over these); a per-bucket Outbe read surface will be
    /// designed with the Phase 7 `PoolSum` work, not exposed speculatively.
    #[cfg(test)]
    pub(crate) fn bucket_root(&self, fs_epoch: u32) -> Option<[u8; 32]> {
        self.claim_buckets
            .get(&fs_epoch)
            .map(|b| b.acc.root_bytes())
    }

    /// Whether `(fs_epoch, F)` is claimed, and under which cursor (`FR-16` read).
    pub async fn is_claimed(
        &self,
        fs_epoch: u32,
        f: &[u8; 32],
    ) -> Result<Option<DedupValue>, ApplyError> {
        match self.claim_buckets.get(&fs_epoch) {
            None => Ok(None),
            Some(bucket) => {
                let key = FixedBytes::new(*f);
                bucket
                    .freezer
                    .get(Identifier::Key(&key))
                    .await
                    .map_err(store_err)
            }
        }
    }

    /// The attempt `seal_id`'s record at the `(ctx, fs_epoch)` pool, if it was proposed.
    pub async fn attempt_of(
        &self,
        ctx: &LoaderContext,
        fs_epoch: u32,
        seal_id: &[u8; 32],
    ) -> Result<Option<SealRecord>, ApplyError> {
        Ok(self
            .attempt_lookup(ctx, fs_epoch, seal_id)
            .await?
            .map(|(_, record)| record))
    }

    /// The `(ctx, fs_epoch)` pool's current attempt, if any was proposed (`FR-16` read): the
    /// `Confirmed` one once settlement has chosen it, otherwise the latest proposal.
    pub async fn seal_of(
        &self,
        ctx: &LoaderContext,
        fs_epoch: u32,
    ) -> Result<Option<SealRecord>, ApplyError> {
        Ok(self
            .seal_lookup(ctx, fs_epoch)
            .await?
            .map(|(_, record)| record))
    }

    /// The `(ctx, fs_epoch)` pool's accumulator digest, first-claim count and honesty flag
    /// (Phase 7's per-pool read model — what the applier's `PoolSum` ingress read serves), or
    /// `None` when the bucket is not live or holds no **visible** pool for the cursor.
    ///
    /// Honesty caveat, on purpose: in a bucket whose pools were not recovered trustworthily
    /// (`pools_sound == false`, pre-Phase-7 durable state) a pre-restart cursor's pool is
    /// invisible, so this read answers `None` even though claims may exist — exactly the
    /// ambiguity that makes the seal path refuse (`SealPoolUnsound`) instead of consulting
    /// this read. Pools that ARE visible in such a bucket (post-restart claims) carry
    /// `sound == false` so a caller can never mistake a partial pool for the whole one.
    pub fn pool_sum(&self, ctx: &LoaderContext, fs_epoch: u32) -> Option<PoolSum> {
        let bucket = self.claim_buckets.get(&fs_epoch)?;
        let pool = bucket.pools.get(ctx)?;
        Some(PoolSum {
            fs_epoch,
            count: pool.count,
            sum: pool.acc.root_bytes(),
            sound: bucket.pools_sound,
        })
    }

    /// The partition-name prefix every partition of this store shares — what an operator message
    /// must name so the instruction ("restore `{base}_ckpt`", "wipe `{base}_*`") is actionable.
    pub fn base_partition(&self) -> &str {
        &self.cfg.base_partition
    }

    /// The highest finalized height applied so far.
    pub fn applied_height(&self) -> u64 {
        self.applied_height
    }

    /// Total live claimed entries across buckets (backpressure accounting, `NFR-6`).
    #[cfg(test)]
    pub(crate) fn live_entries(&self) -> u64 {
        self.live_entries
    }

    /// Whether a live claim bucket's bloom covers its whole freezer (test guard: a
    /// RECOVERED bucket must be unsound, or the fast path can mis-serve a pre-restart `F`).
    #[cfg(test)]
    pub(crate) fn bloom_sound(&self, fs_epoch: u32) -> Option<bool> {
        self.claim_buckets.get(&fs_epoch).map(|b| b.bloom_sound)
    }

    /// Whether a live claim bucket's per-ctx pool table is trustworthy (test guard: a bucket
    /// recovered without a verifiable [`PoolTable`] must be unsound, or the seal bindings
    /// validate garbage).
    #[cfg(test)]
    pub(crate) fn pools_sound(&self, fs_epoch: u32) -> Option<bool> {
        self.claim_buckets.get(&fs_epoch).map(|b| b.pools_sound)
    }

    /// Whether a durable checkpoint key exists for a bucket (test guard on the
    /// remove-before-destroy eviction ordering).
    #[cfg(test)]
    pub(crate) fn has_checkpoint(&self, kind: u8, epoch: u32) -> bool {
        self.ckpt.get(&ckpt_key(kind, epoch)).is_some()
    }

    /// Sync the freezers WITHOUT committing the checkpoint set — the crash window between
    /// the freezer fsyncs and the metadata commit inside [`Self::sync`].
    #[cfg(test)]
    pub(crate) async fn sync_freezers_only(mut self) -> Result<Self, ApplyFailure<Self>> {
        let claims = std::mem::take(&mut self.claim_buckets);
        let mut synced = BTreeMap::new();
        for (epoch, mut bucket) in claims {
            let (freezer, _) = bucket.freezer.sync().await.map_err(store_fail)?;
            bucket.freezer = freezer;
            synced.insert(epoch, bucket);
        }
        self.claim_buckets = synced;
        let seals = std::mem::take(&mut self.seal_buckets);
        let mut synced_seals = BTreeMap::new();
        for (epoch, fz) in seals {
            let (fz, _) = fz.sync().await.map_err(store_fail)?;
            synced_seals.insert(epoch, fz);
        }
        self.seal_buckets = synced_seals;
        Ok(self)
    }

    /// Flush every live bucket durably (fsync) and commit the checkpoint set — the
    /// applier calls this on the finalization commit path (`WAL-3`), strictly before
    /// marshal acks the block.
    ///
    /// The trailing `ckpt.sync()` MUST stay here, on the per-block critical path. It is
    /// what makes the durable checkpoint set describe a freezer state at or AHEAD of
    /// marshal's durable ack cursor, never behind. Deferring it (a timer, an every-N-blocks
    /// batch, a `close()` handler) would let a crash leave the cursor past a block whose
    /// checkpoint is stale: marshal resumes at cursor+1 and NEVER re-delivers that block,
    /// the next open truncates its writes away while returning `Ok`, and every claim in it
    /// is silently and permanently lost. No test of behaviour would notice.
    ///
    /// Any [`SidecarRecord`] staged since the last call ([`Self::stage_sidecar`]) is committed by
    /// the SAME `ckpt.sync()`, so an application half that rides along is durable at exactly the
    /// height this half is.
    pub async fn sync(mut self) -> Result<Self, ApplyFailure<Self>> {
        // commonware 2026.9's `Freezer::sync` and `Metadata::sync` CONSUME the store and
        // hand it back, so neither can be reached through a `&mut` to a map entry or a
        // field. The buckets are taken out by value, rebuilt, and put back; `ckpt` is moved
        // out of the owned `self` and restored before returning. An error therefore drops
        // the whole store rather than leaving a bucket missing from the map — which is the
        // point of consuming `self`: a caller cannot keep using a half-synced store.
        let claim_buckets = std::mem::take(&mut self.claim_buckets);
        let seal_buckets = std::mem::take(&mut self.seal_buckets);
        let mut ckpt = self.ckpt;
        let mut synced_claims = BTreeMap::new();
        for (epoch, mut bucket) in claim_buckets {
            let (freezer, checkpoint) = bucket.freezer.sync().await.map_err(store_fail)?;
            bucket.freezer = freezer;
            // The checkpoint and the sidecars it implies go into ONE atomic commit — see
            // `BucketMeta`.
            ckpt.put(
                ckpt_key(CKPT_CLAIM, epoch),
                CkptValue::Bucket(BucketMeta {
                    checkpoint,
                    acc_root: bucket.acc.root_bytes(),
                    count: bucket.count,
                }),
            );
            // The pool decomposition rides the SAME commit as the `BucketMeta` and the claims
            // it folds — never ahead (a crash would replay claims into pools that already
            // count them) nor behind (acked claims would be missing from their pools forever).
            // An UNSOUND bucket does not commit its partial map: the durable absence is what
            // keeps the recovery cross-check refusing it on every later restart too.
            if bucket.pools_sound {
                ckpt.put(
                    ckpt_key(CKPT_POOLS, epoch),
                    CkptValue::Pools(PoolTable {
                        entries: bucket
                            .pools
                            .iter()
                            .map(|(ctx, p)| PoolEntry {
                                ctx: *ctx,
                                count: p.count,
                                sum: p.acc.root_bytes(),
                            })
                            .collect(),
                    }),
                );
            }
            synced_claims.insert(epoch, bucket);
        }
        let mut synced_seals = BTreeMap::new();
        for (epoch, fz) in seal_buckets {
            let (fz, checkpoint) = fz.sync().await.map_err(store_fail)?;
            ckpt.put(
                ckpt_key(CKPT_SEAL, epoch),
                CkptValue::Bucket(BucketMeta {
                    checkpoint,
                    acc_root: [0u8; 32],
                    count: 0,
                }),
            );
            synced_seals.insert(epoch, fz);
        }
        self.ckpt = ckpt.sync().await.map_err(meta_fail)?;
        self.claim_buckets = synced_claims;
        self.seal_buckets = synced_seals;
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::command::ClaimEntry;
    use commonware_runtime::{deterministic, Runner, Supervisor};
    use fp_canonical::SECS_PER_DAY;

    type Store = DedupState<fp_core::PsoFpV1, deterministic::Context>;

    /// Test handle that owns the store across the consuming API.
    ///
    /// Every mutating method on `DedupState` takes `self` and returns it now, so that a
    /// storage fault destroys the store instead of leaving a half-applied one reachable.
    /// That is right for the node and wrong for these tests, which would otherwise rebind at
    /// ~200 call sites. This holds the store and does the rebind, reproducing the
    /// `&mut self -> Result<_, ApplyError>` signatures the tests were written against — so a
    /// rejection leaves the handle usable and only a storage fault empties it.
    ///
    /// Reads reach the store through `Deref`, so every non-mutating method is untouched.
    struct St(Option<Store>);

    impl core::ops::Deref for St {
        type Target = Store;
        fn deref(&self) -> &Store {
            self.0
                .as_ref()
                .expect("the store is only absent after a storage fault")
        }
    }

    impl core::ops::DerefMut for St {
        fn deref_mut(&mut self) -> &mut Store {
            self.0
                .as_mut()
                .expect("the store is only absent after a storage fault")
        }
    }

    /// Turn a consuming call's outcome back into the old shape: put the store back on
    /// success or on a rejection, keep it out on a storage fault.
    macro_rules! rebind {
        ($self:expr, $call:expr) => {
            match $call {
                Ok((store, out)) => {
                    $self.0 = Some(store);
                    Ok(out)
                }
                Err(ApplyFailure::Rejected(store, e)) => {
                    $self.0 = Some(store);
                    Err(ApplyError::Rejected(e))
                }
                Err(ApplyFailure::Storage(e)) => Err(ApplyError::Storage(e)),
            }
        };
    }

    impl St {
        fn take(&mut self) -> Store {
            self.0
                .take()
                .expect("the store is only absent after a storage fault")
        }

        async fn apply_claim_batch(
            &mut self,
            fs_epoch: u32,
            claims: Vec<ClaimEntry>,
            height: u64,
            current_day: u64,
        ) -> Result<ApplyResult, ApplyError> {
            let store = self.take();
            rebind!(
                self,
                store
                    .apply_claim_batch(fs_epoch, claims, height, current_day)
                    .await
            )
        }

        #[allow(clippy::too_many_arguments)]
        async fn apply_seal(
            &mut self,
            ctx: LoaderContext,
            fs_epoch: u32,
            count: u64,
            f_fold: [u8; 32],
            attester: [u8; 20],
            seal_id: [u8; 32],
            height: u64,
            current_day: u64,
        ) -> Result<ApplyResult, ApplyError> {
            let store = self.take();
            rebind!(
                self,
                store
                    .apply_seal(
                        ctx,
                        fs_epoch,
                        count,
                        f_fold,
                        attester,
                        seal_id,
                        height,
                        current_day
                    )
                    .await
            )
        }

        /// Confirm the fixtures' attempt (`SEAL_ID`) at the `(ctx, fs_epoch)` pool.
        async fn confirm(&mut self, ctx: LoaderContext, fs_epoch: u32) -> ApplyResult {
            self.confirm_attempt(ctx, fs_epoch, SEAL_ID).await
        }

        async fn confirm_attempt(
            &mut self,
            ctx: LoaderContext,
            fs_epoch: u32,
            seal_id: [u8; 32],
        ) -> ApplyResult {
            let store = self.take();
            rebind!(self, store.confirm_for_test(ctx, fs_epoch, seal_id).await).unwrap()
        }

        async fn apply_evict(
            &mut self,
            fs_epoch: u32,
            height: u64,
            current_day: u64,
        ) -> Result<ApplyResult, ApplyError> {
            let store = self.take();
            rebind!(self, store.apply_evict(fs_epoch, height, current_day).await)
        }

        async fn evict_expired(
            &mut self,
            height: u64,
            current_day: u64,
        ) -> Result<Vec<u32>, ApplyError> {
            let store = self.take();
            rebind!(self, store.evict_expired(height, current_day).await)
        }

        async fn sync(&mut self) -> Result<(), ApplyError> {
            let store = self.take();
            match store.sync().await {
                Ok(store) => {
                    self.0 = Some(store);
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }

        async fn sync_freezers_only(&mut self) -> Result<(), ApplyError> {
            let store = self.take();
            match store.sync_freezers_only().await {
                Ok(store) => {
                    self.0 = Some(store);
                    Ok(())
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    /// The consensus day of a test timestamp — these fixtures keep the legacy 1 s/height
    /// convention, so heights double as seconds-since-genesis under the production calendar.
    const fn day_at(now_secs: u64) -> u64 {
        now_secs / SECS_PER_DAY
    }

    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }

    /// The attester address and attempt id every `Seal` in these fixtures carries. The state
    /// machine records them and compares them on a re-seal; it never verifies them (the front
    /// door does, before submitting), so one fixed pair serves every test but the equivocation
    /// ones, which vary them deliberately.
    const ATTESTER: [u8; 20] = [0xA7; 20];
    const SEAL_ID: [u8; 32] = [0x5D; 32];

    fn entries(list: &[(u8, u8)]) -> Vec<ClaimEntry> {
        list.iter()
            .map(|(f, c)| ClaimEntry::new([*f; 32], ctx(*c)))
            .collect()
    }

    async fn fresh(context: deterministic::Context, tag: &'static str) -> St {
        St(Some(
            DedupState::init(context, DedupConfig::new(tag))
                .await
                .unwrap(),
        ))
    }

    /// Seal `ctx` declaring the fold the FS itself holds for that cursor's pool.
    ///
    /// For the many tests whose subject is something else — the count binding, eviction, the
    /// post-seal freeze, restart, replay — the fold is a precondition, not the assertion, and
    /// restating it by hand in each would be noise that drifts. The fold binding's own tests use
    /// [`fold_of`] instead, deriving the value independently of server state, which is the whole
    /// point of the check. A cursor with no live pool declares zeros — which is what a
    /// count-binding rejection test wants anyway, since that binding runs first.
    async fn seal_own_fold(
        s: &mut St,
        ctx: LoaderContext,
        count: u64,
        height: u64,
    ) -> Result<ApplyResult, ApplyError> {
        // Scans the epochs the fixtures use rather than naming one: some cursors live in epoch 1.
        let (fs_epoch, f_fold) = (0..4)
            .find_map(|e| s.pool_sum(&ctx, e).map(|p| (e, p.sum)))
            .unwrap_or((0, [0; 32]));
        s.apply_seal(
            ctx,
            fs_epoch,
            count,
            f_fold,
            ATTESTER,
            SEAL_ID,
            height,
            day_at(height),
        )
        .await
    }

    /// The fold an honest proposer declares for a batch that won exactly `won` — computed the way
    /// a caller would, from its own records, with no reference to server state.
    fn fold_of(won: &[(u8, u8)]) -> [u8; 32] {
        let mut acc = SumAccumulator::<fp_core::PsoFpV1>::empty();
        for (f, c) in won {
            acc.add(&[*f; 32], &ctx(*c));
        }
        acc.root_bytes()
    }

    /// Re-open a store over the SAME partitions and recover it — a process restart of a node
    /// whose block source has never acked a block (resume height 0).
    async fn reopen(context: deterministic::Context, tag: &'static str) -> St {
        reopen_at(context, tag, 0).await
    }

    /// [`reopen`] for a node whose block source resumes at `resume_height` — the restart of a
    /// node that HAS acked blocks, which will therefore never see them again.
    async fn reopen_at(
        context: deterministic::Context,
        tag: &'static str,
        resume_height: u64,
    ) -> St {
        let mut s = fresh(context, tag).await;
        s.recover(resume_height).await.unwrap();
        s
    }

    /// A varied (non-degenerate) 32-byte fingerprint for `i`, spread across all bytes so the
    /// bloom's 4-byte lanes differ (the `[n; 32]` fixtures collapse to a single lane value).
    fn fbytes(i: u32) -> [u8; 32] {
        let mut f = [0u8; 32];
        for (j, b) in f.iter_mut().enumerate() {
            *b = i.wrapping_mul(2_654_435_761).wrapping_add(j as u32) as u8;
        }
        f
    }

    // A claim survives a process restart: reopening the SAME store must serve a
    // pre-restart `F` as a DUPLICATE, not re-`Claimed`. The bytes surviving is not
    // enough — the decision path has to consult them.
    #[test]
    fn restart_preserves_claims_and_dedup() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("r1"), "rst").await;
                let r = s
                    .apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                    .await
                    .unwrap();
                assert_eq!(
                    r,
                    ApplyResult::Claims(vec![ClaimOutcome {
                        f: [1; 32],
                        status: ClaimStatus::Claimed
                    }])
                );
                s.sync().await.unwrap();
            } // drop: the "crash"

            let mut s = fresh(context.child("r2"), "rst").await;
            s.open_claim_bucket(0).await.unwrap();
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_some(),
                "the pre-restart claim must still be readable"
            );
            let r = s
                .apply_claim_batch(0, entries(&[(1, 20)]), 2, day_at(2))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Duplicate {
                        winning_ctx: ctx(10)
                    },
                }]),
                "a pre-restart F must lose to its original cursor, never be re-claimed"
            );
            assert_eq!(
                s.bloom_sound(0),
                Some(false),
                "a recovered bucket's empty bloom does not cover its freezer — every lookup \
                 must fall through to the authoritative store"
            );
            assert_eq!(
                s.live_entries(),
                1,
                "the recovered count is restored, not reset"
            );
        });
    }

    // **The acceptance test check 4 owes.** An honest declaration binds; a fold that omits or
    // adds a record is refused. The folds agree iff the record sets do, which is what stops a
    // seal from misstating its own deduplicated contents.
    #[test]
    fn a_seal_binds_only_on_the_exact_fold() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("fb"), "fb").await;
            s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                .await
                .unwrap();

            for (declared, why) in [
                (fold_of(&[(1, 7)]), "a fold missing one won record"),
                (
                    fold_of(&[(1, 7), (2, 7), (3, 7)]),
                    "a fold with a record never claimed",
                ),
                ([0u8; 32], "an undeclared fold, once the binding is active"),
            ] {
                assert!(
                    matches!(
                        s.apply_seal(ctx(7), 0, 2, declared, ATTESTER, SEAL_ID, 2, day_at(2))
                            .await,
                        Err(ApplyError::Rejected(DedupError::SealFoldMismatch { .. }))
                    ),
                    "{why} must be refused"
                );
            }

            assert!(
                matches!(
                    s.apply_seal(
                        ctx(7),
                        0,
                        2,
                        fold_of(&[(1, 7), (2, 7)]),
                        ATTESTER,
                        SEAL_ID,
                        2,
                        day_at(2)
                    )
                    .await,
                    Ok(ApplyResult::Sealed(_))
                ),
                "the exact fold over the cursor's finalized first-claims binds"
            );
        });
    }

    // Winner-set semantics — the part most likely to be got wrong. Only FIRST claims enter the
    // fold: a `Duplicate` loser must not, and an `Idempotent` re-claim must not double-count.
    // Either would make an honest proposer, folding over the records it actually won, unable to
    // seal.
    #[test]
    fn only_first_claims_enter_the_fold() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("wf"), "wf").await;

            // ctx 8 takes F=2 first, so ctx 7's later claim of it loses.
            s.apply_claim_batch(0, entries(&[(2, 8)]), 1, day_at(1))
                .await
                .unwrap();
            // ctx 7: F=1 wins; F=2 is a Duplicate loser; F=1 again is Idempotent.
            let out = s
                .apply_claim_batch(0, entries(&[(1, 7), (2, 7), (1, 7)]), 2, day_at(2))
                .await
                .unwrap();
            let ApplyResult::Claims(out) = out else {
                panic!("claims")
            };
            assert_eq!(out[0].status, ClaimStatus::Claimed);
            assert!(matches!(out[1].status, ClaimStatus::Duplicate { .. }));
            assert_eq!(out[2].status, ClaimStatus::Idempotent);

            // So ctx 7's fold is over F=1 alone — not the loser, and not F=1 twice.
            assert!(
                matches!(
                    s.apply_seal(
                        ctx(7),
                        0,
                        1,
                        fold_of(&[(1, 7)]),
                        ATTESTER,
                        SEAL_ID,
                        3,
                        day_at(3)
                    )
                    .await,
                    Ok(ApplyResult::Sealed(_))
                ),
                "the fold over the won record alone binds"
            );
        });
    }

    // The cursor is bound into every leaf, so the same fingerprint won under a DIFFERENT cursor
    // folds to a different value. That is what makes the fold identify this batch's claims rather
    // than merely a set of fingerprints — and it is the part of the cross-repo contract a
    // producer folding "F alone" would get wrong.
    #[test]
    fn the_fold_binds_the_cursor_not_just_the_fingerprints() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("fc"), "fc").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            assert_ne!(
                fold_of(&[(1, 7)]),
                fold_of(&[(1, 8)]),
                "same F, different cursor ⇒ different fold"
            );
            assert!(
                matches!(
                    s.apply_seal(
                        ctx(7),
                        0,
                        1,
                        fold_of(&[(1, 8)]),
                        ATTESTER,
                        SEAL_ID,
                        2,
                        day_at(2)
                    )
                    .await,
                    Err(ApplyError::Rejected(DedupError::SealFoldMismatch { .. }))
                ),
                "a fold computed under the wrong cursor must be refused"
            );
        });
    }

    // `BucketMeta` is FIXED width — what keeps the per-block metadata commit on its cheap
    // in-place-overwrite branch. A variable-length field here would silently turn every
    // finalized block into a full-blob rewrite. The `CkptValue::Bucket` wrapper must preserve
    // that: constant width for every bucket value, whatever else shares the store.
    #[test]
    fn bucket_meta_is_fixed_size_and_round_trips() {
        use commonware_codec::{DecodeExt, Encode, EncodeSize};
        deterministic::Runner::default().start(|context| async move {
            assert_eq!(BucketMeta::SIZE, 28 + 32 + 8);
            let mut s = fresh(context.child("bm"), "bm").await;
            s.apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                .await
                .unwrap();
            s.sync().await.unwrap();
            let live = s
                .ckpt
                .get(&ckpt_key(CKPT_CLAIM, 0))
                .and_then(CkptValue::bucket)
                .expect("committed");
            for m in [
                live,
                BucketMeta {
                    checkpoint: live.checkpoint,
                    acc_root: [0; 32],
                    count: 0,
                },
            ] {
                assert_eq!(
                    m.encode_size(),
                    BucketMeta::SIZE,
                    "encoded width must not vary"
                );
                assert_eq!(BucketMeta::decode(m.encode()).unwrap(), m);
                let wrapped = CkptValue::Bucket(m);
                assert_eq!(
                    wrapped.encode_size(),
                    1 + BucketMeta::SIZE,
                    "a tagged bucket value must stay constant width"
                );
                assert_eq!(CkptValue::decode(wrapped.encode()).unwrap(), wrapped);
            }
        });
    }

    // A sidecar shares the checkpoint store so an application half commits ATOMICALLY with the
    // bucket checkpoints, and its record decodes for ANY version byte. The latter is not
    // cosmetic: `Metadata::load` `expect`s the value codec, so a version-rejecting codec would
    // panic inside `Metadata::init` — before the owner could name the version in a message.
    #[test]
    fn a_sidecar_rides_the_checkpoint_commit_and_decodes_at_any_version() {
        use commonware_codec::{DecodeExt, Encode};
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("sc1"), "sc").await;
                s.apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.stage_sidecar(
                    7,
                    SidecarRecord {
                        version: 1,
                        body: bytes::Bytes::from_static(b"hello"),
                    },
                );
                s.sync().await.unwrap();
            }
            let s = fresh(context.child("sc2"), "sc").await;
            let record = s.sidecar(7).expect("the sidecar survived the restart");
            assert_eq!(record.version, 1);
            assert_eq!(record.body.as_ref(), b"hello");
            assert!(
                s.sidecar(8).is_none(),
                "an unwritten sidecar id is absent, not defaulted"
            );
            // A bucket key and a sidecar key cannot alias, and neither is served as the other.
            assert!(s.ckpt.get(&ckpt_key(CKPT_CLAIM, 7)).is_none());
            assert!(s.sidecar(0).is_none());

            // Any version byte decodes structurally (the owner judges the version, not the codec).
            let future = CkptValue::Sidecar(SidecarRecord {
                version: 0xFF,
                body: bytes::Bytes::from_static(b"from a newer build"),
            });
            assert_eq!(CkptValue::decode(future.encode()).unwrap(), future);
        });
    }

    // The checkpoint is durable when `sync()` RETURNS — i.e. before the applier acks the
    // block. Asserted directly against an independently-opened metadata store, because
    // every behavioural test would still pass if the commit were deferred to a timer or a
    // `close()` handler, and that deferral is precisely how claims get silently lost.
    #[test]
    fn sync_commits_the_checkpoint_set_before_it_returns() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("ck"), "ck").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            s.apply_claim_batch(1, entries(&[(2, 8)]), 2, day_at(2))
                .await
                .unwrap();
            seal_own_fold(&mut s, ctx(7), 1, 3).await.unwrap();
            s.sync().await.unwrap();
            // A blob has one live handle: release the store's before reading its partition back.
            drop(s);

            let side: Metadata<_, CkptKey, CkptValue> = Metadata::init(
                context.child("side"),
                MetadataConfig {
                    partition: "ck_ckpt".into(),
                    codec_config: (),
                },
            )
            .await
            .unwrap();
            assert!(
                side.get(&ckpt_key(CKPT_CLAIM, 0)).is_some(),
                "claim epoch 0 committed"
            );
            assert!(
                side.get(&ckpt_key(CKPT_CLAIM, 1)).is_some(),
                "claim epoch 1 committed"
            );
            assert!(
                side.get(&ckpt_key(CKPT_SEAL, 0)).is_some(),
                "seal epoch 0 committed"
            );
        });
    }

    // Crash window: the freezers fsynced but the metadata commit did not land. The bucket
    // must come back at the PREVIOUS checkpoint (the un-committed block's claims absent),
    // and re-applying that block — which consensus does, since it was never acked — must
    // reproduce the identical root and outcomes as the uncrashed path.
    #[test]
    fn crash_between_freezer_sync_and_checkpoint_commit_replays_cleanly() {
        deterministic::Runner::default().start(|context| async move {
            // Uncrashed reference run.
            let mut a = fresh(context.child("w2a"), "w2a").await;
            a.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            a.sync().await.unwrap();
            a.apply_claim_batch(0, entries(&[(2, 8)]), 2, day_at(2))
                .await
                .unwrap();
            a.sync().await.unwrap();
            let reference_root = a.committed_root();

            // Crashed run: block 2's freezer writes are fsynced, its checkpoint is not.
            {
                let mut b = fresh(context.child("w2b"), "w2b").await;
                b.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                b.sync().await.unwrap();
                b.apply_claim_batch(0, entries(&[(2, 8)]), 2, day_at(2))
                    .await
                    .unwrap();
                b.sync_freezers_only().await.unwrap();
            }

            let mut b = reopen(context.child("w2c"), "w2b").await;
            assert!(
                b.is_claimed(0, &[2; 32]).await.unwrap().is_none(),
                "an un-committed block's claims must be rewound, not half-kept"
            );
            // The pool table rewound WITH the claims it folds — never ahead of the freezer.
            // A pool that already counted block 2's claim would double-count it on replay.
            assert!(
                b.pool_sum(&ctx(8), 0).is_none(),
                "the un-committed block's pool must be rewound with its claims"
            );
            assert_eq!(
                b.pool_sum(&ctx(7), 0).map(|p| p.count),
                Some(1),
                "the committed pool survives"
            );
            // Consensus never acked block 2, so it is re-delivered.
            let r = b
                .apply_claim_batch(0, entries(&[(2, 8)]), 2, day_at(2))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [2; 32],
                    status: ClaimStatus::Claimed
                }])
            );
            b.sync().await.unwrap();
            assert_eq!(
                b.committed_root(),
                reference_root,
                "replay must reproduce the exact root"
            );
            assert_eq!(b.live_entries(), 2);
            assert_eq!(
                (b.pool_sum(&ctx(7), 0), b.pool_sum(&ctx(8), 0)),
                (a.pool_sum(&ctx(7), 0), a.pool_sum(&ctx(8), 0)),
                "replay must reproduce the uncrashed node's exact pool sums"
            );
        });
    }

    // Crash window: the checkpoint is durable at height H but marshal's ack cursor is still
    // H-1, so consensus replays H over a freezer that already holds it. Every claim must
    // take the (mutation-free) Idempotent arm and NOTHING may move — which only holds
    // because `acc`/`count` were restored from the SAME atomic commit as the checkpoint.
    #[test]
    fn replay_after_checkpoint_commit_is_a_pure_no_op() {
        deterministic::Runner::default().start(|context| async move {
            let (root_before, entries_before, pools_before) = {
                let mut s = fresh(context.child("w1a"), "w1").await;
                s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.apply_claim_batch(0, entries(&[(3, 8)]), 2, day_at(2))
                    .await
                    .unwrap();
                s.sync().await.unwrap();
                (
                    s.committed_root(),
                    s.live_entries(),
                    (s.pool_sum(&ctx(7), 0), s.pool_sum(&ctx(8), 0)),
                )
            };

            let mut s = reopen(context.child("w1b"), "w1").await;
            assert_eq!(
                s.committed_root(),
                root_before,
                "the restored root matches the checkpoint"
            );
            assert_eq!(s.live_entries(), entries_before);

            let ApplyResult::Claims(o) = s
                .apply_claim_batch(0, entries(&[(3, 8)]), 2, day_at(2))
                .await
                .unwrap()
            else {
                panic!("claims")
            };
            assert!(
                o.iter().all(|o| o.status == ClaimStatus::Idempotent),
                "replay is idempotent"
            );
            assert_eq!(
                s.committed_root(),
                root_before,
                "a replayed block must not move the root"
            );
            assert_eq!(s.live_entries(), entries_before);
            assert_eq!(
                (s.pool_sum(&ctx(7), 0), s.pool_sum(&ctx(8), 0)),
                pools_before,
                "a replayed block must not move the pool sums either — the Idempotent arm is \
                 mutation-free only because the pools were restored from the SAME commit"
            );
        });
    }

    // Root stability across a restart: the same ordered log yields a byte-identical
    // committed root whether or not the store was dropped and reopened mid-log. The
    // strongest single signal that the freezer and its restored sidecars agree.
    #[test]
    fn committed_root_is_stable_across_a_restart() {
        deterministic::Runner::default().start(|context| async move {
            let mut a = fresh(context.child("rsa"), "rsa").await;
            a.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                .await
                .unwrap();
            a.apply_claim_batch(1, entries(&[(3, 8)]), 2, day_at(2))
                .await
                .unwrap();
            a.apply_claim_batch(0, entries(&[(4, 9)]), 3, day_at(3))
                .await
                .unwrap();
            a.sync().await.unwrap();

            {
                let mut b = fresh(context.child("rsb"), "rsb").await;
                b.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                b.apply_claim_batch(1, entries(&[(3, 8)]), 2, day_at(2))
                    .await
                    .unwrap();
                b.sync().await.unwrap();
            }
            let mut b = reopen(context.child("rsc"), "rsb").await;
            b.apply_claim_batch(0, entries(&[(4, 9)]), 3, day_at(3))
                .await
                .unwrap();
            b.sync().await.unwrap();

            assert_eq!(a.committed_root(), b.committed_root());
            assert_eq!(a.live_entries(), b.live_entries());
        });
    }

    /// The future-epoch bound (`docs/consensus-time.md` §7): on day `d` a claim may name
    /// at most `epoch_of(d) + FUTURE_EPOCH_SLACK`. The boundary table pins the slack edge
    /// (next epoch allowed, next-but-one refused, whole — no partial state), and that the
    /// bound tracks the day: what day 0 refuses, day 7 (epoch 1) accepts.
    #[test]
    fn future_dated_claims_are_bounded_by_the_consensus_day() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context, "fut").await;
            // Day 0 (epoch 0): the next epoch is inside the slack…
            s.apply_claim_batch(1, entries(&[(1, 7)]), 1, 0)
                .await
                .unwrap();
            // …the one after is not, and the rejection names the bound.
            let err = s
                .apply_claim_batch(2, entries(&[(2, 7)]), 2, 0)
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::Rejected(DedupError::ClaimEpochFuture {
                        fs_epoch: 2,
                        max_epoch: 1,
                        current_day: 0
                    })
                ),
                "epoch 2 on day 0 must be refused as future-dated, got {err:?}"
            );
            assert!(
                s.is_claimed(2, &[2; 32]).await.unwrap().is_none(),
                "a refused batch claims nothing"
            );
            // The bound follows the clock: on epoch 1's opens-day the same claim is honest.
            s.apply_claim_batch(2, entries(&[(2, 7)]), 3, 7)
                .await
                .unwrap();
        });
    }

    /// The pure rule the claim apply enforces, as a read answers it: on day `d` an epoch is
    /// claimable from the last one still retained (`7e + 27 ≥ d`) through
    /// `epoch_of(d) + FUTURE_EPOCH_SLACK`, expired below that range and ahead above it — and
    /// the apply refuses exactly the epochs the function names, with the matching rejection.
    /// The read's [`claim_check`] answers with the same rule, and with no day as an answer of
    /// its own.
    #[test]
    fn claim_refusal_is_the_rule_the_apply_enforces() {
        // Day 28 is epoch 4: epoch 0 expired at the end of day 27, epoch 5 is the slack edge.
        assert_eq!(claim_refusal(0, 27), None, "the last retained day");
        assert_eq!(claim_refusal(0, 28), Some(ClaimRefusal::EpochExpired));
        assert_eq!(claim_refusal(1, 28), None);
        assert_eq!(claim_refusal(4, 28), None, "the applying block's own epoch");
        assert_eq!(claim_refusal(5, 28), None, "one epoch of slack");
        assert_eq!(claim_refusal(6, 28), Some(ClaimRefusal::EpochAhead));
        assert_eq!(claim_refusal(u32::MAX, 28), Some(ClaimRefusal::EpochAhead));
        assert_eq!(
            claim_check(0, None),
            ClaimCheck::NoAppliedDay,
            "no applied day is not \"claimable\""
        );
        assert_eq!(claim_check(0, Some(27)), ClaimCheck::Claimable);
        assert_eq!(
            claim_check(0, Some(28)),
            ClaimCheck::Refused(ClaimRefusal::EpochExpired)
        );
        assert_eq!(
            claim_check(6, Some(28)),
            ClaimCheck::Refused(ClaimRefusal::EpochAhead)
        );

        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context, "crf").await;
            for (fs_epoch, f) in [(0u32, 1u8), (1, 2), (5, 3), (6, 4)] {
                let got = s
                    .apply_claim_batch(fs_epoch, entries(&[(f, 7)]), f as u64, 28)
                    .await;
                let refused = match &got {
                    Err(ApplyError::Rejected(d)) => d.claim_refusal().map(|(e, r)| {
                        assert_eq!(e, fs_epoch, "the rejection names the refused epoch");
                        r
                    }),
                    _ => None,
                };
                assert_eq!(
                    refused,
                    claim_refusal(fs_epoch, 28),
                    "epoch {fs_epoch}: the apply and the read agree ({got:?})"
                );
            }
        });
    }

    // A NEW seal at a pool past retention is refused before any binding runs, even though the
    // pool's claims are still sitting in an un-evicted bucket: the pool's attestation key is
    // erased with its epoch, so no certificate could ever be made for the attempt. A replay of
    // an attempt proposed while the pool was live stays an idempotent no-op.
    #[test]
    fn seal_into_an_expired_pool_is_refused() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context, "sxp").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let fold = fold_of(&[(1, 7)]);
            // Proposed on day 27, the pool's last retained day.
            let proposed = s
                .apply_seal(ctx(7), 0, 1, fold, ATTESTER, SEAL_ID, 2, 27)
                .await
                .expect("a live pool seals");
            // Day 28: the same attempt replays…
            assert_eq!(
                s.apply_seal(ctx(7), 0, 1, fold, ATTESTER, SEAL_ID, 3, 28)
                    .await
                    .unwrap(),
                proposed
            );
            // …and a new attempt is refused.
            assert!(matches!(
                s.apply_seal(ctx(7), 0, 1, fold, ATTESTER, [0x5E; 32], 4, 28)
                    .await,
                Err(ApplyError::Rejected(DedupError::SealEpochExpired {
                    fs_epoch: 0,
                    current_day: 28,
                }))
            ));
        });
    }

    // Multi-bucket atomicity: three live fs-epochs all recover to the same committed point.
    #[test]
    fn every_live_bucket_recovers_together() {
        deterministic::Runner::default().start(|context| async move {
            let (roots, root) = {
                let mut s = fresh(context.child("mba"), "mb").await;
                for e in 0..3u32 {
                    // Each epoch claimed on its own opens-day: the future bound
                    // (`FUTURE_EPOCH_SLACK`) refuses a claim more than one epoch ahead.
                    s.apply_claim_batch(e, entries(&[(e as u8 + 1, 7)]), 1, (e as u64) * 7)
                        .await
                        .unwrap();
                }
                s.sync().await.unwrap();
                (
                    (0..3u32).map(|e| s.bucket_root(e)).collect::<Vec<_>>(),
                    s.committed_root(),
                )
            };

            let s = reopen(context.child("mbb"), "mb").await;
            assert_eq!(
                (0..3u32).map(|e| s.bucket_root(e)).collect::<Vec<_>>(),
                roots
            );
            assert_eq!(s.committed_root(), root);
            for e in 0..3u32 {
                assert!(s.is_claimed(e, &[e as u8 + 1; 32]).await.unwrap().is_some());
            }
        });
    }

    // Seal state survives a restart: the record is readable, a confirmed record's
    // ClaimAfterConfirm freeze is still armed, and a conflicting re-seal is still caught. All
    // three go silently inert if `recover()` leaves `seal_buckets` empty.
    #[test]
    fn restart_preserves_seal_records_and_their_guards() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("sr1"), "sr").await;
                s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap();
                s.confirm(ctx(7), 0).await;
                s.sync().await.unwrap();
            }

            let mut s = reopen(context.child("sr2"), "sr").await;
            let rec = s
                .seal_of(&ctx(7), 0)
                .await
                .unwrap()
                .expect("the seal record survives");
            assert_eq!(rec.count, 1);
            assert_eq!(rec.state, SealState::Confirmed, "and so does its state");

            let err = s
                .apply_claim_batch(0, entries(&[(2, 7)]), 3, day_at(3))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::Rejected(DedupError::ClaimAfterConfirm { .. })
                ),
                "the freeze must survive the restart, got {err:?}"
            );

            // A conflicting re-seal — a DIFFERENT declared fold for the same sealed cursor. The
            // record now holds only established facts, so equivocation is detected on those: the
            // fold and the count.
            let err = s
                .apply_seal(ctx(7), 0, 1, [9; 32], ATTESTER, SEAL_ID, 4, day_at(4))
                .await
                .unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealConflict { .. })),
                "equivocation detection must survive the restart, got {err:?}"
            );

            // The identical re-seal is still answered from the store (idempotent replay).
            let replay = seal_own_fold(&mut s, ctx(7), 1, 5).await.unwrap();
            assert!(
                matches!(replay, ApplyResult::Sealed(SealHandle { record, .. }) if record == rec)
            );
        });
    }

    // Phase 7(a), the recovery-gap closure: the per-(ctx, fs_epoch) pool accounting survives
    // a restart — the recovered pool sum equals BOTH the pre-restart sum and a from-scratch
    // refold of the pool's won claims — and a post-restart `Seal` of a pre-restart cursor now
    // BINDS (this used to be the documented PL-255 liveness gap: an empty recovered pool
    // rejected every such seal as `SealCountMismatch`).
    #[test]
    fn restart_restores_pool_sums_and_a_pre_restart_seal_binds() {
        deterministic::Runner::default().start(|context| async move {
            let pre = {
                let mut s = fresh(context.child("pp1"), "pp").await;
                // ctx 7: two won first-claims in epoch 0. ctx 8: one in epoch 0, one in
                // epoch 1 (a multi-pool cursor). ctx 8's later duplicate loss (F1 is held by
                // ctx 7) must never enter its pool.
                s.apply_claim_batch(0, entries(&[(1, 7), (2, 7), (3, 8)]), 1, day_at(1)).await.unwrap();
                s.apply_claim_batch(1, entries(&[(4, 8)]), 2, day_at(2)).await.unwrap();
                s.apply_claim_batch(0, entries(&[(1, 8)]), 3, day_at(3)).await.unwrap();
                s.sync().await.unwrap();
                (s.pool_sum(&ctx(7), 0), s.pool_sum(&ctx(8), 0), s.pool_sum(&ctx(8), 1))
            };

            let mut s = reopen(context.child("pp2"), "pp").await;
            assert_eq!(s.pools_sound(0), Some(true), "a verifiable pool table recovers SOUND");
            assert_eq!(s.pools_sound(1), Some(true));
            assert_eq!(s.pool_sum(&ctx(7), 0), pre.0, "the recovered pool equals the pre-restart one");
            assert_eq!(s.pool_sum(&ctx(8), 0), pre.1);
            assert_eq!(s.pool_sum(&ctx(8), 1), pre.2);

            // …and equals a from-scratch refold of exactly the pool's won claims.
            let mut refold = SumAccumulator::<fp_core::PsoFpV1>::empty();
            refold.add(&[1; 32], &ctx(7));
            refold.add(&[2; 32], &ctx(7));
            let p = s.pool_sum(&ctx(7), 0).expect("ctx 7's pool recovered");
            assert_eq!(p.sum, refold.root_bytes(), "the recovered sum IS the refold of the pool");
            assert_eq!(p.count, 2, "the duplicate loss never entered the pool");
            assert!(p.sound);

            // The closed liveness gap: the pre-restart cursor's seal now binds (both bindings).
            let sealed = seal_own_fold(&mut s, ctx(7), 2, 4).await.unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 2));

            // The multi-pool cursor seals per pool post-restart (PL-408): a cross-pool count is
            // refused against the named pool's own count, and the pool binds at its count.
            let err = seal_own_fold(&mut s, ctx(8), 2, 5).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealCountMismatch { counted: 1, .. })),
                "a recovered multi-pool cursor binds each pool on its own count: {err:?}"
            );
            let sealed = seal_own_fold(&mut s, ctx(8), 1, 6).await.unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 1));
        });
    }

    // The unsound-recovery arm (pre-Phase-7 durable state: claims but no pool table): the
    // bucket recovers with `pools_sound = false`, pre-restart pools are invisible, and every
    // NEW seal refuses with `SealPoolUnsound` — including one for a post-restart pool that IS
    // visible (it may be partial). The idempotent re-seal path is unaffected, and the
    // unsoundness is durable across further restarts (a partial map is never committed as if
    // it were authoritative).
    #[test]
    fn a_bucket_without_a_pool_table_recovers_unsound_and_refuses_new_seals() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("us1"), "us").await;
                s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1)).await.unwrap();
                s.apply_seal(ctx(7), 0, 1, fold_of(&[(1, 7)]), ATTESTER, SEAL_ID, 2, day_at(2)).await.unwrap();
                s.apply_claim_batch(0, entries(&[(2, 9)]), 3, day_at(3)).await.unwrap();
                s.sync().await.unwrap();
                // Simulate the pre-Phase-7 store: the durable state has everything EXCEPT a
                // pool table (fresh genesis makes this arm test-only, per the plan).
                s.ckpt.remove(&ckpt_key(CKPT_POOLS, 0));
                // `Metadata::sync` consumes; take the store out of the handle to move it.
                let mut store = s.take();
                store.ckpt = store.ckpt.sync().await.unwrap();
                s.0 = Some(store);
            }

            let mut s = reopen(context.child("us2"), "us").await;
            assert_eq!(s.pools_sound(0), Some(false), "claims with no pool table ⇒ UNSOUND");
            assert!(s.pool_sum(&ctx(9), 0).is_none(), "a pre-restart pool is invisible, not zeroed");

            // A NEW seal refuses with the honest variant — not masked as a zero-pool
            // SealCountMismatch, and never validated against garbage.
            let err = seal_own_fold(&mut s, ctx(9), 1, 4).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealPoolUnsound { fs_epoch: 0, .. })),
                "the unsound arm must refuse with its own variant: {err:?}"
            );

            // Post-restart claims make a pool visible — but flagged unsound, and the seal
            // still refuses: the visible pool is PARTIAL (ctx 9 also claimed pre-restart).
            s.apply_claim_batch(0, entries(&[(3, 9)]), 5, day_at(5)).await.unwrap();
            let partial = s.pool_sum(&ctx(9), 0).expect("the post-restart claim is visible");
            assert!(!partial.sound, "a pool in an unsound bucket must carry the flag");
            assert_eq!(partial.count, 1, "…and holds only the post-restart claims");
            let err = seal_own_fold(&mut s, ctx(9), 1, 6).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealPoolUnsound { .. })),
                "a partial pool must never pass the bindings: {err:?}"
            );

            // The idempotent re-seal of the PRE-restart seal is unaffected (it answers from
            // the seal store, before the bindings run).
            // Must declare the SAME fold the record holds: after an unsound recovery the pool is
            // invisible, so there is nothing to recompute from — the idempotent arm answering from
            // the seal store is exactly the point.
            let replay =
                s.apply_seal(ctx(7), 0, 1, fold_of(&[(1, 7)]), ATTESTER, SEAL_ID, 7, day_at(7)).await.unwrap();
            assert!(matches!(replay, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 1));

            // Unsoundness is durable: sync never commits the partial map as authoritative,
            // so the next restart re-derives `false` instead of trusting a half-truth.
            s.sync().await.unwrap();
            drop(s);
            let s = reopen(context.child("us3"), "us").await;
            assert_eq!(s.pools_sound(0), Some(false), "the unsound verdict survives a restart");
        });
    }

    // A pool table that decodes but does not re-fold to its atomically-committed BucketMeta
    // (corruption, foreign bytes) is dropped WHOLE — pools are never half-trusted, because a
    // partial pool passing the count binding would validate a wrong seal.
    #[test]
    fn an_inconsistent_pool_table_is_dropped_not_half_trusted() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("tp1"), "tp").await;
                s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.sync().await.unwrap();
                // Corrupt the decomposition: right sum, wrong count (2 → 1). The recovery
                // cross-check (`Σ counts == meta.count`) must reject the whole table.
                let sum = s.pool_sum(&ctx(7), 0).unwrap().sum;
                s.ckpt.put(
                    ckpt_key(CKPT_POOLS, 0),
                    CkptValue::Pools(PoolTable {
                        entries: vec![PoolEntry {
                            ctx: ctx(7),
                            count: 1,
                            sum,
                        }],
                    }),
                );
                // `Metadata::sync` consumes; take the store out of the handle to move it.
                let mut store = s.take();
                store.ckpt = store.ckpt.sync().await.unwrap();
                s.0 = Some(store);
            }

            let mut s = reopen(context.child("tp2"), "tp").await;
            assert_eq!(
                s.pools_sound(0),
                Some(false),
                "an inconsistent table is refused whole"
            );
            assert!(
                s.pool_sum(&ctx(7), 0).is_none(),
                "none of its rows survive as trusted"
            );
            let err = seal_own_fold(&mut s, ctx(7), 2, 2).await.unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::Rejected(DedupError::SealPoolUnsound { .. })
                ),
                "sealing against the dropped table refuses fail-closed: {err:?}"
            );
        });
    }

    // The PoolTable codec round-trips through CkptValue, and its encoded length moves ONLY
    // when a new cursor row appears — count/sum updates are constant-width, which is what
    // keeps the per-block metadata commit on the cheap in-place-overwrite branch.
    #[test]
    fn pool_table_round_trips_and_only_grows_on_a_new_cursor() {
        use commonware_codec::{DecodeExt, Encode};
        let t = PoolTable {
            entries: vec![
                PoolEntry {
                    ctx: ctx(1),
                    count: 3,
                    sum: [7; 32],
                },
                PoolEntry {
                    ctx: ctx(2),
                    count: 1,
                    sum: [9; 32],
                },
            ],
        };
        let wrapped = CkptValue::Pools(t.clone());
        assert_eq!(CkptValue::decode(wrapped.encode()).unwrap(), wrapped);

        let mut updated = t.clone();
        updated.entries[0].count += 1;
        updated.entries[0].sum = [8; 32];
        assert_eq!(
            updated.encode_size(),
            t.encode_size(),
            "count/sum churn must not change the encoded width"
        );

        let mut grown = t.clone();
        grown.entries.push(PoolEntry {
            ctx: ctx(3),
            count: 1,
            sum: [1; 32],
        });
        assert_ne!(
            grown.encode_size(),
            t.encode_size(),
            "only a new cursor row grows the record"
        );
    }

    // Eviction retires the checkpoint key BEFORE destroying the partitions, so a restart
    // after an evict finds no key naming deleted partitions (which is unrecoverable: the
    // 2026.5 freezer asserts, it does not error).
    #[test]
    fn eviction_retires_the_checkpoint_before_the_destroy() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("ev1"), "ev").await;
                s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap();
                s.sync().await.unwrap();
                assert!(s.has_checkpoint(CKPT_CLAIM, 0) && s.has_checkpoint(CKPT_SEAL, 0));

                assert!(
                    s.has_checkpoint(CKPT_POOLS, 0),
                    "the pool table was committed with the bucket"
                );

                assert_eq!(
                    s.evict_expired(28 * SECS_PER_DAY, day_at(28 * SECS_PER_DAY))
                        .await
                        .unwrap(),
                    vec![0]
                );
                assert!(
                    !s.has_checkpoint(CKPT_CLAIM, 0),
                    "the evicted claim key is retired"
                );
                assert!(
                    !s.has_checkpoint(CKPT_SEAL, 0),
                    "the evicted seal key is retired"
                );
                assert!(
                    !s.has_checkpoint(CKPT_POOLS, 0),
                    "the pool table dies with its bucket"
                );
                s.sync().await.unwrap();
            }

            let mut s = reopen(context.child("ev2"), "ev").await;
            assert!(
                s.bucket_root(0).is_none(),
                "an evicted bucket must not come back"
            );
            assert_eq!(s.live_entries(), 0);
            // A fresh epoch still works over the same store.
            let r = s
                .apply_claim_batch(
                    4,
                    entries(&[(5, 7)]),
                    28 * SECS_PER_DAY + 1,
                    day_at(28 * SECS_PER_DAY + 1),
                )
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [5; 32],
                    status: ClaimStatus::Claimed
                }])
            );
        });
    }

    // The reverse residual of the eviction ordering — partitions destroyed, key gone — plus
    // the un-acked-write case: freezer bytes with NO checkpoint vouching for them must be
    // discarded, not resurrected. Resurrecting them would make the replayed block report
    // `Idempotent`, so `acc` would never count those entries and the root would diverge
    // from an uncrashed node permanently.
    #[test]
    fn freezer_bytes_without_a_checkpoint_are_discarded() {
        deterministic::Runner::default().start(|context| async move {
            // Write claims and fsync the freezer, but never commit a checkpoint.
            {
                let mut s = fresh(context.child("nc1"), "nc").await;
                s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.sync_freezers_only().await.unwrap();
            }

            let mut s = reopen(context.child("nc2"), "nc").await;
            assert!(
                s.bucket_root(0).is_none(),
                "no checkpoint ⇒ no recovered bucket"
            );
            // Open it explicitly: the freezer itself must come back EMPTY. This is the
            // assertion that discriminates a wipe from a 2026.5 scan-recovery — the claim
            // path below would report `Claimed` either way, but only a genuinely empty
            // freezer keeps `acc` in step with its contents.
            s.open_claim_bucket(0).await.unwrap();
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_none(),
                "un-checkpointed bytes must be discarded, not scan-recovered"
            );
            let r = s
                .apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![
                    ClaimOutcome {
                        f: [1; 32],
                        status: ClaimStatus::Claimed
                    },
                    ClaimOutcome {
                        f: [2; 32],
                        status: ClaimStatus::Claimed
                    },
                ]),
                "the replayed block must re-claim from empty, not find orphaned bytes"
            );
            assert_eq!(s.live_entries(), 2);
            assert_eq!(
                s.bloom_sound(0),
                Some(true),
                "a genuinely empty bucket keeps its fast path"
            );
        });
    }

    // The OTHER reading of "bytes with no checkpoint", and the one the discard above must not be
    // applied to: the checkpoint METADATA was lost, so acked claims look un-acked. Marshal
    // resumes at its durable cursor + 1 and never re-delivers an acked block, so discarding here
    // destroys dedup state permanently and silently. The store must halt instead, naming the
    // partition. `Metadata::init` reports a missing/corrupt partition as an empty map (no error),
    // so the resume height is the ONLY signal that separates this from the test above.
    #[test]
    fn a_lost_checkpoint_partition_halts_instead_of_discarding_acked_claims() {
        deterministic::Runner::default().start(|context| async move {
            // Block 1 is applied AND made durable — checkpoint committed, so marshal acked it.
            {
                let mut s = fresh(context.child("ml1"), "ml").await;
                s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.sync().await.unwrap();
            }
            // …then the checkpoint metadata partition is lost (a bad disk, a stray `rm`, a
            // half-restored backup). Every BucketMeta goes with it.
            context.remove("ml_ckpt", None).await.unwrap();

            // Restart. Marshal acked block 1, so it resumes at 2 and will never deliver 1 again.
            let mut s = reopen_at(context.child("ml2"), "ml", 2).await;
            assert!(
                s.bucket_root(0).is_none(),
                "the lost metadata leaves recover() with no buckets"
            );

            // The loss surfaces where the damage would be done: the first open of a bucket whose
            // bytes no checkpoint vouches for.
            let err = s.open_claim_bucket(0).await.unwrap_err();
            let ApplyError::Storage(msg) = err else {
                panic!(
                    "a lost checkpoint is a local storage fault (halt), not a rejection: {err:?}"
                )
            };
            assert!(
                msg.to_string().contains("ml_claim_0_"),
                "the message must name the partition: {msg}"
            );
            assert!(
                msg.to_string().contains("ml_ckpt"),
                "…and the metadata partition to restore: {msg}"
            );
            assert!(
                msg.to_string().contains("height 2"),
                "…and the resume height that proves the ack: {msg}"
            );

            // The bytes are still there: the halt is a refusal to delete, not a delayed delete.
            let mut on_disk = 0u64;
            for suffix in ["key", "val", "tbl"] {
                let partition = format!("ml_claim_0_{suffix}");
                for name in context.scan(&partition).await.unwrap_or_default() {
                    on_disk += context.open(&partition, &name).await.unwrap().1;
                }
            }
            assert!(on_disk > 0, "the acked claim bytes must survive the halt");

            // And it stays halted — a restart loop cannot wear the guard down into a delete.
            drop(s);
            let mut s = reopen_at(context.child("ml3"), "ml", 2).await;
            assert!(matches!(
                s.open_claim_bucket(0).await,
                Err(ApplyError::Storage(_))
            ));
        });
    }

    // The guard is per-bucket, not a blanket "no new buckets after boot": an fs-epoch that opens
    // for the first time mid-run (the weekly rollover) has nothing on disk and must proceed
    // normally at a non-zero resume height. If this halted, no cluster could ever cross an epoch
    // boundary without a restart.
    #[test]
    fn a_brand_new_bucket_at_a_nonzero_resume_height_does_not_halt() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("nn1"), "nn").await;
                s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.sync().await.unwrap();
            }

            // Restart with the checkpoint metadata INTACT and blocks already acked.
            let mut s = reopen_at(context.child("nn2"), "nn", 2).await;
            assert!(
                s.bucket_root(0).is_some(),
                "the checkpointed bucket recovers"
            );
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_some(),
                "and its acked claims are readable"
            );

            // A fingerprint for an fs-epoch this store has never seen: no partitions, no
            // BucketMeta, non-zero resume height — the case the guard must let through.
            let r = s
                .apply_claim_batch(1, entries(&[(5, 7)]), 2, day_at(2))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [5; 32],
                    status: ClaimStatus::Claimed
                }])
            );
            assert_eq!(
                s.bloom_sound(1),
                Some(true),
                "a genuinely new bucket keeps its fast path"
            );
        });
    }

    /// The window the guard must NOT fire in: a crash during the very block that first opens a
    /// bucket. `Freezer::init` writes the hash-table skeleton immediately, so the bucket has
    /// on-disk bytes and no `BucketMeta` — indistinguishable from lost metadata if `tbl` counted.
    /// It must self-heal (the block was never acked, so the replay recreates it), because halting
    /// here would turn an ordinary crash at a weekly epoch rollover into an operator call-out.
    #[test]
    fn a_bucket_opened_but_never_synced_still_self_heals_at_a_nonzero_resume_height() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("op1"), "op").await;
                // Epoch 0 gets a checkpoint; epoch 1 is OPENED and then abandoned — the crash.
                s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                    .await
                    .unwrap();
                s.sync().await.unwrap();
                s.open_claim_bucket(1).await.unwrap();
            }

            // Epoch 1's `tbl` now holds the skeleton with no `BucketMeta` behind it.
            let mut s = reopen_at(context.child("op2"), "op", 2).await;
            let r = s
                .apply_claim_batch(1, entries(&[(9, 7)]), 2, day_at(2))
                .await;
            assert!(
                r.is_ok(),
                "an opened-but-never-synced bucket is crash debris, not lost metadata: {:?}",
                r.err()
            );
            assert_eq!(
                r.unwrap(),
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [9; 32],
                    status: ClaimStatus::Claimed
                }]),
                "the replayed block re-claims from empty"
            );
            // And epoch 0's real claims were not touched by that self-heal.
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_some(),
                "epoch 0 survives intact"
            );
        });
    }

    // The per-block checkpoint commit stays on metadata's cheap in-place-overwrite branch
    // while the live bucket set is stable — the property `BucketMeta`'s fixed width buys.
    // A variable-length field would silently make every finalized block a full-blob rewrite
    // on the known dedup bottleneck, with no behavioural test noticing.
    #[test]
    fn the_steady_state_checkpoint_commit_overwrites_in_place() {
        deterministic::Runner::default().start(|context| async move {
            fn metric(dump: &str, name: &str) -> u64 {
                dump.lines()
                    .find(|l| l.starts_with(name) && !l.starts_with("# "))
                    .and_then(|l| l.rsplit(' ').next())
                    .and_then(|v| v.parse().ok())
                    .unwrap_or_else(|| panic!("metric {name} missing from:\n{dump}"))
            }
            let mut s = fresh(context.child("fx"), "fx").await;
            let metrics = &context;
            // Introducing the epoch-0 key reorders the keyspace, so the first commit is a full
            // rewrite — and so is the second, which is the first to reach the alternate blob.
            // Steady state begins once both blobs hold the key.
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            s.sync().await.unwrap();
            s.sync().await.unwrap();
            let dump = metrics.encode();
            let rewrites = metric(&dump, "fx_dedup_ckpt_sync_rewrites_total");
            let overwrites = metric(&dump, "fx_dedup_ckpt_sync_overwrites_total");

            // Further blocks touch the same key set only.
            for h in 2..=5u64 {
                s.apply_claim_batch(0, entries(&[(h as u8 + 10, 7)]), h, day_at(h))
                    .await
                    .unwrap();
                s.sync().await.unwrap();
            }
            let dump = metrics.encode();
            assert_eq!(
                metric(&dump, "fx_dedup_ckpt_sync_rewrites_total"),
                rewrites,
                "a stable live-bucket set must never rewrite the whole blob"
            );
            assert_eq!(
                metric(&dump, "fx_dedup_ckpt_sync_overwrites_total"),
                overwrites + 4,
                "each block's commit is one in-place overwrite"
            );
        });
    }

    // A brand-new store is not pessimised by the recovery path: no key, sound bloom, and a
    // key appears once the block is committed.
    #[test]
    fn a_fresh_bucket_keeps_its_bloom_fast_path() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("nb"), "nb").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            assert_eq!(s.bloom_sound(0), Some(true));
            assert!(
                !s.has_checkpoint(CKPT_CLAIM, 0),
                "nothing is durable before sync"
            );
            s.sync().await.unwrap();
            assert!(s.has_checkpoint(CKPT_CLAIM, 0));
        });
    }

    // T-1 (duplicate) + T-2 (idempotent, no state change).
    #[test]
    fn dedup_rule_duplicate_and_idempotent() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "a").await;
            let r = s
                .apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Claimed
                }])
            );

            let r = s
                .apply_claim_batch(0, entries(&[(1, 20)]), 2, day_at(2))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Duplicate {
                        winning_ctx: ctx(10)
                    },
                }])
            );

            let root_before = s.committed_root();
            let r = s
                .apply_claim_batch(0, entries(&[(1, 10)]), 3, day_at(3))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Idempotent
                }])
            );
            assert_eq!(
                s.committed_root(),
                root_before,
                "idempotent replay must not change the root"
            );
        });
    }

    // The bloom fast-path decides FIRST / DUPLICATE / IDEMPOTENT — including a same-F-twice
    // intra-batch entry — identically to the freezer, across varied fingerprints.
    #[test]
    fn bloom_fast_path_matches_freezer_outcomes() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("bl"), "bl").await;
            // 200 distinct F's, all FIRST (each hits the bloom-absent skip path).
            let first: Vec<ClaimEntry> = (0..200u32)
                .map(|i| ClaimEntry::new(fbytes(i), ctx(1)))
                .collect();
            let ApplyResult::Claims(o) = s.apply_claim_batch(0, first, 1, day_at(1)).await.unwrap()
            else {
                panic!("claims")
            };
            assert!(
                o.iter().all(|o| o.status == ClaimStatus::Claimed),
                "all 200 are FIRST"
            );
            let root_after_first = s.committed_root();

            // A mixed batch: re-claims (idempotent + duplicate) and a brand-new F repeated
            // three times within the one batch (first → idempotent → duplicate).
            let f_new = fbytes(500);
            let batch = vec![
                ClaimEntry::new(fbytes(0), ctx(1)), // seen under ctx(1) → idempotent
                ClaimEntry::new(fbytes(1), ctx(9)), // seen under ctx(1), now ctx(9) → duplicate
                ClaimEntry::new(f_new, ctx(2)),     // new → claimed
                ClaimEntry::new(f_new, ctx(2)),     // same F, same ctx, same batch → idempotent
                ClaimEntry::new(f_new, ctx(7)),     // same F, diff ctx, same batch → duplicate
            ];
            let ApplyResult::Claims(o) = s.apply_claim_batch(0, batch, 2, day_at(2)).await.unwrap()
            else {
                panic!("claims")
            };
            assert_eq!(o[0].status, ClaimStatus::Idempotent);
            assert_eq!(
                o[1].status,
                ClaimStatus::Duplicate {
                    winning_ctx: ctx(1)
                }
            );
            assert_eq!(o[2].status, ClaimStatus::Claimed);
            assert_eq!(o[3].status, ClaimStatus::Idempotent);
            assert_eq!(
                o[4].status,
                ClaimStatus::Duplicate {
                    winning_ctx: ctx(2)
                }
            );
            assert_ne!(
                s.committed_root(),
                root_after_first,
                "the one new F changed the root"
            );
        });
    }

    // The Bloom filter has no false negatives — every inserted key reports present (the property
    // the fast-path's soundness rests on).
    #[test]
    fn claim_bloom_has_no_false_negatives() {
        let mut b = ClaimBloom::new(16);
        let keys: Vec<[u8; 32]> = (0..2_000u32).map(fbytes).collect();
        for k in &keys {
            b.insert(k);
        }
        assert!(
            keys.iter().all(|k| b.contains(k)),
            "every inserted key must report present"
        );
    }

    // T-4: same ordered log, different batchings → identical committed root.
    #[test]
    fn same_log_different_batching_yields_identical_root() {
        deterministic::Runner::default().start(|context| async move {
            let mut a = fresh(context.child("a"), "aa").await;
            a.apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                .await
                .unwrap();
            a.apply_claim_batch(0, entries(&[(2, 10)]), 2, day_at(2))
                .await
                .unwrap();

            let mut b = fresh(context.child("b"), "bb").await;
            b.apply_claim_batch(0, entries(&[(2, 10), (1, 10)]), 1, day_at(1))
                .await
                .unwrap();

            assert_eq!(a.committed_root(), b.committed_root());
        });
    }

    // T-5: a divergent applied set → mismatching committed root.
    #[test]
    fn divergent_state_produces_mismatching_root() {
        deterministic::Runner::default().start(|context| async move {
            let mut honest = fresh(context.child("a"), "ha").await;
            honest
                .apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                .await
                .unwrap();
            let mut tampered = fresh(context.child("b"), "tb").await;
            tampered
                .apply_claim_batch(0, entries(&[(9, 10)]), 1, day_at(1))
                .await
                .unwrap();
            assert_ne!(honest.committed_root(), tampered.committed_root());
        });
    }

    // T-8: height-driven eviction drops an expired bucket; premature evict rejected.
    #[test]
    fn height_driven_eviction() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "ea").await;
            s.apply_claim_batch(0, entries(&[(1, 10)]), 1, day_at(1))
                .await
                .unwrap();
            assert!(s.bucket_root(0).is_some());

            // Premature explicit evict (epoch 0 not expired at day 0) → rejected.
            let err = s.apply_evict(0, 2, day_at(2)).await.unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::EvictNotExpired { fs_epoch: 0 })
            ));

            // Advance past day 27 → epoch 0 expired → auto-evicted.
            let evicted = s
                .evict_expired(28 * SECS_PER_DAY, day_at(28 * SECS_PER_DAY))
                .await
                .unwrap();
            assert_eq!(evicted, vec![0]);
            assert!(s.bucket_root(0).is_none());
            assert_eq!(s.live_entries(), 0);
        });
    }

    // Seal idempotency + conflict (the pool must exist first — count binding).
    #[test]
    fn seal_idempotent_and_conflict() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sa").await;
            s.apply_claim_batch(0, entries(&[(1, 7), (2, 7), (3, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let r1 = seal_own_fold(&mut s, ctx(7), 3, 2).await.unwrap();
            let r2 = seal_own_fold(&mut s, ctx(7), 3, 3).await.unwrap();
            assert_eq!(r1, r2, "idempotent re-seal");

            // A conflicting re-seal (different aggregates) is a SealConflict even when its count
            // ALSO mismatches the pool — the equivocation signal is checked before the count
            // binding and must not be masked as a benign SealCountMismatch (`FR-5`/`SEC-3`).
            let err = seal_own_fold(&mut s, ctx(7), 2, 4).await.unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealConflict { .. })
            ));
        });
    }

    // Equivocation on the ATTESTER PAIR: the same cursor, count and fold, but a different
    // attester, is a `SealConflict` — the pool's first proposal bound its attester — and so is
    // a different attempt id once the pool is `Confirmed`. (A different attempt id over an open
    // pool is a new attempt; see `attempts_at_one_batch_coexist`.) The identical tuple stays
    // idempotent.
    #[test]
    fn a_reseal_under_another_attester_or_seal_id_is_a_conflict() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sq").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let fold = fold_of(&[(1, 7)]);
            let first = s
                .apply_seal(ctx(7), 0, 1, fold, ATTESTER, SEAL_ID, 2, day_at(2))
                .await
                .unwrap();

            // Same everything ⇒ the original record, unchanged (the honest retry).
            let replay = s
                .apply_seal(ctx(7), 0, 1, fold, ATTESTER, SEAL_ID, 3, day_at(3))
                .await
                .unwrap();
            assert_eq!(replay, first, "the identical tuple is idempotent");

            // A different attester, under the same attempt id or a fresh one.
            for (id, h) in [(SEAL_ID, 4), ([0x12; 32], 5)] {
                let other_attester = s
                    .apply_seal(ctx(7), 0, 1, fold, [0xB0; 20], id, h, day_at(h))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(
                        other_attester,
                        ApplyError::Rejected(DedupError::SealConflict { .. })
                    ),
                    "a seal by another attester must conflict, got {other_attester:?}"
                );
            }

            // A different attempt id under the same attester, once the pool is confirmed.
            s.confirm(ctx(7), 0).await;
            let other_id = s
                .apply_seal(ctx(7), 0, 1, fold, ATTESTER, [0x11; 32], 6, day_at(6))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    other_id,
                    ApplyError::Rejected(DedupError::SealConflict { .. })
                ),
                "a new attempt at a confirmed pool must conflict, got {other_id:?}"
            );

            // ...and the original record survived every refusal untouched.
            let stored = s.seal_of(&ctx(7), 0).await.unwrap().expect("still sealed");
            assert_eq!(stored.attester, ATTESTER);
            assert_eq!(stored.seal_id, SEAL_ID);
        });
    }

    // The record carries the facts the committee SIGNS into the seal handle: the fs-epoch
    // of the single live pool the sum binding established, and the attester/attempt pair the
    // front door verified before submitting — and nothing derived from when the seal applied
    // (RFC-0019: no day). Claims here land in epoch 1 and the seal applies on day 9 (epoch 1),
    // so a record that echoed some default, or the seal bucket's own epoch, would fail.
    #[test]
    fn seal_record_carries_the_pool_epoch_and_no_day() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sd").await;
            s.apply_claim_batch(1, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let seal_secs = 9 * SECS_PER_DAY;
            let sealed = s
                .apply_seal(
                    ctx(7),
                    1,
                    1,
                    fold_of(&[(1, 7)]),
                    ATTESTER,
                    SEAL_ID,
                    seal_secs,
                    day_at(seal_secs),
                )
                .await
                .unwrap();
            let ApplyResult::Sealed(handle) = sealed else {
                panic!("expected a sealed handle")
            };
            assert_eq!(
                handle.record.fs_epoch, 1,
                "the epoch the claims were made under"
            );
            assert_eq!(handle.record.applied_height, seal_secs);
            // The command's attester pair is recorded verbatim — the front door verified it, so
            // the record can carry it and the read path can certify from it.
            assert_eq!(
                handle.record.attester, ATTESTER,
                "the verified attester address"
            );
            assert_eq!(handle.record.seal_id, SEAL_ID, "the signed attempt id");

            // A replay on a LATER day returns the ORIGINAL statement, so a retried seal
            // answers over the identical message.
            let later = 11 * SECS_PER_DAY;
            let replay = s
                .apply_seal(
                    ctx(7),
                    1,
                    1,
                    fold_of(&[(1, 7)]),
                    ATTESTER,
                    SEAL_ID,
                    later,
                    day_at(later),
                )
                .await
                .unwrap();
            let ApplyResult::Sealed(replayed) = replay else {
                panic!("expected a sealed handle")
            };
            assert_eq!(
                replayed.record, handle.record,
                "a replay returns the original record"
            );
        });
    }

    // Count binding: with no live pool for the cursor, every seal is rejected — before
    // any claim (`counted == 0`), and a zero-count seal too (a live pool is always ≥1,
    // so count 0 can never equal one — the claimed/clean + nonzero checks). A rejected
    // seal leaves state unchanged (the correct seal still lands afterward).
    #[test]
    fn seal_before_claims_rejected() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sb").await;
            let err = seal_own_fold(&mut s, ctx(7), 3, 1).await.unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch {
                    declared: 3,
                    counted: 0,
                    ..
                })
            ));

            // A zero-count seal is rejected as well (no live pool is ever 0 to match it).
            let err = seal_own_fold(&mut s, ctx(7), 0, 2).await.unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch {
                    declared: 0,
                    counted: 0,
                    ..
                })
            ));

            // The rejections recorded nothing: after the claims, the same seal succeeds.
            s.apply_claim_batch(0, entries(&[(1, 7), (2, 7), (3, 7)]), 3, day_at(3))
                .await
                .unwrap();
            let sealed = seal_own_fold(&mut s, ctx(7), 3, 4).await.unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(_)));
        });
    }

    // Only WON first-claims enter the pool: an idempotent re-claim and a duplicate
    // that lost to another cursor leave the count untouched, and the rejection
    // reports the true pool size.
    #[test]
    fn only_first_claims_count_toward_seal() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sc").await;
            // ctx 7 wins F1. ctx 8 then loses F1 (duplicate), wins F2, re-claims F2 (idempotent).
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1)).await.unwrap();
            s.apply_claim_batch(0, entries(&[(1, 8), (2, 8), (2, 8)]), 2, day_at(2)).await.unwrap();

            // ctx 8's pool is exactly one won record — a seal declaring 3 (its page size) fails.
            let err = seal_own_fold(&mut s, ctx(8), 3, 3)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 3, counted: 1, .. })
            ));
            let sealed = seal_own_fold(&mut s, ctx(8), 1, 4)
                .await
                .unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 1));
        });
    }

    // A seal names its pool (PL-408): a cursor spanning two live epoch pools is sealed once
    // per pool, each binding to exactly that pool's count and fold — never the cross-epoch
    // sum (inflation) and never the other pool's count (substitution). Both seals coexist
    // under one cursor, keyed by `(ctx, fs_epoch)`.
    #[test]
    fn a_cursor_spanning_two_epochs_is_sealed_once_per_pool() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sd").await;
            // ctx 7 spans two live epochs: pool(e0)=2, pool(e1)=4 (total 6).
            s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1)).await.unwrap();
            s.apply_claim_batch(1, entries(&[(3, 7), (4, 7), (5, 7), (6, 7)]), 2, day_at(2)).await.unwrap();

            // Against pool e0, the sum (6) and the other pool's count (4) are refused; `counted`
            // reports the NAMED pool's count.
            for bad in [6u64, 4] {
                let err = s
                    .apply_seal(ctx(7), 0, bad, [0; 32], ATTESTER, SEAL_ID, 3, day_at(3))
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, ApplyError::Rejected(DedupError::SealCountMismatch { counted: 2, .. })),
                    "pool e0 must reject count {bad}, got {err:?}"
                );
            }
            // A pool the cursor does not hold is refused as an empty pool, not found elsewhere.
            let err = s.apply_seal(ctx(7), 2, 2, [0; 32], ATTESTER, SEAL_ID, 3, day_at(3)).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealCountMismatch { counted: 0, .. })),
                "an absent pool must reject, got {err:?}"
            );

            // Each pool seals on its own facts, under its own seal id.
            let e0 = s
                .apply_seal(ctx(7), 0, 2, fold_of(&[(1, 7), (2, 7)]), ATTESTER, SEAL_ID, 4, day_at(4))
                .await
                .unwrap();
            assert!(matches!(e0, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 2 && record.fs_epoch == 0));
            let e1 = s
                .apply_seal(ctx(7), 1, 4, fold_of(&[(3, 7), (4, 7), (5, 7), (6, 7)]), ATTESTER, [0x5E; 32], 5, day_at(5))
                .await
                .unwrap();
            assert!(matches!(e1, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 4 && record.fs_epoch == 1));
            // Both records are readable, each by its pool; the e0 seal is untouched by the e1 one.
            assert_eq!(s.seal_of(&ctx(7), 0).await.unwrap().unwrap().count, 2);
            assert_eq!(s.seal_of(&ctx(7), 1).await.unwrap().unwrap().seal_id, [0x5E; 32]);
            assert!(s.seal_of(&ctx(7), 2).await.unwrap().is_none());
            // The freeze is per pool: once e0 is confirmed, a new claim into it is refused, a claim
            // into a fresh e2 pool under the same cursor is not.
            s.confirm(ctx(7), 0).await;
            let err = s.apply_claim_batch(0, entries(&[(9, 7)]), 6, day_at(6)).await.unwrap_err();
            assert!(matches!(err, ApplyError::Rejected(DedupError::ClaimAfterConfirm { .. })), "{err:?}");
            s.apply_claim_batch(2, entries(&[(9, 7)]), 7, day_at(7 * SECS_PER_DAY)).await.unwrap();

            // A DIFFERENT cursor in exactly one pool (pool(e0)=3) binds precisely: 3 seals, 5 fails.
            s.apply_claim_batch(0, entries(&[(7, 8), (8, 8), (9, 8)]), 4, day_at(4)).await.unwrap();
            let err = seal_own_fold(&mut s, ctx(8), 5, 5)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 5, counted: 3, .. })
            ));
            let sealed = seal_own_fold(&mut s, ctx(8), 3, 6)
                .await
                .unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 3));
        });
    }

    // The per-`(ctx, fs_epoch)` pool is bucket-scoped: it is dropped with the claim
    // bucket on eviction, and a FIRST seal against an evicted batch is refused. The pool's
    // epoch is past retention by then, so the refusal is `SealEpochExpired` (its attestation
    // key is erased with it) before any binding reads the missing pool.
    #[test]
    fn seal_pool_drops_with_its_evicted_bucket() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sf").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();

            // Day 28: epoch-0 claim bucket (and its per-ctx pool) is past the window → evicted.
            let evicted = s
                .apply_evict(0, 28 * SECS_PER_DAY, day_at(28 * SECS_PER_DAY))
                .await
                .unwrap();
            assert_eq!(evicted, ApplyResult::Evicted { fs_epoch: 0 });

            // A NEW seal (not the idempotent arm) names an expired pool → refused.
            let err = seal_own_fold(&mut s, ctx(7), 1, 28 * SECS_PER_DAY + 1)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealEpochExpired {
                    fs_epoch: 0,
                    current_day: 28,
                })
            ));
        });
    }

    // Replay stays a no-op even after the claim bucket (and its pool) evicts: the
    // idempotent arm answers before the count check ever runs.
    #[test]
    fn seal_replay_is_noop_after_claim_bucket_eviction() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "se").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let f_fold = fold_of(&[(1, 7)]);
            let r1 = s
                .apply_seal(ctx(7), 0, 1, f_fold, ATTESTER, SEAL_ID, 2, day_at(2))
                .await
                .unwrap();

            // Day 28: epoch-0 claim bucket (and its per-ctx pool) is evictable and dropped.
            let evicted = s
                .apply_evict(0, 28 * SECS_PER_DAY, day_at(28 * SECS_PER_DAY))
                .await
                .unwrap();
            assert_eq!(evicted, ApplyResult::Evicted { fs_epoch: 0 });

            // The re-delivered identical Seal is answered from the seal store, pool or no pool —
            // note it must declare the SAME fold, since the idempotent arm compares the record's
            // established facts. (Declaring a fresh fold here is impossible anyway: the pool the
            // FS would recompute from is gone.)
            let after = 28 * SECS_PER_DAY + 1;
            let replay = s
                .apply_seal(
                    ctx(7),
                    0,
                    1,
                    f_fold,
                    ATTESTER,
                    SEAL_ID,
                    after,
                    day_at(after),
                )
                .await
                .unwrap();
            assert_eq!(r1, replay, "idempotent re-seal after eviction");
        });
    }

    // The two-step seal: a `Seal` request only PROPOSES. The pool stays open, so a new
    // first-claim under the cursor is `Claimed`, not `ClaimAfterConfirm`; the record is untouched
    // by it, an identical retry is still answered from the record, and the same attempt with the
    // grown pool's aggregates is equivocation. Only confirmation attaches the freeze.
    #[test]
    fn a_proposed_seal_does_not_freeze_the_pool() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cp").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let ApplyResult::Sealed(SealHandle { record, .. }) =
                seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap()
            else {
                panic!("sealed")
            };
            assert_eq!(record.state, SealState::Proposed, "a request proposes");

            let r = s
                .apply_claim_batch(0, entries(&[(2, 7)]), 3, day_at(3))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [2; 32],
                    status: ClaimStatus::Claimed
                }]),
                "a proposed pool still accepts a new first-claim"
            );
            assert_eq!(
                s.seal_of(&ctx(7), 0).await.unwrap(),
                Some(record),
                "the claim does not touch the proposed record"
            );

            // The identical retry is answered from the record, though the pool has grown since.
            let ApplyResult::Sealed(SealHandle { record: replay, .. }) = s
                .apply_seal(ctx(7), 0, 1, record.f_fold, ATTESTER, SEAL_ID, 4, day_at(4))
                .await
                .unwrap()
            else {
                panic!("sealed")
            };
            assert_eq!(replay, record, "an identical retry stays idempotent");
            // The same attempt with the grown pool's aggregates: an attempt is immutable once
            // proposed, so this is equivocation, not a new proposal.
            let err = seal_own_fold(&mut s, ctx(7), 2, 5).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealConflict { .. })),
                "{err:?}"
            );

            // Confirmation is what freezes it.
            let ApplyResult::Sealed(SealHandle { record: sealed, .. }) = s.confirm(ctx(7), 0).await
            else {
                panic!("sealed")
            };
            assert_eq!(
                sealed,
                SealRecord {
                    state: SealState::Confirmed,
                    ..record
                }
            );
            let err = s
                .apply_claim_batch(0, entries(&[(3, 7)]), 6, day_at(6))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::Rejected(DedupError::ClaimAfterConfirm { .. })
                ),
                "{err:?}"
            );
        });
    }

    // Attempts at one batch coexist (sealing protocol §8): a sync re-run from the same cursor
    // keeps `ctx` and proposes under a fresh `seal_id`, over the pool it has grown. Each attempt
    // keeps its own record and replays idempotently; the pool head follows the latest proposal;
    // a stale attempt fails the bindings. Once settlement chooses ANY attempt — here the earlier
    // one — the pool freezes, the chosen attempt still replays, and every other is refused.
    #[test]
    fn attempts_at_one_batch_coexist() {
        deterministic::Runner::default().start(|context| async move {
            const RETRY_ID: [u8; 32] = [0x5E; 32];
            let mut s = fresh(context.child("a"), "ca").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let fold_1 = fold_of(&[(1, 7)]);
            let ApplyResult::Sealed(SealHandle { record: first, .. }) = s
                .apply_seal(ctx(7), 0, 1, fold_1, ATTESTER, SEAL_ID, 2, day_at(2))
                .await
                .unwrap()
            else {
                panic!("proposed")
            };

            // The re-run claims one more record and proposes the whole pool under a fresh id.
            s.apply_claim_batch(0, entries(&[(2, 7)]), 3, day_at(3))
                .await
                .unwrap();
            let fold_2 = fold_of(&[(1, 7), (2, 7)]);
            let ApplyResult::Sealed(SealHandle { record: second, .. }) = s
                .apply_seal(ctx(7), 0, 2, fold_2, ATTESTER, RETRY_ID, 4, day_at(4))
                .await
                .unwrap()
            else {
                panic!("proposed")
            };
            assert_eq!(
                second,
                SealRecord {
                    f_fold: fold_2,
                    count: 2,
                    applied_height: 4,
                    seal_id: RETRY_ID,
                    ..first
                },
                "the new attempt is cut at its own height"
            );
            assert_eq!(
                s.attempt_of(&ctx(7), 0, &SEAL_ID).await.unwrap(),
                Some(first),
                "the first attempt is kept, not replaced"
            );
            assert_eq!(
                s.attempt_of(&ctx(7), 0, &RETRY_ID).await.unwrap(),
                Some(second)
            );
            assert_eq!(
                s.seal_of(&ctx(7), 0).await.unwrap(),
                Some(second),
                "the pool head is the latest proposal"
            );

            // The first attempt replays idempotently though the pool has grown past it, and the
            // replay does not move the head.
            let replay = s
                .apply_seal(ctx(7), 0, 1, fold_1, ATTESTER, SEAL_ID, 5, day_at(5))
                .await
                .unwrap();
            assert_eq!(
                replay,
                ApplyResult::Sealed(SealHandle {
                    ctx: ctx(7),
                    record: first
                })
            );
            assert_eq!(s.seal_of(&ctx(7), 0).await.unwrap(), Some(second));

            // A new attempt describing the pool as it was fails the count binding.
            let stale = s
                .apply_seal(ctx(7), 0, 1, fold_1, ATTESTER, [0x5F; 32], 6, day_at(6))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    stale,
                    ApplyError::Rejected(DedupError::SealCountMismatch { .. })
                ),
                "{stale:?}"
            );
            // The first attempt with the grown pool's aggregates mutates a proposed attempt.
            let mutated = s
                .apply_seal(ctx(7), 0, 2, fold_2, ATTESTER, SEAL_ID, 7, day_at(7))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    mutated,
                    ApplyError::Rejected(DedupError::SealConflict { .. })
                ),
                "{mutated:?}"
            );

            // Settlement chooses the FIRST attempt: the head becomes it, confirmed, and the pool
            // freezes.
            let ApplyResult::Sealed(SealHandle { record: chosen, .. }) =
                s.confirm_attempt(ctx(7), 0, SEAL_ID).await
            else {
                panic!("sealed")
            };
            assert_eq!(
                chosen,
                SealRecord {
                    state: SealState::Confirmed,
                    ..first
                }
            );
            assert_eq!(s.seal_of(&ctx(7), 0).await.unwrap(), Some(chosen));
            let frozen = s
                .apply_claim_batch(0, entries(&[(3, 7)]), 8, day_at(8))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    frozen,
                    ApplyError::Rejected(DedupError::ClaimAfterConfirm { .. })
                ),
                "{frozen:?}"
            );
            // The chosen attempt still replays; its sibling no longer does.
            let replay = s
                .apply_seal(ctx(7), 0, 1, fold_1, ATTESTER, SEAL_ID, 9, day_at(9))
                .await
                .unwrap();
            assert_eq!(
                replay,
                ApplyResult::Sealed(SealHandle {
                    ctx: ctx(7),
                    record: chosen
                })
            );
            let sibling = s
                .apply_seal(ctx(7), 0, 2, fold_2, ATTESTER, RETRY_ID, 10, day_at(10))
                .await
                .unwrap_err();
            assert!(
                matches!(
                    sibling,
                    ApplyError::Rejected(DedupError::SealConflict { .. })
                ),
                "{sibling:?}"
            );
        });
    }

    // A new attempt applied in a later seal bucket than the pool's head is written as its own
    // record in the current bucket, and the head is rewritten in the bucket that HOLDS it: the
    // lookup returns the first bucket with the key, so a head copy in the newer bucket would
    // never be read. Survives a restart the same way.
    #[test]
    fn a_new_attempt_moves_the_head_in_the_bucket_that_holds_it() {
        deterministic::Runner::default().start(|context| async move {
            const RETRY_ID: [u8; 32] = [0x5E; 32];
            let mut s = fresh(context.child("a"), "cb").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            let ApplyResult::Sealed(SealHandle { record: first, .. }) =
                seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap()
            else {
                panic!("proposed")
            };

            // Day 10 is seal epoch 1; the epoch-0 claim bucket is still live.
            let later = 10 * SECS_PER_DAY;
            s.apply_claim_batch(0, entries(&[(2, 7)]), later, day_at(later))
                .await
                .unwrap();
            let ApplyResult::Sealed(SealHandle { record: second, .. }) = s
                .apply_seal(
                    ctx(7),
                    0,
                    2,
                    fold_of(&[(1, 7), (2, 7)]),
                    ATTESTER,
                    RETRY_ID,
                    later + 1,
                    day_at(later + 1),
                )
                .await
                .unwrap()
            else {
                panic!("proposed")
            };
            assert_eq!(s.seal_of(&ctx(7), 0).await.unwrap(), Some(second));

            s.sync().await.unwrap();
            drop(s);
            let s = reopen(context.child("b"), "cb").await;
            assert_eq!(
                s.seal_of(&ctx(7), 0).await.unwrap(),
                Some(second),
                "the latest attempt is the head a restarted node reads"
            );
            assert_eq!(
                s.attempt_of(&ctx(7), 0, &SEAL_ID).await.unwrap(),
                Some(first)
            );
            assert_eq!(
                s.attempt_of(&ctx(7), 0, &RETRY_ID).await.unwrap(),
                Some(second)
            );
        });
    }

    // ClaimAfterConfirm freeze: a NEW claim under a CONFIRMED ctx is rejected, and the
    // rejection leaves state unchanged (the new F is not recorded).
    #[test]
    fn claim_after_seal_rejects_new_claim() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cf").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap();
            s.confirm(ctx(7), 0).await;
            let root_before = s.committed_root();

            let err = s
                .apply_claim_batch(0, entries(&[(2, 7)]), 3, day_at(3))
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::ClaimAfterConfirm { .. })
            ));
            assert_eq!(
                s.committed_root(),
                root_before,
                "a frozen claim must not mutate state"
            );
            assert!(
                s.is_claimed(0, &[2; 32]).await.unwrap().is_none(),
                "the frozen F was not recorded"
            );
        });
    }

    // An idempotent re-claim of the confirmed batch's own record stays allowed (replay-safe).
    #[test]
    fn claim_after_seal_allows_idempotent_reclaim() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "ci").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap();
            s.confirm(ctx(7), 0).await;
            let r = s
                .apply_claim_batch(0, entries(&[(1, 7)]), 3, day_at(3))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Idempotent
                }]),
                "re-claim of the confirmed set is a harmless Idempotent"
            );
        });
    }

    // A full-batch replay of a confirmed batch is a harmless no-op: every entry re-claims
    // Idempotent, nothing is rejected, and the committed root is unchanged.
    #[test]
    fn full_batch_replay_after_seal_is_harmless() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cr").await;
            s.apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 1, day_at(1))
                .await
                .unwrap();
            seal_own_fold(&mut s, ctx(7), 2, 2).await.unwrap();
            s.confirm(ctx(7), 0).await;
            let root_before = s.committed_root();
            let ApplyResult::Claims(o) = s
                .apply_claim_batch(0, entries(&[(1, 7), (2, 7)]), 3, day_at(3))
                .await
                .unwrap()
            else {
                panic!("claims")
            };
            assert!(
                o.iter().all(|o| o.status == ClaimStatus::Idempotent),
                "replay is all-idempotent"
            );
            assert_eq!(
                s.committed_root(),
                root_before,
                "replay must not change the root"
            );
        });
    }

    // A Duplicate under a CONFIRMED ctx (the F is held by ANOTHER cursor) is NOT frozen — it
    // is excluded as a Duplicate, exactly like a foreign winner (it adds nothing to the
    // confirmed pool).
    #[test]
    fn duplicate_under_confirmed_ctx_is_not_frozen() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cd").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap(); // ctx7 wins F1
            s.apply_claim_batch(0, entries(&[(2, 8)]), 2, day_at(2))
                .await
                .unwrap(); // ctx8 wins F2
            seal_own_fold(&mut s, ctx(8), 1, 3).await.unwrap();
            s.confirm(ctx(8), 0).await;
            // Claim F1 (held by ctx7) under the CONFIRMED ctx8 → Duplicate, not ClaimAfterConfirm.
            let r = s
                .apply_claim_batch(0, entries(&[(1, 8)]), 4, day_at(4))
                .await
                .unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Duplicate {
                        winning_ctx: ctx(7)
                    },
                }]),
                "a duplicate under a confirmed ctx is excluded as a duplicate, not frozen"
            );
        });
    }

    // The freeze is durable across the claim bucket's whole live window (honest dating):
    // mid-window a new claim under the confirmed ctx is frozen; once the bucket expires the
    // epoch guard (`ClaimEpochExpired`, checked before the freeze) covers the ctx. For an
    // honestly-dated batch the seal bucket co-expires with (never before) the claim bucket,
    // so the freeze never lifts while claims are still accepted.
    #[test]
    fn freeze_holds_across_the_claim_bucket_lifetime() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cw").await;
            s.apply_claim_batch(0, entries(&[(1, 7)]), 1, day_at(1))
                .await
                .unwrap();
            seal_own_fold(&mut s, ctx(7), 1, 2).await.unwrap();
            s.confirm(ctx(7), 0).await;

            // Day 20: epoch-0 claim bucket still live (expires day 27) → freeze still active.
            let err = s
                .apply_claim_batch(
                    0,
                    entries(&[(2, 7)]),
                    20 * SECS_PER_DAY,
                    day_at(20 * SECS_PER_DAY),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::Rejected(DedupError::ClaimAfterConfirm { .. })
                ),
                "mid-window the freeze must still reject a new claim, got {err:?}"
            );

            // Day 28: the bucket has expired → the epoch guard rejects first (freeze moot).
            let err = s
                .apply_claim_batch(
                    0,
                    entries(&[(2, 7)]),
                    28 * SECS_PER_DAY,
                    day_at(28 * SECS_PER_DAY),
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ApplyError::Rejected(DedupError::ClaimEpochExpired { .. })
                ),
                "past the window the epoch guard covers the ctx, got {err:?}"
            );
        });
    }
}
