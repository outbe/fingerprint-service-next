//! `DedupState` — the deterministic dedup state machine over a disk-resident
//! `freezer` store, composed **directly** (commonware-idiomatic: no app-defined
//! store trait, no in-memory mock — the state machine owns the storage primitives
//! and is generic over the runtime context `E`, and every async test runs on
//! `deterministic::Runner`).
//!
//! Shaped like `crate::management::ManagementState`: one deterministic transition
//! ([`apply`](DedupState::apply)) over the consensus-ordered command log, so every
//! honest node reaches a byte-identical committed root (`FR-11`/`FR-12`/`T-4`).
//! Time enters only as the explicit finalized `height` (`NFR-3`); the small
//! per-bucket accumulators are in `BTreeMap`s; the heavy claim set lives on
//! `freezer` (disk-resident, bounded RAM, one bucket per fs-epoch — `NFR-7`).

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU16, NonZeroUsize};

use commonware_codec::varint::UInt;
use commonware_codec::{EncodeSize, Error as CodecError, FixedSize, Read, ReadExt, Write};
use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{BufferPooler, Clock, Metrics, Storage};
use commonware_storage::freezer::{Checkpoint, Config as FreezerConfig, Freezer, Identifier};
use commonware_storage::metadata::{Config as MetadataConfig, Metadata};
use commonware_utils::sequence::{prefixed_u64::U64 as PrefixedU64, FixedBytes};

use fp_core::FpSuite;

use super::accumulator::{committed_root as fold_bucket_roots, BucketAccumulator, SumAccumulator};
use super::command::DedupCommand;
use super::context::LoaderContext;
use super::error::DedupError;
use super::value::{DedupValue, SealRecord};
use super::window::{epoch_of_day, is_expired, TimeAnchor};

/// The runtime context the store needs: storage + clock + metrics + a buffer pool
/// (for the freezer page cache). Buckets open on `child` contexts, so `Clone` is
/// not required. This is the commonware `Context` bundle plus `BufferPooler`.
pub trait StoreContext: Storage + Clock + Metrics + BufferPooler + Send + Sync + 'static {}
impl<T: Storage + Clock + Metrics + BufferPooler + Send + Sync + 'static> StoreContext for T {}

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
    Storage(String),
}

fn store_err(e: commonware_storage::freezer::Error) -> ApplyError {
    ApplyError::Storage(format!("freezer: {e}"))
}

fn meta_err(e: commonware_storage::metadata::Error) -> ApplyError {
    ApplyError::Storage(format!("dedup checkpoint metadata: {e}"))
}

fn runtime_err(e: commonware_runtime::Error) -> ApplyError {
    ApplyError::Storage(format!("dedup partition: {e}"))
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

fn ckpt_key(kind: u8, epoch: u32) -> CkptKey {
    PrefixedU64::new(kind, epoch as u64)
}

fn sidecar_key(id: u64) -> CkptKey {
    PrefixedU64::new(CKPT_SIDECAR, id)
}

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
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let version = u8::read(buf)?;
        let len: u64 = UInt::<u64>::read(buf)?.into();
        let len = usize::try_from(len).map_err(|_| CodecError::Invalid("SidecarRecord", "len"))?;
        if buf.remaining() < len {
            return Err(CodecError::Invalid("SidecarRecord", "body truncated"));
        }
        Ok(Self { version, body: buf.copy_to_bytes(len) })
    }
}

/// The one value type of the checkpoint metadata store, tagged so a value is self-describing
/// (commonware's `Metadata` decodes values positionally, with no access to the key).
///
/// Two shapes share the store so that a bucket checkpoint and an application
/// [`SidecarRecord`] land in ONE atomic commit. The [`CkptValue::Bucket`] arm stays
/// CONSTANT-WIDTH (`1 + BucketMeta::SIZE`), which is what keeps the per-block commit on
/// `Metadata`'s cheap in-place-overwrite branch; only a sidecar write (rare, by design) can
/// change a value's length and trigger a full-blob rewrite.
#[derive(Clone, PartialEq, Eq, Debug)]
enum CkptValue {
    /// A bucket's durable recovery record.
    Bucket(BucketMeta),
    /// An application record made durable in the same commit.
    Sidecar(SidecarRecord),
}

/// [`CkptValue`] wire tags — fixed (never renumber, or an existing store mis-decodes). Note
/// that the untagged, `BucketMeta`-only value shape that predates this enum is NOT readable:
/// both shapes only ever existed inside this unreleased change set, and a store written by one
/// of its intermediate commits must be wiped rather than migrated.
const CKPT_VALUE_BUCKET: u8 = 1;
const CKPT_VALUE_SIDECAR: u8 = 2;

impl CkptValue {
    /// The bucket record, or `None` for a sidecar value.
    fn bucket(&self) -> Option<BucketMeta> {
        match self {
            CkptValue::Bucket(m) => Some(*m),
            CkptValue::Sidecar(_) => None,
        }
    }

    /// The sidecar record, or `None` for a bucket value.
    fn sidecar(&self) -> Option<&SidecarRecord> {
        match self {
            CkptValue::Sidecar(r) => Some(r),
            CkptValue::Bucket(_) => None,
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
        }
    }
}

impl EncodeSize for CkptValue {
    fn encode_size(&self) -> usize {
        1 + match self {
            CkptValue::Bucket(m) => m.encode_size(),
            CkptValue::Sidecar(r) => r.encode_size(),
        }
    }
}

impl Read for CkptValue {
    type Cfg = ();
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        match u8::read(buf)? {
            CKPT_VALUE_BUCKET => Ok(CkptValue::Bucket(BucketMeta::read(buf)?)),
            CKPT_VALUE_SIDECAR => Ok(CkptValue::Sidecar(SidecarRecord::read(buf)?)),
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
            _ => Err(CodecError::Invalid("CkptValue", "unknown value tag (store written by a newer build)")),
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
    fn read_cfg(buf: &mut impl bytes::Buf, _: &()) -> Result<Self, CodecError> {
        let checkpoint = Checkpoint::read(buf)?;
        let acc_root = <[u8; 32]>::read(buf)?;
        let count = u64::read(buf)?;
        Ok(Self { checkpoint, acc_root, count })
    }
}

impl FixedSize for BucketMeta {
    const SIZE: usize = Checkpoint::SIZE + 32 + 8;
}

/// Freezer tuning + the partition-name prefix. Defaults are production-reasonable.
#[derive(Clone, Debug)]
pub struct DedupConfig {
    /// Height → day anchor for height-deterministic eviction (`ST-6`).
    pub anchor: TimeAnchor,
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
    pub fn new(anchor: TimeAnchor, base_partition: impl Into<String>) -> Self {
        Self {
            anchor,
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

/// What a successfully-applied command produced.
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

type ClaimFreezer<E> = Freezer<E, FixedBytes<32>, DedupValue>;
type SealFreezer<E> = Freezer<E, FixedBytes<32>, SealRecord>;

/// A live fs-epoch claim bucket: its disk-resident freezer + its in-memory
/// order-independent accumulator + entry count + a negative-cache bloom.
struct ClaimBucket<S: FpSuite, E: StoreContext> {
    freezer: ClaimFreezer<E>,
    acc: SumAccumulator<S>,
    count: u64,
    /// Finalized first-claims per batch cursor in this fs-epoch bucket — the
    /// epoch-scoped per-batch claim accounting the `Seal` count binding checks
    /// (`FR-3` weak form). Only a `Claimed` outcome increments (`Idempotent`
    /// re-claims and `Duplicate` losers do not), so the entry is the ctx's won
    /// pool size: O(1) per claim, no `C`, no amounts (`SEC-2`-clean). Dropped
    /// with the bucket, so eviction needs no separate sweep.
    claims_by_ctx: BTreeMap<LoaderContext, u64>,
    /// In-RAM Bloom over claimed `F`s: lets a FIRST claim skip the freezer dup-check `get`.
    bloom: ClaimBloom,
    /// Whether [`Self::bloom`] contains **every** `F` in [`Self::freezer`] (so an "absent" verdict
    /// is trustworthy). `true` for a bucket built from empty in this process (the bloom grows in
    /// lockstep with the freezer, exactly like `acc`); a recovery path that opens a bucket over
    /// pre-existing on-disk claims MUST leave this `false` until it rebuilds the bloom.
    bloom_sound: bool,
}

/// A per-bucket **negative cache** over claimed `F`s: a sound "absent" verdict (no false
/// negatives) lets a FIRST claim skip the freezer dup-check `get`. Swappable — like
/// [`BucketAccumulator`] — so a different construction (a counting filter, a cuckoo filter, or a
/// no-op for tests) can replace the default [`ClaimBloom`] without touching the state machine.
trait NegativeCache {
    /// A cache sized for a bucket: `log2_bits` = log2 of the bit capacity (larger ⇒ lower
    /// false-positive rate before it saturates). Implementations may clamp to a floor.
    fn new(log2_bits: u32) -> Self;
    /// Record that `f` is present. MUST be called for every claimed `F` so `contains` never
    /// yields a false negative.
    fn insert(&mut self, f: &[u8; 32]);
    /// Whether `f` MIGHT be present. `false` is a **proof of absence** (no false negatives); a
    /// `true` may be a false positive, so callers confirm against the authoritative store.
    fn contains(&self, f: &[u8; 32]) -> bool;
}

/// A fixed-size Bloom filter over 32-byte fingerprints — the default [`NegativeCache`]. `F` is
/// already a uniformly-distributed hash, so the `K` bit indices are sliced directly from disjoint
/// 4-byte lanes of `F` — no hash function needed. Fixed size ⇒ bounded RAM: as a bucket grows past
/// capacity the filter saturates and gracefully degrades to "always get" (still correct).
struct ClaimBloom {
    bits: Box<[u64]>,
    mask: u64,
}

impl ClaimBloom {
    /// Number of bit probes per key (uses `4·K = 24` of `F`'s 32 bytes).
    const K: usize = 6;

    /// The `i`-th bit index for `f` (a masked 4-byte lane).
    #[inline]
    fn bit(&self, f: &[u8; 32], i: usize) -> u64 {
        let o = i * 4;
        (u32::from_le_bytes([f[o], f[o + 1], f[o + 2], f[o + 3]]) as u64) & self.mask
    }
}

impl NegativeCache for ClaimBloom {
    /// A filter with `2^log2_bits` bits (rounded to `≥ 64`). 2^21 ≈ 256 KiB holds ~160k keys at
    /// <1% false-positive with `K=6`.
    fn new(log2_bits: u32) -> Self {
        let log2_bits = log2_bits.max(6);
        let words = 1usize << (log2_bits - 6);
        Self { bits: vec![0u64; words].into_boxed_slice(), mask: (1u64 << log2_bits) - 1 }
    }

    #[inline]
    fn insert(&mut self, f: &[u8; 32]) {
        for i in 0..Self::K {
            let b = self.bit(f, i);
            self.bits[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
    }

    #[inline]
    fn contains(&self, f: &[u8; 32]) -> bool {
        (0..Self::K).all(|i| {
            let b = self.bit(f, i);
            self.bits[(b >> 6) as usize] & (1u64 << (b & 63)) != 0
        })
    }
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
            MetadataConfig { partition: format!("{}_ckpt", cfg.base_partition), codec_config: () },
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
    /// the `ClaimAfterSeal` freeze, the idempotent-`Seal` arm and `SealConflict`.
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
                // Not a bucket (a `CKPT_SIDECAR` record, or a key a newer build wrote):
                // structurally inert here — its owner reads it by key.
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
            key_page_cache: CacheRef::from_pooler(&self.context, self.cfg.page_size, self.cfg.cache_pages),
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
                return Err(ApplyError::Storage(format!(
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
                )));
            }
        }
        for suffix in ["key", "val", "tbl"] {
            match self.context.remove(&format!("{b}_{kind}_{epoch}_{suffix}"), None).await {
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
    async fn partition_holding_data(&self, kind: &str, epoch: u32) -> Result<Option<String>, ApplyError> {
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
                let (_blob, len) = self.context.open(&partition, &name).await.map_err(runtime_err)?;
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
    /// authoritative store. REMAINING: `claims_by_ctx` is likewise not rebuilt (it is a
    /// variable-size map and would need its own per-epoch store), so a post-restart `Seal`
    /// for a pre-restart cursor sees an empty pool and is rejected `SealCountMismatch` —
    /// a loud liveness gap, not a silent dedup loss, tracked with the `PL-255` per-epoch
    /// count binding in docs/sealing-implementation-plan.md.
    pub async fn open_claim_bucket(&mut self, fs_epoch: u32) -> Result<(), ApplyError> {
        if self.claim_buckets.contains_key(&fs_epoch) {
            return Ok(());
        }
        let stored = self.ckpt.get(&ckpt_key(CKPT_CLAIM, fs_epoch)).and_then(CkptValue::bucket);
        if stored.is_none() {
            self.reset_bucket_partitions("claim", fs_epoch).await?;
        }
        let cfg = self.bucket_cfg("claim", fs_epoch);
        let child = self.context.child("dedup_claim").with_attribute("epoch", fs_epoch);
        let freezer = ClaimFreezer::<E>::init(child, cfg, stored.map(|m| m.checkpoint))
            .await
            .map_err(store_err)?;
        let (acc, count, bloom_sound) = match stored {
            Some(m) => {
                self.live_entries += m.count;
                (SumAccumulator::restore_from_bytes(&m.acc_root), m.count, false)
            }
            // A genuinely empty bucket: the bloom grows in lockstep with the freezer from
            // here, so an "absent" verdict is trustworthy and the fast path stays honest.
            None => (SumAccumulator::empty(), 0, true),
        };
        self.claim_buckets.insert(
            fs_epoch,
            ClaimBucket {
                freezer,
                acc,
                count,
                claims_by_ctx: BTreeMap::new(),
                bloom: ClaimBloom::new(self.cfg.bloom_log2_bits),
                bloom_sound,
            },
        );
        Ok(())
    }

    async fn open_seal_bucket(&mut self, seal_epoch: u32) -> Result<(), ApplyError> {
        if self.seal_buckets.contains_key(&seal_epoch) {
            return Ok(());
        }
        let stored = self.ckpt.get(&ckpt_key(CKPT_SEAL, seal_epoch)).and_then(CkptValue::bucket);
        if stored.is_none() {
            self.reset_bucket_partitions("seal", seal_epoch).await?;
        }
        let cfg = self.bucket_cfg("seal", seal_epoch);
        let child = self.context.child("dedup_seal").with_attribute("epoch", seal_epoch);
        let freezer = SealFreezer::<E>::init(child, cfg, stored.map(|m| m.checkpoint))
            .await
            .map_err(store_err)?;
        self.seal_buckets.insert(seal_epoch, freezer);
        self.seal_epochs.insert(seal_epoch);
        Ok(())
    }

    /// Apply one consensus-ordered command at finalized `height`. Deterministic: a
    /// rejection ([`ApplyError::Rejected`]) is produced identically on every node
    /// and leaves state unchanged; a duplicate claim is a normal per-entry outcome.
    pub async fn apply(&mut self, cmd: DedupCommand, height: u64) -> Result<ApplyResult, ApplyError> {
        let current_day = self.cfg.anchor.current_day(height);
        let result = match cmd {
            DedupCommand::ClaimBatch { fs_epoch, claims } => {
                if is_expired(fs_epoch, current_day) {
                    return Err(DedupError::ClaimEpochExpired { fs_epoch, current_day }.into());
                }
                self.open_claim_bucket(fs_epoch).await?;

                // ClaimAfterSeal freeze: a SEALED batch's claim set is immutable, so a NEW
                // first-claim under a sealed ctx is rejected. Done BEFORE the mutation loop
                // so the rejection leaves state unchanged. Idempotent re-claims (the F is
                // already claimed under this ctx) and Duplicates (the F is held by another
                // cursor) are not new claims — they add nothing to the sealed pool — so a
                // full replay of a sealed batch passes as harmless no-ops. Cost on the common
                // unsealed path: one `seal_lookup` per DISTINCT ctx (usually one), and no
                // freezer probe; the per-entry freezer probe runs only under a sealed ctx.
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
                {
                    let mut sealed_ctxs = BTreeSet::new();
                    let mut checked = BTreeSet::new();
                    for entry in &claims {
                        if checked.insert(entry.ctx) && self.seal_lookup(&entry.ctx).await?.is_some() {
                            sealed_ctxs.insert(entry.ctx);
                        }
                    }
                    if !sealed_ctxs.is_empty() {
                        let bucket = self.claim_buckets.get(&fs_epoch).expect("just opened");
                        for entry in &claims {
                            if sealed_ctxs.contains(&entry.ctx) {
                                let key = FixedBytes::new(entry.f);
                                // A brand-new (would-be-`Claimed`) F under a sealed ctx is frozen.
                                if bucket.freezer.get(Identifier::Key(&key)).await.map_err(store_err)?.is_none() {
                                    return Err(DedupError::ClaimAfterSeal { ctx: entry.ctx }.into());
                                }
                            }
                        }
                    }
                }

                let mut outcomes = Vec::with_capacity(claims.len());
                for entry in claims {
                    let key = FixedBytes::new(entry.f);
                    let bucket = self.claim_buckets.get_mut(&fs_epoch).expect("just opened");
                    // Bloom fast-path: a *sound* bloom that reports the F absent is authoritative
                    // (Bloom filters have no false negatives), so we skip the freezer dup-check
                    // `get` entirely — the common FIRST-claim case, ~40µs/claim saved (profiled).
                    // A "maybe" (or an unsound bloom, i.e. a bucket that recovered on-disk claims
                    // its in-RAM bloom hasn't been rebuilt from — see `open_claim_bucket`) falls
                    // back to the freezer, so the outcome is *always* decided by the true on-disk
                    // state. Intra-batch duplicates need no special handling: a Claimed F is
                    // inserted into the bloom immediately, so a later same-F entry reports "maybe"
                    // → `get` → sees its just-written value → Idempotent/Duplicate.
                    let existing = if bucket.bloom_sound && !bucket.bloom.contains(&entry.f) {
                        None
                    } else {
                        bucket.freezer.get(Identifier::Key(&key)).await.map_err(store_err)?
                    };
                    let status = match existing {
                        None => {
                            bucket
                                .freezer
                                .put(key, DedupValue::claimed(entry.ctx, height))
                                .await
                                .map_err(store_err)?;
                            bucket.bloom.insert(&entry.f);
                            bucket.acc.add(&entry.f, &entry.ctx);
                            bucket.count += 1;
                            *bucket.claims_by_ctx.entry(entry.ctx).or_insert(0) += 1;
                            self.live_entries += 1;
                            ClaimStatus::Claimed
                        }
                        Some(v) if v.ctx == entry.ctx => ClaimStatus::Idempotent,
                        Some(v) => ClaimStatus::Duplicate { winning_ctx: v.ctx },
                    };
                    outcomes.push(ClaimOutcome { f: entry.f, status });
                }
                ApplyResult::Claims(outcomes)
            }
            DedupCommand::Seal { ctx, cfold, total_c, count } => {
                let record = SealRecord { cfold, total_c, count, applied_height: height };
                match self.seal_lookup(&ctx).await? {
                    Some(existing)
                        if existing.cfold == cfold
                            && existing.total_c == total_c
                            && existing.count == count =>
                    {
                        ApplyResult::Sealed(SealHandle { ctx, record: existing })
                    }
                    Some(_) => return Err(DedupError::SealConflict { ctx }.into()),
                    None => {
                        // Count binding (`FR-3` weak form, the settled check 3):
                        // `count == n_claims(ctx, fs_epoch)` — keyed by `(ctx, fs_epoch)` for the
                        // batch's SINGLE epoch, never ctx alone. `Seal` carries no fs_epoch on the
                        // wire in I0, so the epoch is not named; we bind `count` to the ctx's one
                        // live `(ctx, fs_epoch)` pool and require there to be EXACTLY one. This
                        // fails closed on ambiguity: a ctx present in ≥2 live epoch buckets is
                        // rejected outright, because (a) a conforming batch has one worldwide day ⇒
                        // one epoch (the settled "an attempt never spans epochs"), so ≥2 pools is a
                        // malformed cross-epoch batch, and (b) matching *some* pool among several
                        // would let a seal substitute a foreign epoch's count for its own — with no
                        // `f_fold` recheck yet (phase 3), `count` is the only binding to the claim
                        // set, so an over- or under-count would carry phantom/dropped records into
                        // settlement. Only `Claimed` outcomes populate a pool (a live pool is thus
                        // always ≥1), so "exactly one pool equal to count" also subsumes FR-3's
                        // claimed/clean and nonzero checks: a ctx whose every record lost to another
                        // batch, or sealed before any claim, or whose pool has evicted, has zero live
                        // pools → rejected. Phase 3's `ProposeSeal` carries `worldwide_day` under
                        // `bdp_sig`, naming the epoch, and supersedes this with the exact per-epoch
                        // lookup (including the rollover overlap this conservatively rejects). Checked
                        // only here — the idempotent-replay arm above answers first, so a re-delivered
                        // `Seal` stays a no-op even after its claim buckets evict.
                        let mut live_pools: u32 = 0;
                        let mut pool: u64 = 0;
                        let mut total: u64 = 0;
                        for b in self.claim_buckets.values() {
                            if let Some(&p) = b.claims_by_ctx.get(&ctx) {
                                live_pools += 1;
                                pool = p;
                                total = total.saturating_add(p);
                            }
                        }
                        if live_pools != 1 || pool != count {
                            // `total` (first-claims across every live epoch pool) is a diagnostic;
                            // the binding compares against a single pool, never the sum.
                            return Err(DedupError::SealCountMismatch { ctx, declared: count, counted: total }.into());
                        }
                        let seal_epoch = epoch_of_day(current_day);
                        self.open_seal_bucket(seal_epoch).await?;
                        let key = FixedBytes::new(*ctx.as_bytes());
                        self.seal_buckets
                            .get_mut(&seal_epoch)
                            .expect("just opened")
                            .put(key, record)
                            .await
                            .map_err(store_err)?;
                        ApplyResult::Sealed(SealHandle { ctx, record })
                    }
                }
            }
            DedupCommand::Evict { fs_epoch } => {
                if !is_expired(fs_epoch, current_day) {
                    return Err(DedupError::EvictNotExpired { fs_epoch }.into());
                }
                self.drop_claim_bucket(fs_epoch).await?;
                ApplyResult::Evicted { fs_epoch }
            }
        };
        self.advance_height(height);
        Ok(result)
    }

    /// Height-driven auto-eviction (`ST-6`): drop every live claim/seal bucket past
    /// its retention window at `height` — same buckets, same height, every node
    /// (`NFR-5`). Returns the evicted claim buckets.
    pub async fn evict_expired(&mut self, height: u64) -> Result<Vec<u32>, ApplyError> {
        let current_day = self.cfg.anchor.current_day(height);
        let expired: Vec<u32> =
            self.claim_buckets.keys().copied().filter(|e| is_expired(*e, current_day)).collect();
        for e in &expired {
            self.drop_claim_bucket(*e).await?;
        }
        let expired_seals: Vec<u32> =
            self.seal_epochs.iter().copied().filter(|e| is_expired(*e, current_day)).collect();
        for e in &expired_seals {
            if let Some(fz) = self.seal_buckets.remove(e) {
                // Retire the key BEFORE the destroy — see `drop_claim_bucket`.
                self.ckpt.remove(&ckpt_key(CKPT_SEAL, *e));
                self.ckpt.sync().await.map_err(meta_err)?;
                fz.destroy().await.map_err(store_err)?;
            }
            self.seal_epochs.remove(e);
        }
        self.advance_height(height);
        Ok(expired)
    }

    async fn seal_lookup(&self, ctx: &LoaderContext) -> Result<Option<SealRecord>, ApplyError> {
        let key = FixedBytes::new(*ctx.as_bytes());
        for fz in self.seal_buckets.values() {
            if let Some(r) = fz.get(Identifier::Key(&key)).await.map_err(store_err)? {
                return Ok(Some(r));
            }
        }
        Ok(None)
    }

    async fn drop_claim_bucket(&mut self, fs_epoch: u32) -> Result<(), ApplyError> {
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
            self.ckpt.sync().await.map_err(meta_err)?;
            bucket.freezer.destroy().await.map_err(store_err)?;
        }
        Ok(())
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

    /// The per-bucket root (L2 read / snapshot verification), or `None` if empty.
    pub fn bucket_root(&self, fs_epoch: u32) -> Option<[u8; 32]> {
        self.claim_buckets.get(&fs_epoch).map(|b| b.acc.root_bytes())
    }

    /// Whether `(fs_epoch, F)` is claimed, and under which cursor (`FR-16` read).
    pub async fn is_claimed(&self, fs_epoch: u32, f: &[u8; 32]) -> Result<Option<DedupValue>, ApplyError> {
        match self.claim_buckets.get(&fs_epoch) {
            None => Ok(None),
            Some(bucket) => {
                let key = FixedBytes::new(*f);
                bucket.freezer.get(Identifier::Key(&key)).await.map_err(store_err)
            }
        }
    }

    /// The sealed record for a batch cursor, if sealed (`FR-16` read).
    pub async fn seal_of(&self, ctx: &LoaderContext) -> Result<Option<SealRecord>, ApplyError> {
        self.seal_lookup(ctx).await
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

    /// Whether a durable checkpoint key exists for a bucket (test guard on the
    /// remove-before-destroy eviction ordering).
    #[cfg(test)]
    pub(crate) fn has_checkpoint(&self, kind: u8, epoch: u32) -> bool {
        self.ckpt.get(&ckpt_key(kind, epoch)).is_some()
    }

    /// Sync the freezers WITHOUT committing the checkpoint set — the crash window between
    /// the freezer fsyncs and the metadata commit inside [`Self::sync`].
    #[cfg(test)]
    pub(crate) async fn sync_freezers_only(&mut self) -> Result<(), ApplyError> {
        for bucket in self.claim_buckets.values_mut() {
            bucket.freezer.sync().await.map_err(store_err)?;
        }
        for fz in self.seal_buckets.values_mut() {
            fz.sync().await.map_err(store_err)?;
        }
        Ok(())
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
    pub async fn sync(&mut self) -> Result<(), ApplyError> {
        // Split the borrow: `Metadata::put` needs `&mut ckpt` while the loops hold the
        // bucket maps.
        let Self { claim_buckets, seal_buckets, ckpt, .. } = self;
        for (epoch, bucket) in claim_buckets.iter_mut() {
            let checkpoint = bucket.freezer.sync().await.map_err(store_err)?;
            // The checkpoint and the sidecars it implies go into ONE atomic commit — see
            // `BucketMeta`.
            ckpt.put(
                ckpt_key(CKPT_CLAIM, *epoch),
                CkptValue::Bucket(BucketMeta {
                    checkpoint,
                    acc_root: bucket.acc.root_bytes(),
                    count: bucket.count,
                }),
            );
        }
        for (epoch, fz) in seal_buckets.iter_mut() {
            let checkpoint = fz.sync().await.map_err(store_err)?;
            ckpt.put(
                ckpt_key(CKPT_SEAL, *epoch),
                CkptValue::Bucket(BucketMeta { checkpoint, acc_root: [0u8; 32], count: 0 }),
            );
        }
        ckpt.sync().await.map_err(meta_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dedup::command::ClaimEntry;
    use commonware_runtime::{deterministic, Runner, Supervisor};

    type St = DedupState<fp_core::PsoFpV1, deterministic::Context>;

    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }

    fn claim(fs_epoch: u32, entries: &[(u8, u8)]) -> DedupCommand {
        DedupCommand::ClaimBatch {
            fs_epoch,
            claims: entries.iter().map(|(f, c)| ClaimEntry::new([*f; 32], ctx(*c))).collect(),
        }
    }

    async fn fresh(context: deterministic::Context, tag: &'static str) -> St {
        DedupState::init(context, DedupConfig::new(TimeAnchor::new(0, 1), tag)).await.unwrap()
    }

    /// Re-open a store over the SAME partitions and recover it — a process restart of a node
    /// whose block source has never acked a block (resume height 0).
    async fn reopen(context: deterministic::Context, tag: &'static str) -> St {
        reopen_at(context, tag, 0).await
    }

    /// [`reopen`] for a node whose block source resumes at `resume_height` — the restart of a
    /// node that HAS acked blocks, which will therefore never see them again.
    async fn reopen_at(context: deterministic::Context, tag: &'static str, resume_height: u64) -> St {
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
                let r = s.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
                assert_eq!(
                    r,
                    ApplyResult::Claims(vec![ClaimOutcome { f: [1; 32], status: ClaimStatus::Claimed }])
                );
                s.sync().await.unwrap();
            } // drop: the "crash"

            let mut s = fresh(context.child("r2"), "rst").await;
            s.open_claim_bucket(0).await.unwrap();
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_some(),
                "the pre-restart claim must still be readable"
            );
            let r = s.apply(claim(0, &[(1, 20)]), 2).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Duplicate { winning_ctx: ctx(10) },
                }]),
                "a pre-restart F must lose to its original cursor, never be re-claimed"
            );
            assert_eq!(
                s.bloom_sound(0),
                Some(false),
                "a recovered bucket's empty bloom does not cover its freezer — every lookup \
                 must fall through to the authoritative store"
            );
            assert_eq!(s.live_entries(), 1, "the recovered count is restored, not reset");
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
            s.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            s.sync().await.unwrap();
            let live = s.ckpt.get(&ckpt_key(CKPT_CLAIM, 0)).and_then(CkptValue::bucket).expect("committed");
            for m in [live, BucketMeta { checkpoint: live.checkpoint, acc_root: [0; 32], count: 0 }] {
                assert_eq!(m.encode_size(), BucketMeta::SIZE, "encoded width must not vary");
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
                s.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
                s.stage_sidecar(7, SidecarRecord { version: 1, body: bytes::Bytes::from_static(b"hello") });
                s.sync().await.unwrap();
            }
            let s = fresh(context.child("sc2"), "sc").await;
            let record = s.sidecar(7).expect("the sidecar survived the restart");
            assert_eq!(record.version, 1);
            assert_eq!(record.body.as_ref(), b"hello");
            assert!(s.sidecar(8).is_none(), "an unwritten sidecar id is absent, not defaulted");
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
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            s.apply(claim(1, &[(2, 8)]), 2).await.unwrap();
            s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 3)
                .await
                .unwrap();
            s.sync().await.unwrap();

            let side: Metadata<_, CkptKey, CkptValue> = Metadata::init(
                context.child("side"),
                MetadataConfig { partition: "ck_ckpt".into(), codec_config: () },
            )
            .await
            .unwrap();
            assert!(side.get(&ckpt_key(CKPT_CLAIM, 0)).is_some(), "claim epoch 0 committed");
            assert!(side.get(&ckpt_key(CKPT_CLAIM, 1)).is_some(), "claim epoch 1 committed");
            assert!(side.get(&ckpt_key(CKPT_SEAL, 0)).is_some(), "seal epoch 0 committed");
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
            a.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            a.sync().await.unwrap();
            a.apply(claim(0, &[(2, 8)]), 2).await.unwrap();
            a.sync().await.unwrap();
            let reference_root = a.committed_root();

            // Crashed run: block 2's freezer writes are fsynced, its checkpoint is not.
            {
                let mut b = fresh(context.child("w2b"), "w2b").await;
                b.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
                b.sync().await.unwrap();
                b.apply(claim(0, &[(2, 8)]), 2).await.unwrap();
                b.sync_freezers_only().await.unwrap();
            }

            let mut b = reopen(context.child("w2c"), "w2b").await;
            assert!(
                b.is_claimed(0, &[2; 32]).await.unwrap().is_none(),
                "an un-committed block's claims must be rewound, not half-kept"
            );
            // Consensus never acked block 2, so it is re-delivered.
            let r = b.apply(claim(0, &[(2, 8)]), 2).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome { f: [2; 32], status: ClaimStatus::Claimed }])
            );
            b.sync().await.unwrap();
            assert_eq!(b.committed_root(), reference_root, "replay must reproduce the exact root");
            assert_eq!(b.live_entries(), 2);
        });
    }

    // Crash window: the checkpoint is durable at height H but marshal's ack cursor is still
    // H-1, so consensus replays H over a freezer that already holds it. Every claim must
    // take the (mutation-free) Idempotent arm and NOTHING may move — which only holds
    // because `acc`/`count` were restored from the SAME atomic commit as the checkpoint.
    #[test]
    fn replay_after_checkpoint_commit_is_a_pure_no_op() {
        deterministic::Runner::default().start(|context| async move {
            let (root_before, entries_before) = {
                let mut s = fresh(context.child("w1a"), "w1").await;
                s.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
                s.apply(claim(0, &[(3, 8)]), 2).await.unwrap();
                s.sync().await.unwrap();
                (s.committed_root(), s.live_entries())
            };

            let mut s = reopen(context.child("w1b"), "w1").await;
            assert_eq!(s.committed_root(), root_before, "the restored root matches the checkpoint");
            assert_eq!(s.live_entries(), entries_before);

            let ApplyResult::Claims(o) = s.apply(claim(0, &[(3, 8)]), 2).await.unwrap() else {
                panic!("claims")
            };
            assert!(o.iter().all(|o| o.status == ClaimStatus::Idempotent), "replay is idempotent");
            assert_eq!(s.committed_root(), root_before, "a replayed block must not move the root");
            assert_eq!(s.live_entries(), entries_before);
        });
    }

    // Root stability across a restart: the same ordered log yields a byte-identical
    // committed root whether or not the store was dropped and reopened mid-log. The
    // strongest single signal that the freezer and its restored sidecars agree.
    #[test]
    fn committed_root_is_stable_across_a_restart() {
        deterministic::Runner::default().start(|context| async move {
            let mut a = fresh(context.child("rsa"), "rsa").await;
            a.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
            a.apply(claim(1, &[(3, 8)]), 2).await.unwrap();
            a.apply(claim(0, &[(4, 9)]), 3).await.unwrap();
            a.sync().await.unwrap();

            {
                let mut b = fresh(context.child("rsb"), "rsb").await;
                b.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
                b.apply(claim(1, &[(3, 8)]), 2).await.unwrap();
                b.sync().await.unwrap();
            }
            let mut b = reopen(context.child("rsc"), "rsb").await;
            b.apply(claim(0, &[(4, 9)]), 3).await.unwrap();
            b.sync().await.unwrap();

            assert_eq!(a.committed_root(), b.committed_root());
            assert_eq!(a.live_entries(), b.live_entries());
        });
    }

    // Multi-bucket atomicity: three live fs-epochs all recover to the same committed point.
    #[test]
    fn every_live_bucket_recovers_together() {
        deterministic::Runner::default().start(|context| async move {
            let (roots, root) = {
                let mut s = fresh(context.child("mba"), "mb").await;
                for e in 0..3u32 {
                    s.apply(claim(e, &[(e as u8 + 1, 7)]), 1).await.unwrap();
                }
                s.sync().await.unwrap();
                ((0..3u32).map(|e| s.bucket_root(e)).collect::<Vec<_>>(), s.committed_root())
            };

            let s = reopen(context.child("mbb"), "mb").await;
            assert_eq!((0..3u32).map(|e| s.bucket_root(e)).collect::<Vec<_>>(), roots);
            assert_eq!(s.committed_root(), root);
            for e in 0..3u32 {
                assert!(s.is_claimed(e, &[e as u8 + 1; 32]).await.unwrap().is_some());
            }
        });
    }

    // Seal state survives a restart: the record is readable, the ClaimAfterSeal freeze is
    // still armed, and a conflicting re-seal is still caught. All three go silently inert
    // if `recover()` leaves `seal_buckets` empty.
    #[test]
    fn restart_preserves_seal_records_and_their_guards() {
        deterministic::Runner::default().start(|context| async move {
            {
                let mut s = fresh(context.child("sr1"), "sr").await;
                s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
                s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 2)
                    .await
                    .unwrap();
                s.sync().await.unwrap();
            }

            let mut s = reopen(context.child("sr2"), "sr").await;
            let rec = s.seal_of(&ctx(7)).await.unwrap().expect("the seal record survives");
            assert_eq!(rec.count, 1);

            let err = s.apply(claim(0, &[(2, 7)]), 3).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::ClaimAfterSeal { .. })),
                "the freeze must survive the restart, got {err:?}"
            );

            let conflict = DedupCommand::Seal { ctx: ctx(7), cfold: [9; 32], total_c: [2; 32], count: 1 };
            let err = s.apply(conflict, 4).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::SealConflict { .. })),
                "equivocation detection must survive the restart, got {err:?}"
            );

            // The identical re-seal is still answered from the store (idempotent replay).
            let replay = s
                .apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 5)
                .await
                .unwrap();
            assert!(matches!(replay, ApplyResult::Sealed(SealHandle { record, .. }) if record == rec));
        });
    }

    // Eviction retires the checkpoint key BEFORE destroying the partitions, so a restart
    // after an evict finds no key naming deleted partitions (which is unrecoverable: the
    // 2026.5 freezer asserts, it does not error).
    #[test]
    fn eviction_retires_the_checkpoint_before_the_destroy() {
        deterministic::Runner::default().start(|context| async move {
            use crate::dedup::window::SECS_PER_DAY;
            {
                let mut s = fresh(context.child("ev1"), "ev").await;
                s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
                s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 2)
                    .await
                    .unwrap();
                s.sync().await.unwrap();
                assert!(s.has_checkpoint(CKPT_CLAIM, 0) && s.has_checkpoint(CKPT_SEAL, 0));

                assert_eq!(s.evict_expired(28 * SECS_PER_DAY).await.unwrap(), vec![0]);
                assert!(!s.has_checkpoint(CKPT_CLAIM, 0), "the evicted claim key is retired");
                assert!(!s.has_checkpoint(CKPT_SEAL, 0), "the evicted seal key is retired");
                s.sync().await.unwrap();
            }

            let mut s = reopen(context.child("ev2"), "ev").await;
            assert!(s.bucket_root(0).is_none(), "an evicted bucket must not come back");
            assert_eq!(s.live_entries(), 0);
            // A fresh epoch still works over the same store.
            let r = s.apply(claim(4, &[(5, 7)]), 28 * SECS_PER_DAY + 1).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome { f: [5; 32], status: ClaimStatus::Claimed }])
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
                s.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
                s.sync_freezers_only().await.unwrap();
            }

            let mut s = reopen(context.child("nc2"), "nc").await;
            assert!(s.bucket_root(0).is_none(), "no checkpoint ⇒ no recovered bucket");
            // Open it explicitly: the freezer itself must come back EMPTY. This is the
            // assertion that discriminates a wipe from a 2026.5 scan-recovery — the claim
            // path below would report `Claimed` either way, but only a genuinely empty
            // freezer keeps `acc` in step with its contents.
            s.open_claim_bucket(0).await.unwrap();
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_none(),
                "un-checkpointed bytes must be discarded, not scan-recovered"
            );
            let r = s.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![
                    ClaimOutcome { f: [1; 32], status: ClaimStatus::Claimed },
                    ClaimOutcome { f: [2; 32], status: ClaimStatus::Claimed },
                ]),
                "the replayed block must re-claim from empty, not find orphaned bytes"
            );
            assert_eq!(s.live_entries(), 2);
            assert_eq!(s.bloom_sound(0), Some(true), "a genuinely empty bucket keeps its fast path");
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
                s.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
                s.sync().await.unwrap();
            }
            // …then the checkpoint metadata partition is lost (a bad disk, a stray `rm`, a
            // half-restored backup). Every BucketMeta goes with it.
            context.remove("ml_ckpt", None).await.unwrap();

            // Restart. Marshal acked block 1, so it resumes at 2 and will never deliver 1 again.
            let mut s = reopen_at(context.child("ml2"), "ml", 2).await;
            assert!(s.bucket_root(0).is_none(), "the lost metadata leaves recover() with no buckets");

            // The loss surfaces where the damage would be done: the first open of a bucket whose
            // bytes no checkpoint vouches for.
            let err = s.open_claim_bucket(0).await.unwrap_err();
            let ApplyError::Storage(msg) = err else {
                panic!("a lost checkpoint is a local storage fault (halt), not a rejection: {err:?}")
            };
            assert!(msg.contains("ml_claim_0_"), "the message must name the partition: {msg}");
            assert!(msg.contains("ml_ckpt"), "…and the metadata partition to restore: {msg}");
            assert!(msg.contains("height 2"), "…and the resume height that proves the ack: {msg}");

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
            let mut s = reopen_at(context.child("ml3"), "ml", 2).await;
            assert!(matches!(s.open_claim_bucket(0).await, Err(ApplyError::Storage(_))));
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
                s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
                s.sync().await.unwrap();
            }

            // Restart with the checkpoint metadata INTACT and blocks already acked.
            let mut s = reopen_at(context.child("nn2"), "nn", 2).await;
            assert!(s.bucket_root(0).is_some(), "the checkpointed bucket recovers");
            assert!(
                s.is_claimed(0, &[1; 32]).await.unwrap().is_some(),
                "and its acked claims are readable"
            );

            // A fingerprint for an fs-epoch this store has never seen: no partitions, no
            // BucketMeta, non-zero resume height — the case the guard must let through.
            let r = s.apply(claim(1, &[(5, 7)]), 2).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome { f: [5; 32], status: ClaimStatus::Claimed }])
            );
            assert_eq!(s.bloom_sound(1), Some(true), "a genuinely new bucket keeps its fast path");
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
                s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
                s.sync().await.unwrap();
                s.open_claim_bucket(1).await.unwrap();
            }

            // Epoch 1's `tbl` now holds the skeleton with no `BucketMeta` behind it.
            let mut s = reopen_at(context.child("op2"), "op", 2).await;
            let r = s.apply(claim(1, &[(9, 7)]), 2).await;
            assert!(
                r.is_ok(),
                "an opened-but-never-synced bucket is crash debris, not lost metadata: {:?}",
                r.err()
            );
            assert_eq!(
                r.unwrap(),
                ApplyResult::Claims(vec![ClaimOutcome { f: [9; 32], status: ClaimStatus::Claimed }]),
                "the replayed block re-claims from empty"
            );
            // And epoch 0's real claims were not touched by that self-heal.
            assert!(s.is_claimed(0, &[1; 32]).await.unwrap().is_some(), "epoch 0 survives intact");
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
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            s.sync().await.unwrap();
            s.sync().await.unwrap();
            let dump = metrics.encode();
            let rewrites = metric(&dump, "fx_dedup_ckpt_sync_rewrites_total");
            let overwrites = metric(&dump, "fx_dedup_ckpt_sync_overwrites_total");

            // Further blocks touch the same key set only.
            for h in 2..=5u64 {
                s.apply(claim(0, &[(h as u8 + 10, 7)]), h).await.unwrap();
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
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            assert_eq!(s.bloom_sound(0), Some(true));
            assert!(!s.has_checkpoint(CKPT_CLAIM, 0), "nothing is durable before sync");
            s.sync().await.unwrap();
            assert!(s.has_checkpoint(CKPT_CLAIM, 0));
        });
    }

    // T-1 (duplicate) + T-2 (idempotent, no state change).
    #[test]
    fn dedup_rule_duplicate_and_idempotent() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "a").await;
            let r = s.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            assert_eq!(r, ApplyResult::Claims(vec![ClaimOutcome { f: [1; 32], status: ClaimStatus::Claimed }]));

            let r = s.apply(claim(0, &[(1, 20)]), 2).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Duplicate { winning_ctx: ctx(10) },
                }])
            );

            let root_before = s.committed_root();
            let r = s.apply(claim(0, &[(1, 10)]), 3).await.unwrap();
            assert_eq!(r, ApplyResult::Claims(vec![ClaimOutcome { f: [1; 32], status: ClaimStatus::Idempotent }]));
            assert_eq!(s.committed_root(), root_before, "idempotent replay must not change the root");
        });
    }

    // The bloom fast-path decides FIRST / DUPLICATE / IDEMPOTENT — including a same-F-twice
    // intra-batch entry — identically to the freezer, across varied fingerprints.
    #[test]
    fn bloom_fast_path_matches_freezer_outcomes() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("bl"), "bl").await;
            // 200 distinct F's, all FIRST (each hits the bloom-absent skip path).
            let first: Vec<ClaimEntry> = (0..200u32).map(|i| ClaimEntry::new(fbytes(i), ctx(1))).collect();
            let ApplyResult::Claims(o) = s.apply(DedupCommand::ClaimBatch { fs_epoch: 0, claims: first }, 1).await.unwrap()
            else {
                panic!("claims")
            };
            assert!(o.iter().all(|o| o.status == ClaimStatus::Claimed), "all 200 are FIRST");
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
            let ApplyResult::Claims(o) = s.apply(DedupCommand::ClaimBatch { fs_epoch: 0, claims: batch }, 2).await.unwrap()
            else {
                panic!("claims")
            };
            assert_eq!(o[0].status, ClaimStatus::Idempotent);
            assert_eq!(o[1].status, ClaimStatus::Duplicate { winning_ctx: ctx(1) });
            assert_eq!(o[2].status, ClaimStatus::Claimed);
            assert_eq!(o[3].status, ClaimStatus::Idempotent);
            assert_eq!(o[4].status, ClaimStatus::Duplicate { winning_ctx: ctx(2) });
            assert_ne!(s.committed_root(), root_after_first, "the one new F changed the root");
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
        assert!(keys.iter().all(|k| b.contains(k)), "every inserted key must report present");
    }

    // T-4: same ordered log, different batchings → identical committed root.
    #[test]
    fn same_log_different_batching_yields_identical_root() {
        deterministic::Runner::default().start(|context| async move {
            let mut a = fresh(context.child("a"), "aa").await;
            a.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            a.apply(claim(0, &[(2, 10)]), 2).await.unwrap();

            let mut b = fresh(context.child("b"), "bb").await;
            b.apply(claim(0, &[(2, 10), (1, 10)]), 1).await.unwrap();

            assert_eq!(a.committed_root(), b.committed_root());
        });
    }

    // T-5: a divergent applied set → mismatching committed root.
    #[test]
    fn divergent_state_produces_mismatching_root() {
        deterministic::Runner::default().start(|context| async move {
            let mut honest = fresh(context.child("a"), "ha").await;
            honest.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            let mut tampered = fresh(context.child("b"), "tb").await;
            tampered.apply(claim(0, &[(9, 10)]), 1).await.unwrap();
            assert_ne!(honest.committed_root(), tampered.committed_root());
        });
    }

    // T-8: height-driven eviction drops an expired bucket; premature evict rejected.
    #[test]
    fn height_driven_eviction() {
        deterministic::Runner::default().start(|context| async move {
            use crate::dedup::window::SECS_PER_DAY;
            let mut s = fresh(context.child("a"), "ea").await;
            s.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            assert!(s.bucket_root(0).is_some());

            // Premature explicit evict (epoch 0 not expired at day 0) → rejected.
            let err = s.apply(DedupCommand::Evict { fs_epoch: 0 }, 2).await.unwrap_err();
            assert!(matches!(err, ApplyError::Rejected(DedupError::EvictNotExpired { fs_epoch: 0 })));

            // Advance past day 27 → epoch 0 expired → auto-evicted.
            let evicted = s.evict_expired(28 * SECS_PER_DAY).await.unwrap();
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
            s.apply(claim(0, &[(1, 7), (2, 7), (3, 7)]), 1).await.unwrap();
            let seal = DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 3 };
            let r1 = s.apply(seal.clone(), 2).await.unwrap();
            let r2 = s.apply(seal, 3).await.unwrap();
            assert_eq!(r1, r2, "idempotent re-seal");

            // A conflicting re-seal (different aggregates) is a SealConflict even when its count
            // ALSO mismatches the pool — the equivocation signal is checked before the count
            // binding and must not be masked as a benign SealCountMismatch (`FR-5`/`SEC-3`).
            let conflict = DedupCommand::Seal { ctx: ctx(7), cfold: [9; 32], total_c: [2; 32], count: 2 };
            let err = s.apply(conflict, 4).await.unwrap_err();
            assert!(matches!(err, ApplyError::Rejected(DedupError::SealConflict { .. })));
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
            let err = s
                .apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 3 }, 1)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 3, counted: 0, .. })
            ));

            // A zero-count seal is rejected as well (no live pool is ever 0 to match it).
            let err = s
                .apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 0 }, 2)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 0, counted: 0, .. })
            ));

            // The rejections recorded nothing: after the claims, the same seal succeeds.
            s.apply(claim(0, &[(1, 7), (2, 7), (3, 7)]), 3).await.unwrap();
            let sealed = s
                .apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 3 }, 4)
                .await
                .unwrap();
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
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            s.apply(claim(0, &[(1, 8), (2, 8), (2, 8)]), 2).await.unwrap();

            // ctx 8's pool is exactly one won record — a seal declaring 3 (its page size) fails.
            let err = s
                .apply(DedupCommand::Seal { ctx: ctx(8), cfold: [1; 32], total_c: [2; 32], count: 3 }, 3)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 3, counted: 1, .. })
            ));
            let sealed = s
                .apply(DedupCommand::Seal { ctx: ctx(8), cfold: [1; 32], total_c: [2; 32], count: 1 }, 4)
                .await
                .unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 1));
        });
    }

    // The count binding is keyed by `(ctx, fs_epoch)` and binds to EXACTLY ONE live
    // pool: a cursor spanning two live epoch pools is rejected for every declared
    // count — neither the cross-epoch sum (inflation) nor either single pool
    // (substitution of a foreign epoch's count) is accepted, since `Seal` names no
    // epoch and matching one of several would let a seal describe the wrong claim set.
    // A cursor in exactly one pool binds precisely.
    #[test]
    fn seal_binds_to_exactly_one_epoch_pool_never_a_foreign_one() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "sd").await;
            // ctx 7 spans two live epochs: pool(e0)=2, pool(e1)=4 (total 6).
            s.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
            s.apply(claim(1, &[(3, 7), (4, 7), (5, 7), (6, 7)]), 2).await.unwrap();

            // Every count is rejected while two pools are live: the sum (6) and BOTH single-pool
            // substitutions (2 and 4). `counted` reports the cross-epoch total as a diagnostic.
            for bad in [6u64, 2, 4] {
                let err = s
                    .apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: bad }, 3)
                    .await
                    .unwrap_err();
                assert!(
                    matches!(err, ApplyError::Rejected(DedupError::SealCountMismatch { counted: 6, .. })),
                    "cross-epoch cursor must reject count {bad}, got {err:?}"
                );
            }

            // A DIFFERENT cursor in exactly one pool (pool(e0)=3) binds precisely: 3 seals, 5 fails.
            s.apply(claim(0, &[(7, 8), (8, 8), (9, 8)]), 4).await.unwrap();
            let err = s
                .apply(DedupCommand::Seal { ctx: ctx(8), cfold: [1; 32], total_c: [2; 32], count: 5 }, 5)
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 5, counted: 3, .. })
            ));
            let sealed = s
                .apply(DedupCommand::Seal { ctx: ctx(8), cfold: [1; 32], total_c: [2; 32], count: 3 }, 6)
                .await
                .unwrap();
            assert!(matches!(sealed, ApplyResult::Sealed(SealHandle { record, .. }) if record.count == 3));
        });
    }

    // The per-`(ctx, fs_epoch)` pool is bucket-scoped: it is dropped with the claim
    // bucket on eviction, so a FIRST seal against an evicted batch's stale count is
    // rejected (`counted == 0`) — the scoping property a state-level pool would break.
    #[test]
    fn seal_pool_drops_with_its_evicted_bucket() {
        deterministic::Runner::default().start(|context| async move {
            use crate::dedup::window::SECS_PER_DAY;
            let mut s = fresh(context.child("a"), "sf").await;
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();

            // Day 28: epoch-0 claim bucket (and its per-ctx pool) is past the window → evicted.
            let evicted = s.apply(DedupCommand::Evict { fs_epoch: 0 }, 28 * SECS_PER_DAY).await.unwrap();
            assert_eq!(evicted, ApplyResult::Evicted { fs_epoch: 0 });

            // A NEW seal now finds no pool (not the idempotent arm) → count binding rejects.
            let err = s
                .apply(
                    DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 },
                    28 * SECS_PER_DAY + 1,
                )
                .await
                .unwrap_err();
            assert!(matches!(
                err,
                ApplyError::Rejected(DedupError::SealCountMismatch { declared: 1, counted: 0, .. })
            ));
        });
    }

    // Replay stays a no-op even after the claim bucket (and its pool) evicts: the
    // idempotent arm answers before the count check ever runs.
    #[test]
    fn seal_replay_is_noop_after_claim_bucket_eviction() {
        deterministic::Runner::default().start(|context| async move {
            use crate::dedup::window::SECS_PER_DAY;
            let mut s = fresh(context.child("a"), "se").await;
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            let seal = DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 };
            let r1 = s.apply(seal.clone(), 2).await.unwrap();

            // Day 28: epoch-0 claim bucket (and its per-ctx pool) is evictable and dropped.
            let evicted = s.apply(DedupCommand::Evict { fs_epoch: 0 }, 28 * SECS_PER_DAY).await.unwrap();
            assert_eq!(evicted, ApplyResult::Evicted { fs_epoch: 0 });

            // The re-delivered identical Seal is answered from the seal store, pool or no pool.
            let replay = s.apply(seal, 28 * SECS_PER_DAY + 1).await.unwrap();
            assert_eq!(r1, replay, "idempotent re-seal after eviction");
        });
    }

    // ClaimAfterSeal freeze: a NEW claim under a SEALED ctx is rejected, and the rejection
    // leaves state unchanged (the new F is not recorded).
    #[test]
    fn claim_after_seal_rejects_new_claim() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cf").await;
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 2).await.unwrap();
            let root_before = s.committed_root();

            let err = s.apply(claim(0, &[(2, 7)]), 3).await.unwrap_err();
            assert!(matches!(err, ApplyError::Rejected(DedupError::ClaimAfterSeal { .. })));
            assert_eq!(s.committed_root(), root_before, "a frozen claim must not mutate state");
            assert!(s.is_claimed(0, &[2; 32]).await.unwrap().is_none(), "the frozen F was not recorded");
        });
    }

    // An idempotent re-claim of the sealed batch's own record stays allowed (replay-safe).
    #[test]
    fn claim_after_seal_allows_idempotent_reclaim() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "ci").await;
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 2).await.unwrap();
            let r = s.apply(claim(0, &[(1, 7)]), 3).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome { f: [1; 32], status: ClaimStatus::Idempotent }]),
                "re-claim of the sealed set is a harmless Idempotent"
            );
        });
    }

    // A full-batch replay of a sealed batch is a harmless no-op: every entry re-claims
    // Idempotent, nothing is rejected, and the committed root is unchanged.
    #[test]
    fn full_batch_replay_after_seal_is_harmless() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cr").await;
            s.apply(claim(0, &[(1, 7), (2, 7)]), 1).await.unwrap();
            s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 2 }, 2).await.unwrap();
            let root_before = s.committed_root();
            let ApplyResult::Claims(o) = s.apply(claim(0, &[(1, 7), (2, 7)]), 3).await.unwrap() else {
                panic!("claims")
            };
            assert!(o.iter().all(|o| o.status == ClaimStatus::Idempotent), "replay is all-idempotent");
            assert_eq!(s.committed_root(), root_before, "replay must not change the root");
        });
    }

    // A Duplicate under a SEALED ctx (the F is held by ANOTHER cursor) is NOT frozen — it
    // is excluded as a Duplicate, exactly like a foreign winner (it adds nothing to the
    // sealed pool).
    #[test]
    fn duplicate_under_sealed_ctx_is_not_frozen() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "cd").await;
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap(); // ctx7 wins F1
            s.apply(claim(0, &[(2, 8)]), 2).await.unwrap(); // ctx8 wins F2
            s.apply(DedupCommand::Seal { ctx: ctx(8), cfold: [1; 32], total_c: [2; 32], count: 1 }, 3).await.unwrap();
            // Claim F1 (held by ctx7) under the SEALED ctx8 → Duplicate, not ClaimAfterSeal.
            let r = s.apply(claim(0, &[(1, 8)]), 4).await.unwrap();
            assert_eq!(
                r,
                ApplyResult::Claims(vec![ClaimOutcome {
                    f: [1; 32],
                    status: ClaimStatus::Duplicate { winning_ctx: ctx(7) },
                }]),
                "a duplicate under a sealed ctx is excluded as a duplicate, not frozen"
            );
        });
    }

    // The freeze is durable across the claim bucket's whole live window (honest dating):
    // mid-window a new claim under the sealed ctx is frozen; once the bucket expires the
    // epoch guard (`ClaimEpochExpired`, checked before the freeze) covers the ctx. For an
    // honestly-dated batch the seal bucket co-expires with (never before) the claim bucket,
    // so the freeze never lifts while claims are still accepted.
    #[test]
    fn freeze_holds_across_the_claim_bucket_lifetime() {
        deterministic::Runner::default().start(|context| async move {
            use crate::dedup::window::SECS_PER_DAY;
            let mut s = fresh(context.child("a"), "cw").await;
            s.apply(claim(0, &[(1, 7)]), 1).await.unwrap();
            s.apply(DedupCommand::Seal { ctx: ctx(7), cfold: [1; 32], total_c: [2; 32], count: 1 }, 2)
                .await
                .unwrap();

            // Day 20: epoch-0 claim bucket still live (expires day 27) → freeze still active.
            let err = s.apply(claim(0, &[(2, 7)]), 20 * SECS_PER_DAY).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::ClaimAfterSeal { .. })),
                "mid-window the freeze must still reject a new claim, got {err:?}"
            );

            // Day 28: the bucket has expired → the epoch guard rejects first (freeze moot).
            let err = s.apply(claim(0, &[(2, 7)]), 28 * SECS_PER_DAY).await.unwrap_err();
            assert!(
                matches!(err, ApplyError::Rejected(DedupError::ClaimEpochExpired { .. })),
                "past the window the epoch guard covers the ctx, got {err:?}"
            );
        });
    }
}
