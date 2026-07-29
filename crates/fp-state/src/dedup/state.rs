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

use commonware_runtime::buffer::paged::CacheRef;
use commonware_runtime::{BufferPooler, Clock, Metrics, Storage};
use commonware_storage::freezer::{Config as FreezerConfig, Freezer, Identifier};
use commonware_utils::sequence::FixedBytes;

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
    applied_height: u64,
    live_entries: u64,
}

impl<S: FpSuite, E: StoreContext> DedupState<S, E> {
    /// A fresh state machine over `context` with the given config.
    pub fn new(context: E, cfg: DedupConfig) -> Self {
        Self {
            context,
            cfg,
            claim_buckets: BTreeMap::new(),
            seal_buckets: BTreeMap::new(),
            seal_epochs: BTreeSet::new(),
            applied_height: 0,
            live_entries: 0,
        }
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

    /// Open (creating or recovering) a claim bucket. Idempotent. Call on recovery
    /// for each live fs-epoch so `apply`/`is_claimed` see disk-resident claims.
    pub async fn open_claim_bucket(&mut self, fs_epoch: u32) -> Result<(), ApplyError> {
        if self.claim_buckets.contains_key(&fs_epoch) {
            return Ok(());
        }
        let cfg = self.bucket_cfg("claim", fs_epoch);
        let child = self.context.child("dedup_claim").with_attribute("epoch", fs_epoch);
        // `None` checkpoint == the behaviour of commonware 2026.5's 2-arg `Freezer::init`,
        // which was defined as `init_with_checkpoint(context, config, None)`. 2026.7 merged
        // the two constructors and made the argument explicit; this is not a change in
        // behaviour. Threading a real `Checkpoint` is part of the still-unbuilt recovery
        // story described below, not of this call.
        let freezer = ClaimFreezer::<E>::init(child, cfg, None).await.map_err(store_err)?;
        // A freshly-opened bucket starts empty (`acc`/`count` empty, freezer new *or* recovered).
        // The bloom is likewise empty and marked sound: from here it grows in lockstep with the
        // freezer, so "absent" is trustworthy. NOTE: when marshal recovery over a *pre-existing*
        // freezer lands (a REMAINING item — the `acc`/`count`/`claims_by_ctx` reset here has the
        // same gap), it must rebuild the bloom from disk or set `bloom_sound = false`, else a
        // post-restart duplicate of a pre-restart `F` could be mis-served as FIRST — and it must
        // rebuild `claims_by_ctx` the same way, else a post-restart `Seal` would see an empty
        // pool and reject a legitimate batch.
        self.claim_buckets.insert(
            fs_epoch,
            ClaimBucket {
                freezer,
                acc: SumAccumulator::empty(),
                count: 0,
                claims_by_ctx: BTreeMap::new(),
                bloom: ClaimBloom::new(self.cfg.bloom_log2_bits),
                bloom_sound: true,
            },
        );
        Ok(())
    }

    async fn open_seal_bucket(&mut self, seal_epoch: u32) -> Result<(), ApplyError> {
        if self.seal_buckets.contains_key(&seal_epoch) {
            return Ok(());
        }
        let cfg = self.bucket_cfg("seal", seal_epoch);
        let child = self.context.child("dedup_seal").with_attribute("epoch", seal_epoch);
        // `None` checkpoint == the behaviour of commonware 2026.5's 2-arg `Freezer::init`,
        // which was defined as `init_with_checkpoint(context, config, None)`. 2026.7 merged
        // the two constructors and made the argument explicit; this is not a change in
        // behaviour. Threading a real `Checkpoint` is part of the still-unbuilt recovery
        // story described below, not of this call.
        let freezer = SealFreezer::<E>::init(child, cfg, None).await.map_err(store_err)?;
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

    /// The highest finalized height applied so far.
    pub fn applied_height(&self) -> u64 {
        self.applied_height
    }

    /// Total live claimed entries across buckets (backpressure accounting, `NFR-6`).
    #[cfg(test)]
    pub(crate) fn live_entries(&self) -> u64 {
        self.live_entries
    }

    /// Flush every live bucket durably (fsync) — the applier calls this on the
    /// finalization commit path (`WAL-3`).
    pub async fn sync(&mut self) -> Result<(), ApplyError> {
        for bucket in self.claim_buckets.values_mut() {
            bucket.freezer.sync().await.map_err(store_err)?;
        }
        for fz in self.seal_buckets.values_mut() {
            fz.sync().await.map_err(store_err)?;
        }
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

    fn fresh(context: deterministic::Context, tag: &'static str) -> St {
        DedupState::new(context, DedupConfig::new(TimeAnchor::new(0, 1), tag))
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

    // T-1 (duplicate) + T-2 (idempotent, no state change).
    #[test]
    fn dedup_rule_duplicate_and_idempotent() {
        deterministic::Runner::default().start(|context| async move {
            let mut s = fresh(context.child("a"), "a");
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
            let mut s = fresh(context.child("bl"), "bl");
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
            let mut a = fresh(context.child("a"), "aa");
            a.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            a.apply(claim(0, &[(2, 10)]), 2).await.unwrap();

            let mut b = fresh(context.child("b"), "bb");
            b.apply(claim(0, &[(2, 10), (1, 10)]), 1).await.unwrap();

            assert_eq!(a.committed_root(), b.committed_root());
        });
    }

    // T-5: a divergent applied set → mismatching committed root.
    #[test]
    fn divergent_state_produces_mismatching_root() {
        deterministic::Runner::default().start(|context| async move {
            let mut honest = fresh(context.child("a"), "ha");
            honest.apply(claim(0, &[(1, 10)]), 1).await.unwrap();
            let mut tampered = fresh(context.child("b"), "tb");
            tampered.apply(claim(0, &[(9, 10)]), 1).await.unwrap();
            assert_ne!(honest.committed_root(), tampered.committed_root());
        });
    }

    // T-8: height-driven eviction drops an expired bucket; premature evict rejected.
    #[test]
    fn height_driven_eviction() {
        deterministic::Runner::default().start(|context| async move {
            use crate::dedup::window::SECS_PER_DAY;
            let mut s = fresh(context.child("a"), "ea");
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
            let mut s = fresh(context.child("a"), "sa");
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
            let mut s = fresh(context.child("a"), "sb");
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
            let mut s = fresh(context.child("a"), "sc");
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
            let mut s = fresh(context.child("a"), "sd");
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
            let mut s = fresh(context.child("a"), "sf");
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
            let mut s = fresh(context.child("a"), "se");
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
            let mut s = fresh(context.child("a"), "cf");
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
            let mut s = fresh(context.child("a"), "ci");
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
            let mut s = fresh(context.child("a"), "cr");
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
            let mut s = fresh(context.child("a"), "cd");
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
            let mut s = fresh(context.child("a"), "cw");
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
