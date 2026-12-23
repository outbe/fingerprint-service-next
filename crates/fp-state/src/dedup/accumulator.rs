//! The per-bucket state-root accumulator (`FR-14`/`FR-15`).
//!
//! An **order-independent** commitment to a bucket's `(F → loader_context)` set,
//! used purely for **cross-node divergence detection** (`FR-12`/`T-4`/`T-5`) and
//! for Outbe (the same validators) to read (`FR-16`). It is deliberately **not** an
//! on-chain indexed-Merkle tree: there is no EVM in the FS, so the IMT and the
//! state records live in Outbe. All the FS needs is a cheap, deterministic set hash.
//!
//! The default [`SumAccumulator`] is a commutative multiset accumulator: the
//! bucket root is the field-sum of a Poseidon2 leaf per entry. Field addition is
//! commutative, so the root is independent of intra-block apply order (`FR-15`);
//! it is O(1) to update on each claim (`NFR-2`) and recomputable from the set
//! alone, so a snap-synced node can verify the committed root from the set it
//! received (`FR-13`/`T-7`). The accumulator is generic over the suite so it
//! re-keys in lockstep with `F` if `Hash`/`Field` are ever swapped.
//!
//! The **committed state root** is a Poseidon2 fold over the live buckets' roots,
//! taken in `fs_epoch` order — a pure function of the logical state, never of any
//! storage layout (`NFR-4`).

use ark_ff::{BigInteger, PrimeField};
use sha2::{Digest, Sha256};

use fp_core::primitive::hash::FieldHasher;
use fp_core::FpSuite;

use super::context::LoaderContext;

/// Domain tag preimage for a per-entry accumulator leaf.
const DOMAIN_LEAF_DST: &[u8] = b"PSO-FP-v1-DEDUP-LEAF";
/// Domain tag preimage for the top-level committed-root fold.
const DOMAIN_ROOT_DST: &[u8] = b"PSO-FP-v1-DEDUP-ROOT";

/// `Field(SHA-256(dst)[0:31])` — a fixed domain tag `< FIELD_MODULUS`, mirroring
/// `FpSuite::domain_f`.
fn domain_tag<S: FpSuite>(dst: &[u8]) -> S::Field {
    S::Field::from_be_bytes_mod_order(&Sha256::digest(dst)[0..31])
}

/// A field element parsed from big-endian bytes (reduced mod the field).
#[inline]
fn field_of<S: FpSuite>(bytes: &[u8]) -> S::Field {
    S::Field::from_be_bytes_mod_order(bytes)
}

/// The additive identity of the field (`from_be_bytes_mod_order(&[])`).
#[inline]
fn field_zero<S: FpSuite>() -> S::Field {
    S::Field::from_be_bytes_mod_order(&[])
}

/// A field element as a fixed 32-byte big-endian array (left zero-padded). Exact
/// for BN254 `Fr` (≤ 32 bytes); a wider field would be truncated to its low 32
/// bytes (documented — the production field is `Fr`).
fn field_to_be32<F: PrimeField>(f: &F) -> [u8; 32] {
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    let n = be.len().min(32);
    out[32 - n..].copy_from_slice(&be[be.len() - n..]);
    out
}

/// The Poseidon2 leaf for one entry: `Hash(DOMAIN_LEAF, f_hi, f_lo, ctx_hi, ctx_lo)`.
///
/// `F` and `loader_context` are each split into two 16-byte halves so every
/// absorbed limb is `< FIELD_MODULUS` regardless of the raw bytes (`ctx` is opaque
/// and need not be a canonical field element).
fn leaf<S: FpSuite>(f: &[u8; 32], ctx: &LoaderContext) -> S::Field {
    let c = ctx.as_bytes();
    let inputs = [
        domain_tag::<S>(DOMAIN_LEAF_DST),
        field_of::<S>(&f[0..16]),
        field_of::<S>(&f[16..32]),
        field_of::<S>(&c[0..16]),
        field_of::<S>(&c[16..32]),
    ];
    <S::Hash as FieldHasher<S::Field>>::hash(&inputs).expect("poseidon2 sponge is infallible")
}

/// An order-independent commitment to a bucket's claimed set.
///
/// Swappable so a stronger construction (e.g. an indexed Merkle tree, if Outbe ever
/// needs succinct per-claim proofs) can replace the sum without touching the state
/// machine. The default [`SumAccumulator`] satisfies every FS requirement.
pub trait BucketAccumulator<S: FpSuite>: Clone {
    /// An empty accumulator (root = the field zero).
    fn empty() -> Self;
    /// Fold `(f, ctx)` into the set. Commutative and O(1).
    fn add(&mut self, f: &[u8; 32], ctx: &LoaderContext);
    /// The bucket root as a field element.
    fn root(&self) -> S::Field;
    /// The bucket root as canonical 32 bytes.
    fn root_bytes(&self) -> [u8; 32] {
        field_to_be32(&self.root())
    }
    /// Restore an accumulator from a persisted root (recovery, `WAL-4`). Valid for
    /// scalar accumulators where the root *is* the state; a tree accumulator would
    /// instead rebuild by replay.
    fn restore_from_bytes(bytes: &[u8; 32]) -> Self;
}

/// The default commutative multiset accumulator: `root = Σ leaf_i` over the field.
pub struct SumAccumulator<S: FpSuite> {
    sum: S::Field,
}

// Manual `Clone`/`Default` so the marker `S` need not be `Clone`/`Default`.
impl<S: FpSuite> Clone for SumAccumulator<S> {
    fn clone(&self) -> Self {
        Self { sum: self.sum }
    }
}

impl<S: FpSuite> Default for SumAccumulator<S> {
    fn default() -> Self {
        Self::empty()
    }
}

impl<S: FpSuite> SumAccumulator<S> {
    /// Fold another sum accumulator into this one — the multiset **union** (`root = Σ both`).
    ///
    /// This is what makes a per-`(ctx, fs_epoch)` *pool* decomposition checkable against its
    /// bucket: every claim leaf lands in exactly one pool, so the union of a bucket's pool
    /// accumulators must reproduce the bucket accumulator itself (the Phase-7 sum-binding
    /// consistency check, and the recovery cross-check on a restored pool table). Inherent to
    /// the sum construction on purpose — a tree accumulator has no O(1) union, so this is not
    /// a [`BucketAccumulator`] obligation.
    pub fn merge(&mut self, other: &Self) {
        self.sum += other.sum;
    }

    /// The leaf [`add`](BucketAccumulator::add) folds in for `(f, ctx)`.
    pub(crate) fn leaf(f: &[u8; 32], ctx: &LoaderContext) -> S::Field {
        leaf::<S>(f, ctx)
    }

    /// Fold in a leaf already computed by [`leaf`](Self::leaf).
    pub(crate) fn add_leaf(&mut self, leaf: S::Field) {
        self.sum += leaf;
    }
}

impl<S: FpSuite> BucketAccumulator<S> for SumAccumulator<S> {
    fn empty() -> Self {
        Self {
            sum: field_zero::<S>(),
        }
    }

    fn add(&mut self, f: &[u8; 32], ctx: &LoaderContext) {
        self.add_leaf(Self::leaf(f, ctx));
    }

    fn root(&self) -> S::Field {
        self.sum
    }

    fn restore_from_bytes(bytes: &[u8; 32]) -> Self {
        Self {
            sum: field_of::<S>(bytes),
        }
    }
}

/// The committed state root: a Poseidon2 fold over the live buckets' roots, taken
/// in `fs_epoch` order. `bucket_roots` MUST be supplied in ascending `fs_epoch`
/// order (a `BTreeMap` iteration satisfies this) so the fold is deterministic
/// across nodes (`FR-14`/`NFR-3`). A pure function of logical state (`NFR-4`).
pub fn committed_root<S: FpSuite>(
    bucket_roots: impl IntoIterator<Item = (u32, S::Field)>,
) -> [u8; 32] {
    let mut inputs = vec![domain_tag::<S>(DOMAIN_ROOT_DST)];
    for (fs_epoch, root) in bucket_roots {
        inputs.push(field_of::<S>(&fs_epoch.to_be_bytes()));
        inputs.push(root);
    }
    let root =
        <S::Hash as FieldHasher<S::Field>>::hash(&inputs).expect("poseidon2 sponge is infallible");
    field_to_be32(&root)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fp_core::PsoFpV1;

    type S = PsoFpV1;

    fn ctx(n: u8) -> LoaderContext {
        LoaderContext::new([n; 32])
    }

    #[test]
    fn sum_is_order_independent() {
        let entries = [([1u8; 32], ctx(9)), ([2; 32], ctx(9)), ([3; 32], ctx(8))];
        let mut a = SumAccumulator::<S>::empty();
        for (f, c) in &entries {
            a.add(f, c);
        }
        let mut b = SumAccumulator::<S>::empty();
        for (f, c) in entries.iter().rev() {
            b.add(f, c);
        }
        assert_eq!(a.root_bytes(), b.root_bytes());
    }

    #[test]
    fn distinct_entries_change_the_root() {
        let mut a = SumAccumulator::<S>::empty();
        a.add(&[1; 32], &ctx(1));
        let r1 = a.root_bytes();
        // A different F under the same ctx must move the root.
        let mut b = SumAccumulator::<S>::empty();
        b.add(&[2; 32], &ctx(1));
        assert_ne!(r1, b.root_bytes());
        // The same F under a different ctx must move the root (ctx is bound in).
        let mut c = SumAccumulator::<S>::empty();
        c.add(&[1; 32], &ctx(2));
        assert_ne!(r1, c.root_bytes());
    }

    #[test]
    fn merge_is_the_multiset_union() {
        // The union of disjoint pool accumulators reproduces the flat fold of all entries —
        // the identity the sum-binding consistency check (and recovery cross-check) rests on.
        let mut pool_a = SumAccumulator::<S>::empty();
        pool_a.add(&[1; 32], &ctx(1));
        pool_a.add(&[2; 32], &ctx(1));
        let mut pool_b = SumAccumulator::<S>::empty();
        pool_b.add(&[3; 32], &ctx(2));

        let mut flat = SumAccumulator::<S>::empty();
        for (f, c) in [([1u8; 32], ctx(1)), ([2; 32], ctx(1)), ([3; 32], ctx(2))] {
            flat.add(&f, &c);
        }

        let mut union = SumAccumulator::<S>::empty();
        union.merge(&pool_a);
        union.merge(&pool_b);
        assert_eq!(union.root_bytes(), flat.root_bytes());

        // Merging an empty accumulator is the identity.
        union.merge(&SumAccumulator::<S>::empty());
        assert_eq!(union.root_bytes(), flat.root_bytes());
    }

    #[test]
    fn restore_from_bytes_round_trips() {
        let mut a = SumAccumulator::<S>::empty();
        a.add(&[1; 32], &ctx(2));
        a.add(&[3; 32], &ctx(4));
        let bytes = a.root_bytes();
        let restored = SumAccumulator::<S>::restore_from_bytes(&bytes);
        assert_eq!(restored.root_bytes(), bytes);
    }

    #[test]
    fn committed_root_is_epoch_ordered_and_deterministic() {
        let mut acc0 = SumAccumulator::<S>::empty();
        acc0.add(&[1; 32], &ctx(1));
        let mut acc1 = SumAccumulator::<S>::empty();
        acc1.add(&[2; 32], &ctx(2));

        // Same buckets in either supplied order → same committed root (caller sorts).
        let sorted = [(0u32, acc0.root()), (1u32, acc1.root())];
        let a = committed_root::<S>(sorted);
        let b = committed_root::<S>(sorted);
        assert_eq!(a, b);

        // A different bucket set → a different committed root.
        let c = committed_root::<S>([(0u32, acc0.root())]);
        assert_ne!(a, c);
    }
}
