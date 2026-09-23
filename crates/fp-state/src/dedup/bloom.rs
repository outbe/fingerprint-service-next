//! The per-bucket **negative cache** over claimed `F`s — the claim fast path.
//!
//! A sound "absent" verdict (no false negatives) lets a FIRST claim skip the freezer
//! dup-check `get`. Split out of `state.rs` so the contract is a table-testable unit with
//! no storage runtime: the filter itself ([`ClaimBloom`] behind [`NegativeCache`]) and the
//! one decision derived from it ([`absent_is_authoritative`]).
//!
//! ## The honesty contract
//!
//! The fast path is only sound while the cache **covers every `F` in the bucket's
//! freezer**. A bucket built from empty grows its cache in lockstep with the freezer; a
//! bucket RECOVERED over pre-existing on-disk claims cannot rebuild the in-RAM cache (the
//! freezer exposes no scan API), so its owner marks it unsound (`bloom_sound = false` in
//! `state.rs`) and every lookup falls through to the authoritative store.
//! [`absent_is_authoritative`] is that rule as a pure function.

/// A per-bucket **negative cache** over claimed `F`s: a sound "absent" verdict (no false
/// negatives) lets a FIRST claim skip the freezer dup-check `get`. Swappable — like
/// `BucketAccumulator` — so a different construction (a counting filter, a cuckoo filter, or a
/// no-op for tests) can replace the default [`ClaimBloom`] without touching the state machine.
pub(crate) trait NegativeCache {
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

/// Whether a negative-cache "absent" verdict may be trusted **instead of** the authoritative
/// store — the claim fast-path decision, lifted pure.
///
/// * `cache_sound` — the bucket's honesty flag: `true` only while the cache provably covers
///   every `F` in the bucket's freezer (a bucket built from empty in this process). A bucket
///   recovered over pre-existing on-disk claims is UNSOUND until rebuilt: its empty cache
///   would report every pre-restart `F` absent, and trusting that would re-`Claim` an already
///   claimed fingerprint — permanently diverging the committed root.
/// * `maybe_present` — the cache's verdict for the `F` being claimed.
///
/// Returns `true` exactly when the store probe may be skipped: a *sound* cache reporting
/// *absent* (Bloom filters have no false negatives, so absence is proof). Any "maybe" — and
/// ANY verdict from an unsound cache — must fall through to the store.
#[inline]
pub(crate) fn absent_is_authoritative(cache_sound: bool, maybe_present: bool) -> bool {
    cache_sound && !maybe_present
}

/// A fixed-size Bloom filter over 32-byte fingerprints — the default [`NegativeCache`]. `F` is
/// already a uniformly-distributed hash, so the `K` bit indices are sliced directly from disjoint
/// 4-byte lanes of `F` — no hash function needed. Fixed size ⇒ bounded RAM: as a bucket grows past
/// capacity the filter saturates and gracefully degrades to "always get" (still correct).
pub(crate) struct ClaimBloom {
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
        Self {
            bits: vec![0u64; words].into_boxed_slice(),
            mask: (1u64 << log2_bits) - 1,
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A varied (non-degenerate) 32-byte fingerprint for `i`, spread across all bytes so the
    /// bloom's 4-byte lanes differ (a `[n; 32]` fixture collapses to a single lane value).
    fn fbytes(i: u32) -> [u8; 32] {
        let mut f = [0u8; 32];
        for (j, b) in f.iter_mut().enumerate() {
            *b = i.wrapping_mul(2_654_435_761).wrapping_add(j as u32) as u8;
        }
        f
    }

    /// The no-false-negatives contract, as a table over filter sizes: every inserted key
    /// reports present — including a filter clamped to the 64-bit floor and one saturated far
    /// past its design capacity (degrades to "always maybe", never to a false negative).
    #[test]
    fn no_false_negatives_across_sizes() {
        // (log2_bits requested, keys inserted, label)
        let table: &[(u32, u32, &str)] = &[
            (0, 500, "clamped to the 64-bit floor, fully saturated"),
            (6, 500, "explicit floor size"),
            (10, 2_000, "small filter, saturated past capacity"),
            (16, 2_000, "the sweet spot: sparse occupancy"),
            (21, 5_000, "production size"),
        ];
        for &(log2_bits, n, label) in table {
            let mut b = ClaimBloom::new(log2_bits);
            let keys: Vec<[u8; 32]> = (0..n).map(fbytes).collect();
            for k in &keys {
                b.insert(k);
            }
            assert!(
                keys.iter().all(|k| b.contains(k)),
                "[{label}] every inserted key must report present (log2_bits={log2_bits}, n={n})"
            );
        }
    }

    /// The fast-path decision table ([`absent_is_authoritative`]), including the recovered-bucket
    /// honesty flag: only a SOUND cache's "absent" skips the authoritative store. An unsound
    /// cache (a bucket recovered over pre-existing on-disk claims, whose in-RAM cache could not
    /// be rebuilt) must consult the store for EVERY verdict — its "absent" is not evidence.
    #[test]
    fn absent_is_authoritative_only_for_a_sound_cache() {
        // (cache_sound, maybe_present, skip_store_probe, why)
        let table: &[(bool, bool, bool, &str)] = &[
            (
                true,
                false,
                true,
                "sound + absent: no false negatives ⇒ absence is proof",
            ),
            (
                true,
                true,
                false,
                "sound + maybe: could be a false positive ⇒ confirm on store",
            ),
            (
                false,
                false,
                false,
                "RECOVERED bucket: empty cache says absent about claims it never saw",
            ),
            (false, true, false, "unsound + maybe: store decides"),
        ];
        for &(sound, maybe, expected, why) in table {
            assert_eq!(absent_is_authoritative(sound, maybe), expected, "{why}");
        }
    }

    /// The honesty flag end-to-end in miniature: a "recovered" cache (empty, while the bucket
    /// notionally holds `F`) reports absent — exactly the verdict [`absent_is_authoritative`]
    /// must refuse to trust when `cache_sound = false`.
    #[test]
    fn a_recovered_buckets_empty_cache_is_a_liar_the_flag_silences() {
        let pre_restart_f = fbytes(1);
        let recovered = ClaimBloom::new(16); // rebuilt empty: the freezer's claims are not in it
        assert!(
            !recovered.contains(&pre_restart_f),
            "the empty cache reports a pre-restart F absent"
        );
        assert!(
            !absent_is_authoritative(false, recovered.contains(&pre_restart_f)),
            "…so the unsound flag must force the store probe"
        );
    }
}
