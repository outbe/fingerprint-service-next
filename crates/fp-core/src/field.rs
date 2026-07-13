//! Canonical byte encoding of the fingerprint field element `F`.
//!
//! `F` is a BN254 scalar (`ark_bn254::Fr`, always `< FIELD_MODULUS`). Its
//! canonical wire/store form is a fixed **32-byte big-endian** array (left
//! zero-padded) — the same `srId` domain the rest of the network uses. This is
//! the encoding the BDP sends in `Claim`, that keys the dedup store, and that L2
//! reads; pinning it in one place keeps every consumer byte-identical.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};

/// `F` (BN254 `Fr`) as a fixed 32-byte big-endian array (left zero-padded).
///
/// `to_bytes_be()` can return fewer than 32 bytes for small values; the copy
/// re-pads on the left so the result is always exactly 32 bytes and
/// order-preserving. Round-trips exactly with [`fr_from_be32`].
pub fn fr_to_be32(f: &Fr) -> [u8; 32] {
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    out
}

/// Inverse of [`fr_to_be32`]: read 32 big-endian bytes as an `Fr`, reduced modulo
/// the scalar field. Exact for any value produced by [`fr_to_be32`] (an `Fr` is
/// already reduced); reduces silently for arbitrary 32-byte input.
pub fn fr_from_be32(bytes: &[u8; 32]) -> Fr {
    Fr::from_be_bytes_mod_order(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, RngCore, SeedableRng};

    #[test]
    fn round_trips() {
        let mut rng = StdRng::seed_from_u64(42);
        for _ in 0..64 {
            let mut b = [0u8; 32];
            rng.fill_bytes(&mut b);
            let f = Fr::from_be_bytes_mod_order(&b); // a canonical, reduced element
            assert_eq!(fr_from_be32(&fr_to_be32(&f)), f);
        }
    }

    #[test]
    fn small_value_is_left_padded_32_bytes() {
        let bytes = fr_to_be32(&Fr::from(1u64));
        assert_eq!(bytes.len(), 32);
        assert_eq!(bytes[31], 1);
        assert!(bytes[..31].iter().all(|&b| b == 0));
    }
}
