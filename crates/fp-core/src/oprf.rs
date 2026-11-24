//! The client half of the OPRF over a batch: blind, then unblind + finalize.
//!
//! The unblinded point never leaves [`unblind_finalize`]: only the hashed `F` is returned.
//! Publishing the point would let anyone test a candidate transaction offline against the
//! public `PK_e`.

use ark_bn254::Fr;
use commonware_codec::{Copying, DecodeExt as _};
use commonware_math::algebra::Random as _;
use commonware_parallel::Strategy;

use crate::{csprng, Error, FpSuite, Point, PsoFpV1 as Suite, Scalar};

/// Parallel per-point client **blind**: preimage → (`B_j = [ρ_j]·h1(preimage_j)`, `ρ_j`),
/// order-preserving so `B_j`/`ρ_j` stay index-aligned with `preimages[j]`.
///
/// ρ is one of the three security-critical draws (see [`crate::rng`]): it is what hides the
/// transaction from the committee, so it MUST come from the OS-seeded CSPRNG — never a seeded
/// or reused generator.
///
/// **One generator per batch, not per point.** Every ρ is drawn from a single ChaCha20 stream
/// seeded fresh from the OS for this call, up front and serially; the parallel half is then the
/// expensive part (hash-to-curve + the scalar multiply). Minting per point instead costs an OS
/// read *plus* a ChaCha20 key schedule for every one of up to `MAX_POINTS` points — measurably
/// worse than the bare per-draw `OsRng` read this replaced, which is the trap the module doc on
/// [`crate::rng`] warns about. The security property is unchanged: a fresh OS-seeded CSPRNG
/// per batch, never reused across batches, and drawing N values from one stream is exactly what
/// a CSPRNG is for.
pub fn blind_batch(preimages: &[Vec<u8>]) -> (Vec<Point<Suite>>, Vec<Scalar>) {
    let mut rng = csprng();
    let rhos: Vec<Scalar> = (0..preimages.len())
        .map(|_| Scalar::random(&mut rng))
        .collect();
    let blind_one = |(pre, rho): (&Vec<u8>, &Scalar)| -> (Point<Suite>, Scalar) {
        let p = Suite::h1(pre);
        (Suite::blind(&p, rho), rho.clone())
    };
    let pairs = preimages.iter().zip(rhos.iter());
    if preimages.len() < crate::OPRF_PARALLEL_THRESHOLD {
        pairs.map(blind_one).unzip()
    } else {
        crate::oprf_pool()
            .map_collect_vec(pairs, blind_one)
            .into_iter()
            .unzip()
    }
}

/// Parallel per-point **unblind + finalize**: (`σ_j`, `ρ_j`) → `F_j`, order-preserving so
/// the output aligns with the request. The lowest-index finalize error wins (matches the
/// serial short-circuit). Small batches stay serial. A `combined` of another length than `rhos`
/// is an error, never a shorter answer.
pub fn unblind_finalize(combined: &[Point<Suite>], rhos: &[Scalar]) -> Result<Vec<Fr>, Error> {
    if combined.len() != rhos.len() {
        return Err(Error::LengthMismatch {
            evaluated: combined.len(),
            blinded: rhos.len(),
        });
    }
    let fin_one = |(sigma, rho): (&Point<Suite>, &Scalar)| -> Result<Fr, Error> {
        Suite::finalize(&Suite::unblind(sigma, rho))
    };
    if combined.len() < crate::OPRF_PARALLEL_THRESHOLD {
        combined.iter().zip(rhos).map(fin_one).collect()
    } else {
        crate::oprf_pool()
            .map_collect_vec(combined.iter().zip(rhos.iter()), fin_one)
            .into_iter()
            .collect()
    }
}

/// Decode compressed points, in parallel and order-preserving. `None` if ANY point is
/// malformed: not on the curve, outside the prime-order subgroup, or the identity. This is the
/// check that keeps a small-subgroup point away from a key share.
pub fn decode_points<B: AsRef<[u8]> + Sync>(raw: &[B]) -> Option<Vec<Point<Suite>>> {
    let decode_one = |b: &B| <Point<Suite>>::decode(Copying(b.as_ref())).ok();
    let decoded: Vec<Option<Point<Suite>>> = if raw.len() < crate::OPRF_PARALLEL_THRESHOLD {
        raw.iter().map(decode_one).collect()
    } else {
        crate::oprf_pool().map_collect_vec(raw.iter(), decode_one)
    };
    decoded.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_points_rejects_the_identity_and_garbage() {
        let good = Suite::compress(&Suite::h1(b"x"));
        assert!(decode_points(std::slice::from_ref(&good)).is_some());
        // Compressed infinity: the compression and infinity bits set, the rest zero.
        let mut identity = vec![0u8; 48];
        identity[0] = 0xC0;
        assert!(decode_points(&[good.clone(), identity]).is_none());
        assert!(decode_points(&[vec![0xFFu8; 48]]).is_none());
        assert!(decode_points(&[good[..47].to_vec()]).is_none());
    }

    #[test]
    fn blind_then_unblind_is_the_unblinded_evaluation() {
        let k = Scalar::random(csprng());
        let pre = vec![b"tx".to_vec()];
        let (blinded, rhos) = blind_batch(&pre);
        let evaluated: Vec<Point<Suite>> = blinded.iter().map(|b| *b * &k).collect();
        let f = unblind_finalize(&evaluated, &rhos).unwrap();
        assert_eq!(f[0], Suite::finalize(&(Suite::h1(b"tx") * &k)).unwrap());
        assert!(
            unblind_finalize(&[], &rhos).is_err(),
            "a short answer is refused"
        );
    }
}
