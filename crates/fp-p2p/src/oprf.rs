//! Pure OPRF math helpers: client-side blind and unblind + finalize.

use ark_bn254::Fr;
use commonware_math::algebra::Random as _;
use commonware_parallel::Strategy;

use fp_core::{csprng, FpSuite, Point, Scalar};

use crate::{OprfError, Suite};

/// Parallel per-point client **blind**: preimage → (`B_j = [ρ_j]·h1(preimage_j)`, `ρ_j`),
/// order-preserving so `B_j`/`ρ_j` stay index-aligned with `preimages[j]`.
///
/// ρ is one of the three security-critical draws (see [`fp_core::rng`]): it is what hides the
/// transaction from the committee, so it MUST come from the OS-seeded CSPRNG — never a seeded
/// or reused generator.
///
/// **One generator per batch, not per point.** Every ρ is drawn from a single ChaCha20 stream
/// seeded fresh from the OS for this call, up front and serially; the parallel half is then the
/// expensive part (hash-to-curve + the scalar multiply). Minting per point instead costs an OS
/// read *plus* a ChaCha20 key schedule for every one of up to `MAX_POINTS` points — measurably
/// worse than the bare per-draw `OsRng` read this replaced, which is the trap the module doc on
/// [`fp_core::rng`] warns about. The security property is unchanged: a fresh OS-seeded CSPRNG
/// per batch, never reused across batches, and drawing N values from one stream is exactly what
/// a CSPRNG is for.
pub(crate) fn blind_batch(preimages: &[Vec<u8>]) -> (Vec<Point<Suite>>, Vec<Scalar>) {
    let mut rng = csprng();
    let rhos: Vec<Scalar> = (0..preimages.len())
        .map(|_| Scalar::random(&mut rng))
        .collect();
    let blind_one = |(pre, rho): (&Vec<u8>, &Scalar)| -> (Point<Suite>, Scalar) {
        let p = Suite::h1(pre);
        (Suite::blind(&p, rho), rho.clone())
    };
    let pairs = preimages.iter().zip(rhos.iter());
    if preimages.len() < fp_core::OPRF_PARALLEL_THRESHOLD {
        pairs.map(blind_one).unzip()
    } else {
        fp_core::oprf_pool()
            .map_collect_vec(pairs, blind_one)
            .into_iter()
            .unzip()
    }
}

/// Parallel per-point **unblind + finalize**: (`σ_j`, `ρ_j`) → `F_j`, order-preserving so
/// the output aligns with the request. The lowest-index finalize error wins (matches the
/// serial short-circuit). Small batches stay serial.
pub(crate) fn unblind_finalize(
    combined: &[Point<Suite>],
    rhos: &[Scalar],
) -> Result<Vec<Fr>, OprfError> {
    let fin_one = |(sigma, rho): (&Point<Suite>, &Scalar)| -> Result<Fr, OprfError> {
        Suite::finalize(&Suite::unblind(sigma, rho))
            .map_err(|e| OprfError::Finalize(format!("{e:?}")))
    };
    if combined.len() < fp_core::OPRF_PARALLEL_THRESHOLD {
        combined.iter().zip(rhos).map(fin_one).collect()
    } else {
        fp_core::oprf_pool()
            .map_collect_vec(combined.iter().zip(rhos.iter()), fin_one)
            .into_iter()
            .collect()
    }
}
