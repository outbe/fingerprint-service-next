//! Pure OPRF math helpers: client-side blind and unblind + finalize.

use ark_bn254::Fr;
use commonware_math::algebra::Random as _;
use commonware_parallel::Strategy;

use fp_core::{csprng, FpSuite, Point, Scalar};

use crate::{OprfError, Suite};

/// Parallel per-point client **blind**: preimage → (`B_j = [ρ_j]·h1(preimage_j)`, `ρ_j`),
/// order-preserving so `B_j`/`ρ_j` stay index-aligned with `preimages[j]`. Each closure
/// mints a fresh [`csprng`] (owned per call — never a shared `&mut` across workers); ρ is
/// secret ephemeral randomness, so which core draws which ρ is immaterial. Small batches
/// stay serial.
///
/// ρ is one of the three security-critical draws (see [`fp_core::rng`]): it is what hides
/// the transaction from the committee, so it MUST come from the OS-seeded CSPRNG — never a
/// seeded or reused generator. One ρ is drawn per generator here, so the per-point cost stays
/// a single OS read — the same as the pre-rand-0.10 `OsRng` this replaced — with no
/// fallible-RNG panic adapter at the call site.
pub(crate) fn blind_batch(preimages: &[Vec<u8>]) -> (Vec<Point<Suite>>, Vec<Scalar>) {
    let blind_one = |pre: &Vec<u8>| -> (Point<Suite>, Scalar) {
        let p = Suite::h1(pre);
        let rho = Scalar::random(csprng());
        (Suite::blind(&p, &rho), rho)
    };
    if preimages.len() < fp_core::OPRF_PARALLEL_THRESHOLD {
        preimages.iter().map(blind_one).unzip()
    } else {
        fp_core::oprf_pool().map_collect_vec(preimages.iter(), blind_one).into_iter().unzip()
    }
}

/// Parallel per-point **unblind + finalize**: (`σ_j`, `ρ_j`) → `F_j`, order-preserving so
/// the output aligns with the request. The lowest-index finalize error wins (matches the
/// serial short-circuit). Small batches stay serial.
pub(crate) fn unblind_finalize(combined: &[Point<Suite>], rhos: &[Scalar]) -> Result<Vec<Fr>, OprfError> {
    let fin_one = |(sigma, rho): (&Point<Suite>, &Scalar)| -> Result<Fr, OprfError> {
        Suite::finalize(&Suite::unblind(sigma, rho)).map_err(|e| OprfError::Finalize(format!("{e:?}")))
    };
    if combined.len() < fp_core::OPRF_PARALLEL_THRESHOLD {
        combined.iter().zip(rhos).map(fin_one).collect()
    } else {
        fp_core::oprf_pool().map_collect_vec(combined.iter().zip(rhos.iter()), fin_one).into_iter().collect()
    }
}
