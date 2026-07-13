//! Pluggable field hash — the `H2` finalizer.
//!
//! Mirrors `pso-protocol`'s `FieldHasher`: one fixed-arity sponge covers every
//! arity, and swapping this type re-keys `F` consistently. The production
//! instance is the chain's BN254 [`Poseidon2`] (`pso-poseidon`), bit-identical
//! to noir's in-circuit `poseidon2` and to the `imt.rs` node hash — so the
//! off-circuit `F` matches the on-chain leaf instance byte-for-byte.

use ark_ff::PrimeField;

use crate::error::Error;

/// A hash over a prime field.
pub trait FieldHasher<F: PrimeField>: 'static {
    /// Fixed-arity hash of `inputs`.
    fn hash(inputs: &[F]) -> Result<F, Error>;
}

/// BN254 Poseidon2 via `pso-poseidon` — the production `H2`. The sponge is
/// total (cannot fail), so `hash` is always `Ok`; the `Result` is kept for the
/// [`FieldHasher`] signature.
pub struct Poseidon2;

impl FieldHasher<ark_bn254::Fr> for Poseidon2 {
    fn hash(inputs: &[ark_bn254::Fr]) -> Result<ark_bn254::Fr, Error> {
        use pso_poseidon::PoseidonHasher as _;
        Ok(pso_poseidon::Poseidon2::new()
            .hash(inputs)
            .expect("poseidon2 sponge is infallible"))
    }
}
