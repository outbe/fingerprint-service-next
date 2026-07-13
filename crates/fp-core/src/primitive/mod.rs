//! Swappable cryptographic primitives. Each is a trait plus one or more
//! instances; a [`crate::suite::FpSuite`] selects one of each. The threshold
//! BLS primitive is commonware's own [`Variant`](commonware_cryptography::bls12381::primitives::variant::Variant)
//! (MinSig/MinPk) — already the swap point — so only the field-hash finalizer
//! needs a local trait here.

pub mod hash;
