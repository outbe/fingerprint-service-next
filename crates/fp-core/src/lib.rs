//! # fp-core — FS v1 OPRF crypto core
//!
//! The threshold 2HashDH Oblivious PRF of spec-0004, written once against a
//! swappable [`FpSuite`] — the same pattern as `pso-protocol`'s `Suite`. A
//! suite selects the threshold BLS [`Variant`],
//! the fault model, and the `H2` finalizer, and supplies the OPRF formulas as
//! overridable defaults.
//!
//! - [`enclave`] — the enclave identity: the BDP enclave's Ed25519 key that signs claim
//!   pages and seal requests, and the exact bytes it signs for each.
//! - [`epoch_entry`] — the canonical epoch directory entry (its bytes, its keccak digest, the
//!   EIP-2537 point layouts) that the previous epoch's committee signs.
//! - [`primitive`] — the swappable field-hash trait + instance (the BLS variant
//!   is commonware's own `Variant`).
//! - [`suite`] — the [`FpSuite`] trait + default formulas. The production
//!   [`PsoFpV1`] selection lives at the crate root.
//! - [`rng`] — [`csprng`], the single source of production randomness for the
//!   whole workspace (OS-seeded ChaCha20), and the invariant it protects.
//!
//! ```text
//!   client:      P = H1(x);  B = [rho]P
//!   node i:      sigma_i = [s_i]B                      (the only non-lib crypto)
//!   aggregator:  sigma   = combine t shards            (= [k_e]B)
//!   client:      verify  e(sigma,g2) == e(B,PK_e)
//!   client:      [k_e]P  = unblind(sigma, rho);  F = finalize([k_e]P)
//! ```
//!
//! Every epoch carries a second, independent threshold key beside `k_e`: the attestation key
//! `s_e` (`PK_att = s_e·g2`), dealt as a second polynomial of the same DKG ceremony. `k_e`
//! only ever evaluates caller-supplied points; `s_e` only ever signs server-hashed
//! statements — seal handles and epoch directory entries, under [`FpSuite::DST_SEAL`].

pub mod epoch;
pub mod epoch_entry;
pub mod error;
pub mod field;
pub mod oprf;
pub mod primitive;
pub mod rng;
pub mod seal;
pub mod suite;

pub use fp_canonical::enclave;
pub use enclave::{
    claim_page_message, evaluate_page_message, fingerprint_claim_message, seal_request_message,
    verify_enclave_sig, EnclaveSigError, PageItem, ATTESTER_ADDRESS_LEN, BLINDED_POINT_LEN,
    ENCLAVE_PK_LEN, ENCLAVE_SIG_LEN,
};
pub use epoch::EpochStatus;
pub use epoch_entry::EpochEntry;
pub use error::Error;
pub use field::{fr_from_be32, fr_to_be32};
pub use rng::{csprng, try_csprng, ChaCha20Rng, CryptoRng};
pub use seal::{handle_message, HANDLE_DOMAIN};
pub use suite::{FpSuite, GroupKey, IdentityPublic, Point};

// Re-export the commonware spine types that appear in the public OPRF surface,
// so downstream crates (fp-node, fp-gateway) need not depend on commonware paths.
pub use commonware_cryptography::bls12381::primitives::{
    group::{Scalar, Share},
    sharing::Sharing,
    variant::{MinSig, PartialSignature, Variant},
};
pub use commonware_cryptography::ed25519;
pub use commonware_utils::N3f1;

use commonware_parallel::{rayon::ThreadPoolBuilder, Rayon};

/// Below this batch size, run OPRF batch crypto serially — the rayon dispatch overhead
/// exceeds the per-point cost (~40–98 µs/pt) for tiny batches.
pub const OPRF_PARALLEL_THRESHOLD: usize = 64;

/// The single process-wide rayon pool for **all** OPRF batch crypto: the node's shard
/// scalar-mults AND the front-door/gateway blind / unblind / finalize / combine loops.
/// One pool per process — the co-located server/validator run the node and the gateway
/// in-process, so a second pool would oversubscribe cores — sized to the machine and
/// built lazily on first use. Order-preserving via `map_collect_vec`.
pub fn oprf_pool() -> &'static Rayon {
    use std::num::NonZeroUsize;
    use std::sync::{Arc, OnceLock};
    static POOL: OnceLock<Rayon> = OnceLock::new();
    POOL.get_or_init(|| {
        let threads = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        // `with_pool`, not `Rayon::new`: one ungrouped pool that leaves thread affinity alone.
        // `Rayon::new` splits workers by cache domain and may re-pin the calling thread.
        let pool = ThreadPoolBuilder::new(threads)
            .build()
            .expect("build the shared OPRF rayon pool");
        Rayon::with_pool(Arc::new(pool))
    })
}

/// Production suite, version 1: BLS12-381 **MinSig** (shards in G1, keys in G2),
/// `N3f1` fault model (`n=7 → t=5`), BN254 **Poseidon2** finalization.
///
/// The version is explicit in the type so future parameterization can coexist
/// as `PsoFpV2`, etc. Every formula is inherited from the [`FpSuite`] defaults,
/// so this is just the primitive selection: swapping `Hash` here would re-key
/// every `F`; swapping `Variant` would flip the shard/key groups — with no
/// other edits.
pub struct PsoFpV1;

impl FpSuite for PsoFpV1 {
    type Variant = MinSig;
    type Faults = N3f1;
    type Field = ark_bn254::Fr;
    type Hash = primitive::hash::Poseidon2;
    type Identity = ed25519::PrivateKey;

    const DST_H2C: &'static [u8] = b"PSO-FP-v1-H2C_BLS12381G1_XMD:SHA-256_SSWU_RO_";
    const DST_F: &'static [u8] = b"PSO-FP-v1-F";
    // The attestation tag: the same RFC 9380 suite string as `DST_H2C`, with `SEAL` in place
    // of `H2C`. Delivered to the BDP with every seal (it hardcodes no committee constant).
    // Signatures under it are made with the epoch's attestation key `s_e`, never with `k_e`.
    const DST_SEAL: &'static [u8] = b"PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_";
}
