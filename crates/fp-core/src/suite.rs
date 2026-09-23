//! The FS suite: one type that selects every swappable primitive and provides
//! the threshold-OPRF protocol as **overridable default methods** — the same
//! shape as `pso-protocol`'s `Suite`. Two kinds of pluggability:
//!
//! 1. **Primitive swap** — change an associated type ([`Variant`], `Faults`,
//!    `Hash`). Every formula built on it follows automatically (e.g. swapping
//!    `Variant` to `MinPk` flips shards to G2 with no other edit).
//! 2. **Formula swap** — override a default method (`h1`, `finalize`, …) to
//!    change a step or layout without touching the primitives.
//!
//! All FS logic is written against `S: FpSuite`; concrete PSO-FP behaviour is
//! the default impls under [`crate::PsoFpV1`].

use ark_ff::PrimeField;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::bls12381::primitives::{
    group::{Scalar, Share, SmallScalar},
    ops::threshold,
    sharing::Sharing,
    variant::{PartialSignature, Variant},
};
use commonware_cryptography::{BatchVerifier, Signer};
use commonware_math::algebra::{Field, HashToGroup, Space};
use commonware_parallel::Sequential;
use commonware_utils::Faults;
use rand_core::CryptoRng;
use sha2::{Digest, Sha256};

use crate::error::Error;
use crate::primitive::hash::FieldHasher;

/// The blinded-point / shard group of a suite (`Variant::Signature` — G1 under
/// MinSig; the 48-byte hot-path wire object).
pub type Point<S> = <<S as FpSuite>::Variant as Variant>::Signature;
/// The key group of a suite (`Variant::Public` — G2 under MinSig).
pub type GroupKey<S> = <<S as FpSuite>::Variant as Variant>::Public;
/// The committee-member identity public key of a suite (`Identity::PublicKey`).
pub type IdentityPublic<S> = <<S as FpSuite>::Identity as Signer>::PublicKey;

/// A complete FS parameterization: the threshold-OPRF primitives plus the
/// PSO-FP formulas as overridable defaults.
pub trait FpSuite: 'static {
    /// Threshold BLS variant — shards/blinded points in `Variant::Signature`,
    /// group/verification keys in `Variant::Public`.
    type Variant: Variant;
    /// Fault model giving the `(n, t)` quorum (`N3f1` ⇒ `n=7 → t=5`). `Clone` is
    /// required to fan a DKG `Logs` out to every finalizing player.
    type Faults: Faults + Clone;
    /// Finalization field (`F`'s field; BN254 `Fr` in PSO-FP).
    type Field: PrimeField;
    /// `H2` finalizer (BN254 Poseidon2 in PSO-FP).
    type Hash: FieldHasher<Self::Field>;
    /// Committee-member identity scheme — signs DKG dealer logs and player acks
    /// (mgmt plane, spec-0004 §5). `ed25519` in PSO-FP.
    type Identity: Signer;
    /// Batch verifier for [`Identity`](FpSuite::Identity) signatures, used to
    /// verify the selected dealer logs during player finalization.
    type IdentityBatch: BatchVerifier<PublicKey = IdentityPublic<Self>>;

    /// RFC 9380 hash-to-curve DST for `H1`. **Not** `Variant::MESSAGE` — this is
    /// the network-wide VOPRF DST (spec-0001 §6.2).
    const DST_H2C: &'static [u8];
    /// Preimage of the finalization domain tag: `DOMAIN_F = Field(SHA-256(DST_F)[0:31])`.
    const DST_F: &'static [u8];
    /// RFC 9380 hash-to-curve DST for the **seal handle** (`H2C(handle_message, DST_SEAL)`)
    /// and for the epoch directory entry the previous committee signs.
    ///
    /// The tag names the statement; it is NOT what separates a signature from an OPRF
    /// evaluation. Each epoch holds two independent secrets from the same DKG ceremony:
    /// `k_e` (the OPRF key, `PK_e = k_e·g2`) and `s_e` (the attestation key,
    /// `PK_att = s_e·g2`). A handle signature is `[s_e]·H2C(m, DST_SEAL)` and verifies under
    /// `PK_att` only; the OPRF multiplies `k_e` into a point the CLIENT supplies, so a client
    /// that submits `B = H2C(m, DST_SEAL)` receives `k_e·B`, which is a valid signature over
    /// `m` under `PK_e`. No tag can prevent that, which is why `k_e` signs nothing and `s_e`
    /// evaluates nothing.
    ///
    /// It is **delivered on the wire** with every seal (`SealBatchResponse.dst`) because the
    /// BDP configures no committee and must hardcode nothing; see [`crate::seal`].
    const DST_SEAL: &'static [u8];

    // ---- OPRF formulas (override to change a step; defaults are the PSO-FP ones) ----

    /// `H1(x)` — hash canonical transaction bytes to the shard group.
    fn h1(canonical_tx: &[u8]) -> Point<Self> {
        <Point<Self> as HashToGroup>::hash_to_group(Self::DST_H2C, canonical_tx)
    }

    /// Client blind: `B = [rho]P`. `rho` is enclave-local, discarded after [`unblind`](FpSuite::unblind).
    fn blind(p: &Point<Self>, rho: &Scalar) -> Point<Self> {
        *p * rho
    }

    /// Node `i`'s shard: `sigma_i = [s_i]B`. The **only** crypto not already in
    /// commonware — a VOPRF multiplies the share into the client-supplied
    /// blinded point, not a server-hashed message (spec-0004 §3.1).
    fn node_eval(share: &Share, b: &Point<Self>) -> PartialSignature<Self::Variant> {
        let value = share.private.expose(|s| *b * s);
        PartialSignature {
            index: share.index,
            value,
        }
    }

    /// Aggregator combine: Lagrange-interpolate `t` shards into `sigma = [k_e]B`
    /// (message-agnostic `threshold::recover` under this suite's fault model).
    fn combine(
        sharing: &Sharing<Self::Variant>,
        partials: &[PartialSignature<Self::Variant>],
    ) -> Result<Point<Self>, Error> {
        threshold::recover::<Self::Variant, _>(sharing, partials, &Sequential)
            .map_err(|e| Error::Recover(format!("{e:?}")))
    }

    /// Primary verification (S3): `e(sigma, g2) == e(B, PK_e)` — one pairing on
    /// the combined point against the consensus-finalized key. Keeps the
    /// aggregator untrusted (O3).
    fn verify_combined(pk_e: &GroupKey<Self>, b: &Point<Self>, sigma: &Point<Self>) -> bool {
        Self::Variant::verify(pk_e, b, sigma).is_ok()
    }

    /// Generic batched pairing check: verifies every `points[j]` against `messages[j]` and
    /// `pubkey` in **one** pairing, via a random linear combination — `e(Σ rⱼ·points[j], g₂)
    /// == e(Σ rⱼ·messages[j], pubkey)` with fresh 128-bit `rⱼ`. Both the trust-anchor check
    /// (σ vs `PK_e`) and the per-shard check (σ_i vs `Y_{e,i}`) are this same equation, so
    /// they share this core. Equivalent to N per-point [`Variant::verify`]s (accept iff all
    /// hold) but ~N× cheaper — 2 MSMs + 1 pairing instead of N pairings. Sound because the
    /// prover commits to `points` before `r` is drawn, so it cannot make the errors cancel
    /// (soundness error ≈ 2⁻¹²⁸). `true` on an empty batch; `false` on a length mismatch.
    ///
    /// **In production `rng` MUST be [`crate::csprng`]** (or another OS-seeded CSPRNG). The
    /// unpredictability of `r` *is* the soundness argument: a seeded, fixed, predictable or
    /// cross-call-reused `r` lets a malicious gateway or node forge a batch that verifies.
    fn verify_batch(
        pubkey: &GroupKey<Self>,
        messages: &[Point<Self>],
        points: &[Point<Self>],
        rng: &mut impl CryptoRng,
    ) -> bool
    where
        Point<Self>: Space<SmallScalar>,
    {
        if messages.len() != points.len() {
            return false;
        }
        if messages.is_empty() {
            return true;
        }
        // Fresh 128-bit coefficients, drawn AFTER `points` is received.
        let r: Vec<SmallScalar> = (0..messages.len())
            .map(|_| SmallScalar::random(&mut *rng))
            .collect();
        let s = <Point<Self> as Space<SmallScalar>>::msm(points, &r, &Sequential);
        let b = <Point<Self> as Space<SmallScalar>>::msm(messages, &r, &Sequential);
        Self::Variant::verify(pubkey, &b, &s).is_ok()
    }

    /// Batched trust-anchor verify (S3): all `sigmas[j]` vs `blinded[j]` and `pk_e` in one
    /// pairing (see [`verify_batch`](FpSuite::verify_batch)). The untrusted gateway commits
    /// to `σ` before `r` is drawn, so it cannot forge a passing batch.
    fn verify_combined_batch(
        pk_e: &GroupKey<Self>,
        blinded: &[Point<Self>],
        sigmas: &[Point<Self>],
        rng: &mut impl CryptoRng,
    ) -> bool
    where
        Point<Self>: Space<SmallScalar>,
    {
        Self::verify_batch(pk_e, blinded, sigmas, rng)
    }

    /// Per-shard fallback (S3): `e(sigma_i, g2) == e(B, Y_{e,i})` — attributes a
    /// bad node when [`verify_combined`](FpSuite::verify_combined) fails.
    fn verify_shard(y_i: &GroupKey<Self>, b: &Point<Self>, shard: &Point<Self>) -> bool {
        Self::Variant::verify(y_i, b, shard).is_ok()
    }

    /// Batched per-shard verify (S3): all of node `i`'s `shards[j]` vs `blinded[j]` and its
    /// public share `Y_{e,i}` in ONE pairing (see [`verify_batch`](FpSuite::verify_batch)).
    /// The gateway runs this once per responding node, so it replaces the gather's t×n
    /// pairings with t (2 MSMs + 1 pairing each). A faulty node commits its shards before `r`
    /// is drawn, so it cannot slip a bad shard through the sum (soundness ≈ 2⁻¹²⁸).
    fn verify_shard_batch(
        y_i: &GroupKey<Self>,
        blinded: &[Point<Self>],
        shards: &[Point<Self>],
        rng: &mut impl CryptoRng,
    ) -> bool
    where
        Point<Self>: Space<SmallScalar>,
    {
        Self::verify_batch(y_i, blinded, shards, rng)
    }

    /// Client unblind: `[k_e]P = [rho^{-1}] sigma`.
    fn unblind(sigma: &Point<Self>, rho: &Scalar) -> Point<Self> {
        *sigma * &rho.inv()
    }

    /// Compressed encoding of a shard-group point (`Point::SIZE` bytes,
    /// big-endian) — the `kp` preimage for [`finalize`](FpSuite::finalize) and
    /// the shard wire form.
    fn compress(p: &Point<Self>) -> Vec<u8> {
        p.encode().to_vec()
    }

    /// Compressed encoding of a key-group point (`GroupKey::SIZE` bytes, big-endian — 96
    /// for MinSig's G2). The wire form of `PK_e`, `PK_att` and of each `Y_{e,i}`; the seal
    /// certificate delivers `PK_att` in exactly these bytes, which is what the BDP's
    /// `deserialize_compressed` reads.
    fn compress_key(pk: &GroupKey<Self>) -> Vec<u8> {
        pk.encode().to_vec()
    }

    /// `DOMAIN_F = Field(SHA-256(DST_F)[0:31])` — the fixed finalization tag.
    fn domain_f() -> Self::Field {
        let digest = Sha256::digest(Self::DST_F);
        Self::Field::from_be_bytes_mod_order(&digest[0..31])
    }

    /// `F = Hash(DOMAIN_F, kp_hi, kp_lo)` over the compressed `[k_e]P`
    /// (spec-0001 §6.2). Splits the compressed point in half so each absorbed
    /// limb is `< FIELD_MODULUS`.
    fn finalize(kp: &Point<Self>) -> Result<Self::Field, Error> {
        let bytes = Self::compress(kp);
        let mid = bytes.len() / 2;
        let hi = Self::Field::from_be_bytes_mod_order(&bytes[..mid]);
        let lo = Self::Field::from_be_bytes_mod_order(&bytes[mid..]);
        Self::Hash::hash(&[Self::domain_f(), hi, lo])
    }

    // ---- Attestation formulas (the epoch's SECOND key `s_e`, never the OPRF key) ----
    //
    // The committee signs a sealed batch's handle, and the next epoch's directory entry,
    // with the attestation shares `s_{e,i}` of `s_e` (`PK_att = s_e·g2`) — a second
    // polynomial dealt in the same DKG ceremony as `k_e`, resharded alongside it, and
    // installed beside it in every share ring. The math IS the OPRF's — a shard is `[s_i]·P`
    // either way — so every method below is its OPRF sibling applied to a point the SERVER
    // hashes under [`Self::DST_SEAL`] and to the attestation share. Two keys are required,
    // not a convenience: the OPRF server multiplies `k_e` into a caller-chosen point, so
    // anyone may obtain `k_e·H2C(m, DST_SEAL)` for any `m` through the OPRF path. That value
    // verifies under `PK_e` and does NOT verify under `PK_att`, which is the whole reason
    // handles are checked against `PK_att` and `PK_e` signs nothing.

    /// `H_seal(m)` — hash the seal-handle message (or an epoch entry digest) to the shard
    /// group under [`DST_SEAL`](FpSuite::DST_SEAL). The point a signature is made over,
    /// computed identically by every signer and by every verifier (never transmitted).
    fn handle_point(message: &[u8]) -> Point<Self> {
        <Point<Self> as HashToGroup>::hash_to_group(Self::DST_SEAL, message)
    }

    /// Node `i`'s handle shard: `sigma_i = [s_{e,i}]·H_seal(m)` over its ATTESTATION share.
    /// Literally [`node_eval`](FpSuite::node_eval) over the hashed message, so the shard
    /// verifies against the attestation sharing's `Y_att_{e,i}` with the ordinary
    /// [`verify_shard`](FpSuite::verify_shard) — the gather path needs no seal-specific
    /// verification rule, only the attestation keys.
    fn sign_handle_partial(att_share: &Share, message: &[u8]) -> PartialSignature<Self::Variant> {
        Self::node_eval(att_share, &Self::handle_point(message))
    }

    /// Lagrange-combine `t` handle shards into the threshold signature `[s_e]·H_seal(m)`
    /// against the ATTESTATION sharing. The same message-agnostic recovery as
    /// [`combine`](FpSuite::combine); named separately so a seal call site reads as signing
    /// rather than as an OPRF round.
    ///
    /// The result is **deterministic**: threshold BLS has no nonce, so re-signing the same
    /// message under the same epoch key reproduces the same 48 bytes regardless of which
    /// `t`-subset answered.
    fn combine_handle(
        att_sharing: &Sharing<Self::Variant>,
        partials: &[PartialSignature<Self::Variant>],
    ) -> Result<Point<Self>, Error> {
        Self::combine(att_sharing, partials)
    }

    /// Verify a combined handle signature under the attestation key: `e(sig, g2) ==
    /// e(H_seal(m), PK_att)` — byte-for-byte the check the BDP enclave runs on the
    /// certificate it is handed (`bdp-sync-prover`'s `seal::verify_handle`, under the key the
    /// response carries). The serving node runs it before answering, so a certificate that
    /// could not verify is never sent.
    fn verify_handle(pk_att: &GroupKey<Self>, message: &[u8], sig: &Point<Self>) -> bool {
        Self::verify_combined(pk_att, &Self::handle_point(message), sig)
    }

    /// Verify a handle certificate **in its wire form**: the compressed `PK_att` and
    /// signature bytes against `message`. Decoding IS the validation — commonware's `Variant`
    /// codec rejects non-canonical, off-curve, small-subgroup and infinity encodings (S2) —
    /// so this is byte-for-byte the check the BDP enclave runs on what it receives
    /// (`deserialize_compressed` + the pairing). Running it on the serving node, over exactly
    /// the bytes about to be put on the wire, is what guarantees an unverifiable certificate
    /// is never emitted.
    fn verify_handle_bytes(group_key: &[u8], message: &[u8], signature: &[u8]) -> bool {
        let (Ok(pk_att), Ok(sig)) = (
            <GroupKey<Self>>::decode(group_key),
            <Point<Self>>::decode(signature),
        ) else {
            return false;
        };
        Self::verify_handle(&pk_att, message, &sig)
    }
}
