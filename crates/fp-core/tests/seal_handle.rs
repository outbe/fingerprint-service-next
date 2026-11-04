//! The seal-handle signature: the committee threshold-signs a batch handle with the epoch's
//! **attestation key `s_e`** (`PK_att`), a second polynomial dealt beside the OPRF key `k_e`,
//! under [`FpSuite::DST_SEAL`].
//!
//! These tests pin the two things the BDP's verifier depends on: the exact curve point the
//! handle message hashes to under our tag (against a vector produced by *arkworks*, the
//! library on the consumer side), and that the OPRF key can never produce a handle — the
//! OPRF evaluates caller-chosen points, so `k_e·H2C(m, DST_SEAL)` is obtainable by anyone,
//! and the only thing that keeps it from being a certificate is that certificates verify
//! under `PK_att`, not `PK_e`.

use commonware_cryptography::bls12381::{
    dkg::feldman_desmedt as dkg,
    primitives::{group::Scalar, sharing::Mode, variant::MinSig},
};
use commonware_math::algebra::Random;
use commonware_utils::{N3f1, NZU32};
use rand::{rngs::StdRng, SeedableRng};

use fp_core::{handle_message, FpSuite, PsoFpV1};

/// The pinned handle-message inputs — the same fixed values the BDP's own
/// `test_seal_id_and_handle_message_are_pinned` uses, so the two repos pin one tuple.
const ATTESTER: [u8; 20] = [0xA7; 20];
const CTX: [u8; 32] = [0xC7; 32];
/// The opaque seal id of the cross-repo pin (the BDP's retired `v1` id of `(CTX, 5)`; the FS
/// carries the id as bytes and derives nothing from it).
const SEAL_ID_HEX: &str = "10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b";
/// The pool epoch — the epoch the batch's claims were pooled under, whose attestation key signs.
const POOL_EPOCH: u32 = 9;
/// The contents binding — the finalized record's count and fold, pinned with the rest of the
/// tuple so every consumer hashes the identical preimage.
const COUNT: u64 = 42;
const F_FOLD: [u8; 32] = [0xF0; 32];

/// `H2C(handle_message, "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_")`, compressed G1,
/// for the pinned `v4` tuple (attester `A7×20`, ctx `C7×32`, the pinned seal id, count 42,
/// fold `F0×32`, pool epoch 9).
///
/// **Provenance.** The `v2` vector this replaces was produced by *arkworks* in the consumer
/// repo (`bank-data-provider`), with the construction `bdp-sync-prover`'s `seal::hash_to_g1`
/// uses verbatim —
/// `MapToCurveBasedHasher::<G1Projective, DefaultFieldHasher<Sha256, 128>, WBMap<g1::Config>>`
/// (RFC 9380 SSWU, random-oracle) — over the message, serialized with
/// `CanonicalSerialize::serialize_compressed`. That vector established the fact this test
/// exists for: **blst (here) and arkworks (there) land on the same point for the same tag**.
///
/// The `v3` and `v4` messages change the PREIMAGE, not the construction — same tag, same
/// suite, same encoding — so the cross-library agreement carries over, and the value below is
/// recomputed here (`commonware`'s `HashToGroup for G1`, i.e. `blst_hash_to_g1`) for the `v4`
/// tuple. The
/// BDP pins the identical tuple and must reproduce these 48 bytes; if it does not, the two
/// repos disagree and every seal certificate is refused — which is exactly what this pin is
/// for. It also pins the *encoding*: arkworks' BLS12-381 impl emits the zcash/IETF form
/// (big-endian x, flags in byte 0), which is what commonware's codec emits too.
const HANDLE_POINT_HEX: &str =
    "b951309c22f33e759d25d958861b506da950d3b60c2f46893874650596913ed5f5d66c92abba442ddcd7eaec0e06f272";

fn seal_id() -> [u8; 32] {
    hex::decode(SEAL_ID_HEX)
        .expect("hex")
        .try_into()
        .expect("32 bytes")
}

fn pinned_message() -> Vec<u8> {
    handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, POOL_EPOCH)
}

/// The DST is the protocol constant the service delivers to the BDP on every seal; it must
/// be a well-formed, non-empty ASCII RFC 9380 tag (the BDP refuses anything else) and it
/// must differ from the OPRF's.
#[test]
fn dst_seal_is_a_distinct_well_formed_tag() {
    let dst = PsoFpV1::DST_SEAL;
    assert_eq!(dst, b"PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_");
    assert!(!dst.is_empty(), "RFC 9380 forbids an empty DST");
    assert!(dst.is_ascii(), "the BDP refuses a non-ASCII tag");
    assert_ne!(
        dst,
        PsoFpV1::DST_H2C,
        "the seal tag must not be the OPRF tag"
    );
}

/// Cross-library pin: blst (here) and arkworks (the BDP) hash the same message under the
/// same tag to the same compressed point. See [`HANDLE_POINT_HEX`] for how the expected
/// value was produced.
#[test]
fn handle_point_matches_the_arkworks_vector() {
    let p = PsoFpV1::handle_point(&pinned_message());
    assert_eq!(hex::encode(PsoFpV1::compress(&p)), HANDLE_POINT_HEX);
}

/// The full committee path: `t` nodes each sign the message with their attestation share,
/// the shards combine, and the combined signature verifies under `PK_att` — and is **subset-agnostic**
/// and deterministic, which is what lets a lost response be re-signed to the same bytes.
#[test]
fn threshold_handle_signature_round_trips_and_is_deterministic() {
    let mut rng = StdRng::seed_from_u64(0x5EA1);
    let (sharing, shares) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));
    let pk_att = sharing.public();
    let msg = pinned_message();

    // Subset {0..5} — the first `t = 5` of the 7 members.
    let parts: Vec<_> = shares[0..5]
        .iter()
        .map(|s| PsoFpV1::sign_handle_partial(s, &msg))
        .collect();
    let sig = PsoFpV1::combine_handle(&sharing, &parts).expect("combine handle");
    assert!(
        PsoFpV1::verify_handle(pk_att, &msg, &sig),
        "combined handle must verify under PK_att"
    );
    assert_eq!(
        PsoFpV1::compress(&sig).len(),
        48,
        "a handle signature is a compressed G1 point"
    );

    // A different `t`-subset recovers the SAME signature (no nonce in threshold BLS), so
    // re-signing the same handle later returns byte-identical bytes.
    let other: Vec<_> = shares[2..7]
        .iter()
        .map(|s| PsoFpV1::sign_handle_partial(s, &msg))
        .collect();
    let sig_other = PsoFpV1::combine_handle(&sharing, &other).expect("combine handle");
    assert_eq!(
        PsoFpV1::compress(&sig),
        PsoFpV1::compress(&sig_other),
        "signature is deterministic"
    );

    // Each shard verifies against its own `Y_{e,i}` on the hashed message — the check the
    // gather round runs, unchanged from the OPRF path.
    let h = PsoFpV1::handle_point(&msg);
    let shard0 = PsoFpV1::sign_handle_partial(&shares[0], &msg);
    assert!(
        PsoFpV1::verify_shard(&shares[0].public::<MinSig>(), &h, &shard0.value),
        "shard vs Y_0"
    );
    assert!(
        !PsoFpV1::verify_shard(&shares[1].public::<MinSig>(), &h, &shard0.value),
        "shard vs Y_1"
    );
}

/// A handle signed under one epoch's key does not verify under another's — the reason
/// `pool_epoch` is in the message AND the key is delivered with the certificate.
#[test]
fn a_handle_signed_under_another_epoch_key_fails() {
    let mut rng = StdRng::seed_from_u64(0x5EA2);
    let (sharing_a, shares_a) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));
    let (sharing_b, _shares_b) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));
    let msg = pinned_message();

    let parts: Vec<_> = shares_a[0..5]
        .iter()
        .map(|s| PsoFpV1::sign_handle_partial(s, &msg))
        .collect();
    let sig = PsoFpV1::combine_handle(&sharing_a, &parts).expect("combine handle");

    assert!(
        PsoFpV1::verify_handle(sharing_a.public(), &msg, &sig),
        "its own key accepts"
    );
    assert!(
        !PsoFpV1::verify_handle(sharing_b.public(), &msg, &sig),
        "another epoch's key must not"
    );

    // And the message is bound: the same key over another pool is a different statement.
    let other_pool = handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, POOL_EPOCH + 1);
    assert!(
        !PsoFpV1::verify_handle(sharing_a.public(), &other_pool, &sig),
        "pool epoch is bound"
    );
}

/// The reason the attestation key exists: the OPRF server multiplies `k_e` into whatever
/// point the caller supplies, so a caller that submits `H2C(m, DST_SEAL)` walks away with
/// `k_e·H_seal(m)` — a valid signature over `m` under `PK_e`. With one key that would be a
/// forged certificate. With two independent keys it verifies under `PK_e` only, never under
/// `PK_att`, and no OPRF query can produce anything under `PK_att`.
#[test]
fn an_oprf_evaluation_of_the_seal_point_is_not_a_handle_under_pk_att() {
    let mut rng = StdRng::seed_from_u64(0x5EA3);
    // Two independent polynomials, as the DKG ceremony deals them.
    let (oprf_sharing, oprf_shares) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));
    let (att_sharing, att_shares) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));
    let (pk_e, pk_att) = (oprf_sharing.public(), att_sharing.public());
    assert_ne!(
        PsoFpV1::compress_key(pk_e),
        PsoFpV1::compress_key(pk_att),
        "two keys"
    );
    let msg = pinned_message();

    // The attack: submit the seal point itself as a "blinded" OPRF input (rho = 1, or any
    // rho — unblinding recovers the same value) and combine the committee's shards.
    let h_seal = PsoFpV1::handle_point(&msg);
    let rho = Scalar::random(&mut rng);
    let b = PsoFpV1::blind(&h_seal, &rho);
    let oprf_parts: Vec<_> = oprf_shares[0..5]
        .iter()
        .map(|s| PsoFpV1::node_eval(s, &b))
        .collect();
    let sigma = PsoFpV1::combine(&oprf_sharing, &oprf_parts).expect("combine oprf");
    assert!(
        PsoFpV1::verify_combined(pk_e, &b, &sigma),
        "the OPRF round itself is sound"
    );
    let forged = PsoFpV1::unblind(&sigma, &rho);
    assert!(
        PsoFpV1::verify_handle(pk_e, &msg, &forged),
        "under ONE key this would be a valid certificate: k_e·H_seal(m) verifies under PK_e"
    );
    assert!(
        !PsoFpV1::verify_handle(pk_att, &msg, &forged),
        "the OPRF path cannot produce a handle under PK_att"
    );

    // The real certificate is made with the attestation shares and verifies under PK_att
    // alone; PK_e accepts nothing the attestation key signed.
    let handle_parts: Vec<_> = att_shares[0..5]
        .iter()
        .map(|s| PsoFpV1::sign_handle_partial(s, &msg))
        .collect();
    let handle_sig = PsoFpV1::combine_handle(&att_sharing, &handle_parts).expect("combine handle");
    assert!(PsoFpV1::verify_handle(pk_att, &msg, &handle_sig));
    assert!(
        !PsoFpV1::verify_handle(pk_e, &msg, &handle_sig),
        "a handle is not a statement under PK_e"
    );
    assert!(
        !PsoFpV1::verify_combined(pk_att, &b, &sigma),
        "an OPRF evaluation is not a statement under PK_att"
    );
}
