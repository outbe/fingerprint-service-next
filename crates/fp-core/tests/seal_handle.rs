//! The seal-handle signature (sealing plan phase 3): the committee threshold-signs a
//! batch handle with the **epoch OPRF key `PK_e`** it already holds as shares, separated
//! from the OPRF only by [`FpSuite::DST_SEAL`].
//!
//! These tests pin the two things the BDP's verifier depends on: the exact curve point the
//! handle message hashes to under our tag (against a vector produced by *arkworks*, the
//! library on the consumer side), and that a handle signature and an OPRF evaluation under
//! the same key never cross-verify.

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
/// `SHA-256("bdp-seal-id-v1" ‖ CTX ‖ u64le(5))` — the BDP's `seal_id(CTX, 5)`.
const SEAL_ID_HEX: &str = "10c3e8b104695f5a9ec6401c657e31d8f7bccd06bdd6e0878a1f5f34fe05369b";
const FS_EPOCH: u32 = 9;
const WORLDWIDE_DAY: u64 = 20_331;
/// The `v3` contents binding — the finalized record's count and fold, pinned with the rest
/// of the tuple so both repos hash the identical preimage.
const COUNT: u64 = 42;
const F_FOLD: [u8; 32] = [0xF0; 32];

/// `H2C(handle_message, "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_")`, compressed G1,
/// for the pinned `v3` tuple (attester `A7×20`, ctx `C7×32`, `seal_id(ctx, 5)`, count 42,
/// fold `F0×32`, epoch 9, day 20 331).
///
/// **Provenance.** The `v2` vector this replaces was produced by *arkworks* in the consumer
/// repo (`bank-data-provider`), with the construction `bdp-sync-prover`'s `seal::hash_to_g1`
/// uses verbatim —
/// `MapToCurveBasedHasher::<G1Projective, DefaultFieldHasher<Sha256, 128>, WBMap<g1::Config>>`
/// (RFC 9380 SSWU, random-oracle) — over the message, serialized with
/// `CanonicalSerialize::serialize_compressed`. That vector established the fact this test
/// exists for: **blst (here) and arkworks (there) land on the same point for the same tag**.
///
/// The `v3` message changes the PREIMAGE, not the construction — same tag, same suite, same
/// encoding — so the cross-library agreement carries over, and the value below is recomputed
/// here (`commonware`'s `HashToGroup for G1`, i.e. `blst_hash_to_g1`) for the new tuple. The
/// BDP pins the identical tuple and must reproduce these 48 bytes; if it does not, the two
/// repos disagree and every seal certificate is refused — which is exactly what this pin is
/// for. It also pins the *encoding*: arkworks' BLS12-381 impl emits the zcash/IETF form
/// (big-endian x, flags in byte 0), which is what commonware's codec emits too.
const HANDLE_POINT_HEX: &str =
    "b2a65457b260a50c91dc8a9ce8e224b6a922bb9f4d8503d4464ba6304b79a9b1084ef6c22fb0702f20455b4bd7ce9e0e";

fn seal_id() -> [u8; 32] {
    hex::decode(SEAL_ID_HEX).expect("hex").try_into().expect("32 bytes")
}

fn pinned_message() -> Vec<u8> {
    handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, FS_EPOCH, WORLDWIDE_DAY)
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
    assert_ne!(dst, PsoFpV1::DST_H2C, "the seal tag must not be the OPRF tag");
}

/// Cross-library pin: blst (here) and arkworks (the BDP) hash the same message under the
/// same tag to the same compressed point. See [`HANDLE_POINT_HEX`] for how the expected
/// value was produced.
#[test]
fn handle_point_matches_the_arkworks_vector() {
    let p = PsoFpV1::handle_point(&pinned_message());
    assert_eq!(hex::encode(PsoFpV1::compress(&p)), HANDLE_POINT_HEX);
}

/// The full committee path: `t` nodes each sign the message with their share, the shards
/// combine, and the combined signature verifies under `PK_e` — and is **subset-agnostic**
/// and deterministic, which is what lets a lost response be re-signed to the same bytes.
#[test]
fn threshold_handle_signature_round_trips_and_is_deterministic() {
    let mut rng = StdRng::seed_from_u64(0x5EA1);
    let (sharing, shares) = dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::default(), NZU32!(7));
    let pk_e = sharing.public();
    let msg = pinned_message();

    // Subset {0..5} — the first `t = 5` of the 7 members.
    let parts: Vec<_> = shares[0..5].iter().map(|s| PsoFpV1::sign_handle_partial(s, &msg)).collect();
    let sig = PsoFpV1::combine_handle(&sharing, &parts).expect("combine handle");
    assert!(PsoFpV1::verify_handle(pk_e, &msg, &sig), "combined handle must verify under PK_e");
    assert_eq!(PsoFpV1::compress(&sig).len(), 48, "a handle signature is a compressed G1 point");

    // A different `t`-subset recovers the SAME signature (no nonce in threshold BLS), so
    // re-signing the same handle later returns byte-identical bytes.
    let other: Vec<_> = shares[2..7].iter().map(|s| PsoFpV1::sign_handle_partial(s, &msg)).collect();
    let sig_other = PsoFpV1::combine_handle(&sharing, &other).expect("combine handle");
    assert_eq!(PsoFpV1::compress(&sig), PsoFpV1::compress(&sig_other), "signature is deterministic");

    // Each shard verifies against its own `Y_{e,i}` on the hashed message — the check the
    // gather round runs, unchanged from the OPRF path.
    let h = PsoFpV1::handle_point(&msg);
    let shard0 = PsoFpV1::sign_handle_partial(&shares[0], &msg);
    assert!(PsoFpV1::verify_shard(&shares[0].public::<MinSig>(), &h, &shard0.value), "shard vs Y_0");
    assert!(!PsoFpV1::verify_shard(&shares[1].public::<MinSig>(), &h, &shard0.value), "shard vs Y_1");
}

/// A handle signed under one epoch's key does not verify under another's — the reason
/// `fs_epoch` is in the message AND the key is delivered with the certificate.
#[test]
fn a_handle_signed_under_another_epoch_key_fails() {
    let mut rng = StdRng::seed_from_u64(0x5EA2);
    let (sharing_a, shares_a) = dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::default(), NZU32!(7));
    let (sharing_b, _shares_b) = dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::default(), NZU32!(7));
    let msg = pinned_message();

    let parts: Vec<_> = shares_a[0..5].iter().map(|s| PsoFpV1::sign_handle_partial(s, &msg)).collect();
    let sig = PsoFpV1::combine_handle(&sharing_a, &parts).expect("combine handle");

    assert!(PsoFpV1::verify_handle(sharing_a.public(), &msg, &sig), "its own key accepts");
    assert!(!PsoFpV1::verify_handle(sharing_b.public(), &msg, &sig), "another epoch's key must not");

    // And the message is bound: the same key over a different day is a different statement.
    let other_day =
        handle_message(&ATTESTER, &CTX, &seal_id(), COUNT, &F_FOLD, FS_EPOCH, WORLDWIDE_DAY + 1);
    assert!(!PsoFpV1::verify_handle(sharing_a.public(), &other_day, &sig), "day is bound");
}

/// Domain separation is the whole reason no separate signing key is needed: with ONE
/// `k_e`, a handle signature and an OPRF evaluation of the same bytes are different
/// objects, and neither verifier accepts the other's.
#[test]
fn handle_and_oprf_signatures_do_not_cross_verify() {
    let mut rng = StdRng::seed_from_u64(0x5EA3);
    let (sharing, shares) = dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::default(), NZU32!(7));
    let pk_e = sharing.public();
    let msg = pinned_message();

    // The two points the same bytes hash to under the two tags are different to begin with.
    let h_seal = PsoFpV1::handle_point(&msg);
    let h_oprf = PsoFpV1::h1(&msg);
    assert_ne!(PsoFpV1::compress(&h_seal), PsoFpV1::compress(&h_oprf), "tags separate the points");

    // A committee handle signature: `[k_e]·H_seal(m)`.
    let handle_parts: Vec<_> = shares[0..5].iter().map(|s| PsoFpV1::sign_handle_partial(s, &msg)).collect();
    let handle_sig = PsoFpV1::combine_handle(&sharing, &handle_parts).expect("combine handle");

    // An OPRF round over the same bytes, unblinded (`rho = 1` is not needed — take the
    // blinded form and verify against its own blinded point, which is the OPRF's own check).
    let rho = Scalar::random(&mut rng);
    let b = PsoFpV1::blind(&h_oprf, &rho);
    let oprf_parts: Vec<_> = shares[0..5].iter().map(|s| PsoFpV1::node_eval(s, &b)).collect();
    let oprf_sigma = PsoFpV1::combine(&sharing, &oprf_parts).expect("combine oprf");
    assert!(PsoFpV1::verify_combined(pk_e, &b, &oprf_sigma), "the OPRF round itself is sound");

    // Neither verifier accepts the other's object.
    assert!(
        !PsoFpV1::verify_handle(pk_e, &msg, &oprf_sigma),
        "an OPRF evaluation must not pass as a seal certificate"
    );
    assert!(
        !PsoFpV1::verify_combined(pk_e, &h_oprf, &handle_sig),
        "a handle signature must not pass as an OPRF evaluation of the same bytes"
    );
    // Even the unblinded OPRF output `[k_e]·H1(m)` — the closest thing to a signature the
    // OPRF path can produce for these bytes — is not a handle signature.
    let kp = PsoFpV1::unblind(&oprf_sigma, &rho);
    assert!(!PsoFpV1::verify_handle(pk_e, &msg, &kp), "[k_e]·H1(m) is not [k_e]·H_seal(m)");
}

