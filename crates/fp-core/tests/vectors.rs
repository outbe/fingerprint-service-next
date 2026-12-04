//! Conformance against the frozen spec-0002 test vectors + threshold-path
//! correctness (spec-0004 F2: blind-agnostic, subset-agnostic recovery). All
//! logic is exercised through the [`FpSuite`] formulas under [`PsoFpV1`].

use commonware_cryptography::bls12381::{
    dkg::feldman_desmedt as dkg,
    primitives::{group::Scalar, sharing::Mode, variant::MinSig},
};
use commonware_math::algebra::Random;
use commonware_utils::{N3f1, NZU32};
use rand::{rngs::StdRng, SeedableRng};

use fp_core::{FpSuite, PsoFpV1};

/// Frozen H1/H2 known-answer vectors (spec-0002): `(preimage-bytes hex,
/// P=H1(bytes) compressed-G1, [k]P compressed-G1, F hex)`. These pin RFC-9380
/// hash-to-G1 and the chain BN254 Poseidon2 against the external reference. The
/// preimage bytes are spec-**v1** `canonical(tx)` outputs (V1, V5 from the spec-0002
/// set); `H1`/`H2` take any byte string, so they stay valid KATs of those strings now
/// that the live preimage is v2 (byte-exact conformance lives in `fp-canonical`). `[k]P`
/// uses the spec-0002 doc-fixed `k`.
const VECTORS: &[(&str, &str, &str, &str)] = &[
    (
        "50534f2d46502d763101000b6462633a47423a4e57424b033a000000000000000c04b7ec32d7a20000010000000068d28bc0",
        "919bd3ecc99128b2a37f9bb2d867d7216ee227262d5403d6d86ebdbb4cf94512d63ce0939af0131756c8102c7662b496",
        "95f41663c1915b5de1fa8107466acc15d481e504368af3cfd72e266b409e0e80266b9980d13ed98fb45e96cbafd0620a",
        "263c6ae70b52127b94e5edc4316809e38d7a52ffe6e7f9e68d063a818fd3fb4a",
    ),
    (
        "50534f2d46502d7631010018636c6162653a30303230313030373737373737373737373101e400000000000000010de0b6b3a763ffff010000000069551040",
        "9551ae0f37bf9008bdd47b3b1ff673dd94b866a417e68c07638072766e8aedc48514216ffe5fc47fe10f618dec5315cd",
        "a701c016813e59acf16353f6b3d78b8148234ce912a6502e8023f601593aabf3572f9e149f39296acbac4618d937a6c9",
        "1224960aee118628bd2989b9e2487a238609a693872fb77ec70a5e853102b1d3",
    ),
];

fn f_hex(f: &ark_bn254::Fr) -> String {
    use ark_ff::{BigInteger, PrimeField};
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    hex::encode(out)
}

/// `H1`: `h1(canonical(tx))` must compress to the frozen `P` (RFC 9380 / DST_H2C).
#[test]
fn h1_matches_spec0002_p() {
    for (canon_hex, p_hex, _, _) in VECTORS {
        let p = PsoFpV1::h1(&hex::decode(canon_hex).unwrap());
        assert_eq!(hex::encode(PsoFpV1::compress(&p)), *p_hex, "P mismatch");
    }
}

/// The live `canonical(tx)` of the V1 transaction is the spec-v2 preimage `fp-canonical`
/// pins — the blinded bank identifier in place of the plaintext one — and feeds the suite:
/// `H1` of it finalizes to a field element. (The full byte conformance lives in
/// `fp-canonical`; here we pin that the canonicalizer→core boundary carries the v2 bytes.)
#[test]
fn fp_canonical_preimage_is_the_v2_vector() {
    use fp_canonical::{bank_identifier_hash, canonical, Direction};
    // Exactly the V1 transaction (dbc:GB:NWBK, £12.34 debit, settling 2025-09-23).
    let pre = canonical(
        &bank_identifier_hash("dbc:GB:NWBK").unwrap(),
        826,
        12,
        340_000_000_000_000_000,
        Direction::Debit,
        1_758_628_800,
    );
    assert_eq!(
        hex::encode(&pre),
        "50534f2d46502d763202007aab269f59b84747f87ae43fce9d8cb253806e905de35d91ddc9e2308fdd62\
         033a000000000000000c04b7ec32d7a20000010000000068d28bc0",
        "live canonical(V1) != the fp-canonical v2 vector"
    );
    assert_ne!(
        hex::encode(&pre),
        VECTORS[0].0,
        "a v2 preimage never equals the v1 one"
    );
    let p = PsoFpV1::h1(&pre);
    assert!(PsoFpV1::finalize(&p).is_ok());
}

/// `H2`: `F = Poseidon2(DOMAIN_F, kp_hi, kp_lo)` over the frozen `[k]P` must
/// equal the frozen `F` (chain BN254 Poseidon2, byte-exact). Decodes `[k]P`
/// from its compressed form and finalizes through the suite.
#[test]
fn finalize_matches_spec0002_f() {
    use commonware_codec::DecodeExt;
    use fp_core::Point;
    for (_, _, kp_hex, f_expect) in VECTORS {
        let kp = <Point<PsoFpV1>>::decode(hex::decode(kp_hex).unwrap()).expect("decode [k]P");
        let f = PsoFpV1::finalize(&kp).unwrap();
        assert_eq!(f_hex(&f), *f_expect, "F mismatch");
    }
}

/// Full threshold OPRF (n=7, t=5 via N3f1): blind → t shards → combine → verify
/// vs PK_e → unblind. Checks F2 — the unblinded `[k_e]P` (and thus `F`) is
/// **blind-agnostic** (independent of rho) and **subset-agnostic** (independent
/// of which t-of-n responded). Random k (DKG), so it pins the protocol.
#[test]
fn threshold_round_trip_is_blind_and_subset_agnostic() {
    let mut rng = StdRng::seed_from_u64(0xF1);
    let (sharing, shares) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));
    assert_eq!(shares.len(), 7);
    let pk_e = sharing.public();

    let p = PsoFpV1::h1(&hex::decode(VECTORS[0].0).unwrap());

    // Run A: blind with rho_a, combine shards from nodes {0,1,2,3,4}.
    let rho_a = Scalar::random(&mut rng);
    let b_a = PsoFpV1::blind(&p, &rho_a);
    let parts_a: Vec<_> = shares[0..5]
        .iter()
        .map(|s| PsoFpV1::node_eval(s, &b_a))
        .collect();
    let sigma_a = PsoFpV1::combine(&sharing, &parts_a).expect("combine A");
    assert!(
        PsoFpV1::verify_combined(pk_e, &b_a, &sigma_a),
        "PK_e pairing A"
    );
    let kp_a = PsoFpV1::unblind(&sigma_a, &rho_a);

    // Run B: different rho_b, a different t-subset {2,3,4,5,6}.
    let rho_b = Scalar::random(&mut rng);
    let b_b = PsoFpV1::blind(&p, &rho_b);
    let parts_b: Vec<_> = shares[2..7]
        .iter()
        .map(|s| PsoFpV1::node_eval(s, &b_b))
        .collect();
    let sigma_b = PsoFpV1::combine(&sharing, &parts_b).expect("combine B");
    assert!(
        PsoFpV1::verify_combined(pk_e, &b_b, &sigma_b),
        "PK_e pairing B"
    );
    let kp_b = PsoFpV1::unblind(&sigma_b, &rho_b);

    // F2: identical unblinded point ⇒ identical fingerprint, across blind+subset.
    assert_eq!(
        PsoFpV1::compress(&kp_a),
        PsoFpV1::compress(&kp_b),
        "[k_e]P not agnostic"
    );
    assert_eq!(
        PsoFpV1::finalize(&kp_a).unwrap(),
        PsoFpV1::finalize(&kp_b).unwrap(),
        "F not agnostic"
    );
}

/// S3 per-shard fallback: each shard pairing-verifies against its share key
/// `Y_i`; a wrong key is rejected (bad-node attribution).
#[test]
fn per_shard_verification_attributes_nodes() {
    let mut rng = StdRng::seed_from_u64(0x5);
    let (_sharing, shares) =
        dkg::deal_anonymous::<MinSig, N3f1>(&mut rng, Mode::NonZeroCounter, NZU32!(7));

    let p = PsoFpV1::h1(&hex::decode(VECTORS[1].0).unwrap());
    let rho = Scalar::random(&mut rng);
    let b = PsoFpV1::blind(&p, &rho);

    let shard0 = PsoFpV1::node_eval(&shares[0], &b);
    let y0 = shares[0].public::<MinSig>();
    let y1 = shares[1].public::<MinSig>();
    assert!(
        PsoFpV1::verify_shard(&y0, &b, &shard0.value),
        "shard0 vs Y0 should pass"
    );
    assert!(
        !PsoFpV1::verify_shard(&y1, &b, &shard0.value),
        "shard0 vs Y1 should fail"
    );
}
