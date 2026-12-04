//! Conformance against the **frozen** spec-0002 test vectors — the cross-SRA
//! interop contract. A single mismatched byte = a different fingerprint = silent
//! dedup failure, so these are byte-exact and must never be relaxed.
//!
//! v2: the preimage carries the 32-byte [`bank_identifier_hash`] of the normalized
//! identifier where v1 carried the identifier itself. The bank/amount/direction/
//! normalization columns are unchanged from the v1 vectors; `bank_hash_hex` is the
//! cross-repo pin a producer (the BDP) reproduces bit-exactly.

use fp_canonical::{
    bank_identifier_hash, canonical, epoch_of, normalize_bank_id, parse_bank_identifier_hash,
    CanonError, Direction, BANK_ID_HASH_LEN,
};

/// (input bank_id, normalized, its hash, ccy, base, atto, direction, settlement_secs, epoch,
/// canonical hex)
///
/// `epoch` is the key epoch at `genesis_secs = 0` — epochs are genesis-relative
/// (`⌊(secs − genesis) / 604800⌋`), so the column pins the arithmetic, not a
/// deployment's numbering (each network counts from its own genesis instant).
struct Vector {
    raw_bank: &'static str,
    norm_bank: &'static str,
    bank_hash_hex: &'static str,
    ccy: u16,
    base: u64,
    atto: u64,
    dir: Direction,
    secs: u64,
    epoch: u32,
    canonical_hex: &'static str,
}

const VECTORS: &[Vector] = &[
    Vector {
        raw_bank: "dbc:GB:NWBK",
        norm_bank: "dbc:GB:NWBK",
        bank_hash_hex: "007aab269f59b84747f87ae43fce9d8cb253806e905de35d91ddc9e2308fdd62",
        ccy: 826,
        base: 12,
        atto: 340_000_000_000_000_000,
        dir: Direction::Debit,
        secs: 1_758_628_800,
        epoch: 2907,
        canonical_hex: "50534f2d46502d763202007aab269f59b84747f87ae43fce9d8cb253806e905de35d91ddc9e2308fdd62033a000000000000000c04b7ec32d7a20000010000000068d28bc0",
    },
    Vector {
        raw_bank: "aba:021000021",
        norm_bank: "aba:021000021",
        bank_hash_hex: "256ac95ba0af8c0d4c6545dc88f676e418fedf22fc1a30d1b2c8ce6eb63ca104",
        ccy: 840,
        base: 100,
        atto: 0,
        dir: Direction::Debit,
        secs: 1_758_628_800,
        epoch: 2907,
        canonical_hex: "50534f2d46502d763202256ac95ba0af8c0d4c6545dc88f676e418fedf22fc1a30d1b2c8ce6eb63ca104034800000000000000640000000000000000010000000068d28bc0",
    },
    Vector {
        raw_bank: "BIC:nwbkgb2lXXX",
        norm_bank: "bic:NWBKGB2L",
        bank_hash_hex: "29c0599a47328ebdbc0b03ae809b429181b24121f6b2312f56f74811fabcd153",
        ccy: 978,
        base: 0,
        atto: 50_000_000_000_000_000,
        dir: Direction::Credit,
        secs: 1_759_320_000,
        epoch: 2908,
        canonical_hex: "50534f2d46502d76320229c0599a47328ebdbc0b03ae809b429181b24121f6b2312f56f74811fabcd15303d2000000000000000000b1a2bc2ec50000020000000068dd17c0",
    },
    Vector {
        raw_bank: "infsc:sbin0001234",
        norm_bank: "infsc:SBIN0001234",
        bank_hash_hex: "29d1d6ee77a9194cd7214bf8fc318ce5e74ba58d16cd16186ea5988cbd9aeb18",
        ccy: 356,
        base: 2500,
        atto: 0,
        dir: Direction::Debit,
        secs: 1_755_259_200,
        epoch: 2902,
        canonical_hex: "50534f2d46502d76320229d1d6ee77a9194cd7214bf8fc318ce5e74ba58d16cd16186ea5988cbd9aeb18016400000000000009c400000000000000000100000000689f2140",
    },
    Vector {
        raw_bank: "clabe:002010077777777771",
        norm_bank: "clabe:002010077777777771",
        bank_hash_hex: "181e2c908dd95c66225d272e796ba2f88ce2cf68d62593538ad87eccbd55b000",
        ccy: 484,
        base: 1,
        atto: 999_999_999_999_999_999,
        dir: Direction::Debit,
        secs: 1_767_182_400,
        epoch: 2921,
        canonical_hex: "50534f2d46502d763202181e2c908dd95c66225d272e796ba2f88ce2cf68d62593538ad87eccbd55b00001e400000000000000010de0b6b3a763ffff010000000069551040",
    },
];

#[test]
fn canonical_matches_spec0002_bytes() {
    for v in VECTORS {
        let hash = bank_identifier_hash(v.raw_bank).unwrap();
        let bytes = canonical(&hash, v.ccy, v.base, v.atto, v.dir, v.secs);
        assert_eq!(
            hex::encode(&bytes),
            v.canonical_hex,
            "canonical(tx) byte mismatch for {}",
            v.raw_bank
        );
    }
}

#[test]
fn epoch_derives_from_settlement_seconds() {
    for v in VECTORS {
        assert_eq!(epoch_of(v.secs, 0), v.epoch, "epoch for {}", v.raw_bank);
    }
    // Epoch is ⌊(secs − genesis) / (7·86400)⌋ — one week per epoch, seconds-derived,
    // counted from the network's genesis instant.
    assert_eq!(epoch_of(0, 0), 0);
    assert_eq!(epoch_of(604_799, 0), 0);
    assert_eq!(epoch_of(604_800, 0), 1);
}

/// Epochs are genesis-relative: the same settlement instant lands in a different
/// epoch on networks with different genesis instants, epoch 0 opens exactly at
/// genesis, and a pre-genesis settlement (the launch-window backlog) saturates
/// into epoch 0 instead of underflowing.
#[test]
fn epoch_is_genesis_relative_and_saturates_before_genesis() {
    const GENESIS: u64 = 1_758_628_800;
    // Genesis itself opens epoch 0; the boundary is 7 days of network time later.
    assert_eq!(epoch_of(GENESIS, GENESIS), 0);
    assert_eq!(epoch_of(GENESIS + 604_799, GENESIS), 0);
    assert_eq!(epoch_of(GENESIS + 604_800, GENESIS), 1);
    // A settlement 20 days before genesis (inside the 21-day acceptance window at
    // launch) shares epoch 0 — never a panic, never a huge wrapped epoch.
    assert_eq!(epoch_of(GENESIS - 20 * 86_400, GENESIS), 0);
    assert_eq!(epoch_of(0, GENESIS), 0);
}

/// Seconds precision is real: two settlements one second apart on the same day
/// yield different preimages (and thus different fingerprints).
#[test]
fn one_second_difference_changes_preimage() {
    let hash = bank_identifier_hash("dbc:GB:NWBK").unwrap();
    let a = canonical(&hash, 826, 12, 0, Direction::Debit, 1_758_628_800);
    let b = canonical(&hash, 826, 12, 0, Direction::Debit, 1_758_628_801);
    assert_ne!(a, b, "1s difference must change the preimage");
}

#[test]
fn bank_id_normalization_matches_spec0002() {
    for v in VECTORS {
        assert_eq!(
            normalize_bank_id(v.raw_bank).unwrap(),
            v.norm_bank,
            "norm {}",
            v.raw_bank
        );
    }
}

/// spec-0001 §4: parse on the FIRST colon only — `dbc`'s value keeps its colon.
#[test]
fn first_colon_split_preserves_inner_colons() {
    assert_eq!(normalize_bank_id("dbc:GB:NWBK").unwrap(), "dbc:GB:NWBK");
    assert_eq!(
        normalize_bank_id("  DBC : gb:nwbk ").unwrap(),
        "dbc:GB:NWBK"
    );
}

/// `bic`: lowercase input, 11→8 `XXX`-branch strip, spaces removed.
#[test]
fn bic_uppercases_and_strips_xxx_branch() {
    assert_eq!(
        normalize_bank_id("BIC:nwbkgb2lXXX").unwrap(),
        "bic:NWBKGB2L"
    );
    assert_eq!(
        normalize_bank_id("bic: nwbk gb2l ").unwrap(),
        "bic:NWBKGB2L"
    );
    assert_eq!(normalize_bank_id("bic:NWBKGB2L").unwrap(), "bic:NWBKGB2L");
    assert_eq!(
        normalize_bank_id("bic:NWBKGB2L123").unwrap(),
        "bic:NWBKGB2L123"
    );
}

/// Numeric schemes keep leading zeros and case verbatim (spaces removed).
#[test]
fn numeric_schemes_keep_leading_zeros() {
    assert_eq!(normalize_bank_id("aba:021000021").unwrap(), "aba:021000021");
    assert_eq!(
        normalize_bank_id("aba: 0210 00021 ").unwrap(),
        "aba:021000021"
    );
    assert_eq!(
        normalize_bank_id("clabe:002010077777777771").unwrap(),
        "clabe:002010077777777771"
    );
}

/// The hash pins: what a producer must reproduce bit-exactly for each identifier.
#[test]
fn bank_identifier_hash_matches_the_cross_repo_pins() {
    for v in VECTORS {
        assert_eq!(
            hex::encode(bank_identifier_hash(v.raw_bank).unwrap()),
            v.bank_hash_hex,
            "hash of {}",
            v.raw_bank
        );
    }
    // A provider's own institution id, the fallback where no bank-issued identifier exists.
    // Case is kept: such ids are case-sensitive.
    assert_eq!(
        hex::encode(bank_identifier_hash("plaid:ins_3").unwrap()),
        PLAID_INS_3_HASH_HEX
    );
    assert_ne!(
        bank_identifier_hash("plaid:ins_3").unwrap(),
        bank_identifier_hash("plaid:INS_3").unwrap()
    );
}

const PLAID_INS_3_HASH_HEX: &str =
    "21281123100ca3f51f6921e6bdcebb454f381d4cec3a4a490c4df60eb21c4b23";

/// The hash is of the normalized identifier, so every spelling one normalization merges
/// hashes alike — and the scheme is part of what is hashed.
#[test]
fn hash_follows_normalization_and_the_scheme() {
    for v in VECTORS {
        assert_eq!(
            bank_identifier_hash(v.raw_bank).unwrap(),
            bank_identifier_hash(v.norm_bank).unwrap(),
            "{}",
            v.raw_bank
        );
    }
    assert_eq!(
        bank_identifier_hash("  DBC : gb:nwbk ").unwrap(),
        bank_identifier_hash("dbc:GB:NWBK").unwrap()
    );
    assert_ne!(
        bank_identifier_hash("aba:021000021").unwrap(),
        bank_identifier_hash("cacpa:021000021").unwrap(),
        "same value under another scheme"
    );
}

/// Chunks are 31 bytes and the length is absorbed: identifiers either side of a chunk
/// boundary, and one that differs only by trailing zero bytes a padded chunk would hide,
/// all hash apart.
#[test]
fn chunk_boundaries_and_padding_are_unambiguous() {
    let at = |n: usize| format!("x:{}", "a".repeat(n - 2));
    let hashes: Vec<_> = [30, 31, 32, 62, 63]
        .into_iter()
        .map(|n| bank_identifier_hash(&at(n)).unwrap())
        .collect();
    for (i, a) in hashes.iter().enumerate() {
        for b in &hashes[i + 1..] {
            assert_ne!(a, b);
        }
    }
    assert_ne!(
        bank_identifier_hash("x:a").unwrap(),
        bank_identifier_hash("x:a\0").unwrap(),
        "a trailing NUL is not padding"
    );
}

/// Every hash is a canonical field element, so it survives the service's check unchanged.
#[test]
fn every_hash_parses_back() {
    for v in VECTORS {
        let hash = bank_identifier_hash(v.raw_bank).unwrap();
        assert_eq!(parse_bank_identifier_hash(&hash), Ok(hash));
    }
}

/// The service accepts exactly 32 bytes below the modulus.
#[test]
fn a_malformed_hash_is_refused() {
    assert_eq!(
        parse_bank_identifier_hash(&[0u8; 31]),
        Err(CanonError::BankIdHashLength(31))
    );
    assert_eq!(
        parse_bank_identifier_hash(&[]),
        Err(CanonError::BankIdHashLength(0))
    );
    assert_eq!(
        parse_bank_identifier_hash(&[0u8; 33]),
        Err(CanonError::BankIdHashLength(33))
    );
    // All-ones is above the BN254 modulus; so is the modulus itself.
    assert_eq!(
        parse_bank_identifier_hash(&[0xFF; BANK_ID_HASH_LEN]),
        Err(CanonError::BankIdHashNotCanonical)
    );
    let modulus =
        hex::decode("30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001").unwrap();
    assert_eq!(
        parse_bank_identifier_hash(&modulus),
        Err(CanonError::BankIdHashNotCanonical)
    );
    let mut below = modulus.clone();
    below[31] = 0;
    assert!(parse_bank_identifier_hash(&below).is_ok());
}

/// The preimage layout, field by field.
#[test]
fn canonical_layout_is_pinned() {
    let bytes = canonical(&[0xAB; 32], 826, 12, 34, Direction::Credit, 56);
    assert_eq!(bytes.len(), 9 + 1 + 32 + 2 + 8 + 8 + 1 + 8);
    assert_eq!(&bytes[..9], b"PSO-FP-v2");
    assert_eq!(bytes[9], 2, "spec_version");
    assert_eq!(&bytes[10..42], &[0xAB; 32], "bank_identifier_hash");
    assert_eq!(&bytes[42..44], &826u16.to_be_bytes());
    assert_eq!(&bytes[44..52], &12u64.to_be_bytes());
    assert_eq!(&bytes[52..60], &34u64.to_be_bytes());
    assert_eq!(bytes[60], 2, "direction");
    assert_eq!(&bytes[61..], &56u64.to_be_bytes());
}

/// Rejected inputs (spec-0002 §Rejected) take the exception path — never a
/// partial fingerprint.
#[test]
fn unfingerprintable_inputs_are_rejected() {
    assert_eq!(normalize_bank_id(""), Err(CanonError::MissingScheme));
    assert_eq!(
        normalize_bank_id("NWBKGB2L"),
        Err(CanonError::MissingScheme)
    ); // no scheme
    assert_eq!(normalize_bank_id(":value"), Err(CanonError::EmptyScheme));
    assert_eq!(normalize_bank_id("bic:   "), Err(CanonError::EmptyValue));
    assert_eq!(bank_identifier_hash(""), Err(CanonError::MissingScheme));
    assert_eq!(bank_identifier_hash("dbc:  "), Err(CanonError::EmptyValue));
}

/// Direction byte round-trips and rejects out-of-range values.
#[test]
fn direction_bytes() {
    assert_eq!(Direction::Unspecified.as_u8(), 0);
    assert_eq!(Direction::Debit.as_u8(), 1);
    assert_eq!(Direction::Credit.as_u8(), 2);
    assert_eq!(Direction::from_u8(2), Ok(Direction::Credit));
    assert_eq!(Direction::from_u8(3), Err(CanonError::InvalidDirection(3)));
}
