//! Conformance against the **frozen** spec-0002 test vectors — the cross-SRA
//! interop contract. A single mismatched byte = a different fingerprint = silent
//! dedup failure, so these are byte-exact and must never be relaxed.
//!
//! v1 (seconds-precision settlement date): the trailing date field is the
//! settlement instant as `u64` Unix seconds, big-endian (not a day-truncated
//! `worldwide_day`). The bank/amount/direction/normalization columns are
//! unchanged from the original vectors.

use fp_canonical::{
    canonical, canonical_with_policy, epoch_of, normalize_bank_id, CanonError, Direction,
    SchemePolicy, SchemePolicyError, DEFAULT_SCHEMES,
};

/// (input bank_id, normalized, ccy, base, atto, direction, settlement_secs, epoch, canonical hex)
///
/// `epoch` is the key epoch at `genesis_secs = 0` — epochs are genesis-relative
/// (`⌊(secs − genesis) / 604800⌋`), so the column pins the arithmetic, not a
/// deployment's numbering (each network counts from its own genesis instant).
struct Vector {
    raw_bank: &'static str,
    norm_bank: &'static str,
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
        ccy: 826,
        base: 12,
        atto: 340_000_000_000_000_000,
        dir: Direction::Debit,
        secs: 1_758_628_800,
        epoch: 2907,
        canonical_hex: "50534f2d46502d763101000b6462633a47423a4e57424b033a000000000000000c04b7ec32d7a20000010000000068d28bc0",
    },
    Vector {
        raw_bank: "aba:021000021",
        norm_bank: "aba:021000021",
        ccy: 840,
        base: 100,
        atto: 0,
        dir: Direction::Debit,
        secs: 1_758_628_800,
        epoch: 2907,
        canonical_hex: "50534f2d46502d763101000d6162613a303231303030303231034800000000000000640000000000000000010000000068d28bc0",
    },
    Vector {
        raw_bank: "BIC:nwbkgb2lXXX",
        norm_bank: "bic:NWBKGB2L",
        ccy: 978,
        base: 0,
        atto: 50_000_000_000_000_000,
        dir: Direction::Credit,
        secs: 1_759_320_000,
        epoch: 2908,
        canonical_hex: "50534f2d46502d763101000c6269633a4e57424b4742324c03d2000000000000000000b1a2bc2ec50000020000000068dd17c0",
    },
    Vector {
        raw_bank: "infsc:sbin0001234",
        norm_bank: "infsc:SBIN0001234",
        ccy: 356,
        base: 2500,
        atto: 0,
        dir: Direction::Debit,
        secs: 1_755_259_200,
        epoch: 2902,
        canonical_hex: "50534f2d46502d7631010011696e6673633a5342494e30303031323334016400000000000009c400000000000000000100000000689f2140",
    },
    Vector {
        raw_bank: "clabe:002010077777777771",
        norm_bank: "clabe:002010077777777771",
        ccy: 484,
        base: 1,
        atto: 999_999_999_999_999_999,
        dir: Direction::Debit,
        secs: 1_767_182_400,
        epoch: 2921,
        canonical_hex: "50534f2d46502d7631010018636c6162653a30303230313030373737373737373737373101e400000000000000010de0b6b3a763ffff010000000069551040",
    },
];

#[test]
fn canonical_matches_spec0002_bytes() {
    for v in VECTORS {
        let bytes = canonical(v.raw_bank, v.ccy, v.base, v.atto, v.dir, v.secs).unwrap();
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
    let a = canonical("dbc:GB:NWBK", 826, 12, 0, Direction::Debit, 1_758_628_800).unwrap();
    let b = canonical("dbc:GB:NWBK", 826, 12, 0, Direction::Debit, 1_758_628_801).unwrap();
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

/// The default policy accepts `dbc` + `aba` and produces bytes identical to the
/// unrestricted `canonical`; every other scheme takes the exception path.
#[test]
fn default_policy_accepts_dbc_and_aba() {
    assert_eq!(DEFAULT_SCHEMES, ["dbc", "aba"]);
    let policy = SchemePolicy::default();
    for v in &VECTORS[..2] {
        // dbc, aba
        let strict =
            canonical_with_policy(&policy, v.raw_bank, v.ccy, v.base, v.atto, v.dir, v.secs)
                .unwrap();
        assert_eq!(
            hex::encode(&strict),
            v.canonical_hex,
            "policy path must not change the bytes"
        );
    }
    for raw in [
        "bic:NWBKGB2L",
        "infsc:SBIN0001234",
        "clabe:002010077777777771",
    ] {
        let scheme = raw.split(':').next().unwrap().to_string();
        assert_eq!(
            canonical_with_policy(&policy, raw, 826, 1, 0, Direction::Debit, 1_758_628_800),
            Err(CanonError::UnsupportedScheme(scheme)),
            "{raw} must be rejected (default policy is dbc + aba)",
        );
    }
}

/// A configured policy gates exactly its own set — a scheme the default accepts
/// (`aba`) is rejected under a `dbc`-only policy, and one it rejects (`bic`) is
/// accepted when configured. Entries are trimmed/lowercased/deduplicated.
#[test]
fn configured_policy_gates_its_own_set() {
    let dbc_only = SchemePolicy::new(["DBC"]).unwrap();
    assert!(dbc_only.accepts("dbc"));
    assert_eq!(
        canonical_with_policy(
            &dbc_only,
            "aba:021000021",
            840,
            100,
            0,
            Direction::Debit,
            1_758_628_800
        ),
        Err(CanonError::UnsupportedScheme("aba".to_string())),
    );

    let with_bic = SchemePolicy::new([" Bic ", "bic", "dbc"]).unwrap();
    assert_eq!(
        with_bic.schemes().collect::<Vec<_>>(),
        ["bic", "dbc"],
        "trimmed, lowercased, deduped"
    );
    assert_eq!(with_bic.to_string(), "bic, dbc");
    let v = &VECTORS[2]; // bic
    let bytes =
        canonical_with_policy(&with_bic, v.raw_bank, v.ccy, v.base, v.atto, v.dir, v.secs).unwrap();
    assert_eq!(hex::encode(&bytes), v.canonical_hex);
}

/// A misconfigured scheme list fails at construction (i.e. at node startup), not
/// silently at the first transaction.
#[test]
fn malformed_scheme_list_is_rejected() {
    assert_eq!(
        SchemePolicy::new(Vec::<String>::new()),
        Err(SchemePolicyError::Empty)
    );
    assert_eq!(
        SchemePolicy::new([" "]),
        Err(SchemePolicyError::InvalidScheme(" ".to_string()))
    );
    // A pasted `{scheme}:{value}` or an inner space is a config typo, not a scheme.
    assert_eq!(
        SchemePolicy::new(["dbc:"]),
        Err(SchemePolicyError::InvalidScheme("dbc:".to_string()))
    );
    assert_eq!(
        SchemePolicy::new(["dbc", "a ba"]),
        Err(SchemePolicyError::InvalidScheme("a ba".to_string()))
    );
}

/// The scheme gate runs before normalization, so a structurally broken
/// identifier still reports the structural fault (not "unsupported scheme").
#[test]
fn policy_path_keeps_structural_errors() {
    let policy = SchemePolicy::default();
    assert_eq!(
        canonical_with_policy(&policy, "NWBKGB2L", 826, 1, 0, Direction::Debit, 1),
        Err(CanonError::MissingScheme),
    );
    assert_eq!(
        canonical_with_policy(&policy, "dbc:  ", 826, 1, 0, Direction::Debit, 1),
        Err(CanonError::EmptyValue),
    );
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
    assert_eq!(
        canonical("", 826, 1, 0, Direction::Debit, 1),
        Err(CanonError::MissingScheme)
    );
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
