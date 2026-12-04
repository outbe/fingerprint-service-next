//! # fp-canonical — the dedup preimage (spec-0001 `canonical(tx)`)
//!
//! The exact, total, deterministic byte string that is the **only** thing
//! distinguishing one transaction from another for cross-SRA dedup
//! (`spec-0001-canonical-transaction`). The fingerprint is
//! `F = H2(canonical(tx), H1(canonical(tx))^{k_e})`; this crate produces
//! `canonical(tx)` — the `H1` input — and the [`bank_identifier_hash`] a producer puts in
//! it. Beside them, [`enclave`] holds the bytes a BDP enclave signs for each request and
//! the Ed25519 rule they are verified under.
//!
//! > ⚠️ **The single most fragile dependency in the system.** Every SRA,
//! > aggregator, and attester MUST produce byte-identical `canonical(tx)` for the
//! > same underlying bank transaction, or the same money is deduped twice. Any
//! > change to the field set, order, normalization, or encoding is a **new spec
//! > version**, never a mutation in place.
//!
//! ## The bank identifier is blinded
//!
//! The service never sees a bank identifier, only its 32-byte hash: the producer
//! normalizes its self-describing `{scheme}:{value}` identifier ([`normalize_bank_id`])
//! and hashes it ([`bank_identifier_hash`]) before anything leaves it. Which scheme an
//! identifier was written in is therefore invisible here, and the service accepts any:
//! a routing number (`aba:…`), a domestic bank code (`dbc:…`), or a provider's own
//! institution id where no bank-issued one exists (`plaid:…`).
//!
//! ```text
//! bank_identifier_hash(raw) :=
//!     id     = UTF-8 of normalize_bank_id(raw)
//!     chunks = id in 31-byte pieces, the last zero-padded on the right
//!     h      = Poseidon2_BN254( Fr(SHA-256("PSO-BANK-ID-v1")[0..31]),
//!                               Fr(len(id)),
//!                               Fr_be(chunk_1), …, Fr_be(chunk_k) )
//!     → h as 32 bytes big-endian (a canonical field element, left zero-padded)
//! ```
//!
//! `Poseidon2_BN254` is `pso-poseidon`'s `PoseidonHasher::hash` (the circuit framing; a
//! final permutation always), and the tag is derived the way the dedup leaf's is: 31 bytes,
//! so it is below the modulus without a reduction. A 31-byte chunk is below the modulus for
//! the same reason, so no chunk is ever reduced. The hash is unkeyed: it hides the scheme
//! from the service, not the value from anyone willing to hash every routing number.
//!
//! ## Encoding (spec-0001 §6, v2)
//!
//! ```text
//! canonical(tx) :=
//!     "PSO-FP-v2"           (9B ASCII DST)
//!  || 0x02                  (u8 spec_version)
//!  || bank_identifier_hash  (32B, a canonical BN254 field element)
//!  || u16(currency_iso_num) BE
//!  || u64(base) BE
//!  || u64(atto) BE
//!  || u8(direction)         (0 unspec | 1 debit | 2 credit)
//!  || u64(settlement_date)  BE, **Unix seconds** when the tx settled
//! ```
//!
//! v1 carried the normalized identifier itself (`u16 len ‖ UTF-8`) and restricted it to a
//! configured scheme set. v2 replaces both with the fixed-length hash, so a v1 and a v2
//! preimage of the same transaction never coincide.
//!
//! The date is the raw **settlement instant in seconds** (not truncated to a
//! day). The key epoch is derived separately from the same seconds, relative to
//! the network's genesis instant (`⌊(secs − genesis_secs) / EPOCH_LEN_SECS⌋`,
//! see [`epoch_of`]) and is **not** part of the preimage.

use ark_bn254::Fr;
use ark_ff::{BigInteger, PrimeField};
use pso_poseidon::{Poseidon2, PoseidonHasher};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub mod enclave;

/// Domain-separation tag prefixing every preimage (distinct from the `H1`
/// hash-to-curve DST). ASCII, no terminator.
pub const DST: &[u8] = b"PSO-FP-v2";
/// Preimage layout version. Bumping this is a new spec (`PSO-FP-v3`).
pub const SPEC_VERSION: u8 = 2;
/// Preimage of the bank-identifier hash's domain tag (see [`bank_identifier_hash`]).
pub const BANK_ID_DST: &[u8] = b"PSO-BANK-ID-v1";
/// Length of a [`bank_identifier_hash`]: one BN254 field element, big-endian.
pub const BANK_ID_HASH_LEN: usize = 32;
/// Bytes of the normalized identifier absorbed per field element: 31, so every chunk is
/// below the modulus whatever its bytes are.
const BANK_ID_CHUNK: usize = 31;
/// Canonical epoch length in days (`L`, spec-0001 §5) — the **single** cross-repo home of
/// this constant: `fp_state`'s window/directory arithmetic derives from it (no local twin),
/// pinned by fp-state's `expiry_agrees_with_the_directorys_canonical_window` cross-check.
pub const EPOCH_LEN_DAYS: u32 = 7;
/// Epoch length in seconds (`L · 86400`) — the granularity of key selection.
pub const EPOCH_LEN_SECS: u64 = EPOCH_LEN_DAYS as u64 * 86_400;
/// Settlement-lag acceptance window in days (`W`, spec-0001 §5) — single home, as with
/// [`EPOCH_LEN_DAYS`].
pub const WINDOW_DAYS: u32 = 21;
/// Seconds per canonical day — the unit [`EPOCH_LEN_DAYS`]/[`WINDOW_DAYS`] count in.
pub const SECS_PER_DAY: u64 = 86_400;

/// The deployment calendar: the genesis instant plus the day length — the ONE mapping from
/// Unix seconds to the genesis-relative day/epoch arithmetic, shared by the consensus clock
/// (`docs/consensus-time.md`: `day = (block_ts − genesis_secs) / day_secs`) and the client
/// settlement boundary ([`Calendar::epoch_of`]). `day_secs` is [`SECS_PER_DAY`] in
/// production and compressible in tests (`epoch_len_secs = EPOCH_LEN_DAYS × day_secs`);
/// every party of one deployment must share both fields — they are consensus-binding
/// (folded into the FS genesis digest, so a mismatched node cannot join).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calendar {
    /// The consensus genesis instant (Unix seconds); epoch 0 / day 0 open here.
    pub genesis_secs: u64,
    /// Seconds per calendar day (never 0; [`SECS_PER_DAY`] in production).
    pub day_secs: u64,
}

impl Calendar {
    /// A calendar with an explicit day length (test compression). `day_secs` is clamped to
    /// ≥ 1 so the arithmetic can stay total.
    pub const fn new(genesis_secs: u64, day_secs: u64) -> Self {
        Self {
            genesis_secs,
            day_secs: if day_secs == 0 { 1 } else { day_secs },
        }
    }

    /// The production calendar: real 86 400-second days.
    pub const fn production(genesis_secs: u64) -> Self {
        Self::new(genesis_secs, SECS_PER_DAY)
    }

    /// Epoch length in seconds under this calendar (`L · day_secs`).
    pub const fn epoch_len_secs(&self) -> u64 {
        EPOCH_LEN_DAYS as u64 * self.day_secs
    }

    /// The genesis-relative day of a Unix instant (saturating: pre-genesis → day 0).
    pub const fn day_of(&self, secs: u64) -> u64 {
        secs.saturating_sub(self.genesis_secs) / self.day_secs
    }

    /// The key epoch of a settlement instant — `⌊day / L⌋`, identical to the classic
    /// `⌊(secs − genesis) / (L · day_secs)⌋` (floor division composes), so under the
    /// production calendar this equals [`epoch_of`].
    pub const fn epoch_of(&self, settlement_secs: u64) -> u32 {
        (self.day_of(settlement_secs) / EPOCH_LEN_DAYS as u64) as u32
    }
}

/// The raw debit/credit signal (spec-0001 §4.3), one byte in the preimage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// `0x00` — unspecified.
    Unspecified,
    /// `0x01` — debit (money out).
    Debit,
    /// `0x02` — credit (money in).
    Credit,
}

impl Direction {
    /// The on-wire byte.
    pub const fn as_u8(self) -> u8 {
        match self {
            Direction::Unspecified => 0,
            Direction::Debit => 1,
            Direction::Credit => 2,
        }
    }

    /// Parse a direction byte (`0x00|0x01|0x02`).
    pub const fn from_u8(b: u8) -> Result<Self, CanonError> {
        match b {
            0 => Ok(Direction::Unspecified),
            1 => Ok(Direction::Debit),
            2 => Ok(Direction::Credit),
            other => Err(CanonError::InvalidDirection(other)),
        }
    }
}

/// Why a transaction is **not fingerprintable** — it MUST take the exception
/// path (spec-0001 §8), never receive a partial/degraded fingerprint.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CanonError {
    /// No `{scheme}:{value}` separator in the bank identifier.
    #[error("bank_identifier has no scheme separator ':'")]
    MissingScheme,
    /// Empty scheme before the first colon.
    #[error("bank_identifier scheme is empty")]
    EmptyScheme,
    /// Empty value after normalization (e.g. blank or whitespace-only).
    #[error("bank_identifier value is empty after normalization")]
    EmptyValue,
    /// A bank-identifier hash that is not [`BANK_ID_HASH_LEN`] bytes long.
    #[error("bank_identifier_hash is {0} bytes, expected 32")]
    BankIdHashLength(usize),
    /// A bank-identifier hash that is not a canonical field element (`≥` the modulus), so
    /// no [`bank_identifier_hash`] can have produced it.
    #[error("bank_identifier_hash is not a canonical field element")]
    BankIdHashNotCanonical,
    /// Direction byte outside `{0,1,2}`.
    #[error("invalid direction byte {0}")]
    InvalidDirection(u8),
}

/// Normalize a self-describing `{scheme}:{value}` bank identifier (spec-0001
/// §4.1). Parses on the **first** colon (so `dbc:GB:NWBK`'s value keeps its
/// colon); lowercases the scheme; per-scheme normalizes the value: `bic`
/// uppercased + spaces stripped + 11→8 `XXX`-branch drop; `dbc`/`infsc`
/// uppercased; every numeric scheme kept verbatim (spaces stripped, leading
/// zeros and case preserved). Mirrors the spec-0002 reference generator exactly.
///
/// The first step of [`bank_identifier_hash`]: producers normalize, then hash; the
/// service never normalizes anything.
pub fn normalize_bank_id(raw: &str) -> Result<String, CanonError> {
    let raw = raw.trim();
    let (scheme, value) = raw.split_once(':').ok_or(CanonError::MissingScheme)?;
    let scheme = scheme.trim().to_ascii_lowercase();
    if scheme.is_empty() {
        return Err(CanonError::EmptyScheme);
    }
    let value = value.trim();
    let value = match scheme.as_str() {
        "bic" => {
            let mut v = value.to_ascii_uppercase().replace(' ', "");
            if v.len() == 11 && v.ends_with("XXX") {
                v.truncate(8);
            }
            v
        }
        "dbc" | "infsc" => value.to_ascii_uppercase(),
        // Numeric-code schemes (aba, aubsb, …, clabe, cbu): keep digits verbatim —
        // do not strip leading zeros (significant) or change case.
        _ => value.replace(' ', ""),
    };
    if value.is_empty() {
        return Err(CanonError::EmptyValue);
    }
    Ok(format!("{scheme}:{value}"))
}

/// The 32-byte blinded form of a self-describing `{scheme}:{value}` bank identifier — the
/// only form of it the service ever sees (layout in the crate docs). Normalizes `raw` first
/// ([`normalize_bank_id`]), so every spelling one normalization merges hashes alike.
///
/// Fails only where normalization does: an identifier without a scheme or a value is not
/// fingerprintable.
pub fn bank_identifier_hash(raw: &str) -> Result<[u8; BANK_ID_HASH_LEN], CanonError> {
    let id = normalize_bank_id(raw)?;
    let id = id.as_bytes();
    let mut inputs = Vec::with_capacity(2 + id.len().div_ceil(BANK_ID_CHUNK));
    inputs.push(bank_id_domain_tag());
    inputs.push(Fr::from(id.len() as u64));
    for chunk in id.chunks(BANK_ID_CHUNK) {
        let mut padded = [0u8; BANK_ID_CHUNK];
        padded[..chunk.len()].copy_from_slice(chunk);
        inputs.push(Fr::from_be_bytes_mod_order(&padded));
    }
    let hash = Poseidon2::new()
        .hash(&inputs)
        // The Poseidon2 sponge is total: `Result` exists only for the trait's other hasher.
        .expect("poseidon2 hashes any number of field elements");
    Ok(fr_to_be32(&hash))
}

/// Read a bank-identifier hash as a request carries it: exactly [`BANK_ID_HASH_LEN`]
/// bytes, and a canonical field element — anything else no [`bank_identifier_hash`] can
/// have produced, and two encodings of one element would split one bank across two
/// fingerprints.
pub fn parse_bank_identifier_hash(bytes: &[u8]) -> Result<[u8; BANK_ID_HASH_LEN], CanonError> {
    let hash: [u8; BANK_ID_HASH_LEN] = bytes
        .try_into()
        .map_err(|_| CanonError::BankIdHashLength(bytes.len()))?;
    if fr_to_be32(&Fr::from_be_bytes_mod_order(&hash)) != hash {
        return Err(CanonError::BankIdHashNotCanonical);
    }
    Ok(hash)
}

/// `Fr(SHA-256(BANK_ID_DST)[0..31])` — the fixed first input of every bank-identifier hash.
fn bank_id_domain_tag() -> Fr {
    Fr::from_be_bytes_mod_order(&Sha256::digest(BANK_ID_DST)[0..31])
}

/// A field element as 32 bytes big-endian, left zero-padded.
fn fr_to_be32(f: &Fr) -> [u8; 32] {
    let be = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - be.len()..].copy_from_slice(&be);
    out
}

/// Build the `canonical(tx)` preimage bytes (spec-0001 §6, v2). `bank_identifier_hash` is
/// the producer's [`bank_identifier_hash`] (checked with [`parse_bank_identifier_hash`]
/// where it arrives off the wire), `currency_iso_num` the ISO-4217 **numeric** code (e.g.
/// GBP=826), `base`/`atto` the `Money` integers (`atto < 1e18`), `settlement_secs` the
/// settlement instant as **Unix seconds** (full precision — not truncated to a day).
pub fn canonical(
    bank_identifier_hash: &[u8; BANK_ID_HASH_LEN],
    currency_iso_num: u16,
    base: u64,
    atto: u64,
    direction: Direction,
    settlement_secs: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(DST.len() + 1 + BANK_ID_HASH_LEN + 27);
    out.extend_from_slice(DST);
    out.push(SPEC_VERSION);
    out.extend_from_slice(bank_identifier_hash);
    out.extend_from_slice(&currency_iso_num.to_be_bytes());
    out.extend_from_slice(&base.to_be_bytes());
    out.extend_from_slice(&atto.to_be_bytes());
    out.push(direction.as_u8());
    out.extend_from_slice(&settlement_secs.to_be_bytes());
    out
}

/// The key epoch for a settlement instant (spec-0001 §5):
/// `⌊(secs − genesis_secs) / (L·86400)⌋` — **genesis-relative**, calendar-independent.
/// Epoch 0 opens at the network's consensus genesis instant (`genesis_secs`, a
/// published deployment parameter every fingerprinting party must share) and a new
/// epoch opens every `L` days of the network's own timeline.
///
/// A settlement dated **before** genesis — possible inside the `W`-day acceptance
/// window right after launch — saturates into epoch 0: the one-time launch backlog
/// shares `k_0`. That is safe for dedup correctness because the full-precision
/// settlement instant is in the preimage, so distinct transactions never merge; it
/// only widens `k_0`'s coverage to the pre-genesis window.
///
/// Derived directly from the settlement seconds (no day/`worldwide_day` notion);
/// selects which per-epoch `k_e` evaluates the OPRF. Not part of the preimage.
pub fn epoch_of(settlement_secs: u64, genesis_secs: u64) -> u32 {
    Calendar::production(genesis_secs).epoch_of(settlement_secs)
}

/// The network's `worldwide_day` of a Unix instant: the `YYYYMMDD` calendar date that
/// instant has at UTC+14, the easternmost civil offset — the **later** of the two calendar
/// dates present somewhere on Earth at that instant.
///
/// A worldwide day `D` is not a UTC date: it is the span during which the local calendar
/// date `D` exists somewhere on Earth, from `D 00:00` at UTC+14 to `D 24:00` at UTC−12,
/// i.e. `[(D−1) 10:00Z, (D+1) 12:00Z)` — about 50 hours, so consecutive days overlap and one
/// instant belongs to two of them. Every party of the network dates the same instant to the
/// same day only if the choice is fixed; this picks the later one, which is also the day
/// with the longest offering window still ahead of it. The result therefore always
/// satisfies `(D−1) 10:00Z ≤ secs < D 10:00Z`.
///
/// Independent of [`Calendar`]: the genesis-relative day index drives epochs, eviction and
/// the claim pools, while this is the network's "today" at an instant and the day an epoch's
/// directory entry opens on (`start_wwd`). No seal states a day: the day a batch settles under
/// is named by its submitter (RFC-0019).
pub const fn worldwide_day(secs: u64) -> u64 {
    let (y, m, d) = civil_from_days((secs + 14 * 3_600) / SECS_PER_DAY);
    y * 10_000 + m * 100 + d
}

/// The proleptic Gregorian `(year, month, day)` of a day count since 1970-01-01 (Howard
/// Hinnant's `civil_from_days`).
const fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097); // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y as u64, m as u64, d as u64)
}

#[cfg(test)]
mod worldwide_day_tests {
    use super::{worldwide_day, SECS_PER_DAY};

    /// 2026-09-10T00:00:00Z.
    const SEP_10: u64 = 1_788_998_400;

    #[test]
    fn a_day_is_the_yyyymmdd_date_at_utc_plus_14() {
        assert_eq!(worldwide_day(0), 19_700_101);
        assert_eq!(
            worldwide_day(SEP_10 + 9 * 3_600),
            20_260_910,
            "09:00Z is still the 10th at UTC+14"
        );
        assert_eq!(
            worldwide_day(SEP_10 + 11 * 3_600),
            20_260_911,
            "11:00Z is already the 11th at UTC+14"
        );
        // The span of day D opens at (D−1) 10:00Z: the first second dates to D, the one before to D−1.
        assert_eq!(worldwide_day(SEP_10 - 14 * 3_600), 20_260_910);
        assert_eq!(worldwide_day(SEP_10 - 14 * 3_600 - 1), 20_260_909);
        // Month, year and leap-day rollovers.
        assert_eq!(
            worldwide_day(1_767_139_200 + 10 * 3_600),
            20_260_101,
            "2025-12-31T10:00Z opens 2026-01-01"
        );
        assert_eq!(
            worldwide_day(1_709_164_800),
            20_240_229,
            "2024-02-29T00:00Z"
        );
        assert_eq!(worldwide_day(1_709_164_800 + SECS_PER_DAY), 20_240_301);
    }

    /// The cross-repo "today" vector: the provider (`today_at`) and L2
    /// (`WorldwideDay.today`) pin the same UTC+14 dates of these instants.
    #[test]
    fn today_matches_the_shared_vector() {
        for (secs, day) in [
            (0, 19_700_101),
            (35_999, 19_700_101),
            (36_000, 19_700_102),
            (1_709_114_399, 20_240_228),
            (1_709_114_400, 20_240_229),
            (1_790_243_999, 20_260_924),
            (1_790_244_000, 20_260_925),
            (1_798_711_199, 20_261_231),
            (1_798_711_200, 20_270_101),
        ] {
            assert_eq!(worldwide_day(secs), day, "{secs}");
        }
    }

    /// The chosen day's span always contains the instant: `(D−1) 10:00Z ≤ t < D 10:00Z`
    /// under the later-day rule, checked hour by hour across three days.
    #[test]
    fn the_chosen_day_always_contains_the_instant() {
        for h in 0..72u64 {
            let t = SEP_10 - 14 * 3_600 + h * 3_600;
            let d = worldwide_day(t);
            assert!((20_260_910..=20_260_912).contains(&d), "{t} → {d}");
            let d_midnight = SEP_10 + (d % 100 - 10) * SECS_PER_DAY;
            assert!(
                d_midnight - 14 * 3_600 <= t && t < d_midnight + 10 * 3_600,
                "{t} → {d}"
            );
        }
    }
}
