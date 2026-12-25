//! # fp-canonical — the dedup preimage (spec-0001 `canonical(tx)`)
//!
//! The exact, total, deterministic byte string that is the **only** thing
//! distinguishing one transaction from another for cross-SRA dedup
//! (`spec-0001-canonical-transaction`). The fingerprint is
//! `F = H2(canonical(tx), H1(canonical(tx))^{k_e})`; this crate produces
//! `canonical(tx)` — the `H1` input. Beside it, [`enclave`] holds the bytes a BDP enclave
//! signs for each request and the Ed25519 rule they are verified under.
//!
//! > ⚠️ **The single most fragile dependency in the system.** Every SRA,
//! > aggregator, and attester MUST produce byte-identical `canonical(tx)` for the
//! > same underlying bank transaction, or the same money is deduped twice. Any
//! > change to the field set, order, normalization, or encoding is a **new spec
//! > version** (`PSO-FP-v2`), never a mutation in place.
//!
//! ## Encoding (spec-0001 §6, v1)
//!
//! ```text
//! canonical(tx) :=
//!     "PSO-FP-v1"           (9B ASCII DST)
//!  || 0x01                  (u8 spec_version)
//!  || u16(len(bank_id_norm)) BE
//!  || bank_id_norm          (UTF-8)
//!  || u16(currency_iso_num) BE
//!  || u64(base) BE
//!  || u64(atto) BE
//!  || u8(direction)         (0 unspec | 1 debit | 2 credit)
//!  || u64(settlement_date)  BE, **Unix seconds** when the tx settled
//! ```
//!
//! The date is the raw **settlement instant in seconds** (not truncated to a
//! day). The key epoch is derived separately from the same seconds, relative to
//! the network's genesis instant (`⌊(secs − genesis_secs) / EPOCH_LEN_SECS⌋`,
//! see [`epoch_of`]) and is **not** part of the preimage.

use std::collections::BTreeSet;
use std::fmt;

use thiserror::Error;

pub mod enclave;

/// Domain-separation tag prefixing every preimage (distinct from the `H1`
/// hash-to-curve DST). ASCII, no terminator.
pub const DST: &[u8] = b"PSO-FP-v1";
/// Preimage layout version. Bumping this is a new spec (`PSO-FP-v2`).
pub const SPEC_VERSION: u8 = 1;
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
/// The financial-institution identifier schemes accepted when a deployment configures none:
/// `dbc` + `aba` (see [`SchemePolicy`]).
pub const DEFAULT_SCHEMES: &[&str] = &["dbc", "aba"];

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
    /// Scheme is outside the deployment's accepted set ([`SchemePolicy`]).
    #[error("bank_identifier uses an unsupported scheme '{0}'")]
    UnsupportedScheme(String),
    /// Normalized identifier exceeds the `u16` length prefix (cannot happen for
    /// real identifiers; guarded for totality).
    #[error("normalized bank_identifier is too long ({0} bytes)")]
    BankIdTooLong(usize),
    /// Direction byte outside `{0,1,2}`.
    #[error("invalid direction byte {0}")]
    InvalidDirection(u8),
}

/// Why a configured scheme set cannot be used. A **startup/config** fault (the
/// operator's list is malformed), distinct from [`CanonError`], which is a
/// per-transaction "not fingerprintable" verdict.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum SchemePolicyError {
    /// The configured list is empty — no identifier could ever be fingerprinted.
    #[error("no financial-institution identifier schemes configured (at least one is required)")]
    Empty,
    /// A list entry is not a bare scheme token (e.g. `"dbc:"`, `"db c"`, `""`).
    #[error("invalid financial-institution identifier scheme {0:?} (expected a bare alphanumeric token, e.g. \"dbc\")")]
    InvalidScheme(String),
}

/// The set of financial-institution identifier schemes a deployment accepts as **fingerprintable**
/// (spec-0001 §7 #2). An identifier under any other scheme takes the exception
/// path — restricting the set, not normalization alone, is what eliminates the
/// cross-SRA "same bank, different scheme" hazard: the narrower the set, the
/// fewer ways one bank can be spelled.
///
/// > ⚠️ **Network-wide, not per-node.** The accepted set gates what enters
/// > `canonical(tx)`, so every SRA, aggregator, and attester on a network MUST be
/// > configured with the **same** set. Two nodes disagreeing does not fail
/// > loudly — it silently puts the same bank in different dedup buckets.
///
/// Schemes are stored trimmed + lowercased, matching [`scheme_of`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemePolicy(BTreeSet<String>);

impl SchemePolicy {
    /// Build a policy from configured scheme names (trimmed + lowercased,
    /// duplicates collapsed). Rejects an empty set and any entry that is not a
    /// bare alphanumeric token, so a mistyped config fails at startup rather
    /// than silently rejecting every transaction.
    pub fn new<I, S>(schemes: I) -> Result<Self, SchemePolicyError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for raw in schemes {
            let scheme = raw.as_ref().trim().to_ascii_lowercase();
            if scheme.is_empty() || !scheme.chars().all(|c| c.is_ascii_alphanumeric()) {
                return Err(SchemePolicyError::InvalidScheme(raw.as_ref().to_string()));
            }
            set.insert(scheme);
        }
        if set.is_empty() {
            return Err(SchemePolicyError::Empty);
        }
        Ok(Self(set))
    }

    /// Whether `scheme` (already normalized, as [`scheme_of`] returns) is accepted.
    pub fn accepts(&self, scheme: &str) -> bool {
        self.0.contains(scheme)
    }

    /// The accepted schemes in sorted order (for logging / diagnostics).
    pub fn schemes(&self) -> impl ExactSizeIterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }
}

impl Default for SchemePolicy {
    /// [`DEFAULT_SCHEMES`] — `aba` + `dbc`.
    fn default() -> Self {
        Self::new(DEFAULT_SCHEMES).expect("DEFAULT_SCHEMES is a valid policy")
    }
}

impl fmt::Display for SchemePolicy {
    /// Comma-separated accepted schemes, e.g. `aba, dbc`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, scheme) in self.schemes().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            f.write_str(scheme)?;
        }
        Ok(())
    }
}

/// Normalize a self-describing `{scheme}:{value}` bank identifier (spec-0001
/// §4.1). Parses on the **first** colon (so `dbc:GB:NWBK`'s value keeps its
/// colon); lowercases the scheme; per-scheme normalizes the value: `bic`
/// uppercased + spaces stripped + 11→8 `XXX`-branch drop; `dbc`/`infsc`
/// uppercased; every numeric scheme kept verbatim (spaces stripped, leading
/// zeros and case preserved). Mirrors the spec-0002 reference generator exactly.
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

/// The (lowercased, trimmed) scheme of a `{scheme}:{value}` identifier — the
/// text before the first colon. Used to enforce the accepted-scheme set.
pub fn scheme_of(raw: &str) -> Result<String, CanonError> {
    let (scheme, _) = raw
        .trim()
        .split_once(':')
        .ok_or(CanonError::MissingScheme)?;
    let scheme = scheme.trim().to_ascii_lowercase();
    if scheme.is_empty() {
        return Err(CanonError::EmptyScheme);
    }
    Ok(scheme)
}

/// Build the `canonical(tx)` preimage bytes (spec-0001 §6). `currency_iso_num`
/// is the ISO-4217 **numeric** code (e.g. GBP=826), `base`/`atto` the `Money`
/// integers (`atto < 1e18`), `settlement_secs` the settlement instant as **Unix
/// seconds** (full precision — not truncated to a day). The bank identifier is
/// normalized internally.
pub fn canonical(
    bank_identifier: &str,
    currency_iso_num: u16,
    base: u64,
    atto: u64,
    direction: Direction,
    settlement_secs: u64,
) -> Result<Vec<u8>, CanonError> {
    let bid = normalize_bank_id(bank_identifier)?;
    let bid = bid.as_bytes();
    let len = u16::try_from(bid.len()).map_err(|_| CanonError::BankIdTooLong(bid.len()))?;

    let mut out = Vec::with_capacity(DST.len() + 30 + bid.len());
    out.extend_from_slice(DST);
    out.push(SPEC_VERSION);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bid);
    out.extend_from_slice(&currency_iso_num.to_be_bytes());
    out.extend_from_slice(&base.to_be_bytes());
    out.extend_from_slice(&atto.to_be_bytes());
    out.push(direction.as_u8());
    out.extend_from_slice(&settlement_secs.to_be_bytes());
    Ok(out)
}

/// Like [`canonical`] but enforces the deployment's [`SchemePolicy`]: an
/// identifier under any non-accepted scheme is rejected as not fingerprintable
/// (spec-0001 §7 #2). This is what the production service uses; the unrestricted
/// [`canonical`] remains for conformance against the full spec-0002 vector set
/// (which exercises every scheme's normalization).
pub fn canonical_with_policy(
    policy: &SchemePolicy,
    bank_identifier: &str,
    currency_iso_num: u16,
    base: u64,
    atto: u64,
    direction: Direction,
    settlement_secs: u64,
) -> Result<Vec<u8>, CanonError> {
    let scheme = scheme_of(bank_identifier)?;
    if !policy.accepts(&scheme) {
        return Err(CanonError::UnsupportedScheme(scheme));
    }
    canonical(
        bank_identifier,
        currency_iso_num,
        base,
        atto,
        direction,
        settlement_secs,
    )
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

    /// The cross-repo "today" vector: the provider (`today_at`) and Outbe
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
