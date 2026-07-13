//! # fp-canonical — the dedup preimage (spec-0001 `canonical(tx)`)
//!
//! The exact, total, deterministic byte string that is the **only** thing
//! distinguishing one transaction from another for cross-SRA dedup
//! (`spec-0001-canonical-transaction`). The fingerprint is
//! `F = H2(canonical(tx), H1(canonical(tx))^{k_e})`; this crate produces
//! `canonical(tx)` — the `H1` input — and nothing else (no crypto).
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
//! day). The key epoch is derived separately from the same seconds
//! (`⌊secs / EPOCH_LEN_SECS⌋`) and is **not** part of the preimage.

use thiserror::Error;

/// Domain-separation tag prefixing every preimage (distinct from the `H1`
/// hash-to-curve DST). ASCII, no terminator.
pub const DST: &[u8] = b"PSO-FP-v1";
/// Preimage layout version. Bumping this is a new spec (`PSO-FP-v2`).
pub const SPEC_VERSION: u8 = 1;
/// Canonical epoch length in days (`L`, spec-0001 §5) — MUST match
/// `fp_state::management::EPOCH_LEN_DAYS`.
pub const EPOCH_LEN_DAYS: u32 = 7;
/// Epoch length in seconds (`L · 86400`) — the granularity of key selection.
pub const EPOCH_LEN_SECS: u64 = EPOCH_LEN_DAYS as u64 * 86_400;
/// Settlement-lag acceptance window in days (`W`, spec-0001 §5).
pub const WINDOW_DAYS: u32 = 21;
/// The single bank-identifier scheme the network mandates (spec-0001 §7 #2,
/// **decided**): every aggregator MUST report a bank under `dbc` so the same
/// bank yields one `bank_id_norm`. Identifiers under any other scheme are not
/// fingerprintable (this is what eliminates the cross-SRA scheme hazard —
/// normalization alone cannot).
pub const MANDATED_SCHEME: &str = "dbc";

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
    /// Scheme is not the network-mandated [`MANDATED_SCHEME`] (`dbc`).
    #[error("bank_identifier uses an unsupported scheme (only '{MANDATED_SCHEME}' is accepted)")]
    UnsupportedScheme,
    /// Normalized identifier exceeds the `u16` length prefix (cannot happen for
    /// real identifiers; guarded for totality).
    #[error("normalized bank_identifier is too long ({0} bytes)")]
    BankIdTooLong(usize),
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
/// text before the first colon. Used to enforce the mandated scheme.
pub fn scheme_of(raw: &str) -> Result<String, CanonError> {
    let (scheme, _) = raw.trim().split_once(':').ok_or(CanonError::MissingScheme)?;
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

/// Like [`canonical`] but enforces the network-mandated [`MANDATED_SCHEME`]
/// (`dbc`): an identifier under any other scheme is rejected as not
/// fingerprintable (spec-0001 §7 #2). This is what the production service uses;
/// the unrestricted [`canonical`] remains for conformance against the full
/// spec-0002 vector set (which exercises every scheme's normalization).
pub fn canonical_mandated(
    bank_identifier: &str,
    currency_iso_num: u16,
    base: u64,
    atto: u64,
    direction: Direction,
    settlement_secs: u64,
) -> Result<Vec<u8>, CanonError> {
    if scheme_of(bank_identifier)? != MANDATED_SCHEME {
        return Err(CanonError::UnsupportedScheme);
    }
    canonical(bank_identifier, currency_iso_num, base, atto, direction, settlement_secs)
}

/// The key epoch for a settlement instant (spec-0001 §5): `⌊secs / (L·86400)⌋`.
/// Derived directly from the settlement seconds (no day/`worldwide_day` notion);
/// selects which per-epoch `k_e` evaluates the OPRF. Not part of the preimage.
pub fn epoch_of(settlement_secs: u64) -> u32 {
    (settlement_secs / EPOCH_LEN_SECS) as u32
}
