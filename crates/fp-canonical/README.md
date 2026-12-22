# fp-canonical

> The deterministic `canonical(tx)` preimage (spec-0001 §6) — the `H1` input, and the single byte string that distinguishes one transaction from another for cross-SRA dedup.

The fingerprint is `F = H2(canonical(tx), H1(canonical(tx))^{k_e})`. This crate produces `canonical(tx)`: a total, deterministic serialization of a bank transaction's identifying fields into a fixed byte string. Its `enclave` module holds the bytes a BDP enclave signs for each request and the Ed25519 rule they are verified under.

> ⚠️ **The single most fragile dependency in the system.** Every SRA, aggregator, and attester must produce byte-identical `canonical(tx)` for the same underlying bank transaction, or the same money is deduped twice. Any change to the field set, order, normalization, or encoding is a **new spec version** (`PSO-FP-v2`), never a mutation in place.

## Preimage layout

Spec-0001 §6, `PSO-FP-v1`. All integers big-endian:

```text
canonical(tx) :=
    "PSO-FP-v1"              (9B ASCII DST, no terminator)
 || 0x01                     (u8  spec_version)
 || u16(len(bank_id_norm))   BE
 || bank_id_norm             (UTF-8, "{scheme}:{value}", normalized)
 || u16(currency_iso_num)    BE   (ISO-4217 numeric, e.g. GBP=826)
 || u64(base)                BE   (Money whole units)
 || u64(atto)                BE   (Money fractional, atto < 1e18)
 || u8(direction)            (0 unspec | 1 debit | 2 credit)
 || u64(settlement_secs)     BE   (Unix seconds when the tx settled)
```

The trailing date is the raw settlement **instant in seconds** — full precision, not truncated to a day. The key epoch is derived separately from the same seconds and is **not** part of the preimage.

## Key items

| Item | Role |
|---|---|
| `canonical` | Build the full preimage from tx fields (any scheme) |
| `normalize_bank_id` | Per-scheme `{scheme}:{value}` normalization |
| `epoch_of` | Key epoch `⌊(secs − genesis_secs) / 604800⌋` — genesis-relative, saturating (not in preimage) |
| `Direction` | Debit/credit/unspecified → one byte |
| `CanonError` | Why a tx is not fingerprintable (exception path) |
| `DST` / `SPEC_VERSION` | Preimage prefix constants (`PSO-FP-v1`, `1`) |
| `EPOCH_LEN_DAYS` / `EPOCH_LEN_SECS` / `WINDOW_DAYS` | Epoch (`L=7`) and settlement-window (`W=21`) parameters |

## Design notes

- **Any scheme.** `canonical` accepts any `{scheme}:{value}` identifier, including a scheme with no special rule (an aggregator's own institution id, e.g. `plaid:ins_3`, kept verbatim). The client builds and blinds the preimage, so the service sees no scheme and enforces no accepted set. The cross-SRA "same bank, different scheme" hazard is therefore the producers' to avoid: every producer of a network must spell one bank under the same scheme, or the same transaction lands in different dedup buckets without failing loudly.
- **Bank-id normalization.** Parses on the **first** colon only (so `dbc:GB:NWBK`'s value keeps its colon); lowercases the scheme. Per scheme: `bic` uppercases, strips spaces, and drops the `XXX` branch on 11→8; `dbc`/`infsc` uppercase; numeric schemes (`aba`, `clabe`, …) are kept verbatim (spaces stripped, **leading zeros and case preserved** — they are significant).
- **Settlement precision.** The preimage carries the settlement instant to the second, so two settlements one second apart on the same day yield different preimages (and different fingerprints).
- **Epoch derivation.** `epoch_of(secs, genesis_secs) = ⌊(secs − genesis_secs) / (L·86400)⌋` (one week per epoch, **genesis-relative** — epoch 0 opens at the network's genesis instant, calendar-independent; pre-genesis settlements saturate into epoch 0) selects which per-epoch `k_e` evaluates the OPRF. It is derived from the same seconds but is **unlinked from the preimage** — changing key epochs never changes `canonical(tx)`.
- **Byte-frozen invariant.** The layout is do-not-mutate. Any field/order/normalization/encoding change is `PSO-FP-v2`, never an in-place edit — the whole system's determinism rests on these exact bytes.
- **Totality.** No panics: malformed input returns a typed `CanonError`, signaling the caller to take the exception path rather than emit a partial fingerprint.

## Dependencies & consumers

- **Depends on:** `thiserror` (typed errors) and `ed25519-dalek` (the enclave signature rule). No workspace crate deps — this is deliberately the leaf of the dependency graph. `hex` is a dev-dependency for vector tests.
- **Used by:**
  - `fp-client` — builds each transaction's `canonical(tx)` and key epoch (`Calendar::epoch_of`) before blinding it.
  - `fp-state` — `dedup::window` imports `EPOCH_LEN_DAYS`/`WINDOW_DAYS`; management uses the same epoch/window parameters for the epoch directory.
  - `fp-core` — hashes `canonical(tx)` bytes as the `H1` hash-to-curve input.

## Testing

Conformance is pinned by `tests/vectors.rs` against the **frozen spec-0002 test vectors** — the cross-SRA interop contract. Each vector asserts the byte-exact `canonical(tx)` hex (a single mismatched byte is a different fingerprint = silent dedup failure), plus its normalized `bank_id` and derived `epoch`. Additional tests cover per-scheme normalization (`bic` XXX-strip, numeric leading-zero preservation, first-colon split), seconds-level preimage sensitivity, any scheme being fingerprintable (`plaid:ins_3` kept verbatim), direction round-trips, and rejection of unfingerprintable inputs. These vectors must never be relaxed.
