# fp-canonical

> The deterministic `canonical(tx)` preimage (spec-0001 §6) — the `H1` input, and the single byte string that distinguishes one transaction from another for cross-SRA dedup.

The fingerprint is `F = H2(canonical(tx), H1(canonical(tx))^{k_e})`. This crate produces `canonical(tx)`: a total, deterministic serialization of a bank transaction's identifying fields into a fixed byte string, and the `bank_identifier_hash` a producer puts in it. Its `enclave` module holds the bytes a BDP enclave signs for each request and the Ed25519 rule they are verified under.

> ⚠️ **The single most fragile dependency in the system.** Every SRA, aggregator, and attester must produce byte-identical `canonical(tx)` for the same underlying bank transaction, or the same money is deduped twice. Any change to the field set, order, normalization, or encoding is a **new spec version**, never a mutation in place.

## The blinded bank identifier

The service never sees a bank identifier. A producer normalizes its self-describing `{scheme}:{value}` identifier and sends only its hash:

```text
bank_identifier_hash(raw) :=
    id     = UTF-8 of normalize_bank_id(raw)
    chunks = id in 31-byte pieces, the last zero-padded on the right
    h      = Poseidon2_BN254( Fr(SHA-256("PSO-BANK-ID-v1")[0..31]),
                              Fr(len(id)),
                              Fr_be(chunk_1), …, Fr_be(chunk_k) )
    → h as 32 bytes big-endian (a canonical field element)
```

`Poseidon2_BN254` is `pso-poseidon`'s `PoseidonHasher::hash` — the same sponge and tag construction as the dedup leaf. Any scheme is accepted: a routing number (`aba:…`), a domestic bank code (`dbc:…`), or a provider's own institution id where no bank-issued identifier exists (`plaid:…`). The hash is unkeyed, so it hides the scheme from the service, not the value from anyone willing to hash every routing number.

## Preimage layout

Spec-0001 §6, `PSO-FP-v2`. All integers big-endian:

```text
canonical(tx) :=
    "PSO-FP-v2"              (9B ASCII DST, no terminator)
 || 0x02                     (u8  spec_version)
 || bank_identifier_hash     (32B, a canonical BN254 field element)
 || u16(currency_iso_num)    BE   (ISO-4217 numeric, e.g. GBP=826)
 || u64(base)                BE   (Money whole units)
 || u64(atto)                BE   (Money fractional, atto < 1e18)
 || u8(direction)            (0 unspec | 1 debit | 2 credit)
 || u64(settlement_secs)     BE   (Unix seconds when the tx settled)
```

v1 carried the normalized identifier itself (`u16 len ‖ UTF-8`) and limited it to a configured scheme set; a v1 and a v2 preimage of the same transaction never coincide.

The trailing date is the raw settlement **instant in seconds** — full precision, not truncated to a day. The key epoch is derived separately from the same seconds and is **not** part of the preimage.

## Key items

| Item | Role |
|---|---|
| `canonical` | Build the full preimage from a bank-identifier hash and the tx fields |
| `bank_identifier_hash` | Normalize a `{scheme}:{value}` identifier and hash it — what a producer sends |
| `parse_bank_identifier_hash` | Check a received hash: 32 bytes, a canonical field element |
| `normalize_bank_id` | Per-scheme `{scheme}:{value}` normalization (the hash's first step) |
| `epoch_of` | Key epoch `⌊(secs − genesis_secs) / 604800⌋` — genesis-relative, saturating (not in preimage) |
| `Direction` | Debit/credit/unspecified → one byte |
| `CanonError` | Why a tx is not fingerprintable (exception path) |
| `DST` / `SPEC_VERSION` | Preimage prefix constants (`PSO-FP-v2`, `2`) |
| `BANK_ID_DST` / `BANK_ID_HASH_LEN` | The hash's domain-tag preimage (`PSO-BANK-ID-v1`) and length (32) |
| `EPOCH_LEN_DAYS` / `EPOCH_LEN_SECS` / `WINDOW_DAYS` | Epoch (`L=7`) and settlement-window (`W=21`) parameters |

## Design notes

- **No scheme policy.** Until v2 a deployment accepted a configured scheme set and rejected the rest. With only a hash on the wire there is no scheme to check. Keeping one bank from being spelled two ways is now the producer's job: it picks one identifier per bank and normalizes it before hashing.
- **Bank-id normalization.** Parses on the **first** colon only (so `dbc:GB:NWBK`'s value keeps its colon); lowercases the scheme. Per scheme: `bic` uppercases, strips spaces, and drops the `XXX` branch on 11→8; `dbc`/`infsc` uppercase; every other scheme (`aba`, `clabe`, `plaid`, …) is kept verbatim (spaces stripped, **leading zeros and case preserved** — they are significant).
- **Unambiguous hashing.** The length is absorbed before the chunks, so identifiers differing only by trailing NUL bytes (which zero padding would otherwise hide) hash apart; 31-byte chunks and a 31-byte tag are below the modulus, so nothing is reduced.
- **Settlement precision.** The preimage carries the settlement instant to the second, so two settlements one second apart on the same day yield different preimages (and different fingerprints).
- **Epoch derivation.** `epoch_of(secs, genesis_secs) = ⌊(secs − genesis_secs) / (L·86400)⌋` (one week per epoch, **genesis-relative** — epoch 0 opens at the network's genesis instant, calendar-independent; pre-genesis settlements saturate into epoch 0) selects which per-epoch `k_e` evaluates the OPRF. It is derived from the same seconds but is **unlinked from the preimage** — changing key epochs never changes `canonical(tx)`.
- **Byte-frozen invariant.** The layout is do-not-mutate. Any field/order/normalization/encoding change is a new spec version, never an in-place edit — the whole system's determinism rests on these exact bytes.
- **Totality.** No panics: malformed input returns a typed `CanonError`, signaling the caller to take the exception path rather than emit a partial fingerprint.

## Dependencies & consumers

- **Depends on:** `thiserror` (typed errors), `ed25519-dalek` (the enclave signature rule), and `pso-poseidon` + `ark-bn254` + `ark-ff` + `sha2` (the bank-identifier hash). No workspace crate deps — this is deliberately the leaf of the dependency graph. `hex` is a dev-dependency for vector tests.
- **Used by:**
  - `fp-grpc` — `preimage_from` checks a `TransactionFingerprintData`'s hash and maps it to `(epoch_of(secs), canonical(...))` for the OPRF flow.
  - `fp-client` — hashes a producer's identifier and builds the preimage on the blinded path.
  - `fp-state` — `dedup::window` imports `EPOCH_LEN_DAYS`/`WINDOW_DAYS`; management uses the same epoch/window parameters for the epoch directory.
  - `fp-core` — hashes `canonical(tx)` bytes as the `H1` hash-to-curve input.

## Testing

Conformance is pinned by `tests/vectors.rs` against the spec-0002 transactions — the cross-SRA interop contract. Each vector asserts its normalized `bank_id`, the byte-exact `bank_identifier_hash` a producer must reproduce, the byte-exact `canonical(tx)` hex (a single mismatched byte is a different fingerprint = silent dedup failure), and its derived `epoch`. Additional tests cover per-scheme normalization (`bic` XXX-strip, numeric leading-zero preservation, first-colon split), hash chunk boundaries and padding, the malformed-hash check (length, non-canonical), the preimage layout, seconds-level preimage sensitivity, direction round-trips, and rejection of unfingerprintable inputs. These vectors must never be relaxed.
