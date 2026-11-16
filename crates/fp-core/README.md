# fp-core

> The FS threshold-VOPRF crypto core: the `PsoFpV1` suite and its OPRF formulas.

`fp-core` is the cryptographic foundation of the Fingerprint Service. It defines the threshold **2HashDH VOPRF** of spec-0004 once, against a swappable [`FpSuite`] trait, and pins the production selection `PsoFpV1`: BLS12-381 **MinSig** (blinded points/shards in G1, keys `PK_e`/`Y_i` in G2, pairing verify), a BN254 `Fr` fingerprint `F`, ed25519 committee identities, and the `N3f1` fault model (`n ≥ 3f+1`, quorum `t`; `n=7 → t=5`).

Every other `fp-*` crate is written against `S: FpSuite` and drives these formulas: the client blinds `P = H1(x)` into `B = [rho]P`; each committee node returns its shard `sigma_i = [s_i]B`; the gateway Lagrange-combines `t` shards into `sigma = [k_e]B`, pairing-verifies it against the consensus-finalized `PK_e`, and the client unblinds to `[k_e]P` and finalizes `F = Poseidon2(DOMAIN_F, ...)`. `fp-core` holds only the math — no networking, no consensus, no state.

## Modules & key types

| Item | Role |
|---|---|
| `PsoFpV1` (crate root) | Production suite: MinSig · BN254 Poseidon2 · N3f1 |
| `suite::FpSuite` | Suite trait; OPRF steps as overridable default methods |
| `suite::{Point, GroupKey, IdentityPublic}` | Per-suite group/key/identity type aliases |
| `primitive::hash::FieldHasher` | Pluggable `H2` field-hash trait |
| `primitive::hash::Poseidon2` | BN254 Poseidon2 `H2` (via `pso-poseidon`) |
| `field::{fr_to_be32, fr_from_be32}` | Canonical 32-byte big-endian `F` encoding |
| `epoch::EpochStatus` | Epoch lifecycle enum (`Pending`/`Live`/`Expired`) |
| `error::Error` | `Recover` / `Hash` failures (hot path is infallible) |
| `oprf_pool` / `OPRF_PARALLEL_THRESHOLD` | Shared rayon pool + serial cutoff for batches |
| `oprf::blind_batch` / `oprf::unblind_finalize` | The client half over a batch: preimages → blinded points + blinds; evaluated points + blinds → `F` |
| re-exports | `Scalar`, `Share`, `Sharing`, `MinSig`, `Variant`, `ed25519`, `N3f1` |

## Design notes

- **Suite-as-formula.** `FpSuite` carries the whole OPRF (`h1`, `blind`, `node_eval`, `combine`, `verify_*`, `unblind`, `finalize`) as **default methods** over its associated types, mirroring `pso-protocol`'s `Suite`. `PsoFpV1` is pure primitive selection — it overrides nothing, only sets `Variant`/`Faults`/`Field`/`Hash`/`Identity` and the two DST consts.
- **Two swap points.** Change an associated type (e.g. `Variant = MinPk` flips shards to G2) and every formula follows; or override one default method to change a single step. Swapping `Hash` re-keys every `F`.
- **The one novel step.** `node_eval` (`sigma_i = [s_i]B`) is the only crypto not already in commonware — a VOPRF multiplies the share into the *client-supplied* blinded point, not a server-hashed message. `combine` is message-agnostic `threshold::recover` under the suite's `Faults`.
- **Batched pairing verify.** `verify_batch` checks N points against N messages in **one** pairing via a random linear combination (`e(Σrⱼpⱼ, g₂) == e(Σrⱼmⱼ, pk)`, 2 MSMs + 1 pairing) instead of N `Variant::verify`s. `rⱼ` are drawn *after* the untrusted gateway/node commits its points, so soundness ≈ 2⁻¹²⁸. Both the trust-anchor check (`verify_combined_batch` vs `PK_e`) and per-shard attribution (`verify_shard_batch` vs `Y_{e,i}`) reuse it.
- **DST discipline.** `DST_H2C` is the network-wide RFC-9380 hash-to-curve DST for `H1` (deliberately **not** `Variant::MESSAGE`); `DOMAIN_F = Field(SHA-256(DST_F)[0:31])`. `finalize` splits the compressed `[k_e]P` in half so each absorbed limb is `< FIELD_MODULUS`.
- **`F` is a chain-native 32-byte scalar.** `fr_to_be32` left-pads to a fixed 32-byte big-endian array — the `srId` domain the BDP/dedup store/L2 all read. Poseidon2 is bit-identical to noir's in-circuit `poseidon2` and the `imt.rs` leaf hash, so off-circuit `F` matches the on-chain leaf byte-for-byte.
- **One rayon pool per process.** `oprf_pool()` is a lazily-built, machine-sized `OnceLock<Rayon>` shared by both the node's shard mults and the gateway's blind/unblind/finalize/combine loops — a second pool would oversubscribe cores in the co-located server/validator. Batches below `OPRF_PARALLEL_THRESHOLD` (64) run serially to dodge dispatch overhead.

## Dependencies & consumers

- **Depends on:** `commonware-cryptography` (BLS12-381 threshold + ed25519), `commonware-math`, `commonware-utils` (`N3f1`), `commonware-parallel` (`Rayon`), `commonware-codec`, `pso-poseidon` (BN254 Poseidon2), `ark-bn254`/`ark-ff` (the `Fr` field), `sha2`, `thiserror`.
- **Used by:** `fp-types`, `fp-consensus`, `fp-p2p`, `fp-grpc`, `fp-state`, `fp-node`, and the `bin/` binaries (`node-full`/`node-light`/`cli`) — it re-exports the commonware spine types on the OPRF surface so consumers need not depend on commonware paths directly.

## Testing

Unit tests cover the `field` round-trip and left-padding. `tests/vectors.rs` runs the frozen **spec-0002 KAT vectors** through the `PsoFpV1` formulas — `H1` compresses to the reference G1 point (RFC 9380 / `DST_H2C`), `F` matches the chain BN254 Poseidon2 byte-for-byte, and the live `fp-canonical` preimage reproduces the V1 KAT — plus a full `n=7, t=5` threshold round-trip proving `F` is blind- and subset-agnostic (spec-0004 F2) and per-shard verification that attributes a faulty node against its `Y_i`.
