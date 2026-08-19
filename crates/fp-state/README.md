# fp-state

> The FS replicated state machines — the deterministic "model" the one always-on FS consensus log applies its ordered command set into.

The Fingerprint Service (FS) is a privacy-preserving distributed threshold VOPRF plus consensus-ordered global dedup. This crate holds the three reducers that consensus drives: `management` (the committee / epoch-directory / DKG-agreement plane), `dedup` (the disk-resident claim/seal store), and `fs` (the unified `FsState`/`FsCommand` facade composing both). It sees only public key material and opaque 32-byte tokens — never raw transactions, amounts, `C`, or `ρ`.

Every transition is a pure function of the totally-ordered log: the single FS Simplex instance orders a **union command set** (`FsCommand`) and applies each command deterministically, so the same ordered log yields byte-identical state on every node. That determinism *is* the S6 network-uniformity guarantee — one canonical `(epoch → PK_e)` map and one canonical dedup root, or cross-node dedup silently forks. Fault model is N3f1.

## Modules

### `management`
| Item | Role |
|---|---|
| `ManagementState` | Replicated committee reducer: `apply` one ordered `Command` (or `apply_log`) into the directory + destruction-ack tally + per-round DKG agreements; a rejection leaves state unchanged and every node rejects identically. |
| `EpochDirectory` / `EpochInfo` / `Member` | Canonical `epoch → (generation → PK_e, committee, window)` map (the S6 anchor); `finalize_epoch`, day-derived status, `live_epochs`, keep-last-`N` reshare generations. |
| `Command` | The mgmt inputs consensus orders — `Finalize` / `DestructionAck` / `AgreeQualifiedLogs` — with a fixed self-describing codec (tags never renumbered). |
| `QualifiedLogs` | The canonical `(dealer identity, SHA-256 log digest)` set for a DKG round, sorted by dealer key (order-independent). |
| `DkgAgreement` + `LocalAgreement` + `AgreementError` | The DKG↔consensus seam: propose a round's qualified set, get back the one canonical set every node finalizes over. `LocalAgreement` is the no-op (trust own set); `AgreementError` splits terminal `Abandoned` vs retryable `Timeout`. |
| `CommitteeError` | Typed divergence signals: `SplitBrain` (conflicting `PK_e`), `GenerationConflict`, `DkgAgreementConflict`, `UnknownMember`, `NotEnoughContinuingMembers`, `Dkg`. |
| `dkg::{LocalCommittee, Ceremony, MemberSpec, DealtKey}` | **Test-only** in-process Feldman–Desmedt DKG + reshare simulation (all dealers honest); `k_e` is never reconstructed, reshare preserves `PK_e`. |
| `canonical_window`, `EPOCH_LEN_DAYS`, `WINDOW_DAYS` | Epoch-length / settlement-window constants and the `[opens_day, expires_day]` derivation. |

### `dedup`
| Item | Role |
|---|---|
| `DedupState` | Deterministic `DedupCommand` reducer over a commonware `freezer`, generic over runtime context `E`: `apply` at a finalized height, `committed_root`, `evict_expired`, `is_claimed`/`seal_of` reads, `sync`. |
| `DedupCommand` / `ClaimEntry` | Totally-ordered inputs (Claim / Seal / Evict) carried inline in each block; suite-agnostic (all payloads are opaque bytes) with a deterministic codec. |
| `BucketAccumulator` / `SumAccumulator` / `committed_root` | Order-independent per-bucket set commitment (commutative Poseidon2 field-sum, O(1) update); `committed_root` folds live bucket roots in fs-epoch order — a pure function of logical state. |
| `DedupValue` / `SealRecord` / `FLAG_CLAIMED` | Fixed-layout freezer records; hold only opaque BDP-attested commitments (no `C`, `ρ`, or amounts). |
| `LoaderContext` / `CONTEXT_LEN` | The opaque 32-byte per-batch dedup discriminator (equality token only; ownership derivation is L2's). |
| `is_expired`, `bucket_expires_day` | Day-deterministic retention arithmetic — the day is the applying block's consensus timestamp through the deployment `Calendar` (no local wall-clock — that would fork the root). |
| `DedupConfig` | Freezer tuning (page cache, table sizing, write buffers) + the per-bucket negative-cache bloom size. |
| `DedupError` / `ApplyError` | Deterministic `Rejected` divergence signals (claim/seal conflict, evict-not-expired, epoch expired) vs local `Storage` faults. |
| `ClaimStatus` / `ClaimOutcome` / `ApplyResult` / `SealHandle` | Per-entry `apply` outputs: `Claimed` / `Idempotent` / `Duplicate{winning_ctx}`, sealed handle, evicted bucket. |
| `StoreContext` | The runtime bundle a bucket needs (`Storage + Clock + Metrics + BufferPooler`). |

### `fs`
| Item | Role |
|---|---|
| `FsState` | The unified state = `ManagementState` ⊕ `DedupState`; `apply` zooms each command into exactly one half, `apply_block` folds an ordered block with the two-tier error discipline. |
| `FsCommand` | The unified command set — the dedup variants (tags `0..2`, byte-identical to `DedupCommand`) plus the mgmt variants renumbered to `3..5`; `Finalize` gains a reshare `generation`. |
| `FsOutcome` / `FsRejection` / `FsApplyError` | Outcome tagged by handling half, deterministic `Rejected` vs non-deterministic `Storage`. |

## Design notes

- **Facade.** The outside world touches only `FsState` / `FsCommand`; the dedup and management internals are reached transitively through it, never imported by name.
- **Deterministic BTreeMap discipline.** Directory, acks, agreements, and dedup buckets are all `BTreeMap`/`BTreeSet`-keyed and folded in key order, so iteration and roots are node-independent; state carries no host-endian or pointer identity.
- **The `DkgAgreement` trait lives here** (not in the transport crate) because qualified-log agreement is a management-plane concept: `fp-p2p` (the `dkg_run` consumer) and `fp-consensus` (the Simplex-backed provider) both depend on this crate, so neither depends on the other.
- **Dedup rule.** Accept-first: a first `(fs_epoch, F)` is `Claimed`; a replay under the same cursor is `Idempotent` (no state change); a different cursor is a `Duplicate` reporting the winning cursor. Seals are idempotent for identical aggregates, else `SealConflict`.
- **Freezer store + negative-cache bloom.** The heavy claim set is disk-resident (one freezer bucket per fs-epoch, bounded RAM); a per-bucket `NegativeCache`/`ClaimBloom` lets a *first* claim skip the freezer dup-check `get` (a sound "absent" verdict has no false negatives), while a "maybe" (or an unsound recovered bloom) always falls back to the true on-disk state.
- **Commutative accumulator.** `committed_root` is a field-sum of Poseidon2 leaves, so the root is independent of intra-block batching order and recomputable from the set alone (snap-sync verification) — deliberately not an on-chain indexed-Merkle tree (that lives in L2).
- **`ApplyError` split.** A deterministic `Rejected` is a value — identical on every node, recorded and folding continues; a local `Storage` fault is non-deterministic and halts the replica so it never forks.
- **The `dkg` simulation is test-only** — an in-process, all-honest trusted-dealer ceremony; the real distributed DKG runs over `fp-p2p`.

## Dependencies & consumers

- **Depends on:** `fp-core` (suite, `FpSuite`, `Sharing`, field/hash), `fp-canonical` (epoch/window constants); `commonware-codec` / `-cryptography` (BLS12-381 DKG, ed25519) / `-math` / `-parallel` / `-runtime` / `-storage` (freezer) / `-utils`; `ark-bn254` + `ark-ff`; `sha2`, `bytes`, `thiserror`.
- **Used by:** `fp-consensus` (all three modules — the applier + reshare driver); `fp-grpc` (dedup + management types); `fp-p2p` (management: directory + `DkgAgreement`); `fp-node` (dev wiring); the `bin/` binaries (`node-full` / `node-light` / `cli` via `fp-bin`).

## Testing

Each module ships focused unit tests. The synchronous paths — codec round-trips (`Command`, `DedupCommand`, `FsCommand` tags `0..=5`, records, `LoaderContext`), directory `keep_generations`, accumulator order-independence, and the `ManagementState` split-brain / agree-idempotent-vs-conflict rules — are plain `#[test]`. The async freezer path (`DedupState`) and the unified `FsState` fold run on `commonware_runtime`'s `deterministic::Runner` (via the `test-utils` dev-dependency): dedup rule (`T-1`/`T-2`), same-log-different-batching convergence (`T-4`), divergence detection (`T-5`), height-driven eviction (`T-8`), bloom no-false-negatives, seal idempotency/conflict, and `apply_block` recording a `Rejected` split-brain while continuing the fold.
