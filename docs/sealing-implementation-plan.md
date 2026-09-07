# Sealing: FS-side implementation plan

**Scope:** this repo's share of the settled batch-settlement protocol. The protocol
itself — model, steps, trust analysis, upstream obligations, open questions — lives in
the design corpus: `~/.brain/fingerprint-dedup/sealing-protocol.md` (settled in
interactive review, 2026-07-11/12). Section references (§3, §7.x, Step N) below point
into that document.

**Phase 1 — no spec change needed** (closes the FR-3 gaps we simply owe):

1. **Per-`(ctx, fs_epoch)` claim accounting.** ✅ **landed** (`PL-255`). Each fs-epoch
   `ClaimBucket` carries `claims_by_ctx: BTreeMap<LoaderContext, u64>` — the `(ctx,
   fs_epoch)` key, split by bucket so the pool drops with its bucket on eviction (no
   separate sweep). O(1) per claim, no `C`, no amounts, SEC-2-clean. `Seal` requires the
   declared `count` to be **nonzero and equal a single epoch's pool** — check 3's
   `count == n_claims(ctx, fs_epoch)`, keyed by `(ctx, fs_epoch)` and **never the
   cross-epoch sum** — else the new deterministic rejection `SealCountMismatch` (count
   binding — the weak form of obligation F). Summing would be unsound: cross-epoch
   boundary duplicates are permitted, so the same `F` re-claimed under one ctx in an
   adjacent epoch wins a fresh `Claimed`, and a summed check would let those phantom
   records inflate the count. Since `Seal` carries no `fs_epoch` on the wire in I0, apply
   requires the cursor to occupy **exactly one** live `(ctx, fs_epoch)` pool and binds
   `count` to it — **failing closed** on a cursor spanning two or more live pools. Failing
   closed is load-bearing: matching *some* pool among several would let a seal substitute a
   foreign epoch's count for its own (and with no `f_fold` recheck until phase 3, `count`
   is the sole binding to the claim set), and a cross-epoch cursor is malformed anyway
   under the settled "an attempt never spans epochs." `ProposeSeal` carries `worldwide_day`
   under `attester_sig` in phase 3, naming the epoch, and supersedes this with the exact
   per-`(ctx, fs_epoch)` lookup (including the rollover overlap I0 conservatively rejects).
   The claimed/clean + nonzero checks are subsumed: only a `Claimed` outcome populates a
   pool (a live pool is always ≥1), so a cursor whose every record lost to another batch
   has no pool → rejected. *Follow-up (out of `PL-255` scope):*
   the front-door groups claims per settlement-week under one ctx, so a genuinely
   multi-week batch fails closed here — the BDP keeps a batch single-epoch by design.
   `ClaimBatch` bounds `fs_epoch` on both sides: `ClaimEpochExpired` from below and — with
   the consensus clock trustworthy — `ClaimEpochFuture` from above (`PL-386`:
   `fs_epoch ≤ epoch_of(block day) + FUTURE_EPOCH_SLACK(1)`, in the claim-path epoch
   validation), so a future-dated claim can no longer outlive its seal bucket.
2. **`ClaimAfterSeal` freeze:** ✅ **landed** (`PL-260`). The claim apply consults the seal
   store (`seal_lookup`) and deterministically rejects a **new** first-claim under a
   `SEALED` ctx (`DedupError::ClaimAfterSeal`), checked **before** the mutation loop so the
   rejection leaves state unchanged. Idempotent re-claims (the `F` is already claimed under
   the ctx) and `Duplicate`s (the `F` is held by another cursor) are not new claims and
   pass, so a full replay of a sealed batch is a harmless no-op. Wire-invisible (the error
   is not encoded). Cost on the common unsealed claim path: one `seal_lookup` per distinct
   ctx (throughput unchanged, ~6.5k tx/s). *Durability:* the freeze holds while its seal
   record is live; for an honestly-dated batch (`fs_epoch ≤` the seal's apply epoch) the
   seal bucket outlives (co-expires with) the claim bucket, so the freeze covers the whole
   live window and `ClaimEpochExpired` covers it after — a
   future-dated `fs_epoch` is refused outright by the claim-path upper bound
   (`ClaimEpochFuture`, `PL-386`), so no batch can date itself past its seal bucket.
3. **`GetSealedBatch(ctx)` read surface:** ✅ **landed** (`PL-265`). Exposes the existing
   `DedupState::seal_of` state read through `FsMailbox::seal_of` (a new `SealOf` query routed
   to the state-owning applier, mirroring `IsClaimed`) and a v2 gRPC `GetSealedBatch` RPC
   (a sealed-batch read is a trust-surface op ⇒ v2), so a lost `SealBatch` response is
   recoverable from finalized state; an unsealed cursor reads back `sealed=false` (a normal
   negative, not an error). Owner-scoping for metadata privacy (batch sizes/timing are
   business-sensitive even though the aggregates are opaque) is **deferred** — it needs the
   caller identity that arrives with the identity-on-the-wire milestone; validators/L2 read
   finalized state directly regardless.

**Seal sum binding + per-pool read model** ✅ **landed** (refactoring-plan Phase 7,
extending `PL-255` — server-side only, gRPC API frozen, no proto change):

- **Per-pool accumulator, folded at claim time.** Each `(ctx, fs_epoch)` pool now carries
  its own order-independent `SumAccumulator` over the pool's `(F, ctx)` leaves beside the
  `PL-255` count (`fp-state`'s `CtxPool`): O(1) per claim, no `C`, no amounts
  (`SEC-2`-clean), and no new `fp-canonical` domain tags — a pool sum is a sub-sum of the
  same `PSO-FP-v1-DEDUP-LEAF` leaves the bucket accumulator folds, so cross-repo
  verification semantics are unchanged. This is the accumulator-maintenance half of phase
  3's item 5; the `ProposeSeal` message comparison (`f_fold` against client-supplied
  material) remains phase 3.
- **The sum binding** (`seal_sum_binding`, a pure decision beside `seal_count_binding`)
  runs FIRST in the `Seal` apply: every live claim bucket's pool table must be trustworthy
  (else the new deterministic rejection `SealPoolUnsound` — fail-closed, because pool
  membership in an untrustworthy bucket is unknowable), and the single live pool's bucket
  decomposition must re-fold — `SumAccumulator::merge` over all pools — to the bucket
  accumulator, the committed indexed truth (else `SealSumMismatch`). Its pool-shape arm
  deliberately emits the IDENTICAL `SealCountMismatch` for the zero-/multi-pool cursors,
  so `PL-255`-observable behavior is byte-for-byte unchanged. The seal's own
  `cfold`/`total_c` are deliberately not compared: they are opaque BDP commitments over
  `C`, which the FS never holds (`SEC-2`/`T-9`). Both new refusals are deterministic
  `FsRejection` values (never a `Storage` halt — replay stays convergent) and ride the
  existing `DedupRejectedError`/`Aborted` gRPC mapping.
- **Durability + the closed restart gap.** The per-bucket pool decomposition persists as
  an epoch-keyed `CKPT_POOLS` record in the SAME atomic metadata commit as its
  `BucketMeta` (and retires with the bucket's key on eviction); recovery cross-checks it
  against the committed `BucketMeta` before trusting it. A post-restart `Seal` of a
  pre-restart cursor therefore now BINDS — the previously documented loud
  `SealCountMismatch` liveness gap is closed. A store with claims but no verifiable pool
  table (pre-Phase-7 durable state) recovers `pools_sound = false` and refuses new seals
  touching that bucket (`SealPoolUnsound`) instead of validating garbage; fresh genesis
  makes that arm test-only.
- **Read surface.** `FsMailbox::pool_sum(ctx, fs_epoch)` → the applier's `PoolSum` read
  (count + accumulator digest + honesty flag) beside `CommittedRoot`, answered by the
  state-owning applier in order with block applies. For operators, tests and future
  attestation flows only — seal validation runs inside the apply fold, never through this
  read.
- **Tests:** the `seal_sum_binding` decision table + recovery cross-check and
  crash-window units (fp-state), the `pool_sum` facade read, and the live engine cases —
  replicas answer identical pool sums, a mis-declared seal rejects identically on a
  restarted node and a survivor, and a post-restart seal of a pre-restart cursor binds
  (`marshal_live.rs`).

**Check 4 — the fold binding** ✅ **landed** (the settled check 4, on the Phase 7 scaffolding):

- **What it is.** `SealBatchRequest` gains `f_fold`, and the apply compares it against the
  cursor's own pool accumulator. This is the *only* declared aggregate on a seal the FS can
  refute: `cfold`/`total_c` range over `C`, which the FS does not hold, so they can only ever be
  stored; `f_fold` ranges over the `(F, ctx)` pairs the FS finalized itself. Phase 7's per-`(ctx,
  fs_epoch)` accumulator already **is** that fold, so the check costs no new per-claim state and
  no new construction — only the comparison Phase 7 explicitly left for later.
- **What it establishes:** the seal's declared contents are exactly the records the batch won. A
  proposal that omits a record, adds one, or substitutes one it lost to another batch folds to a
  different value (`SealFoldMismatch`). Only `Claimed` outcomes populate a pool, so duplicate
  losers and idempotent re-claims contribute nothing by construction.
- **What it does NOT establish:** anything about amounts. The FS is amount-blind; it can check
  *which* records a batch holds, never what they are worth. Binding settled value to this verified
  set is the enclave quote's job, downstream — a deliberate placement, see the decision note below.
- **Cross-repo contract, and a deviation worth knowing.** The fold is
  `Σ Poseidon2(domain, F_hi, F_lo, ctx_hi, ctx_lo)` over won records, `domain =
  Field(SHA-256("PSO-FP-v1-DEDUP-LEAF")[0..31])`, as a 32-byte big-endian field element. The
  corpus describes `f_fold` as a fold over "the batch's `F` values **alone**"; this binds
  `(F, ctx)` pairs instead, because that is what the FS already maintains. It is strictly
  stronger — the fold identifies claims under *this* cursor, not a bare fingerprint set — but a
  producer implementing the corpus text literally will compute a different value and have every
  seal refused. `sealing-protocol.md` owes an amendment.
- **Always enforced.** No staged-activation knob: the network deploys from fresh genesis, so
  there is no existing producer to migrate and nothing to switch on later. `f_fold` is required on
  the wire and every seal is checked — a producer that does not declare it is refused at the front
  door, by name, rather than failing later as a fold mismatch against zeros.
- **The seal record now holds only established facts:** `{f_fold, count, applied_height}`. The
  pre-plan `cfold`/`total_c` are gone from the record, from `FsCommand::Seal`, and from the
  `GetSealedBatch` response (numbers 2/3 reserved). They remain *accepted* on `SealBatchRequest`
  so an existing producer keeps working, but are read by nothing — validating them would pretend
  to a check the FS cannot perform, and storing them made a record whose reader could not tell
  which fields meant anything. `SealConflict` now keys on the fold and the count, so equivocation
  is detected on verified values rather than on assertions. Where the batch's amount aggregate
  travels stays open (see the decision note below); if the certificate ends up carrying it, one
  field comes back — additive, no deployed consumers.
- **Tests:** the decision table, the acceptance cases (a fold omitting or adding a record is
  refused, the exact one binds), winner-set semantics (a `Duplicate` loser never enters the fold;
  an `Idempotent` re-claim never double-counts), the cursor-binding case (the same `F` under a
  different cursor folds differently — what a "F alone" producer would trip on) and the multiprocess e2e, where the caller computes the expected
  fold independently of the server and a wrong one is **answered and refused** before the honest
  one seals.

> **Decision note — the FS does not verify the batch's amount aggregate.** An earlier iteration
> had the FS hold per-record Pedersen commitments and verify `Σ C_j` against the seal's declared
> `blinded_sum` (the blind-batch-sealing plan's check 5). It was dropped deliberately. It does not
> verify amounts — a compromised enclave inflates a per-record `C_j` at claim time and declares
> the matching sum — so what it actually bought was binding the *aggregate* to the *record set*,
> which check 4 already does, one layer down and far cheaper. Its price was per-record commitments
> in replicated state (a `SEC-2` posture change), +50% claim-block bytes, BN254 group arithmetic
> inside consensus-critical code, and a new fail-closed rejection surface. The residual it did
> cover — a compromised-but-still-quoting enclave settling value over a record set other than the
> deduplicated one — is now TEE-rooted, bound by the enclave quote rather than by FS consensus.
> **Consequence for the certificate:** the FS must therefore not threshold-sign `blinded_sum`, or
> it signs a fact it did not verify. `blinded_sum` moves to the quote's `report_data` beside
> `total`/`currency`/`wwd`. That is a cross-repo change (`PL-239`'s handle, L2's sum-proof check,
> the BDP's `report_data` layout) and is **not** done here. The handle's own shape — which was
> sketched here as `{attester, ctx, seal_id, N}` — is now settled as the v2 five-field message in
> phase 3 below: the ephemeral `N` is gone, and the epoch and the day the committee dated the
> batch to are signed instead.

**Phase 2 — attester ownership + the `AttestationVerifier` seam** (FR-2/FR-3):

4. An attester registry (config-provisioned first; the **L2 `AttesterRegistry`** read
   replaces the *source* later, not the check): `attester → key set + allowlisted
   measurement/version`. The verifier trait in `fp-grpc` (mirroring
   `OprfBackend`/`DedupBackend`): `verify_page(attester, ctx, fs, sig)` /
   `verify_seal(attester, seal_msg, sig)` — the signature check against a registered
   active key doubles as the **ownership check**. Wire `attester`/`attester_sig`/`page_sig`
   through the proto as **optional fields** (wire-compatible during the permissive phase);
   ship **permissive-then-enforced** (log-only flag first); the `NoAttestation` stub
   preserves current dev/test behavior; the full measurement→vendor-CA chain comes
   later. Dedup semantics stay global — ownership gates writes, never the `Duplicate`
   verdict.

   **What the signature is, settled cross-repo with the BDP**
   (`bank-data-provider/docs/rfc/0015-batch-seal.md`): `attester_sig` is an Ed25519
   signature by the **organisation's attester key** — one attester per infrastructure —
   and the check is a lookup in the **L2 `AttesterRegistry` by the request's 20-byte
   `attester` address**, requiring a registered, *active* attester whose key makes the
   signature. It is **never** checked against a per-enclave key: an enclave's identity
   reaches the FS only through its quote (`attestation`), which attests the enclave's
   statement, not the authenticity of the request. The config-provisioned registry stays
   the interim *source* of that mapping; swapping it for the L2 read changes where the
   attester set comes from and nothing about the check.

   The proto carries these fields as of the seal-contract change: `bdp_sig` is renamed
   `attester_sig` on both requests (`SealBatchRequest` 11 → 12,
   `ComputeBatchFingerprintRequest` 30 → 32, old numbers and the old name reserved), and
   `attester` is added beside it. The canonical bytes each signature covers are proposed
   in the proto comments —
   `"pso-fp-seal-request-v1" ‖ loader_context ‖ u64le(count) ‖ f_fold` for the seal and
   `"pso-fp-claim-page-v1" ‖ loader_context ‖ [item_id ‖ …]` for a claim page — and are
   **pinned with the BDP here, in phase 2, when the verifier lands**; the page
   canonicalisation in particular is deliberately not frozen yet. Today the fields are
   carried and unread.

**Phase 3 — `f_fold` + the two-step seal** (blocked on §3 sign-off):

5. Maintain the commutative F-accumulator per `(ctx, fs_epoch)` at claim time; on
   `ProposeSeal`, compare against the message and finalize the `PROPOSED` record;
   `ConfirmSeal` command + L2-event verification; release-by-height. The certificate is
   **signed under `PK_e` with `DST_SEAL` — implemented**: no `PK_att` ceremony, no second
   key. Per-ctx state grows by one accumulator (32 bytes) — still no `C`.

   **What landed (the certificate half).** The committee signs the handle with the epoch OPRF
   key it already holds as shares. The math is the OPRF's — a shard is `[s_i]·P` — so the
   whole path is the existing Evaluate plane: a new `"H"` frame carries the *message* (never a
   point: each node hashes it itself under `DST_SEAL`, so the seal path can never be asked to
   sign an element a caller chose, while the OPRF, which must let the caller choose, keeps its
   own tag `DST_H2C`), the gather verifies each shard against `Y_{e,i}` exactly as an OPRF
   round does, and the combine is the same Lagrange recovery. `DST_SEAL =
   "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_"` is a protocol constant here and is
   **delivered** on every seal, so the BDP hardcodes nothing.

   - `fp-core`: `FpSuite::{DST_SEAL, handle_point, sign_handle_partial, combine_handle,
     verify_handle, verify_handle_bytes}` beside the OPRF formulas, and
     `fp_core::seal::handle_message` — the frozen `bdp-fs-handle-v2` layout, pinned against
     the BDP's own offsets and against a compressed-G1 vector computed with **arkworks** (the
     consumer's library) so the two hash-to-curve implementations are known to agree.
   - `fp-p2p`: `CombineHandle::sign_handle` / `DirectGateway::sign_seal_handle`, which
     re-verifies under `PK_e` before the certificate leaves the process. One message per seal,
     so it rides the EVAL channel and its existing quota.
   - `fp-state`: `SealRecord` gains `fs_epoch` (the single live `(ctx, fs_epoch)` pool the sum
     binding establishes — the request declares no epoch) and `worldwide_day` (the applying
     block's consensus day). Both are FS-established facts, and a replayed `Seal` returns the
     original pair, so a retried seal re-signs the identical message. This is a replicated-state
     layout change (48 → 60 bytes) and is deliberately unversioned, as the `cfold`/`total_c`
     removal was: the network deploys from fresh genesis.
   - `fp-grpc`: `SealBatch` fills `{fs_epoch, worldwide_day, group_key, dst, handle_sig}` when
     the request carries both `attester` and `seal_id` — the two request-side inputs to the
     signed bytes, validated for length *before* anything is submitted — and re-verifies the
     wire bytes under the BDP's own rule before returning them. Otherwise the certificate is
     empty, which is the contracted "no certificate" (the BDP's `NotServedYet` path), not an
     error: the seal is finalized either way and a retry re-signs.

   **Not done, and why.** `GetSealedBatch` returns `fs_epoch`/`worldwide_day` from the record
   but **no signature**. Not a cost decision — the signature is deterministic, so re-signing
   would reproduce the same bytes — but the signed message binds `attester` and `seal_id`, the
   read request carries neither, and the FS stores neither (they are not facts it verifies).
   Making the read fully self-sufficient means adding those two inputs to
   `GetSealedBatchRequest`, a cross-repo wire change; until then, recovering a lost certificate
   is a re-call of `SealBatch` with the original values.

   **Attester authentication remains phase 2.** `attester_sig` is still carried and unverified.
   It is a different statement from this signature — who proposed the seal, versus what the
   committee established about it — and the certificate does not wait on it.

6. **The handle contract — settled with the BDP** (consumer side:
   `bdp-sync-prover`'s `seal::handle_message` / `verify_handle`;
   `bank-data-provider/docs/rfc/0015-batch-seal.md`). This supersedes the sketch that the
   handle carries `{attester, ctx, seal_id, N}`: there is **no `N`** (the ephemeral key
   the earlier plan bound in is not needed), and the signature covers the epoch and the
   day as well, so the enclave certifies a day the *committee* stated rather than one an
   untrusted host put in the response.

   `SealBatchResponse` — and `GetSealedBatchResponse`, so a lost response is **fully**
   recoverable, certificate included — carry five fields:

   | Field | What it is |
   |---|---|
   | `fs_epoch` | the committee signing epoch that produced the signature |
   | `worldwide_day` | the settlement day the committee dates the batch to |
   | `group_key` | the committee's threshold public key for `fs_epoch`: BLS12-381 **G2, compressed, 96 bytes** |
   | `dst` | the RFC 9380 hash-to-curve domain separation tag the signature verifies under: non-empty ASCII |
   | `handle_sig` | the threshold BLS signature over the message below: BLS12-381 **G1, compressed, 48 bytes** |

   ```text
   handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
                  ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
   verify: e(handle_sig, G2) == e(H2C(handle_message, dst), group_key)
   ```

   The certificate is the committee's statement of the batch's **cursor, attempt, count,
   fold, epoch and day**. `ctx` is the request's `loader_context` and `seal_id` is
   `SHA-256("bdp-seal-id-v1" ‖ ctx ‖ u64le(sequence))`, **supplied by the BDP** — hence the
   new `SealBatchRequest.seal_id` (field 14), since today's request carries none. `count`
   and `f_fold` are the **finalized record's** — what the FS established against the
   cursor's claim pool, not what the request declared — and they are in the message because
   a certificate that did not commit to the batch's contents certified only that *something*
   was sealed under this cursor. `fs_epoch` is the **committee signing epoch that produced
   the signature** (the epoch live at certification time, which is the claim-pool epoch in
   the ordinary case and differs when a batch is sealed across a rollover), and
   `worldwide_day` the record's day. `applied_height` stays **outside** the message:
   consensus-internal bookkeeping, not a fact about the batch.

   **Retry rule.** The seal id is per **batch**, not per attempt: both its inputs are stable
   until the batch commits, so every attempt at one batch derives the identical id. An
   honest retry (the response was lost) therefore re-sends the identical tuple
   `(ctx, attester, seal_id, count, f_fold)` and is answered idempotently — the original
   record and the original certificate, byte for byte. A re-seal of a sealed cursor under a
   different `seal_id`, attester, count or fold is **equivocation** → `DedupRejectedError`
   (seal conflict). For the proposer this means a retry whose contents changed cannot seal
   that cursor: it completes uncertified, and the next batch derives a new cursor.

   **Why the key and the tag are delivered per seal.** The BDP configures no committee: no
   group key, no committee id, no tag, no pin. It is not a place a committee's key set can
   be kept current, and the enclave's statement is about the key it *actually verified
   against*. So it verifies under exactly the `group_key`/`dst` delivered with the seal and
   discloses both on the wire, bound into its own signature; whether that key is the
   committee's real key for `fs_epoch` is **L2's** check against the committee's epoch
   directory. The BDP additionally echo-checks `{attester, ctx, seal_id}` against what it
   sent, so a valid signature over a different tuple unlocks nothing. The **DST is ours to
   choose** — a protocol constant on this service's existing naming scheme, e.g.
   `PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_` beside `DST_H2C` — and is delivered so
   the BDP hardcodes nothing.

   **Status: implemented** (see item 5 above). An **empty `handle_sig` means the certificate
   is not (yet) available** — the BDP's `NotServedYet` path, not an error and not a statement
   about the seal: the batch is sealed either way. A later `GetSealedBatch` may return it (the
   certificate is stored, and a replayed `SealBatch` re-runs a certification round that did
   not complete).

Each phase gates on the standard suite + the multiprocess/throughput e2es; phase 1 adds
`SealCountMismatch` unit + live tests (seal-before-claims must fail;
seal-after-all-claims must succeed; replay stays a no-op — all landed with `PL-255`,
plus per-epoch-not-the-sum, pool-drops-with-its-bucket, only-first-claims-count, and
conflict-beats-count-mismatch), `ClaimAfterSeal` tests (new-F-after-seal rejected;
idempotent re-claim after seal allowed; full-batch replay end-to-end harmless), and a
`GetSealedBatch` round-trip.

