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
   under `bdp_sig` in phase 3, naming the epoch, and supersedes this with the exact
   per-`(ctx, fs_epoch)` lookup (including the rollover overlap I0 conservatively rejects).
   The claimed/clean + nonzero checks are subsumed: only a `Claimed` outcome populates a
   pool (a live pool is always ≥1), so a cursor whose every record lost to another batch
   has no pool → rejected. *Follow-ups (out of `PL-255` scope, noted for later hardening):*
   the front-door groups claims per settlement-week under one ctx, so a genuinely
   multi-week batch fails closed here — the BDP keeps a batch single-epoch by design; and
   `ClaimBatch` bounds `fs_epoch` only from below (`ClaimEpochExpired`), so a Byzantine
   future-dated claim can outlive its seal bucket — an upper-bound claim-epoch check belongs
   with the claim-path epoch validation, not this counter.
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
   live window and `ClaimEpochExpired` covers it after — the freeze only lifts early under a
   *future-dated* `fs_epoch`, which is the same no-upper-bound-on-`fs_epoch` claim-path gap
   noted under item 1 (deterministic; closed by the claim-epoch upper-bound check, not here).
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
- **Staged activation.** `dedup.fold_binding_from_height` (unset ⇒ never enforced). The
  accumulator is maintained regardless, so switching it on is a config change, not a migration.
  **Consensus-critical — every node must configure the same value**, since a node that enforces
  while a peer does not rejects a seal the peer accepts. A height rather than a flag so the switch
  is an objective point in the log. Leave unset until producers declare `f_fold`.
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
  different cursor folds differently — what a "F alone" producer would trip on), the gate's
  inertness below its height, and the multiprocess e2e, where the caller computes the expected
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
> it signs a fact it did not verify. The thin handle should carry `{attester, ctx, seal_id, N}`
> and `blinded_sum` should move to the quote's `report_data` beside `total`/`currency`/`wwd`.
> That is a cross-repo change (`PL-239`'s handle, L2's sum-proof check, the BDP's `report_data`
> layout) and is **not** done here.

**Phase 2 — attester ownership + the `AttestationVerifier` seam** (FR-2/FR-3):

4. An attester registry (config-provisioned first; the L2 registry read replaces the
   *source* later, not the check): `attester → key set + allowlisted
   measurement/version`. The verifier trait in `fp-grpc` (mirroring
   `OprfBackend`/`DedupBackend`): `verify_page(attester, ctx, fs, sig)` /
   `verify_seal(attester, seal_msg, sig)` — the signature check against a registered
   active key doubles as the **ownership check**. Wire `attester`/`bdp_sig`/`page_sig`
   through the proto as **optional fields** (wire-compatible during the permissive phase);
   ship **permissive-then-enforced** (log-only flag first); the `NoAttestation` stub
   preserves current dev/test behavior; the full measurement→vendor-CA chain comes
   later. Dedup semantics stay global — ownership gates writes, never the `Duplicate`
   verdict.

**Phase 3 — `f_fold` + the two-step seal** (blocked on §3 sign-off):

5. Maintain the commutative F-accumulator per `(ctx, fs_epoch)` at claim time; on
   `ProposeSeal`, compare against the message and finalize the `PROPOSED` record;
   `ConfirmSeal` command + L2-event verification; release-by-height; `PK_att` ceremony +
   partial-signature gathering on the serving node. Per-ctx state grows by one
   accumulator (32 bytes) — still no `C`.

Each phase gates on the standard suite + the multiprocess/throughput e2es; phase 1 adds
`SealCountMismatch` unit + live tests (seal-before-claims must fail;
seal-after-all-claims must succeed; replay stays a no-op — all landed with `PL-255`,
plus per-epoch-not-the-sum, pool-drops-with-its-bucket, only-first-claims-count, and
conflict-beats-count-mismatch), `ClaimAfterSeal` tests (new-F-after-seal rejected;
idempotent re-claim after seal allowed; full-batch replay end-to-end harmless), and a
`GetSealedBatch` round-trip.

