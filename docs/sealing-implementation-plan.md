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
   *Since RFC-0019* both bounds refuse per record at the front door: they are one pure
   function (`claim_refusal`), and `ComputeBatchFingerprint` answers a refused epoch's items
   with `ItemFingerprint.refusal` (`EPOCH_EXPIRED` / `EPOCH_AHEAD`) while the page's other
   epochs are claimed. The consensus rule itself is unchanged.
2. **`ClaimAfterConfirm` freeze** (named `ClaimAfterSeal` before the two-step seal): ✅
   **landed**; since the two-step seal it attaches only to a `Confirmed` record, and a `Seal`
   request cuts a `Proposed` one (see the addendum below). The claim apply consults the seal
   store (`seal_lookup`) and deterministically rejects a **new** first-claim under a
   `CONFIRMED` ctx (`DedupError::ClaimAfterConfirm`), checked **before** the mutation loop so the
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
   caller identity that arrives with the identity-on-the-wire milestone; validators/Outbe read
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
> `total`/`currency`/`wwd`. That is a cross-repo change (`PL-239`'s handle, Outbe's sum-proof check,
> the BDP's `report_data` layout) and is **not** done here. The handle's own shape — which was
> sketched here as `{attester, ctx, seal_id, N}` — is now settled as the v2 five-field message in
> phase 3 below: the ephemeral `N` is gone, and the epoch and the day the committee dated the
> batch to are signed instead.

**Phase 2 — attester ownership + the registry seam** (FR-2/FR-3):

> **Superseded 2026-10-20 by item 4b (enclave-key authentication).** Item 4 below is kept as
> the record of what landed first. Its identity model — requests signed by the organisation's
> secp256k1 attester key, recovered and checked against `AttesterRegistry` — is retired:
> anyone holding the attester key could seal any batch, and claim pages were not
> authenticated at all. What item 4 says about *where the check runs*, *what it establishes*
> and *why per-node skew is acceptable* still holds; the key, the bytes and the source
> changed.

4. **The seal-side check: ✅ landed.** `SealBatch` is authenticated. `attester` (20 bytes),
   `seal_id` (32) and `attester_sig` (65) are REQUIRED, and the signature is verified in the
   gRPC handler **before the seal is submitted to consensus** — a request that fails is
   `PERMISSION_DENIED` (a new typed `AttesterRejectedError { reason }`) and is never sealed,
   never replicated, never partially applied. The optional-and-unverified phase for
   `SealBatch` ends here; there is no permissive/log-only mode, because a fresh-genesis
   network has no producer to migrate and an authorisation gate that can be left half-on is
   one nobody can reason about.

   **The identity model (settled, project owner).** An attester — one per SRA infrastructure
   — is the organisation's **secp256k1 wallet key**, and the attester's name is its
   **Ethereum address**, `keccak256(uncompressed pubkey without 0x04, 64 bytes)[12..32]`,
   which is exactly what Outbe's `AttesterRegistry` lists. That same key signs the BDP's seal
   requests. The Ed25519 consensus key Outbe also lists per attester is that attester's **Outbe
   node identity** and is **not** used here. Earlier text in this plan calling `attester_sig`
   an Ed25519 signature is superseded by this.

   `attester_sig` is a 65-byte recoverable ECDSA signature, `r(32) ‖ s(32) ‖ v(1)` with
   `v ∈ {27, 28}` (raw `0`/`1` also accepted), low-s only, over `keccak256(canonical bytes)`
   with **no EIP-191 prefix** (these are protocol bytes, not a wallet-UI message). The check
   is therefore not a key lookup at all: the service **recovers** the signer's address and
   requires it to (a) equal the request's `attester` and (b) be an active attester. **No
   public keys are stored anywhere** — a registry is a set of addresses. Implementation:
   RustCrypto `k256` (`VerifyingKey::recover_from_prehash`) + `sha3`'s legacy `Keccak256`,
   in `fp_core::attester` (`recover_attester`, stateless, beside the other pure byte/curve
   helpers).

   **The canonical bytes are now FROZEN** (`fp_core::seal::seal_request_message`, byte-pinned):

   ```text
   "pso-fp-seal-request-v2" ‖ loader_context(32) ‖ seal_id(32) ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch)
   ```

   All four values that decide what the seal *is* are inside the signature, so a request
   altered in flight — a re-pointed cursor, a bumped count, a substituted fold — recovers a
   different address and is refused. It is an authorisation of one specific batch, not of
   the sealer.

   **The registry seam.** `trait AttesterRegistry { fn is_active(&self, address: &[u8; 20]) ->
   bool }` in `fp-grpc` (beside `OprfBackend`/`DedupBackend`), with `ConfigAttesterRegistry`
   over an `attesters { addresses = ["0x…", …] }` section in `fp-config` (hex with or
   without `0x`, case-insensitive, 20 bytes, duplicates refused, validated at startup) and a
   `NoAttesters` stub that refuses every seal. `NoAttesters` is the **default**: a node that
   was never told its attesters accepts no seals, because failing open on a missing allowlist
   silently turns an authenticated surface into an unauthenticated one. The trait is a
   synchronous membership predicate on purpose: an on-chain allowlist is read from a
   background-maintained snapshot in practice, and a registry that could fail would have to
   fail closed anyway.

   **The Outbe read: ✅ landed** (`fp-outbe`, `OutbeAttesterRegistry`). It replaced the *source* behind
   the trait and nothing else — not the check, not the wire, not the error surface. Three
   sources now sit behind one seam, selected by config and mutually exclusive: `outbe_registry { }` (a
   sealing node), `attesters.addresses` (compute-only / dev), neither (`NoAttesters`).

   *What the snapshot is.* The co-located Outbe Chain node exposes its finalized attester registry
   on its attester JSON-RPC port (default `http://127.0.0.1:8546`) as
   `attesters_snapshot` → `{ finalizedHeight, attesters: [{ address, active, permissionMask,
   registeredAt, rotationCandidate }] }`, addresses lowercase `0x`-hex, sorted. A background
   task polls it every `outbe_registry.poll_secs` and swaps in `{ finalized_height, fetched_at,
   active: HashSet<[u8;20]> }`; `is_active` is a lookup in that set. Only `address` and
   `active` are decoded — the check is a membership test — and unknown fields are ignored so
   the node repo can add one without taking every FS node's registry down. A poll that fails
   (transport, HTTP status, or the node's `-32000 … not ready` while its index builds) keeps
   the installed snapshot: one blip must not revoke every attester. `attesters_isActive` is
   deliberately unused — a per-seal round trip would put the front door's error surface behind
   the Outbe node's availability.

   *Staleness, and fail-closed.* No snapshot ⇒ nobody may seal. A snapshot older than
   `outbe_registry.max_stale_secs` ⇒ nobody may seal, including the addresses it lists, with a
   rate-limited `warn` naming the stuck height and the age. The rule is deliberately not
   "answer from whatever we last saw": a registry that keeps honouring an attester Outbe revoked
   an hour ago is worse than one that admits nobody, because the revocation is the urgent half
   of the set. At boot the node **waits** up to `outbe_registry.boot_wait_secs` for the first snapshot and
   **refuses to start** without one — a sealing node that comes up registry-less passes its
   health check and answers `PERMISSION_DENIED` to every seal, which reads as an authorisation
   bug to whoever is holding the batch. The startup log names the installed source (`outbe_registry <url>`
   with the finalized height and active count, `config list (N)`, or `none`).

   *Why per-node skew is acceptable.* Two nodes poll at different instants and may briefly
   disagree about one address. Nothing here is decided by majority: **this is admission, not
   consensus.** Each node decides alone whether to accept the request in its hands, and what
   consensus then replicates is the seal, carrying the attester address the *admitting* node
   verified. A lagging node either refuses (fail closed) or admits a seal its peers would have
   admitted a moment earlier — never a fork. That is also why the poll cadence, not a
   consensus round, is the unit of revocation latency.

   **What the check establishes, and where it is recorded.** Once verified, the attester
   address and the seal id are **established facts**, so they travel with the command
   (`FsCommand::Seal`) and are recorded on the `SealRecord`. That is what makes the read path
   self-sufficient (item 6 below) and what lets equivocation key on them: a re-seal of the
   same cursor under a different attester or a different `seal_id` is a `SealConflict`, while
   the identical tuple stays idempotent (the honest retry). *Since the two-step seal a different
   `seal_id` over an open pool is a new attempt instead (addendum below).*

   **Still open — page authentication.** `ComputeBatchFingerprintRequest.attester_sig` stays
   **carried and unverified**. It is a different statement about a different message, and its
   canonicalisation is still a proposal (`"pso-fp-claim-page-v1" ‖ loader_context ‖
   [item_id ‖ …]` — which fields, what framing, is not frozen). Freezing it with the BDP and
   verifying it is its own item; when it lands the identity rule above applies unchanged.

   **Settled — the Outbe source.** Landed as described above. Suspension/liveness state, which a
   config list has no way to express, arrived with it: a revocation is visible to every node
   within one `outbe_registry.poll_secs`, with no file edit and no restart. `permissionMask` is carried by
   the snapshot and **not** interpreted here — a per-permission seal policy would be a new
   product decision, not a source swap.

   Dedup semantics stay global — ownership gates writes, never the `Duplicate` verdict. The
   full measurement→vendor-CA chain (the enclave's `attestation` quote) remains later work
   and is a statement about the enclave, never the authenticator of a request.

4b. **Enclave-key authentication of claims and seals: ✅ landed (2026-10-20).** Both writes
   are signed by the **BDP enclave's Ed25519 key** — the key its SEV-SNP report binds and Outbe's
   `BdpEnclaveRegistry` records a deployment under — and the FS checks each one before anything
   reaches consensus:

   1. the signature verifies (`ed25519-dalek`, strict) under the request's `enclave_pk`, over
      bytes rebuilt from the request's own fields;
   2. `BdpEnclaveRegistry` knows `enclave_pk` as an **active** deployment (`isActive`: status,
      the attester active with `SubmitSpendingUnit`, provider, TCB floor, measurement
      allowlist, revoked chips);
   3. that deployment's attester **equals** the request's `attester`.

   A failure is `PERMISSION_DENIED` (`EnclaveRejectedError { reason }`); a registry that cannot
   be read is `UNAVAILABLE` (`EnclaveRegistryUnavailableError`), never a denial — the BDP
   treats a denial as final, and an FS node's own Outbe outage is no verdict on the batch.

   **The bytes (frozen, cross-repo, `fp_canonical::enclave`).** The BDP's enclave signing domain,
   one tag per statement, little-endian integers, `lp(x) = u32le(len(x)) ‖ x`:

   ```text
   claim page (page_sig)    "bdp-enclave-v1" ‖ 0x16 ‖ attester(20) ‖ loader_context(32) ‖ u32le(n)
                              ‖ ∀ item: lp(item_id) ‖ lp(bank_identifier) ‖ u32le(currency)
                                        ‖ u64le(units) ‖ u64le(atto) ‖ u64le(settlement_date)
                                        ‖ u8(direction)
   seal (enclave_sig)       "bdp-enclave-v1" ‖ 0x17 ‖ attester(20) ‖ loader_context(32)
                              ‖ seal_id(32) ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch)
   ```

   The page signs the **raw** request values — no bank-identifier normalisation, no scheme
   policy — so the producer never reproduces this service's canonicalisation. `attester` is
   inside both because Ed25519 names no organisation: an enclave may only ever speak for the
   attester it is registered to.

   **What did not change.** The attester **address** stays the recorded identity — in
   `FsCommand::Seal`, on the `SealRecord`, as the first field of the `v3` handle, and as the
   pool's `ctx → attester` binding — now established from the deployment record instead of
   recovered from a signature. So an enclave key rotating (every BDP upgrade registers a new
   one) while a pool is open is not a `SealConflict`, and nothing in replicated state or the
   handle contract moved.

   **The source (`fp-outbe`, `OutbeBdpEnclaveRegistry`).** Per key, at the latest finalized block:
   `eth_getBlockByNumber("finalized")`, then `eth_call` `getDeployment(pk)` and `isActive(pk)`
   pinned to that block number, on the Outbe node's SRA port (its `eth_call` is restricted to the
   PSO system contracts, `BdpEnclaveRegistry` among them). Answers for registered keys are cached
   for `outbe_bdp_registry.cache_secs`; an unknown key is never cached, so a new registration is admitted on
   the next request. When Outbe cannot be read a cached answer is served until it is
   `outbe_bdp_registry.max_stale_secs` old, then the request is `UNAVAILABLE`. At boot the node probes Outbe
   (`enclaveCount()` at the finalized block, which also proves the configured address holds the
   contract) for up to `outbe_bdp_registry.boot_wait_secs` and refuses to start without an answer. A per-key
   lookup rather than a mirrored snapshot because the registry's enumeration keeps every
   registration ever made; the cost of the seam becoming async and fallible is what the
   `UNAVAILABLE` arm exists for.

   **Config.** `attesters { addresses }` and the config-listed source are gone (a key in a
   config file would skip every check Outbe makes); `enclaves { authenticate = false }` is the
   dev switch; `outbe_bdp_registry { rpc_url, bdp_enclave_registry, cache_secs, max_stale_secs, boot_wait_secs }`
   is the source. Authenticated with no `outbe_bdp_registry { }` accepts nothing.

   **Page authentication** — item 4's "still open" — is done with it: every v2
   `ComputeBatchFingerprint` claims, so every one is authenticated. v1 stays compute-only and
   unauthenticated; it writes nothing.

**Phase 3 — `f_fold` + the two-step seal** (blocked on §3 sign-off):

5. Maintain the commutative F-accumulator per `(ctx, fs_epoch)` at claim time; on
   `ProposeSeal`, compare against the message and finalize the `PROPOSED` record;
   `ConfirmSeal` command + Outbe-event verification; release-by-height. The certificate is
   **signed with the epoch's attestation shares `s_e` under `PK_att` with `DST_SEAL` —
   implemented**: `PK_att` is a second polynomial dealt in the same DKG ceremony as the OPRF
   key, reshared with `k_e`, and never evaluated. Per-ctx state grows by one accumulator
   (32 bytes) — still no `C`.

   **What landed (the certificate half).** The committee signs the handle with the epoch's
   attestation shares, never the OPRF shares: the OPRF multiplies `k_e` into a point the
   caller chooses, so a caller that submits `H2C(m, DST_SEAL)` as its blinded point walks
   away with a valid signature over any `m` under `PK_e`. The math is the OPRF's — a shard is
   `[s_i]·P` — so the whole path is the existing Evaluate plane: a new `"H"` frame, the gather
   verifying each shard against the attestation lane's `Y_att_{e,i}` exactly as an OPRF round
   does against `Y_{e,i}`, and the same Lagrange recovery.
   `DST_SEAL = "PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_"` is a protocol constant here
   and is **delivered** on every seal, so the BDP hardcodes nothing.

   **The `"H"` frame carries the CURSOR, not the message.** A node handed a message to sign
   would be an oracle: any peer could present bytes shaped like a handle — for a batch that was
   never sealed, or one sealed with other contents — and collect a partial over them. So `"H"`
   carries the 32-byte `ctx`, the signing node looks it up in **its own** finalized seal state,
   rebuilds the handle message from the record it finds plus the epoch in the frame header (the
   epoch whose share is about to sign), and signs that. No record — or a record already
   certified under a different epoch — means **no reply**, the same silence as a missing share.
   A peer can therefore obtain a partial only over a statement the signer's own state
   establishes. The OPRF, which must let the caller choose the point, keeps its own tag
   `DST_H2C`.

   **The certificate is made once, at seal time, under the LIVE epoch, and lands in replicated
   state.** After the seal applies, the serving node builds the message from the finalized
   record and the epoch it holds a share for **now** — not the record's pool epoch, whose
   shares may already be erased when a batch is sealed across a rollover — runs one round,
   verifies the bytes, and submits a `Certify` command; consensus stores it on the record. The
   response is then answered from the stored certificate.

   *Superseded by RFC-0019 (`bank-data-provider/docs/rfc/0019-settlement-day.md`):* each pool
   is certified under **its own epoch's** attestation key, `PK_att(pool_epoch)`. That key is
   dealt with the pool's OPRF key and retained exactly as long (both end after genesis day
   `7e + 27`), so every pool the service can still claim into can be certified, and a pool
   past its retention is refused at the seal (`SealEpochExpired`). A `"H"` frame whose share
   epoch is not the pool's gets no reply, and `signing_epoch` is gone from the seams. With the
   signing epoch always the pool's, nothing names it separately any more: `Certify` and the
   stored certificate carry no epoch (the apply judges the key against the pool epoch's), and
   `SealBatchResponse.fs_epoch` / `GetSealedBatchResponse.fs_epoch` are reserved. The record
   carries no day and no certificate epoch (250 bytes), and the handle is `v4` (item 6).

   - `fp-core`: `FpSuite::{DST_SEAL, handle_point, sign_handle_partial, combine_handle,
     verify_handle, verify_handle_bytes}` beside the OPRF formulas, and
     `fp_core::seal::handle_message` — the frozen `bdp-fs-handle-v3` layout (item 6), pinned
     against the BDP's own offsets and against a compressed-G1 vector for the same tuple. The
     construction is the one an **arkworks** vector established agreement with; `v3` changes
     only the preimage.
   - `fp-p2p`: `CombineHandle::{sign_handle, signing_epoch}` / `DirectGateway::sign_seal_handle`,
     which re-verifies under `PK_att` before the certificate leaves the process. The eval actor
     takes a `SealLookup` read of this host's finalized seal state — the same read
     `GetSealedBatch` serves — and answers `"H"` only from it; a host with none (a light front
     door) answers no `"H"` at all. One frame per seal, so it rides the EVAL channel and its
     existing quota.
   - `fp-state`: `SealRecord` gains `fs_epoch` (the single live `(ctx, fs_epoch)` pool the sum
     binding establishes — the request declares no epoch) and `worldwide_day` (the applying
     block's consensus day). Both are FS-established facts, and a replayed `Seal` returns the
     original pair. Phase 2's verified `attester(20)` and `seal_id(32)` were appended next, and
     then the `certificate` slot: a flag byte plus a fixed `fs_epoch(4) ‖ group_key(96) ‖
     signature(48)`, so the record stays fixed-width (48 → 60 → 112 → 261 bytes), and last
     the two-step seal's `state(1)` byte (→ **262 bytes**).
     Deliberately unversioned throughout, as the `cfold`/`total_c` removal was: the network
     deploys from fresh genesis, and an older record fails the freezer checksum loudly rather
     than decoding into different meanings. Golden vectors re-pinned each time.
   - `fp-state`: **`FsCommand::Certify { ctx, fs_epoch, group_key, signature }`** (tag 6) — a
     separate command because the signature covers the record the seal produces (its count,
     fold and day), so it cannot ride on `Seal`. Its apply spans both halves of `FsState` and
     is deterministic on every replica: the cursor must be sealed; a record that already holds
     a certificate is left alone (**first write wins**, and a duplicate is an idempotent no-op,
     not an error); `group_key` must be **the key replicated state knows for `fs_epoch`** — the
     finalized directory's `PK_att`, published by the `Finalize` every replica applied — and the
     signature must verify over the handle message rebuilt from the record. The key check is
     the load-bearing one: a signature verifies under whatever key travels with it, so without
     it any party could mint a key pair, sign the handle, and have consensus record the result
     as the committee's.
   - `fp-grpc`: `SealBatch` certifies a record that carries no certificate and answers from
     what the apply stored; a record that already has one is never re-signed. An empty
     certificate is the contracted "no certificate (yet)" (the BDP's `NotServedYet` path), not
     an error: the seal is finalized either way, and a replayed `SealBatch` re-runs a round
     that failed — which is how a failed certification heals.

   **The read is a read.** `GetSealedBatch` returns the stored certificate or nothing and
   **never signs**, plus the `attester` and `seal_id` a reader needs to rebuild the signed
   message from the response alone (the only new fields in this contract change). Because the
   certificate is part of the finalized record, *any* replica answers identically — including
   one that never served the seal, and one whose shares for the signing epoch have been erased,
   neither of which could re-derive a signature. That last case is why the certificate is
   replicated state rather than a re-signing convention: a certificate has to outlive the key
   that made it.

   An empty `handle_sig` on a read therefore means only that the certification round has not
   completed yet, not that the batch is unsealed and not that an epoch retired.

6. **The handle contract — settled with the BDP** (consumer side:
   `bdp-sync-prover`'s `seal::handle_message` / `verify_handle`;
   `bank-data-provider/docs/rfc/0015-batch-seal.md`). This supersedes the sketch that the
   handle carries `{attester, ctx, seal_id, N}`: there is **no `N`** (the ephemeral key
   the earlier plan bound in is not needed), the signature covers the epoch and the day as
   well, so the enclave certifies a day the *committee* stated rather than one an untrusted
   host put in the response, and — since `v3` — it covers the batch's **contents**.

   `SealBatchResponse` — and `GetSealedBatchResponse`, so a lost response is **fully**
   recoverable, certificate included — carry five fields:

   | Field | What it is |
   |---|---|
   | `fs_epoch` | the committee **signing** epoch that produced the signature (the live one at certification time, which differs from the claim-pool epoch when a batch is sealed across a rollover) — *removed by RFC-0019, which always signs under the pool epoch the request names; fields 3 and 7 are reserved* |
   | `worldwide_day` | the network day the committee dates the batch to, as `YYYYMMDD`: the later of the two days the seal's applying instant belongs to (`fp_canonical::worldwide_day`) — *removed by RFC-0019; fields 4 and 8 are reserved* |
   | `group_key` | the committee's threshold public key for `fs_epoch`: BLS12-381 **G2, compressed, 96 bytes** |
   | `dst` | the RFC 9380 hash-to-curve domain separation tag the signature verifies under: non-empty ASCII |
   | `handle_sig` | the threshold BLS signature over the message below: BLS12-381 **G1, compressed, 48 bytes** |

   ```text
   handle_message = "bdp-fs-handle-v3" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
                  ‖ u64le(count) ‖ f_fold(32) ‖ u32le(fs_epoch) ‖ u64le(worldwide_day)
   verify: e(handle_sig, G2) == e(H2C(handle_message, dst), group_key)
   ```

   *Superseded by RFC-0019:* the `v4` handle drops the day and names the pool epoch, whose
   key signs:

   ```text
   handle_message = "bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id
                  ‖ u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch)
   verify: e(handle_sig, G2) == e(H2C(handle_message, dst), PK_att(pool_epoch))
   ```

   The certificate states transaction facts only. The day a batch settles under is named by
   its submitter and signed by the enclave. Pinned by `fp_core::seal`'s cross-repo vectors.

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
   *Superseded by the two-step seal (addendum below):* the premise does not hold — the BDP's commitment
   sequence advances with every emitted commitment, before the seal, so a sync re-run from the
   same cursor carries a new `seal_id`. That is a new attempt, which the design accepts while
   the pool is open (§8, check 2); the conflict rule above stands for the same `seal_id`, for
   another attester, and for everything once an attempt is `Confirmed`.

   **Why the key and the tag are delivered per seal.** The BDP configures no committee: no
   group key, no committee id, no tag, no pin. It is not a place a committee's key set can
   be kept current, and the enclave's statement is about the key it *actually verified
   against*. So it verifies under exactly the `group_key`/`dst` delivered with the seal and
   discloses both on the wire, bound into its own signature; whether that key is the
   committee's real key for `fs_epoch` is **Outbe's** check against the committee's epoch
   directory. The BDP additionally echo-checks `{attester, ctx, seal_id}` against what it
   sent, so a valid signature over a different tuple unlocks nothing. The **DST is ours to
   choose** — a protocol constant on this service's existing naming scheme, e.g.
   `PSO-FP-v1-SEAL_BLS12381G1_XMD:SHA-256_SSWU_RO_` beside `DST_H2C` — and is delivered so
   the BDP hardcodes nothing.

   **Status: implemented** (see item 5 above). `SealBatch` returns all five — `attester` and
   `seal_id` are required and verified, so every input to the signed bytes is always present —
   and so does `GetSealedBatch`, byte for byte, because the certificate is part of the
   finalized record. An **empty `handle_sig` means the certificate is not (yet) available** —
   the BDP's `NotServedYet` path, not an error and not a statement about the seal: the batch is
   sealed either way. A later `GetSealedBatch` may return it, and a replayed `SealBatch` re-runs
   a certification round that did not complete.

Phase 2 gates on: the `fp-core` byte-pin of the request message and the recovery unit tests
(the `0x…01` key's known address, a recovered signature, high-s, bad `v`, another signer), the
`fp-config` address-parsing tests, the `fp-grpc` handler tests (missing/malformed identity
fields, unknown attester, address mismatch, each signed field tampered, a signature over another
cursor or attempt, high-s, the accepted request and its certificate, and the read returning the
identical five fields), the re-pinned `FsCommand::Seal` golden vector and `SealRecord` layout,
the state- and log-level equivocation cases, and the multiprocess e2e — where a real cluster
configured with one attester refuses an unregistered signer and a tampered request (leaving the
cursor unsealed), then seals honestly and reads the certificate back byte-identical from a
DIFFERENT node.

Each phase gates on the standard suite + the multiprocess/throughput e2es; phase 1 adds
`SealCountMismatch` unit + live tests (seal-before-claims must fail;
seal-after-all-claims must succeed; replay stays a no-op — all landed with `PL-255`,
plus per-epoch-not-the-sum, pool-drops-with-its-bucket, only-first-claims-count, and
conflict-beats-count-mismatch), `ClaimAfterConfirm` tests (new-F-after-seal rejected;
idempotent re-claim after seal allowed; full-batch replay end-to-end harmless), and a
`GetSealedBatch` round-trip.

## Addendum (2026-09-11, PL-408): one seal per claim pool

`Seal` names its pool. `SealBatchRequest.fs_epoch` (inside `attester_sig`, request message
v2) selects the `(ctx, fs_epoch)` pool the bindings run on; a cursor whose records settled
in two epochs holds two pools and is sealed once per pool, each under its own `seal_id`.
The I0 rule "exactly one live pool per cursor" is gone: the count binding does the exact
per-epoch lookup it anticipated, the sum binding runs on the named bucket alone, and a pool
the cursor does not hold rejects as `SealCountMismatch { counted: 0 }`. Seal records are
keyed by `SHA-256(ctx ‖ u32be(fs_epoch))`; `Certify` and `GetSealedBatch` name the pool
(`pool_epoch` / `GetSealedBatchRequest.fs_epoch`), and the `"H"` frame carries it so a
signer rebuilds the right record. The claim-after-seal freeze is per pool. The BDP learns
each claim's pool from `ItemFingerprint.fs_epoch` and tallies per `(ctx, fs_epoch)`.

## Addendum (2026-10-09): a seal request proposes an attempt, it does not freeze

The seal now follows the design's two steps (sealing protocol §8 Step 3 and §12 Step 7), short
of the Outbe side. `SealRecord` carries a trailing `state` byte, `Proposed` (0) or `Confirmed` (1),
and a record is one **attempt** at the batch.

**Terminology.** As in the sealing protocol, a seal is **proposed**, then **confirmed**
(`SEAL_STATE_PROPOSED`, `SEAL_STATE_CONFIRMED` on the wire); "sealed" (`SealBatch`,
`GetSealedBatch`, the `sealed` response field) means only that a seal record exists, in either
state. The freeze error is `ClaimAfterConfirm` accordingly.

**Attempts coexist.** A sync re-run from the same cursor keeps `ctx` and proposes under a fresh
`seal_id`, over the claim pool it has grown; all attempts share the one `(ctx, fs_epoch)` pool.
Each attempt is its own `Proposed` record, keyed by `SHA-256(ctx ‖ u32be(fs_epoch) ‖ seal_id)`,
with its own `applied_height` (the design's `h_propose`), aggregates and certificate. A proposal
does not freeze the pool: a new first-claim under the cursor is `Claimed`.

**Check 2**, against the attempt's record and the pool head:

| `Seal` | Outcome |
|---|---|
| identical `(attester, seal_id, count, f_fold)` of a stored attempt | idempotent: that attempt's record and certificate, even after the pool grew past it |
| same `seal_id`, other `count`/`f_fold` or attester | `SealConflict` (an attempt is immutable once proposed) |
| fresh `seal_id`, same attester, pool open | a new attempt: checks 3/4 against the whole pool, so a stale attempt fails `SealCountMismatch` |
| fresh `seal_id`, another attester | `SealConflict` — claims carry no attester, so the pool's first proposal binds it (the design binds at first claim) |
| anything but the chosen attempt's identical tuple, once an attempt is `Confirmed` | `SealConflict` |

**The pool head.** Beside the attempts, `SHA-256(ctx ‖ u32be(fs_epoch))` holds a copy of the
pool's current attempt: the `Confirmed` one once there is one, otherwise the latest proposal. The
claim freeze (`ClaimAfterConfirm` iff the head is `Confirmed`), the attester binding and a read that
names no attempt use it, so nothing enumerates siblings. A new attempt rewrites the head in the
seal bucket that holds it; `Certify` of the attempt the head copies certifies both.

**Certificates are per attempt.** `FsCommand::Certify` and the `"H"` frame carry `seal_id`; a
signer rebuilds the message from its own record of that attempt, and stays silent for an attempt
it does not hold. A certificate over one attempt does not verify against another.

**The read.** `GetSealedBatchRequest` gains an optional `seal_id` (3): set, that attempt or
`sealed = false`; empty, the pool head. `GetSealedBatchResponse` gains `state` (15, `enum
SealState`); `sealed` keeps meaning "a record exists", so a client that ignores `state` reads as
before. Additive; the proto-freeze pin is updated with the reason.

Nothing on the live path produces `Confirmed` yet. The transition belongs to a `ConfirmSeal` driven
by Outbe's finalized `SUCreated` (sealing protocol §12), which is not wired. Until then:

- The `ClaimAfterConfirm` freeze is dormant on a live network. Its tests reach `Confirmed` through a
  test-only transition that seals one attempt and makes it the head.
- Deleting the unchosen attempts and release-by-height are `ConfirmSeal`'s, and not implemented.
- Every record reads `SEAL_STATE_PROPOSED`.

The layout and frame changes are unversioned like the ones before them: the network deploys from
fresh genesis, and an older 261-byte record fails the freezer checksum loudly.
