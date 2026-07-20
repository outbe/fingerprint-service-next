# Sealing: FS-side implementation plan

**Scope:** this repo's share of the settled batch-settlement protocol. The protocol
itself — model, steps, trust analysis, upstream obligations, open questions — lives in
the design corpus: `~/.brain/fingerprint-dedup/sealing-protocol.md` (settled in
interactive review, 2026-07-11/12). Section references (§3, §7.x, Step N) below point
into that document.

**Phase 1 — no spec change needed** (closes the FR-3 gaps we simply owe):

1. **Per-`(ctx, fs_epoch)` claim accounting.** `DedupState` maintains
   `claims_by_ctx: BTreeMap<(LoaderContext, u32), u64>` — O(1) per claim, no `C`, no
   amounts, SEC-2-clean. `Seal` requires `claims_by_ctx[(ctx, fs_epoch)] == count`, else
   a new deterministic rejection `SealCountMismatch` (count binding — the weak form of
   obligation F). The claimed/clean check is the same counter being nonzero and equal (a
   claim that lost to another cursor recorded `Duplicate` and did not increment this
   ctx's count).
2. **`ClaimAfterSeal` freeze:** the claim apply consults the seal store and
   deterministically rejects a **new** claim under a `SEALED` ctx (proposals do not
   freeze the pool; idempotent re-claims stay allowed — replay-safe). The seal-by-ctx
   lookup already exists (`seal_of`).
3. **`GetSealedBatch(ctx)` read surface:** ✅ **landed** (`PL-265`). Exposes the existing
   `DedupState::seal_of` state read through `FsHandle::seal_of` (a new `SealOf` query routed
   to the state-owning applier, mirroring `IsClaimed`) and a v2 gRPC `GetSealedBatch` RPC
   (a sealed-batch read is a trust-surface op ⇒ v2), so a lost `SealBatch` response is
   recoverable from finalized state; an unsealed cursor reads back `sealed=false` (a normal
   negative, not an error). Owner-scoping for metadata privacy (batch sizes/timing are
   business-sensitive even though the aggregates are opaque) is **deferred** — it needs the
   caller identity that arrives with the identity-on-the-wire milestone; validators/L2 read
   finalized state directly regardless.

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
seal-after-all-claims must succeed; replay stays a no-op), `ClaimAfterSeal` tests
(new-F-after-seal rejected; idempotent re-claim after seal allowed; full-batch replay
end-to-end harmless), and a `GetSealedBatch` round-trip.

