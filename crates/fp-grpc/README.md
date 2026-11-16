# fp-grpc

> The SRA-facing gRPC front door of the FS (Fingerprint Service) — one `FingerprintService` that computes threshold-VOPRF fingerprints and (optionally) records/deduplicates them through consensus.

`fp-grpc` is the public edge an SRA calls. It is built with the same **volo + pilota**
approach as the deployed `pso-transaction-fingerprinting` (buf-generated bindings, no
`protoc`) and is wire-compatible with it — same package, messages, and single-fingerprint
RPC. Per request it builds the spec-0001 `canonical(tx)` preimage, selects the tx's key
epoch, and drives the OPRF (`H1 → blind → gateway Combine → nodes Evaluate → combine/verify
vs PK_e → unblind → finalize`) to a fingerprint `F`.

The front door is the one component trusted with plaintext transaction data — it performs
the blinding, so the committee only ever sees blinded points. Computing a fingerprint *is*
recording it: when the batch carries a `loader_context`, each `F` is claimed through the FS
consensus log and the first/duplicate outcome is returned synchronously. The gRPC layer
stays decoupled from both transport and consensus behind two backend traits.

## API (proto)

Package `net.pso.transaction_fingerprinting.fingerprint.v1` (`proto/…/external_service.proto`):

- **`ComputeSingleFingerprint`** — one `TransactionFingerprintData` → one `Fingerprint`.
- **`ComputeBatchFingerprint`** — unary **batch-in/batch-out** (deliberately not a stream): a
  whole batch of blinded points is evaluated in one committee fan-out round per epoch.
  Optional `loader_context` turns on dedup; response is one `ItemFingerprint` per item
  (order not guaranteed).
- **`EvaluateBlinded`** (v2 `EvaluationService`) — the threshold OPRF over points the client
  blinded: 48-byte G1 points in, `[k_e]·B` out, verified against `PK_e`. One key epoch per
  request. The service sees neither the transaction nor the fingerprint.
- **`ClaimBatch`** (v2) — record the fingerprints the client computed from an evaluation, in
  the `(loader_context, fs_epoch)` pool; one `ItemResult` per item, in request order.
- **`SealBatch`** — finalize a sealed batch in the replicated store; returns `sealed` +
  `applied_height`. The seal carries `count` and **`f_fold`**, and the FS checks both: `count`
  against the cursor's finalized first-claim pool, `f_fold` against the pool's own accumulator.
  `f_fold` is required and always enforced.

  The pre-plan `cfold` / `total_c` are **gone** (numbers 2/3 reserved). Both ranged over `C`,
  which the FS does not hold, so it could neither recompute nor refute them — only relay them. The
  batch's amount aggregate is computed in the BDP enclave and reaches L2 through the enclave's
  per-batch quote, so the FS is not in that path. A producer still sending them is unaffected: v2
  is generated with `keep_unknown_fields`, so the bytes land in the unknown-field set.

Message shapes at a glance:

- `TransactionFingerprintData` = `bank_identifier` (self-describing `{scheme}:{value}`, an
  accepted scheme only — `dbc` + `aba` by default, see `fingerprint.financial_institution_id_schemes`, e.g.
  `dbc:GB:NWBK`) · `Money amount` (`Currency` ISO-4217 +
  `units` + `atto` 10⁻¹⁸) · `settlement_date` (UTC **Unix seconds**; `0` ⇒ pending/unset) ·
  `direction` (`DEBIT` / `CREDIT`).
- `Fingerprint` = `fingerprint` (32-byte BE field element `F`) + `compact_fingerprint`
  (Base58).
- `loader_context` = 32-byte opaque batch cursor; **empty ⇒ compute-only** (dedup skipped).
- `SealRecord` (what `GetSealedBatch` returns) = `{f_fold, count, applied_height}` — **only facts
  the FS established itself**, the same principle as the plan's thin handle one layer down. A
  record of unverifiable assertions is worse than none: a reader cannot tell which of its fields
  mean anything.
- `f_fold` = the batch's fold over its **won** records — a cross-repo contract the producer must
  match bit-exactly: the order-independent field sum of one Poseidon2 leaf per won record,
  `Σ Poseidon2(domain, F[0..16], F[16..32], ctx[0..16], ctx[16..32])` with
  `domain = Field(SHA-256("PSO-FP-v1-DEDUP-LEAF")[0..31])`, serialized as a 32-byte big-endian
  field element. Note it folds `(F, ctx)` **pairs, not `F` alone**: the cursor is bound into
  every leaf, so a producer folding bare fingerprints computes a different value and its seals
  are refused. Records lost to another batch, and re-claims of records this batch already holds,
  contribute nothing.
- `DedupStatus` = `UNSPECIFIED` (compute-only, or a refused item) · `FIRST` (first claim,
  recorded) · `DUPLICATE` (already claimed under a *different* context — `winning_context` names
  it) · `IDEMPOTENT` (re-claim under the *same* context / retry).
- `ItemFingerprint.refusal` = `EPOCH_EXPIRED` (the item's key epoch is past its retention) ·
  `EPOCH_AHEAD` (beyond the network's current epoch plus one) — the claim rule's verdict on the
  item's epoch, judged on the consensus clock. A refused item carries no fingerprint and
  `DedupStatus::UNSPECIFIED`; the page's other epochs are claimed normally. A node that has
  applied no block since it started has no clock reading to judge by, so it answers the whole
  page `UNAVAILABLE` (`ConsensusClockUnavailableError`, retryable) before any OPRF round.
- Seal certificate (`SealBatchResponse` / `GetSealedBatchResponse`) = `group_key` (`PK_att` of
  the sealed pool's epoch — the request's `fs_epoch`, which the responses do not echo) · `dst` ·
  `handle_sig` over `"bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id ‖
  u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch)` · `epoch_entry` (that epoch's directory entry).
  No day.

The generated wire code lives under `src/net/**` and is not documented here.

## Key types & seams

| Item | Role |
|---|---|
| `FingerprintService<B, D>` | The single gRPC service, generic over an OPRF backend `B` and a dedup backend `D`. `build_preimage` maps each tx → `(key_epoch, canonical(tx))`; the batch handler groups items by epoch, asks `D` whether the claim rule refuses the epoch (an expired epoch's items are answered with the refusal; an ahead verdict is used only when `B` has no key for the epoch), otherwise runs one OPRF round per epoch via `B`, then claims that epoch's `F`s via `D` (a refusal at the apply is answered per record the same way). A node that has applied no block since it started gets `ClaimCheck::NoAppliedDay` from `D` and answers `Unavailable` before any OPRF round. Maps failures to `Status` (`InvalidArgument` bad input, `FailedPrecondition` unknown epoch, `Unavailable` committee unreachable or no applied block yet, `Aborted` failed compute/dedup). |
| `OprfBackend` (trait) / `OprfBackendError` | The OPRF seam, **defined here** beside `DedupBackend` (plan §3.5): `fingerprint_batch(epoch, preimages) → Vec<Fr>` — one round, one `F` per preimage in input order, combined signatures verified against `PK_e` before returning. The binary adapts `fp-p2p`'s `GatewayClient` / `DirectGateway` onto it at wiring time; the test-only in-process `InProcessOprf` reference gateway implements it directly. `OprfBackendError` (`UnknownEpoch` / `Unavailable` / `Failed`) funnels into `FpError` → `FailedPrecondition` / `Unavailable` / `Aborted`. Keeps this crate off the p2p mesh. |
| `DedupBackend` (trait) / `NoDedup` | The dedup seam: `claim` (page of `ClaimEntry` under one cursor) and `seal` both **submit to the consensus log and await finalization**. Defined here so the transport crate has no dependency on the consensus engine (the binary adapts an `FsHandle`, avoiding an `fp-grpc → fp-consensus` cycle). `NoDedup` is the compute-only stub — never called on the empty-context path, errors if invoked. |
| `serve` / `serve_mtls` | Bind the volo `FingerprintServiceServer` on a TCP socket. `serve` = plaintext h2c; `serve_mtls` (behind the `tls` feature → `volo-grpc/rustls`) takes a `ServerTlsConfig` for the mutually-authenticated public edge. Cert provisioning is a deployment concern outside this crate. |

## Design notes

- **compute → claim pipeline.** `build_preimage` derives the key epoch from the settlement
  seconds (`epoch_of` = ⌊(secs − genesis_secs)/604800⌋, genesis-relative — the service carries `dedup.genesis_secs` via `with_genesis_secs`) and builds `canonical_with_policy(...)` under the service's
  configured `SchemePolicy` (`ComputeService`/`FingerprintService::with_scheme_policy`). The batch
  handler groups items into a `BTreeMap<epoch, …>` so each epoch is exactly one committee
  fan-out round; it then claims that epoch's `F`s (if a context is set) and maps each `F`
  back to its item.
- **The amount is part of the preimage.** Currency + `units` + `atto` and the `direction`
  all enter `canonical(tx)`, so a £10 debit and a £10 credit — or two different amounts —
  produce distinct `F`s (v1 replaces the deployed `is_spending` bool).
- **Two seams keep gRPC decoupled.** `OprfBackend` abstracts the transport (in-process vs
  distributed committee) and `DedupBackend` abstracts consensus, so the same service struct
  serves a compute-only light node and a full consensus node unchanged.
- **volo / pilota / buf, no `protoc`.** Bindings are generated at build time by `volo-build`
  from the vendored `.proto`; `F` is emitted both as raw 32 bytes and as a Base58 compact
  form matching the deployed service.
- **Empty `loader_context` = compute-only.** The dedup backend is never called, preserving
  the plain SRA-facing fingerprint API even when a real consensus backend is wired in.

## Dependencies & consumers

- **Depends on:** type crates only (plan §3.5) — `fp-core` (`PsoFpV1` suite, `fr_to_be32`,
  group types), `fp-canonical` (`canonical_with_policy` / `SchemePolicy` / `epoch_of` /
  `Direction`), `fp-types` (dedup vocabulary: `ClaimEntry` / `ClaimStatus` /
  `LoaderContext` / `SealHandle` / `SealRecord`), `ark-bn254` (`Fr`),
  `volo` / `volo-grpc` / `pilota` (transport), `bs58`, `thiserror`; `volo-build` at build
  time. Dev-only: `fp-p2p` (`GatewayClient` / `EvalActor`, adapted onto `OprfBackend` by a
  test adapter), `fp-state` (`LocalCommittee` test DKG), `fp-node` (`FpNode`, for the
  in-process reference gateway), `tokio`.
- **Used by:** the FS node binaries — `node-full` wires a distributed/co-located
  `OprfBackend` + the `FsBackendAdapter` (an `FsHandle` → `DedupBackend` adapter) and calls
  `serve`; `node-light` wires an `OprfBackend` + `NoDedup` for the compute-only deployment.
  The binary supplies the concrete backends.

## Testing

- **Service tests (`service.rs`)** run `FingerprintService` over the in-process
  `InProcessOprf` reference committee: single/batch `F` equal a directly-computed reference
  OPRF, and a `MockDedup` drives the compute → claim → outcome mapping for `FIRST`,
  `DUPLICATE` (with `winning_context`), and compute-only (`UNSPECIFIED`, backend never
  called).
- **`p2p_wiring.rs`** stands up the full topology in one process on commonware's deterministic
  runtime — gRPC service → `GatewayClient` → a remote `"C"` to host 0's merged Evaluate actor
  (`eval_spawn`) → the committee over simulated p2p — and confirms the gRPC-driven `F` matches
  the reference. It is the crate's only coverage of the `"C"`/`"R"` wire path.
- **`server.rs`** binds the volo server on a real TCP socket and round-trips a call with a
  volo gRPC client (TCP smoke test), asserting the returned `F` equals the reference OPRF.
