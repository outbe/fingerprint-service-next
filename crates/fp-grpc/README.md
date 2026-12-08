# fp-grpc

> The SRA-facing gRPC front door of the FS (Fingerprint Service) — one `FingerprintService` value behind the two `fingerprint.v2` services: it evaluates the threshold VOPRF and records/deduplicates fingerprints through consensus.

`fp-grpc` is the public edge an SRA calls. It is built with the same **volo + pilota**
approach as the deployed `pso-transaction-fingerprinting` (buf-generated bindings, no
`protoc`). It serves one path to a fingerprint `F`, the **blinded path**: the client builds
the spec-0001 `canonical(tx)` preimage and blinds it; `EvaluateBlinded` returns `[k_e]·B`
for each blinded point (`nodes Evaluate → combine/verify vs PK_e`); the client unblinds and
finalizes, and `ClaimBatch` records the resulting `F`s. The service never sees a
transaction, its bank identifier or its scheme, so it has no accepted-scheme set to enforce:
any `{scheme}:{value}` identifier the client puts in its preimage is fingerprintable.

Each `F` is claimed under the batch's `loader_context` through the FS consensus log and the
first/duplicate outcome is returned synchronously. (The raw path, `ComputeBatchFingerprint`,
which took the transaction fields in the clear and ran the OPRF on the client's behalf, is
gone; its signing tag `0x16` is retired.) The gRPC layer stays
decoupled from both transport and consensus behind two backend traits.

## API (proto)

Package `net.pso.transaction_fingerprinting.fingerprint.v2`
(`fp-proto`'s `proto/…/fingerprint/v2/external_service.proto`), two services on one socket.

`EvaluationService`:

- **`EvaluateBlinded`** — the threshold OPRF over points the client blinded: 48-byte
  compressed G1 points in, `[k_e]·B` out, index-aligned and verified against `PK_e`. One key
  epoch (`fs_epoch`) per request; a refused epoch is answered in `refusal` with nothing
  evaluated, not as an error. The service sees neither the transaction nor the fingerprint.

`FingerprintService`:

- **`ClaimBatch`** — record the fingerprints the client computed from an evaluation, in the
  `(loader_context, fs_epoch)` pool; one `ItemResult` (`dedup_status`, `winning_context`) per
  item, in request order. A refused epoch is answered in `refusal` with nothing claimed.
- **`SealBatch`** — finalize a sealed batch in the replicated store; returns `sealed` +
  `applied_height` and the committee's seal certificate. The seal carries `count` and
  **`f_fold`**, and the FS checks both: `count` against the cursor's finalized first-claim
  pool, `f_fold` against the pool's own accumulator. `f_fold` is required and always enforced.

  The pre-plan `cfold` / `total_c` are **gone** (numbers 2/3 reserved). Both ranged over `C`,
  which the FS does not hold, so it could neither recompute nor refute them — only relay them. The
  batch's amount aggregate is computed in the BDP enclave and reaches L2 through the enclave's
  per-batch quote, so the FS is not in that path. A producer still sending them is unaffected: v2
  is generated with `keep_unknown_fields`, so the bytes land in the unknown-field set.
- **`GetSealedBatch`** — read a seal attempt's finalized record by `(loader_context,
  fs_epoch)` and optionally `seal_id`, certificate included. A pure read: nothing is
  submitted and nothing is signed.
- **`GetEpoch`** — read one epoch's entry of the self-certifying directory; `NOT_FOUND` when
  this node's directory holds none.

**Every evaluation and every write is authenticated.** `EvaluateBlinded`, `ClaimBatch` and
`SealBatch` each carry `attester` (20 bytes), `enclave_pk`
(32 bytes) and the BDP enclave's 64-byte Ed25519 signature over
`"bdp-enclave-v1" ‖ tag ‖ body` — `page_sig` under tag `0x18` on an evaluate page,
`claim_sig` under `0x19` on a fingerprint claim, `enclave_sig` under `0x17` on a seal. The signature must verify under `enclave_pk`, and that
key must be an active deployment of `attester` in the `EnclaveRegistry`, before anything is
evaluated or submitted to consensus: a failure is `PERMISSION_DENIED`
(`EnclaveRejectedError`), a registry that cannot answer is `UNAVAILABLE`
(`EnclaveRegistryUnavailableError`). The two reads carry no signature.

Beside the two services the socket serves the standard `grpc.health.v1.Health` (Check +
Watch), fed by a `HealthReporter` under three names: `""` (overall) and the two services'
full names, `net.pso.transaction_fingerprinting.fingerprint.v2.FingerprintService` and
`….fingerprint.v2.EvaluationService`.

Message shapes at a glance:

- `loader_context` = 32-byte opaque batch cursor; **required** on a claim, a seal and a
  sealed-batch read (empty or any other length ⇒ `INVALID_ARGUMENT`).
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
- `DedupStatus` = `UNSPECIFIED` (dedup not run) · `FIRST` (first claim,
  recorded) · `DUPLICATE` (already claimed under a *different* context — `winning_context` names
  it) · `IDEMPOTENT` (re-claim under the *same* context / retry).
- `EpochRefusal` (`EvaluateBlindedResponse.refusal` / `ClaimBatchResponse.refusal`) =
  `EXPIRED` (the key epoch is past its retention) · `AHEAD` (beyond the network's current
  epoch plus one) — the claim rule's verdict on the request's one `fs_epoch`, judged on the
  consensus clock. A refused request evaluated or claimed nothing and carries no results. A
  node that has applied no block since it started has no clock reading to judge by, so it
  answers an evaluation `UNAVAILABLE` (`ConsensusClockUnavailableError`, retryable) before
  any OPRF round.
- Seal certificate (`SealBatchResponse` / `GetSealedBatchResponse`) = `group_key` (`PK_att` of
  the sealed pool's epoch — the request's `fs_epoch`, which the responses do not echo) · `dst` ·
  `handle_sig` over `"bdp-fs-handle-v4" ‖ attester(20) ‖ ctx(32) ‖ u32le(len(seal_id)) ‖ seal_id ‖
  u64le(count) ‖ f_fold(32) ‖ u32le(pool_epoch)` · `epoch_entry` (that epoch's directory entry).
  No day.

The generated wire code lives under `src/net/**` and is not documented here.

## Key types & seams

| Item | Role |
|---|---|
| `FingerprintService<B, D>` | The one value implementing both gRPC services, generic over an OPRF backend `B` and a dedup backend `D`. `EvaluateBlinded` asks `D` whether the claim rule refuses the request's epoch (an expired epoch is answered with the refusal; an ahead verdict is used only when `B` has no key for the epoch), otherwise runs one OPRF round via `B`; `ClaimBatch` claims the request's `F`s via `D` (a refusal at the apply is answered as the request's refusal). A node that has applied no block since it started gets `ClaimCheck::NoAppliedDay` from `D` and answers an evaluation `Unavailable` before any OPRF round. Maps failures to `Status` (`InvalidArgument` bad input, `FailedPrecondition` unknown epoch, `Unavailable` committee unreachable or no applied block yet, `Aborted` failed evaluation/dedup). |
| `OprfBackend` (trait) / `OprfBackendError` | The OPRF seam, **defined here** beside `DedupBackend` (plan §3.5): `fingerprint_batch(epoch, preimages) → Vec<Fr>` — one round, one `F` per preimage in input order, combined signatures verified against `PK_e` before returning; `evaluate_blinded(epoch, blinded)` — the same round over points the client blinded, returning `[k_e]·B` per point; `sign_seal_handle` — the seal certificate's round. The binary adapts `fp-p2p`'s `DirectGateway` onto it at wiring time; the test-only in-process `InProcessOprf` reference gateway implements it directly. `OprfBackendError` (`UnknownEpoch` / `Unavailable` / `Failed`) funnels into `FpError` → `FailedPrecondition` / `Unavailable` / `Aborted`. Keeps this crate off the p2p mesh. |
| `DedupBackend` (trait) | The dedup seam: `claim` (page of `ClaimEntry` under one cursor) and `seal` both **submit to the consensus log and await finalization**. Defined here so the transport crate has no dependency on the consensus engine (the binary adapts an `FsHandle`, avoiding an `fp-grpc → fp-consensus` cycle). |
| `serve` / `serve_mtls` | Bind the volo `EvaluationServiceServer` and `FingerprintServiceServer` (one `FingerprintService` value behind both) plus the `grpc.health.v1` `HealthServer` on a TCP socket. `serve` = plaintext h2c; `serve_mtls` (behind the `tls` feature → `volo-grpc/rustls`) takes a `ServerTlsConfig` for the mutually-authenticated public edge. Cert provisioning is a deployment concern outside this crate. |

## Design notes

- **The client owns the preimage and the epoch.** `fp-client` builds `canonical(tx)`, derives
  the key epoch from the settlement seconds on the network calendar (`Calendar::epoch_of`,
  genesis-relative), and sends one `EvaluateBlinded` and one `ClaimBatch` per epoch. The
  service checks neither the preimage nor the epoch against a transaction it never sees; what
  stands behind them is the attested enclave code that signed the request.
- **The amount is part of the preimage.** Currency + `units` + `atto` and the `direction`
  all enter `canonical(tx)`, so a £10 debit and a £10 credit — or two different amounts —
  produce distinct `F`s (`direction` replaces the deployed `is_spending` bool).
- **Two seams keep gRPC decoupled.** `OprfBackend` abstracts the transport (in-process vs
  distributed committee) and `DedupBackend` abstracts consensus, so the same service struct
  runs over an in-process test committee and a full consensus node unchanged.
- **volo / pilota / buf, no `protoc`.** Bindings are generated at build time by `volo-build`
  in `fp-proto` and re-exported here.

## Dependencies & consumers

- **Depends on:** type crates only (plan §3.5) — `fp-proto` (the generated bindings), `fp-core` (`PsoFpV1` suite, `fr_to_be32`,
  group types), `fp-types` (dedup vocabulary: `ClaimEntry` / `ClaimStatus` /
  `LoaderContext` / `SealHandle` / `SealRecord`), `ark-bn254` (`Fr`),
  `volo` / `volo-grpc` / `pilota` (transport), `thiserror`. Dev-only: `fp-canonical`
  (`canonical` / `Calendar`, to build test preimages), `fp-client`, `fp-state` (`LocalCommittee`
  test DKG), `fp-node` (`FpNode`, for the in-process reference gateway), `tokio`.
- **Used by:** the FS node binary — `node-full` wires a distributed/co-located
  `OprfBackend` + the `FsBackendAdapter` (an `FsHandle` → `DedupBackend` adapter) and calls
  `serve`.
  The binary supplies the concrete backends.

## Testing

- **Service tests (`service.rs`)** run `FingerprintService` over the in-process
  `InProcessOprf` reference committee, with a `MockDedup` driving the claim → outcome mapping
  for `FIRST`, `DUPLICATE` (with `winning_context`) and `IDEMPOTENT`. The blinded path is run
  as a client runs it (blind → `EvaluateBlinded` → unblind → finalize → `ClaimBatch`) and
  must yield the committee's own `F` of the same preimage (`OprfBackend::fingerprint_batch`)
  and submit exactly that claim entry.
- **`server.rs`** binds the volo server on a real TCP socket (TCP smoke test): a blinded
  point sent with a volo gRPC client comes back evaluated under the epoch key, and
  `grpc.health.v1` on the same socket reports the reporter's flips.
