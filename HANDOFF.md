# PSO Fingerprint Service (FS) v1 — Build Handoff

Implementation of the privacy-preserving threshold-OPRF fingerprint service
(spec-0004). This doc lets a fresh session resume cold.

> Also read the persistent memory: `~/.claude/projects/-Users-tony/memory/fingerprint-dedup-specs.md`
> Specs live in `~/.brain/fingerprint-dedup/` (spec-0001..0004). Edits there go
> through the `vault-operator` skill.

## Repo

`~/Documents/dev/psonet/pso-transaction-fingerprinting-research` — a Cargo
workspace at **v0.4.2**, with CI + tagged releases
(`.github/workflows/{ci,release,version}.yml`; container image
`ghcr.io/psonet/fingerprint-service-next`). Rust 1.99 (mise-pinned), commonware
`2026.7.0` (crates.io), `pso-poseidon` via git tag.

```
cargo test --workspace                                   # unit + deterministic-runtime tests
cargo test -p fp-bin --test multiprocess -- --ignored    # real-process e2e (thermally cool host)
cargo clippy --workspace --all-targets                   # clean
```

## Hard constraints (do not violate)

- **No author identity in Cargo manifests** (user removed it; keep it out of any
  commit too — use a neutral git author if/when committing).
- **No floating functions** for service logic. Mirror `pso-protocol`'s pattern:
  a `Suite` trait carrying formulas as default methods + associated primitive
  types; stateful roles are their own crates. Pure math helpers (e.g.
  `canonical_window`) as module fns are OK (like pso-protocol's `codec` helpers).
- **Stateless suite-generic primitive → `fp-core`; stateful role/actor → its own
  crate.** (This is why `fp-node`/`fp-p2p`/`fp-state`/`fp-consensus` are
  separate.)
- commonware's `Variant` (MinSig) is the threshold-BLS swap point; its `G1`
  decoder already enforces all of S2 (canonical/on-curve/subgroup/non-inf).

## Crate map (10 crates + `bin`)

| Crate | Role | Key items |
|---|---|---|
| `fp-core` | crypto library (pure, stateless) | `FpSuite` trait (h1/blind/node_eval/combine/verify_*/unblind/finalize as default methods) · `PsoFpV1` (MinSig/N3f1/BN254-Fr/Poseidon2/ed25519) · `primitive::hash` (FieldHasher+Poseidon2) · `epoch::EpochStatus` |
| `fp-canonical` | dedup preimage (spec-0001 v2) | `canonical(tx)` byte-exact to the spec-0002 transactions · `bank_identifier_hash` (Poseidon2 of the normalized `{scheme}:{value}`, any scheme — the service sees only the hash) · date = `settlement_date` u64 Unix seconds · `epoch_of` = ⌊secs/604800⌋ · `normalize_bank_id` · `Direction`. The `H1` input. |
| `fp-types` | shared constants | `P2P_NAMESPACE`/`DEDUP_NAMESPACE` · channel ids (0 DKG · 1 EVAL · 2 DIRECTORY · 5–9 FS · 10 DKG_RESHARE) · quotas/`BACKLOG` · `key_round(epoch, gen)` · suite/scheme aliases |
| `fp-config` | shared HOCON config sections (`deny_unknown_fields`) | `dedup { }` FS-plane knobs (`reshare_interval_blocks`, `rollover_lead_days`, `active_generations`, …) · `fingerprint { }` scheme policy · `grpc { }` · `log { }` · `load` — the binary-only sections (`node`/`committee`/`mesh`) live in `bin/src/config.rs` |
| `fp-node` | `Evaluate` data-plane role | `FpNode<S>` per-`(epoch, generation)` share ring (install/set_status/forget/`apply_status` S4-erase) · `evaluate_wire` (decodes=validates S2) |
| `fp-state` | replicated state machines (passive — no I/O loops) | `management/` (`ManagementState` + `Command`, `EpochDirectory` with the `(epoch, gen)` axis + SplitBrain guard, `MgmtSnapshot`, the `DkgAgreement` seam) · `dedup/` (`DedupState` on freezer buckets + `SumAccumulator`, `DedupConfig`) · `fs/` (`FsCommand` tags 0–5 + `FsState` composing both halves — the unified plane) |
| `fp-consensus` | the always-on unified FS log | `marshal.rs` (the `FsStore` actor + `FsHandle`: Simplex + commonware marshal, claim/seal waiters keyed by command-id) · `block.rs` (`FsBlock`, inline commands) · `agreement.rs` (`FsConsensusAgreement`) · `keyring.rs` (rollover/reshare driver) |
| `fp-p2p` | authenticated transport, ONE p2p identity per host | `eval.rs` merged Evaluate actor (`eval_spawn`; handles `EvalMailbox` + `CombineHandle`; per-shard verify vs `Y_i`, σ re-checked vs `PK_e` by the caller) · `dkg.rs` `dkg_run` (dealerless Feldman–Desmedt + reshare, equivocation exclusion, fetch-by-digest) · `directory.rs` (`directory_serve_refreshing`/`DirectoryClient`, `GetEpoch`) · `DirectGateway`/`GatewayClient` (`OprfBackend` impls) |
| `fp-grpc` | SRA-facing transport (volo + pilota + buf, no `protoc`) | one socket, two services: v1 `ComputeService` (compute-only) + v2 `FingerprintService` (dedup claim/seal, TEE-sig fields) · `OprfBackend`/`DedupBackend` seams · `serve`/`serve_mtls` |
| `fp-client` | typed client for the gRPC API | used by `cli` and the e2e tests |
| `bin` (`fp-bin`) | the three binaries + wiring | `node-full` (committee member: FS engine, DKG, eval, directory server, gRPC + health) · `node-light` (storage-less front-end: directory sync + compute-only gRPC) · `cli` (compute/batch client, `keygen`) · `engine/lifecycle.rs` (the typestate boot chain — Configured → … → Serving, typed `BootError`, ordered teardown) · `mesh.rs`, `light_sync.rs`, `fs_adapter.rs`, `config.rs` |

Pipeline proven end-to-end (in simulation): DKG birth → reshare (same k_e/PK_e)
→ directory publish → node serve-while-Live → erase-on-Expiry (S4) → mgmt
consensus (state machine + ordered-apply convergence).

Locked crypto: BLS12-381 MinSig; `DST_H2C="PSO-FP-v1-H2C_BLS12381G1_XMD:SHA-256_SSWU_RO_"`;
`F=Poseidon2(DOMAIN_F,kp_hi,kp_lo)` over 48-byte compressed `[k_e]P`,
`DOMAIN_F=Fr(SHA-256("PSO-FP-v1-F")[0:31])=0x002772a6…8510d9`, no x-digest.
spec-0002 vectors (P/[k]P/F for V1–V5) are byte-exact regression tests in
`fp-core/tests/vectors.rs`. `N3f1::quorum(7)=5` = the 7/5 committee.

## DONE: live Simplex engine harness (`fp-consensus/tests/engine.rs`)

The **real** commonware Simplex `Engine` now runs in-process (N=4, deterministic
runtime + `commonware_p2p::simulated`, real ed25519 certificate scheme via
`simplex::scheme::ed25519::fixture`): validators agree on a chain of `CmdBlock`s,
each validator's `FpReporter` drives its **own** `Finalizer` on
`Activity::Finalization`, and the test asserts every replica's directory
converges (same `PK_e`, B destroyed) and matches a direct apply (S6). Waits via a
per-reporter `subscribe()` → `View` ping loop until `Finalizer::applied_height()`
reaches the batch count.

**Made convergence falsifiable (post-review hardening):** the honest batches
converge by construction, so a 4th batch attempts a **split-brain** — finalize A
with a *conflicting* `PK_e`. Every replica must reject it identically
(`CommitteeError::SplitBrain`), keeping A's original `PK_e`; the test asserts the
per-replica rejection count matches the reference (a replica that accepted would
fork → assertion fails). Verified load-bearing by a falsification run (neutralize
the split-brain → test fails). The reporter also **buffers** finalized blocks by
height and drains them contiguously (the `marshal`-style ordering adapter), so
out-of-order finalization delivery — the resolver can backfill a higher view
first; `voter/state.rs` jumps `last_finalized` without replay — is tolerated
rather than silently dropped by the `Finalizer`'s strict height gate.

**As-built design (diverged from the original actor sketch — simpler and the
handoff's blessed "shared-memory = perfect dissemination" model):** the
application is **not** an actor. `FpApp` is a cloneable handle that implements
`Automaton`/`CertifiableAutomaton`/`Relay` directly; `propose`/`verify`
**reconstruct the canonical `CmdBlock` deterministically** from the engine
`Context` (block height = parent_height+1, batch id = height, commands =
mempool[height-1]) and return an already-resolved oneshot. So `verify` is
self-sufficient (no relay bytes needed), `Relay::broadcast` is a **no-op**, and
`certify` uses the always-true default. A single GLOBAL `Arc<Mutex<HashMap<D,
CmdBlock>>>` + shared `CommandStore` model perfect dissemination; each validator
keeps its **own** `Finalizer`/`ManagementState` (that independence is what makes
the convergence assertion a real S6 test). Key commonware 2026.5.0 facts: app is
NOT required to be an actor; `Relay::broadcast`/`Reporter::report` return
`commonware_actor::Feedback` (sync, not futures); `Automaton::propose` returns
`impl Future<Output = oneshot::Receiver<D>>`; `Config`/`Engine` share the
8-generic order `<S,L,B,D,A,R,F,T>`; engine.start takes (vote=ch0, cert=ch1,
resolver=ch2); `RoundRobin::<Sha256>::default()` elector pairs with the ed25519
scheme.

## DONE: distributed transport (in progress → mostly built)

Decided split: **public edge = gRPC (volo)**, **internode = commonware-p2p**.

- **Public gRPC front-door** ✅ — `fp-grpc` (volo + pilota + buf, no `protoc`),
  wire-compatible `FingerprintService` (`ComputeSingle` + unary-batch
  `ComputeBatchFingerprint`), drives the OPRF over the in-process committee
  (`oprf::InProcessOprf`). Fields aligned to spec-0001: `bank_identifier`
  (accepted-scheme set, default `dbc` + `aba`), `settlement_date` (u64 Unix seconds → preimage; epoch
  `⌊secs/604800⌋`). Tests assert `F` == a direct blind-agnostic reference.
- **Internode `Evaluate` over commonware-p2p** ✅ — `fp-gateway/tests/p2p_evaluate.rs`:
  N node actors serve `Evaluate` over `commonware_p2p::simulated`; an async
  coordinator fans a blinded batch out, gathers `t` shards, `combine`s, and
  verifies vs `PK_e` (the deterministic-runtime pattern from the engine harness).
  This is the real over-the-wire form of the `Gateway`/`NodeBackend` seam (async
  fan-out + sync combine math).

### Transport — done (this increment)
- **Directory `GetEpoch` over commonware-p2p** ✅ — `fp-p2p::{directory_serve, DirectoryClient}`:
  hand-rolled wire codec serves the canonical `EpochInfo` (`PK_e`, members `(node_id,
  endpoint, Y_i)`, day-derived status, window); test fetches it and byte-checks `PK_e`/`Y_i`.
  Completes the node/gateway/**directory** trio.
- **Aggregator HA — concurrent multiplexing** ✅ — the merged Evaluate actor is a single reader
  that **demultiplexes**: each round (in-process, or a peer's `"C"`) gets a fresh internal
  `rid` and runs as an independent task; each `"S"` is routed to the matching round's inbox by
  `rid`. The `rid → inbox` table is **lock-free** — owned by the actor alone (no `Mutex`); a
  finished/aborted round drops its receiver and the actor reaps it via the channel's
  disconnect. Serves many clients at once; `concurrent_requests_do_not_cross_contaminate` and
  `concurrent_direct_gateway_rounds_dont_cross_talk` prove simultaneous rounds stay isolated.
  The trust model is unchanged (per-shard verify + sender-auth at the aggregator,
  σ-vs-`PK_e` at the caller).
- **gRPC server bootstrap** ✅ — `fp_grpc::serve(addr, service)` (volo `Server`, plaintext h2c)
  with a real TCP round-trip smoke test; `serve_mtls(addr, service, ServerTlsConfig)` behind the
  `tls` feature (enables `volo-grpc/rustls`) for the mutually-authenticated public edge (cert
  provisioning = deployment).
- **spec-0002 vectors refreshed** ✅ — `P`/`[k]P`/`F` recomputed for the seconds-precision
  preimages (fp-core KATs **are** the live `canonical(tx)` now; cross-check asserts
  `canonical(V1) == frozen V1` byte-for-byte) and the spec doc updated (seconds throughout).

### Runnable server — done ✅
- **`fp-server`** all-in-one binary (one process, one TOML) runs the full service on the real
  tokio runtime: committee nodes as real authenticated-p2p peers, a gateway over p2p, and the
  volo gRPC front door (direct call to the gateway). End-to-end verified (`tests/e2e.rs`).

### Still open at the edge
- The **SRA/BDP client** binary (the lib `GatewayClient`/`DirectoryClient` are ready; only a CLI
  is missing).
- **Real distributed DKG over p2p** ✅ — both the protocol (`fp_p2p::dkg_run`, no party ever holds
  `k_e`) **and wired into `fp-server`**: the running all-in-one binary births `k_e` via the
  distributed DKG (separate p2p channel 0 for DKG, channel 1 for Evaluate), all `n` nodes converge,
  each installs its own share — verified end-to-end (`tests/e2e.rs`, determinism + distinctness).
  **Resharing over p2p** ✅ at the protocol level (`dkg_run` returns the `output`; a quorum of the
  old committee reshares the same `k_e` to a new committee, `PK_e` unchanged — `reshare_preserves_key`
  test). Still to do: drive it at **epoch rollover** (run epoch e+1's reshare ahead of `e_start`).
- **DKG agreement under faults ✅ DONE** — the DKG is Byzantine-async-sound: each node agrees the
  canonical qualified-dealer-log set through the **real Simplex management consensus** before finalizing
  its share, and `fp-server` runs it end-to-end (the `#[ignore]` e2e passes). Staged: **Inc 0 ✅** —
  extracted the reusable `fp_consensus::mgmt` engine
  (`start_mgmt_engine`, runtime/channel-generic). **Inc 1 ✅** — `Command::AgreeQualifiedLogs
  { round, QualifiedLogs }` (`Vec<(pk, log_digest)>`, sorted) + deterministic `ManagementState` apply
  (accept-first, idempotent, `DkgAgreementConflict` on a different set) + `dkg_qualified(round)`;
  unit-tested **and** driven through live consensus (`live_engine_agrees_dkg_qualified_logs`: all
  replicas agree the same set, a conflict rejected identically). **Inc 2 ✅** — the `DkgAgreement`
  seam in `dkg_run` (`fp-p2p/src/dkg.rs`): phase 4 gathers verified logs into `have: BTreeMap<dealer,
  (sha256(signed-log), DealerLog)>` (digest content-addressed ⇒ identical across nodes), phase 4.5
  proposes the sorted `(dealer, digest)` set + `await`s the canonical one, phase 5 finalizes over
  **exactly** the agreed set (record `have[dpk]` iff its digest matches). `LocalAgreement` = the
  legacy no-op; the consensus-backed impl lands in Inc 4. Test
  `distributed_dkg_finalizes_over_agreed_qualified_set` proves all `n` nodes submit the identical set,
  consensus returns one, all finalize the same usable `PK_e`. Adversarial review (3-lens) caught +
  fixed one HIGH: phase 4 lacked the **dealer-set membership gate** that phases 2/3 have — a
  self-signed throwaway-key log (`check` verifies only the signature, not membership) could inflate
  `have` and early-exit the gather loop, dropping a slow real dealer (a 1-packet DoS / fork). Gate now
  in `ingest` on the **signer** `dpk` (not the p2p `from`). **Inc 3a ✅** — equivocation defense: phase
  4 `have` became `BTreeMap<dealer, BTreeMap<digest, DealerLog>>` keeping **all** variants per dealer,
  so a dealer that **equivocates** (≥2 distinct signed logs) is detected and **excluded** from the
  proposal (`filter(variants.len()==1)`) — exclusion, not pick-a-variant, because `Player::finalize`
  pairs the selected commitment with the player's own share. Honest dealers still form a usable key.
  Test `distributed_dkg_excludes_equivocating_dealer` injects 2 conflicting self-signed logs for node
  0 and asserts exclusion + no fork + usable key; a **control** (1 injected log ⇒ node 0 *qualifies*,
  set size 4) pins the discriminator to the 2nd variant (not absence). Adversarial review (3-lens)
  caught + fixed 2 confirmed: (a) **CODE** — detection raced the count-based gather early-exit (a 2nd
  variant queued behind the honest logs was dropped); now a `try_recv` **drain** of already-queued
  variants runs before the proposal (a variant still *in-flight* past the deadline is the residual
  async gap the consensus layer owns); (b) **TEST** — it had passed identically for an *absent* node 0
  (false confidence), fixed by the control case. **Inc 3b ✅** — fetch-by-digest: new `Q`(32-byte digest)
  / `R`(signed log) frames; an agreed `(dealer,digest)` a node lacks is requested from `player_set\{self}`
  (re-broadcast every 200ms), each reply verified end-to-end (digest∈wanted ∧ `check` ∧ dealer==expected
  ∧ ∈`dealer_set`) — content-addressing means an attacker can't satisfy a wanted digest without the real
  log. A node **serves inline** (phase-5a select + a post-finalize grace loop that lingers one
  `phase_timeout` of idle) — NOT a spawned child, because the runtime aborts a completed task's whole
  subtree (a child responder dies the instant `dkg_run` returns). An unfetchable agreed log **errors the
  round** (retryable) instead of silently finalizing a subset. Test `distributed_dkg_fetches_missing_agreed_log`
  deals node 0 a **selectable** log (P+V to all → contributes to `PK_e`) but delivers the LOG only to
  nodes 1,2; node 3 must fetch it — **verified non-vacuous** (fails with the responder disabled). Review
  (3-lens) caught + fixed 3 confirmed (the responder-abort, a vacuous inert-decoy test, and the silent
  subset-finalize). **Inc 4 ✅** — the consensus bridge, in four sub-steps: **(4a)** extended the mgmt
  engine for **dynamic submission** (`Shared::submit` + a `pending` queue **peeked** — not drained — at
  propose so a cancelled/dropped propose loses nothing; a globally-unique monotonic `batch` id so each
  block's digest binds its commands; `verify` changed from rebuild to **look-up + park-on-miss** — a
  `false` would nullify the view). **(4b)** live test submitting `AgreeQualifiedLogs` at runtime → all
  replicas agree. **(4c)** `ConsensusAgreement: DkgAgreement` (`fp_consensus::agreement`) — subscribe,
  `submit`, await `reporter.dkg_qualified(round)`, `remove_agreed`; test where nodes propose **differing**
  sets and consensus resolves to one. **(4d)** wired into `fp-server`: p2p channels 2/3/4, per-node
  `ed25519::Scheme`, one shared `Shared`, per-node `FpReporter`, `ConsensusAgreement` replaces
  `LocalAgreement`. The `DkgAgreement` seam **moved to `fp-committee`** (`agreement.rs`) so consensus
  provides it + transport consumes it without a cross-dep (fp-p2p re-exports for compat). Design rests on
  research-verified commonware facts (propose happens-before verify; **co-located single-process**
  shared-memory bodies so Relay is a no-op; at-least-once/out-of-order finalizations the Finalizer already
  handles). Adversarial review (3-lens) confirmed **0 defects**. **Follow-ups (for an always-on mgmt
  plane, not this DKG-only deploy):** (i) the *idle* engine competes with the Evaluate data plane (eval got
  0/5 shards while 7 engines ran), so `fp-server` **`abort()`s the engines after the DKG** — root cause
  (scheduling fairness / peer-blocking) unverified; (ii) `Shared`'s `store`/`blocks` and `FpReporter`'s
  `subscribers` never prune → unbounded growth on a long-lived engine.
- **p2p readiness probe** — RESOLVED by the refactoring plan's §6.1 boot-round unification:
  `mesh_warmup_secs` is deleted; gen-0 boot DKGs are height-anchored keyring-driver rounds that
  fail fail-safe and retry until the whole committee is connected (no barrier protocol needed).
- A **multi-process** deployment (split `fp-server` into per-node / gateway processes — the
  transport is already real p2p, so this is mostly config + identity mgmt).
- mTLS **cert provisioning / PKI** (the `serve_mtls` hook compiles; certs are a deployment task).
- Gateway **redundancy/failover** across multiple gateway instances (each is internally
  concurrent; multi-gateway HA is the next layer — spec-0004 §12).

## Open design decisions (spec-0004 §12, not blocking)

Gateway HA/redundancy topology · DKG precompute cadence (run epoch e+1 DKG ahead
of e_start) · operator-set governance. Also reconcile the spec-0001 4-input leaf
(`F‖C‖category‖batchId`) vs settlement-path 3-input (`F‖C‖batch_id`).

---

# DEDUP LAYER (fingerprint-dedup half) — Build status

Target spec: `~/.brain/fingerprint-dedup/fs-requirements.md`. Approved design:
`~/.claude/plans/toasty-stirring-sonnet.md`. Bar: **multi-node, pre-production
scale** (per-node processes, disk-resident storage scaling to the ~10^11-key /
21-day window with bounded RAM, real over-the-wire block dissemination). Confirmed
decisions: commonware-native storage (**not** rocksdb); FS-internal **commutative**
state root (no EVM/IMT here — those live in L2); `loader_context` = fixed **32-byte
opaque** value (**no `sraOf` in the FS**); the FS **is** the second Simplex instance
(L2 is first), so dedup ops ride an always-on FS Simplex, not a new committee.

## REFACTOR DONE (2026-07) — idiomatic + actor, via the commonware Application extension

User feedback drove maximum commonware idiomaticity: (1) fp-dedup was "chaotic"; (2) "actor
based, communication via channel"; (3) "everything actor-based, assembled via the **engine +
application extension for Simplex**"; (4) crates renamed to name the state role. **All done +
green (82 tests, clippy clean):**

- **Crates renamed:** `fp-committee` → **`fp-state-management`**, `fp-dedup` →
  **`fp-state-deduplication`** (both are the *state* crates; `fp-consensus` is the shared engine).
- **`fp-state-deduplication` made idiomatic:** `DedupState<S, E>` **composes `freezer` directly**
  (generic over the runtime context `E`; **dropped** the `DedupBackingStore` trait, `MemStore`,
  and the hand-rolled `block_on`); all async tests run on `deterministic::Runner`.
- **Live consensus re-architected onto the `Application` extension + `marshal`, fully
  actor-based** (`crates/fp-consensus/src/dedup_marshal.rs`):
  - `DedupStore<S, E>` — the **actor** that owns `DedupState` + the pending mempool, a
    `select_loop!` over its mailbox (no `Arc<Mutex>`).
  - `DedupHandle` — the cloneable mailbox: implements `Application<E>` (`propose` builds a block
    from pending extending `ancestry.peek()`; `verify` = true, dedup validates at apply) **and**
    `Reporter<Update<DedupBlock, Exact>>` (finalized-block consumer → apply + `ack.acknowledge()`),
    plus `submit`/`is_claimed`/`committed_root`/`seal_of`/`subscribe` for the gRPC backend.
  - `start_dedup_engine` assembles: `Inline::new` (provides `Automaton`/`Relay`) + `marshal::Actor`
    + `buffered::Engine` (block gossip) + `resolver::p2p` (backfill) + two `immutable::Archive`s
    (durable finalized blocks = `WAL-1`) + `simplex::Engine` (`reporter = marshal_mailbox`). Five
    p2p channels: Simplex vote/cert/resolver + marshal backfill/broadcast. `ConstantProvider` +
    `FixedEpocher` (fixed validator set).
  - **⚠️ GOTCHA (found the hard way):** for a genesis start the Simplex `Config.epoch` **MUST be
    0** — `FixedEpocher(len)` maps `height h → epoch h/len`, so the height-0 genesis + early blocks
    are epoch 0; a non-zero epoch **silently stalls consensus** (nothing finalizes, `applied_height`
    stays 0). `start_dedup_engine` now hardcodes `Epoch::new(0)`. A convergence test that only
    asserts "all roots equal" passes **vacuously** in that stalled state (all nodes at the empty-set
    root) — assert real applied outcomes (`Claimed`/`Duplicate`), which is what the live test does.
  - **Synchronous claim/seal seam** (single-service model, see below): `DedupHandle::claim(fs_epoch,
    entries) -> Result<Vec<ClaimOutcome>>` and `seal(...)` **submit to the log and await
    finalization**, returning the first/duplicate outcome. The actor correlates a finalized command
    back to its request by command identity (`DedupCommand: Hash+Eq`; the submitting node is the
    only proposer of its command). Live N=4 test asserts node-0 `Claimed`, node-1 same-F/other-cursor
    `Duplicate`.
  - **Live N=4 test** (`tests/dedup_marshal_live.rs`): a claim submitted via `DedupHandle` is
    proposed, disseminated, finalized, and applied on every node → byte-identical committed root.
  - **Removed** the hand-rolled `DedupWal`/`DedupApplier` (marshal owns durability + ordering +
    dissemination + backfill); `dedup.rs` is now just the `DedupBlock` type.
  - Deps added: `commonware-broadcast`, `commonware-resolver`, `commonware-macros`. Do NOT set
    `commonware_stability_*` cfgs (would strip the ALPHA `Application`/`Inline` API).
- **Epoch management (production hook):** the FS reuses the **L2 validator set** (rotates per
  epoch) and uses **date-indexed mortal keys** (`L=7d`). commonware consensus has first-class epoch
  management (`Epoch` + `Epocher` + `Provider<Scope=Epoch>`). The current `ConstantProvider` +
  `FixedEpocher` is the fixed-set simplification; production swaps in a per-epoch
  `Provider<Scope=Epoch, Scheme=Sch>` (localized change — `start_dedup_engine` is parameterized on
  `epoch`, the epocher, and the provider).

### REMAINING (edge + per-node binary)
1. **DONE — dedup integrated into the SINGLE `fp-grpc` `FingerprintService`.** Proto: `loader_context`
   on the batch request; `dedup_status` (FIRST/DUPLICATE/IDEMPOTENT/UNSPECIFIED) + `winning_context`
   per result; a `SealBatch` RPC. `FingerprintService<B, D>`: after computing the `F`s per epoch, if
   `loader_context` is set it claims them via a `DedupBackend` seam (`claim` = submit → await
   finalization → per-`F` outcome) and returns `F` + outcome; empty cursor = compute-only. The
   `DedupBackend` trait lives in `fp-grpc` (no `fp-consensus` dep — the binary adapts `DedupHandle`);
   `NoDedup` is the compute-only stub. 3 mock-backed tests cover FIRST/DUPLICATE/UNSPECIFIED.
   **Remaining here:** backpressure + a BDP-attestation seam on the claim path.
2. **DONE — `fp-server` runs the real deployment.** It boots N real authenticated-p2p nodes
   (loopback TCP), runs distributed DKG, and starts the **always-on dedup Simplex+marshal engine
   over the real network** (`start_dedup_engine` per node — the FIRST marshal deployment over
   `authenticated::lookup`, not simulation: the `lookup::Oracle` implements both `Provider` and
   `Blocker`, so it drives marshal unchanged). Node 0's `DedupHandle` is bridged to the gRPC
   `DedupBackend` via `dedup_adapter::DedupBackendAdapter` (delegates `claim`/`seal`) and passed to
   `FingerprintService::new(backend, adapter)`. Config `[dedup]` = enabled/genesis/interval/
   blocks-per-epoch. Channels 5-9 = dedup vote/cert/resolver/backfill/broadcast.
   - **Real-network end-to-end PROVEN** by the `tests/e2e.rs` `all_in_one_dedup_first_then_duplicate`
     debug trace: gRPC → OPRF → `claim submitted` → `propose height=H pending=1` → `apply cmds=1` →
     `reply waiters=1` → `FIRST`, then `DUPLICATE` — over real TCP consensus.
   - **⚠️ Dedup is OPT-IN in the all-in-one** (`[dedup] enabled`, default **off**). An always-on
     Simplex plane advances views as fast as consensus completes (~2.3 empty blocks/s); N such
     engines + N Evaluate planes in ONE tokio runtime over-subscribe it and **starve the OPRF**
     (its combine times out → the claim's compute-F step fails *before* the actor). Mitigations:
     `Application::propose` sleeps `IDLE_PROPOSE_THROTTLE` (700ms) on empty blocks (claim-carrying
     blocks propose immediately); `leader_timeout` (2s) `≤ certification_timeout` (2s) AND `> throttle`.
     But the contention is fundamental to the all-in-one, so dedup defaults off there (the OPRF-only
     demo stays reliable — `all_in_one_distributed_dkg_round_trip` passes); the dedup e2e enables it
     as a documented resource-bound stress test. **Dedup correctness is proven reliably by the
     deterministic `live_marshal_dedup_converges` + the `fp-grpc` service tests.** A real per-process
     node (one engine/process) runs the dedup path without contention — hence item 3.
3. **DONE — `crates/fp-validator` (NEW, 11th crate): one FS node per OS process, working end-to-end.**
   `run()` is fp-server's per-node slice for a single `index`: derive all identities from a shared seed
   (draws `0..n` = node keys, `n..2n` = co-located-gateway keys), bring up this node's p2p peer (DKG 0 /
   Evaluate 1 / dedup 5-9 — the mgmt ids 2-4/10 it also registered were deleted by the plane
   unification; today 2 is DIRECTORY and 10 is DKG_RESHARE) + its own gateway peer, mesh-warmup, mgmt engine,
   `dkg_run` (agreed via mgmt consensus, then stopped), Evaluate with this node's share, the **always-on
   dedup engine** (default on — one engine/process, no contention), a co-located gateway, and the single
   `FingerprintService`. Verified fact: a node's DKG **share index = the sorted position of its pubkey in
   the participant set**, so each process builds the gateway `members` + `sharing` from its OWN `dkg_run`
   output — zero cross-node exchange. `tests/multiprocess.rs` (`#[ignore]`, ~130s) spawns N real processes
   and **passes**: all N complete DKG, and **cross-process dedup** holds (claim on node 0's process →
   `DUPLICATE` detected on node 1's process).
   - **The mgmt-plane blocker is FIXED (real block-body relay).** The mgmt plane used to disseminate only
     consensus certificates (block bodies lived only in the proposer's in-process `Shared`), so per-process
     a node that didn't propose the DKG-agreement block never applied it → `dkg_run` hung (deterministically
     2/4; fp-server masked it via a shared `Shared` Arc). Fix (`fp-consensus`): (a) **content-address**
     `CmdBlock` over its commands (`batch:u64` → `commands_digest: D`; the digest binds the commands,
     killing the cross-process collision; store keyed by digest; `pub fn commands_digest`); (b) **real
     relay** — `FpApp<BS>::broadcast` sends the block+commands to `Recipients::All` over a new MGMT_BODY
     channel (fire-and-forget), and `start_mgmt_engine` spawns a receiver task (`Shared::ingest`: verify
     digest, insert block+cmds, drain `verify` waiters). Prereq: built `Command<S>`'s from-scratch codec
     (`fp-state-management`, incl. a manual length-prefixed `String` codec + hardcoded `Sharing` decode
     Cfg). Result: 4 processes → all 4 "DKG complete", **zero nullifications** (bodies propagate so `verify`
     never parks). This is the "inline-command blocks + real relay" upgrade the notes had flagged.
4. Marshal-recovery test (restart → replay from archives); backpressure/soak.
5. Per-epoch `Provider` for real validator rotation (see Epoch management above); production per-node
   key files + explicit peer address book (fp-validator currently derives identities from a shared seed).

# EPOCH ROLLOVER (2026-07) — multi-epoch keyring, automatic weekly rollover

Fixes the production defect where a committee served exactly ONE key epoch (every
Thursday-boundary consent and every amendment referencing a prior settlement week failed
`FAILED_PRECONDITION: no key for epoch N`). Core slices landed (see
`docs/unified-plane-architecture.md` §3.8 for the design):

1. **Epoch-axis gateway + verdict map + `key_round`** (`fp-p2p`, `fp-node`, `fp-types`):
   reader views are `epoch → generation → view`; `DirectGateway` lost its epoch/PK pin
   (`combine` returns the pinned view's `PK_e`); `NodeControl::ApplyStatuses` carries the
   WHOLE verdict map (missing entry ⇒ Pending, never Expired); `FpNode::apply_status`
   captures `(epoch, node_id)` BEFORE erasure. `fp_types::key_round(epoch, gen)` packs the
   DKG/agreement round namespace — **coordinated upgrade** (no wire change, but old/new
   nodes disagree on round numbers; the `GetEpoch` "F" frame also gained the generation).
2. **Multi-epoch lifecycle + S4 close** (`fp-state`, `fp-consensus`, `bin`):
   `EpochDirectory::statuses(day)` / `FsHandle::epoch_statuses` / `FsHandle::is_destroyed`;
   the node-full bridge sends whole-map verdicts, retires newly-Expired epochs from the
   gateway, and SUBMITS `FsCommand::DestructionAck` (existed on the wire, never submitted
   before) — quorum acks now flip `is_destroyed`.
3. **Keyring driver** (`fp-consensus/src/keyring.rs`, ex-`reshare.rs`): rollover (fresh-key
   DKG `rollover_lead_days` before each week opens; `0` = kill switch; serde default 2) +
   per-epoch origin-relative reshares, strictly serialized, all calendar triggers pure
   functions of the blocks' consensus timestamps (`docs/consensus-time.md`). D5 cold boot: one gen-0 DKG per in-window epoch (current week + ≤3 past),
   so 21-day-old settlements serve from first deployment. `node.epoch` is bootstrap-only.
4. **node-light directory sync** (`fp_bin::light_sync` + actor): probes held ∪ {max+1}
   per `committee.directory_refresh_secs`, installs reshares/rollovers, retires `e` once
   `e+4` appears (clock-free).
5. **Gates**: `fp-consensus/tests/rollover_live.rs` (deterministic, compressed 1 h/block
   anchor — the acceptance bar) and `multiprocess_epoch_rollover` (`#[ignore]`, real
   processes, compressed 18 min/block; ~90 s wall). The pre-rollover gates pin
   `rollover_lead_days = 0`: their genesis day 20354 is exactly `opens_day(2908) − 2`, so
   the default lead would roll mid-test.

**Re-applied onto PR #16** (`local.rs` + `node.rs` merged into `eval.rs` — one p2p identity
per host, one Evaluate actor answering `"Q"`, routing `"S"`, serving a remote `"C"`, and
gathering its own rounds). The separate "gateway" identity is gone: `LocalGateway` and
`GatewayInstaller` collapsed into `EvalMailbox` (keyring control: `apply_statuses`,
`install_generation`, `install_view`, `retire_epoch`) + `CombineHandle` (the front door's
gather seam), both handles off the ONE `eval_spawn` per host. `node-full`'s own lifecycle
bridge now calls `retire_epoch` too (this was the one behavior the hand re-application had
initially dropped — `light_sync`'s bridge already had it; the two are now symmetric).

## Gotchas discovered while landing this

- **Deals are one-shot.** `dkg_run` sends deals exactly once (phase 1) and lingers in a
  serve-grace before returning; back-to-back serialized rounds therefore race — a fast
  node's next-round deals can land in a straggler's PREVIOUS round inbox and die. Fix
  idiom (boot + `keyring::run_round`): take `channel.round()` (install the fresh inbox
  FIRST), then sleep one `phase_timeout` before `dkg_run`. Do not remove those settles.
- **Settled-but-failed rounds wedge.** If a round's `AgreeQualifiedLogs` lands but the DKG
  then fails locally on too many nodes, retries of the same `key_round(e, g)` can never
  finalize (the agreement is accept-first/conflict-rejecting and the agreed logs died with
  the failed attempt). The settle idiom makes this unlikely; a deterministic retry
  namespace is a hardening follow-up.
- **Restart gap.** ManagementState IS now durable across restart (PR #16's `f97948e`
  snapshots the mgmt half on change), but the DKG shares stay in-memory only (P2 sealed-
  share persistence not yet landed) — a whole-committee restart re-derives the boot set,
  sees each in-window epoch already finalized in the RECOVERED directory, and
  `partition_boot_epochs` correctly skips re-DKG-ing it (the directory's SplitBrain guard
  would reject the Finalize anyway — a fresh DKG draws a fresh `k_e`), logging a loud
  RESTART GAP error instead of silently coming up unable to serve. Covered by
  `partition_boot_epochs_never_redkgs_a_recovered_epoch`. Until sealed shares (P2) land,
  a restarted node relays/gathers those epochs (other members may still hold live shares)
  but cannot itself answer their `"Q"`; keep the weekly redeploy model until then.
- **Compressed-calendar tests**: `dedup.epoch_len_secs` compresses the CALENDAR (e.g. 84 →
  12-second days); block production is not load-bearing for it. Deterministic library tests
  drive the runtime clock instead. Real-process gates must set `genesis_secs` ≈ spawn time —
  consensus time is real time now. Budget a compressed gate so the whole BOOT fits inside
  the oldest epoch's remaining window.
