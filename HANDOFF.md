# PSO Fingerprint Service (FS) v1 — Build Handoff

Implementation of the privacy-preserving threshold-OPRF fingerprint service
(spec-0004). This doc lets a fresh session resume cold.

> Also read the persistent memory: `~/.claude/projects/-Users-tony/memory/fingerprint-dedup-specs.md`
> Specs live in `~/.brain/fingerprint-dedup/` (spec-0001..0004). Edits there go
> through the `vault-operator` skill.

## Repo

`~/Documents/dev/psonet/pso-transaction-fingerprinting-research` — a Cargo
workspace, git-init'd, **not yet committed**. Rust 1.95, commonware `2026.5.0`
(crates.io, same pin as `pso-chain-research`), `pso-poseidon` via path
(`../pso-poseidon`).

```
cargo test --workspace        # 57 tests green (+1 #[ignore] real-network e2e)
cargo test -p fp-server -- --ignored     # spawns the real binary end-to-end
cargo clippy --workspace --all-targets   # clean
```

## Hard constraints (do not violate)

- **No author identity in Cargo manifests** (user removed it; keep it out of any
  commit too — use a neutral git author if/when committing).
- **No floating functions** for service logic. Mirror `pso-protocol`'s pattern:
  a `Suite` trait carrying formulas as default methods + associated primitive
  types; stateful roles are their own crates. Pure math helpers (e.g.
  `canonical_window`) as module fns are OK (like pso-protocol's `codec` helpers).
- **Stateless suite-generic primitive → `fp-core`; stateful role/actor → its own
  crate.** (This is why `fp-node`/`fp-gateway`/`fp-committee`/`fp-consensus` are
  separate.)
- commonware's `Variant` (MinSig) is the threshold-BLS swap point; its `G1`
  decoder already enforces all of S2 (canonical/on-curve/subgroup/non-inf).

## Crate map (9 crates)

| Crate | Role | Key items |
|---|---|---|
| `fp-core` | crypto library (pure, stateless) | `FpSuite` trait (h1/blind/node_eval/combine/verify_*/unblind/finalize as default methods) · `PsoFpV1` (MinSig/N3f1/BN254-Fr/Poseidon2/ed25519) · `primitive::hash` (FieldHasher+Poseidon2) · `epoch::EpochStatus` |
| `fp-canonical` | dedup preimage (spec-0001, crypto-free) | `canonical(tx)`/`canonical_with_policy` byte-exact to the (regenerated) spec-0002 vectors · **date = `settlement_date` u64 Unix seconds** (full precision, not day-truncated) · `epoch_of` = ⌊secs/604800⌋ (key selection, unlinked from the preimage) · **configurable accepted schemes** (`SchemePolicy`, default `dbc` + `aba` — `fingerprint.financial_institution_id_schemes`) · `normalize_bank_id` (16 schemes) · `Direction`. The `H1` input. |
| `fp-p2p` | distributed OPRF data plane (commonware-p2p) | **ONE p2p identity per host**: `eval_spawn` — the merged Evaluate actor on the host's single channel. It answers a peer's `"Q"` (its own share, offloaded to the blocking pool), demuxes inbound `"S"` → round inbox by `rid`, runs a peer's remote `"C"` as an independent task, and gathers this host's own rounds — **contributing its own shard IN-PROCESS**, since a self-addressed p2p send is silently discarded. Aggregation stays untrusted: **authenticate sender + per-shard verify vs `Y_i`**, deadline-bounded, σ re-checked vs `PK_e` by the caller. Handles: `EvalMailbox` (keyring status verdicts / reshared-share installs / generation rolls) and `CombineHandle` (the front door's gather seam) · `DirectGateway` (in-process `OprfBackend` over `CombineHandle`) · `GatewayClient` (remote `OprfBackend`: blind→`"C"`→**verify σ vs `PK_e`**→unblind→finalize) · `directory_serve`/`DirectoryClient` (**`GetEpoch`** over p2p: serves the canonical `EpochInfo`) · **`dkg_run`** (**real distributed DKG + resharing**, spec-0004 §4: each node is both Dealer + Player of commonware Feldman–Desmedt over p2p, finalizing **only its own share** — `k_e` never assembled; returns `DkgShare {sharing, share, output}`, so `output`+`share` feed a **reshare** that carries the same `k_e` to a new committee with `PK_e` unchanged; tested: convergence, absent-node tolerance, **reshare preserves the key**. Reviewed: fixed the Phase-4 `recorded` bug; **agreement** holds on the happy path and a fork is *detected* by the caller, but Byzantine-equivocation/timing-robust agreement needs the mgmt consensus — documented). Hardened per adversarial review: Byzantine-drop + liveness-timeout + identity-auth + concurrent-isolation (all tested), plus a **lock-free** round table (the reader owns `rid → inbox` alone — no `Mutex`; a finished/aborted round drops its receiver and the reader reaps it via the channel's disconnect, so cleanup can't be skipped on any exit incl. abort) + **`checked_mul` length decode** (no 32-bit overflow from malicious frames) + endpoint-length clamp. |
| `fp-grpc` | SRA-facing transport (volo gRPC) | mirrors `pso-transaction-fingerprinting`'s **volo + pilota + buf** approach (no `protoc`); wire-compatible `FingerprintService<B: OprfBackend>` (generic over backend) · `ComputeBatchFingerprint` **unary** (one round/batch) · proto fields `bank_identifier`(accepted-scheme set, default `dbc` + `aba`)/`settlement_date`(u64 secs)/`direction`. Both `oprf::InProcessOprf` (in-process `Gateway`) and `fp_p2p::GatewayClient` implement `OprfBackend`; `p2p_wiring` test runs the gRPC service **over the full distributed topology** (front door → gateway → nodes) in one process and matches a direct reference. **`serve`/`serve_mtls`** (volo `Server`; `tls` feature) bind the public edge — a TCP round-trip smoke test confirms the wire path. |
| `fp-server` | **all-in-one binary** (one process, one TOML) | Boots on `commonware_runtime::tokio` (one runtime): **N committee nodes as real `authenticated::lookup` p2p peers** on loopback ports → **births `k_e` via the distributed DKG** (`dkg_run` over p2p channel 0; no dealer) → each node installs its own share and serves **Evaluate** (channel 1) → a **gateway** reaches them over p2p → the **volo gRPC front door** calls the gateway by a **direct in-process call** (topology `gRPC →direct→ gateway →p2p→ nodes`). `config.example.toml` drives committee size/epoch/p2p-seed/ports/listen/warmup. Validated by `tests/e2e.rs` (`#[ignore]`): spawns the real binary, drives it with the generated volo client, asserts deterministic + distinct `F` (no precomputed reference — `k_e` is random). The volo server runs on the commonware tokio runtime (the bridge works). |
| `fp-node` | `Evaluate` data-plane role | `FpNode<S>` keyring (install/set_status/forget/`apply_status` S4-erase) · `evaluate_wire` (decodes=validates S2) |
| `fp-gateway` | untrusted `Combine` aggregator | `Gateway<S,B>` · `NodeBackend` trait (`BackendError`=boxed) · fan-out→t→Lagrange→`CombineResponse{combined,shards}`; correctness rides BDP's PK_e pairing, NOT the gateway |
| `fp-committee` | mgmt/committee tier | `dkg` (`LocalCommittee::generate`+`reshare(MemberSpec)`, `Ceremony::run_local`, `DealtKey`) · `EpochDirectory` (`finalize_epoch` S6 split-brain reject, day-derived status) · `ManagementState`+`Command` (replicated state machine) |
| `fp-consensus` | Simplex mgmt-plane engine | `CmdBlock` (impls commonware `Block`/`CertifiableBlock`) · `CommandStore` · `Finalizer` (ordered-apply→ManagementState, `applied_height`). **Reusable engine** (`mgmt` module): `Shared` (block/command availability), `FpApp` (Automaton/Relay), `FpReporter` (Reporter→Finalizer, subscribe/inspect), and **`start_mgmt_engine`** — the per-validator Simplex `Engine` bootstrap, **generic over the runtime context + p2p blocker + channels**, so the same wiring runs on the deterministic test *and* tokio (`fp-server`). `tests/engine.rs` drives N=4 validators through it; all replicas converge (S6) + a conflicting `PK_e` is rejected identically (split-brain). |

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

**As-built design (diverged from the actor sketch below — simpler and the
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

### Original architecture sketch (superseded by the as-built design above)

The application is an **ACTOR**: a struct with a mailbox + `run()` loop;
`Automaton`/`Relay` are implemented on a `Mailbox` that message-passes to it.
Full block bytes are disseminated via a **relay actor** (`verify` receives
`contents: Bytes`). Mirror `simplex/mocks/application.rs` (~482 lines) and
`simplex/mocks/reporter.rs`.

What to build in `fp-consensus`:
1. **App actor** (`Automaton` + `Relay`): `propose(context)` builds a `CmdBlock`
   from a mempool of pending commands (insert the batch into `CommandStore`,
   height = parent height + 1 via `context.parent.1` lookup), returns its digest;
   `verify` decodes/accepts the relayed block; `certify` = Always; `broadcast`
   relays full block bytes. Context = `simplex::types::Context{round,leader,parent:(View,D)}`.
2. **Reporter**: `report(Activity::Finalization(f))` → `f.proposal.payload` is the
   finalized block digest → look up the `CmdBlock` (store the proposed/verified
   blocks by digest) → `Finalizer::apply_finalized`. Ignore other `Activity` variants.
3. **Harness** (deterministic test):
   - `let fixture = commonware_consensus::simplex::mocks::scheme::fixture(&mut rng, namespace, n);`
     → `{participants, private_keys, schemes, verifier}` (ed25519, needs feat `mocks`, already on).
   - deterministic runtime: `commonware_runtime::deterministic::Runner::timed(Duration::from_secs(300))`,
     `executor.start(|ctx| async move {...})`.
   - simulated p2p: `commonware_p2p::simulated::Network::new_with_peers(...)` →
     `Oracle`; per validator `oracle.control(v).register(channel, quota)` for
     channels 0/1/2 (vote/certificate/resolver); `link_validators` (latency link,
     success_rate 1.0). Copy the `register_validators`/`start_test_network_with_peers`/
     `link_validators` helpers from `simplex/mod.rs` (~561–733).
   - per validator: build `simplex::config::Config{ scheme, elector, blocker:
     oracle.control(v), automaton: app, relay: app, reporter, strategy: Sequential,
     partition, mailbox_size, epoch, floor: Floor::Genesis(<our genesis digest>),
     leader_timeout, certification_timeout, timeout_retry, fetch_timeout,
     activity_timeout, skip_timeout, fetch_concurrent, replay_buffer, write_buffer,
     page_cache: CacheRef::from_pooler(&ctx,…), forwarding: Disabled }`. Copy the
     exact field values from `all_online` in `simplex/mod.rs` (~735–860).
   - `Engine::new(ctx, cfg).start(pending, recovered, resolver)` per validator.
   - feed the leader's mempool with the command batches; await finalization via
     `reporter.subscribe()` until height N; assert every validator's
     `Finalizer.state()` directory agrees (PK_e/destroyed) and matches direct apply.

### Reference source (commonware 2026.5.0, in cargo registry src)

`…/commonware-consensus-2026.5.0/src/`:
- `lib.rs` — `Automaton`/`CertifiableAutomaton`/`Relay`/`Reporter`/`Block`/`CertifiableBlock` traits.
- `simplex/mod.rs` — the `all_online` test harness (~735) is the template; helpers ~561–733; module doc example ~195–300.
- `simplex/config.rs` — `Config` (8 generics, ~25 fields) + `Floor`.
- `simplex/engine.rs` — `Engine::new`/`start` (3 networks: vote/cert/resolver).
- `simplex/types.rs` — `Context`(~20), `Proposal`(~730), `Activity`/`Finalization`(~1441, `.proposal` field, `.round()`).
- `simplex/mocks/{application,reporter,relay,scheme}.rs` — copy/adapt these.
- `marshal/mocks/block.rs` — the `Block` impl template `CmdBlock` is based on.

Pitfalls: the app is an actor (don't impl the traits synchronously); `verify`
gets relayed `contents: Bytes` to decode; height isn't in `Context` (derive from
parent); `CacheRef`/page-cache + storage params are required; the scheme is a
certificate-mock (ed25519) via the macro-generated `fixture`. Avoid `marshal`
entirely — the shared `CommandStore` models perfect dissemination for an
all-connected committee.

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
- **p2p readiness probe** — a global ready-signal barrier to replace `mesh_warmup_secs` (a per-node
  `send`-based probe doesn't guarantee every *peer* is ready when a node deals; the fixed warmup is
  the reliable interim).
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
   Evaluate 1 / mgmt 2-4 / mgmt-body 10 / dedup 5-9) + its own gateway peer, mesh-warmup, mgmt engine,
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

## DONE + tested (earlier increments; see the refactor note above for current state)

**`crates/fp-dedup` (NEW, 10th crate) — the dedup state machine + scalable store:**
- `context.rs` `LoaderContext([u8;32])` opaque discriminator (codec/Ord).
- `command.rs` `DedupCommand` = `ClaimBatch{fs_epoch, claims:Vec<ClaimEntry>}` /
  `Seal{ctx,cfold,total_c,count}` / `Evict{fs_epoch}`, deterministic BE codec,
  bounded `Vec` decode. **Not** suite-generic (payloads are plain bytes).
- `accumulator.rs` `SumAccumulator` — commutative field-sum of `Poseidon2(DOMAIN_LEAF,
  f_hi,f_lo,ctx_hi,ctx_lo)` leaves; order-independent (`FR-15`), O(1), set-recomputable
  (`FR-13`). `committed_root` = Poseidon2 fold over fs-epoch-sorted bucket roots
  (`FR-12`/`NFR-4`). Swappable `BucketAccumulator` trait.
- `value.rs` `DedupValue{ctx,submit_height,flags}` (41B) / `SealRecord` — no `C`/`ρ`
  (`SEC-2`/`T-9`, structurally enforced).
- `window.rs` `TimeAnchor` (height→day, genesis-anchored, no wall-clock) +
  `bucket_expires_day = 7e+27` / `is_expired` (`ST-6`/`NFR-5`); matches
  `fp_committee::canonical_window`.
- `store.rs` `DedupBackingStore` trait (`impl Future + Send` methods) + `MemStore`.
- `state.rs` `DedupState<S,B>` — deterministic async `apply(cmd,height)` (dedup rule
  = accept-first/idempotent/duplicate-outcome; seal idempotent+conflict; evict), the
  `ManagementState` discipline (all `BTreeMap`/`BTreeSet`). `ApplyError` splits
  **deterministic `Rejected`** from **local `Storage`** faults (do not fork on I/O).
  `evict_expired(height)` = height-driven auto-eviction. `committed_root`/`is_claimed`/
  `seal_of` reads (`FR-16`).
- `freezer_store.rs` `FreezerStore<E>` — **production store on commonware `freezer`**
  (disk-resident, bounded RAM), ONE freezer per fs-epoch claim bucket + per seal-epoch
  bucket; write-once claims; `Freezer::destroy()` eviction; recovery via
  `Freezer::init` (scans). `StoreContext` = the runtime bundle (no `Clone` needed;
  buckets open on `child` contexts).
- Tests (`fp-dedup`, 27): dedup rule T-1/T-2, determinism/convergence T-4/T-5,
  height-eviction T-8, seal idempotent/conflict, claim-into-expired reject; freezer
  integration: dedup over real freezer, **durable recovery across reopen (T-6)**,
  storage-privacy (T-9).

**`crates/fp-consensus::dedup` (NEW module) — consensus application layer:**
- `DedupBlock<D,C>` — commands **inline** (real dissemination; vs mgmt's shared-memory
  `CmdBlock`), impls `Block`/`CertifiableBlock`/codec.
- `DedupWal<E>` — authoritative op-log on `journal::segmented::variable` (section =
  height); `append_height`+fsync (`WAL-1`/`WAL-3`), `replay_from`, `prune` (`WAL-5`).
- `DedupApplier<S,B,E>` — strict height-ordered apply; per height **WAL-append+fsync →
  apply → auto-evict → store-sync** (crash-consistent `WAL-2`); buffers out-of-order /
  skips at-least-once redelivery; `recover(from_height)` rebuilds state from the WAL
  (`WAL-4`).
- Tests (`fp-consensus`, 2): independent appliers over the same log **converge to a
  byte-identical committed root** with out-of-order+at-least-once delivery (T-4),
  a divergent log mismatches (T-5), and **restart recovers state from the WAL** (T-6).

**`crates/fp-consensus::dedup_engine` (NEW module) — LIVE Simplex engine + real relay:**
- `DedupDissemination` — **per-node** digest→block map (not shared); `build` (leader),
  `receive` (relay), `verify` (park-on-miss, never `false`).
- `DedupApp<LS>` — `Automaton` (propose/verify) + `Relay`: `broadcast` **sends
  `DedupBlock` bytes to all peers** over a dedicated relay channel (`Sender::send` is
  sync, so no background sender task). `CertifiableAutomaton`.
- `DedupReporter` — `Reporter`: on `Activity::Finalization`, forwards the block's commands
  to an **async applier task** (shared height-buffer + wake signal), exposing
  `applied_height`/`committed_root`/`subscribe`.
- `start_dedup_engine` — mirrors `start_mgmt_engine` (same `simplex::Config` tuning) but
  spawns the Engine + a **relay-receiver task** (decode incoming block bytes → `receive`)
  + the **async applier task**; distinct dedup genesis; **never abort**. Channels:
  vote/certificate/resolver (Simplex) + **relay** (block bytes).
- Test (`fp-consensus/tests/dedup_live.rs`, 1): **N=4 validators, real over-the-wire
  dissemination** (inline commands, relay channel, park-on-miss verify), each driving its
  own async applier over its own store + WAL, all converge to a **byte-identical committed
  root (T-4)** — the pre-production multi-node proof. Mirrors `engine.rs` (deterministic
  runtime + `commonware_p2p::simulated`) with a 4th relay channel.
- **KEY FACT** (verified in code): Simplex moves only digests/certs — block-byte
  dissemination is 100% the app's job on its own channel.

## REMAINING (edge + per-node binary — not yet built)

The dedup **application + storage + live multi-node consensus** above is complete and
convergent; what's left is the gRPC edge, per-node binary, and a couple of enhancements:

1. **Block backfill + snap-sync (T-7)**: request/response over a dedicated channel
   (mirror `fp-p2p` `directory_serve`), serve blocks by height from the WAL; a joining
   node backfills+replays then verifies vs the committed root.
2. **Checkpoint fast-recovery (scale)**: persist per-bucket acc scalars + `applied_height`
   + committed_root in `metadata::Metadata`; recover without full WAL replay (current
   `recover` replays the whole retained log — correct but O(window)). Owns the
   two-durable-store atomicity edge (freezer-ahead reconciliation).
3. **`fp-grpc` DedupService**: `dedup_service.proto` (page-batched `Claim`, `Seal`) +
   `DedupService<D>` + `trait DedupBackend` (submit op → await finalized outcome) +
   backpressure (`Code::ResourceExhausted`, `NFR-6`) + an `AttestationVerifier` seam for
   BDP page-attestation of `F` (`FR-2`) + `serve_all` (both services one port). The
   backend submits to `DedupDissemination::submit` and awaits via `DedupReporter::subscribe`.
4. **`fp-node` (NEW) per-node binary** + refactor `fp-server` wiring: one FS validator
   per process (own identity/storage/addr, config-driven validator set + genesis params),
   always-on `start_dedup_engine` + `FreezerStore` + `serve_all`. `fp-server` stays dev/CI.
5. **Multi-node e2e** (`fp-node/tests`, `#[ignore]`): N real processes, cross-node
   Claim/Seal, first-vs-dup/idempotent/seal-replay, restart recovery, fresh-node
   catch-up, backpressure.

**Scale follow-ups (documented in the plan):** large-block dissemination
chunking/`MAX_MSG` tuning (or adopt commonware `marshal`); enabling attestation;
gateway/front-door HA; the idle-engine-vs-Eval starvation (HANDOFF caveat i) now the FS
engine is always-on; consensus sharding only if replication proves insufficient.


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
   per-epoch origin-relative reshares, strictly serialized, all triggers height-pure via
   `TimeAnchor`. D5 cold boot: one gen-0 DKG per in-window epoch (current week + ≤3 past),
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
- **Compressed-time tests**: `dedup.block_interval_secs` only compresses the height→day
  mapping (block PRODUCTION stays ~1 s), and the crossover grace in node-full is clamped
  to ≤ 10 s so a compressed anchor can't turn it into an hours-long wall sleep. Budget a
  compressed gate so the whole BOOT fits inside the oldest epoch's remaining window.
