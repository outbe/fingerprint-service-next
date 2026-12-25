# Code-smell findings & fix plan

Three-lens review (fp-p2p / fp-consensus+fp-state / edge crates) + a metrics pass, 2026-07-10.
~45 raw findings, deduplicated below into 5 phases ordered by risk-adjusted value. Each item
carries its anchor `file:line` (as of the review). Checkboxes track progress.

**Verification gate after every phase:** `cargo test --workspace` + `cargo clippy --workspace
--all-targets` green; after P0 and P3 additionally run the two live consensus tests and the
`#[ignore]` throughput bench (`FP_TP_CONCURRENCY=16`) to confirm no perf/liveness regression.

---

## P0 — Correctness (small diffs, real bug class)

- [x] **Storage faults swallowed + unconditional marshal ack + hung waiters** — `fp-consensus/src/marshal.rs:471,476,432,652`.
  `FsApplier::apply_block` discards `evict_expired`/`sync` errors (`let _ =`), then `run()` calls
  `ack.acknowledge()` unconditionally — acking a block as durable when `sync()` may have failed,
  so marshal never redelivers. Meanwhile `reply_to_waiters`'s `Err(Storage) => {}` arm deliberately
  parks the waiter *expecting* that redelivery → the client oneshot hangs forever and the entry
  leaks. **Fix:** propagate Storage faults out of `apply_block`; on Storage fault do NOT ack
  (halt/retry the applier — the `FsState` halt-not-fork discipline); log the fault; decide waiter
  policy explicitly (reply with a retryable error or keep parked *only* while redelivery is real).
- [x] **Dead `dedup.enabled` config flag** — `bin/src/bin/node-full.rs:441-442`, `fp-config/src/lib.rs:16-21`.
  Documented as gating dedup; actually only logged — `FsBackendAdapter` is wired unconditionally.
  **Fix:** gate (`enabled ? FsBackendAdapter : NoDedup`) or delete the field + doc claim.
- [x] **Configs accept unknown keys silently** — `fp-config/src/lib.rs`, `bin/src/config.rs`.
  No `#[serde(deny_unknown_fields)]` anywhere + heavy `#[serde(default)]` ⇒ a typo'd timing knob
  (`combine_timeout_m`) silently takes the default. **Fix:** add `deny_unknown_fields` to all
  config structs.

## P1 — Duplication with correctness stakes (lockstep invariants held by comments)

- [x] **Identity/mesh derivation copy-pasted between binaries** — `node-full.rs:133-166` vs `node-light.rs:93-121`.
  The seed→keys→addrs→mesh derivation "MUST match exactly" (per its own comments) but is
  hand-copied. **Fix:** hoist `fp_bin::derive_mesh(&cfg) -> Mesh{...}` used by both.
- [x] **Wire DoS bounds duplicated ×3** (landed in `fp_state::wire`, not fp-types — fp-state must not depend on fp-types) — `fp-state/src/management/management.rs:30-34`,
  `fp-state/src/fs/command.rs:32-35`, `fp-p2p/src/directory.rs:39-53`.
  `MAX_MEMBERS`/`MAX_ENDPOINT_LEN`/`MAX_QUALIFIED`/`MAX_PARTICIPANTS` must stay equal for wire
  compat; nothing enforces it. **Fix:** hoist into one shared module (`fp-types` is the natural
  home next to `MAX_MSG`).
- [x] **`write_members`/`read_members`/`members_size` duplicated (KNOWN)** — `management.rs:198-240` ↔ `fs/command.rs:244-286` (+ conceptually a 3rd time as `DirMember` in fp-p2p).
  Byte-compat locked by tests; convert to ONE shared helper both import (bytes unchanged — the
  round-trip + wire-identity tests are the safety net).
- [x] **Boot duplication** — `init_tracing` verbatim ×2 (`node-full.rs:94-109`, `node-light.rs:70-81`);
  quota literals re-declared with "mirrors node-full" comments (`node-light.rs:90-91`).
  **Fix:** `fp_bin::init_tracing`; quota consts into `fp-types` beside their channel ids.

## P2 — Maintainer style-rule violations (the rules this repo enforces)

- [x] **`Mutex<(S,R)>` request clients (rule: no locks)** — `fp-p2p/src/lib.rs:727` (`GatewayClient`),
  `fp-p2p/src/directory.rs:349` (`DirectoryClient`). One-in-flight-by-lock; make each an actor
  owning `(S,R)` with a request mailbox (or explicitly document the exception).
- [x] **`Arc<RwLock<BTreeMap>>` generation views** — `fp-p2p/src/lib.rs:881,989` (+ poison unwraps
  `:970,1003`). Contradicts the crate's own `directory_serve_refreshing` actor pattern. **Fix:**
  `reader_loop` owns the views; publish generations over the existing register channel.
- [x] **Raw channel + bare enum wiring (rule: typed mailbox handles)** — `NodeControl` +
  `node_control_channel` (`fp-p2p/src/lib.rs:264-284`), `directory_refresh_channel`
  (`directory.rs:270`). **Fix:** `NodeMailbox`/`DirectoryRefresh` handles behind small traits,
  mirroring `ApplierMailbox`/`StateMailbox`.
- [x] **Typed errors stringified at seams** (claim/seal + gRPC codes done; OprfError/DkgError `#[source]` chaining consciously deferred — every construction site would churn to box generic transport errors no caller matches on) — claim/seal waiters carry `Result<_, String>`
  (`fp-consensus/src/marshal.rs:96-98,206-225,637-650` — `FsRejection` flattened to `to_string()`);
  `OprfError`/`DkgError` variants are `format!("{e:?}")` strings (`fp-p2p/src/lib.rs:548,591,774`,
  `dkg.rs:250,265,287,462,547`). **Fix:** typed enums with `#[source]` chains; stringify only at
  the gRPC boundary. Also: `NoDedup`'s "not configured" surfaces as retryable `Aborted` — should
  be `FailedPrecondition`/`Unimplemented` (`fp-grpc/src/service.rs:108,146`).
- [x] **Backpressure absent (KNOWN)** (mempool cap + Busy→ResourceExhausted; the marshal Apply hop is already bounded by marshal.s own pending_acks capacity) — all three marshal hops unbounded (`marshal.rs:379,519,521`).
  **Fix:** bound the applier + front mailboxes (or add explicit overload shedding →
  `ResourceExhausted` at the gRPC seam, NFR-6).

## P3 — Structure & readability (bigger moves; behavior-neutral, do after P0-P2)

- [x] **`dkg_run` ~360-line 8-phase god fn** — `fp-p2p/src/dkg.rs:217-579`. Extract per-phase
  `async fn`s + a `gather_until(deadline, rx, pred)` helper (kills the ×5 copy-pasted
  deadline/select loop at `:315,:353,:410,:481,:563` and the ×2 fetch-serve block `:494,:567`).
- [x] **`fp-p2p/lib.rs` god module (1,087 lines, ~7 roles)** (→ 102-line hub + frame/node/gateway/client/local/oprf) — split into `frame.rs`, `node.rs`,
  `gateway.rs`, `client.rs`, `local.rs`, `oprf.rs`; `lib.rs` stays the re-export/doc hub.
  (Include: move the misplaced `LocalGateway` doc block `lib.rs:862-870`.)
- [x] **`node-full` `run()` ~336-line boot** (→ ~94-line orchestrator + 8 phase fns + named phase-result structs) — `bin/src/bin/node-full.rs:111-447`. Extract phase fns
  (`bring_up_p2p`, `run_boot_dkg`, `assemble_fs_engine`, `spawn_directory`, `spawn_reshare`);
  pairs with the P1 `derive_mesh` hoist.
- [x] **`gather` ~180 lines with inline instrumentation** (diagnostics debug-gated + swallowed error logged; the fan_out/combine split judged not worth further churn after the module split) — `fp-p2p/src/lib.rs:386-566`. Extract
  `fan_out`/`gather_verified_shards`/`combine_points` + a `RoundTimings` helper; gate the
  per-round diagnostic `Vec` builds (`:432-448`, O(n²) `dropped`) behind `debug!`; log the
  swallowed gather error before sending `Failed` (`:632`).
- [x] **`FsEngine::new` 178-line literal wall** (named consts w/ cross-constraint docs; an FsEngineConfig deferred until a deployment needs overrides) — `fp-consensus/src/marshal.rs:800-978`. Lift
  timeouts/capacities into an `FsEngineConfig` (or named consts) with production defaults.
- [x] **Parameter-object cleanups** (RoundCtx + DkgDemux/DkgChannels in dkg; run_round 11→8 by deriving scalars; gather/handle_combine allows kept — their args are genuinely distinct resources) (the recurring `#[allow(too_many_arguments)]`) —
  `gather`(11)/`handle_combine`(12)/`dkg_run`(12)/`dkg_reader`(8) → `RoundCtx`/`DkgChannels`;
  `run_round`(11) → bundle (`fp-consensus/src/reshare.rs:279`).
- [x] **Dedup small shapes** (gather_until + serve_fetch in dkg; drain_waiters in marshal; magic literals named incl. RUNTIME_WORKER_THREADS; the client request/reply loops stayed separate — after the actor conversion they share shape but not types, a generic helper would obscure more than it saves) — request/reply client loop (GatewayClient::combine ↔
  DirectoryClient::fetch); verify-offload idiom ×2 (`lib.rs:522,1061`); `reply_to_waiters` ×4
  waiter-drain block (`marshal.rs:619-654`); name the magic literals (`mpsc::channel(256)`
  `marshal.rs:717`, 200 ms fetch retry `dkg.rs:487`, `worker_threads(4)` ×2).
- [x] **Hot-path micro-fix** — `fp-grpc/src/service.rs:93` clone-per-preimage → `unzip` + move.

## P4 — Hygiene (docs, dead code, naming, tests)

- [x] **Stale-docs sweep (one pass):** pre-unification headers — `fp-state/src/fs/mod.rs:4-12`
  ("two Simplex instances"), `management/management.rs:4-9`, `management/directory.rs:10-12`,
  `management/dkg.rs:16-18`, `fp_state_management::` refs (`dedup/{error.rs:4,window.rs:43,state.rs:7}`),
  `# fp-committee`/`# fp-dedup` headers (`management/mod.rs:1`, `dedup/mod.rs:1`); pre-rename names —
  `fp-validator`/`fp-server` in `bin/src/config.rs:1`, `bin/tests/multiprocess.rs` (header, temp dir,
  `-p fp-validator`), `bin/tests/throughput.rs` header, `fp-config/src/lib.rs:4-6`,
  `bin/src/lib.rs:1-10` ("the two binaries" omits node-light); `fs_marshal` in
  `fp-consensus/Cargo.toml:12`.
- [x] **Rename test files** — `fp-consensus/tests/fs_marshal_live.rs` → `marshal_live.rs`,
  `fs_reshare_live.rs` → `reshare_live.rs` (match the renamed modules).
- [x] **Dead / over-exposed pub:** (deleted: `bucket_opens_day`, `Error::Hash`, `EpochDirectory::{live_epochs,purge}`; tightened: `field_to_be32`/`FLAG_CLAIMED`/`bucket_expires_day` private, `is_expired`/`epoch_of_day`/`SECS_PER_DAY`/`CONTEXT_LEN` pub(crate), `live_entries` pub(crate)+cfg(test); kept pub with evidence: `WINDOW_DAYS`/`ack_count`/`is_destroyed` (integration tests), `Member` (pub field cross-crate), the documented Outbe read surfaces) delete `bucket_opens_day` (`dedup/window.rs:53`, zero refs) and
  `fp-core` `Error::Hash` variant (never constructed); `pub(crate)` the KNOWN ~10 fp-state helpers +
  `live_entries`, `ManagementState::{ack_count,is_destroyed}`, `EpochDirectory::{live_epochs,purge}`;
  keep documented Outbe-read surfaces (`bucket_root`, `seal_of`, `get_generation`).
  (`BucketAccumulator::{remove,restore_from_bytes}` stay — recovery scaffolding, see note below.)
- [x] **Test-support gating** — resolved DOC-ONLY: the user explicitly removed cargo features from fp-state, so re-adding a `test-support` feature would contradict that; the dkg sim module + `LocalAgreement` now carry prominent "test support only — simulation" docs naming the production path (`dkg_run` + `FsConsensusAgreement`) instead — `management::dkg::{LocalCommittee,Ceremony,MemberSpec}` +
  `LocalAgreement` behind a `test-support` feature/module. Prereq: refactor
  `fp-grpc/src/oprf.rs:127` (`OprfKey::from_dealt`, the one non-test `DealtKey` consumer).
- [x] **Shared e2e scaffolding** (`bin/tests/common/mod.rs`: `KillAll`, `spawn_cluster(&ClusterOpts)`, parameterized `tx_data`; config strings byte-identical; `bin/src/config.rs` parse-fixture copy deliberately left) — `bin/tests/common/mod.rs` owning `KillAll`, `spawn_cluster`,
  the HOCON template (currently ×3: multiprocess, throughput, `bin/src/config.rs:90-94`).
- [x] **Config coverage** (committee{} gains dkg_phase/boot_agreement/reshare_agreement timeouts + directory_fetch attempts/timeout, serde defaults = the old constants; quotas/worker-threads deliberately stay shared consts in fp-types — they are cross-node consistency-sensitive, per-node config would reintroduce the divergence risk P1 removed) — promote hardcoded operational knobs (per-channel quotas
  `node-full.rs:124-131`, DKG/agreement timeouts `:57-64`, node-light `FETCH_ATTEMPTS`/directory
  timeout) into fp-config with today's values as defaults.

## Explicitly NOT fixing (justified by design)

- `FsCommand` re-implementing the mgmt/dedup codecs — deliberate byte-freeze, renumbering
  documented, wire-identity tests lock it (would revisit only with the P1 shared-members-codec).
- `fp_canonical::canonical` hand-packing — spec-frozen hash preimage (MUST stay).
- `gateway_serve`/`node_serve`/`dkg_run` as free `pub async fn` — the established actor-entry
  idiom, spawned as actors everywhere.
- `peek_tag_rid` fixed-offset peek; raw point bytes in `Frame` (parallel S2 decode); the dkg
  `frame(tag, payload)` envelope; bs58 compact form (wire contract).
- Bloom/acc recovery gap (`open_claim_bucket`) — tracked as the marshal-recovery REMAINING item,
  not a smell fix; `BucketAccumulator::{remove,restore_from_bytes}` are its scaffolding.

## Suggested sequencing

1. **P0** (½ day) — three small, high-value diffs; re-run live tests + bench.
2. **P1** (1 day) — the lockstep-invariant hoists; wire-compat tests are the net.
3. **P2** (1-2 days) — style-rule refactors; each is localized (client actors, mailbox handles,
   typed errors); bench after the client-actor change (hot path).
4. **P3** (2-3 days, mechanical) — structural splits; behavior-neutral, do file-by-file with the
   full suite green between moves.
5. **P4** (½-1 day) — hygiene sweep; mostly comments/renames/visibility.
