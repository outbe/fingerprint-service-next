# Refactoring plan: actor convention, channel registry, and a wired engine

Status: PROPOSAL (2026-08-03). No code changes yet.

References: the sibling plan
[pso-chain-next/docs/refactoring-plan.md](https://github.com/psonet/pso-chain-next/blob/main/docs/refactoring-plan.md)
(whose goals this plan reuses: actor pattern on the hot path, less custom
wiring in favor of commonware-codec, common naming for actors and ingress,
clean state extraction, fewer channels, and every channel documented with its
messages), [alto](https://github.com/commonwarexyz/alto) (assembly ordering,
types-crate convention this repo already follows).

Deployment status (2026-08-03): **no fleet is deployed** — every node
redeploys from a fresh genesis, so wire-visible breaking changes are free
until first deployment and this plan takes them where they simplify
(namespace rename, channel renumbering, command-codec cleanup — each marked
"fresh-genesis dividend" below). Two compat surfaces are NOT fleet-scoped and
stay frozen regardless: the entire gRPC API — v1 AND v2 protos (v1 is the
external TP drop-in contract; CI
enforces it) and `fp_canonical`'s spec-0001 encoding (cross-repo crypto
vectors).

Binding prior decisions this plan must respect (do not re-litigate):

- `docs/unified-plane-architecture.md` — one always-on FS Simplex log;
  halt-never-fork two-tier ApplyError. (Its "FsCommand tags byte-frozen"
  clause was a wire-compat measure — relaxed by the fresh-genesis status; the
  determinism/vector tests stay, re-pinned to the final layout.)
- `docs/sealing-implementation-plan.md` — phase 1 (PL-255/260/265) semantics are
  landed and load-bearing; phases 2–3 will add commands/state the new layout
  must leave room for.
- `docs/code-smell-fix-plan.md` "Explicitly NOT fixing" (lines 122–132) —
  `fp_canonical` hand-packing is spec-frozen; `peek_tag_rid`, raw point bytes,
  and the DKG frame envelope are wire contracts; channel ids/quotas stay
  `fp-types` consts; `BucketAccumulator::{remove, restore_from_bytes}` are
  recovery scaffolding for the tracked bloom/acc-recovery gap and stay
  untouched. **One item of that list is superseded** by decision of
  2026-08-03: "free `pub async fn` actor entries are the established idiom"
  no longer holds — free-floating functions are now packed into traits,
  composition types, or actors (§3.4). The code-smell ledger gets the
  supersession note in the same commit that starts Phase 2 (rule 9).

## 0. Baseline (recorded 2026-08-03, before any refactoring)

Tree: commit `1a59d16` (v0.4.1) **plus** four untracked working-tree files that
are part of the in-flight share-durability work (`bin/src/boot.rs`,
`bin/src/sharefile.rs`, `bin/tests/restart.rs`,
`bin/tests/rejoin_after_reshare.rs`). Toolchain: rustc 1.95.0, cargo 1.95.0,
macOS (darwin 25.5.0, dev box). Re-measure every number below after each phase
with the same commands; the table is the before/after contract.

### 0.1 Size and shape

| metric | baseline | command |
|---|---|---|
| Rust code lines (code only) | 19,089 (28,342 raw incl. comments/blanks) | `cloc crates bin` |
| Rust files | 89 | `cloc crates bin` |
| crates | 10 + `bin` (fp-bin) | `Cargo.toml` members |
| binaries | 3 (node-full, node-light, cli) | `bin/Cargo.toml` |
| doc-comment lines | 7,093 | `cloc crates bin` (comment) |

Per-crate code lines: fp-state 4,444 · fp-p2p 3,409 · fp-consensus 2,491 ·
fp-grpc 1,237 · fp-canonical 356 · fp-node 369 · fp-core 329 · fp-config 175 ·
fp-types 46 · fp-client 12 · bin 6,221.

Files over 600 lines (the split targets): `crates/fp-p2p/src/tests.rs` 2,166 ·
`crates/fp-state/src/dedup/state.rs` 2,063 · `bin/src/mesh.rs` 1,494 (≈half
tests) · `crates/fp-consensus/src/marshal.rs` 1,440 · `bin/src/bin/node-full.rs`
858 · `crates/fp-state/src/fs/state.rs` 858 · `crates/fp-p2p/src/dkg.rs` 806 ·
`bin/src/boot.rs` 751 (unwired) · `bin/src/sharefile.rs` 675 (unwired) ·
`crates/fp-p2p/src/eval.rs` 669 · `bin/src/config.rs` 604.

### 0.2 Concurrency structure

| metric | baseline | how counted |
|---|---|---|
| p2p channels registered | **9** (ids 0, 1, 2, 5–9, 10) | `fp-types/src/lib.rs:24-44` |
| internal channel construction sites (production) | 35 = 20 mpsc + 15 oneshot | `grep -rEn 'mpsc::(channel\|unbounded\|unbounded_channel)\|oneshot::channel' crates/*/src bin/src --include='*.rs'` minus `tests.rs`/`p2p_wiring.rs`/`oprf.rs` hits |
| of the 20 mpsc: bounded | 2 (directory refresh 4, height subscriptions 256) | inventory §5.2 |
| named `*Mailbox` types | 2 (`EvalMailbox`, `ApplierMailbox`) — the other 5 typed senders are `FsHandle`, `CombineHandle`, `GatewayClient`, `DirectoryClient`, `DirectoryRefresher` | `grep -rn 'struct .*Mailbox' crates bin` |
| ingress message enums | 2 (`EvalControl`, `StoreMessage`/`ApplierMsg` counting the marshal pair as one subsystem) vs 4 tuple/raw-payload mailboxes | inventory |
| `<name>/{actor.rs, ingress.rs}` modules | 0 | `find crates bin -path '*/ingress.rs'` |
| unbounded mailboxes with no bound/overflow rustdoc at the construction site | 8 | audit: mpsc ctor sites lacking a bound/overflow rustdoc section (§5.2 table is the 2026-08-03 snapshot) |
| anonymous spawned-closure actors in binaries | 4 in node-full + 5 drain sinks + 1 in node-light | §6 |
| `Arc<Mutex>` in production code | **0** (7 grep matches: 3 code occurrences, all test-only; 4 rustdoc/comment mentions in production files) | `grep -rn 'Arc<Mutex' crates bin` |
| `Arc<dyn Fn>`/`Box<dyn Fn>` in production code | **0** (1, test-only) | grep |
| `#[allow(clippy::too_many_arguments)]` sites | 12 workspace-wide (6 in eval/gather/keyring: `eval.rs:184,363,429`, `gateway.rs:61`, `keyring.rs:258,374`) | `grep -rn 'too_many_arguments' crates bin` |
| normal-dep cone (unique crates, incl. transitive) | fp-grpc 468 · fp-consensus 400 · fp-p2p 384 | `cargo tree -e normal -p <crate> --prefix none \| sort -u \| wc -l` |
| free module-level `pub fn`s (production) | 66 (9 async); heaviest: fp-config 10, sharefile 8, mesh/canonical 5 each | `grep -rEn '^pub (async )?fn ' crates/*/src bin/src` minus test-only files |
| module-level `fn`s in the wiring/actor hot files | node-full 10 · cli 8 · node-light 2 · `dkg.rs` 15 · `eval.rs` 5 · `keyring.rs` 4 · `gateway.rs` 1 | `grep -cE '^(pub )?(async )?fn ' <file>` |

### 0.3 Build, lint, tests

| metric | baseline | command |
|---|---|---|
| `cargo check --workspace` (libs+bins, workspace crates cold, deps cached) | ~2.1–3.3 s | `cargo clean -p <each member>` then timed check |
| `cargo check --workspace --all-targets` (all test binaries, workspace cold) | ~37 s | same, `--all-targets` |
| clippy warnings (libs+bins) | 1, plus the `nom v4.2.3` future-incompat report dragged in by the `hocon` dependency | `cargo clippy --workspace` |
| `#[test]`/`#[tokio::test]` functions (static) | 253 | grep |
| test run: workspace minus fp-bin (all targets) | 174 passed, 3 ignored, 24.6 s wall | `cargo test --workspace --exclude fp-bin` |
| test run: fp-bin (lib+bins+7 compiling integration targets) | 43 passed, 9 ignored (heavy e2e are `#[ignore]`), 30.5 s wall | `cargo test -p fp-bin --lib --bins --test <each>` |
| integration test files that do **not compile** | 2 — WIP: `rejoin_after_reshare.rs` imports undeclared `fp_bin::boot`/`sharefile`, a not-yet-existing `fp_p2p::ShareStore`, plus two API mismatches; `restart.rs` calls not-yet-existing `common::spawn_cluster_in`/`respawn_full_node` helpers and omits two new `ClusterOpts` fields | `cargo check -p fp-bin --all-targets` |

### 0.4 Performance reference

Last recorded hot-path numbers (not re-measured here; the dev box thermally
throttles, so re-runs belong on the cool co-located host):

- End-to-end throughput bench (`bin/tests/throughput.rs`, release, co-located,
  concurrency ≤ 16): ~1.3k tx/s before the freezer page-cache tune; **~5–6k
  tx/s** after (freezer cache 64 → 4096 pages; claim-apply and OPRF now
  balanced).
- OPRF compute: batched verify amortization ≈ 48× on the verify stage;
  parallel eval + fused parallel decode + `.shared(true)` offload landed.

**Contract figure (recorded 2026-08-03, Phase 1 branch @ v0.4.2 base,
dev box):**

```
FP_TP_CONCURRENCY=16 cargo test --profile ci -p fp-bin --test throughput -- --ignored --nocapture
phase1 (5/5 live): 106,000 tx in 16.8 s → 6,325 tx/s (6 batches/s of 1000), 0 failed batches
fault:            kill node 4 → 4 live (the f=1 limit)
phase2 (4/5 live): 107,000 tx in 16.0 s → 6,679 tx/s (7 batches/s of 1000), 0 failed batches
boot (cold 5-node DKG on loopback): 66 s to first served F
```

Conditions: 5 co-located `node-full` processes, `ci` profile (release,
no LTO), 16 workers, 15 s phases, macOS dev box — thermal state unknown, so
treat ±10% as noise. Rule for the refactor: any phase touching
`eval`/`gather`/apply re-runs this exact command and records its number in
the PR; a regression beyond noise is fixed in that phase, not deferred.

## 1. Where we are

The prior code-smell effort (26/26 complete) and the unified-plane migration
did a lot of what pso-chain-next's plan had to fight for. What is already good
— keep, don't churn:

- **Zero shared-mutable-state violations.** No production `Arc<Mutex>`, no
  `Arc<dyn Fn>` seams. All mutable state is actor-owned (`eval_serve`'s share
  ring/views/rid table, `FsApplier`'s `FsState`, `FsStore`'s mempool/waiters)
  or immutable snapshots (`GenView` Arcs, `Resolved` config).
- **fp-state is deliberately channel-free and actor-free** — a pure
  state-machine + store layer driven synchronously by its owning actor, with
  commonware-codec everywhere, `wire.rs` as the single bounds source, typestate
  recovery, and the halt-never-fork two-tier error discipline.
- **The Evaluate actor is the house exemplar**: single owner, `select_biased!`
  with written starvation analyses, CPU offloaded off the loop, drop-based
  round cleanup, rid-allocated-inside-the-actor making registered-before-fan-out
  structural (`eval.rs:75-84`).
- **The bounded, documented `DirectoryRefresher` mailbox**
  (`directory.rs:267-294`: capacity 4, `try_send`, re-offer-on-next-poll) — the
  template every other mailbox should be brought up to.
- **`fp-types` is the p2p channel registry** — every id, quota, `MAX_MSG`,
  `BACKLOG` rustdoc'd in one place (`fp-types/src/lib.rs:22-74`).
- The two-actor `FsStore`/`FsApplier` split (measured 6× win), the block-size
  cap with its regression test, the durability-ordering contract, the
  `key_round` namespace, mesh.rs's exhaustively tested identity resolver, the
  BDP-style gRPC error module, the trait seams (`OprfBackend`, `DedupBackend`,
  `DkgAgreement`, `BucketAccumulator`, `NegativeCache`).

What is broken, in the order of the goals:

1. **No common actor/ingress shape.** Zero `<name>/{actor.rs, ingress.rs}`
   modules. Three mailbox-protocol shapes coexist (enum `EvalControl` vs tuple
   aliases `CombineRequest`/`FetchRequest` vs the six-sender `DkgDemux`), four
   spawn conventions in fp-p2p alone (free fn returning handles, `::start`,
   caller-spawned free async fn, procedure-spawns-its-own-reader), and handle
   naming is five-way inconsistent (`EvalMailbox` / `CombineHandle` /
   `GatewayClient` / `DirectoryClient` / `DirectoryRefresher`).
2. **Two god-modules.** `marshal.rs` (1,440 lines): two actors, two message
   enums, the triple-role `FsHandle` (Application + Reporter + query surface),
   block-budget policy, idle pacing, genesis, and a ~200-line `FsEngine`
   composition root with duplicated archive configs — plus `FsApplier`
   constructed inside `FsStore::new` and spawned invisibly on the first line of
   the front actor's run loop (`marshal.rs:726,750-755,869`). `eval.rs` (669
   lines): actor + protocol + two handles + a front-door backend
   (`DirectGateway`) while its remote twin lives in `client.rs` and their
   shared gather logic in `gateway.rs` — a file named for a tier its own
   header says no longer exists (`gateway.rs:4`).
3. **The composition root is a binary.** `node-full.rs` (858 lines) holds
   channel registration, quota policy, engine assembly, boot-DKG sequencing,
   and three anonymous closure actors carrying real business logic (the
   lifecycle bridge at `node-full.rs:768-801` carries S4 expiry policy inline).
   node-light re-lists quotas and channel ids by hand. Because the wiring is
   binary-private, e2e tests must spawn compiled binaries instead of
   assembling nodes in-process.
4. **Channel documentation is half-done.** The 9 p2p ids are documented, but
   the ~20 internal mpsc mailboxes have no single registry; 8 unbounded
   channels state no bound/overflow policy at the construction site; the
   channel-map comments in node-full (`:138`, `:315-316`) still describe the
   pre-unification layout ("management 2-4" — ids 3–4 don't exist; channel 10
   is missing); what commonware does when `BACKLOG=256` fills is written
   nowhere; and the finalized-fan-out chain (Simplex → marshal → `FsHandle` →
   `FsStore` → `FsApplier` → subscribers) is reconstructible only from five
   code sites.
5. **The last hand-rolled framing.** `dkg.rs` still frames by 1-byte tags with
   manual `frame()`/`digest32` helpers and demuxes into six raw channels;
   `frame.rs` and `directory.rs` already converted to commonware-codec enums.
6. **Cross-subsystem coupling outside assembly.** fp-consensus's keyring driver
   imports and drives fp-p2p (`EvalMailbox::install_generation`/`install_view`
   — `keyring.rs:458,470`; spawns `dkg_run` — `keyring.rs:422`); fp-p2p
   re-exports `fp_state::management` types at its root (`lib.rs:57-59`);
   fp-grpc depends on storage-heavy fp-state for six plain outcome types and
   lists test-only crates as production deps; the erased-share channel is
   constructed by all three `eval_spawn` callers instead of inside the
   subsystem.
7. **In-flight work half-landed in the tree.** `boot.rs` + `sharefile.rs`
   (1,426 lines, the P2 sealed-share-persistence work) are on disk but
   undeclared in `lib.rs`, reference a trait that doesn't exist yet, and their
   two e2e tests don't compile. Until this lands or is shelved, `--all-targets`
   is red and any bin/ refactor risks colliding with it.
8. **Boot composition races the mesh.** The gen-0 DKG is one-shot and a p2p
   send to an unconnected peer is dropped, yet node-full gates the boot DKG on
   a blind `mesh_warmup_secs` sleep. On a simultaneous cold boot the first
   dials are refused (no listener up yet), links settle *after* the timer, and
   the ceremony starts against a half-connected committee — observed as
   `dealers_processed = 1 of n` → `distributed DKG failed` → **node exit**,
   with peers upgrading 12–20 s after phase 1 began. PR #23 proposed a
   two-round readiness barrier on a new dedicated channel; **decision
   2026-08-03: rejected — the refactor makes it unnecessary** (§6.1). The
   race exists only because boot runs the ceremony as a one-shot,
   time-triggered, fail-deadly step *before* the FS engine. Reordered — engine
   first, ceremony as a retryable height-anchored driver round — there is
   nothing left to race: Simplex tolerates a cold mesh natively (it finalizes
   nothing until quorum connects; no timer), and a ceremony attempt that still
   catches a half-connected committee fails **fail-safe** and retries on a
   later height instead of killing the node.
9. **Seal-time blinded-sum verification has no home yet** (requirement added
   2026-08-03). The sealing request must be validated against an up-to-date
   blinded sum indexed per finalized block. The ingredients exist — per-bucket
   `SumAccumulator`s are folded at apply time and `committed_root` is already
   an `ApplierMsg` read — but there is no per-pool sum query, no seal-path
   check against it, and the accumulator's restart story is the tracked
   bloom/acc-recovery gap (whose scaffolding, `BucketAccumulator::{remove,
   restore_from_bytes}`, is protected by the settled-decisions list). §4.7 and
   Phase 7 give it the landing.
8. **Doc drift.** `unified-plane-architecture.md`'s channel table describes a
   renumbering that never happened and omits ids 2/10; its anchors cite renamed
   files; HANDOFF.md's top half describes crates and channels that no longer
   exist (violating the team's own docs-facts-only policy); `DEDUP_*` constants
   carry the unified FS plane; stale rustdoc survives in marshal (`:6-7`,
   `:474` still call FsStore the state owner) and fp-node (`lib.rs:11-12`
   "future binary target" — the binaries exist).

## 2. Target module layout

No crate splits or merges; the boundaries are right (state / p2p / consensus /
transport / composition). The work is *inside* crates — the pso-chain-next §2.1
rule ("extract by dependency direction, not uniformity") already holds here.

```
crates/
  fp-types            # + dedup outcome vocabulary (ClaimEntry/Outcome/Status,
                      #   LoaderContext, SealHandle, SealRecord) moved from fp-state
  fp-canonical        # + one day/window arithmetic home (absorbs the duplicated
                      #   EPOCH_LEN_DAYS/WINDOW_DAYS pair)
  fp-core, fp-node, fp-config, fp-client   # unchanged shape
  fp-state/
    dedup/            # state.rs shrinks: bloom.rs out, pure claim/seal decision
                      #   fns out; accumulator.rs stays (already pure)
    management/       # management.rs -> state.rs (kill the module inception)
    fs/               # facade fields go private; ONE apply fold
  fp-p2p/
    eval/{actor.rs, ingress.rs}      # from eval.rs; DirectGateway moves out
    frontdoor.rs                     # OprfBackend impls: DirectGateway + GatewayClient
    gather.rs                        # rename of gateway.rs (the dead-tier name)
    directory/{actor.rs, ingress.rs}
    dkg/{ceremony.rs, frame.rs, phases.rs}  # typed DkgFrame codec; Ceremony type
                                     #   replaces the dkg_run free fn (§3.4)
    frame.rs, oprf.rs                # unchanged (model pure modules)
  fp-consensus/
    fs_store/{actor.rs, ingress.rs, applier.rs, policy.rs}
                      # from marshal.rs; policy.rs = block budget + idle pace
    engine.rs         # FsEngine assembly + FsEngineConfig (the deferred item,
                      #   now due) + one archive-config builder
    genesis.rs
    keyring/{driver.rs, schedule.rs, channel.rs}
                      # schedule.rs = pure trigger math; channel.rs =
                      #   KeyringDkgChannel + reader (reusable primitive)
    agreement.rs, block.rs           # unchanged
bin/
  src/engine/{channels.rs, wiring.rs}  # THE assembly layer (lib-side, testable)
  src/boot.rs, sharefile.rs            # landed (Phase 0)
  src/bin/{node-full,node-light,cli}.rs  # thin: CLI -> config -> engine::run_*
```

Rule carried over from the sibling plan: **`bin/src/engine/` is the only place
two subsystems may meet.** Everything else communicates through mailboxes or
trait seams injected at wiring time. fp-consensus's direct fp-p2p dependency is
removed by a consumer-side seam (§3.5).

## 3. Actors: one convention

The convention (the 2026-08-03 decision supersedes the earlier free-fn
allowance): a subsystem is `<name>/{actor.rs, ingress.rs}` where

- `ingress.rs` holds the **message enum** (named `<Name>Message`) and the
  **cloneable typed sender** (named `<Name>Mailbox`), each method rustdoc'd,
  and the channel constructor stating **bound + overflow policy** on the type;
- `actor.rs` holds a **struct actor** — commonware/alto shape:
  `struct <Name>Actor { /* owned state + receiver */ }` with
  `Actor::new(ctx, Config) -> (Self, Mailbox)` and `actor.start(deps) ->
  Handle`; the loop is a method, its helpers are methods, `select_biased!`
  with the bias order justified in a comment (`futures::select!` deviations
  get a written justification or are converted);
- exactly **one spawn entry point** per subsystem (`start`), constructing its
  own internal channels (no more callers building the erased-share channel
  three times) and consuming a config struct instead of 12 positional args
  (`eval_spawn`, `gather`'s 14 params, `run_keyring_driver`'s 7).

### 3.1 Mechanical reshapes (no behavior change)

| today | becomes |
|---|---|
| `EvalControl` + `EvalMailbox`/`CombineHandle` in `eval.rs` | `eval/ingress.rs`; `CombineHandle` loses its braided config fields (clock/need/timeout move into the actor's config); `DirectGateway` → `frontdoor.rs` |
| `CombineRequest` tuple alias (`client.rs:20`) | `FrontdoorMessage::Combine { blinded, reply }` — same protocol, named |
| `FetchRequest` tuple alias (`directory.rs:366`) | `DirectoryMessage::Fetch { epoch, day, reply }` |
| `StoreMessage`/`ApplierMsg` + `FsHandle`/`ApplierMailbox` in `marshal.rs` | `fs_store/ingress.rs`; `FsApplier` spawned by `FsEngine::start` (5 handles listed, none hidden), not smuggled through an `Option` field |
| `DkgDemux` six-sender struct + 1-byte tag `frame()` helpers | `DkgFrame` commonware-codec enum + one typed ingress. Byte-identity with today's envelope is kept as the conversion's *verification gate* (existing digest/vector tests), not a compat requirement — if a cleaner layout is worth it, break it deliberately per rule 4 and re-pin the vectors |
| `keyring_reader` free fn with dropped Handle | named reader owned by `keyring/channel.rs`, handle retained |
| anonymous closure actors in node-full (directory server, destruction-ack forwarder, lifecycle bridge) | named actors in `bin/src/engine/wiring.rs` (or the subsystem they serve); the lifecycle bridge becomes the wired consumer of `boot::expiry_action` + `StatusSink`, closing the S4 disk-erase-before-memory gap |

### 3.2 What deliberately does NOT become an actor

- fp-state (whole crate) — passive by design; Phase 1 writes that invariant
  into its crate doc where a future contributor would add a channel.
- gRPC handlers — task-per-request → trait seam is the correct edge shape.
- `FpNode` — a pure synchronous keyring state machine owned by the eval actor.
- The light node's 30 s directory poller — a poll loop is fine at that cadence;
  its pure rules are already extracted (`light_sync.rs:26-44`).
- The per-round `combine_round`/gather tasks — request-scoped, drop-cleaned.

### 3.3 Dead/undecided abstractions to resolve (pick one, in-phase)

- `StateMailbox` trait (`marshal.rs:510`): single implementor, never used as a
  bound. Either FsStore goes generic over it (making the advertised mock seam
  real) or it is deleted. Recommendation: delete; the applier split is tested
  end-to-end and a mock front-routing test hasn't been wanted in practice.
  Resolved in **Phase 1** (with `fp_grpc::error::internal`).
- `DedupCommand`: superseded by `FsCommand` on the wire, and the
  byte-identity anchor that justified keeping it was a wire-compat measure —
  fresh-genesis dividend: **delete it** (Phase 5); `DedupState::apply` takes
  the `FsCommand` dedup variants directly, and the codec vectors re-pin to
  `FsCommand` alone.
- `GatewayClient` + the remote-"C" serving arm (`eval.rs:324-350`) +
  `Frame::Combine/Combined/Failed`: test-only topology by its own TODO. Keep
  (the wire path deliberately retains coverage via `p2p_wiring.rs`), but mark
  the whole remote-C sub-protocol as test-support at module level so it can't
  be mistaken for a production path.
- `FsState::apply_block`-vs-applier duplicate fold, `ManagementState::apply_log`,
  `bucket_root`: resolved in **Phase 5** — one fold survives, the others
  deleted or given callers. (`BucketAccumulator::remove` was held off this
  list as recovery scaffolding awaiting Phase 7's sum-index work; Phase 7
  instead built the pool-vs-bucket cross-check on the union side —
  `SumAccumulator::merge` — so `remove` was deleted when the phase landed.)

### 3.4 Free functions get homes (decision 2026-08-03)

No free-floating functions: everything module-level packs into a **trait**
(when it's a seam), a **composition type** (when it's wiring or a
multi-step procedure), an **actor** (when it owns a loop), or an
**associated fn/method of the type it operates on** (when it's pure logic —
packing pure math into traits for its own sake adds nothing, so the home is
the type, e.g. `Frame::peek_tag_rid` instead of a bare `peek_tag_rid`).
Baseline: 66 free `pub fn`s + ~45 module-level fns in the wiring/actor files
(§0.2); target ≤ a handful of true entry points (`main`, `engine::run_*`
if not made a type).

| free-floating today | home |
|---|---|
| `eval_spawn`/`eval_serve`/`begin_round`/`apply_verdicts` (eval.rs) | `EvalActor` struct: `new`/`start`, loop + helpers as methods |
| `gather` (gateway.rs:61, 14 params) | `GatherRound` type: params become fields, one `run()` |
| `combine_round`, `local_eval` | methods on `EvalActor`/`GatherRound` respectively |
| `dkg_run` + `dkg_reader` + `gather_until` + phase fns (dkg.rs, 15 fns) | `Ceremony` type: phases as methods over owned `DkgChannels`; reader an owned child task |
| `directory_serve`/`directory_serve_refreshing` (caller-spawned free fns) | `DirectoryServerActor::start` owning its spawn like the other actors |
| `run_keyring_driver`/`run_round`/`keyring_reader` + trigger math (keyring.rs) | `KeyringDriver` actor; trigger math as methods on a `Schedule` value type (table-tested) |
| `frame()`/`digest32`/peek helpers (dkg.rs, frame.rs) | associated fns on `DkgFrame`/`Frame` (wire bytes unchanged) |
| `blind_batch`/`unblind_finalize` (oprf.rs) | associated fns on a `Blinder` value type (or `FpSuite` extension — pick at implementation, the suite trait already owns the formulas) |
| node-full's 10 wiring fns (`start_node_peer`, `start_fs_engine`, `spawn_directory_server`, `spawn_eval_plane`, `in_window_epochs`, `partition_boot_epochs`, …) | the `Engine` composition type in `bin/src/engine/wiring.rs`: phases are methods, boot math moves onto `boot::Decision` |
| `run_boot_dkg` + `submit_gen0_finalize` | dissolve into `KeyringDriver` — gen-0 boot rounds become height-anchored driver rounds (§6.1) |
| `light_sync::run_directory_sync` + rules fns | `LightSyncActor` with the pure rules as `SyncRules` methods |
| fp-config's 10 default fns + bin/config free fns | serde `default = "Type::field"` associated fns on the section structs (kills the cross-crate default-fn reachback of §1.6 too) |
| `mesh.rs` resolve family, `keyfile.rs`, `sharefile.rs` fns | associated fns on `Resolved`/`KeyFile`/`ShareFileStore` — pure moves, the exhaustive tests pin behavior |
| `fp_grpc::server::serve*` | methods on a `Server`/`ServerConfig` type |
| exempt | `fp-core` crypto leaf fns (`csprng`, field conversions) and `fp-canonical`'s spec-frozen encoders stay associated fns of their types where one exists, bare where the spec doc names them — wire/spec identity outranks the packing rule |

### 3.5 Decouple keyring from fp-p2p

The driver's job needs three capabilities, not a crate dependency: install a
generation, install a view, run a DKG round. Define in fp-consensus:

```rust
/// What the keyring driver needs from the key-material plane.
pub trait GenerationSink {
    fn install_generation(&mut self, epoch: u32, gen: u32, share: Share, sharing: Sharing) -> ...;
    fn install_view(&mut self, epoch: u32, view: MemberView) -> ...;
}
pub trait DkgRound {  // executes one ceremony round
    async fn run(&mut self, params: RoundParams) -> Result<RoundOutput, DkgError>;
}
```

`bin/src/engine/wiring.rs` implements/adapts both over `EvalMailbox` and
`fp_p2p::dkg_run` at assembly time. fp-consensus loses its fp-p2p dependency;
fp-p2p loses its `fp_state::management` re-exports the same way (the
`DkgAgreement` trait's home moves to the seam, not a leaf's root). This is the
same move `fs_adapter.rs` already made for fp-grpc↔fp-consensus — finish the
pattern for the remaining pair, and co-locate `OprfBackend` with `DedupBackend`
so fp-grpc depends only on type crates.

## 4. State extraction ("extract the indexer and states")

fp-state is already the clean core; the work is tightening and lifting
(items 1–6), plus this repo's indexer half — the seal-verification read model
(item 7):

1. **One apply fold.** `FsState::apply_block` and `FsApplier::apply_block` are
   two implementations of the same two-tier fold; the fp-state one is the
   library truth, the applier calls it. (Behavior-identical; the halt-never-fork
   tests gate it.)
2. **Private facade.** `FsState.mgmt`/`.dedup` go private with read accessors;
   the doc-warned wrong-durability call (`dedup.sync()` without the mgmt
   sidecar) becomes unrepresentable outside the crate instead of a rustdoc
   warning (`fs/state.rs:276-278`). The applier's direct reads (`marshal.rs:628-651`)
   move to accessor methods.
3. **Pure-decision lifts** (unit-table-testable without a storage runtime):
   the claim-status match (`dedup/state.rs:804-820`) and seal count-binding
   (`:858-871`) become free functions between the freezer awaits; `ClaimBloom`
   + `NegativeCache` move to `dedup/bloom.rs`; the keyring trigger math
   (`first_height_of_day`, rollover window, reshare-due, next-epoch cursor)
   becomes `keyring/schedule.rs`; block budget + idle pace become
   `fs_store/policy.rs`.
4. **One window-arithmetic home.** The `EPOCH_LEN_DAYS`/`WINDOW_DAYS` pair
   exists twice with different integer types (`management/directory.rs:58-60`
   u64 vs `fp-canonical/src/lib.rs:46,50` u32), aligned today by a comment.
   fp-canonical (already the cross-repo constants home) wins; the drift comment
   dies.
5. **Sidecar id registry.** `stage_sidecar`'s u64 id space gets an allocation
   rule documented at the API and the one assigned id (`MGMT_SNAPSHOT_SIDECAR`)
   declared beside it, not a module away.
6. **Accumulator placement decision** (flagged, not decided here): `SumAccumulator`
   + the committed-root fold is the cross-repo verification primitive (L2
   recomputes roots); it stays put until the L2 consumer exists, then moves
   beside the other cross-repo facts in fp-canonical. Revisit when FR-13 work
   starts.
7. **The indexer half: seal-time blinded-sum verification** (requirement added
   2026-08-03). This repo's indexer analog is the applier-maintained read
   model: the accumulators ARE the index, folded on every finalized block by
   the sole state owner — no separate indexer actor is warranted (that would
   re-introduce a second consumer of finalized blocks, which the single-owner
   design deliberately avoids). What the requirement adds:
   - **Keep it up to date across restarts.** Live updates already happen at
     apply; the gap is recovery — a recovered bucket currently restores
     without its accumulator being trustworthy (the tracked bloom/acc-recovery
     item; `restore_from_bytes` is its waiting scaffolding). Closing that gap
     becomes a prerequisite, not an afterthought, because a seal check against
     a stale sum is worse than no check.
   - **Index queryable per pool.** A `PoolSum { ctx, fs_epoch }` read variant
     beside `CommittedRoot` in the applier's ingress (the read arm of
     `fs_store/ingress.rs` — the same split §1.2 wants for the triple-role
     handle).
   - **Validate during the sealing request — with the gRPC API frozen.** The
     pure seal decision (§4.3's lift) checks the seal's (ctx, fs_epoch) pool
     for accumulator/indexed-claims consistency before a `SealRecord` is cut,
     exactly like PL-255's count binding — fail-closed on mismatch, never a
     cross-epoch aggregate; any client-supplied material comes only from
     fields the v2 proto already carries. The check is a pure function of
     (pool accumulator, indexed entries), table-testable without storage.
   Protocol details (wire field, hash-vs-point representation) belong to the
   sealing plan; this plan creates the landing sites and sequences the
   recovery-gap closure (Phase 7).

## 5. Channels: minimize, then document

### 5.1 P2P — nine today, eight at the end; no new channels

No channel is added (the PR #23 barrier channel is rejected — §1.8/§6.1), and
one is removed: the boot-round unification gives channels 0 and 10 a single
owner, after which the merge is mechanical rather than hazardous.

| id | today | rename | notes |
|---|---|---|---|
| 0 | `DKG_CHANNEL` | keep | gen-0 boot ceremonies, one-shot receiver |
| 1 | `EVAL_CHANNEL` | keep | OPRF hot path, 10k/s quota |
| 2 | `DIRECTORY_CHANNEL` | keep | GetEpoch serve/fetch |
| 5–9 | `DEDUP_{VOTE,CERT,RESOLVER,BACKFILL,BROADCAST}_CHANNEL` | `FS_*` | they carry the **unified FS plane** since the merge; rustdoc already says "Unified FS" while identifiers say DEDUP. Fresh-genesis dividend: the `DEDUP_NAMESPACE` bytes (`fp-types/src/lib.rs:19`, `b"pso-fp-fs-dedup-v1"`) rename to an honest FS namespace in the same pass — no fleet means no wire-compat reason to keep lying |
| 10 | `DKG_RESHARE_CHANNEL` | keep | one name in code though: the `reshare`/`keyring_tx`/"recurring keyring channel" three-way (`node-full.rs:224,249,304`) collapses to `reshare` |
**Why the count is not a dedup smell — the constantinople mapping.** The five
`FS_*` (né `DEDUP_*`) channels are the Simplex+marshal transport of the ONE
unified log, one-to-one with constantinople's set (PENDING/RECOVERED/RESOLVER
↔ vote/cert/resolver; BROADCASTER/MARSHAL ↔ broadcast/backfill). Dedup itself
has no consensus identity: `Claim`/`Seal`/`Evict` are generic `FsCommand`s in
blocks — every-participant confirmation via ordinary state application, per
the unified-plane migration. The deltas vs constantinople's 8: DIRECTORY (2)
serves light nodes (no analog there), they carry ROOT_SIG (no analog here),
and we split DKG across 0 + 10 where they have one — which is the one real
reduction candidate:

**Merge 0 + 10 → one DKG channel, then renumber contiguously (Phase 6;
fresh-genesis dividend — no coordination needed).** The split existed because
channel 0's raw receiver was consumed once by boot; both callers already go
through the `KeyringDkgChannel` primitive (persistent channel, fresh receiver
per round, `node-full.rs:519` + `keyring.rs:92`), and after §6.1 unifies boot
rounds into the keyring driver, **one owner runs every ceremony** — the
cross-talk hazard that justified two ids (a rejoining node's boot round
overlapping a fleet reshare round, with `keyring_reader` forwarding to a
single current inbox) is then handled where it belongs: the driver serializes
its own rounds and tags them with the existing `key_round = (epoch<<32)|gen`
namespace, rejecting frames for a round it is not running. With no fleet, the
merge also erases the historical id gaps: the final registry is **8 ids
numbered 0–7, constantinople-style**, declared in one `fp-types` block.

Rule going forward: **no new p2p channels — hard rule (§10.1, rule 2)**; a
new wire payload is a new frame kind on an existing channel, documented in
`docs/channels.md`. Plus: the `BACKLOG` rustdoc (`fp-types/src/lib.rs:48-49`)
asserts "backpressure" but the *verified* commonware-at-backlog-full behavior
(block vs drop vs disconnect) is written nowhere — check the 2026.7 behavior
and extend that one-liner.

### 5.2 Internal mailboxes — from 20 ad-hoc to a documented set

Every mailbox gets **bound + overflow policy rustdoc at the construction
site**, and the futures-vs-commonware-channel choice gets its rule stated once
(deterministic-runtime compatibility). The eight currently silent:

| channel | bound today | policy to document (or change) |
|---|---|---|
| `EvalControl` mailbox (`eval.rs:450`) | unbounded | keep unbounded: `install_generation` must never be refused (stated at `:487-489`, moves to the ctor) |
| frontdoor requests (`client.rs:59`) | unbounded | serial actor is the effective bound — say so |
| directory client requests (`directory.rs:391`) | unbounded | same |
| DKG demux ×6 (`dkg.rs:180-185`) | unbounded | out-of-phase buffering is the point; the real cap (p2p quota 1024/s + phase deadlines) lives two crates away — cross-reference it |
| erased-share feed (3 construction sites) | unbounded | ≤1 event per (epoch,node) per process life; constructed inside `eval::start` after Phase 3, receiver returned |
| `FsHandle` mailbox (`marshal.rs:743`) | unbounded | the real story (Claim/Seal shed at `MAX_PENDING_COMMANDS`, Apply capped by `MAX_PENDING_ACKS=1`, queries uncapped) is scattered across two constants' docs — one channel-contract rustdoc on `FsHandle` |
| applier mailbox + `ApplyDone` (`marshal.rs:540,745`) | unbounded | Apply is bound-1 by the ack protocol; state it |
| keyring set-inbox + per-round inbox (`keyring.rs:164,173`) | unbounded | ~1 msg/round; quota-bounded upstream; state it |

Deliberately **not** bounded (regression risk, keep the written rationale):
the per-round gather inboxes (`eval.rs:330-334` — a bounded inbox would let a
flooder evict honest shards below `need`; the liveness-DoS argument is already
written on the remote twin, Phase 1 copies it to the in-process twin).

Channel-count reduction is modest and honest: the erased-feed triplication
collapses to one construction site; node-light's duplicate quota/drain tables
collapse into the shared `engine/channels.rs`; nothing else is proliferation —
the sibling plan's "15 ad-hoc" problem mostly doesn't exist here.

### 5.3 Documentation artifact

- `bin/src/engine/channels.rs` — registration + quota table for all 9
  registered p2p channels (8 after the Phase 6 merge; kills node-full's stale
  "management 2-4" comments and node-light's hand-copied id list).
- `docs/channels.md` — the full registry: per p2p channel (id, name, payload
  codec, quota, producer/consumer, registered-where) and per internal mailbox
  (message enum, bound, overflow policy, producer/consumer). Generated
  structure mirrors §5.4's diagrams. The DKG frame tags (`P/V/A/L/Q/R`) and
  OPRF frame tags (`Q/S/C/R/E`) move from HANDOFF prose into this doc — noting
  the tag-letter collision between the two protocols is namespace-scoped, not
  accidental reuse.
- `docs/actors.md` — the convention (§3) plus the house rules that today live
  only in out-of-repo memory: single-owner actor / never `Arc<Mutex>`,
  `select_biased!`-eval-first, every mailbox declares bound + policy, pure
  decisions out of I/O loops.

### 5.4 Communication schema: the three flows

The contract the refactor must preserve. Every arrow is a p2p channel (§5.1),
an internal mailbox (§5.2), or a synchronous call inside one subsystem.

#### OPRF evaluate (hot path): gRPC → gather → committee → combine

```mermaid
flowchart LR
  SRA["SRA client"] -->|"gRPC v1/v2 (one socket)"| SVC["ComputeService / FingerprintService"]
  SVC -->|"OprfBackend::fingerprint_batch (trait call)"| FD["frontdoor (DirectGateway)"]
  FD -->|"EvalMessage::BeginRound (mailbox)"| EV["eval actor (rid table, share ring)"]
  EV -->|"ch1 EVAL: Q frames to committee"| PEERS(("committee peers"))
  PEERS -->|"ch1 EVAL: S shards"| EV
  EV -->|"per-round inbox (unbounded, DoS-rationale)"| G["gather: verify shards, Lagrange combine"]
  G -->|"oneshot reply"| FD --> SVC
```

#### Claim/Seal (consensus path): gRPC → FsStore → Simplex → FsApplier

```mermaid
flowchart LR
  SVC["v2 FingerprintService"] -->|"DedupBackend (fs_adapter)"| FH["FsMailbox (FsHandle)"]
  FH -->|"Claim/Seal (shed at 4096 pending)"| FS["fs_store actor: mempool + waiters"]
  FS -->|"propose: block budget policy"| SX["Simplex + marshal (ch5-9)"]
  SX -->|"finalized block + ack"| FS
  FS -->|"Apply (bound 1 via ack)"| AP["applier actor: sole FsState owner"]
  AP -->|"freezer put/get + atomic sync-before-ack"| DISK[("freezer + mgmt sidecar")]
  AP -->|"ApplyDone: outcomes + height"| FS
  FS -->|"oneshot replies + height pings (bounded 256, lag = dropped)"| SUBS["subscribers: keyring driver · directory server · lifecycle bridge · agreement poller"]
```

#### Keyring lifecycle: heights → schedule → DKG round → generations

```mermaid
flowchart LR
  FS["fs_store height pings"] --> KD["keyring driver"]
  KD -->|"pure schedule.rs: rollover due? reshare due?"| KD
  KD -->|"DkgRound seam"| DKG["dkg_run (ch0 boot / ch10 recurring)"]
  DKG -->|"agreement via DkgAgreement -> FsCommand::AgreeQualifiedLogs"| FS
  KD -->|"GenerationSink seam"| EV["eval actor: install_generation / install_view"]
  DIR["directory server"] -->|"ch2: GetEpoch"| LIGHT["light nodes: DirectoryClient -> light_sync -> own eval actor"]
```

Invariants worth stating once (and testing, §8):

1. **The mempool command-id (sha256 of encoding) is the only dedup key** for
   in-flight commands; N identical Finalize submissions collapse.
2. **Everything downstream of finalization flows through the applier's
   `ApplyDone`** — waiters, height subscribers, and thereby the keyring
   driver, directory refresh, and lifecycle verdicts. One event, four consumer
   classes, currently documented nowhere (that ends in Phase 1).
3. **A share generation exists in exactly one authority** — the eval actor's
   ring, installed only via the keyring driver's sink, verdict-gated by the
   directory's `EpochStatus`.
4. **Seal validation reads only applier-owned indexed state** — count binding
   today, sum binding after Phase 7 — never a value the requester supplied
   twice; per-(ctx, fs_epoch), fail-closed.

## 6. The engine (assembly layer)

`bin/src/engine/` replaces the bodies of both binaries' `run()`:

- `channels.rs` — `ChannelQuotas` (moved from node-full), `register_all()`
  returning a named struct of channel pairs, the drain-sink table node-light
  shares instead of re-listing ids.
- `wiring.rs` — the `Engine` composition type (§3.4: node-full's ten wiring
  fns become its methods); `Engine::run_full(cfg)` and `Engine::run_light(cfg)`
  construct-in-order:
  config → mesh resolve → p2p network → **FS engine** → boot decision
  (`boot::decide`: RunDkg / Rejoin / Halt) → eval plane → **keyring driver
  (now owning boot rounds too, §6.1)** + named bridge actors → directory
  server → gRPC serve; (light) → directory client → light_sync → eval plane →
  compute-only gRPC. Each subsystem contributes one `start(deps) -> Handles`
  call; the engine is the only function that names two subsystems.

### 6.1 Boot DKG as a driver round — the composition fix for the §1.8 race

PR #23's diagnosis was correct; its cure (a barrier protocol on a new
channel) is rejected. The refactor removes the *shape* that made a barrier
look necessary — boot as a one-shot, time-triggered, fail-deadly step that
must precede everything else:

- **The FS engine starts before any ceremony.** Simplex needs only the
  ed25519 mesh and is natively cold-boot-safe: it finalizes nothing until
  quorum connects, without any timer to race. Consensus liveness becomes the
  readiness signal the barrier was trying to synthesize.
- **Gen-0 boot ceremonies become keyring-driver rounds**, triggered by the
  same applied-height ping discipline as rollover/reshare (`keyring.rs`'s
  one-round-per-ping loop): `boot::decide` yields the epochs needing a
  ceremony; the driver runs them serialized, exactly like today's D5 loop,
  but *anchored to finalized heights* instead of a wall-clock warmup.
  `run_boot_dkg`/`submit_gen0_finalize` dissolve into the driver (§3.4).
- **A failed attempt is fail-safe, never fail-deadly.** If an attempt still
  catches a half-connected committee (DKG needs all *n*, consensus only
  2f+1), the round fails, the node keeps running, and the driver retries at
  a later height — the same failure model reshare already has. `key_round`
  tags each attempt's frames; the driver drains the stale inbox between
  attempts, and fresh dealer randomness per attempt (already the rule —
  `dkg.rs:317-324`) means stale frames can't be confused for current ones.
  `dealers_processed = 1 of n` becomes a WARN + retry, not an exit.
- **`mesh_warmup_secs` is deleted**, not demoted: with height-anchored
  retries there is no constant to tune. (An optional own-links-up check
  before the *first* attempt is a cheap-attempt optimization, not a
  correctness gate.)

Semantics to preserve, stated as acceptance: gRPC OPRF serving and directory
publication still begin only after the gen-0 `Finalize` is applied (the
engine wires those behind the driver's first completed round, as today);
rejoin/recovery paths (`boot::decide`'s Rejoin arm) are unaffected — they
already read recovered epochs from the log. Acceptance test: the §1.8 trace
as a deterministic-runtime scenario — listeners delayed past the first
attempt → attempt fails fail-safe → later attempt completes → node serves;
plus a wall-clock e2e showing cold-boot serve time no worse than PR #23's
measured ~130 s.
- Binaries shrink to CLI parsing + `engine::run_*` (the `lib.rs:12` "boot flow
  lives inline in each binary" doc line dies with the inlining).

Payoff beyond hygiene: the deterministic-runtime integration tests
(`light_node.rs` style) can assemble a **full node in-process** instead of
spawning compiled binaries — the sibling plan's L-layer measurement discipline
becomes possible here (bench a wired node under the sim runtime, not just over
localhost TCP).

## 7. Phasing

Each phase compiles, passes the full suite + the CI I0 e2e gate, and is
independently shippable. No behavior changes except where called out. Re-record
the §0 table at the end of each phase in the PR description.

**Phase 0 — resolve the in-flight work (prerequisite, not refactor).** Two
pieces own the same files the refactor moves:
(a) **PR #23 is closed as superseded** by §6.1 (decision 2026-08-03) — the
boot-DKG fix ships as the boot-round unification instead. If cold-boot pain
can't wait for Phase 4, the interim mitigation is the minimal fail-safe
retry (boot attempt failure → WARN + re-run instead of exit; no new channel,
deleted by Phase 4), not the barrier.
(b) `boot.rs`/`sharefile.rs` declared and wired (or explicitly shelved to a
branch), `fp_p2p::ShareStore` defined, the two WIP e2e tests compiling and
green, `--all-targets` clean. If shelved: delete from the working tree, the
Phase 4 lifecycle-bridge work blocks on it landing, **and the full §0 table is
re-recorded on the resulting tree — that re-recording becomes the baseline of
record** (the current numbers count the four untracked files).

**Phase 1 — registry & docs (no logic moves).**
`docs/channels.md`, `docs/actors.md`, the §5.2 bound/policy rustdoc on all 8
silent channels, the finalized-fan-out chain documented in `fs_store`'s module
doc, `BACKLOG` overflow semantics researched and written down. Stale-comment
sweep: node-full channel map, marshal `:6-7`/`:474` FsStore-owns-state
leftovers, `fp-node/src/lib.rs:11-12`, `dedup.rs:8` "lightweight", the missing
in-process-twin DoS comment (`eval.rs:543`), `select!`-deviation justifications
(`agreement.rs:87`, dkg phase loops). Doc-drift pass per docs-facts-only:
unified-plane §2 marked as-built + §5 step ledger (steps 1–6, 8 done; step 7
open) + channel table corrected to the as-built 9 ids; HANDOFF.md pruned to
current facts (the superseded architecture sketches, removed-machinery
sections, and dead crate names go). Dead-code sweep: `fp_grpc::error::internal`,
fp-grpc Cargo.toml cruft (`ark-ff`, `rand_core`, `tokio-stream`; test-only deps
→ `[dev-dependencies]`), the `StateMailbox` decision (§3.3), stale `Var`/`Suite`
alias duplicates in fp-p2p. Plus the §0.4 bench run on the cool host — the
hot-path contract figure Phases 2/3/5/7 regress against — and the CI
proto-freeze check (fail on any diff under `crates/fp-grpc/proto/`, §10.1).

**Phase 2 — naming + file convention (behavior-identical).**
Code motion **plus the §3.4 struct packing for the actor subsystems** —
`EvalActor`, `Ceremony`, `KeyringDriver`, `DirectoryServerActor`,
`GatherRound`: functions become methods with their bodies unchanged;
signature *purification* (policy fns losing I/O handles) and new tests remain
Phase 5's job, the bin wiring fns remain Phase 4's (`Engine` type), and the
config-default packing rides Phase 3's config work. `DEDUP_*` channel consts →
`FS_*` including the namespace bytes (fresh-genesis dividend, §5.1);
`management/management.rs` → `state.rs`;
`gateway.rs` → `gather.rs`; `marshal.rs` →
`fs_store/{actor,ingress,applier,policy}.rs` + `engine.rs` + `genesis.rs`;
`eval.rs` → `eval/{actor,ingress}.rs` + `frontdoor.rs`; `directory.rs` →
`directory/{actor,ingress}.rs`; `dkg.rs` → `dkg/{run,frame,phases}.rs` (the
codec swap stays in Phase 3); keyring → `keyring/{driver,schedule,channel}.rs`;
tuple mailboxes → message enums; `Mailbox` naming standardized (`FsHandle` →
`FsMailbox` is the one rename with a wide blast radius — do it here while
everything else is moving); `spawn_`/`start_` prefix unified on `start`.
Re-exports keep external callers stable within the workspace. Gate:
byte-identity tests, full live-test suite, zero diff in `docs/channels.md`'s
**semantic columns** (id, payload codec, quota, bound, overflow policy,
producer/consumer — key rows by channel id so this is mechanically checkable);
the name and registered-where columns are updated in the same commit, since
this phase is exactly what changes them.

**Phase 3 — channel + config hygiene.**
Erased-feed construction moves inside `eval::start` (receiver returned);
`EvalConfig`/`GatherParams`/`KeyringConfig` structs kill the six
`too_many_arguments` allows in eval (`:184,363,429`), gather (`gateway.rs:61`),
and keyring (`:258,374`); `DkgFrame` codec enum replaces hand framing
(byte-identical, gated by the frozen vectors); `FsEngineConfig` extracted (the
deferred code-smell item, now due) with one archive-config builder replacing
the duplicated `immutable::Config` blocks; mempool prune's linear-in-linear
`Vec::retain(contains)` (`marshal.rs:895-896`) replaced with an indexed
structure — bench before/after (§0.4 rule).

**Phase 4 — engine assembly + boot-round unification.**
`bin/src/engine/{channels,wiring}.rs` per §6; **§6.1 lands here**: FS engine
starts before ceremonies, gen-0 boot rounds move into the keyring driver
(height-anchored, retryable, fail-safe), `mesh_warmup_secs` and
`run_boot_dkg`/`submit_gen0_finalize` deleted, the §1.8 cold-boot scenario
test added. Anonymous closure actors become named actors; the lifecycle
bridge rewires through `boot::expiry_action` + `StatusSink` (S4
disk-before-memory ordering finally enforced); these two are the deliberate
behavior changes in the plan, each landing with its invariant test.
node-light boot probe + fetch-retry move into `light_sync`; both binaries
become thin. Acceptance: an in-process full-node assembly test exists, the
multiprocess e2e passes, and cold-boot serve time ≤ the ~130 s PR #23
measured.

**Phase 5 — state extraction.** §4 items 1–5: one apply fold (the losing
duplicate deleted), private facade, pure-decision **purification** of what
Phase 2 moved (free-function signatures for bloom, claim/seal decisions,
schedule math, block policy — no I/O handles) plus the table tests,
window-arithmetic unification, sidecar id registry, and the §3.3 deletions
(`ManagementState::apply_log`, `bucket_root`, and **`DedupCommand` entirely**
— fresh-genesis dividend: `DedupState::apply` takes the `FsCommand` dedup
variants directly, codec vectors re-pin to `FsCommand`). Behavior-identical
apart from the deleted type; the table tests added here are the deliverable.

**Phase 6 — seam/dependency hygiene.** §3.5: `GenerationSink`/`DkgRound` seams
(fp-consensus drops fp-p2p), `DkgAgreement` re-export removal, dedup outcome
types → fp-types (fp-grpc drops fp-state → commonware-storage transitively),
`OprfBackend` co-located with `DedupBackend`, top-level config consolidation
into fp-config (or the two orphan default fns move to bin — pick one, document
why). Acceptance is the **dependency-cone metric**, not wall clock (the dev
box's timing noise swamps a few-crate shrink): `cargo tree -e normal -p
<crate> --prefix none | sort -u | wc -l` — baseline fp-grpc 468, fp-consensus
400, fp-p2p 384 (§0.2); fp-grpc must lose the commonware-storage/runtime
subtree, fp-consensus the fp-p2p subtree. Also in this phase: the §5.1
channel-merge evaluation (0 + 10 → one DKG channel via `key_round`-tagged
demux) — decide with the concurrency analysis written down; if it merges, the
registry lands at 8 ids, constantinople parity.

**Phase 7 — seal-time blinded-sum verification (§4.7; feature, enabled by the
refactor).** In order: (a) close the accumulator recovery gap (the tracked
bloom/acc-recovery item — `restore_from_bytes` scaffolding finally gets its
caller; a recovered bucket's sum must be as trustworthy as a live one, else
the seal check validates garbage after a restart); (b) `PoolSum` read variant
in the applier ingress; (c) the pure sum-binding check beside PL-255's count
binding — per-(ctx, fs_epoch), fail-closed, table-tested; (d) **no proto
change** (the gRPC API is frozen, §10.1): the validation is server-side —
the seal's (ctx, fs_epoch) pool must have an accumulator consistent with its
indexed claims before a `SealRecord` is cut; any client-supplied material it
is ever checked against comes from fields the v2 proto *already carries*
(bdp_sig/page_sig/attestation — today unread; reading them is sealing-phase-2
work). Bench rule applies (touches the apply path).

Ordering: 1 → 2 are strictly sequential (docs then renames keeps citations
stable). Then: 3 needs 2 (`eval::start`, `engine.rs`, `fs_store/` homes exist
only after the split); 5 needs 2 (`policy.rs`/`schedule.rs` landing sites);
4 needs 0 (boot files, PR #23 closed) and 2 (module homes); 6 needs 4 (the
0+10 merge presumes the driver owns boot rounds) and touches files 2 moves;
7 needs 5 (the pure seal-decision module it extends) and its recovery-gap
prerequisite. Recommended: 0, 1, 2, then 3+5 in parallel with 4, then 6, then 7.

## 8. Behavior invariants → named tests

Sibling-plan rule 6: a comment that says "this must stay or X breaks" is a
test that hasn't been written yet. The catalog this refactor must keep green
(existing) or add (marked +):

- halt-never-fork: storage fault drops the marshal ack un-acked, node tears
  down, never forks (exists: live tests).
- durability ordering: `FsState::sync` commits freezer + sidecar atomically
  before the ack (exists; + a test that the applier cannot ack early once the
  fold is unified).
- seal count-binding fails closed on multi-pool cursors (exists, PL-255).
- block-size cap vs p2p frame limit (exists: `build_caps_block_to_p2p_frame_limit`).
- positional dedup-outcome mapping in v2 compute (exists).
- bloom no-false-negatives + `bloom_sound` recovery honesty (exists).
- FsCommand/DedupCommand byte identity (exists — gates Phases 2–3 as the
  refactor-didn't-move-bytes proof; retired in Phase 5 when `DedupCommand` is
  deleted, replaced by standalone `FsCommand` codec vectors pinned to the
  final layout).
- install-inbox-then-settle before `dkg_run` (exists in e2e; + a named comment
  → test promotion, HANDOFF's "do not remove those settles" becomes CI).
- + erased-share disk-erase-before-memory ordering (Phase 4, from the Phase 0
  e2e).
- + registered-before-fan-out for eval rounds (promote from structural
  argument to a sim test when eval/ splits).
- + subscriber-lag-drop contract of height pings (both bin consumers depend on
  it; today only fp-consensus documents it).
- + boot ceremony converges on a cold mesh without operator tuning (Phase 4,
  §6.1): delayed listeners → first attempt fails **fail-safe** (node keeps
  running, consensus unaffected) → a later height-anchored attempt completes
  → node serves. The §1.8 trace is the failure this scenario reproduces; a
  boot-path exit on ceremony failure is the regression it guards against.
- + seal sum-binding fails closed on mismatch and on a post-restart bucket
  whose accumulator was not recovered trustworthily (Phase 7).

## 9. Rules for landing changes (post-refactor discipline)

1. One subsystem per feature; cross-subsystem needs go through a seam or
   `engine/wiring.rs` — a PR that needs a new seam adds the seam first.
2. **No new p2p channels — hard rule (§10.1).** New wire payloads multiplex
   onto an existing channel behind a frame tag (the `Frame`/`DirFrame`
   pattern), with the new frame kind documented in `docs/channels.md`. Every
   new internal mailbox declares bound + overflow policy at its ingress
   definition.
3. Decisions are pure, I/O lives in actors; policy testable only under the sim
   runtime is a review flag.
4. Wire changes are vector-tested before merge. Until first deployment,
   breaking the wire is free (fresh genesis) — but every break re-pins its
   codec vectors and updates `docs/channels.md` in the same commit, and
   every durable/wire format carries a version byte so the *next* migration
   (the one with a live fleet) has a hinge. `fp_canonical` and the gRPC API
   (v1 AND v2 protos) are exempt from "free" — they are external contracts.
5. Load-bearing behavior gets a named invariant test (§8), not a comment.
6. Fixes ship with their detection (metric/log/CI gate that would have caught
   them).
7. New cross-actor behavior gets a deterministic-runtime test before a
   multiprocess e2e.
8. Subsystem surface is `start(deps) -> Handles`; extend the ingress, not the
   internals. No new free module-level functions: a new fn's home is a trait,
   a composition type, an actor, or the type it operates on (§3.4) — a bare
   `pub fn` at module level is a review flag.
9. Status ledgers (unified-plane step table, sealing phases, this plan's phase
   checklist) update in the fixing commit.
10. Every phase PR re-records the §0 baseline table; hot-path phases re-run
    the throughput bench on the cool host.

## 10. Guardrails and deferred work (nothing untouchable)

No prohibitions. What the old non-goals protected is restated here as
**guardrails** — each one an artifact a phase actually builds (a test, a CI
gate, a generated table), plus the trigger that legitimately re-opens it. If
you can't point at the enforcing artifact, the guardrail doesn't exist; if
you hit the trigger, changing the protected thing is normal work, not a
plan violation.

### 10.1 Guardrails — enforced by artifacts, re-opened by triggers

| protected behavior | enforcing artifact (phase that builds it) | re-open when |
|---|---|---|
| FsStore/FsApplier stay two actors (measured 6× win) | throughput-bench contract figure (Phase 1) + rule 10's per-phase bench; §8 halt-never-fork tests pin the split's semantics | a benched redesign beats the contract figure |
| per-round gather inboxes stay unbounded (liveness-DoS argument) | Phase 3 adds the missing sim test: a flooding peer cannot evict honest shards below `need`; rationale rustdoc on both twins (Phase 1) | commonware grows per-peer fair queuing that passes the same test bounded |
| freezer tuning + parallel/batched OPRF pipeline numbers | the same bench contract figure; PR that touches them must carry before/after numbers (rule 10) | re-benched on new hardware or a commonware bump — with numbers, tuning is fair game |
| DKG sim stays doc-marked test-support, no feature flags | Phase 1 doc pass stamps the module headers; review checklist item | a deployment artifact audit requires the sim excluded from release binaries |
| channel ids/quotas live only in fp-types | Phase 4 adds the assertion test: ids registered by `engine/channels.rs` == the fp-types table == `docs/channels.md` rows — three copies can't drift | per-deployment quota tuning becomes a real requirement (then quotas move to config *through* this same test) |
| `BucketAccumulator::{remove, restore_from_bytes}` untouched | RETIRED with Phase 7: `restore_from_bytes` is live code (`DedupState::open_claim_bucket` restores the bucket accumulator from `BucketMeta.acc_root`; `DedupState::verified_pools` restores each pool entry for the recovery cross-check); `remove` got no caller — the sum-binding cross-check is union-side (`SumAccumulator::merge`) — and was deleted in the same phase | — (retired) |
| **gRPC API untouched (v1 AND v2 protos) — hard rule, no re-open trigger** | existing CI drop-in gate (ci.yml TP-compute e2e) + a Phase 1 proto-freeze check (CI fails on any diff under `crates/fp-grpc/proto/`) | — (an API change is a product decision outside this plan; nothing in Phases 0–7 needs one) |
| `fp_canonical` spec-0001 encoding | existing frozen-vector tests — already an artifact | spec-0002 is ratified cross-repo |
| **no new p2p channels — hard rule, no re-open trigger** (PR #23's barrier rejected, §6.1) | the Phase 4 id-assertion test pins the registered set at exactly the registry's 8; CI fails on any addition | — (never. New payloads multiplex onto an existing channel behind a frame tag, the way `Frame`/`DirFrame` already do; if that seems impossible, the design is wrong, not the rule) |
| crate set stays as-is | §2's extraction rule (dependency direction) recorded in `docs/actors.md` (Phase 1) | a second binary or external consumer appears (the pso-chain §2.1 trigger) |

### 10.2 Deferred work — landing site prepared, pick-up trigger named

| deferred item | landing site the refactor prepares | pick up when |
|---|---|---|
| unified-plane §5 step 7: consensus-epoch rotation (today `Epoch::new(0)`/`Floor::Genesis` hardcoded, `marshal.rs:1210`) | `fp-consensus/engine.rs` (Phase 2 creates it); Phase 1's step-ledger keeps it visibly open | before first production deployment — committee membership changes must map to consensus epochs; fresh-genesis freedom makes it cheapest now-ish |
| sealing phases 2–3 (AttestationVerifier, f_fold, two-step seal) | pure seal-decision module (Phase 5) — checks slot in beside count-binding and Phase 7's sum-binding; v2 fields already carried | the sealing plan's phase 2 starts (external protocol doc drives timing) |
| attestation/TEE-sig verification (fields carried unverified) | same seam; per-handler "intentionally unread" notes (Phase 1) | same trigger as sealing phase 2 |
| gateway HA / remote front-door topology | `frontdoor.rs` + `OprfBackend` seam — backends multiply without touching the eval actor | a second front-door host is provisioned |
| share-backup design beyond `sharefile.rs` | `boot::Decision`/`ShareFileStore` boundary (Phase 0) | an operator-recovery requirement lands (share loss beyond skip-dealers) |
