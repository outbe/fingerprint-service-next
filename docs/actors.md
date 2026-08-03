# Actor convention

The house rules for concurrency in this repo, and the current actor inventory
measured against them. Companion to `docs/channels.md` (the channel registry).
Line references are a snapshot of branch `refactor/phase-1-registry-and-docs`
(2026-08-03); symbols are the stable anchor if lines drift.

## 1. The rules

1. **Single-owner actor, never `Arc<Mutex>`.** All mutable state has exactly
   one owner: an actor that holds it and a mailbox others talk to it through.
   Production `Arc<Mutex>` count is **zero** (so is `Arc<dyn Fn>`/`Box<dyn
   Fn>`); the only grep hits are test-only code and rustdoc mentions. Where a
   `Mutex` once serialized a resource, the shape is now "actor owns the
   `(sender, receiver)` pair, callers await a oneshot" — see
   `GatewayClient` (`fp-p2p/src/client.rs:40`) and `DirectoryClient`
   (`fp-p2p/src/directory.rs:376`), both of which say so in their rustdoc.

2. **Every mailbox declares its bound and overflow policy at the construction
   site.** Bounded or unbounded is a decision, not a default, and the
   rationale lives next to the `mpsc::channel`/`unbounded` call (full table:
   `docs/channels.md` §2). The template is the `DirectoryRefresher`
   (`fp-p2p/src/directory.rs:265-294`): capacity 4, `try_send`,
   re-offer-on-next-poll, all stated on the type. The deliberate unbounded
   cases carry their rationale too — e.g. the per-round gather inboxes
   (`fp-p2p/src/eval.rs:339`), where a bounded inbox would let a flooding
   peer evict honest shards below `need` (a liveness DoS).

3. **`select_biased!` with the bias order justified in a comment.** Every
   biased select states why its first branch is first and why it cannot
   starve the rest:
   - `eval_serve` (`fp-p2p/src/eval.rs:221`): control first so a
     just-installed generation is visible to the next round; every control
     arm is O(1) with no await, and a closed fused stream is skipped.
   - `directory_serve_refreshing` (`fp-p2p/src/directory.rs:336`): refresh
     first so a just-finalized generation is installed before the next query
     is answered.
   - `keyring_reader` (`fp-consensus/src/keyring.rs:125`): inbox-swap first
     so a new round's inbox is installed before its own traffic.
   - `gather` (`fp-p2p/src/gateway.rs:209`): deadline-bounded shard drain.

   Plain `futures::select!` is a deviation that needs a written
   justification: the DKG phase loops (`fp-p2p/src/dkg.rs:287,383,585,673`)
   are deadline-bounded gathers where no branch may be preferred (two message
   kinds interleave and a closed channel must not end the phase);
   `agreement.rs:89`, `client.rs:136` and `directory.rs:461` are
   two-branch deadline-vs-receive selects where bias is immaterial. The
   consensus actors use commonware's `select_loop!`
   (`fp-consensus/src/marshal.rs:605,890`), which owns the
   shutdown-vs-mailbox discipline.

4. **Target shape: `<name>/{actor.rs, ingress.rs}` with struct actors.**
   `ingress.rs` holds the message enum (`<Name>Message`) and the cloneable
   typed sender (`<Name>Mailbox`), each method rustdoc'd, the channel
   constructor stating bound + overflow policy on the type. `actor.rs` holds
   `struct <Name>Actor` — commonware/alto shape: `Actor::new(ctx, Config) ->
   (Self, Mailbox)`, `actor.start(deps) -> Handle`, the loop a method,
   helpers methods. Exactly **one spawn entry point per subsystem**
   (`start`), which constructs its own internal channels and consumes a
   config struct, not a dozen positional args. Today zero modules match the
   file shape (the refactoring plan's Phase 2 does the packing); the rows
   below record how far each actor is from it.

5. **Pure decisions out of I/O loops.** Trigger math, boundary math and
   protocol rules live in table-tested pure functions the loop calls:
   `light_sync::{sync_targets, should_install, retirees}`
   (`bin/src/light_sync.rs:26,37,42`), `in_window_epochs` /
   `partition_boot_epochs` (`bin/src/bin/node-full.rs:429,446`),
   `FsStore::{select_block_commands, idle_pace}` (pure over `&self`),
   `first_height_of_day` (`fp-consensus/src/keyring.rs:246`),
   `begin_round`/`apply_verdicts` (`fp-p2p/src/eval.rs:138,174`).

6. **No free module-level functions.** Everything packs into a **trait**
   (when it is a seam: `OprfBackend`, `DedupBackend`, `DkgAgreement`), a
   **composition type** (when it is wiring or a multi-step procedure), an
   **actor** (when it owns a loop), or an **associated fn/method of the type
   it operates on** (when it is pure logic). Exempt: `fp-core` crypto leaf
   fns and `fp-canonical`'s spec-frozen encoders, where wire/spec identity
   outranks the packing rule. Baseline is 66 free `pub fn`s; the packing is
   Phase-2 work, tracked in the refactoring plan §3.4.

## 2. Actor inventory

Compliance is measured against rules 1–5 (rule 4's file shape is uniformly
pending, so a row says "shape:" for its distance from the struct-actor form).

| actor | site | verdict |
|---|---|---|
| **Evaluate actor** (`eval_serve`) | `fp-p2p/src/eval.rs:185`, spawned by `eval_spawn` (`:434`) | **The house exemplar for loop discipline.** Single owner of the p2p receiver, `FpNode` share ring, `epoch → generation → view` map, rid table, rid counter; `select_biased!` with written starvation analysis; every CPU-bound step offloaded (`.shared(true)`); drop-based round cleanup; rid allocated inside the actor makes registered-before-fan-out structural. Deviating on shape: a free async fn, not a struct actor; protocol (`EvalControl`, `:74`) + two handles (`EvalMailbox` `:488`, `CombineHandle` `:532`) + a frontdoor backend (`DirectGateway` `:591`) share one file; the erased-share channel is built by its callers instead of inside the subsystem; 12 positional args (`#[allow(too_many_arguments)]`). |
| **FsStore** (front consensus actor) | `fp-consensus/src/marshal.rs:724`, `new` `:752`, loop `:881` | Closest to the target shape: a struct actor with `new(ctx, state, genesis) -> (Self, FsHandle)` and `start() -> Handle`; sole owner of the mempool + waiters; `select_loop!` over mailbox + applier reports. Deviating: `FsApplier` is constructed inside `FsStore::new` and spawned invisibly on the first line of `run` (`:884`) — a hidden second spawn; `FsHandle` (`:316`) is triple-role (Simplex `Application` + marshal `Reporter` + query surface); message enum and handle are file-inline, not an ingress module. |
| **FsApplier** | `fp-consensus/src/marshal.rs:592`, loop `:604` | Compliant loop: sole owner of `FsState`, FIFO drain keeps applies in finalization order and reads consistent; halt-never-fork on storage faults (drops the marshal ack un-acknowledged). Deviating on shape: private, spawned by `FsStore` rather than listed by the engine's `start` among its handles. |
| **Directory server** (`directory_serve_refreshing`) | `fp-p2p/src/directory.rs:325` | Compliant on state + select: owns the served snapshot alone, swaps it on refresh, bias justified. Its inbox is the model bounded mailbox (`DirectoryRefresher`, `:272`). Deviating on shape: a caller-spawned free async fn — node-full wraps it in an anonymous poll bridge (`node-full.rs:632`) that waits for boot Finalizes and feeds refreshes; target is `DirectoryServerActor::start` owning its spawn. |
| **Directory client** | `fp-p2p/src/directory.rs:376`, actor `:418` | Compliant spawn shape: `DirectoryClient::start` returns the cloneable handle, the actor owns the `(sender, receiver)` pair and serves lookups serially (the old channel-`Mutex` serialization expressed as an actor). Deviating: the protocol is a tuple alias (`FetchRequest`, `:365`), not a named message enum. |
| **Gateway client** | `fp-p2p/src/client.rs:40`, actor `:80` | Same compliant shape as the directory client. Deviating: tuple-alias protocol (`CombineRequest`, `:25`); single-epoch pinned by its own TODO; the whole remote-`"C"` topology is test-support (kept for wire-path coverage, plan §3.3). |
| **DKG reader + ceremony** (`dkg_reader`, `dkg_run`) | `fp-p2p/src/dkg.rs:199`, `:702` | Deviating — the last hand-rolled corner: `dkg_run` is a procedure that spawns its own reader; the ingress is a six-sender demux struct (`DkgDemux`, `:156`) instead of one typed mailbox; framing is 1-byte tags + a manual `frame()` helper (`:145`) where `frame.rs`/`directory.rs` already use commonware-codec enums; phase loops use unbiased `select!` (justified — see rule 3). Compliant on substance: unbounded demux channels are deliberate out-of-phase buffering, deadlines bound every phase, fresh dealer randomness per attempt. Target: a `Ceremony` type with phases as methods (plan §3.4). |
| **Keyring reader** | `fp-consensus/src/keyring.rs:117` | Compliant loop (bias justified; stray inter-round traffic deliberately dropped). Deviating: a free fn whose spawn handle is dropped inside `KeyringDkgChannel::new` (`:159`) — the plan retains the handle when it moves to `keyring/channel.rs`. |
| **Keyring driver** (`run_keyring_driver`) | `fp-consensus/src/keyring.rs:264` | Compliant on substance: owns its chains/cursor state, communicates only over channels, strictly one serialized round per height ping, height-pure triggers, crypto offloaded `.shared(true)`. Deviating: a free async fn spawned by the binary (`node-full.rs:226`); `KeyringParams` (`:187`) packs the statics but the fn still takes 7 args; it drives fp-p2p directly (`EvalMailbox`, `dkg_run`) — the cross-crate coupling the `GenerationSink`/`DkgRound` seams remove (plan §3.5). |
| **bin bridges** (node-full) | destruction-ack forwarder `node-full.rs:756`; lifecycle bridge `:772`; directory poll bridge `:632` | Deviating by design debt: three anonymous closure actors inside the binary. The forwarder is a trivial pipe (erased-share feed → `FsCommand::DestructionAck`). The lifecycle bridge carries real S4 policy inline (whole-map verdicts per ping, retire-once tracking, share-erasure ordering) — flagged to become a named actor in the engine layer. |
| **Light directory sync** (`run_directory_sync`) | `bin/src/light_sync.rs:51`, spawned `node-light.rs:239` | Compliant with the pure-decisions rule: the actor body lives in the lib crate (so the deterministic-runtime test drives the exact production code) and its three rules are pure functions. Deliberately a fixed-period poll loop — see §3. |
| **Light drain sinks** (×5) | `node-light.rs:137-148` | Trivial by design: no-op `while recv()` loops whose only job is keeping channels 5–9 registered (an unregistered channel tears down the whole connection — `docs/channels.md` §1). Nothing to converge. |

Request-scoped tasks — `combine_round` (`fp-p2p/src/eval.rs`), the per-round
`gather`, per-`"Q"` evaluate offloads — are not actors: they own no long-lived
state, are bounded by a round timeout, and clean up by drop.

## 3. Deliberately NOT actors

Written down so a future contributor does not "fix" them:

- **fp-state (the whole crate).** Passive by design: a pure state-machine +
  store layer (`FsState`, `DedupState`, `ManagementState`) driven
  synchronously by its owning actor (`FsApplier`). It contains no channel and
  no spawn, and must stay that way — adding a channel inside fp-state would
  create a second owner for state that `FsApplier` already owns exclusively.
- **gRPC handlers.** Task-per-request behind trait seams (`OprfBackend`,
  `DedupBackend`) is the correct edge shape; the serialization points are the
  actors behind the seams (`fp_grpc::serve`/`serve_compute`,
  `crates/fp-grpc/src/server.rs:35,49`; adapters `bin/src/fs_adapter.rs:14`,
  `DirectGateway`).
- **FpNode** (`crates/fp-node/src/node.rs:63`). A pure synchronous keyring
  state machine, owned by the Evaluate actor and mutated only on its loop.
- **The light node's directory poller.** A fixed-period poll loop
  (`directory_refresh_secs`, default 30 s) is fine at that cadence; its
  decision rules are already extracted pure (`light_sync.rs:26-44`).
- **The per-round gather/combine tasks.** Request-scoped, drop-cleaned; an
  actor per round would add lifecycle for no ownership gain.
