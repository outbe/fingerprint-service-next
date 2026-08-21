# Actor convention

The house rules for concurrency in this repo, and the current actor inventory
measured against them. Companion to `docs/channels.md` (the channel registry).
Line references are a snapshot of branch `refactor/phase-6-seams-channel-merge`
(2026-08-04); symbols are the stable anchor if lines drift.

## 1. The rules

1. **Single-owner actor, never `Arc<Mutex>`.** All mutable state has exactly
   one owner: an actor that holds it and a mailbox others talk to it through.
   Production `Arc<Mutex>` count is **zero** (so is `Arc<dyn Fn>`/`Box<dyn
   Fn>`); the only grep hits are test-only code and rustdoc mentions. Where a
   `Mutex` once serialized a resource, the shape is now "actor owns the
   `(sender, receiver)` pair, callers await a oneshot" — see
   `GatewayClient` (`fp-p2p/src/client.rs:46`) and `DirectoryClient`
   (`fp-p2p/src/directory/ingress.rs:302`), both of which say so in their rustdoc.

2. **Every mailbox declares its bound and overflow policy at the construction
   site.** Bounded or unbounded is a decision, not a default, and the
   rationale lives next to the `mpsc::channel`/`unbounded` call (full table:
   `docs/channels.md` §2). The template is the `DirectoryRefresher`
   (`fp-p2p/src/directory/ingress.rs:255-282`): capacity 4, `try_send`,
   re-offer-on-next-poll, all stated on the type. The deliberate unbounded
   cases carry their rationale too — e.g. the per-round gather inboxes
   (`fp-p2p/src/eval/actor.rs:362`), where a bounded inbox would let a flooding
   peer evict honest shards below `need` (a liveness DoS).

3. **`select_biased!` with the bias order justified in a comment.** Every
   biased select states why its first branch is first and why it cannot
   starve the rest:
   - `EvalActor::run` (`fp-p2p/src/eval/actor.rs:242`): control first so a
     just-installed generation is visible to the next round; every control
     arm is O(1) with no await, and a closed fused stream is skipped.
   - `DirectoryServer::run` (`fp-p2p/src/directory/actor.rs:79`): refresh
     first so a just-finalized generation is installed before the next query
     is answered.
   - `keyring_reader` (`fp-consensus/src/keyring/channel.rs:137`): inbox-swap
     first so a new round's inbox is installed before its own traffic.
   - `GatherRound::run` (`fp-p2p/src/gather.rs:232`): deadline-bounded shard
     drain.

   Plain `futures::select!` is a deviation that needs a written
   justification: the DKG phase loops (`fp-p2p/src/dkg/phases.rs:78,173,375,463`)
   are deadline-bounded gathers where no branch may be preferred (two message
   kinds interleave and a closed channel must not end the phase);
   `agreement.rs:89`, `client.rs:142` and `directory/ingress.rs:386` are
   two-branch deadline-vs-receive selects where bias is immaterial. The
   consensus actors use commonware's `select_loop!`
   (`fp-consensus/src/fs_store/actor.rs:169`, `fs_store/applier.rs:144`),
   which owns the shutdown-vs-mailbox discipline.

4. **Target shape: `<name>/{actor.rs, ingress.rs}` with struct actors.**
   `ingress.rs` holds the message enum (`<Name>Message`) and the cloneable
   typed sender (`<Name>Mailbox`), each method rustdoc'd, the channel
   constructor stating bound + overflow policy on the type. `actor.rs` holds
   `struct <Name>Actor` — commonware/alto shape: `Actor::new(ctx, Config) ->
   (Self, Mailbox)`, `actor.start(deps) -> Handle`, the loop a method,
   helpers methods. Exactly **one spawn entry point per subsystem**
   (`start`), which constructs its own internal channels and consumes a
   config struct, not a dozen positional args. Phase 2 landed the file shape
   (`eval/`, `directory/`, `dkg/`, `fs_store/`, `keyring/` are split into
   `{actor, ingress}`-style modules and the free entry fns are packed into
   `EvalActor`/`Ceremony`/`KeyringDriver`/`DirectoryServer`/`GatherRound`);
   Phase 3 landed the config structs (`EvalConfig`, `FsEngineConfig` +
   `FsEngineTuning`) and the in-`start` channel construction (the erased-share
   feed is built inside `EvalActor::start`, receiver returned) — the rows
   below record each actor's remaining distance.

5. **Pure decisions out of I/O loops.** Trigger math, boundary math and
   protocol rules live in table-tested pure functions the loop calls:
   `light_sync::{sync_targets, should_install, retirees, boot_probe_targets}`
   (`bin/src/light_sync.rs`), `schedule::{boot_epochs,
   partition_boot_epochs, first_height_of_day}`
   (`fp-consensus/src/keyring/schedule.rs` — the boot math moved there from
   node-full in Phase 4, with the driver's boot rounds),
   `fs_store::policy::{select_block_commands, idle_pace}` (pure free fns —
   `fp-consensus/src/fs_store/policy.rs:64,97`; the `FsStore` methods are thin
   wrappers that feed the mempool/budget and the clock read),
   `EvalActor::{begin_round, apply_verdicts}` (`fp-p2p/src/eval/actor.rs:93,129`),
   and the P2 share-durability rules in `bin/src/boot.rs` —
   `BootPlan::decide`/`BootDecision::decide` (the share-vs-directory boot
   decision: rejoin / fresh DKG / halt-rather-than-guess, `Engine::full` calls
   it once at phase 3b) and `Expiry::expiry_action` (the S4
   disk-erase-BEFORE-memory ordering + failed-erase-withholds-verdict rule the
   `LifecycleBridge` loop routes every verdict map through, tested against the
   real filesystem with a call recorder).

6. **No free module-level functions.** Everything packs into a **trait**
   (when it is a seam: `OprfBackend`, `DedupBackend`, `DkgAgreement`,
   `GenerationSink`, `DkgRound`, `fp_p2p::ShareStore`), a
   **composition type** (when it is wiring or a multi-step procedure), an
   **actor** (when it owns a loop), or an **associated fn/method of the type
   it operates on** (when it is pure logic). Exempt: `fp-core` crypto leaf
   fns and `fp-canonical`'s spec-frozen encoders, where wire/spec identity
   outranks the packing rule. Baseline was 66 free `pub fn`s; Phase 2 packed
   the actor subsystems (`eval_spawn`/`dkg_run`/`run_keyring_driver`/
   `directory_serve*`/`gather` are gone); Phase 3 packed the config-default
   free fns into private associated fns of their config structs (fp-config's
   `DedupConfig`/`FingerprintConfig`/`LogConfig`, bin's `CommitteeConfig`/
   `MeshConfig`); Phase 4 packed the binaries' wiring fns into the `Engine`
   composition type (`bin/src/engine/wiring.rs`) — `run_boot_dkg`/
   `submit_gen0_finalize` dissolved into the keyring driver, the boot math
   moved to `keyring/schedule.rs`, and the old `spawn_eval_plane`'s
   `too_many_arguments` allow died with the fn; the remaining families
   (mesh/keyfile, `fp_grpc::serve*`, oprf blinder) ride later phases, tracked
   in the refactoring plan §3.4. The sequential boot itself has since become the
   typestate chain in `bin/src/engine/lifecycle.rs` (`docs/engine-state-machine.md`):
   one state vocabulary — `Configured → Resolved → PeerUp → FsRecovered → BootDecided →
   EvalPlaneUp → KeyringDriving → BootComplete → Serving` — with wiring.rs keeping only
   the `Engine` facade and the bridge actors. `bin/src/sharefile.rs` (P2) keeps a small
   free-fn read surface deliberately (`load_epoch`/`list_shares`/
   `delete_epoch`/…): its only callers are `crate::boot`'s pure decision rules
   and the `ShareDisk` impl, the writes are packed behind
   `ShareFileStore`/`fp_p2p::ShareStore`, and the module doc states the
   security contract those functions share.

   The `fp_p2p::ShareStore` seam deserves its own note: it is the DKG
   ceremony's **required** durability seam (a generic `store` field on
   `Ceremony`, static dispatch like the driver's other seams), and the
   **ceremony is the one owner of durability** — `Ceremony::run` itself
   persists the round's dealer-log transcripts (before any qualified set is
   proposed, and on pinned-log fetch receipt, so a pinned agreement (S6) is
   completable from disk on every retry) and the completed `(share, output)`
   before it returns; `bin`'s `CeremonyRound` adapter only supplies the
   `ShareFileStore` + retention window and never persists anything itself.
   Transcripts are broadcast material (no zeroizing, unlike the share
   record) but keep the full file discipline (0600-at-open, gate-before-read,
   atomic tmp+fsync+rename), and they retire with their **epoch** through
   the same `delete_epoch` sweep the S4 expiry erase already drives (a
   round id packs its epoch in the high 32 bits) — never with a round: the
   ceremony never calls `prune_round`.

## 2. Actor inventory

Compliance is measured against rules 1–5 (rule 4's file shape is uniformly
pending, so a row says "shape:" for its distance from the struct-actor form).

| actor | site | verdict |
|---|---|---|
| **Evaluate actor** (`EvalActor`) | `fp-p2p/src/eval/actor.rs:46`, started by `EvalActor::start` (`:149`), loop `run` (`:207`) | **The house exemplar for loop discipline.** Single owner of the p2p receiver, `FpNode` share ring, `epoch → generation → view` map, rid table, rid counter; `select_biased!` with written starvation analysis; every CPU-bound step offloaded (`.shared(true)`); drop-based round cleanup; rid allocated inside the actor makes registered-before-fan-out structural. Phase 2 landed the shape: a struct actor over `eval/{actor,ingress}.rs`; protocol (`EvalMessage`, `eval/ingress.rs:58`) + two handles (`EvalMailbox` `:119`, `CombineHandle` `:164`) in the ingress module; the frontdoor backend moved to `frontdoor.rs` (`DirectGateway`, `:27`). Phase 3 closed the row's remaining distance: `start(ctx, EvalConfig)` (the `too_many_arguments` allow is gone) and the erased-share channel is constructed inside `start`, its receiver returned to the caller. |
| **FsStore** (front consensus actor) | `fp-consensus/src/fs_store/actor.rs:46`, `new` `:79`, loop `:163` | Matches the target shape: a struct actor with `new(ctx, applier, from_applier, genesis) -> (Self, FsMailbox)` and `start() -> Handle`; sole owner of the mempool + waiters; `select_loop!` over mailbox + applier reports; message enum + mailbox live in `fs_store/ingress.rs`, block policy in `fs_store/policy.rs`. The old hidden `FsApplier` spawn is gone — the applier is constructed in `FsEngine::new` and spawned by `FsEngine::start` as the last listed handle. Remaining: `FsMailbox` (`ingress.rs:128`) is triple-role (Simplex `Application` + marshal `Reporter` + query surface). |
| **FsApplier** | `fp-consensus/src/fs_store/applier.rs:127`, loop `:151` | Compliant loop: sole owner of `FsState`, FIFO drain keeps applies in finalization order and reads consistent; halt-never-fork on storage faults (drops the marshal ack un-acknowledged). Shape resolved in Phase 2: constructed in `FsEngine::new` and listed by `FsEngine::start` among its handles. Phase 7 added the `PoolSum` per-pool read beside `CommittedRoot` (operator/test/future-attestation surface; the seal sum + count bindings run inside its one `FsState::apply_block` fold, never through the read). |
| **Directory server** (`DirectoryServer`) | `fp-p2p/src/directory/actor.rs:27`, `start` `:43`, loop `:79` | Compliant on state + select: owns the served snapshot alone, swaps it on refresh, bias justified. Its inbox is the model bounded mailbox (`DirectoryRefresher`, `directory/ingress.rs:262`). `DirectoryServer::start` now owns its spawn (Phase 2), and the poll bridge that waits for boot Finalizes and feeds refreshes is the NAMED `DirectoryServerBridge` (`bin/src/engine/wiring.rs`, Phase 4) — its expected-epoch list comes from `schedule::boot_epochs`, computed by the engine. |
| **Directory client** | `fp-p2p/src/directory/ingress.rs:302`, actor `:343` | Compliant spawn shape: `DirectoryClient::start` returns the cloneable handle, the actor owns the `(sender, receiver)` pair and serves lookups serially (the old channel-`Mutex` serialization expressed as an actor). The tuple-alias protocol became a named enum in Phase 2 (`DirectoryMessage::Fetch`, `:285`). |
| **Gateway client** | `fp-p2p/src/client.rs:46`, actor `:86` | Same compliant shape as the directory client; the tuple alias became `FrontdoorMessage::Combine` (`client.rs:25`) in Phase 2. Remaining: single-epoch pinned by its own TODO; the whole remote-`"C"` topology is test-support (kept for wire-path coverage, plan §3.3). |
| **DKG reader + ceremony** (`dkg_reader`, `Ceremony`) | `fp-p2p/src/dkg/ceremony.rs:113`, `:164` | Phase 2 packed `dkg_run` into the `Ceremony` type (fields = the round's inputs, one `run()`), with the phases as `pub(super)` fns in `dkg/phases.rs` and framing in `dkg/frame.rs`. Phase 3 landed the `DkgFrame` codec enum (`frame.rs:57`): the hand-rolled `frame()` helper + inline tag literals are gone from production (the helper survives only as the golden-vector fixture in `frame.rs`'s tests), and `dkg_reader` demuxes on the decoded variant — byte-identical framing, pinned by those vectors. Still hand-rolled inside: the ingress is a six-sender demux struct (`DkgDemux`, `ceremony.rs:69`) instead of one typed mailbox; phase loops use unbiased `select!` (justified — see rule 3). Compliant on substance: unbounded demux channels are deliberate out-of-phase buffering, deadlines bound every phase, fresh dealer randomness per attempt. Durability is structural: the required generic `store: ShareStore` field (see rule 6's seam note) is written by `run()` itself — pinned dealer-log transcripts at the propose/fetch points, the completed share before return — so no round and no key material exists without persistence, and a pinned round retries from disk. |
| **Keyring reader** | `fp-consensus/src/keyring/channel.rs:149` | Compliant loop (bias justified). Stray inter-round traffic — any frame whose 8-byte `key_round` tag names a round we are not running, including the just-completed round once its ceremony dropped the `RoundReceiver` — is offered to the `StrayFetchResponder` seam (`keyring/seam.rs`) before being dropped: `Some(reply)` is unicast back re-tagged over the same channel (existing frame bytes, no new kinds), so a lone straggler retrying a pinned round fetches its durable transcripts from peers whose ceremonies have long returned. The reader stays dumb — the responder impl (production: `StrayTranscriptServer`, `bin/src/keyring_adapter.rs`, over the same `ShareFileStore` the ceremonies persist through) decides fetch-shapedness before any disk read, and the DKG channel's ingress quota (1024/s per peer) bounds the consult rate. Deviating: a free fn whose spawn handle is dropped inside `KeyringDkgChannel::new` (`channel.rs:238`) — handle retention is still open. |
| **Keyring driver** (`KeyringDriver`) | `fp-consensus/src/keyring/driver.rs`, `run` | Compliant on substance: owns its chains/cursor state, communicates only over channels, strictly one serialized round per height ping, height-pure triggers, crypto offloaded `.shared(true)` behind the round seam; trigger math extracted to `keyring/schedule.rs` (Phase 2). Phase 4: it also owns the gen-0 **boot rounds** (`BootParams` — height-anchored, retryable, fail-safe; the full-committee agreement gate + live-edge ping drain are boot-only). Phase 6: it owns exactly ONE DKG channel (id 0 — the 0+10 merge; every ceremony rides its `KeyringDkgChannel` with per-round `key_round` frame tagging) and is **generic over the §3.5 seams** — `G: GenerationSink` (key-material plane) + `D: DkgRound` (ceremony executor) + `F: StrayFetchResponder` (the reader's stray-round transcript server; defaults to the no-op `()`), all defined in `keyring/seam.rs` — so fp-consensus carries **no fp-p2p dependency** (fp-p2p is dev-dependencies only, for the live tests' adapters in `tests/common`); production adapters are bin's `EvalSink`/`CeremonyRound`/`StrayTranscriptServer` (`bin/src/keyring_adapter.rs`). Deviating: spawned by the engine (`bin/src/engine/wiring.rs`) rather than owning its spawn; `KeyringParams` packs the statics but the struct still carries wiring fields. |
| **engine bridges** (named, Phase 4) | `DestructionAckForwarder`, `LifecycleBridge`, `DirectoryServerBridge` — all `bin/src/engine/wiring.rs`, spawned by the `Engine` | Convention-compliant: the three former anonymous closure actors are named structs with owned state and a `run` method. The forwarder is a trivial pipe (erased-share feed → `FsCommand::DestructionAck`). The lifecycle bridge routes every whole-map verdict through `boot::Expiry::expiry_action` (P2, landed): on `Expired` the epoch's persisted share files are deleted from DISK first, then the view retire + share-erasing forward flow through the `StatusSink` seam (`impl StatusSink for EvalMailbox`, `bin/src/boot.rs` — the orphan-rule home); a failed disk erase withholds that epoch's verdict for the tick and retries on the next ping. The `Expiry` value (one-shot erase + retire-once sets) is single-owned by the bridge loop; the ordering itself is a pure, recorder-tested rule (rule 5). |
| **Light directory sync** (`run_directory_sync`) | `bin/src/light_sync.rs`, spawned by `Engine::run_light` (`bin/src/engine/wiring.rs`) | Compliant with the pure-decisions rule: the actor body lives in the lib crate (so the deterministic-runtime test drives the exact production code) and its three rules are pure functions; the boot fetch/probe steps (`fetch_until`, `boot_probe`) moved beside it in Phase 4, tested the same way. Deliberately a fixed-period poll loop — see §3. |
| **Light drain sinks** (×5) | `drain_fs_plane` (`bin/src/engine/channels.rs`) | Trivial by design: no-op `while recv()` loops whose only job is keeping channels 3–7 registered (an unregistered channel tears down the whole connection — `docs/channels.md` §1). One shared fn now — the hand-copied quota/id table in `node-light` is gone. |
| **Consensus rotor** (`Rotor`) | `fp-consensus/src/rotation.rs`, spawned by `FsEngine::start` after buffer → marshal → application | The per-epoch Simplex lifecycle (unified-plane §5 step 7): owns the three mux handles + the vote muxer's backup receiver and every epoch-independent Simplex ingredient; loops locate (epoch + floor from marshal's finalized tip) → register per-epoch subchannels → spawn the epoch's Simplex instance (a supervised child, so aborting the rotor or the instance cascades) → tick until the boundary finalizes → abort + rotate, pruning the retired voter journal with one rotation of grace. Backup traffic on a higher subchannel triggers the rate-limited `hint_finalized` catch-up. Explicit `select!` (shutdown / tick / backup) rather than `select_loop!` — the wait is condition-driven, not mailbox-driven; bias order is shutdown-first, stated in code. |
| **Channel muxer tasks** (×3) | `Muxer::run` wrappers in `FsEngine::start` (vote/cert/resolver) | Upstream `commonware_p2p::utils::mux::Muxer` demux loops (routing table single-owned inside the muxer; registration over a control channel). Trivial wrappers spawned so their handles land in the engine's `Vec<Handle<()>>` alongside the other components. |

Request-scoped tasks — `EvalActor::combine_round` (`fp-p2p/src/eval/actor.rs`),
the per-round `GatherRound::run` (`fp-p2p/src/gather.rs`), per-`"Q"` evaluate
offloads — are not actors: they own no long-lived state, are bounded by a
round timeout, and clean up by drop.

## 3. Deliberately NOT actors

Written down so a future contributor does not "fix" them:

- **fp-state (the whole crate).** Passive by design: a pure state-machine +
  store layer (`FsState`, `DedupState`, `ManagementState`) driven
  synchronously by its owning actor (`FsApplier`). It contains no channel and
  no spawn, and must stay that way — adding a channel inside fp-state would
  create a second owner for state that `FsApplier` already owns exclusively.
- **gRPC handlers.** Task-per-request behind trait seams (`OprfBackend`,
  `DedupBackend` — both defined in fp-grpc beside their consumers, so the
  transport crate depends only on type crates) is the correct edge shape; the
  serialization points are the actors behind the seams
  (`fp_grpc::serve`/`serve_compute`, `crates/fp-grpc/src/server.rs:35,49`;
  adapters `bin/src/fs_adapter.rs` over `FsMailbox` and
  `bin/src/oprf_adapter.rs` over `DirectGateway`'s inherent
  `fingerprint_batch`).
- **FpNode** (`crates/fp-node/src/node.rs:63`). A pure synchronous keyring
  state machine, owned by the Evaluate actor and mutated only on its loop.
- **The light node's directory poller.** A fixed-period poll loop
  (`directory_refresh_secs`, default 30 s) is fine at that cadence; its
  decision rules are already extracted pure (`light_sync.rs:26-44`).
- **The per-round gather/combine tasks.** Request-scoped, drop-cleaned; an
  actor per round would add lifecycle for no ownership gain.
