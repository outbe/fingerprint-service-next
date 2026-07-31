# fp-consensus

> The always-on **unified FS consensus plane**: one commonware Simplex + `marshal` engine per node that totally-orders both the dedup mutations and the committee/key-lifecycle over a single log.

`Fs*` here is the **Fingerprint Service** (not a file system). Each node runs exactly ONE always-on Simplex chain whose blocks carry an inline `FsCommand` stream over the **union command set** — the dedup mutations (`ClaimBatch` / `Seal` / `Evict`) *and* the DKG-agreement + epoch lifecycle (`AgreeQualifiedLogs` / `Finalize` / `DestructionAck`) — driving one [`fp_state::fs::FsState`](../fp-state) (the mgmt directory + the dedup freezer store). There is no separate mgmt-plane consensus: both planes ride the same replicated total order, so a claim and an epoch finalization interleave deterministically on every replica. Fault model is N3f1 (quorum `t`: n=5→4, n=4→3).

The plane is *always on*: an idle cluster paces at most one empty heartbeat block per interval, and a live claim rides the next block. See `docs/unified-plane-architecture.md`.

## Modules & key types

| Item | Role |
|---|---|
| `block::FsBlock` | The inline-command consensus block: carries its `Vec<FsCommand>` and its embedded proposal context inline so commands disseminate over the wire. Impls commonware `Block` / `CertifiableBlock` / `Codec` (+ manual `Clone`/`Digestible`/`Heightable`); the digest binds every field. Decode is DoS-bounded by `MAX_COMMANDS_PER_BLOCK`. |
| `marshal::FsStore` / `FsHandle` / `FsApplier` / `FsEngine` | The live engine. `FsStore` is the front actor (pending mempool + sync claim/seal waiters + applied-height subscriptions). `FsHandle` is its cloneable mailbox — the Simplex `Application`, the marshal `Reporter`, and the submit/claim/seal/agree/query surface. `FsApplier` is a separate ordered task that is the **sole owner of `FsState`**. `FsEngine::new`/`start` assembles the `Deferred`/`Marshaled` automaton + `marshal::Actor` + `buffered` broadcast + `resolver` backfill + the Simplex `Engine`. |
| `agreement::FsConsensusAgreement` | The consensus-backed impl of `fp_state::management::DkgAgreement` over the one log: submit `AgreeQualifiedLogs{round}`, then await the finalized canonical qualified-log set via `FsHandle::dkg_qualified`, bounded by a retryable outer `Timeout`. |
| `reshare` | The proactive-reshare driver (`run_reshare_driver`): on each applied-height ping, when a new `R`-block boundary is due, runs one serialized reshare round that advances generation `g → g+1` (same `k_e`/`PK_e`/`F`, refreshed shares) over the same always-on engine. |

## Design notes

- **One unified log orders both planes.** A single Simplex chain totally-orders `ClaimBatch`/`Seal`/`Evict` alongside `AgreeQualifiedLogs`/`Finalize`/`DestructionAck`; `FsState::apply` routes each command to the dedup or mgmt half. `FsCommand` is not `Eq`/`Hash` (its `Sharing`/`QualifiedLogs` payloads aren't), so the mempool and sync-reply waiters are keyed by a **command-id** = `sha256(encode(cmd))`.
- **Front actor vs. decoupled applier.** Block apply was pulled off the front `FsStore` onto the ordered `FsApplier` task (the only holder of `FsState`), so a heavy per-block claim insert + storage `sync()` no longer stalls `Build`/`Submit`/`Claim` — the leader keeps proposing while a block applies. Determinism is unchanged: the same commands apply in the same finalization order; only *where* the work runs moved. The front prunes a finalized block's commands from the mempool immediately, then routes the heavy apply out; waiters/subscribers are served when the applier reports back.
- **Typed applier wiring.** The front holds an `ApplierMailbox` implementing a `StateMailbox` trait (an `apply` command + the state reads), not a raw channel + enum — the same seam pattern as `fp_state::dedup`'s `BucketAccumulator`, so the state backend is swappable/mockable.
- **Block-size cap to the p2p frame.** `build`'s `select_block_commands` drains the mempool only while the running encoded size stays under `MAX_BLOCK_BYTES` (`fp_types::MAX_MSG` minus a framing margin), leaving the remainder for the next block. Without it a burst of concurrent claims aggregates into one `> MAX_MSG` block that the authenticated-p2p layer rejects mid-broadcast — the throughput-load crash. At least one command is always taken so the head can't wedge.
- **Deferred automaton.** The automaton is `FsHandle` wrapped in `Deferred` (alto's `Marshaled`): `verify()` is a fast `true`, and marshal parks-on-miss and backfills the parent/height ancestry via the resolver instead of verifying inline. Payload validity is decided deterministically at apply time. The leader's consensus context is embedded in each block so `Deferred` can match it on recovery/certify.
- **⚠️ epoch=0 genesis gotcha.** The genesis anchor block, its fixed context, and the Simplex/marshal `Floor` are all pinned at `Epoch(0)` and must be byte-identical on every node — the genesis is never proposed/verified, so its digest is the shared floor.
- **Idle-pace throttle.** Empty heartbeat blocks are paced to at most one per `IDLE_PACE_INTERVAL`, measured as a *residual* from the last commit and computed off the propose critical path — a slow/loaded leader paces zero (never delayed), so the pace can't be spent against the followers' `leader_timeout` (the old fixed-700ms-in-`propose` view-change storm). Command-carrying blocks always pace zero.
- **DkgAgreement seam, no cross-dep.** The `DkgAgreement` *trait* lives in `fp-state`; this crate provides the consensus-backed *impl* (`FsConsensusAgreement`); `fp-p2p`'s `dkg_run` *consumes* the trait. `fp-p2p` does not depend on `fp-consensus` — the `reshare` driver passes the impl in — so there is no cycle.

## Dependencies & consumers

- **Depends on:** `fp-core` (suite/epoch types), `fp-state` (all state machines: mgmt + dedup + `fs`), `fp-types` (`MAX_MSG`, the single source of truth for the block-size cap), `fp-p2p` (`dkg_run` reshare mode and `EvalMailbox`, consumed only by `reshare`); `commonware-consensus` (Simplex + `marshal`), `commonware-broadcast` (`buffered` gossip), `commonware-resolver` (block backfill), `commonware-storage` (`immutable::Archive` freezer for finalizations + blocks), plus `commonware-cryptography`/`codec`/`runtime`/`p2p`/`parallel`/`actor`/`macros`/`utils`.
- **Used by:** the `node-full` binary in `bin/` (assembles `FsEngine`, spawns `run_reshare_driver`, and wraps `FsHandle` as a `DedupBackend` via `fs_adapter`); the crate's own live tests. (`node-light` is storage-less and reaches the committee through the directory client, so it does not run this engine.)

## Testing

Deterministic-runtime live tests over a **simulated** all-to-all p2p network (real Simplex vote/cert/resolver + marshal backfill/broadcast, in-process for CI speed):

- `tests/marshal_live.rs` — `live_marshal_fs_converges`: `N = 4` validators run real over-the-wire consensus; a first claim finalizes and applies on every node, a concurrent claim of the same `F` under a *different* cursor is resolved to a duplicate by the finalized order (cross-SRA dedup), a `Finalize` propagates to every replica's `epoch_status` read surface, and all nodes converge on a **byte-identical committed root**.
- `tests/reshare_live.rs` — `live_reshare_preserves_key_and_fingerprint` and `live_reshare_retains_non_default_n` (`N = 4`): stand up a faithful `node-full` slice per node (engine + real gen-0 DKG + the merged `eval_spawn` actor + reshare driver), drive past `R`-block boundaries, and assert the directory advances to generation 1+ with the **same `PK_e`** and the **same fingerprint `F`** (a `need = N` gather proves every node installed the new share), plus that only the last `keep = active_generations` generations are retained.
- Unit tests in `marshal.rs` (build/apply touches both halves; the block-size cap engages under a 40×1000-entry claim burst) and `block.rs` (codec round-trips + digest binds the command set).
