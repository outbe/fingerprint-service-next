# Unified FS Consensus Plane — Design

**Status:** implemented (as-built reference) · **Scope:** the FS node (Simplex instance #2) · **Supersedes:** the two-engine (mgmt + dedup) split

## 1. Summary

The FS node runs **one always-on ed25519 Simplex log** carrying a union command set: the DKG
*agreement* + epoch/committee lifecycle (formerly a transient management plane) and the dedup
Claim/Seal/Evict, over one committee, one set of identities, one p2p mesh. The DKG's *dealing*
(secret, interactive) and the *OPRF evaluation* stay off-log. The key lifecycle includes **proactive
resharing every `R` blocks** (refresh shares, keep `k_e`/`F` stable), which adds a per-generation
dimension (§3.7). The merge took the p2p channel ids in use from 11 to 9, and the refactor's
Phase 6 channel merge + renumber to the final **8 contiguous ids 0–7** (§5); two engines and two
apply loops became one, and the mgmt plane's nullification-recovery gap was removed — the one log
rides the commonware **marshal** (ordering, durability, dissemination, backfill).

## 2. As-built architecture

One always-on FS plane; DKG dealing and OPRF evaluation off-log.

- **Engine** — the `FsStore` actor + commonware marshal + Simplex
  (`crates/fp-consensus/src/fs_store/` + `engine.rs`), driven through the cloneable `FsMailbox`;
  booted *before* any ceremony and never aborted (`Engine::start_fs_engine`,
  `bin/src/engine/wiring.rs`). Signs under
  `FS_NAMESPACE` (`crates/fp-types/src/lib.rs:29`).
- **Command** — `FsCommand` (`crates/fp-state/src/fs/command.rs:35`): dedup `ClaimBatch`/`Seal`/
  `Evict` (tags 0–2) + committee `Finalize`/`DestructionAck`/`AgreeQualifiedLogs` (tags 3–5).
  The wire bytes are pinned by standalone golden hex vectors
  (`fs::command::tests::golden_vectors_pin_the_wire_bytes`) — the sole codec anchor.
- **Block** — `FsBlock` with inline `commands` (`crates/fp-consensus/src/block.rs:27`); the digest
  binds the full payload.
- **State** — `FsState` (`crates/fp-state/src/fs/state.rs:46`) composes the two halves as
  **private** fields behind a read facade (accessors like `directory()`/`committed_root()`;
  mutation only via `apply`/`apply_block`/`evict_expired`, durability only via `FsState::sync`):
  `ManagementState` (directory · acks · destroyed · dkg_agreements; in-memory, snapshotted into the
  dedup checkpoint sidecar on change and restored at boot) + `DedupState` (freezer bucket per
  fs-epoch · `SumAccumulator` · `committed_root`; on disk). One `apply(FsCommand, height)`
  dispatches by tag.
- **Off-log channels** — DKG dealing ch 0 (ONE channel for every ceremony — boot, rollover,
  reshare — with per-round `key_round` frame tagging), OPRF Evaluate ch 1, directory serving to
  light nodes ch 2; the FS Simplex + marshal uses ch 3–7 (§5).
- **Lifecycle wiring** — the DKG `Ceremony` agrees via `FsConsensusAgreement` over the `FsMailbox`
  (`crates/fp-consensus/src/agreement.rs`); the keyring driver
  (`crates/fp-consensus/src/keyring/`) schedules the gen-0 boot rounds AND rollover/reshare off
  finalized-height pings; the lifecycle bridge feeds whole-map directory verdicts to the eval
  keyring per ping (`LifecycleBridge`, `bin/src/engine/wiring.rs`).

## 3. Unified design

**One always-on Simplex log**, built by generalizing the **dedup marshal engine** to a union command
set. The mgmt engine, its body-relay, its `Finalizer`, and its 4 channels are deleted.

```mermaid
flowchart TB
  subgraph offlog["OFF-LOG"]
    DKG["dkg Ceremony — ch 0, every ceremony, key_round-tagged (dealing, secret shares)"]
    EVAL["OPRF Evaluate/Combine — ch 1 (pure compute)"]
  end

  subgraph fs["ONE FS plane — ALWAYS-ON"]
    ENG["start_fs_engine<br/>Simplex + commonware marshal<br/>(leader per view, quorum-certified)"]
    FCH["ch 3 vote · 4 cert · 5 resolver · 6 backfill · 7 broadcast"]
    BLK["FsBlock { parent, height, commands: Vec&lt;FsCommand&gt; }"]
    APPLY["apply(FsState, cmd, height) — deterministic reducer"]
    STATE["FsState<br/>directory + dkg_agreements (per-gen Y_i)<br/>freezer buckets + accumulator + committed_root"]
    ENG --- FCH
    ENG --> BLK --> APPLY --> STATE
  end

  DKG -- "agree(): submit AgreeQualifiedLogs" --> ENG
  STATE -. "canonical qualified set" .-> DKG
  DKG -- "install_epoch(secret s_e,i,gen) — OFF-log" --> EVAL
  STATE -- "apply_status: PK_e/status/Expired-erase → keyring (WIRED)" --> EVAL
  CLIENTS["clients: Claim/Seal (gRPC)"] -- "submit → await finalized outcome" --> ENG
```

### 3.1 One command — `FsCommand` (union of the two real enums)

```rust
enum FsCommand<S: FpSuite> {
    // ── committee / key lifecycle  (from mgmt Command<S>) ────────────────────────
    /// DKG *agreement* half: the canonical qualified-dealer-log set for a round.
    /// First finalized per round wins; a differing later one → DkgAgreementConflict.
    /// This is exactly what the Ceremony's DkgAgreement seam submits (initial DKG AND reshare).
    AgreeQualifiedLogs { round: u64, qualified: QualifiedLogs<S> },
    /// Publish an epoch/generation's PUBLIC key material once its round is agreed:
    /// PK_e + each Y_e,i (the OPRF lane) AND PK_att + each Y_att_e,i (the attestation
    /// lane, dealt as a second polynomial in the same ceremony) + members + window. A
    /// reshare Finalize carries the SAME PK_e and PK_att with the NEW generation's Y_i /
    /// Y_att_i (idempotent keys — no split-brain); a *different* PK_e or PK_att for an
    /// existing epoch → SplitBrain. Never a secret share.
    Finalize { epoch: u32, generation: u32, opens_day: u64, expires_day: u64,
               sharing: Sharing<S::Variant>,       // PK_e, Y_i
               att_sharing: Sharing<S::Variant>,   // PK_att, Y_att_i
               members: Vec<(u32, String, IdentityPublic<S>)> }, // (node_id, endpoint, p2p key)
    /// S4 key-erasure quorum: node_id confirms it destroyed s_e,i.
    DestructionAck { epoch: u32, node_id: u32 },
    // ── dedup ────────────────────────────────────────────────────────────────────
    ClaimBatch { fs_epoch: u32, claims: Vec<ClaimEntry> },       // ClaimEntry = f‖ctx (64B)
    Seal { ctx: LoaderContext, count: u64, f_fold: [u8;32] },  // only what the FS can check
    Evict { fs_epoch: u32 },
}
```

`FsCommand` gets **one fresh unified codec** over tags `0–5`: dedup keeps `0/1/2`; the mgmt commands are
**renumbered `0/1/2 → 3/4/5`**. This is a codec change (not a verbatim reuse of the mgmt codec), and it
is safe *because the mgmt plane is transient with no persisted log* — no old frame can mis-decode.
`Finalize` gains a `generation: u32` field for proactive resharing (§3.7); `generation = 0` is the
initial DKG.

### 3.2 One block — reuse `DedupBlock` (inline)

Keep the dedup block's **inline `commands`** (drop `CmdBlock`'s off-chain body relay). The mgmt commands
are small (`QualifiedLogs` ≈ n·64 B; `Finalize`'s `Sharing` ≈ (n+1)·96 B — ~KB for n=7), well under the
per-block bound already used for `ClaimBatch`. Rename `DedupBlock → FsBlock`; `compute_digest` already
binds the full inline payload, so no digest/relay change.

### 3.3 One state — `FsState` (merge the two reducers)

```rust
// crates/fp-state/src/fs/state.rs:46 — the two halves stay whole, composed as PRIVATE fields
// ("lenses"; readers go through the facade accessors, mutation through apply/apply_block):
struct FsState<S: FpSuite, E: StoreContext> {
    mgmt: ManagementState<S>,   // directory (epoch,gen → PK_e, Y_i, PK_att, Y_att_i, members, window) · acks · destroyed · dkg_agreements
    dedup: DedupState<S, E>,    // freezer claim/seal buckets (each with its SumAccumulator) · checkpoint metadata · applied_height
    mgmt_dirty: bool,           // mgmt half mutated since last commit → snapshot it (sidecar id 0)
    mgmt_written: bool,         // first sync always writes one, so a missing snapshot = lost partition
}
```

The `directory` has a generation axis: for a given `epoch`, `PK_e` is stable but each reshare
generation has its own `Y_i` set — it keeps the last **N** generations (§3.7). Beside the generations
it holds **one `EpochEntryRecord` per epoch**: the canonical entry (`version ‖ epoch ‖ PK_att ‖ dst ‖
start_wwd ‖ members_hash ‖ prev_hash`, `fp_core::epoch_entry`) built once from the epoch's first
finalized generation, and `sig_prev` — the epoch `e−1` committee's threshold signature over
`digest(entry(e))` with its attestation shares, stored once a `CertifyEpoch { epoch, signature }`
command applies and every replica has verified it under its own `PK_att(e−1)`. Entries and
signatures ride the management snapshot verbatim (format 3), so a restore never rebuilds a signed
entry from a pruned generation. The record is what `GetEpoch` and the seal responses serve; a
verifier walks the chain from epoch 0's `PK_att`. `apply(&mut self,
FsCommand, height)` is one match dispatching each tag to its half's reducer — both deterministic,
`BTreeMap`-based, and driven by `(height, day)` — the day derived once per block from its
consensus timestamp (`docs/consensus-time.md`):

```mermaid
flowchart LR
  cmd["FsCommand"] --> sw{tag}
  sw -->|AgreeQualifiedLogs| A["dkg_agreements[round] first-wins<br/>else DkgAgreementConflict"]
  sw -->|Finalize| F["directory.finalize_epoch epoch,gen<br/>SplitBrain on differing PK_e / PK_att<br/>gen 0 also builds the epoch's entry"]
  sw -->|CertifyEpoch| CE["verify sig under PK_att e-1 over digest entry e<br/>→ entries[e].sig_prev, first wins"]
  sw -->|DestructionAck| D["acks[epoch]+=id<br/>≥quorum → destroyed"]
  sw -->|ClaimBatch| C["per f: freezer.get →<br/>Claimed / Idempotent / Duplicate"]
  sw -->|Seal| S["seal_lookup → Sealed / SealConflict"]
  sw -->|Evict| E["is_expired? → freezer.destroy"]
  A & F & CE & D & C & S & E --> root["committed_root = Poseidon2 fold over live<br/>buckets, sorted by epoch (indep. of arrival order)"]
```

`ApplyError` keeps the two-tier discipline that already exists: `Rejected(DedupError | CommitteeError)`
= **deterministic** divergence signal (identical on every node); `Storage(String)` = **non-deterministic**
local fault → halt/retry, never fork.

### 3.4 One engine — `start_fs_engine`

Generalize `start_dedup_engine` from `DedupCommand`/`DedupState`/`DedupBlk` to `FsCommand`/`FsState`/
`FsBlock`. The marshal (Simplex + buffered broadcast + p2p backfill + 2× `immutable::Archive`),
park-on-miss `claim`/`seal` waiters, and the `verify()`-structural-only hook are all reused — they now
also carry the epoch/DKG commands. Delete `start_mgmt_engine`, `MgmtStore`, the body-relay task, and
`Finalizer` (the marshal supersedes it).

> **Trait bounds (as built):** the mempool and the claim/seal waiters key commands by a
> **command-id** = `sha256(encode(cmd))` rather than by the command value
> (`crates/fp-consensus/src/fs_store/mod.rs:55`), so `FsCommand` never needed `PartialEq/Eq/Hash`
> and the mgmt payloads (`Sharing`/`QualifiedLogs`) did not have to grow them.

### 3.5 The DKG dance (dealing off-log ↔ agreement on-log)

The only subtle part. The `Ceremony`'s `DkgAgreement::agree()` submits through the always-on `FsMailbox`
(`FsConsensusAgreement`, `crates/fp-consensus/src/agreement.rs`) — it submits `AgreeQualifiedLogs`
to the unified log and waits for it to finalize. The secret share never enters the log. **The FS log is booted before dealing begins and stays
up for the process lifetime** (see §5 step 2 — `agree()` blocks on finalization, so the engine must
already be live). The same dance runs for the initial DKG (`generation 0`) and for each proactive
reshare (`previous = Some(prior_output)`, `generation+1`, §3.7).

```mermaid
sequenceDiagram
  participant N as Node i (dkg Ceremony, ch 0)
  participant P as Peers (ch 0)
  participant L as FS Simplex log (marshal, already live)
  participant St as FsState.apply

  Note over N,P: round trigger — epoch boundary (7d) OR every R blocks (reshare)
  N->>P: P1 Deal · P2 Ack · P3 Log  (secret dealing, off-log)
  P-->>N: dealer logs
  N->>N: P4 keep non-equivocating dealers → mine : QualifiedLogs
  N->>L: P4.5 agree() → submit AgreeQualifiedLogs{round, mine}
  L->>St: finalize + apply → dkg_agreements[round] = canonical (first wins)
  St-->>N: canonical set (inspect dkg_qualified(round))
  N->>N: P5 finalize over EXACTLY canonical → PK_e + PK_att (stable), Y_i + Y_att_i (this gen), secret OPRF and attestation shares
  N->>L: Finalize{epoch, generation, sharing = PK_e + Y_i, att_sharing = PK_att + Y_att_i, members}
  N->>N: install_epoch(epoch, gen, both shares, Live)   [secret, OFF-log]
```

**Recovery edge (call it out, don't paper over):** a node that missed the *dealing* can read `PK_e`/`Y_i`
from the finalized `Finalize` command but has **no `s_e,i`** — it cannot serve that generation until it
obtains a share via a reshare round. Consensus can hand it the public key, never the secret share.

### 3.6 OPRF read path + the keyring bridge

The OPRF hot path is untouched: `FpNode.evaluate_wire` still reads its keyring and computes
`[s_e,i]·B`. With proactive resharing the keyring is indexed by `(epoch, generation)` and shards carry a
generation tag so the gateway gathers `t` shards **of one generation** (§3.7). Two wiring fixes come
with unification:

1. **Secret share** still flows *off-log* from the `Ceremony`'s output → `install_epoch(epoch, gen,
   share, Live)`.
2. **Public status** flows *from the log*: the lifecycle bridge (`LifecycleBridge`,
   `bin/src/engine/wiring.rs`)
   reads every finalized epoch's directory verdict per height ping and drives
   `FpNode::apply_status` (`crates/fp-node/src/node.rs:148`) — an epoch marked `Expired` erases its
   shares (S4) and feeds the `DestructionAck` submitter. The directory is a read-view of `FsState`:
   the `DirectoryServer` (`crates/fp-p2p/src/directory/actor.rs:27`) serves a snapshot on ch 2,
   re-snapshotted whenever the applied directory changes, and light nodes sync from it.

### 3.7 Key lifecycle: three cadences + the generation model

Three **decoupled** cadences, only one of which is new state:

| tier | cadence | mechanism | effect |
|---|---|---|---|
| leader rotation | per **view** (secs) | Simplex `RoundRobin` elector | BFT liveness — automatic, key-independent |
| **proactive reshare** | every **`R` blocks** | DKG round, `previous = Some(prior)`, `gen+1` | fresh shares on both lanes, **same `k_e`/`PK_e`/`F` and `s_e`/`PK_att`** → mobile-adversary resistance |
| key epoch | per **7 d** | fresh DKG, `gen = 0` | new `k_e` → new `F` (forward secrecy + settlement structure) |

A proactive reshare keeps `k_e` (so `PK_e` and every `F` are stable — dedup unaffected) and `s_e`
(so `PK_att` and every certificate are stable) but puts each node on a **new sharing polynomial** per
lane, so the per-node publics `Y_i = [s_i]·g₂` and `Y_att_i` change. This makes three things
per-`(epoch, generation)`:

| thing | scope | keep |
|---|---|---|
| node keyring (`FpNode.keys`, off-log) | OPRF and attestation share per `(epoch, gen)` | last **N** generations |
| directory `Y_i`, `Y_att_i` (`FsState`) | both sets per `gen` (same `PK_e`, `PK_att`) | last **N** generations |
| shards on the wire | tagged with `gen` | gateway gathers `t` **of one `gen`** |

**Why the version-match is mandatory:** gen-`g` shares lie on polynomial `P_g`, gen-`g+1` on `P_{g+1}`;
both satisfy `P(0)=k_e`, but Lagrange-interpolating a *mix* yields garbage, not `[k_e]·B`. The gateway
must therefore combine `t` shards of a single generation; the `N`-generation buffer covers the
transition window while nodes converge on `g+1`.

**Config knobs** (added to `DedupConfig`):

```rust
struct KeyLifecycleConfig {
    reshare_interval_blocks: u64,   // R — proactive-reshare cadence (0 = disabled)
    rollover_lead_days: u64,        // days of fresh-key DKG lead before a week opens (0 = kill switch)
    active_generations: u32,        // N — generations kept live per epoch (transition buffer)
}
```

A reshare is triggered deterministically per epoch at origin-relative `R`-block boundaries and
coordinated by one `AgreeQualifiedLogs` + one `Finalize{generation+1}` per round on the unified log —
so all nodes agree on exactly when each generation begins.

### 3.8 The keyring driver: multi-epoch serving + automatic rollover

The single-epoch pin is gone: a committee serves **every epoch whose 28-day window is open** —
at cold boot, one serialized gen-0 DKG per in-window epoch (the current week + up to 3 past
ones, so 21-day-old settlements serve from first deployment; safe on a fresh deployment only —
an epoch that ever had a key is never re-DKG'd, with the directory's SplitBrain guard as the
backstop), and thereafter the `fp-consensus::keyring` driver rolls forward automatically:

- **Round namespace.** Every DKG/agreement round is `fp_types::key_round(epoch, gen) =
  (epoch << 32) | gen` — boot rounds, reshares, and rollover DKGs can never collide on the one
  agreement log. No wire change, but a coordinated upgrade (old/new nodes disagree on rounds).
- **Rollover.** At the first finalized block whose consensus-timestamp day reaches
  `opens_day(e+1) − rollover_lead_days`, the driver runs a fresh-key DKG for `e+1`
  (round `key_round(e+1, 0)`), submits its `Finalize`, installs the share Pending into the node
  ring, and publishes the gateway view after a crossover grace. The lifecycle bridge promotes
  it Live exactly at `opens_day`. Purely chain-driven — the only clock is the blocks'
  quorum-verified timestamps, no weekly restart.
- **Whole-map verdicts.** The lifecycle bridge feeds the node ring the directory's verdict for
  EVERY finalized epoch per height ping; a held epoch missing from the map defaults to Pending
  (never Expired), so a just-installed rollover share can't be erased pre-Finalize. Expired
  verdicts erase shares (S4), retire the epoch from the gateway (→ `UnknownEpoch`), and feed
  the `DestructionAck` submitter — quorum acks flip `is_destroyed`.
- **Restart gap (P1 closed; P2 in flight).** The management half is durable: `FsState` snapshots
  it into the dedup checkpoint sidecar on change and restores it at boot
  (`MgmtRestore::Restore`, `Engine::start_fs_engine` in `bin/src/engine/wiring.rs`), so a
  restarted node's directory reflects
  every previously finalized epoch and the boot partition never re-DKGs one (SplitBrain stays the
  backstop). DKG shares are still memory-only; sealed per-node share stores (P2) are in flight.
  Until P2 lands, a whole-committee restart leaves recovered epochs unservable by this process
  (loudly logged) and the weekly-restart deployment model must not be retired.
- **Known liveness edge.** A round whose `AgreeQualifiedLogs` SETTLED but whose DKG then failed
  locally wedges that `(epoch, generation)` round number (the agreement is accept-first and
  conflict-rejecting; retries re-derive the same round). The pre-install + settle idiom in
  `run_round`/boot makes this unlikely (deals are one-shot — the settle keeps the fastest
  node's phase 1 behind every peer's inbox swap), but a deterministic retry namespace is a
  hardening follow-up.

## 4. Invariants (must hold)

- **BFT is preserved, not reduced.** Leader *proposes*, a quorum *votes/certifies* every block. A
  malicious leader cannot slip a bad `AgreeQualifiedLogs` (wrong key) or `ClaimBatch` (forged dedup)
  without a quorum. "One leader" = **rotating per view** (`RoundRobin` elector), quorum-gated.
- **Secret shares never touch the log.** Only public DKG output + dedup facts. `s_e,i,gen` is derived
  locally in P5 and installed off-log.
- **Determinism ⇒ convergence.** `committed_root` is a pure function of the ordered log; all state is
  `BTreeMap`/`BTreeSet`; time is block-timestamp-driven (the leader-stamped, quorum-verified
  consensus clock of `docs/consensus-time.md`), no local-wall-clock/RNG into state. `Storage`
  faults halt-not-fork; `Rejected` faults are identical on every node.
- **Generation consistency.** A combine uses `t` shards of one generation; `PK_e` (and every `F`) is
  invariant across generations of an epoch — so proactive resharing changes *who holds what*, never the
  fingerprint.
- **Order across control + dedup.** A `Finalize` and a `ClaimBatch` sit in one sequence, so "which key
  was live when this claim landed" is unambiguous — no cross-plane coordination.

## 5. Migration order + status ledger

All eight steps are DONE.

| step | status | action | landed in |
|---|---|---|---|
| 1 | DONE | `FsCommand` = union of `DedupCommand` + `Command<S>`; **one unified codec** over tags `0–5` (dedup `0–2` byte-identical; mgmt renumbered `0–2 → 3–5`, safe — no persisted mgmt log); `Finalize.generation` added | `crates/fp-state/src/fs/command.rs` |
| 2 | DONE | one FS engine over `FsCommand`/`FsState`/`FsBlock` (inline commands); the engine boots *before* any ceremony (`agree()` blocks on finalization) and the `FsMailbox` stays alive process-wide | `crates/fp-consensus/src/fs_store/`, `crates/fp-consensus/src/engine.rs`, `crates/fp-consensus/src/block.rs`, `bin/src/engine/wiring.rs` |
| 3 | DONE | `FsState` composes `ManagementState` + `DedupState` (two lenses, one `apply` match); directory has the `(epoch, gen)` axis; waiters/mempool key by command-id (§3.4) | `crates/fp-state/src/fs/state.rs` |
| 4 | DONE | the DKG agreement holds the pre-booted `FsMailbox` (submit `AgreeQualifiedLogs`, inspect `dkg_qualified`) | `crates/fp-consensus/src/agreement.rs` |
| 5 | DONE | epoch lifecycle driven: the keyring driver proposes `Finalize` for the gen-0 boot rounds, rollover boundaries and each reshare; `apply_status` wired via the lifecycle bridge (Expired-erase + `DestructionAck`); shards generation-tagged, gateway version-matches | `crates/fp-consensus/src/keyring/`, `bin/src/engine/wiring.rs`, `crates/fp-p2p/src/eval/` |
| 6 | DONE | unified plane inherits the dedup namespace (renamed `FS_NAMESPACE` in refactor Phase 2) + the dedup genesis; `MGMT_NAMESPACE`/`mgmt_genesis` deleted; the DKG agreement signs/orders under the FS namespace | `crates/fp-types/src/lib.rs:29` |
| 7 | DONE | per-epoch **consensus** rotation: the rotor runs one Simplex instance per `FixedEpocher` epoch (epoch + floor derived from marshal's finalized tip — `Floor::Finalized` mid-epoch, `Floor::Genesis(boundary)` at an opening) over per-epoch **muxed subchannels** on the existing vote/cert/resolver channels (subchannel id = epoch; varint prefix on the wire, no new channel ids), rotating at each finalized boundary and pruning the retired instance's journal with one rotation of grace. Long-run catch-up: the vote muxer's backup channel (traffic on a subchannel above the running epoch) triggers `marshal.hint_finalized(last(s-1), [peer])` — a targeted, verified certificate fetch + ordered block repair, never a floor jump (full replay stands until FR-13 state sync) | `crates/fp-consensus/src/rotation.rs`, `crates/fp-consensus/src/engine.rs` |
| 8 | DONE | `start_mgmt_engine`, `MgmtStore`, body-relay task, `Finalizer`, `CmdBlock` deleted; the mgmt channel ids freed (2 reused for DIRECTORY; the interim reuse of 10 for a separate reshare channel, and the 3/4 gaps, were later erased by the refactor Phase 6 merge + renumber below); OPRF (ch 0, 1) untouched; `LocalAgreement` kept for tests | — |

**Channels: 11 ids → 8 in use (as built — the refactor Phase 6 merge + renumber)**

| id | channel |
|---|---|
| 0 | DKG dealing — EVERY ceremony (gen-0 boot, rollover, proactive reshare); one owner (the keyring driver) serializing its rounds, every frame tagged with the packed `key_round(epoch, generation)` id |
| 1 | OPRF Evaluate |
| 2 | directory serve (`GetEpoch`, light-node sync — the freed mgmt-vote id, reused) |
| 3–7 | FS Simplex + marshal: vote · cert · resolver · backfill · broadcast |

The registry is 8 contiguous ids, constantinople parity, pinned literal in
`bin/src/engine/channels.rs`'s assertion test; the full semantic table (codecs, quotas, bounds,
overflow) is `docs/channels.md` §1.

## 6. Settled decisions

1. **Membership** — the FS **owns its own membership commands in the log** (via `Finalize.members`),
   over the *same* validator set as Outbe but **controlled independently** (not passively inherited).
2. **Proactive reshare** — enabled, every `R` blocks (tunable), keeping `k_e`/`F` stable; adds the
   `(epoch, generation)` model of §3.7 with an `N`-generation buffer.
3. **`Finalize`** — kept as-is (carries the full `Sharing` inline; now with a `generation` field).
4. **`verify()`** — stays **structural-only** (`crates/fp-consensus/src/fs_store/ingress.rs:292`);
   semantic validity is decided deterministically at apply. Correct — keep.
5. **Consensus-epoch rotation** — one Simplex instance per epoch, rotated by the rotor
   (`crates/fp-consensus/src/rotation.rs`; step 7 of §5). Epoch subchannels are muxed onto the
   existing vote/cert/resolver channels; catch-up is hint-driven ordered repair, not a floor
   jump — state sync (`Start::Floor` proper) waits on FR-13.

---

*Anchors are `file:line` into the current tree (they point at the item or its immediately preceding
doc-comment/attribute). Diagrams are Mermaid. This doc is the implementation reference; §5 records
each step's status (all eight done).*
