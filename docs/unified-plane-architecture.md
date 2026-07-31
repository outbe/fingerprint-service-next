# Unified FS Consensus Plane — Design

**Status:** accepted · **Scope:** the FS node (Simplex instance #2) · **Supersedes:** the two-engine (mgmt + dedup) split

## 1. Summary

The FS node runs **two** ed25519 Simplex consensus instances today — a **management** plane (DKG
agreement + epoch/committee lifecycle) and a **dedup** plane (Claim/Seal/Evict) — over the *same*
committee, the *same* identities, and the *same* p2p mesh, differing only by channel, namespace, and
genesis. The mgmt plane is **transient**: it is started only to run DKG agreement and then aborted, so
in practice only its `AgreeQualifiedLogs` command is exercised; the dedup plane is **always-on** and
already backed by the robust commonware **marshal** (ordering, durability, dissemination, backfill).

This document proposes collapsing them into **one always-on Simplex log** carrying a union command
set. The DKG's *dealing* (secret, interactive) and the *OPRF evaluation* stay off-log; only the DKG
*agreement* + the epoch/dedup control state ride the one log. The key lifecycle gains **proactive
resharing every `R` blocks** (refresh shares, keep `k_e`/`F` stable), which adds a per-generation
dimension (§3.7). Net: **11 p2p channels → 7**, **two engines → one**, **two apply loops → one**, and
the mgmt plane's known nullification-recovery gap disappears (it inherits the marshal path).

## 2. Current architecture

```mermaid
flowchart TB
  subgraph offlog["OFF-LOG (no ordering)"]
    DKG["dkg_run — ch 0<br/>no-dealer Feldman–Desmedt<br/>mints secret s_e,i"]
    EVAL["OPRF Evaluate/Combine — ch 1<br/>FpNode reads keyring"]
  end

  subgraph mgmt["MGMT plane — TRANSIENT (aborted after DKG)"]
    MENG["start_mgmt_engine<br/>Simplex + hand-rolled body relay + Finalizer"]
    MCH["ch 2 vote · 3 cert · 4 resolver · 10 body"]
    MSTATE["ManagementState<br/>directory · acks · destroyed · dkg_agreements"]
    MENG --- MCH
    MENG --> MSTATE
  end

  subgraph dedup["DEDUP plane — ALWAYS-ON"]
    DENG["start_dedup_engine<br/>Simplex + commonware marshal"]
    DCH["ch 5 vote · 6 cert · 7 resolver · 8 backfill · 9 broadcast"]
    DSTATE["DedupState<br/>freezer buckets · SumAccumulator · committed_root"]
    DENG --- DCH
    DENG --> DSTATE
  end

  DKG -- "agree(): submit AgreeQualifiedLogs" --> MENG
  MSTATE -. "canonical qualified set" .-> DKG
  DKG -- "install_epoch(secret share)" --> EVAL
  MSTATE -. "PUBLIC only: PK_e, Y_i — NOT wired to keyring" .-x EVAL
```

**The two command sets, states, blocks, and engines (verbatim from the code):**

| | MGMT plane | DEDUP plane |
|---|---|---|
| command | `Command<S>` = `Finalize` · `DestructionAck` · `AgreeQualifiedLogs` (`management.rs:52`) | `DedupCommand` = `ClaimBatch` · `Seal` · `Evict` (`command.rs:73`) |
| state | `ManagementState<S>` = `directory` · `acks` · `destroyed` · `dkg_agreements` (`management.rs:235`) | `DedupState<S,E>` = `claim_buckets` · `seal_buckets` · `applied_height` · `live_entries` (`state.rs:158`) |
| block | `CmdBlock<D,C>` — **off-chain body** + `commands_digest` (`lib.rs:53`) | `DedupBlock<D,C>` — **inline** `commands` (`dedup.rs:26`) |
| engine | `start_mgmt_engine` — Simplex + hand-rolled body relay + `Finalizer` (`mgmt.rs:382`) | `start_dedup_engine` — Simplex + full **marshal** (`dedup_marshal.rs:379`) |
| storage | in-memory `BTreeMap`/`BTreeSet` | commonware **freezer** (disk), one per fs-epoch · `SumAccumulator` (Poseidon2) · 2× `immutable::Archive` (WAL) |
| lifecycle | **transient** — aborted after `dkg_run` (`main.rs:186`) | **always-on** for process lifetime |

**Why it wants to collapse:**

- **Same substrate.** One ed25519 identity per node, one `node_set: Set<PublicKey>`, one p2p mesh; both
  planes build `ed_scheme::Scheme` over the same set, differing only by namespace/genesis. This is the
  reuse lever.
- **mgmt is barely alive.** Only `AgreeQualifiedLogs` runs at runtime; `Finalize`/`DestructionAck`/
  directory finalization are **not driven** in `fp-validator` main today, and `install_epoch` is fed
  *directly* from the local DKG share — the consensus-derived directory read-view is **disconnected**
  from the OPRF keyring (`main.rs:194-202`; the `apply_status` bridge exists at `node.rs:106` but is
  unwired).
- **Duplicated machinery.** mgmt hand-rolls a body-relay task + `Finalizer` ordering; dedup delegates
  the same concerns to the marshal. The mgmt path is the weaker of the two (the nullification-recovery
  gap).

## 3. Unified design

**One always-on Simplex log**, built by generalizing the **dedup marshal engine** to a union command
set. The mgmt engine, its body-relay, its `Finalizer`, and its 4 channels are deleted.

```mermaid
flowchart TB
  subgraph offlog["OFF-LOG"]
    DKG["dkg_run — ch 0 (dealing + reshare, secret shares)"]
    EVAL["OPRF Evaluate/Combine — ch 1 (pure compute)"]
  end

  subgraph fs["ONE FS plane — ALWAYS-ON"]
    ENG["start_fs_engine<br/>Simplex + commonware marshal<br/>(leader per view, quorum-certified)"]
    FCH["ch 2 vote · 3 cert · 4 resolver · 5 backfill · 6 broadcast"]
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
    /// This is exactly what dkg_run's DkgAgreement seam submits (initial DKG AND reshare).
    AgreeQualifiedLogs { round: u64, qualified: QualifiedLogs<S> },
    /// Publish an epoch/generation's PUBLIC key material once its round is agreed:
    /// PK_e + each Y_e,i + members + window. A reshare Finalize carries the SAME PK_e
    /// with the NEW generation's Y_i (idempotent PK_e — no split-brain); a *different*
    /// PK_e for an existing epoch → SplitBrain. Never a secret share.
    Finalize { epoch: u32, generation: u32, opens_day: u64, expires_day: u64,
               sharing: Sharing<S::Variant>, members: Vec<(u32, String)> },
    /// S4 key-erasure quorum: node_id confirms it destroyed s_e,i.
    DestructionAck { epoch: u32, node_id: u32 },
    // ── dedup  (from DedupCommand, semantics unchanged) ──────────────────────────
    ClaimBatch { fs_epoch: u32, claims: Vec<ClaimEntry> },       // ClaimEntry = f‖ctx (64B)
    Seal { ctx: LoaderContext, cfold: [u8;32], total_c: [u8;32], count: u64 },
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
struct FsState<S: FpSuite, E: StoreContext> {
    // from ManagementState<S>
    directory: EpochDirectory<S>,                    // (epoch,gen) → PK_e, Y_i, members, window
    acks: BTreeMap<u32, BTreeSet<u32>>,              // epoch → confirming node_ids
    destroyed: BTreeSet<u32>,
    dkg_agreements: BTreeMap<u64, QualifiedLogs<S>>, // round → canonical set
    // from DedupState<S,E>
    claim_buckets: BTreeMap<u32, ClaimBucket<S,E>>,  // fs_epoch → bucket (freezer + SumAccumulator)
    seal_buckets: BTreeMap<u32, SealFreezer<E>>,
    seal_epochs: BTreeSet<u32>,
    applied_height: u64,
    live_entries: u64,
    cfg: DedupConfig,                                 // TimeAnchor (height-driven days) + reshare knobs
}
```

The `directory` grows a generation axis: for a given `epoch`, `PK_e` is stable but each reshare
generation has its own `Y_i` set — it keeps the last **N** generations (§3.7). `apply(&mut self,
FsCommand, height) -> Result<Outcome, ApplyError>` is the two existing reducers pasted into one match —
both already deterministic, `BTreeMap`-based, and height-driven:

```mermaid
flowchart LR
  cmd["FsCommand"] --> sw{tag}
  sw -->|AgreeQualifiedLogs| A["dkg_agreements[round] first-wins<br/>else DkgAgreementConflict"]
  sw -->|Finalize| F["directory.finalize_epoch epoch,gen<br/>SplitBrain on differing PK_e"]
  sw -->|DestructionAck| D["acks[epoch]+=id<br/>≥quorum → destroyed"]
  sw -->|ClaimBatch| C["per f: freezer.get →<br/>Claimed / Idempotent / Duplicate"]
  sw -->|Seal| S["seal_lookup → Sealed / SealConflict"]
  sw -->|Evict| E["is_expired? → freezer.destroy"]
  A & F & D & C & S & E --> root["committed_root = Poseidon2 fold over live<br/>buckets, sorted by epoch (indep. of arrival order)"]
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

> **Caveat (trait bounds):** the reused mempool `contains` + waiter correlation key commands by value —
> `ClaimWaiters`/`SealWaiters` are `HashMap<DedupCommand, …>` and the mempool does `pending.retain(|c|
> !cmds.contains(c))` (`dedup_marshal.rs:63,65,323`), needing `PartialEq/Eq/Hash`. `DedupCommand` derives
> them; `Command<S>` hand-writes `Clone` only (`management.rs:91`) — its `Sharing`/`QualifiedLogs`
> payloads aren't `Eq/Hash`. So **restrict pending/waiter keying to the dedup variants** (or key on a
> cheap command-id), don't paste the whole-command keying onto `FsCommand`.

### 3.5 The DKG dance (dealing off-log ↔ agreement on-log)

The only subtle part. `dkg_run`'s `DkgAgreement::agree()` is rewired from the transient `MgmtHandle`
to the always-on `FsHandle` — it submits `AgreeQualifiedLogs` to the unified log and waits for it to
finalize. The secret share never enters the log. **The FS log is booted before dealing begins and stays
up for the process lifetime** (see §5 step 2 — `agree()` blocks on finalization, so the engine must
already be live). The same dance runs for the initial DKG (`generation 0`) and for each proactive
reshare (`previous = Some(prior_output)`, `generation+1`, §3.7).

```mermaid
sequenceDiagram
  participant N as Node i (dkg_run, ch 0)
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
  N->>N: P5 finalize over EXACTLY canonical → PK_e (stable), Y_i (this gen), secret s_e,i,gen
  N->>L: Finalize{epoch, generation, sharing = PK_e + Y_i, members}
  N->>N: install_epoch(epoch, gen, s_e,i,gen, Live)   [secret, OFF-log]
```

**Recovery edge (call it out, don't paper over):** a node that missed the *dealing* can read `PK_e`/`Y_i`
from the finalized `Finalize` command but has **no `s_e,i`** — it cannot serve that generation until it
obtains a share via a reshare round. Consensus can hand it the public key, never the secret share.

### 3.6 OPRF read path + the keyring bridge

The OPRF hot path is untouched: `FpNode.evaluate_wire` still reads its keyring and computes
`[s_e,i]·B`. With proactive resharing the keyring is indexed by `(epoch, generation)` and shards carry a
generation tag so the gateway gathers `t` shards **of one generation** (§3.7). Two wiring fixes come
with unification:

1. **Secret share** still flows *off-log* from `dkg_run`'s output → `install_epoch(epoch, gen, share,
   Live)`.
2. **Public status** now flows *from the log*: wire `FpNode::apply_status` (today `[NOT-WIRED]`,
   `node.rs:106`) to the unified `directory`, so an epoch marked `Expired` erases its shares (S4) and
   emits the `DestructionAck`. The directory becomes a read-view of `FsState`. Note: `directory_serve`
   (`fp-p2p/src/directory.rs:156`) today takes an **owned, immutable** `EpochDirectory` by value and has
   **no non-test caller** — so unification must add a live `FsState.directory → snapshot` bridge, wire
   the handler for the first time, and repoint the gateway/front-door off the local DKG values onto that
   read-view (it reads `PK_e`/`Y_i` from the in-process `sharing` today, not the directory).

### 3.7 Key lifecycle: three cadences + the generation model

Three **decoupled** cadences, only one of which is new state:

| tier | cadence | mechanism | effect |
|---|---|---|---|
| leader rotation | per **view** (secs) | Simplex `RoundRobin` elector | BFT liveness — automatic, key-independent |
| **proactive reshare** | every **`R` blocks** | DKG round, `previous = Some(prior)`, `gen+1` | fresh shares, **same `k_e`/`PK_e`/`F`** → mobile-adversary resistance |
| key epoch | per **7 d** | fresh DKG, `gen = 0` | new `k_e` → new `F` (forward secrecy + settlement structure) |

A proactive reshare keeps `k_e` (so `PK_e` and every `F` are stable — dedup unaffected) but puts each
node on a **new sharing polynomial**, so the per-node publics `Y_i = [s_i]·g₂` change. This makes three
things per-`(epoch, generation)`:

| thing | scope | keep |
|---|---|---|
| node keyring (`FpNode.keys`, off-log) | share per `(epoch, gen)` | last **N** generations |
| directory `Y_i` (`FsState`) | `Y_i` set per `gen` (same `PK_e`) | last **N** generations |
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
- **Rollover.** At the first finalized height whose `TimeAnchor` day reaches
  `opens_day(e+1) − rollover_lead_days`, the driver runs a fresh-key DKG for `e+1`
  (round `key_round(e+1, 0)`), submits its `Finalize`, installs the share Pending into the node
  ring, and publishes the gateway view after a crossover grace. The lifecycle bridge promotes
  it Live exactly at `opens_day`. Purely height-driven — no wall clock, no weekly restart.
- **Whole-map verdicts.** The lifecycle bridge feeds the node ring the directory's verdict for
  EVERY finalized epoch per height ping; a held epoch missing from the map defaults to Pending
  (never Expired), so a just-installed rollover share can't be erased pre-Finalize. Expired
  verdicts erase shares (S4), retire the epoch from the gateway (→ `UnknownEpoch`), and feed
  the `DestructionAck` submitter — quorum acks flip `is_destroyed`.
- **Restart gap (owned by P1/P2 hardening).** ManagementState and the DKG shares are in-memory:
  a whole-committee restart today re-runs boot DKGs and CANNOT recover previously-keyed epochs
  (SplitBrain rejects the re-DKG — safe, but those epochs stop serving). Durable mgmt snapshots
  (P1) + sealed per-node share stores (P2) close this; until then the weekly-restart deployment
  model must not be retired.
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
  `BTreeMap`/`BTreeSet`; time is height-driven (`TimeAnchor`), no wall-clock/RNG into state. `Storage`
  faults halt-not-fork; `Rejected` faults are identical on every node.
- **Generation consistency.** A combine uses `t` shards of one generation; `PK_e` (and every `F`) is
  invariant across generations of an epoch — so proactive resharing changes *who holds what*, never the
  fingerprint.
- **Order across control + dedup.** A `Finalize` and a `ClaimBatch` sit in one sequence, so "which key
  was live when this claim landed" is unambiguous — no cross-plane coordination.

## 5. Reuse map + migration order

Almost all *merge*, little *new*:

| step | action | touches |
|---|---|---|
| 1 | `FsCommand` = union of `DedupCommand` + `Command<S>`; **one unified codec** over tags `0–5` (dedup `0–2` unchanged; mgmt renumbered `0–2 → 3–5`, safe — no persisted mgmt log); add `Finalize.generation` | new `command.rs` (fold both) |
| 2 | `start_fs_engine` = generalize `start_dedup_engine` to `FsCommand`/`FsState`; rename `DedupBlock → FsBlock` (inline). **Relocate the engine boot to *before* `dkg_run`** (it needs only identities + genesis + namespace, all available pre-DKG) and keep the `FsHandle` alive process-wide — else `agree()` blocks forever | `dedup_marshal.rs`, `dedup.rs`, `main.rs` |
| 3 | `FsState` = merge `ManagementState` + `DedupState`; one `apply` match; directory grows the `(epoch,gen)` axis; restrict waiter/mempool keying to dedup variants (§3.4) | fold `management.rs` + `state.rs` |
| 4 | rewire `ConsensusAgreement` to hold the pre-booted `FsHandle` (submit `AgreeQualifiedLogs`, inspect `dkg_qualified`) | `fp-consensus/agreement.rs`, `main.rs` |
| 5 | drive the epoch lifecycle: propose `Finalize` at the epoch boundary AND at each `height % R == 0` reshare; wire `apply_status` (Expired-erase + `DestructionAck`) from `FsState.directory` → `FpNode` keyring; tag shards with `generation` + gateway version-match | `fp-validator/main.rs`, `node.rs`, `fp-p2p` gather |
| 6 | unified plane inherits `DEDUP_NAMESPACE` + `dedup_genesis_block`; delete `MGMT_NAMESPACE` + `mgmt_genesis`; confirm the DKG agreement now signs/orders under the dedup namespace | `main.rs:46-48` |
| 7 | wire real per-epoch **consensus** rotation (today hardcoded `Epoch::new(0)` + `Floor::Genesis`, `dedup_marshal.rs:541`) — `Start::Floor` sync for long-run liveness/catch-up | `dedup_marshal.rs` |
| 8 | delete `start_mgmt_engine`, `MgmtStore`, body-relay task, `Finalizer`, `CmdBlock`; drop channels 2/3/4/10, renumber FS to 2–6. OPRF (ch 0,1) untouched; keep `LocalAgreement` for tests | `mgmt.rs`, `lib.rs`, `main.rs` |

**Channels: 11 → 7**

| today | unified |
|---|---|
| 0 DKG · 1 EVAL · 2/3/4 mgmt-simplex · 10 mgmt-body · 5/6/7 dedup-simplex · 8/9 dedup-marshal | 0 DKG · 1 EVAL · 2 vote · 3 cert · 4 resolver · 5 backfill · 6 broadcast |

## 6. Settled decisions

1. **Membership** — the FS **owns its own membership commands in the log** (via `Finalize.members`),
   over the *same* validator set as L2 but **controlled independently** (not passively inherited).
2. **Proactive reshare** — enabled, every `R` blocks (tunable), keeping `k_e`/`F` stable; adds the
   `(epoch, generation)` model of §3.7 with an `N`-generation buffer.
3. **`Finalize`** — kept as-is (carries the full `Sharing` inline; now with a `generation` field).
4. **`verify()`** — stays **structural-only** (`dedup_marshal.rs:196`); semantic validity is decided
   deterministically at apply. Correct — keep.
5. **Consensus-epoch rotation** — to be **wired** (step 7); today `[NOT-WIRED]` (`dedup_marshal.rs:541`).

---

*Anchors are `file:line` into the current tree (they point at the item or its immediately preceding
doc-comment/attribute). Diagrams are Mermaid. This doc is the implementation reference; build in the
step order of §5, keeping the workspace green at each step.*
