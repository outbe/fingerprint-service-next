# Engine state machine: a typed lifecycle for the node

Status: SETTLED design — §4 resolved (see below); implementation in progress
(Linear milestone "Engine State Machine", PL-387…PL-391).

## 1. Problem

The node's lifecycle exists, but nothing names it.

- **The boot spine is a 150-line async fn of locals.** `Engine::full()`
  (`bin/src/engine/wiring.rs:253-406`) threads ~20 locals through 8 phases;
  each phase's contract ("what I need, what I produce") lives only in binding
  order. The module doc numbers the phases 1–6, the code comments number them
  1–8 with `b`-suffixes — two competing vocabularies in one file.
- **Exits are unnamed.** Nine `?`-sites collapse config rejection, topology
  rejection, storage-recovery halt, boot-decision HALT, and plane-closed
  cascades into one `anyhow::Error`; the happy-path teardown
  (`drop(net_handles)` … `wiring.rs:403-404`) is unreachable from any of them.
- **The zombie gap.** When the applier halts on a storage fault
  (`fs_store/applier.rs:174-188`), the FS plane closes and every bridge exits
  — but the eval actor and gRPC keep serving: the node answers OPRF compute
  with a **frozen keyring** (no Live promotions, no S4 erasure, no rollover)
  and no exit code. Halt-never-fork stops at the state layer and never
  reaches the process.
- **Runtime states are real but unrepresented.**
  - "expired but disk erase failing" lives only in `Expiry`'s private sets;
    the `held` return is discarded at both call sites (`wiring.rs` — both
    `let _held =`).
  - "recovered epoch, no share — relay only" (the restart gap) is a directory
    view minus a ring entry plus a log-dedup `BTreeSet` in the driver.
  - the driver's boot→steady machine is `Option<BootRounds>` + `boot_turn:
    bool` + `retry_floor: u64` + a drain gate whose behavior flips on
    `boot.is_some()`.
  - two hang shapes are invisible: the restart boot-decision's first-ping
    wait and `wait_for_boot` both spin forever with nothing distinguishing
    "quiet plane" from "closed plane".

The refactor names all of this: **the sequential boot becomes a typestate
chain, the exits become a typed error enum, the runtime sub-machines get
explicit state types, and plane-closed becomes a real transition that ends
the process** — while the actors themselves (already the right shape) stay
untouched.

## 2. The lifecycle, named

### 2.1 Boot (full node) — a linear typestate chain

```mermaid
stateDiagram-v2
    [*] --> Configured : Config\:\:load
    Configured --> Resolved : mesh resolve
    Resolved --> PeerUp : p2p network + channels
    PeerUp --> FsRecovered : FS engine assembled,\nstate recovered at marshal cursor
    FsRecovered --> BootDecided : boot decision\n\(RunDkg / Rejoin per epoch\)
    BootDecided --> EvalPlaneUp : eval actor + bridges
    EvalPlaneUp --> KeyringDriving : rejoin installs + driver spawn
    KeyringDriving --> BootComplete : wait-for-boot gate\n\(every gen-0 Finalize applied\)
    BootComplete --> Serving : views installed,\ndirectory server, gRPC
    Serving --> [*] : server returned \(ordered teardown\)
```

Each state is a **struct owning exactly what later phases need** — the
"accumulating locals" table becomes types. A phase is a method that consumes
the previous state and returns the next (or a `BootError`), so an
out-of-order boot is unrepresentable and each phase is unit-testable with a
constructed predecessor:

```rust
// bin/src/engine/lifecycle.rs (new; wiring.rs keeps the phase bodies)
struct Resolved   { cfg, my_key, my_pk, mesh, node_set, endpoint_of, p2p, share_dir, share_store }
struct PeerUp     { resolved: Resolved, oracle, channels, net_handles }
struct FsRecovered{ peer: PeerUp, fs_handle, fs_engine_handles }
struct BootDecided{ fs: FsRecovered, boot_epochs, decision: BootDecision }
// … each `impl` has ONE async transition method returning the next state.
```

The light node is the same shape with its own (shorter) chain:
`Configured → Resolved → PeerUp → DirectoryFetched → EvalPlaneUp → Serving`.

### 2.2 Exits — one typed error, every variant an operator story

```rust
enum BootError {
    ConfigRejected(..),     // parse/shape/calendar/scheme — pre-log
    TopologyRejected(..),   // not in peer list / FS set, mesh half-configured
    StorageUnwritable(..),  // share dir, store open
    RecoveryHalt(..),       // acked-data-without-checkpoint — "do not boot past it"
    BootHalt(..),           // BootPlan Halt arms (P∧¬D, ¬P∧D, P∩D=∅, cross-checks)
    PlaneClosed(..),        // FS actor closed mid-boot (cascade)
    InvariantViolated(..),  // boot epoch passed the gate but no directory record
    DirectoryUnavailable(..), // light: fetch budget exhausted
    RegistryUnavailable(..),  // `l2 { }`: the enclave-registry probe got no answer within boot_wait_secs
}
```

Terminal handling becomes one place: log the variant's operator story, run
the **ordered teardown** (network last, so in-flight consensus messages
drain), exit nonzero. Today's happy-path-only `drop`s move into it.

### 2.3 Runtime — the machine after `Serving`, including the way back

Post-boot, the node is not one state but a small set of named sub-machines.
These already exist implicitly; the refactor gives each a type and a single
owner, and — the "and back" half — makes the reversible transitions explicit:

**Per-epoch serving state** (owned by the lifecycle bridge, fed to
metrics/logs; today scattered across `FpNode`, `Expiry`, the driver):

```mermaid
stateDiagram-v2
    Pending --> Live : day reaches opens_day
    Live --> Expired : day passes expires_day\n(disk erased, view retired)
    Live --> EraseWithheld : expiry verdict but disk erase FAILED
    EraseWithheld --> Expired : erase retry succeeds (next ping / backstop)
    RelayOnly --> Live : reshare re-admission\n(driver round installs a share)
    note right of RelayOnly : recovered epoch, no local share —\ngathers/relays, cannot answer "Q"
```

`EraseWithheld` and `RelayOnly` are the two states that today have *zero*
representation outside private sets and log lines. The bridge keeps the
authoritative `BTreeMap<u32, EpochServing>` (single owner, actor rule) and
exposes it as a read (`lifecycle_snapshot()`) for operators/tests. `Expiry`'s
`held` return stops being discarded — it drives the `EraseWithheld` entry.

**Driver phase** (owned by the keyring driver; replaces
`Option<BootRounds>` + `boot_turn` + `retry_floor`):

```rust
enum DriverPhase {
    Booting { rounds: BootRounds, turn: Turn, retry_floor: u64 }, // drain-gated
    Steady,                                                       // never drains
}
```

One-way by design (boot rounds never return), but now stated, and the
drain-gate behavior difference hangs off the variant instead of `is_some()`.

**Plane health** (new, owned by the engine): `Healthy | Closed`. Every
"FS actor closed" `else return` today is an independent discovery of the same
event. Instead: the engine holds the five FS handles and the bridge/driver
join handles; **when the plane closes, the engine transitions
`Serving → Halted(PlaneClosed)`** — stop accepting gRPC (fail fast, not
frozen), run the ordered teardown, exit nonzero. A storage-fault node dies
loudly instead of zombie-serving compute. This is the "halt, never fork"
doctrine finally reaching the process boundary.

**Reversibility inventory** (what goes back and what never does):

| transition | back-edge | mechanism |
|---|---|---|
| epoch `Pending → Live → Expired` | none (calendar is monotone) | verdicts |
| `Live → EraseWithheld` | → `Expired` on retry | ping / wall backstop |
| `RelayOnly → Live` | yes — the one true "back" | reshare re-admission (P6) |
| reshare `Idle → RoundInFlight → Crossover → Idle` | cyclic | driver round |
| driver `Booting → Steady` | none | boot set completes |
| plane `Healthy → Closed` | none in-process | restart (recovery path) |
| `install_generation` into a Live epoch | must NOT regress to Pending | today an `or_insert` accident (`FpNode::install_epoch`); becomes a stated guard |

### 2.4 What does NOT change

- Every actor (FS engine five, eval actor, the three bridges, the driver,
  light sync) keeps its mailbox, ownership, and behavior — the refactor is
  confined to the **sequential spine** and to *naming* the states the actors
  already traverse.
- The boot semantics: engine-before-ceremonies, fail-safe boot rounds, the
  wait-for-boot serving gate, `P ∩ D = ∅` halt asymmetry, disk-before-memory
  expiry, default-Pending for missing verdicts, the temp-dir fresh-boot
  equivalence (`FP_STORAGE_DIR` unset).
- The four separate `fs_handle.directory()` reads collapse where the chain
  makes it natural (the boot-decision read is passed forward instead of
  re-fetched), but the `DirectoryServerBridge`'s own poll stays — its
  publication contract is deliberate. It gains a `BootComplete` token
  argument so the duplication is at least typed.

## 3. Migration steps

1. `bin/src/engine/lifecycle.rs`: the state structs + `BootError`; `full()`
   / `light()` become `Configured::resolve()?.peer_up()?…` chains — pure
   mechanical moves of the existing phase bodies, one phase per commit.
2. Ordered teardown in one place; every `BootError` path runs it.
3. `DriverPhase` inside the keyring driver (no behavior change).
4. `EpochServing` map in the lifecycle bridge; `Expiry::expiry_action`
   returns feed it; `lifecycle_snapshot()` read + log on change.
5. Plane-health transition: engine watches the FS handles; `Serving →
   Halted(PlaneClosed)` stops gRPC and exits nonzero. The two invisible hangs
   (boot-decision first-ping wait, `wait_for_boot`) learn to distinguish
   closed-plane (error out) from quiet-plane (keep waiting).
6. Docs: `wiring.rs` module doc and `docs/actors.md` adopt the single state
   vocabulary; the 1–6 vs 1–8 numbering split dies.

## 4. Resolved decisions

1. **Zombie policy: exit nonzero on `PlaneClosed`** — halt-never-fork reaches
   the process boundary; the supervisor restarts into the recovery path. No
   `Degraded` compute-only mode (it would need an operator story for leaving
   it that does not exist).
2. **Typestate structs per phase** (compile-time ordering); each carries a
   `phase_name()` for uniform boot-timeline logging.
3. **The lifecycle feeds a standard gRPC health service from day 1** (revised
   from "logs/tests-only" at the user's direction). Commonware ships no health
   service of its own (its p2p keeps link health internal; the runtime exposes
   telemetry metrics only), so the surface is the gRPC-standard
   `grpc.health.v1.Health` (Check + Watch) served beside the fingerprint
   services on the same socket, fed by the engine's lifecycle:
   - `""` (overall) and the per-service names (v1 compute, v2 dedup):
     `NOT_SERVING` through every boot phase, `SERVING` on entering `Serving`
     (v2 additionally requires `dedup.enabled`), `NOT_SERVING` again on
     `Halted(PlaneClosed)` — published before the process exits, so a
     supervisor's watch sees the flip;
   - the per-epoch `EpochServing` map stays out of the standard protocol
     (which is boolean per service); it remains `lifecycle_snapshot()`
     material for logs/tests and any future custom surface.
