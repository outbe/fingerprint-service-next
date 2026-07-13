# PSO Fingerprint Service (FS)

A **privacy-preserving, distributed threshold VOPRF** paired with **consensus-ordered global
deduplication**. The FS turns a transaction into a stable, unlinkable **32-byte fingerprint `F`**
and enforces that each `F` is claimed at most once — **without any node ever seeing the raw
transaction**, and with **no single node holding the key**.

- **Blind & threshold** — the fingerprint is computed by a committee of `n` nodes over a *blinded*
  point; any `t` of them contribute a shard, which are combined into `F`. The service sees only
  blinded points, never plaintext.
- **Verifiable** — every result is checked against the consensus-finalized public key `PK_e` (a
  single pairing), so a compromised aggregator cannot forge a fingerprint.
- **Globally unique** — claims on `F` are ordered by an always-on Simplex log, so duplicates are
  resolved deterministically across the whole validator set.
- **Stable under rotation** — committee shares are proactively **reshared**, refreshing key
  material while keeping `PK_e` and `F` unchanged.

This is the second Simplex instance in the PSO stack (L2 is the first) and reuses its validator set.
For the deep design, see [`docs/unified-plane-architecture.md`](docs/unified-plane-architecture.md).

---

## Architecture at a glance

```mermaid
flowchart LR
  Client([BDP / client])
  subgraph Node["node-full - N nodes, n greater-eq 3f+1"]
    Svc["gRPC FingerprintService - front door"]
    GW["Gateway - Combine, untrusted"]
    Ev["Evaluate - holds share s_e,i"]
    Log["Always-on unified FS log - Simplex + marshal"]
  end
  Peers([other FS nodes])
  Client -->|compute / seal gRPC| Svc
  Svc -->|blinded batch| GW
  GW -->|fan-out over Eval| Ev
  Ev -->|shards| GW
  GW -->|combined sigma| Svc
  Svc -->|claim / seal| Log
  Log <-->|p2p consensus| Peers
```

Every node is symmetric: it serves the client-facing API, runs an Evaluate share, hosts a
co-located gateway, and participates in the one always-on consensus log that orders both
**dedup** and **management** (committee/directory/DKG) commands.

---

## Components

| Crate | Role |
|---|---|
| **`fp-core`** | The crypto suite `PsoFpV1`: threshold VOPRF over **BLS12-381** (MinSig — blinded points in G1, keys `PK_e`/`Y_i` in G2, pairing verify); the fingerprint `F` is a **BN254** scalar (`Fr`, 32-byte, EVM/L2-compatible); ed25519 identities; fault model `N3f1` (`n ≥ 3f+1`). |
| **`fp-canonical`** | Deterministic canonical transaction preimage — the exact bytes that get hashed-to-curve and blinded. Same transaction ⇒ same preimage ⇒ same `F`. |
| **`fp-node`** | The **Evaluate** role: a committee node holds its share `s_{e,i}` (per epoch **and generation**) and returns shards `[s_{e,i}]·B` for blinded points. |
| **`fp-state`** | The replicated state machines (the "model" the FS log applies commands into): **`management`** (committee / epoch directory / DKG-agreement), **`dedup`** (disk-resident claim/seal store on a commonware freezer, with a per-bucket negative-cache bloom), **`fs`** (the unified `FsState`/`FsCommand` composing both). |
| **`fp-consensus`** | The **always-on unified FS engine**: commonware Simplex + `marshal` (with the `Deferred` automaton — fast `verify` + park-on-miss backfill), the `FsHandle` mailbox, the DKG-agreement seam, and the proactive-reshare driver. |
| **`fp-p2p`** | The distributed transport: `node_serve` (Evaluate), the **gateway** (`Combine`, untrusted), `dkg` (initial DKG + reshare, no-dealer Feldman-Desmedt), `directory` (serve/fetch epoch records), and `LocalGateway`/`DirectGateway`. |
| **`fp-grpc`** | The client-facing **`FingerprintService`** (volo/pilota gRPC): `ComputeSingle`, `ComputeBatch`, `SealBatch`. |
| **`fp-config`** | HOCON config types (`DedupConfig` / `GrpcConfig` / `LogConfig`). |
| **`fp-types`** | Shared wire constants: p2p namespaces + channel IDs + scheme/suite aliases (single source of truth for both binaries). |
| **`bin/`** | The three binaries — see [Running](#running). |

---

## How they communicate

Two planes: **gRPC** (client ⇄ front door) and **authenticated commonware p2p** (node ⇄ node).
p2p is multiplexed over fixed channels (`fp-types`):

| Channel | # | Purpose |
|---|---|---|
| DKG | 0 | initial distributed key generation (dealing) |
| Evaluate | 1 | the OPRF hot path — gateway fans blinded points to nodes' shares |
| Directory | 2 | light nodes fetch the epoch directory (`PK_e`, members, sharing) |
| FS consensus | 5–9 | the always-on Simplex log: vote / cert / resolver / backfill / block broadcast |
| DKG reshare | 10 | per-boundary resharing (dealing), off the OPRF hot path |

All ordering — dedup claims/seals **and** management (`Finalize`, `AgreeQualifiedLogs`, evictions) —
rides the **one** unified FS log, so every node applies the same commands in the same order.

---

## Sequences

### Main flow — compute a batch of fingerprints

The unit of work is a **batch of M items**, not a single value: the client submits M transactions,
they are blinded to M points, and the committee evaluates the **whole batch in one fan-out round**
(each node returns one shard per point). Per-item compute is just the `M = 1` case.

```mermaid
sequenceDiagram
  participant C as Client
  participant S as FingerprintService
  participant G as Gateway
  participant N as Committee
  C->>S: ComputeBatch, M transactions
  S->>S: per item, canonical preimage then a blinded point B_j
  S->>G: combine one batch of M blinded points
  G->>N: Evaluate the whole batch in one round on the Eval channel
  N-->>G: each node returns M shards, one shard per point
  G->>G: per point, combine t shards by Lagrange into a combined point
  G-->>S: M combined points, plus their shard sets
  S->>S: batch-verify against PK_e, then unblind, then finalize each
  S-->>C: M fingerprints, one per item
```

Each `F` is independent of its blind `ρ` (blind-agnostic) and stable across nodes and time. The
gateway is **untrusted** — it only ever sees blinded points, and a forged or under-threshold `σ`
fails the `PK_e` pairing. Batching means Simplex orders a few large blocks rather than one op per item.

### Dedup — claim & seal

```mermaid
sequenceDiagram
  participant C as Client
  participant S as FingerprintService
  participant L as FS log
  C->>S: ComputeBatch, M items, with a loader_context
  S->>S: compute the M fingerprints, as in the main flow
  S->>L: ClaimBatch, the M fingerprints under that context, via consensus
  L-->>S: per item, FIRST or DUPLICATE or IDEMPOTENT
  S-->>C: the M fingerprints, each with a dedup status
  C->>S: SealBatch, context, cFold, totalC, count
  S->>L: Seal the context, recorded idempotently
  L-->>S: sealed handle
  S-->>C: sealed handle
```

Each `(epoch, F)` can be claimed once; a retry with the same context is idempotent; cross-node
collisions resolve first-wins by consensus order. `loader_context` is an opaque 32-byte discriminator
— the FS never learns what it means.

### Management — DKG bootstrap (generation 0)

```mermaid
sequenceDiagram
  participant Nodes as Committee nodes
  participant L as FS log
  Nodes->>Nodes: dkg_run, deal shares by no-dealer Feldman-Desmedt
  Nodes->>L: AgreeQualifiedLogs round 0, agree the canonical dealer set
  L-->>Nodes: agreed set
  Nodes->>Nodes: finalize the share, derive PK_e, derive each Y_i
  Nodes->>L: Finalize, epoch, generation 0, sharing, members, byte-identical so deduped
  L-->>Nodes: finalized, install the share, Live once the window opens
```

### Management — proactive reshare (generation g → g+1)

```mermaid
sequenceDiagram
  participant D as Reshare driver
  participant L as FS log
  participant R as Node ring plus gateway
  D->>L: subscribe to applied-height pings
  Note over D: at a reshare boundary height, start generation g+1
  D->>D: dkg_run in reshare mode, off the cooperative pool
  D->>L: AgreeQualifiedLogs, then Finalize with generation g+1
  L-->>D: finalized, same PK_e, refreshed Y_i
  D->>R: install the new share into the node ring first, then pin the gateway to g+1
  Note over R: keep the last N generations live, no OPRF outage during crossover
```

A reshare refreshes each node's share and `Y_i` but **never** changes `k_e` / `PK_e` / `F`.

### Management — epoch lifecycle

`Finalize` records an epoch's window `[opens_day, expires_day]`; status is **day-derived** from the
consensus height (`Pending → Live → Expired`), so every node agrees on it with no wall-clock. Expired
dedup buckets are evicted (`Freezer::destroy`).

---

## Building

```bash
cargo build --workspace          # all crates + the three binaries
cargo test  --workspace          # deterministic-runtime tests (no real processes)
cargo clippy --workspace --all-targets
```

Rust (edition/toolchain pinned in `rust-toolchain.toml`). No `protoc` needed — gRPC stubs are
generated by `volo-build`. Heavy multi-process end-to-end tests are `#[ignore]`d (run with
`-- --ignored`) and want a thermally-cool host.

## Running

Three binaries in `bin/`:

| Binary | What it is |
|---|---|
| **`node-full`** | A full FS node: real p2p peer, DKG participant, always-on consensus + disk store, Evaluate share + co-located gateway + gRPC. **N such processes form the FS.** |
| **`node-light`** | A **stateless** front-end: fetches the epoch directory from full nodes and gateways to them (no storage / DKG / consensus). Horizontal scaling of the client-facing API. |
| **`cli`** | A thin gRPC client: `cli compute <addr> <units>` / `cli batch <addr> <units> [ctx-hex]`. |

```bash
node-full node0.conf     # one process per node (index 0..size), on distinct ports
```

Config is **HOCON**:

```hocon
node      { seed = 7, size = 4, index = 0, epoch = 2907, base_port = 18100 }
committee { combine_timeout_ms = 8000, mesh_warmup_secs = 12 }
dedup     { enabled = true, genesis_secs = 1758628800, block_interval_secs = 1,
            blocks_per_epoch = 604800, reshare_interval_blocks = 0, active_generations = 4 }
grpc      { listen = "127.0.0.1:18000" }
log       { level = "info" }
```

`reshare_interval_blocks = 0` disables proactive resharing; set `> 0` (sized well above one reshare
round's cost) to enable it. `active_generations` (N ≥ 2) is how many generations stay live across a
reshare crossover.

## Features

- **Distributed threshold VOPRF** — `t`-of-`n`; no single node ever holds `k_e`.
- **Blind** — the service computes `F` from a blinded point; it never sees the raw transaction, amount, commitment, or blind.
- **Verifiable aggregation** — the untrusted gateway does the `t`-way fan-out, but every `σ` is re-checked against `PK_e`.
- **Consensus-ordered global dedup** — first-wins, idempotent, cross-node, over an always-on Simplex log.
- **Proactive resharing** — refresh committee shares on a schedule with `PK_e` / `F` unchanged (the generation model).
- **Light nodes** — stateless gateway-only front-ends for horizontal scale.
- **Disk-resident dedup store** — commonware `freezer`, bounded RAM, write-once, `destroy`-on-eviction.
- **HOCON configuration**; single-process multi-node test harness on the deterministic runtime.

## What is guaranteed

- **Privacy (SEC-2)** — the FS sees only blinded points, the fingerprint `F`, and an opaque 32-byte
  `loader_context`. Never the raw transaction, amount, commitment `C`, or blind `ρ`.
- **Correctness** — `F` is verified against the consensus-finalized `PK_e` (one pairing). A forged or
  under-threshold result is rejected; the gateway cannot cheat (it is a liveness-only dependency).
- **Consistency (S6)** — the same finalized log yields **one** canonical epoch directory and dedup
  state on every node; split-brain finalizations (a second `PK_e` for an epoch) are rejected.
- **Stability across rotation** — `PK_e` and `F` are invariant across reshares; only shares/`Y_i` refresh.
- **Deduplication** — each `(epoch, F)` is claimed at most once; retries are idempotent; conflicts
  resolve deterministically by consensus order.
- **Fault tolerance** — BFT with `n ≥ 3f+1`: up to `f` faulty/offline nodes tolerated for both the
  threshold OPRF (any `t` honest shards suffice) and consensus liveness/safety.
- **Determinism** — all consensus-fed state is order-only (`BTreeMap`, height-derived time, no
  wall-clock or RNG into the committed root), so replay and cross-node agreement are exact.
