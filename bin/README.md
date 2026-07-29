# fp-bin

> The deployable binaries and boot wiring for the PSO Fingerprint Service (FS).

This crate (package `fp-bin`, lib `fp_bin`) holds the FS's runnable entry points plus the thin glue that stitches the service crates together at startup. There is no service logic here: every binary derives the committee's identities from a shared seed, brings up the real authenticated commonware p2p mesh, and wires the `fp-*` crates (`fp-node`, `fp-p2p`, `fp-consensus`, `fp-grpc`, `fp-state`) into a running process.

`Fs*` throughout means **Fingerprint Service**, not file system. The committee is symmetric — `n` identical `node-full` processes (fault model N3f1: `n ≥ 3f+1`, quorum `t`) — with optional `node-light` processes scaling out the client-facing API.

## Binaries

| Binary | Role |
|---|---|
| `node-full` | One full FS committee node per OS process (the deployment target), on **ONE p2p identity**: authenticated p2p peer, distributed-DKG participant, always-on unified FS consensus + disk-resident dedup store, and the merged `Evaluate` actor (its own share + the aggregation for this host's rounds) behind the gRPC `FingerprintService` front door. `N` such processes form the FS. |
| `node-light` | A storage-less light node: joins the mesh, fetches the epoch directory (`GetEpoch`) from full nodes, and runs the SAME merged `Evaluate` actor with an empty share ring — so it aggregates the committee's shards without holding one, answering no `"Q"` at all. Serves the compute-only gRPC API (`NoDedup`), with no DKG / consensus / storage of its own. Horizontal scaling of the client API. |
| `cli` | A thin gRPC client for the `FingerprintService`: `cli compute <addr> <units>` (one compute-only fingerprint) / `cli batch <addr> <units> [ctx-hex]` (a one-item claim; with a 32-byte context cursor it records/deduplicates `F`). |

## Boot flow (node-full)

Everything below happens inline in `run()` in `src/bin/node-full.rs`, measured against a boot stopwatch so the log reads as a boot timeline:

1. **Load config + runtime.** Parse the HOCON config, init tracing, start the commonware tokio runtime with 4 cooperative workers (consensus loops must not starve the OPRF gather + gRPC handler) plus the blocking pool and the process-wide rayon OPRF pool.
2. **Derive identities from the shared seed.** Deterministically draw `n` node keys (`0..n`), then any reserved light-node keys (`n..n+light_nodes`) — **one identity per host**. Every process derives the identical set and selects its own by `index`. Build the full static mesh (`n` + light slots).
3. **Bring up this host's ONE p2p peer** and register the multiplexed channels: DKG `0`, Evaluate `1`, Directory `2`, the FS-consensus quintet `5–9` (vote/cert/resolver/backfill/broadcast), and reshare `10`. Because there is only one identity, every `Recipients::All` consensus frame lands on a channel this peer has actually registered — no drain sinks are needed.
4. **Mesh warmup** (`committee.mesh_warmup_secs`).
5. **Start the always-on unified FS engine BEFORE the DKG** — `FsState` + freezer-backed dedup store + `FsEngine` on channels `5–9` — because the DKG's agreement seam blocks on it. This one Simplex log is never aborted and orders both dedup and management commands.
6. **Run the distributed DKG over p2p**, agreed through the FS consensus (`FsConsensusAgreement`). No party ever holds `k_e`; the result is the agreed `PK_e` + this node's secret share.
7. **Record the epoch directory through consensus:** submit a generation-0 `Finalize` (`PK_e`, sorted committee members with endpoints + ed25519 p2p keys, window, `Sharing`); the `N` byte-identical submissions dedup to one.
8. **Serve the `GetEpoch` directory** (reshare-aware) so light nodes can fetch the epoch and aggregate over the committee.
9. **Start the ONE Evaluate plane** (`eval_spawn`): the merged actor answers peers' `"Q"` with this node's DKG share, routes `"S"`, serves a peer's remote `"C"`, and gathers this host's own rounds — contributing its own shard **in-process**, since a self-addressed p2p send is silently discarded. A lifecycle bridge feeds its `EvalMailbox` the consensus directory status each finalized height, promoting the epoch Pending→Live→Expired. The gRPC OPRF backend (`DirectGateway`) is built over the same actor's `CombineHandle`.
10. **Start the proactive-reshare driver** (inert when `dedup.reshare_interval_blocks == 0`); it installs generation `g+1` into the ring and, after the crossover grace, rolls the pinned generation — both through the one `EvalMailbox`.
11. **Serve the gRPC `FingerprintService`** — compute via the `DirectGateway` backend, dedup via the `FsBackendAdapter` over the FS handle.

## Library glue

| Item | Role |
|---|---|
| `config::Config` | Loads + validates the per-process HOCON config (`Config::load`): node identity (`node`), committee timing (`committee`), dedup / FS-consensus knobs (`dedup`), gRPC front door (`grpc`), tracing (`log`). Re-exports `fp_config`'s `DedupConfig` / `GrpcConfig` / `LogConfig`. Enforces `size ≥ 4` (3f+1) and an in-range `index`. |
| `fs_adapter::FsBackendAdapter` | Bridges `fp-consensus`'s `FsHandle` → the gRPC `fp_grpc::DedupBackend` seam, forwarding `claim`/`seal` to this node's always-on FS handle so `fp-grpc` needs no consensus dependency. |

## Running

Each binary takes one HOCON config file; run one process per node index:

```sh
node-full  node0.conf   # committee node, node.index = 0
node-full  node1.conf   # node.index = 1 … one process per index in 0..size
node-light light0.conf  # storage-less API node (node.index selects a light slot)
cli compute 127.0.0.1:53000 100
```

Key config groups: `node { seed, size, index, epoch, base_port, light_nodes }` (one identity per host: node `i` binds `base_port + i`, light slot `i` binds `base_port + n + i`; port budget `n + light_nodes`), `committee { combine_timeout_ms, mesh_warmup_secs }`, `dedup { enabled, genesis_secs, block_interval_secs, … }`, `fingerprint { financial_institution_id_schemes }` (accepted `{scheme}:{value}` financial-institution identifier schemes, default `["dbc", "aba"]` — must match across the network), `grpc { listen }`, and `log { level }` (`RUST_LOG` overrides).

## Dependencies & consumers

- **Depends on:** the `fp-*` service crates — `fp-core`, `fp-node`, `fp-p2p`, `fp-grpc`, `fp-consensus`, `fp-state`, `fp-config`, `fp-types`; the commonware stack — `commonware-runtime` (tokio), `commonware-p2p` (authenticated lookup), `commonware-consensus` (Simplex), `commonware-cryptography` / `-math` / `-utils`; plus `tokio`, `serde`, `anyhow`, `tracing`/`tracing-subscriber`, `rand`, and `hex`. The gRPC surface is `volo`-based via `fp-grpc` (`volo-grpc` is a direct dev-dependency for the tests).
- **Tests** (`bin/tests/`): `multiprocess.rs` and `throughput.rs` are `#[ignore]`d e2e tests that spawn real `node-full` OS processes and drive them with a volo gRPC client (cross-process dedup; 5-node throughput + N3f1 single-node-fault liveness). `light_node.rs` is a fast in-process wiring test on the deterministic runtime + simulated p2p network — it builds the committee + directory + a light node and calls the gRPC service directly.
