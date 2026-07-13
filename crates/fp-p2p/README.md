# fp-p2p

> The distributed OPRF data plane — `Evaluate` / `Combine` / `GetEpoch` / DKG transport over `commonware_p2p::authenticated`.

`fp-p2p` is the FS (Fingerprint Service) transport layer that realizes the spec-0004
`front door → gateway → nodes` topology. It carries the threshold VOPRF over an
authenticated commonware mesh: the front door **blinds** a batch of canonical
preimages, a **gateway** fans them out to the committee **nodes** and aggregates their
shards into `[k_e]B`, and the front door **verifies** the result against `PK_e`,
unblinds, and finalizes to fingerprints `F`. Fault model is `N3f1` (`n ≥ 3f+1`,
quorum = `t`).

The gateway is **untrusted** (O3): it only ever sees blinded points and holds no key
material. Correctness rides the `e(σ, g₂) == e(B, PK_e)` pairing re-checked *at the
client*, never the gateway. The crate also serves the two supporting surfaces a peer
needs to bootstrap — the `GetEpoch` **directory** (canonical `EpochInfo`) and the real
no-dealer **DKG / resharing** that mints the epoch key without ever assembling `k_e`.

## Tiers & key items

| Item | Role |
|---|---|
| `node_serve` | Committee-node `Evaluate` actor: owns its `FpNode`, receives blinded points, computes `[s_{e,i}]B` shards (S2-validating via `evaluate_wire`), replies to the gateway. A `NodeControl` mailbox applies keyring status verdicts / installs reshared generations with no shared lock (`select_biased!`, eval branch first). |
| `gateway_serve` / `GatewayClient` / `LocalGateway`·`DirectGateway` | `gateway_serve` — the untrusted `Combine` aggregator: one lock-free reader demuxes client `"C"` / node `"S"` frames by round id, spawns an independent round per client, gathers `t` **sender-authenticated, per-shard-verified** (`Y_i`) shards, Lagrange-combines. `GatewayClient` — the front-door OPRF backend: blind → `Combine` → verify σ vs `PK_e` → unblind → finalize (impls `OprfBackend`). `LocalGateway` / `DirectGateway` — the co-located variant: gateway called in-process (no `"C"`/`"R"` frames) but still reaching nodes over p2p; also an `OprfBackend`, and the reshare install target. |
| `directory_serve` / `DirectoryClient` (`DirFrame`) | Serve / fetch the canonical `(epoch → PK_e, committee, Y_i, window, sharing)` `EpochInfo` over p2p, now via a commonware-`Codec` `DirFrame` enum (`Get` / `Found` / `Unknown`) instead of hand-rolled packing. `directory_serve_refreshing` swaps the served snapshot as reshare generations finalize. |
| `dkg_run` | One distributed DKG / reshare round for **this** node: each member is Dealer+Player of commonware's no-dealer Feldman–Desmedt, exchanging deal/ack/log frames over p2p; `k_e` is never assembled. Runs the `DkgAgreement` seam (phase 4.5) to agree the canonical qualified-dealer-log set, with fetch-by-digest recovery, then finalizes to `(sharing, own share)`. |
| `Frame` | OPRF wire frame (commonware Codec): `Evaluate` / `Shards` / `Combine` / `Combined` / `Failed`. |

## Design notes

- **Untrusted gateway is the design center.** The gateway never holds a key and only sees blinded points; every combined `σ_j` is re-verified by the client against `PK_e` (`verify_combined_batch`). A faulty or malicious gateway is caught there, so the trust anchor is the client-side pairing, not the aggregator.
- **Concurrent gateway multiplexing by round id.** A single reader owns the `rid → inbox` routing map with **no lock**: each `Combine` spawns its own `handle_combine` round under a fresh internal `rid`, and node `"S"` shards are routed by `rid` (`peek_tag_rid`, without decoding points). A slow/stuck round never blocks others; rounds clean up by dropping their inbox (drop-based, no explicit deregistration). The co-located `LocalGateway` runs the same demux in `reader_loop`.
- **Per-shard verify + sender-auth (O3).** `gather` authenticates each shard by its **p2p sender's** share index (never the self-reported `node_id`) and batch-verifies it against `Y_{e,i}`, so one Byzantine node can neither impersonate another index nor poison the round; a stale/mis-routed shard is for different blinded points and fails the check. A per-round deadline stops a silent sub-quorum from wedging the handler.
- **Points carried raw for parallel, S2-validating decode.** `Evaluate` / `Shards` carry compressed 48-byte points undecoded; decode + G1 subgroup check runs in one parallel pass (`decode_points`, node `evaluate_wire`) across cores instead of serially inside the codec. `Vec` point fields are `RangeCfg`-bounded (`MAX_POINTS`) on read.
- **Every per-point OPRF stage is parallel across `fp_core::oprf_pool`.** `blind_batch`, `unblind_finalize`, and the per-point Lagrange `combine` all map over the shared pool (order-preserving, with a serial fast path below `OPRF_PARALLEL_THRESHOLD`); the CPU-bound MSM shard/combined verifies are offloaded to the runtime's blocking pool (`.shared(true)`) so they never starve the Simplex timers or gRPC handler.
- **Distributed no-dealer DKG with a Byzantine-robust agreement seam.** `dkg_run` finalizes only this node's own share; `k_e` is never reconstructed (S1). Phase 4 keeps all distinct log variants per dealer so an **equivocating** dealer is detected and excluded; the `DkgAgreement` seam settles one canonical `(dealer, digest)` set through the management consensus before anyone finalizes (`LocalAgreement` = trust-your-own-set, fork-detected-not-prevented), and fetch-by-digest recovers any agreed log that raced a node's gather deadline.
- **`DirFrame` commonware-codec directory wire.** The `GetEpoch` query/reply is a proper commonware `Codec` (member vec `RangeCfg`-bounded, endpoints `UInt`-length-prefixed, status a tagged `u8`, variable-length `Sharing` written last) — no hand-rolled offset math — so a storage-less light node reads back exactly the record needed to reconstruct a gateway.

## Dependencies & consumers

- **Depends on:** `fp-core` (OPRF suite `PsoFpV1`, `oprf_pool`, group types), `fp-node` (`FpNode` node-side evaluation), `fp-state` (management-plane `EpochDirectory` / `EpochInfo`, and the re-exported `DkgAgreement` / `LocalAgreement` seam), `commonware-p2p` / `-runtime` / `-cryptography` / `-codec` / `-math` / `-parallel` / `-utils`, plus `ark-bn254`, `futures`, `bytes`, `thiserror`, `tracing`.
- **Used by:** `fp-grpc` (drives `OprfBackend` — `GatewayClient` / `DirectGateway` — as the front door's OPRF path), `fp-consensus` (reshare rounds invoke `dkg_run`), and the FS node/server binaries (which wire `node_serve` / `gateway_serve` / `directory_serve` onto real p2p channels).

## Testing

The in-crate `tests.rs` runs against commonware's deterministic runtime + simulated
`authenticated` p2p (no sockets), so full multi-node topologies are exercised
reproducibly: `Evaluate` shards over the wire end-to-end, gateway **concurrency
isolation** (independent rounds don't interfere; a stuck round doesn't block others),
DKG **convergence** plus fault / equivocation cases (matching `PK_e` across honest
nodes, exclusion of absent/Byzantine dealers), and directory `GetEpoch` round-trips.
`directory.rs` additionally carries a focused `DirFrame` round-trip test proving the
p2p keys and trailing public `Sharing` survive the codec.
