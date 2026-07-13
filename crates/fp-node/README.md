# fp-node

> A committee node's keyring and **Evaluate** surface — holds a share `s_{e,i}` and answers blinded points with shards `σ_{i,j} = [s_{e,i}]B_j`.

`fp-node` is the FS data-plane **role** (spec-0004 §6, `FingerprintData`): the stateful node behind the threshold VOPRF. It owns the mutable operational state that [`fp_core`] deliberately does not — an epoch **keyring** and the key **lifecycle** — while the OPRF math itself stays in `fp_core`'s suite. For a `Live` epoch it multiplies each blinded point by its share and returns one shard per point; any `t` such shards Lagrange-combine (elsewhere) into `σ = [k_e]B`. It only ever sees **blinded** points and never reconstructs `k_e`.

Consensus-free and stateless *across* requests (spec-0004 O2): a shard is a pure function of `(share, B_j)`. The crate is transport-agnostic — the gRPC/mTLS surface is a thin wrapper layered on `FpNode` by a downstream crate/binary.

## Key types

| Item | Role |
|---|---|
| `FpNode<S>` | Committee node: per-epoch keyring + Evaluate surface |
| `Shards<S>` | One response: `node_id` + one shard per blinded point |
| `NodeError` | Evaluate rejections: unknown/not-live epoch, bad generation, invalid point |
| `EpochStatus` | Re-exported `Pending`/`Live`/`Expired` lifecycle state |
| `DEFAULT_GENERATIONS_RETAINED` | Reshare-generation ring depth (`3`) when built via `new` |

## Design notes

- **Keyring.** `install_epoch(epoch, generation, share, status)` adds this node's share; the initial `status` applies only on an epoch's *first* install (generation 0 from DKG) — a later reshare install of a new generation preserves the driven status rather than regressing `Live`. `set_status` transitions in place (open → `Live`, retire → `Expired`); `forget_epoch` erases a share.
- **S4 key erasure.** `apply_status(status_of)` syncs every held epoch to the directory's authoritative verdict for the day; an epoch reported `Expired` has its share **erased** (`forget_epoch`), destroying the secret even though the directory keeps a public tombstone. Returns the epochs erased this sync (the basis for a destruction ack). Superseded generations also zeroize on drop as the ring advances (intra-epoch forward secrecy — the point of proactive resharing).
- **`evaluate` vs `evaluate_wire`.** `evaluate` takes already-decoded `Point<S>`; `evaluate_wire` takes untrusted compressed-G1 wire bytes and decodes each through commonware's validating `G1` reader — that decode **is** the S2 check (canonical / on-curve / **in-subgroup** / non-infinity). Decode is the dominant cost (the subgroup check), so it is **fused with the shard scalar-mult in one parallel pass**; validation parallelizes alongside the multiply. A single bad point fails the whole batch with its request index (`InvalidPoint`); the epoch/liveness is checked first, so a non-live request is rejected before any decoding.
- **Parallelism.** Shards are independent, so a batch is embarrassingly parallel and spread across all cores via the process-wide shard pool (`fp_core::oprf_pool`, shared with the co-located front-door/gateway so a second rayon pool can't oversubscribe cores). Batches below `PARALLEL_THRESHOLD` (64) stay serial to dodge dispatch overhead; results preserve request order.
- **Per-epoch + per-generation shares.** Each epoch keeps a ring of the last `generations_retained` reshare generations (`with_generations_retained`, default 3), every `s_{e,g,i}` a fresh polynomial for the same `k_e`. `evaluate*` pins a `generation`; a node lacking it returns `UnknownGeneration` and is simply not selected — never a wrong-polynomial shard. Retention must stay ≥ the gateway's `active_generations` and the directory's `keep_generations` so a reshare crossover finds the node's share.
- **Never sees plaintext.** Inputs are blinded points only; the node cannot learn preimages or the epoch key.

## Dependencies & consumers

- **Depends on:** [`fp_core`] (the `FpSuite` OPRF math, `Point`/`Share`/`EpochStatus`, shared rayon pool), `commonware-codec` (validating point decode), `commonware-parallel` (the shard pool), `thiserror`. Note: `fp-state` is a **dev-dependency only** — used by tests, never at runtime.
- **Used by:** `fp-p2p`'s node-serve path (wraps `evaluate_wire` behind the gRPC/mTLS transport), `fp-consensus` reshare (drives `install_epoch`/`apply_status`), and the node-full binary.

## Testing

Tests under `tests/` exercise the node over a **real local DKG** via `fp_state`'s `Ceremony::run_local`, which deals genuine threshold shares. This gives each `FpNode` a valid `s_{e,i}`, drives the epoch lifecycle (install → `Live` → `Expired`/erase), and checks that a `t`-subset of node shards Lagrange-combines to the same `σ` the reference key would produce — plus the negative paths (non-live epoch, missing generation, and S2-invalid wire points).
