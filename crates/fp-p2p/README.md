# fp-p2p

> The distributed OPRF data plane — `Evaluate` / `Combine` / `GetEpoch` / DKG transport over `commonware_p2p::authenticated`.

`fp-p2p` is the FS (Fingerprint Service) transport layer. It carries the threshold VOPRF over
an authenticated commonware mesh: a front door **blinds** a batch of canonical preimages, one
host **aggregates** the committee's shards into `[k_e]B`, and the front door **verifies** the
result against `PK_e`, unblinds, and finalizes to fingerprints `F`. Fault model is `N3f1`
(`n ≥ 3f+1`, quorum = `t`).

A host has **one p2p identity**: one key, one address, one `Evaluate` channel, and one actor
serving every role on it — answering peers' `"Q"`, routing inbound `"S"`, serving a peer's
remote `"C"`, and gathering this host's own rounds. Because a self-addressed p2p send is
silently discarded (a host is never in its own router's connections map, yet `Sender::send`
still reports it accepted), a gathering host produces its OWN shard **in-process** and injects
it into the round's inbox; without that it would lose one answerer, which is fatal at
`n = 4, t = 3`.

Aggregation is **untrusted** (O3): the aggregator only ever sees blinded points, and
correctness rides the `e(σ, g₂) == e(B, PK_e)` pairing re-checked by whoever asked for the
round — never by the aggregator itself, even though it is now co-resident with a share holder.
The crate also serves the two supporting surfaces a peer needs to bootstrap — the `GetEpoch`
**directory** (canonical `EpochInfo`) and the real no-dealer **DKG / resharing** that mints the
epoch key without ever assembling `k_e`.

## Key items

| Item | Role |
|---|---|
| `eval_spawn` / `EvalMailbox` / `CombineHandle` | The host's ONE Evaluate actor and its two handles. The actor owns the `Evaluate` receiver, the `FpNode` share ring, the `generation → view` map, the `rid → inbox` routing table and the single `rid` counter — no lock and no `Arc<Mutex>` anywhere; everything else talks to it by mailbox. It never runs BLS itself: each `"Q"` is offloaded to the blocking pool (`.shared(true)`) and each round runs on its own task, so one slow round never blocks another round's routing. `EvalMailbox` is the lifecycle surface (status verdicts, reshared-share installs, generation rolls); `CombineHandle` is the front door's gather seam. |
| `DirectGateway` | The front door's **in-process** OPRF backend over a `CombineHandle`: blind → gather+combine → verify σ vs `PK_e` → unblind → finalize. Implements `OprfBackend`. |
| `GatewayClient` | The **remote** OPRF backend for a host that gathers nothing itself: blind → `"C"` to one serving host → verify σ vs `PK_e` → unblind → finalize. Also implements `OprfBackend`, so the gRPC front door is identical either way. |
| `Membership` / `gather` (private) | One gather round: fan `"Q"` out to the committee (minus self), inject this host's own shard in-process, collect `need` **sender-authenticated, per-shard-verified** (`Y_i`) shards, Lagrange-combine. |
| `directory_serve` / `DirectoryClient` (`DirFrame`) | Serve / fetch the canonical `(epoch → PK_e, committee, Y_i, window, sharing)` `EpochInfo` over p2p, via a commonware-`Codec` `DirFrame` enum (`Get` / `Found` / `Unknown`) instead of hand-rolled packing. `directory_serve_refreshing` swaps the served snapshot as reshare generations finalize. |
| `dkg_run` | One distributed DKG / reshare round for **this** node: each member is Dealer+Player of commonware's no-dealer Feldman–Desmedt, exchanging deal/ack/log frames over p2p; `k_e` is never assembled. Runs the `DkgAgreement` seam (phase 4.5) to agree the canonical qualified-dealer-log set, with fetch-by-digest recovery, then finalizes to `(sharing, own share)`. |
| `Frame` | OPRF wire frame (commonware Codec): `Evaluate` / `Shards` / `Combine` / `Combined` / `Failed`. |

## Design notes

- **One identity per host.** `Receiver::recv` takes `&mut self` and `Receiver` is not `Clone`, so a channel has exactly one possible reader: one identity ⇒ one receiver ⇒ one actor. This is what makes the in-process self-shard mandatory rather than an optimization.
- **Untrusted aggregation is the design center.** The aggregator sees only blinded points, and every combined `σ_j` is re-verified against `PK_e` (`verify_combined_batch`) by the caller. A faulty or malicious aggregator is caught there, so the trust anchor is the caller-side pairing — preserved verbatim now that one of the shards being combined is the aggregator's own.
- **Concurrent multiplexing by round id.** The actor owns the `rid → inbox` routing map with **no lock**: each round (in-process or remote `"C"`) gets a fresh `rid` and runs on its own task, and inbound `"S"` shards are routed by `rid` (`peek_tag_rid`, without decoding points). A slow/stuck round never blocks others; rounds clean up by dropping their inbox (drop-based, no explicit deregistration). A `"Q"` never touches that map — routing is tag-first — so a peer's rid space cannot collide with ours.
- **Per-shard verify + sender-auth (O3).** `gather` authenticates each shard by its **p2p sender's** share index (never the self-reported `node_id`) and batch-verifies it against `Y_{e,i}`, so one Byzantine node can neither impersonate another index nor poison the round; a stale/mis-routed shard is for different blinded points and fails the check. The in-process self-shard goes through that identical path, so the collect loop has zero special cases. A per-round deadline stops a silent sub-quorum from wedging the round.
- **A share-less host answers nothing.** With an empty `FpNode` (a light node, a not-yet-`Live` epoch, an un-held generation) an inbound `"Q"` produces no reply at all — not an error frame, not a malformed shard — so such a peer can never be counted toward another host's threshold. It still gathers normally.
- **Points carried raw for parallel, S2-validating decode.** `Evaluate` / `Shards` carry compressed 48-byte points undecoded; decode + G1 subgroup check runs in one parallel pass (`decode_points`, node `evaluate_wire`) across cores instead of serially inside the codec. `Vec` point fields are `RangeCfg`-bounded (`MAX_POINTS`) on read.
- **Every per-point OPRF stage is parallel across `fp_core::oprf_pool`.** `blind_batch`, `unblind_finalize`, and the per-point Lagrange `combine` all map over the shared pool (order-preserving, with a serial fast path below `OPRF_PARALLEL_THRESHOLD`); the CPU-bound MSM shard/combined verifies are offloaded to the runtime's blocking pool (`.shared(true)`) so they never starve the Simplex timers or gRPC handler.
- **Distributed no-dealer DKG with a Byzantine-robust agreement seam.** `dkg_run` finalizes only this node's own share; `k_e` is never reconstructed (S1). Phase 4 keeps all distinct log variants per dealer so an **equivocating** dealer is detected and excluded; the `DkgAgreement` seam settles one canonical `(dealer, digest)` set through the management consensus before anyone finalizes (`LocalAgreement` = trust-your-own-set, fork-detected-not-prevented), and fetch-by-digest recovers any agreed log that raced a node's gather deadline.
- **`DirFrame` commonware-codec directory wire.** The `GetEpoch` query/reply is a proper commonware `Codec` (member vec `RangeCfg`-bounded, endpoints `UInt`-length-prefixed, status a tagged `u8`, variable-length `Sharing` written last) — no hand-rolled offset math — so a storage-less light node reads back exactly the record it needs to gather over the committee.

## Dependencies & consumers

- **Depends on:** `fp-core` (OPRF suite `PsoFpV1`, `oprf_pool`, group types), `fp-node` (`FpNode` node-side evaluation), `fp-state` (management-plane `EpochDirectory` / `EpochInfo`, and the re-exported `DkgAgreement` / `LocalAgreement` seam), `commonware-p2p` / `-runtime` / `-cryptography` / `-codec` / `-math` / `-parallel` / `-utils`, plus `ark-bn254`, `futures`, `bytes`, `thiserror`, `tracing`.
- **Used by:** `fp-grpc` (drives `OprfBackend` — `DirectGateway` / `GatewayClient` — as the front door's OPRF path), `fp-consensus` (reshare rounds invoke `dkg_run` and roll generations through `EvalMailbox`), and the FS node binaries (which wire `eval_spawn` / `directory_serve` onto real p2p channels).

## Testing

The in-crate `tests.rs` runs against commonware's deterministic runtime + simulated
`authenticated` p2p (no sockets), so full multi-node topologies are exercised
reproducibly: the **in-process self-shard** at `need = n` (only reachable if the gatherer's
own shard never went on the wire), a **share-less** host that gathers but answers no `"Q"`,
**concurrency isolation** (independent rounds don't interfere, overlapping `rid`s across hosts
don't cross-talk, and a host keeps answering `"Q"` while its own round is stalled), Byzantine
shard rejection, sub-quorum liveness, the latest-generation pin across a reshare, DKG
**convergence** plus fault / equivocation cases (matching `PK_e` across honest nodes, exclusion
of absent/Byzantine dealers), and directory `GetEpoch` round-trips. `directory.rs` additionally
carries a focused `DirFrame` round-trip test proving the p2p keys and trailing public `Sharing`
survive the codec.
