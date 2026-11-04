# fp-types

> Single source of truth for shared FS wire constants + type aliases, plus the dedup outcome vocabulary.

Centralizes what the FS binaries (`node-full`, `node-light`) previously duplicated behind "must match" comments: the p2p handshake **namespaces**, the multiplexed **channel ids** with their quotas, the frame/backlog limits, and the **suite** type alias. Putting them in one crate mirrors alto's `types/` crate and turns the "must match" invariant into a compile-time fact. The `dedup` module holds the dedup **outcome vocabulary** (`ClaimEntry`/`ClaimOutcome`/`ClaimStatus`/`ClaimRefusal`/`ClaimCheck`/`LoaderContext`/`SealHandle`/`SealRecord`) so transport-facing crates (fp-grpc) can speak it without an fp-state — and thus commonware-storage/runtime — dependency. Otherwise only truly-shared constants + aliases live here; the consensus block (`FsBlock`) stays in `fp-consensus`.

## Key items

| Item | Role |
|---|---|
| `P2P_NAMESPACE` | Auth-p2p handshake namespace (whole mesh) |
| `FS_NAMESPACE` | Simplex/marshal cert namespace (full nodes) |
| `DKG_CHANNEL` / `EVAL_CHANNEL` / `DIRECTORY_CHANNEL` | Chan ids 0 / 1 / 2 |
| `FS_{VOTE,CERT,RESOLVER,BACKFILL,BROADCAST}_CHANNEL` | FS-consensus chan ids 3–7 |
| `*_QUOTA_PER_S` | Per-channel inbound quotas — the real backpressure, and the mailbox size |
| `MAX_MSG` | Auth-p2p frame cap (1 MiB) |
| `key_round(epoch, generation)` | The packed DKG/agreement round namespace |
| `Suite` | `fp_core::PsoFpV1` OPRF suite |
| `dedup::*` | Claim/seal outcome vocabulary shared by fp-state and fp-grpc |

## Design notes

- Fixed per-purpose channel ids — the whole registry is 8 contiguous ids, 0–7 (DKG=0, Evaluate=1, Directory=2, FS-consensus=3–7) — are defined once so both binaries agree by construction; the registered set is pinned literal by `bin/src/engine/channels.rs`'s assertion test, and `docs/channels.md` is the full semantic table.
- ONE DKG channel carries **every** ceremony (gen-0 boot, rollover, proactive reshare): the keyring driver is the single owner, serializes its rounds, and tags every frame with `key_round(epoch, generation)` — that is the cross-round isolation a second id used to provide.
- Two namespaces: `P2P_NAMESPACE` authenticates every peer (full or light) into the mesh; `FS_NAMESPACE` is the Simplex/marshal cert namespace only full nodes (running consensus) use.
- `MAX_MSG` is the authenticated-p2p frame limit (1 MiB) the consensus block-size cap budgets against. A channel's quota is both its rate and its size: commonware-p2p 2026.9 preallocates each inbound mailbox at `node.max_peers_per_set x burst`, and that mailbox is a drop threshold, not backpressure — a frame arriving full is silently discarded, while exceeding the quota sleeps the peer's read loop. 2026.7 took the capacity as an argument (a flat `BACKLOG` = 256), so raising a quota used to be free and no longer is.
- `Suite` = the production OPRF selection (BLS12-381 MinSig, `N3f1`, BN254 Poseidon2 finalization). No consensus-scheme alias lives here: the crate deliberately depends on nothing heavier than `fp-core` + `commonware-codec`, so it is the leaf every plane can share.

## Dependencies & consumers

- **Depends on:** `fp-core` (the `PsoFpV1` suite, `Fr`) and `commonware-codec` + `bytes` (the dedup vocabulary's wire codecs) — codec traits only, no storage/runtime.
- **Used by:** the `fp-bin` crate at `bin/` (`node-full`, `node-light`), `fp-consensus`, `fp-state`, and `fp-grpc` (the dedup vocabulary + channel registry).

## Testing

`key_round` collision-freedom and the dedup vocabulary's codec round-trips are unit-tested here; the channel ids are exercised via the binaries + integration tests that build the mesh against them, and pinned by the registry assertion in `bin/src/engine/channels.rs`.
