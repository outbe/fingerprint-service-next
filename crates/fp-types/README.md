# fp-types

> Single source of truth for shared FS wire constants + type aliases.

Centralizes what the FS binaries (`node-full`, `node-light`) previously duplicated behind "must match" comments: the p2p handshake **namespaces**, the multiplexed **channel ids**, the frame/backlog limits, and the **suite / scheme** type aliases. Putting them in one crate mirrors alto's `types/` crate and turns the "must match" invariant into a compile-time fact. Only truly-shared constants + aliases live here; the consensus block (`FsBlock`) stays in `fp-consensus`.

## Key items

| Item | Role |
|---|---|
| `P2P_NAMESPACE` | Auth-p2p handshake namespace (whole mesh) |
| `DEDUP_NAMESPACE` | Simplex/marshal cert namespace (full nodes) |
| `DKG_CHANNEL` / `EVAL_CHANNEL` / `DIRECTORY_CHANNEL` | Chan ids 0 / 1 / 2 |
| `DEDUP_{VOTE,CERT,RESOLVER,BACKFILL,BROADCAST}_CHANNEL` | FS-consensus chan ids 5–9 |
| `DKG_RESHARE_CHANNEL` | Proactive-reshare DKG channel (10) |
| `MAX_MSG` | Auth-p2p frame cap (1 MiB) |
| `BACKLOG` | Per-channel inbound backlog (256) |
| `Suite` | `fp_core::PsoFpV1` OPRF suite |
| `Scheme` | ed25519 Simplex certificate scheme |

## Design notes

- Fixed per-purpose channel ids (DKG=0, Evaluate=1, Directory=2, FS-consensus=5–9, DKG-reshare=10) are defined once so both binaries agree by construction — no hand-kept "must match" comment.
- Two namespaces: `P2P_NAMESPACE` authenticates every peer (full or light) into the mesh; `DEDUP_NAMESPACE` is the Simplex/marshal cert namespace only full nodes (running consensus) use.
- `DKG_RESHARE_CHANNEL` is deliberately separate from the one-shot boot `DKG_CHANNEL` so the recurring reshare driver can own a persistent channel and hand each round a fresh receiver.
- `MAX_MSG` is the authenticated-p2p frame limit (1 MiB) the consensus block-size cap budgets against; `BACKLOG` bounds inbound messages before backpressure.
- `Suite` = the production OPRF selection (BLS12-381 MinSig, `N3f1`, BN254 Poseidon2 finalization); `Scheme` = the FS validator set's ed25519 signing scheme.

## Dependencies & consumers

- **Depends on:** `fp-core` (the `PsoFpV1` suite), `commonware-consensus` (the ed25519 Simplex `Scheme`).
- **Used by:** the `fp-bin` crate at `bin/` (`node-full`, `node-light`) and `fp-consensus`.

## Testing

Const / type-alias definitions with no unit tests — exercised via the binaries + integration tests that build the mesh against these ids.
