# fp-config

> Shared, HOCON-parsed configuration for the FS node binary.

Holds the config types the FS node binary (`node-full`) uses — the dedup / FS-consensus knobs, the gRPC listener, and the log level — plus the `load` / `load_str` helpers. Files are HOCON, not TOML: `key = value` and `section { … }` blocks (HOCON reads TOML's `[section]` headers as arrays). The thin top-level `Config` (per-process `[node]` vs all-in-one `[committee]`) stays in the binary; only the shared pieces live here.

## Key items

| Item | Role |
|---|---|
| `DedupConfig` | Dedup + FS-consensus plane knobs |
| `GrpcConfig` | `FingerprintService` gRPC listener addr |
| `LogConfig` | Tracing verbosity level |
| `load` / `load_str` | Parse HOCON file / string into any `T` |

## Design notes

- Serde `Deserialize` structs resolved from HOCON via `hocon::HoconLoader`; `load` reads a path, `load_str` parses an in-memory string for tests / embedded configs.
- `DedupConfig` drives the FS lifecycle: `enabled` gates the client-facing gRPC (off by default — until opted in a node answers evaluations, claims and seals `FAILED_PRECONDITION`), `genesis_secs` is the consensus genesis instant — epoch 0 / day 0 open at it, and it is consensus-binding (stamped into the genesis block and folded into the genesis digest, so a mismatched node cannot join), `epoch_len_secs` the key-epoch length (default 604 800; a positive multiple of 7 — the calendar day is a seventh of it; equally consensus-binding), `blocks_per_epoch` the `FixedEpocher` window, and `reshare_interval_blocks` + `active_generations` the proactive-reshare cadence and how many generations stay live.
- Field- and struct-level serde defaults (`default_*` fns) mean omitted keys and whole omitted sections fall back cleanly — e.g. a missing `[dedup]` yields `DedupConfig::default()` (dedup off, reshare off, 3 generations).
- `GrpcConfig.listen` deserializes straight into a `std::net::SocketAddr`.

## Dependencies & consumers

- **Depends on:** `serde`, `hocon` (serde-support), `anyhow`.
- **Used by:** the `fp-bin` crate at `bin/` (the `node-full` binary).

## Testing

Unit tests cover HOCON section parsing, `SocketAddr` decoding, the reshare knobs, and the serde default fallbacks for omitted keys / sections.
