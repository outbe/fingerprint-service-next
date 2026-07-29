# FS node image (phase-0)

This directory publishes the **Fingerprint Service node image**. It does **not** contain
any config or genesis — those are operator-supplied at run time and intentionally kept out
of the repo for now (they carry the committee's identities/epoch/genesis instant and the
deployment topology, which are environment-specific).

| File | Purpose |
|---|---|
| `Dockerfile` | Multi-stage build of `node-full` / `node-light` / `cli` (entrypoint `node-full`). The `pso-poseidon` dep is a git dependency pinned in `Cargo.lock`, so `cargo` fetches it — self-contained. |
| `../.github/workflows/release.yml` | On a `vX.Y.Z` tag, builds the image multi-arch (amd64 + arm64, native runners) and publishes it to GHCR. |

## The published image

Released on each `vX.Y.Z` tag to:

```
ghcr.io/psonet/fingerprint-service-next:X.Y.Z    # also :X.Y and :latest
```

It bundles all three binaries; `node-full` is the entrypoint (override for the others).

## Running a node (operator supplies the config)

The container takes a HOCON config **path** as its argument — you provide the file; nothing
is baked in.

```sh
# A full validator: mount your config + a persistent store volume.
docker run -d --name fp-node0 \
  -v /etc/fp/node0.conf:/etc/fp/node.conf:ro \
  -v fp-node0-data:/data \
  ghcr.io/psonet/fingerprint-service-next:latest \
  /etc/fp/node.conf

# A client-facing light node (compute-only):
docker run -d --name fp-light0 --entrypoint node-light \
  -v /etc/fp/light0.conf:/etc/fp/node.conf:ro \
  ghcr.io/psonet/fingerprint-service-next:latest \
  /etc/fp/node.conf

# A health/compute probe (the cli is in the image):
docker run --rm --entrypoint cli \
  ghcr.io/psonet/fingerprint-service-next:latest \
  compute <grpc-host:port> 1
```

Persistent state lives at `$FP_STORAGE_DIR` (default `/data`) as `/data/node<index>` — mount
a volume there for each validator.

## Config schema (what an operator must supply)

HOCON, parsed with `deny_unknown_fields`. Fields (see `bin/src/config.rs` / `fp-config`):

```hocon
node      { seed, size, index, epoch, base_port, light_nodes }
committee { combine_timeout_ms, mesh_warmup_secs, ... }
dedup     { enabled, genesis_secs, block_interval_secs, ... }   # node-full only
fingerprint { financial_institution_id_schemes = ["dbc", "aba"] }
grpc      { listen = "0.0.0.0:PORT" }
log       { level = "info" }
```

`fingerprint.financial_institution_id_schemes` is the set of `{scheme}:{value}` identifier
schemes the node accepts as fingerprintable (default `dbc` + `aba`); anything else is
rejected as `INVALID_ARGUMENT` (the exception path). An empty or malformed list fails at
startup.

All nodes in a committee MUST share `seed`/`size`/`base_port`/`epoch`/`genesis_secs` (they
derive the identical mesh + committee) **and `financial_institution_id_schemes`** (it gates
what enters `canonical(tx)`, so a mismatch silently splits one institution across dedup
buckets); only `index` and the gRPC port differ. `node-light`
needs `light_nodes >= 1` and its `index` selects a light slot.

**One p2p identity per host.** `derive_mesh` draws `size` node keys (`0..n`) then
`light_nodes` light keys (`n..n+light_nodes`), and binds node `i` at `base_port + i` and
light slot `i` at `base_port + n + i`. The p2p port budget is therefore `size + light_nodes`
contiguous ports from `base_port` — reserve that range, and nothing beyond it.

## ⚠️ Single-host committee (current)

The p2p mesh is **loopback-addressed** — `bin/src/mesh.rs::derive_mesh` binds every peer at
`127.0.0.1:base_port + i` (node `i`) / `127.0.0.1:base_port + n + i` (light slot `i`). So a
committee's processes must share one network namespace (one host; e.g. containers with
`network_mode: host` on Linux). This fits a genesis phase-0 (single operator). **Multi-host
is a follow-up**: the mesh needs configurable per-node peer addresses, and per-node signing
keys must be provisioned rather than derived from `seed`.

## Not in this repo (operator-supplied / follow-ups)

- **Config + genesis** (the committee identities/epoch/genesis instant) and the **multi-node
  topology** (compose / orchestration) — supplied per environment, kept out for now.
- **Failover** — the `N3f1` survive-one-fault behavior is already proven at the process level
  by `bin/tests/throughput.rs` (kill-one-of-five keeps serving) and `bin/tests/multiprocess.rs`
  (cross-node dedup/seal survives a node loss); a deployment-level drill is an operator step.
- **Metrics/Prometheus** endpoint, **mTLS** at the public edge (the code has a `tls` feature +
  `serve_mtls`; provision certs), and **multi-host** mesh — later milestones.
