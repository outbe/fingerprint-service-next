# fp-bin

> The deployable binaries and boot wiring for the PSO Fingerprint Service (FS).

This crate (package `fp-bin`, lib `fp_bin`) holds the FS's runnable entry points plus the thin glue that stitches the service crates together at startup. There is no service logic here: every binary resolves the committee's identities and addresses, brings up the real authenticated commonware p2p mesh, and wires the `fp-*` crates (`fp-node`, `fp-p2p`, `fp-consensus`, `fp-grpc`, `fp-state`) into a running process.

**Two addressing modes, one resolver.** `fp_bin::mesh::resolve` dispatches on the presence of a `mesh { }` section and nothing else: absent (the default) the whole deployment is *derived* from a shared seed onto loopback — a single-box devnet; present, identities and addresses are *declared*, one key file per host and one cluster-wide peer list, so the deployment spans hosts. Both produce the same `Resolved`, so nothing after boot phase 1 can tell them apart.

`Fs*` throughout means **Fingerprint Service**, not file system. The committee is symmetric — `n` identical `node-full` processes (fault model N3f1: `n ≥ 3f+1`, quorum `t`) — with optional `node-light` processes scaling out the client-facing API.

## Binaries

| Binary | Role |
|---|---|
| `node-full` | One full FS committee node per OS process (the deployment target), on **ONE p2p identity**: authenticated p2p peer, distributed-DKG participant, always-on unified FS consensus + disk-resident dedup store, and the merged `Evaluate` actor (its own share + the aggregation for this host's rounds) behind the gRPC `FingerprintService` front door. `N` such processes form the FS. |
| `node-light` | A storage-less light node: joins the mesh, fetches the epoch directory (`GetEpoch`) from full nodes, and runs the SAME merged `Evaluate` actor with an empty share ring — so it aggregates the committee's shards without holding one, answering no `"Q"` at all. Serves the compute-only gRPC API (`NoDedup`), with no DKG / consensus / storage of its own. Horizontal scaling of the client API. |
| `cli` | A thin gRPC client for the `FingerprintService`: `cli compute <addr> <units>` (one compute-only fingerprint) / `cli batch <addr> <units> [ctx-hex]` (a one-item claim; with a 32-byte context cursor it records/deduplicates `F`). Plus `cli keygen --out <key-file> --address <host:port> [--egress <ip>]`, which mints a host's p2p identity for an explicit `mesh { }` deployment: it writes the private key `0600` (refusing to overwrite) and prints the peer line to publish. |

## Boot flow (node-full)

The binary is CLI/config parsing plus runtime bring-up; everything below happens in `Engine::run_full` (`bin/src/engine/wiring.rs`), measured against a boot stopwatch so the log reads as a boot timeline:

1. **Load config + runtime.** Parse the HOCON config, init tracing, start the commonware tokio runtime with 4 cooperative workers (consensus loops must not starve the OPRF gather + gRPC handler) plus the blocking pool and the process-wide rayon OPRF pool.
2. **Resolve this host's identity, listen address and the tracked mesh** (`mesh::resolve`) — **one identity per host**, and the one place the two addressing modes differ. *Seed mode* deterministically draws `n` node keys (`0..n`) then any reserved light-node keys (`n..n+light_nodes`), every process deriving the identical set and selecting its own by `index`, all on loopback. *Mesh mode* reads this host's key off disk and transcribes the declared `committee_peers` / `light_peers` into the same tracked mesh. Either way the share index is the **sorted position of the host's public key** in the committee — derived, never configured.
3. **Bring up this host's ONE p2p peer** and register the multiplexed channels (`engine/channels.rs`) — the whole 8-id registry: DKG `0` (every ceremony — boot, rollover, reshare — `key_round`-tagged per round), Evaluate `1`, Directory `2`, and the FS-consensus quintet `3–7` (vote/cert/resolver/backfill/broadcast). Because there is only one identity, every `Recipients::All` consensus frame lands on a channel this peer has actually registered — no drain sinks are needed.
4. **Start the always-on unified FS engine FIRST, before any ceremony** — `FsState` + freezer-backed dedup store + `FsEngine` on channels `3–7`. Simplex is natively cold-boot-safe (it finalizes nothing until quorum connects), so consensus liveness — not a warmup timer — is the boot's readiness signal. This one Simplex log is never aborted and orders both dedup and management commands.
5. **Start the ONE Evaluate plane** (`EvalActor::start`, empty share ring): the merged actor answers peers' `"Q"` with whatever shares this node holds, routes `"S"`, serves a peer's remote `"C"`, and gathers this host's own rounds — contributing its own shard **in-process**, since a self-addressed p2p send is silently discarded. A lifecycle bridge feeds its `EvalMailbox` the consensus directory status each finalized height, promoting each epoch Pending→Live→Expired. The gRPC OPRF backend (`DirectGateway`) is built over the same actor's `CombineHandle`.
6. **Start the keyring driver with its boot half armed** (`KeyringDriver` + `BootParams`): one serialized, height-anchored, **fail-safe** gen-0 DKG per in-window epoch not already in the consensus directory — agreed through the FS consensus (`FsConsensusAgreement`), no party ever holds `k_e` — each followed by its generation-0 `Finalize` (`PK_e`, sorted committee members with endpoints + ed25519 p2p keys, window, `Sharing`; the `N` byte-identical submissions dedup to one). A ceremony that catches a half-connected committee WARNs and retries at a later finalized height — the node never exits for a slow mesh. The same driver then rolls epochs forward weekly and reshares on the `R`-block cadence, all through the one `EvalMailbox`.
7. **Wait for boot:** gRPC serving and directory publication begin only once every in-window epoch's gen-0 `Finalize` is applied (no timeout; periodic WARN while waiting).
8. **Serve the `GetEpoch` directory** (rollover- + reshare-aware) so light nodes can fetch the epoch and aggregate over the committee.
9. **Serve the gRPC `FingerprintService`** — compute via the `DirectGateway` backend, dedup via the `FsBackendAdapter` over the FS handle.

## Library glue

| Item | Role |
|---|---|
| `config::Config` | Loads + validates the per-process HOCON config (`Config::load`): node identity (`node`), the optional explicit peer mesh (`mesh`), committee timing (`committee`), dedup / FS-consensus knobs (`dedup`), gRPC front door (`grpc`), tracing (`log`). Re-exports `fp_config`'s `DedupConfig` / `GrpcConfig` / `LogConfig`. `Config::mode()` selects the addressing mode by the **presence of `mesh { }`** and rejects every half-configured state (a seed-mode key beside a `mesh { }` block, or a missing seed scalar without one); the `size ≥ 4` / in-range-`index` checks are seed mode's. |
| `mesh` | Identity + address resolution, one `Resolved` per mode. `resolve(&Config, role)` is the single entry point both binaries boot from, dispatching on `Config::mode()`. `derive_mesh` / `resolve_seed` are the untouched seed derivation (loopback, ports from `base_port`); `resolve_mesh` interprets an explicit `mesh { }` section — parsing keys, `ip:port` / `hostname:port` addresses and egress IPs into the tracked `Map<PublicKey, Address>` — and fails at startup, naming the offending key, on anything a mesh cannot express. The share index is a key's **sorted** position in the committee set in both modes. |
| `keyfile` | An ed25519 private key on disk: 64 hex characters, `0600`, never overwritten, and no error ever names a byte of the contents. |
| `fs_adapter::FsBackendAdapter` | Bridges `fp-consensus`'s `FsHandle` → the gRPC `fp_grpc::DedupBackend` seam, forwarding `claim`/`seal` to this node's always-on FS handle so `fp-grpc` needs no consensus dependency. |
| `oprf_adapter::OprfBackendAdapter` | Bridges the in-process `DirectGateway` → the gRPC `fp_grpc::OprfBackend` seam (inherent `fingerprint_batch` passthrough + typed error mapping) so `fp-grpc` needs no fp-p2p dependency. |
| `keyring_adapter::{EvalSink, CeremonyRound}` | Production adapters for the keyring driver's `GenerationSink` / `DkgRound` seams — over the real `EvalMailbox` and the real `Ceremony` (spawned `.shared(true)`) — so `fp-consensus` needs no fp-p2p dependency. |

## Running

Each binary takes one HOCON config file; run one process per node index:

```sh
node-full  node0.conf   # committee node, node.index = 0
node-full  node1.conf   # node.index = 1 … one process per index in 0..size
node-light light0.conf  # storage-less API node (node.index selects a light slot)
cli compute 127.0.0.1:53000 100
```

Key config groups: `node { seed, size, index, epoch, base_port, light_nodes }` (one identity per host: node `i` binds `base_port + i`, light slot `i` binds `base_port + n + i`; port budget `n + light_nodes`), `committee { combine_timeout_ms, ... }`, `dedup { enabled, genesis_secs, block_interval_secs, … }`, `fingerprint { financial_institution_id_schemes }` (accepted `{scheme}:{value}` financial-institution identifier schemes, default `["dbc", "aba"]` — must match across the network), `grpc { listen }`, and `log { level }` (`RUST_LOG` overrides).

That seed derivation puts every host on loopback, so it is a **single-box devnet default** — and only that. The `seed` is a `u64` in plaintext in every node's config from which *every* node's private key is a deterministic function, so anyone who can read one config file can impersonate any committee member; the space it is drawn from is small enough that a search recovers the committee from a single published public key. Upstream documents its analogous `Signer::from_seed` in the same terms — *"This function is insecure and should only be used for examples and testing."* **Seed mode is never a security boundary.**

To run across hosts, add a `mesh { }` section — its presence switches addressing from derived to declared, and `node { seed, size, base_port, light_nodes }` must then be removed (each is a hard load error next to it). Mint one key per host with `cli keygen`, and give every host — full and light — a byte-identical copy of the cluster-wide block:

```hocon
node { index = 0, epoch = 2907 }          # index is STORAGE identity only in mesh mode
mesh {
  listen           = "0.0.0.0:18100"      # BIND only; peers dial this host's entry below
  private_key_file = "/etc/fp/node.key"   # 0600; its public half must be listed exactly once
  committee_peers = [                     # cluster-wide, byte-identical, ≥ 4 (3f+1)
    { public_key = "…", address = "fp0.example.net:18100", egress = "203.0.113.10" },
    { public_key = "…", address = "203.0.113.11:18100" },   # egress defaults to the address IP
    # …
  ]
  light_peers       = [ ]                 # storage-less node-light hosts, tracked but not in the committee
  profile           = "recommended"       # or "local" — DEV/TEST ONLY (loopback handshake quota)
  allow_private_ips = false               # true for ANY VPC / VPN / Tailscale / loopback deployment
  bypass_ip_check   = false               # global, not per-peer; prefer a correct `egress`
}
```

A hostname `address` is resolved fresh on every dial attempt and therefore needs an explicit `egress` (the source IP its inbound connections arrive from — an IP, never a socket, and never dialed). The share index is **not** configurable in either mode: it is the sorted position of a host's public key in the committee, so reordering `committee_peers` renumbers nothing. `node.index` keeps its name in mesh mode but is **storage identity only** — it names `$FP_STORAGE_DIR/node{index}` and the `fs-{index}` partitions; keep it stable for the life of a host's data directory.

`resolve` runs before any socket is opened, and every half-configured mesh is rejected there naming the offending key (a key whose public half is not in this role's peer list, a duplicate peer or address, an unparseable key/address/egress/profile, a non-global address with `allow_private_ips = false`, a group-readable key file, …) — because a mesh mismatch is otherwise invisible: nothing is gossiped and a link that never authenticates is logged at `debug!`. What `resolve` cannot reject — nothing signs the table — is a cluster-wide block that *differs between hosts*, which presents as a DKG that never completes; so it also logs `committee_fp`, a hash of this host's resolved committee table (sorted, normalised, so declared order and per-host fields are not in it). Every host in one cluster prints the same value; the odd one out holds the divergent list. **Key rotation and membership change are out of scope**: replacing a host's p2p key or adding a member means editing the cluster-wide block everywhere and restarting. (Share rotation is separate and *is* solved — `dedup.reshare_interval_blocks`.) The full operator runbook is in [`deploy/README.md`](../deploy/README.md).

## Dependencies & consumers

- **Depends on:** the `fp-*` service crates — `fp-core`, `fp-node`, `fp-p2p`, `fp-grpc`, `fp-consensus`, `fp-state`, `fp-config`, `fp-types`; the commonware stack — `commonware-runtime` (tokio), `commonware-p2p` (authenticated lookup), `commonware-consensus` (Simplex), `commonware-cryptography` / `-math` / `-utils`; plus `tokio`, `serde`, `anyhow`, `tracing`/`tracing-subscriber`, `rand`, and `hex`. The gRPC surface is `volo`-based via `fp-grpc` (`volo-grpc` is a direct dev-dependency for the tests).
- **Tests** (`bin/tests/`): `multiprocess.rs`, `throughput.rs`, `light_multiprocess.rs`, `mesh_mode.rs`, `mesh_dns.rs` and `mesh_recommended.rs` are `#[ignore]`d e2e tests that spawn real `node-full` / `node-light` OS processes and drive them with a volo gRPC client (cross-process dedup; 5-node throughput + N3f1 single-node-fault liveness; a light node holding its links in a real committee; and the same four-node committee run entirely through explicit **mesh mode**, keys minted by the real `cli keygen`). The three mesh files vary one thing each: `mesh_mode.rs` declares peers as `ip:port` under `profile = "local"`; `mesh_dns.rs` declares them by NAME (`localhost:PORT` + `egress`), so `Ingress::Dns`, per-dial resolution and the pre-handshake source-IP filter are exercised, with two negative probes (an unresolvable name, a wrong `egress`) that pin those as the *cause* of a failure; `mesh_recommended.rs` runs the production `profile = "recommended"` on shared loopback, where the per-source-IP handshake quota costs two to three 60–90 s dial rounds (measured: mesh complete at 78–118 s — absorbed by the fail-safe boot-round retries, no warmup knob). `mesh_mode.rs` and `mesh_dns.rs` also carry fast, *non*-ignored tests — an unlisted key kills the process at startup, and a hostname `Hostname` rejects is refused by `parse_ingress` and by `cli keygen` rather than becoming a peer nobody dials. `light_node.rs` is a fast in-process wiring test on the deterministic runtime + simulated p2p network — it builds the committee + directory + a light node and calls the gRPC service directly.
