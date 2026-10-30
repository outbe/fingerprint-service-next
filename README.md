# pso-transaction-fingerprinting

A distributed fingerprint service: a threshold **VOPRF** committee that turns a
transaction into a stable, unlinkable 32-byte fingerprint `F`, paired with
consensus-ordered global deduplication that lets each `F` be claimed exactly
once. No node ever sees the raw transaction, and no node ever holds the key.

> ⚠️ **Alpha / research code.** Unaudited and not production-ready; the APIs,
> storage formats, and the protocol itself change without notice. Do not use
> with real value.

## How to build

Prerequisites: a recent Rust toolchain — [`mise`](https://mise.jdx.dev) pins the
version the project builds with. No `protoc` needed; the gRPC stubs are
generated at build time by `volo-build`.

```bash
mise install               # installs the pinned Rust toolchain
cargo build --workspace    # the three binaries and every crate
cargo test  --workspace    # unit + deterministic-runtime tests, no real processes
```

Heavy end-to-end tests spawn real OS processes and are `#[ignore]`d; run them
with `cargo test -p fp-bin --test multiprocess -- --ignored` on a thermally cool
host.

### Build cache

Every distinct package selection (`-p`), feature set, `RUSTFLAGS` value and
toolchain is a separate build variant under `target/`, and cargo never prunes
the ones no longer in use. Prefer `--workspace` invocations and keep lint
flags on the tool (`cargo clippy -- -D warnings`) rather than in `RUSTFLAGS`,
which rebuilds every dependency into a new variant.

Dev builds keep no incremental cache and only line-table debuginfo (see
`[profile.dev]` in `Cargo.toml`); `CARGO_INCREMENTAL=1` re-enables the cache
for a session. To reclaim space without recompiling dependencies:

```bash
# Drop every variant of the workspace crates; dependencies stay cached
cargo clean --workspace
```

## How to run

A committee is `n` identical `node-full` processes (`n >= 3f+1`, so 4 is the
smallest). A config file is an override set against the embedded reference
defaults — print the complete effective baseline (every field, defaults
active, required fields marked) with `node-full --print-default-config`. Every process derives the whole committee — identities, ports, share
indices — from the shared `seed`/`size`/`base_port`, so the only per-node config
is `index` and the gRPC port. Write one config per node and start them:

```bash
for i in 0 1 2 3; do
  cat > node$i.conf <<EOF
node        { seed = 7, size = 4, index = $i, base_port = 18100 }
committee   { combine_timeout_ms = 8000 }
dedup       { enabled = true, genesis_secs = 1758628800, block_interval_secs = 1 }
fingerprint { financial_institution_id_schemes = ["dbc", "aba"] }
grpc        { listen = "127.0.0.1:1800$i" }
log         { level = "info" }
EOF
done

for i in 0 1 2 3; do ./target/debug/node-full node$i.conf & done
```

A committee serves **every key epoch whose 28-day validity window is open** —
epochs are **genesis-relative** settlement weeks, independent of the calendar
(`epoch = floor((settlement_secs − genesis_secs) / 604800)`; epoch 0 opens at
`dedup.genesis_secs` and a new epoch opens every 7 days of network time), each
valid from its first day through 21 days past its last. Settlements dated
before genesis — possible inside the 21-day acceptance window at launch —
saturate into epoch 0, so the launch backlog is servable from day one with no
backfill epochs. At first boot the committee runs the single epoch-0 DKG, and
thereafter **rolls forward automatically**: `rollover_lead_days` before each
new week opens, the keyring driver runs a fresh DKG for it — no restart, no
config bump. The values above boot at epoch 0, which is what the bundled
client's demo transaction (settled at the genesis instant) lands in.

Each node logs a boot timeline — peer up, mesh warmup, DKG complete, epoch
finalized, `ready — serving FingerprintService`. Once ready, drive any node's
gRPC front door with the bundled client:

```bash
./target/debug/cli compute 127.0.0.1:18000 100    # compute-only fingerprint
./target/debug/cli batch   127.0.0.1:18000 100 $(openssl rand -hex 32)   # + dedup claim
```

`compute` returns `F` and nothing else. `batch` additionally records `F` under a
32-byte `loader_context` through consensus, so a second call with the same
amount under a *different* context reports `DUPLICATE`.

The configs above are **seed mode**: one box, every identity and address derived
from the shared `seed`. To run a committee **across hosts**, mint one key per
host and declare the cluster instead:

```bash
cli keygen --out /etc/fp/node.key --address fp0.example.net:18100 --egress 203.0.113.10
# → { public_key = "1f0a…3f5a", address = "fp0.example.net:18100", egress = "203.0.113.10" },
```

Collect the printed lines into one `mesh.committee_peers` block, copy it
byte-identically to every host, and give each host its own `listen` and
`private_key_file` — see [Configuration](#configuration) and
[`deploy/README.md`](deploy/README.md).

A container image carrying all three binaries is published to
`ghcr.io/psonet/fingerprint-service-next` on each release tag; it takes the same
HOCON config, mounted at run time.

## Configuration

HOCON, one file per process, parsed with `deny_unknown_fields` — a mistyped key
is a startup error, never a silently defaulted one.

| Section | Keys |
|---|---|
| `node` | `index`, `epoch` in both modes; `seed`, `size`, `base_port`, `light_nodes` in **seed mode** only — node `i` binds `base_port + i`, light slot `i` binds `base_port + n + i` |
| `mesh` | **mesh mode**: `listen`, `private_key_file`, `committee_peers`, `light_peers`, `profile`, `allow_private_ips`, `bypass_ip_check` — declared identities and addresses, for a committee spread across hosts |
| `committee` | `combine_timeout_ms`, DKG/reshare phase and agreement deadlines (no mesh-warmup knob: gen-0 boot DKGs are height-anchored, fail-safe keyring-driver rounds) |
| `dedup` | `enabled`, `genesis_secs`, `block_interval_secs`, `blocks_per_epoch`, `reshare_interval_blocks` (`0` disables proactive resharing), `rollover_lead_days` (days of DKG lead before each new week opens; default `2`, `0` = **kill switch** back to single-epoch behavior), `active_generations` |
| `fingerprint` | `financial_institution_id_schemes` — the accepted `{scheme}:{value}` identifier schemes, default `["dbc", "aba"]` |
| `attesters` | `addresses` — a statically provisioned attester set, for compute-only and dev deployments; empty (the default) accepts no seals. `authenticate` (true) — `false` switches the seal check off entirely, dev only, and is rejected next to any source |
| `l2` | `rpc_url` (required when present), `poll_secs` (5), `max_stale_secs` (600), `boot_wait_secs` (30) — the attester set read from the co-located L2 node. **Presence selects it**, and it is mutually exclusive with a non-empty `attesters.addresses` |
| `grpc` | `listen` |
| `log` | `level` (`RUST_LOG` overrides) |

**Two addressing modes, chosen by the presence of `mesh { }` and nothing else.**
Without it, every identity and address is derived from `seed`/`size`/`base_port`
onto loopback — a single-box devnet default, and never a security boundary,
since the `seed` sits in plaintext in every config and every node's private key
is a deterministic function of it. With it, each host holds one key
(`cli keygen`) and the cluster's peer table is declared, so the committee can
span hosts. Mixing the two is a hard startup error naming the offending key,
not a silently ignored leftover.

Whichever mode, every node must agree on `epoch` and on
`financial_institution_id_schemes` (it gates what enters the canonical preimage,
so a mismatch splits one institution across dedup buckets instead of failing
loudly), plus — in mesh mode — a byte-identical `committee_peers` block, whose
text each host stringifies into the generation-0 directory.

**Who may seal, and where that set comes from.** A `SealBatch` is authenticated by
recovering the signer of its `attester_sig` and requiring that address to be an
active attester — the check never changes; only the source does. A **sealing
node** configures `l2 { rpc_url = "http://127.0.0.1:8546" }` and reads the
finalized `AttesterRegistry` from the co-located PSO L2 node
(`attesters_snapshot`, polled every `poll_secs`), which is the only source that
carries suspension: a revocation on L2 is refused here one poll later, with no
file edit and no restart. A **compute-only or dev** deployment writes the set
down in `attesters.addresses` instead. Configuring both is a startup error
naming both keys, and configuring neither accepts no seals at all.

The L2 read **fails closed, twice**: with no snapshot, or one older than
`max_stale_secs`, the node admits nobody — including addresses the last snapshot
listed — and says so in a rate-limited warning naming the stuck height and age.
At boot it waits up to `boot_wait_secs` for its first snapshot and **refuses to
start** without one, rather than coming up healthy and answering
`PERMISSION_DENIED` to every seal. Nodes poll independently and may briefly
disagree about one address; that is fine, because this is *admission*, not
consensus — each node decides alone about the request in its hands, and the seal
consensus replicates carries the attester the admitting node verified.

`node-light` is a storage-less front-end: it joins the mesh, fetches the epoch
directory from a full node, and combines against the committee, serving the
compute-only API with no DKG, consensus, or disk of its own. It serves the same
multi-epoch window: at boot it probes the full in-window set, and a directory-sync
actor (every `committee.directory_refresh_secs`, default 30 s) picks up reshares
and rollovers, retiring an epoch — clock-free — once its `+4` successor appears.
Reserve its slot with `node.light_nodes >= 1` in seed mode, or list it in
`mesh.light_peers` in mesh mode — every full node must know it either way, since
an authenticated link forms only if both sides carry the other's entry.

## Repository layout

| Crate | Role |
|---|---|
| `fp-core` | The crypto suite: threshold VOPRF over BLS12-381 (blinded points in G1, keys in G2, pairing verify), `F` as a BN254 scalar, ed25519 identities, the `n >= 3f+1` fault model |
| `fp-canonical` | The deterministic canonical preimage — the exact bytes hashed to the curve, plus the accepted-scheme policy |
| `fp-node` | The `Evaluate` role: holds a per-epoch, per-generation share and returns shards for blinded points |
| `fp-state` | The replicated state machines the log applies into: committee/directory/DKG management, the disk-resident dedup claim and seal store, and the unified state composing both |
| `fp-consensus` | The always-on unified log: Simplex plus marshal, the DKG-agreement seam, and the proactive-reshare driver |
| `fp-p2p` | Authenticated transport, one p2p identity per host: the merged Evaluate actor (answers peers' shard requests, routes replies, serves a remote combine, and gathers its own rounds — contributing its own shard in-process), DKG and reshare, and epoch-directory serve/fetch |
| `fp-grpc` / `fp-client` | The client-facing service (v1 compute-only, v2 dedup and seal) and a typed client for it |
| `fp-l2` | The L2 read behind the service's attester seam: a JSON-RPC poll of the co-located node's finalized `AttesterRegistry`, answered from a fail-closed snapshot |
| `fp-config` / `fp-types` | HOCON config types; shared p2p namespaces, channel IDs, and suite aliases |
| `bin/` | The `node-full`, `node-light`, and `cli` binaries plus their boot wiring |
| `deploy/` | The node container image — build and publishing, config supplied at run time |

The deep design lives in [`docs/unified-plane-architecture.md`](docs/unified-plane-architecture.md).

## Key principles

- **Blind by construction.** The committee only ever sees blinded points. The
  raw transaction, its amount, and the blind never leave the caller, so privacy
  does not depend on nodes behaving well.
- **No single holder of the key.** `k_e` exists only as a `t`-of-`n` sharing,
  produced by a dealerless DKG. Compromising fewer than `t` nodes yields nothing.
- **Two keys per epoch, one ceremony.** Every DKG (and every reshare) deals two
  independent polynomials: the OPRF key `k_e` (`PK_e`), which only ever
  evaluates caller-supplied blinded points, and the attestation key `s_e`
  (`PK_att`), which only ever signs statements the committee's own state
  establishes — seal handles and epoch directory entries. The OPRF cannot sign:
  a client that submits `H2C(m, DST_SEAL)` as its "blinded point" walks away
  with `k_e·H2C(m, DST_SEAL)`, a valid signature under `PK_e` over any `m` of
  its choosing. That is why certificates verify under `PK_att` and never under
  `PK_e`, and why no tag alone could separate the two roles.
- **Untrusted aggregation.** The gateway that fans work out and combines shards
  is a liveness dependency only — every result is re-verified against the
  consensus-finalized public key, so a forged or under-threshold result is
  rejected rather than trusted.
- **One log orders everything.** Dedup claims, seals, committee changes, and the
  epoch directory all ride a single always-on Simplex log, so every node applies
  the same commands in the same order and there is no second consensus to keep
  in sync.
- **Determinism over wall-clock.** Everything the committed state depends on is
  order-derived — sorted maps, height-derived time, no RNG — so replay and
  cross-node agreement are exact.
- **Byte-frozen canonical form.** The preimage layout is do-not-mutate: any
  change to its fields, order, or normalization is a new spec version, never an
  in-place edit, because determinism across independent implementations rests on
  those exact bytes.
- **Actor-first, simulation-compatible.** Stateful components are single-owner
  actors coordinating by message passing, running on the runtime abstraction, so
  the real code path also runs deterministically under the simulation runtime.

## Key features

- **Distributed threshold VOPRF.** Any `t` of `n` nodes produce a fingerprint;
  the result is independent of the blind and stable across nodes and time.
- **Batch-at-a-time compute.** A batch of items is one committee fan-out round
  and one verify, not one round per item.
- **Consensus-ordered global dedup.** Each `(epoch, F)` is claimed at most once;
  retries under the same context are idempotent, and cross-node collisions
  resolve first-wins by consensus order.
- **Two-step seal, with a committee certificate.** A batch's declared contents
  are bound to the records it actually won and finalized in the replicated
  store, and the committee threshold-signs the resulting handle with the
  epoch's **attestation shares** (`s_e`, dealt in the same ceremony as the OPRF
  key, reshared with it, and never used for an evaluation), under the seal
  hash-to-curve tag. The signature covers the batch's own count and fold as
  well as the committee's epoch and day, so a certificate states *what* was
  sealed rather than merely that something was; the key and the tag are
  delivered with every seal, so no consumer configures a committee.
- **A self-certifying epoch directory.** Every finalized epoch has one canonical
  entry (`version ‖ epoch ‖ PK_att ‖ dst ‖ start_wwd ‖ members_hash ‖ prev_hash`,
  digested with keccak256) built once from the epoch's first generation, and
  the entry of epoch `e+1` is threshold-signed by the epoch-`e` committee with
  its attestation shares as soon as `e+1` finalizes; the signature is agreed
  through consensus, stored beside the entry and served with every seal and by
  `GetEpoch`. A verifier walks the chain from epoch 0 with epoch 0's `PK_att`
  as its only trust anchor: check `entry(e).prev_hash == digest(entry(e-1))`,
  check `sig_prev(e)` under `PK_att(e-1)` over `digest(entry(e))`, then trust
  `entry(e).pk_att` — the key the epoch's seal certificates verify under.
  Epoch 0's entry carries no signature.
- **The certificate is finalized state, made once.** It is gathered at seal time
  under the epoch the committee is signing with then, agreed through consensus —
  every replica re-verifies it against the epoch directory before storing it —
  and served from the record thereafter. So a read never signs, any node answers
  the identical bytes, a lost response is recoverable in full, and a certificate
  outlives the shares that made it. A node asked for its part of a signature is
  handed a cursor, not a message: it signs the handle **its own state**
  establishes, or it does not answer.
- **Authenticated sealing.** Only a registered attester can seal a batch. An
  attester is one per infrastructure — the organisation's secp256k1 wallet key,
  named by its Ethereum address, the identity L2's attester registry lists — and
  a seal request carries a recoverable signature over its own cursor, attempt
  id, count and fold. The service stores no public keys: it recovers the signer
  and requires that address to be an active attester and the one the request
  declares, before anything reaches consensus. The verified identity is recorded
  with the seal, so who sealed a batch under which attempt is an established
  fact, a re-seal under a different one is refused as equivocation, and the
  certificate the committee signs names it.
- **Proactive resharing.** Committee shares refresh on a schedule while the
  group public key and every fingerprint stay unchanged, with several
  generations live across the crossover so there is no outage.
- **Automatic epoch rollover.** The committee serves every in-window key epoch
  concurrently and rolls a fresh one in ahead of each new settlement week, with
  no restart and no config change.
- **Day-derived epoch lifecycle.** An epoch's pending, live, and expired status
  follows from consensus height, and expired dedup buckets are destroyed.
- **Configurable accepted schemes.** Which financial-institution identifier
  schemes are fingerprintable is deployment config, validated at startup.
- **Light nodes.** Storage-less front-ends scale the client-facing API without
  joining consensus.
- **Disk-resident dedup store.** Write-once, bounded-RAM storage with a
  per-bucket negative cache, so the claim set is not held in memory.

## Status

**Alpha.** Research code under active development — unaudited, with no stability
guarantees. Not for production or real value.

**Persisted formats are cut over, never migrated.** A node refuses a share file
or a management snapshot written under another format version with an operator
message; there is no in-place upgrade. A format change (the two-key share file
is format 2, the entry-carrying snapshot is format 3) deploys from a fresh
genesis: stop every node, delete the data directories — the share files and the
FS store — and re-key the network with a new DKG.

## License

GPL-3.0-only.
