# FS node image (phase-0)

This directory publishes the **Fingerprint Service node image**. It does **not** contain
any config or genesis — those are operator-supplied at run time and intentionally kept out
of the repo for now (they carry the committee's identities/genesis instant and the
deployment topology, which are environment-specific).

| File | Purpose |
|---|---|
| `Dockerfile` | Multi-stage build of `node-full` / `node-light` / `cli` (entrypoint `node-full`). The `pso-poseidon` dep is a git dependency pinned in `Cargo.lock`, so `cargo` fetches it — self-contained. |
| `../.github/workflows/release.yml` | On a `vX.Y.Z` tag (cut automatically by `version.yml` on merge to `main`), builds the image multi-arch (amd64 + arm64, native runners) and publishes it to GHCR, builds the `x86-64-v3` Linux binaries (`node-full`, `node-light`, `cli`) with a `SHA256SUMS`, and creates the GitHub release with the changelog section, the assets and the image tags. |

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

Persistent state lives at `$FP_STORAGE_DIR` (default `/data`) as `/data/node<index>`, named by
`node.index` in **both** addressing modes — mount a volume there for each validator.

A multi-host (`mesh { }`) deployment also mounts that host's private key read-only; see the
[multi-host runbook](#multi-host-runbook) below.

## Config schema (what an operator must supply)

HOCON, parsed with `deny_unknown_fields`. Fields (see `bin/src/config.rs` / `fp-config`):

```hocon
node      { index }                                             # both modes
mesh      { listen, private_key_file, committee_peers, ... }    # MESH mode (multi-host)
node      { seed, size, base_port, light_nodes }                # SEED mode (devnet, one box)
committee { combine_timeout_ms, ... }
dedup     { enabled, genesis_secs, block_interval_secs, ... }   # genesis_secs: EVERY node (epochs count from it); the rest node-full only
fingerprint { financial_institution_id_schemes = ["dbc", "aba"] }
grpc      { listen = "0.0.0.0:PORT" }
metrics   { listen = "127.0.0.1:PORT" }                         # optional: Prometheus GET /metrics, unauthenticated
log       { level = "info" }
```

**There are exactly two addressing modes, selected by the presence of `mesh { }` and nothing
else.** There is no precedence and no partial override: `seed`/`size`/`base_port`/`light_nodes`
next to a `mesh { }` block is a hard load error naming the key, not a silently ignored leftover.
A config that half-derives and half-declares its identities is precisely how a committee ends up
in two mutually-unauthenticated halves whose only symptom is a `debug!` log.

`fingerprint.financial_institution_id_schemes` is the set of `{scheme}:{value}` identifier schemes the
node accepts as fingerprintable (default `dbc` + `aba`); anything else is rejected as
`INVALID_ARGUMENT` (the exception path), and an empty or malformed list fails at startup. It must be
identical on every host in **both** modes — it gates what enters `canonical(tx)`, so a mismatch silently
splits one institution across dedup buckets instead of failing loudly.

### Seed mode — a single-box devnet, and the default

`mesh { }` absent. Every identity and address is derived from `(seed, size, light_nodes,
base_port)` onto loopback: `derive_mesh` draws `size` node keys (`0..n`) then `light_nodes` light
keys (`n..n+light_nodes`), and binds node `i` at `127.0.0.1:base_port + i` and light slot `i` at
`127.0.0.1:base_port + n + i`. All nodes MUST share `seed`/`size`/`base_port`/
`genesis_secs`; only `index` and the gRPC port differ. `node-light` needs `light_nodes >= 1` and
its `index` selects a light slot. The p2p port budget is `size + light_nodes` contiguous ports
from `base_port` — reserve that range and nothing beyond it.

> ⚠️ **Seed mode is not a security boundary.** The `seed` is a `u64` sitting in plaintext in
> every node's config, and every node's private key is a deterministic function of it — so
> anyone who can read *one* config file holds *every* committee member's signing key, and can
> impersonate any of them. Seeds are also drawn from a space small enough (and, in practice,
> chosen from values small enough) that a search recovers the whole committee from a single
> published public key. Upstream says the same about its analogous `Signer::from_seed`:
> *"This function is insecure and should only be used for examples and testing."*
> Use seed mode for a devnet, CI, or a local demo. Never for anything holding real value.

### Mesh mode — multi-host, and what a real deployment uses

`mesh { }` present. Each host holds one ed25519 private key on disk and every host holds the
same peer list, so the deployment spans hosts. **One host, one identity, one address** — a
committee node's `Evaluate` plane and its gRPC front door are the same p2p peer.

`listen` and `private_key_file` are **per-host**. Everything else in `mesh { }` is
**cluster-wide and must be byte-identical on every host, full and light**, for two independent
reasons: every full node stringifies each member's `address` into the generation-0 `Finalize`
command and the N submissions dedup to one command only if those bytes agree; and a p2p link
forms only if *both* sides hold the other's `(public_key, address)` pair.

`node.index` keeps its name in mesh mode but is **storage identity only**: it names
`$FP_STORAGE_DIR/node{index}` and the `fs-{index}` / `fs-st-{index}` partitions. It is *not*
this host's share index — the share index is the sorted position of the host's public key in
`committee_peers`, derived and never configured, so re-ordering the list renumbers nothing.
Keep `index` stable for the life of a host's data directory; changing it orphans the store.

## Multi-host runbook

Worked example: four committee hosts `fp0`/`fp1`/`fp2`/`fp3`. **Four is the minimum** — the
fault model is `3f+1`, so four is the smallest committee that tolerates a single faulty or
offline host, and `mesh.committee_peers` rejects a shorter list at load. Add hosts by adding
lines to the same block; the steps below do not change with the count.

**1. On each host, mint that host's identity.** The private key never leaves the host it was
generated on; only the printed line travels.

```sh
# On fp0 (repeat on fp1, fp2, fp3 with their own address):
docker run --rm --entrypoint cli -v /etc/fp:/etc/fp \
  ghcr.io/psonet/fingerprint-service-next:latest \
  keygen --out /etc/fp/node.key --address fp0.example.net:18100 --egress 198.51.100.10
# → { public_key = "1f0a…3f5a", address = "fp0.example.net:18100", egress = "198.51.100.10" },
```

`keygen` writes the key `0600` and **refuses to overwrite** an existing file — replacing a
host's identity silently is how it becomes unauthenticated against a peer list that still
carries its old public key. The public half cannot be recovered afterwards from anything the
operator still holds (`PrivateKey`'s `Debug`/`Display` are `[REDACTED]`), so keep the printed
line. `--address` and `--egress` are validated by exactly the code that will later load them.

**2. Collect the four printed lines into one cluster-wide block** and put a byte-identical copy
in every host's config — including the light nodes'.

**3. Give each host its own `listen` and `private_key_file`.** `/etc/fp/node.conf` on `fp0`:

```hocon
node { index = 0 }                      # STORAGE identity only; not the share index

mesh {
  # ---- per-host: the only two lines that differ between hosts ----
  listen           = "0.0.0.0:18100"    # BIND only — never advertised, never compared
  private_key_file = "/etc/fp/node.key" # 0600, readable by uid 10001 (`fs`)

  # ---- cluster-wide: copy verbatim to every host, full and light ----
  committee_peers = [
    { public_key = "1f0a…3f5a", address = "fp0.example.net:18100", egress = "198.51.100.10" },
    { public_key = "6b31…93ea", address = "fp1.example.net:18100", egress = "198.51.100.11" },
    { public_key = "a70d…e952", address = "198.51.100.12:18100" },   # egress defaults to the address IP
    { public_key = "d914…f807", address = "198.51.100.13:18100" },
  ]
  light_peers = [
    { public_key = "3c88…d5f0", address = "198.51.100.90:18100" },   # node-light hosts
  ]
  # directory_server = "1f0a…3f5a"     # optional; defaults to committee_peers[0]

  profile           = "recommended"     # or "local" — DEV/TEST ONLY, see below
  allow_private_ips = false             # true for ANY VPC / VPN / Tailscale / loopback deployment
  bypass_ip_check   = false             # global, not per-peer; prefer a correct `egress`

  # p2p tuning (defaults shown; sized so peers sharing a source IP — NAT, a load
  # balancer without client-IP preservation — never serialise behind one quota)
  handshakes_per_ip_per_sec     = 128   # inbound handshakes per source IP per second
  handshakes_per_subnet_per_sec = 256   # same, per source /24 (v4) / /48 (v6) subnet
  peer_connection_cooldown_secs = 30    # wait between attempts to the same peer
}

committee { combine_timeout_ms = 5000 }
dedup     { enabled = true, genesis_secs = 1758628800, block_interval_secs = 1 }
grpc      { listen = "0.0.0.0:18000" }
log       { level = "info" }
```

> ⚠️ **The IPs above are placeholders that this config would reject verbatim.**
> `198.51.100.0/24` is an RFC 5737 *documentation* range, and documentation ranges are excluded
> by `is_global` exactly like RFC 1918 is — so with `allow_private_ips = false` every peer above
> would be undialable, and the node says so at load, naming both `mesh.committee_peers[i].address`
> and `mesh.allow_private_ips`. Substitute your real routable addresses, or set
> `allow_private_ips = true` if your hosts talk over a VPC, VPN or Tailscale.

A `node-light` host's config is the same file with `private_key_file` pointing at a key whose
public half is in `light_peers` (not `committee_peers` — running the wrong binary for the key
you hold is a load error naming both lists), no `dedup { }`, and its own `grpc.listen`.

**4. Run it**, mounting the key read-only for the image's non-root user:

```sh
docker run -d --name fp-node0 --network host \
  -v /etc/fp/node.conf:/etc/fp/node.conf:ro \
  -v /etc/fp/node.key:/etc/fp/node.key:ro \
  -v fp-node0-data:/data \
  ghcr.io/psonet/fingerprint-service-next:latest \
  /etc/fp/node.conf
```

The container runs as uid `10001` (`fs`), so `chown 10001 /etc/fp/node.key && chmod 600` it on
the host — **not** `chown root`: the node refuses to start on a key file it cannot read, and
equally refuses one that is group- or world-readable (mode `& 0o077` must be `0`). Without
`--network host`, publish the p2p port (`-p 18100:18100`) and make sure the address you
published in `committee_peers` reaches it.

### Field reference for the cluster-wide block

| Key | What it means |
|---|---|
| `address` | What peers **DIAL**. `"ip:port"` or `"hostname:port"`. A hostname is re-resolved on **every dial attempt** (no cache), so a host can DNS-fail-over without anyone restarting; an already-established connection is not re-validated. Hostnames are RFC 1035/1123 — ASCII letters, digits, hyphens only, so a docker-compose service named `fp_node_0` is **not** a legal address but `fp-node-0` is. |
| `egress` | The source **IP** (never a socket — the port is never examined) a peer's **inbound** connections are expected to arrive from. Never dialed. Omit it when `address` is an IP and the host dials out from that same IP. **Required** when `address` is a hostname (a name carries no IP), and whenever the host's outbound IP differs from its dial IP (NAT, multi-homed, egress proxy/sidecar). |
| `profile` | `"recommended"` (default, production) or `"local"` (upstream's demo timings, **DEV/TEST ONLY**). Sets the base p2p timings (dial frequency, block duration, …); the handshake quotas and peer cooldown are NOT the profile's — they are the three tuning keys below. |
| `allow_private_ips` | `is_global` excludes far more than loopback: RFC 1918, `100.64.0.0/10` CGNAT (Tailscale's range), link-local, documentation (`203.0.113.0/24`, `198.51.100.0/24`), benchmarking, reserved. Set `true` for **any** VPC-internal, VPN, Tailscale or loopback deployment. A non-global address with this off is rejected at load, naming both keys, rather than becoming an undialable peer. |
| `bypass_ip_check` | Escape hatch for a host whose source IP genuinely cannot be known up front. **Global, not per-peer** — it disables the inbound source-IP check for every peer on this host. It does *not* weaken key authentication. Prefer a correct `egress`. |
| `handshakes_per_ip_per_sec` | Inbound handshakes allowed per source IP per second (≥ 1; default **128**). Upstream's built-in quota (one per 5 s) assumed each peer arrives from its own source IP — behind shared NAT or a load balancer **without client-IP preservation**, every peer's handshakes arrive from a few shared addresses and serialise behind one quota. The symptom is a partial mesh: consensus advances through relayed certificates while the full-pairwise DKG boot fails every retry wave with `gathered k of n dealer logs`. The default is sized so a whole committee behind one source IP never throttles. |
| `handshakes_per_subnet_per_sec` | Inbound handshakes allowed per source subnet (/24 v4, /48 v6) per second (≥ 1; default **256**) — the same shared-source headroom one aggregation level up. |
| `peer_connection_cooldown_secs` | Seconds a failed or closed connection waits before the next attempt to the **same** peer (default **30**; upstream used 60). A throttled or flapping mesh heals in tens of seconds instead of minutes; the dialer's own frequency still paces attempts. |

Note the **direction** of `egress`: it is the receiver's filter. A wrong `egress` for peer C in
host A's config stops C's dials *into* A but not A's dials *out to* C, so a one-sided mistake is
survivable; a mistake in the shared block is not.

### Operational preconditions

- **Clock.** Run NTP on every host. `block_interval_secs` defines the genesis-relative
  height→day mapping (day 0 = genesis) that gates an epoch Pending→Live→Expired; `genesis_secs` anchors the settlement-timestamp→epoch mapping and MUST match network-wide.
- **Firewall.** The p2p port must be open **both directions** between every pair of committee
  and light hosts — the mesh is all-to-all, not a hub.
- **Mesh formation time.** Under `profile = "recommended"` a cold full-mesh sweep costs roughly
  `n × 1 s`, and one bad address puts that peer on a 60 s retry loop. There is no warmup knob to
  tune (the old `committee.mesh_warmup_secs` is deleted): the gen-0 boot DKGs are height-anchored
  keyring-driver rounds that fail **fail-safe** and retry until the whole committee is connected,
  so a slow mesh only delays serving — watch the per-attempt WARNs
  ("gen-0 boot round failed — retrying at a later height") during bring-up.
- **One source IP per host.** `recommended` admits ONE inbound handshake per source IP per 5 s,
  and a turned-away dial waits out the 60 s `peer_connection_cooldown` before retrying. So hosts
  that share an egress IP (co-located, or behind one NAT/egress proxy) form the mesh in
  **rounds**, not seconds: measured on four `node-full` processes sharing `127.0.0.1`, the clique
  completed in 78–118 s (13 runs) — the boot rounds retry through that window and serve once it
  closes. With one source IP per host the quota never binds and `n × 1 s` holds. See
  `bin/tests/mesh_recommended.rs`.
- **Same `genesis_secs`** on every host, exactly as in seed mode.

### How it fails (by design, at startup)

`fp_bin::mesh::resolve` runs before any socket is opened and before the warmup sleep, and every
rejection names the offending key: a committee smaller than `3f+1`; an unparseable key, address,
egress, `listen` or `profile`; a key that is well-formed hex but not a curve point; a duplicate
public key or duplicate dial address anywhere across both lists; a hostname peer with no
`egress`; a non-global address with `allow_private_ips = false`; a `directory_server` that is
not a committee member; a key file that is missing, group-readable or malformed; and — the
load-bearing one — a key whose public half is absent from this role's peer list, or present in
the other role's. A mesh mismatch is otherwise invisible: each process builds its peer map
locally, nothing is gossiped, and a link that never authenticates is logged at `debug!`.

The one class that survives startup is a **shared block that differs between hosts**. Copy it
verbatim; do not hand-edit per host. Symptom: an incomplete DKG that never completes, visible at
`info` as `dkg phase 2 (ack) done dealers_processed=3 of 4`, with the gRPC port never opening.
Nothing signs the peer table, so this cannot be rejected — but it is diagnosable in one line:
each host logs `resolved peer table committee_fp=… mesh_fp=…` at `info` during startup, a hash
of its **resolved** committee table (sorted by key, addresses normalised — the declared order
and per-host fields such as `listen` are not in it). Every host in one cluster must print the
same `committee_fp`; a host that differs is the one with the divergent list.

## Not in this repo (operator-supplied / follow-ups)

- **Config + genesis** (the committee identities/genesis instant) and the **topology**
  (compose / orchestration) — supplied per environment, kept out for now.
- **Failover** — the `N3f1` survive-one-fault behavior is already proven at the process level
  by `bin/tests/throughput.rs` (kill-one-of-five keeps serving) and `bin/tests/multiprocess.rs`
  (cross-node dedup/seal survives a node loss); a deployment-level drill is an operator step.
- **Prometheus scrape config and alert rules** for the optional `metrics { }` endpoint.
- **mTLS** at the public edge (the code has a `tls` feature + `serve_mtls`; provision certs) —
  a later milestone.

### Still not solved by mesh mode

Mesh mode removes the two prerequisites the single-host note used to name — peer addresses are
now configurable and per-host signing keys are provisioned rather than derived. What it does
**not** do:

- **Key rotation is out of scope.** There is no way to replace a host's p2p key without editing
  the cluster-wide block on every host and restarting the committee. (This is distinct from
  *share* rotation, which is solved: `dedup.reshare_interval_blocks` drives proactive resharing
  with `PK_e` and `F` unchanged.)
- **Membership is static for the life of a deployment.** Adding or removing a committee host
  means editing every config and a coordinated restart; there is no join/leave protocol.
- **The peer list is not authenticated as a document.** Its integrity is an operator
  responsibility — nothing signs it and nothing cross-checks it between hosts, which is why a
  divergent copy surfaces as a stalled DKG rather than an error.
- **IPv6** is untouched: `[::1]:18100` parses, but nothing else has been exercised on it.
- **No self-advertisement.** `authenticated::lookup` has no gossip of addresses; `mesh.listen`
  is bind-only and is never advertised or compared. What peers dial is the published entry.
