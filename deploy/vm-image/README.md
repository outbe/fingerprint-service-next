# Fingerprint Service CVM Image (`mkosi` + `dstack`)

Self-contained reproducible Confidential VM (`AMD SEV-SNP` / `Intel TDX`) guest image definition and host helper scripts for `fingerprint-service-next` (`node-full` + `cli`).

## Architecture

- **Base OS:** pinned `dstack` (`c88f60e781a62d542e0843b333f18a48d1458b88`) built via `mkosi` (`repro-build.sh`) with SHA-256-pinned patches `0001..0005`:
  - `0001`: unencrypted GPT/ext4 persistent data disk (`PARTLABEL="dstack-data"`).
  - `0002`: `sev` crate 8 / SNP report v5 compatibility.
  - `0003`: squashfs root directory mode `0755` for non-root services.
  - `0004`: BuildKit `--load`, configurable tag/cpuset, low-priority container entrypoint.
  - `0005`: rootless/rootful Docker output ownership preservation and `mkosi.tools` cleanup.
- **Guest stack:**
  - Immutable squashfs rootfs carries `/usr/local/bin/node-full`, `/usr/local/bin/cli`, `/usr/local/bin/fp-vm-boot.sh`, and systemd units.
  - `dstack-guest-agent.service` stays enabled and `/dev/sev-guest` / `/dev/tdx_guest` remain visible to `fp-node.service` (no `PrivateDevices=true`) for future attestation flows.
  - `fp-data-mount.service` bind-mounts `/dstack/persistent/fp -> /opt/fp` with `noexec,nosuid,nodev` (excluding filesystem `lost+found`).
  - `fp-vm-boot.service` runs as `root`, enforces `10001:10001` (`fs`) + `0600` on `/opt/fp/node.key` and `0750` on `/opt/fp/data`, parses `/opt/fp/net.env`, writes `/run/systemd/network/20-wired.network.d/80-fp-static.conf`, reloads `systemd-networkd`, and waits for the static IPv4 address + default gateway.
  - `fp-node.service` runs `/usr/local/bin/node-full /opt/fp/node.conf` as `fs:fs` with `FP_STORAGE_DIR=/opt/fp/data`.
- **Sizing:** 4 CVMs (`3f+1`, 2 per bare-metal host), `2 vCPU` / `2048 MiB RAM` each.

## 1. Build the CVM Image

On a Linux x86-64 build host with Docker (rootless or rootful), `tar`, `zstd`, `jq`:

```bash
deploy/vm-image/scripts/build-vm-image.sh \
  --output /tmp/fp-vm-image-out \
  --flavors dev \
  --jobs 4
```

This compiles portable `x86-64-v3` binaries (`node-full`, `cli`) inside `rust:1.99.1-bookworm` (`glibc 2.36`, safe for both AMD and Intel hosts), applies pinned patches `0001..0005`, builds the `dev` flavor `dstack` image, and outputs `fp-vm-image-v1-dev-<hash16>.tar.zst` (mode `0644`), `SHA256SUMS`, and `vm-image-manifest.json`. Pass `--bin-dir <dir>` to reuse prebuilt `x86-64-v3` binaries.

## 2. Stage Per-Node Config, Keys, and Data Disks

Generate 4 Ed25519 keys with `cli keygen`:

```bash
./cli keygen --out node0.key --address 10.10.99.8:18110
```

Prepare `net.env` per VM (static IP on the host `obr0` bridge):

```ini
FP_VM_IP=10.77.0.51
FP_VM_PREFIX=24
FP_VM_GATEWAY=10.77.0.1
FP_VM_DNS=1.1.1.1,8.8.8.8
```

### `node.conf` Template — Path A: Outbe Enclave Authentication Enabled (`authenticate = true`)

Use when an Outbe RPC with `BdpEnclaveRegistry` (`0x...EE17`) is reachable from the VM:

```hocon
node { index = 0 }

mesh {
  listen           = "0.0.0.0:18100"
  private_key_file = "/opt/fp/node.key"

  # Cluster-wide block: must be byte-identical on all 4 nodes.
  committee_peers = [
    { public_key = "<pk0>", address = "10.10.99.8:18110" },
    { public_key = "<pk1>", address = "10.10.99.8:18111" },
    { public_key = "<pk2>", address = "10.10.99.9:18110" },
    { public_key = "<pk3>", address = "10.10.99.9:18111" },
  ]

  profile           = "recommended"
  # Required for RFC 1918 LAN P2P addresses and hairpin SNAT between co-located VMs.
  allow_private_ips = true
  bypass_ip_check   = true
}

committee { combine_timeout_ms = 5000 }

# Do NOT include retired `block_interval_secs` (rejected by deny_unknown_fields).
# `genesis_secs` is consensus-binding and must be identical on all nodes (<= launch UTC).
dedup {
  enabled      = true
  genesis_secs = 1796644800
}

enclaves {
  authenticate = true
}

outbe_bdp_registry {
  rpc_url              = "http://10.10.99.8:8545"
  bdp_enclave_registry = "0x000000000000000000000000000000000000EE17"
}

grpc { listen = "0.0.0.0:18000" }
log  { level = "info" }
```

### `node.conf` Template — Path B: Unauthenticated Dev Mode (`authenticate = false`)

When running without Outbe enclave authentication, set `enclaves { authenticate = false }` and **omit the `outbe_bdp_registry { }` block completely** (`node-full` rejects configs that contain both `enclaves.authenticate = false` and `outbe_bdp_registry { }`):

```hocon
node { index = 0 }

mesh {
  listen           = "0.0.0.0:18100"
  private_key_file = "/opt/fp/node.key"

  committee_peers = [
    { public_key = "<pk0>", address = "10.10.99.8:18110" },
    { public_key = "<pk1>", address = "10.10.99.8:18111" },
    { public_key = "<pk2>", address = "10.10.99.9:18110" },
    { public_key = "<pk3>", address = "10.10.99.9:18111" },
  ]

  profile           = "recommended"
  # Required for RFC 1918 LAN P2P addresses and hairpin SNAT between co-located VMs.
  allow_private_ips = true
  bypass_ip_check   = true
}

committee { combine_timeout_ms = 5000 }

dedup {
  enabled      = true
  genesis_secs = 1796644800
}

enclaves {
  authenticate = false
}

grpc { listen = "0.0.0.0:18000" }
log  { level = "info" }
```

### Build the Raw Data Disk (No `sudo`, No Loop Mount)

```bash
deploy/vm-image/scripts/prepare-disk.sh \
  --config node0.conf \
  --key node0.key \
  --net-env net0.env \
  --output fp-vm-0.raw
```

## 3. Publish Image and Launch CVMs on Each Host

On each `dstack-vmm` host (`~/.dstack-vmm/run/vmm.sock`):

```bash
# 1. Publish the built image archive once per host
deploy/vm-image/scripts/vm-ctl.sh publish-image \
  --archive ./fp-vm-image-v1-dev-<hash16>.tar.zst

# 2. Deploy a CVM (CreateVm stopped:true -> verify GetInfo -> qcow2 replace -> StartVm)
deploy/vm-image/scripts/vm-ctl.sh deploy \
  --name fp-vm-0 \
  --image fp-dev-<hash16> \
  --disk ./fp-vm-0.raw \
  --vcpu 2 \
  --memory 2048 \
  --disk-gib 10 \
  --bridge obr0

# 3. Inspect status and serial logs
deploy/vm-image/scripts/vm-ctl.sh status
deploy/vm-image/scripts/vm-ctl.sh logs --name fp-vm-0 --lines 200

# 4. Graceful reboot persistence drill
deploy/vm-image/scripts/vm-ctl.sh shutdown --name fp-vm-0 --wait 60
deploy/vm-image/scripts/vm-ctl.sh start --name fp-vm-0
```

## 4. Verification Checklist

- All 4 nodes log identical `committee_fp=...` and finish boot DKG in serial logs (`vm-ctl.sh logs`).
- External `grpc.health.v1` returns `SERVING` on forwarded public gRPC ports (`18010`, `18011`), while LAN-only P2P ports (`18110`, `18111`) are blocked externally.
- Serial logs report `/dev/sev-guest` (AMD) or `/dev/tdx_guest` (Intel) present and `dstack-guest-agent.service` running.
- After `vm-ctl.sh shutdown` + `vm-ctl.sh start`, the static IP and `/opt/fp/data` persist and the node rejoins the committee cleanly.
