# CI & Release — Outbe Infrastructure

[`workflows/ci.yml`](workflows/ci.yml) runs on pull requests, pushes to `main`, and manual `workflow_dispatch`.
Its core Rust/E2E jobs are staged with `needs:` so failing fast avoids wasting runner time:

```text
check ──> test ──> ┌─ I0 e2e gate ─┐ ──> build
                   └─ mesh gates ──┘
```

Parallel checks (`typos`, `supply-chain`, and non-gating `coverage`) run alongside the main chain.
The `ci` job aggregates every required check into a single status context for branch protection.

| Stage | Job (`name:`) | Runner | What it proves | Gate? |
|---|---|---|---|---|
| check | **`check (clippy, actionlint, buf lint)`** | `depot-ubuntu-24.04-8` | `actionlint` (+ `shellcheck`), `shellcheck scripts/ci/*.sh`, `buf lint`, `cargo clippy --workspace --all-targets -- -D warnings` | ✅ required (`ci`) |
| test | **`standard suite`** | `depot-ubuntu-24.04-8` | `cargo nextest run --workspace --profile ci --locked`, flaky-test warnings, `cargo test --doc`, `fp-client --no-default-features` | ✅ required (`ci`) |
| gates | **`I0 e2e gate (…)`** | `depot-ubuntu-24.04-8` | `bin/tests/multiprocess.rs` (`--ignored`, `ci` profile): multi-node DKG + blinded eval + dedup/seal/replay | ✅ required (`ci`) |
| gates | **`mesh gates (declared committee, IP + DNS)`** | `depot-ubuntu-24.04-8` | `mesh_mode` + `mesh_dns` declared-committee cluster boots | ✅ required (`ci`) |
| gates | **`production handshake profile (manual)`** | `depot-ubuntu-24.04-8` | `mesh_recommended` (~5m, manual `workflow_dispatch` only) | manual only |
| gates | **`throughput (manual)`** | `depot-ubuntu-24.04-8` | `bin/tests/throughput.rs` (`release` profile, manual `workflow_dispatch` only) | manual only |
| build | **`release build (linux x86-64-v3)`** | `depot-ubuntu-24.04-8` | `scripts/ci/build-release-binaries.sh` (`node-full` + `cli` + smoke); uploads artifact on `main` | ✅ required (`ci`) |
| parallel | **`supply chain`** | `depot-ubuntu-24.04` | `cargo deny` (`licenses`/`sources`/`bans` gating; `advisories` + `cargo audit` warnings) | ✅ required (`ci`) |
| parallel | **`typos`** | `depot-ubuntu-24.04` | `crate-ci/typos` with `typos.toml` | ✅ required (`ci`) |
| parallel | **`coverage`** | `depot-ubuntu-24.04-8` | `cargo llvm-cov nextest` summary + sticky PR comment + artifact | informational (outside `ci`) |
| join | **`ci`** | `depot-ubuntu-24.04` | Single required status check over all gating jobs | ✅ branch protection target |

## Runners & Build Caching

All workflows run on ephemeral Depot.dev GitHub Actions runners (`depot-ubuntu-24.04-8` for Rust/E2E/build jobs, `depot-ubuntu-24.04-arm-8` for `linux/arm64` image builds, and `depot-ubuntu-24.04` for lightweight checks and release publishing).

[`.github/actions/setup-rust-env/action.yml`](actions/setup-rust-env/action.yml) installs the pinned toolchain from `mise.toml` via `jdx/mise-action@v2` (with `RUSTUP_HOME` under `MISE_DATA_DIR` so `mise` and `rustup` cache together via Depot Cache), installs requested `rustup` components, enables `sccache` (`mozilla-actions/sccache-action`) using the runner's pre-configured Depot Cache WebDAV endpoint (`SCCACHE_WEBDAV_ENDPOINT`), and restores Cargo dependencies and target artifacts via `Swatinem/rust-cache@v2` (automatically backed by Depot Cache, keyed per build profile). The `coverage` job passes `use-sccache: "false"` to avoid `cargo-llvm-cov` instrumentation conflicts with `sccache`.

## Releases

[`workflows/release.yml`](workflows/release.yml) is triggered manually via **Actions -> Release -> Run workflow** (`workflow_dispatch`):

- Optional input `tag`: e.g. `v0.23.0` (if left empty, defaults to `sha-<short7>`).
- Builds `linux x86-64-v3` binaries (`node-full`, `cli`) + `SHA256SUMS` on `depot-ubuntu-24.04-8`.
- Builds and pushes the multi-arch (`linux/amd64` on `depot-ubuntu-24.04-8` + `linux/arm64` on `depot-ubuntu-24.04-arm-8`) container image to `ghcr.io/outbe/fingerprint-service-next` (`:X.Y.Z`, plus `:X.Y` and `:latest` only when `tag` is stable `vX.Y.Z` on `main`), using `docker/build-push-action@v6` with `type=gha` cache accelerated by Depot Cache.
- Publishes/updates the GitHub Release attaching the binaries and checksums on `depot-ubuntu-24.04`.

## Branch Protection

Protect `main` by requiring the single `ci` status check:

```sh
gh api -X PUT repos/outbe/fingerprint-service-next/branches/main/protection \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "ci"
    ]
  },
  "enforce_admins": false,
  "required_pull_request_reviews": null,
  "restrictions": null
}
JSON
```
