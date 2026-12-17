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
| check | **`check (clippy, actionlint, buf lint)`** | `ci-heavy` | `actionlint` (+ `shellcheck`), `shellcheck scripts/ci/*.sh`, `buf lint`, `cargo clippy --workspace --all-targets -- -D warnings` | ✅ required (`ci`) |
| test | **`standard suite`** | `ci-heavy` | `cargo nextest run --workspace --profile ci --locked`, flaky-test warnings, `cargo test --doc`, `fp-client --no-default-features` | ✅ required (`ci`) |
| gates | **`I0 e2e gate (…)`** | `ci-heavy` | `bin/tests/multiprocess.rs` (`--ignored`, `ci` profile): multi-node DKG + blinded eval + dedup/seal/replay | ✅ required (`ci`) |
| gates | **`mesh gates (declared committee, IP + DNS)`** | `ci-heavy` | `mesh_mode` + `mesh_dns` declared-committee cluster boots | ✅ required (`ci`) |
| gates | **`production handshake profile (manual)`** | `ci-heavy` | `mesh_recommended` (~5m, manual `workflow_dispatch` only) | manual only |
| gates | **`throughput (manual)`** | `ci-heavy` | `bin/tests/throughput.rs` (`release` profile, manual `workflow_dispatch` only) | manual only |
| build | **`release build (linux x86-64-v3)`** | `ci-heavy` | `scripts/ci/build-release-binaries.sh` (`node-full` + `cli` + smoke); uploads artifact on `main` | ✅ required (`ci`) |
| parallel | **`supply chain`** | `ci-light` | `cargo deny` (`licenses`/`sources`/`bans` gating; `advisories` + `cargo audit` warnings) | ✅ required (`ci`) |
| parallel | **`typos`** | `ci-light` | `crate-ci/typos` with `typos.toml` | ✅ required (`ci`) |
| parallel | **`coverage`** | `ci-heavy` | `cargo llvm-cov nextest` summary + sticky PR comment + artifact | informational (outside `ci`) |
| join | **`ci`** | `ci-light` | Single required status check over all gating jobs | ✅ branch protection target |

## Runners & Build Caching

Heavy Rust and E2E jobs run in `ubuntu:24.04` containers on Outbe's on-prem `ci-heavy` runner pool, mounting the host Docker volume `outbe-rust-cache` at `/__w/_outbe_rust_cache`. Lightweight checks (`supply-chain`, `typos`, `ci`, and release metadata/publishing steps) run on the dedicated `ci-light` pool.

[`.github/actions/setup-rust-env/action.yml`](actions/setup-rust-env/action.yml) sets up per-job, per-ref cache directories under `/__w/_outbe_rust_cache/$GITHUB_REPOSITORY_ID/$cache_key` (`cargo/`, `target/`, `mise/`, `rustup/`), locks `.maintenance.lock` with `flock` to coordinate with the host cleanup timer (`.active-container` + `.last-used`), sets `CARGO_BUILD_JOBS` from `OUTBE_CARGO_BUILD_JOBS` when provided by the runner (falling back to `(nproc - 2) / 2`, minimum `2`), and installs the pinned toolchain from `mise.toml`.

## Releases

[`workflows/release.yml`](workflows/release.yml) is triggered manually via **Actions -> Release -> Run workflow** (`workflow_dispatch`):

- Optional input `tag`: e.g. `v0.23.0` (if left empty, defaults to `sha-<short7>`).
- Builds `linux x86-64-v3` binaries (`node-full`, `cli`) + `SHA256SUMS` on `ci-heavy`.
- Builds and pushes the multi-arch (`linux/amd64` on `ci-heavy` + `linux/arm64` on `ubuntu-24.04-arm`) container image to `ghcr.io/outbe/fingerprint-service-next` (`:X.Y.Z`, plus `:X.Y` and `:latest` only when `tag` is stable `vX.Y.Z` on `main`).
- Publishes/updates the GitHub Release attaching the binaries and checksums on `ci-light`.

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
