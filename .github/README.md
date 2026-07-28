# CI — the milestone-I0 exit gate (PL-271)

[`workflows/ci.yml`](workflows/ci.yml) runs on every PR into `main` and on pushes to `main`:

| Job | What it proves | Gate? |
|---|---|---|
| **`lint`** | `cargo clippy --workspace --all-targets -D warnings` | ✅ required |
| **`test`** | `cargo test --workspace --locked` — the standard suite, including the deterministic 4-node live-consensus test (`fp-consensus` `marshal_live`: claim → seal → replay → `ClaimAfterSeal` freeze) | ✅ required |
| **`e2e-gate`** | `bin/tests/multiprocess.rs` (`--ignored`, release): a real multi-node `node-full` committee boots the distributed DKG, then serves the **unchanged TP compute path** (v1 `ComputeSingle`/`ComputeBatch`) **and** the hardened dedup/seal path (v2 claim → cross-node duplicate → seal → `GetSealedBatch` recovery → `ClaimAfterSeal` freeze) | ✅ required |
| **`throughput`** | `bin/tests/throughput.rs` load + kill-one fault test | manual only (`workflow_dispatch`) — thermally sensitive measurement, not a gate |

Together `test` + `e2e-gate` are the milestone exit criterion: *the unchanged TP flow runs entirely against the new FS, with the hardened seal accounting exercised on a multi-node deployment.*

## Making the gate required (the "required on merges" step)

The workflow runs automatically, but a repo admin must mark the checks **required** in
branch protection for `main` (one-time). Either the GitHub UI (Settings → Branches → add
rule for `main` → *Require status checks to pass* → select `lint`, `standard suite`,
`I0 e2e gate (multi-node claim -> seal -> replay + TP compute)`), or the API:

```sh
gh api -X PUT repos/psonet/fingerprint-service-next/branches/main/protection \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "lint (clippy)",
      "standard suite",
      "I0 e2e gate (multi-node claim -> seal -> replay + TP compute)"
    ]
  },
  "enforce_admins": false,
  "required_pull_request_reviews": null,
  "restrictions": null
}
JSON
```

(The context names are the jobs' `name:` values. `strict: true` requires the branch to
be up to date with `main` before merge.)

## Release — conventional commits → tag → binaries

Versioning is [cocogitto](https://docs.cocogitto.io) driven, configured in
[`cog.toml`](../cog.toml) (org convention, cf. `psonet/pso-chain-next`). The version lives
once, in `[workspace.package].version`; every crate and binary inherits it via
`version.workspace = true`.

| Job | Where | What it does |
|---|---|---|
| **`preview-version`** | `ci.yml`, PRs | Checks the PR's commits against conventional commits (from the last release tag) and reports the version a merge would cut. Read-only. |
| **`tag`** | `ci.yml`, pushes to `main` | After `lint` + `test` + `e2e-gate` pass, runs `cog bump --auto`: rewrites the workspace version, syncs `Cargo.lock`, writes `CHANGELOG.md`, commits `chore(version): vX.Y.Z`, tags, pushes, and dispatches `release.yml`. |
| **`release.yml`** | `v*` tags | Builds `node-full` / `node-light` / `cli` in release mode (`x86-64-v3` baseline), stages them with a `SHA256SUMS`, and publishes a GitHub release with the artifacts attached. |

Commit messages therefore decide releases: `fix:` cuts a patch, `feat:` a minor, a
`!`/`BREAKING CHANGE` a major, and anything else (`chore:`, `docs:`, `ci:`, …) rides along
without bumping. A push to `main` with no bump-worthy commits simply cuts nothing.

Two commits predating cocogitto adoption are not conventional, so the history check runs
`--from-latest-tag` rather than over the whole history — new commits are gated, the
imported ones are not. It no-ops until the first `v*` tag exists.

To re-run a release for an existing tag, dispatch `release.yml` from the Actions tab with
that tag as the input. To cut one by hand, run `cog bump --auto` on `main`.
