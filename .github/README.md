# CI — the milestone-I0 exit gate (PL-271)

[`workflows/ci.yml`](workflows/ci.yml) runs on every PR into `main` and on pushes to `main`:

| Job | What it proves | Gate? |
|---|---|---|
| **`lint`** | `cargo clippy --workspace --all-targets -D warnings` | ✅ required |
| **`test`** | `cargo test --workspace --locked` — the standard suite, including the deterministic 4-node live-consensus test (`fp-consensus` `marshal_live`: claim → seal → replay → `ClaimAfterSeal` freeze) | ✅ required |
| **`e2e-gate`** | `bin/tests/multiprocess.rs` (`--ignored`, `ci` profile — `release` optimisation without its fat-LTO link, see `[profile.ci]` in `Cargo.toml`): a real multi-node `node-full` committee boots the distributed DKG, then serves the **unchanged TP compute path** (v1 `ComputeSingle`/`ComputeBatch`) **and** the hardened dedup/seal path (v2 claim → cross-node duplicate → seal → `GetSealedBatch` recovery → `ClaimAfterSeal` freeze) | ✅ required |
| **`throughput`** | `bin/tests/throughput.rs` load + kill-one fault test | manual only (`workflow_dispatch`) — thermally sensitive measurement, not a gate |

Together `test` + `e2e-gate` are the milestone exit criterion: *the unchanged TP flow runs entirely against the new FS, with the hardened seal accounting exercised on a multi-node deployment.*

## Build caching

The repo has one 10GB Actions cache budget shared by every ref, evicted repo-wide LRU. Two rules
keep PR runs warm without that coming out of main's entries:

- Entries are keyed by dependency graph, not by job (`shared-key`): `dev-profile` for `lint` +
  `test`, `ci-profile` for the three `[profile.ci]` gates, `release-profile` for `throughput`.
  Jobs that compile the same graph store it once.
- [`workflows/cleanup-pr-caches.yml`](workflows/cleanup-pr-caches.yml) deletes a PR's entries when
  it closes, so a merged PR's cache stops competing with main's instead of waiting to be evicted.

`throughput` is the one entry PRs never write: it is `workflow_dispatch`-only and the only
`release` build, so no other run could restore it.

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
