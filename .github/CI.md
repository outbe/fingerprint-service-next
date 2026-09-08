# CI — one pipeline, staged (milestone-I0 exit gate, PL-271)

[`workflows/ci.yml`](workflows/ci.yml) is the only workflow a PR or a push to `main` starts.
Its jobs are chained with `needs:`, so a stage runs only when the one before it passed:

```
check ──> test ──> ┌─ I0 e2e gate ─┐ ──> build ──> tag (push to main only)
                   └─ mesh gates ──┘

pull_request closed ──> cleanup (and nothing else)
```

| Stage | Job (`name:`) | What it proves | Gate? |
|---|---|---|---|
| check | **`check (clippy, actionlint, version preview)`** | `cargo clippy --workspace --all-targets -D warnings`, `actionlint` (+ shellcheck) over the workflows and `scripts/ci/`, and — on a PR — the version `cog bump --auto` would cut | ✅ required |
| test | **`standard suite`** | `cargo test --workspace --locked` — the standard suite, including the deterministic 4-node live-consensus test (`fp-consensus` `marshal_live`: claim → seal → replay → `ClaimAfterSeal` freeze) | ✅ required |
| gates | **`I0 e2e gate (…)`** | `bin/tests/multiprocess.rs` (`--ignored`, `ci` profile — `release` optimisation without its fat-LTO link, see `[profile.ci]` in `Cargo.toml`): a real multi-node `node-full` committee boots the distributed DKG, then serves the **unchanged TP compute path** (v1 `ComputeSingle`/`ComputeBatch`) **and** the hardened dedup/seal path (v2 claim → cross-node duplicate → seal → `GetSealedBatch` recovery → `ClaimAfterSeal` freeze) | ✅ required |
| gates | **`mesh gates (declared committee, IP + DNS)`** | `mesh_mode` (IP-declared) + `mesh_dns` (name-declared) cluster boots — the regression guard on key files, the peer table, DNS resolution and the egress filter | recommended |
| gates | **`production handshake profile (manual)`** | `mesh_recommended` — the handshake profile real deployments use (~5 min, mostly rate-limit sleeping) | manual only (`workflow_dispatch`) |
| gates | **`throughput (manual)`** | `bin/tests/throughput.rs` load + kill-one fault test | manual only (`workflow_dispatch`) — thermally sensitive measurement, not a gate |
| build | **`release build (linux x86-64-v3)`** | `scripts/ci/build-release-binaries.sh` — the same release build + exec/dynamic-linkage smoke `release.yml` publishes, so a merge cannot cut a tag whose release build then fails | recommended |
| tag | **`Bump version & tag`** | `cog bump --auto` on `main`: rewrites the workspace version, commits + tags, dispatches `release.yml` | main only |
| — | **`cleanup PR caches`** | deletes the closing PR's Actions cache entries | runs only on `pull_request: closed` |

Together `test` + `I0 e2e gate` are the milestone exit criterion: *the unchanged TP flow runs
entirely against the new FS, with the hardened seal accounting exercised on a multi-node
deployment.*

## Why staged

The four checks used to start together, so a clippy failure still paid for a 45-minute e2e
runner and a mesh runner that were doomed from the first line of output — and every push
started three workflows (CI, Version, and on close the cache cleanup). Chained into one
workflow, a broken commit stops at the first stage that catches it. A green run now costs
roughly the sum of the stages rather than the slowest one; runner minutes, not calendar time
on a PR about to be approved, are the scarce resource. The one parallelism kept is inside
`gates` — two independent ~6-minute jobs on separate runners.

## Build caching

The repo has one 10GB Actions cache budget shared by every ref, evicted repo-wide LRU. Three
rules keep PR runs warm without that coming out of main's entries:

- Jobs whose artifacts are interchangeable share one entry (`shared-key`): the three
  `[profile.ci]` gates all run `cargo test --profile ci`, so they share `ci-profile` instead of
  storing the same dependency build once per job. `check` and `test` keep separate entries on
  purpose — they walk the same graph, but clippy stores dependencies as check-mode `.rmeta` while
  a test build needs their `.rlib`, so a shared key leaves whichever job finishes first defining
  an entry the other cannot use.
- The `release`-profile entries are restore-only off `main`. `build` shares `release-binaries`
  with `release.yml`'s `release-binaries` job (same profile, same `x86-64-v3` RUSTFLAGS) but
  saves only from `main`; `throughput` keeps `release-profile` on the same terms. A PR storing
  ~1GB of `release` artifacts is exactly the budget pressure this policy removes.
- The `cleanup` job deletes a PR's entries when it closes, so a merged PR's cache stops
  competing with main's instead of waiting to be evicted.

## Making the gate required (the "required on merges" step)

The workflow runs automatically, but a repo admin must mark the checks **required** in
branch protection for `main` (one-time). Either the GitHub UI (Settings → Branches → add
rule for `main` → *Require status checks to pass*), or the API:

```sh
gh api -X PUT repos/psonet/fingerprint-service-next/branches/main/protection \
  --input - <<'JSON'
{
  "required_status_checks": {
    "strict": true,
    "contexts": [
      "check (clippy, actionlint, version preview)",
      "standard suite",
      "I0 e2e gate (multi-node claim -> seal -> replay + TP compute)",
      "release build (linux x86-64-v3)"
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

> **Re-apply this after the single-pipeline change.** The old `lint (clippy)` context no
> longer exists — a protection rule still naming it will block every PR on a check that can
> never report. `release build (linux x86-64-v3)` is new and is the terminal stage of a PR
> run, so requiring it implies every stage before it.
