#!/usr/bin/env bash
#
# Build the three release binaries (node-full, node-light, cli) and prove each one runs.
#
# One copy shared by the two callers that must not drift:
#   * ci.yml's `build` stage — the pre-tag proof that the release profile compiles and the
#     binaries exec, run before a merge to main is allowed to cut a version.
#   * release.yml's `release-binaries` — the same build at the tag, whose output becomes the
#     published assets.
# They set the release RUSTFLAGS/C flags (the x86-64-v3 baseline) in the job env; this script
# deliberately does not, so it is also runnable locally on any host for a sanity check.
#
# --locked: the committed Cargo.lock is authoritative. cog's pre-bump hook runs
# `cargo update --workspace` in the same commit as the version bump, so the lock is in step at
# the tag and the binaries are built from exactly the resolution CI tested — the same guarantee
# deploy/Dockerfile's `--locked` build gives the image.
set -euo pipefail

# GitHub sets RUNNER_TEMP; locally fall back so the smoke assertions work off-runner too.
tmp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
# ci.yml's `build` keeps its target dir on the self-hosted runner's persistent cache; release.yml
# and a local run leave it unset and use ./target.
release="${CARGO_TARGET_DIR:-target}/release"

echo "::group::cargo build --release"
cargo build --release --locked -p fp-bin --bin node-full --bin node-light --bin cli
echo "::endgroup::"

# Proves each binary execs and dynamically links before it becomes a release asset.
# None of the three has `--version`/`--help`: the nodes take a HOCON config path and answer
# `--print-default-config` (the one no-config, exit-0 mode they have), and `cli` prints usage
# and exits 2 when given no subcommand. Both run the full dynamic-link step, which is what
# this gate is for.
echo "::group::smoke test (exec + dynamic linkage)"
# Redirect to a file rather than piping into grep: under `pipefail` a `grep -q` that exits on
# the first match can SIGPIPE the writer and fail the step.
for bin in node-full node-light; do
  "${release}/${bin}" --print-default-config > "${tmp}/${bin}.conf"
  grep -q '^node {' "${tmp}/${bin}.conf" \
    || { echo "::error::${bin} --print-default-config did not print the reference config"; exit 1; }
done
rc=0
out="$("${release}/cli" 2>&1)" || rc=$?
[ "$rc" -eq 2 ] || { echo "::error::cli with no subcommand: expected exit 2, got ${rc}"; exit 1; }
case "$out" in
  usage:*) ;;
  *) echo "::error::cli with no subcommand did not print usage"; exit 1 ;;
esac
echo "all three binaries exec"
echo "::endgroup::"
