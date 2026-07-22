#!/usr/bin/env bash
# Genesis FS failover drill (PL-251 "failover drill passes"). Boots the phase-0 cluster,
# proves it serves the TP compute path, kills one validator, proves the survivors keep
# serving (N3f1 tolerates f=1), then restores. This is the deployed-container equivalent of
# the process-level kill-one proven by bin/tests/throughput.rs.
#
# Requires a Linux host (network_mode: host). Run from deploy/:  ./failover-drill.sh
set -euo pipefail
cd "$(dirname "$0")"

DC="docker compose"
NODE0_GRPC="127.0.0.1:53000"   # host loopback (network_mode: host)
VICTIM="${VICTIM:-node2}"
BOOT_TRIES="${BOOT_TRIES:-150}"

probe() { $DC exec -T node0 cli compute "$NODE0_GRPC" 12 >/dev/null 2>&1; }

echo "[drill] building + booting phase-0 cluster (5 validators + 1 light gateway)…"
$DC up -d --build

echo "[drill] waiting for the distributed DKG (cli compute probe on node0)…"
ok=
for _ in $(seq 1 "$BOOT_TRIES"); do
  if probe; then ok=1; break; fi
  sleep 2
done
[ -n "$ok" ] || { echo "[drill] FAIL: cluster never served — see: $DC logs"; exit 1; }
echo "[drill] cluster is serving the compute path."

echo "[drill] injecting fault: stopping $VICTIM (→ 4/5 live, the f=1 limit)…"
$DC stop "$VICTIM"
sleep 5

echo "[drill] verifying the survivors still serve…"
if probe; then
  echo "[drill] PASS: the FS served through a 1-node fault."
  rc=0
else
  echo "[drill] FAIL: service did NOT survive the fault."
  rc=1
fi

echo "[drill] restoring $VICTIM…"
$DC start "$VICTIM"
exit $rc
