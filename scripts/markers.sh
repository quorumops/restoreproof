#!/usr/bin/env bash
# Record what the source looks like before the backup: identity, WAL position,
# and the canary rows. These live outside the backup's trust domain.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
: "${RUNNER_TEMP:=/tmp}"

"$here/scripts/port-forward.sh"
trap 'kill "$(cat /tmp/port-forward.pid)" 2>/dev/null || true' EXIT

"$here/scripts/cluster-state.sh" "$RUNNER_TEMP/cluster-state.json"
pvc_uid=$(jq -r '.pvcs[] | select(.name == "pgdata-postgres-0") | .uid' "$RUNNER_TEMP/cluster-state.json")

export PGPASSWORD=restoreproof
restoreproof markers \
  --psql "host=127.0.0.1 port=15432 user=postgres dbname=postgres" \
  --canary public.restoreproof_canary \
  --out "$RUNNER_TEMP/markers.json" \
  --cluster "${CLUSTER_NAME:-restoreproof}" \
  --namespace shop \
  --workload postgres \
  --pvc-uid "$pvc_uid"
