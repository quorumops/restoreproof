#!/usr/bin/env bash
# Turn the finished backup into a restore point: chunk store plus capture record.
set -euo pipefail
: "${RUNNER_TEMP:=/tmp}"

pvc_uid=$(jq -r '.pvcs[] | select(.name == "pgdata-postgres-0") | .uid' "$RUNNER_TEMP/cluster-state.json")

restoreproof capture \
  --src "$RUNNER_TEMP/rp-src" \
  --out "$RUNNER_TEMP/rp" \
  --id "ci-${GITHUB_SHA:-local}" \
  --markers "$RUNNER_TEMP/markers.json" \
  --cluster-state "$RUNNER_TEMP/cluster-state.json" \
  --cluster "${CLUSTER_NAME:-restoreproof}" \
  --namespace shop \
  --workload postgres \
  --pvc-uid "$pvc_uid" \
  --ttl 720h
