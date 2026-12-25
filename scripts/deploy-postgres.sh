#!/usr/bin/env bash
# Stand up the workload a backup is worth taking.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"

kubectl apply -f "$here/deploy/postgres.yaml"
kubectl -n shop rollout status deploy/postgres --timeout=240s
kubectl -n shop get pvc

# The canary: the table whose rows are recorded before the backup and read back
# out of the snapshot afterwards.
kubectl -n shop exec deploy/postgres -- psql -U postgres -v ON_ERROR_STOP=1 \
  -c "CREATE TABLE IF NOT EXISTS restoreproof_canary (id int primary key, note text);"
kubectl -n shop exec deploy/postgres -- psql -U postgres -v ON_ERROR_STOP=1 \
  -c "INSERT INTO restoreproof_canary SELECT g, 'row-' || g FROM generate_series(1, 5) g ON CONFLICT DO NOTHING;"
kubectl -n shop exec deploy/postgres -- psql -U postgres -v ON_ERROR_STOP=1 \
  -c "VACUUM ANALYZE restoreproof_canary;"
kubectl -n shop exec deploy/postgres -- psql -U postgres -At \
  -c "SELECT count(*) || ' canary rows' FROM restoreproof_canary;"
