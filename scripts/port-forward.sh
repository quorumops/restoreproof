#!/usr/bin/env bash
# Expose the in-cluster Postgres on the runner for one step, and wait until it
# actually accepts connections.
set -euo pipefail
kubectl -n shop port-forward svc/postgres 15432:5432 >/tmp/port-forward.log 2>&1 &
echo $! > /tmp/port-forward.pid
for _ in $(seq 1 60); do
  if (exec 3<>/dev/tcp/127.0.0.1/15432) 2>/dev/null; then
    echo "port-forward ready"
    exit 0
  fi
  sleep 1
done
echo "port-forward never came up:" >&2
cat /tmp/port-forward.log >&2
exit 1
