#!/usr/bin/env bash
# Take a real base backup out of the running cluster, over the replication
# protocol, with WAL streamed alongside it.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
: "${RUNNER_TEMP:=/tmp}"

"$here/scripts/port-forward.sh"
trap 'kill "$(cat /tmp/port-forward.pid)" 2>/dev/null || true' EXIT

# -X fetch keeps the whole backup on one connection. Streaming opens a second
# connection for the WAL receiver, and a kubectl port-forward drops it mid-backup.
export PGPASSWORD=restoreproof
rm -rf "$RUNNER_TEMP/rp-src"
pg_basebackup \
  -h 127.0.0.1 -p 15432 -U postgres \
  -D "$RUNNER_TEMP/rp-src" \
  -X fetch -c fast -v
ls "$RUNNER_TEMP/rp-src" | head -20
cat "$RUNNER_TEMP/rp-src/backup_label"
