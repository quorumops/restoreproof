#!/usr/bin/env bash
# Take a real base backup out of the running cluster, over the replication
# protocol, with WAL streamed alongside it.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
: "${RUNNER_TEMP:=/tmp}"

"$here/scripts/port-forward.sh"
trap 'kill "$(cat /tmp/port-forward.pid)" 2>/dev/null || true' EXIT

export PGPASSWORD=restoreproof
rm -rf "$RUNNER_TEMP/rp-src"
pg_basebackup \
  -h 127.0.0.1 -p 15432 -U postgres \
  -D "$RUNNER_TEMP/rp-src" \
  -X stream -c fast -v
ls "$RUNNER_TEMP/rp-src" | head -20
cat "$RUNNER_TEMP/rp-src/backup_label"
