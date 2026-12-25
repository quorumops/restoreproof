# The evidence ledger

A verdict without evidence is an opinion. Every RestoreProof run writes one
entry that holds the evidence it was graded on, so a person who was not there
can check the work, and so a claim made last month can be re-read as what it
was.

## Layout

```
ledger/
  ci-4f2a1c9/
    20261225T031500Z-proven.json
    20270124T090000Z-stale.json
```

One directory per restore point, one file per verification, named
`<UTC check time>-<verdict>.json`. Entries are appended and never edited: the
history of what was believed, and when, is the point.

## Entry

```json
{
  "schema": "restoreproof.ledger/v1",
  "restore_point_id": "ci-4f2a1c9",
  "source": {
    "cluster": "restoreproof", "namespace": "shop", "workload": "postgres",
    "pvc_uid": "6f2e8b2a-...", "engine": "postgresql", "version": "16"
  },
  "captured": {
    "volumes": [{"name": "pgdata", "pvc_uid": "6f2e8b2a-...", "files": 972,
                 "bytes": 39518208, "chunks": 818, "artifact": "volumes/pgdata"}],
    "database": {
      "engine": "postgresql", "method": "pg_basebackup", "format": "plain",
      "backup_label": {"start_wal_location": "0/4000028",
                       "checkpoint_location": "0/4000060",
                       "backup_method": "streamed", "start_timeline": 1},
      "wal_ranges": [{"timeline": 1, "start_lsn": "0/4000028", "end_lsn": "0/4000100"}]
    },
    "wal": {"segments": ["000000010000000000000004"], "timeline": 1,
            "start_lsn": "0/4000028", "end_lsn": "0/4000100"}
  },
  "markers": { "...": "recorded before the backup, outside its trust domain" },
  "coverage": [
    {"asset": "volume:pgdata", "kind": "volume", "status": "covered", "evidence": "972 files, 37.7 MiB in the chunk store"}
  ],
  "checks": [
    {"name": "chunk-integrity", "required": true, "status": "PASS",
     "evidence": ["volume \"pgdata\": 972 files, 818 chunks (347 unique), 37.7 MiB declared",
                  "checked 347 unique chunks: 347 present with matching size and SHA-256"],
     "duration_ms": 21}
  ],
  "verdict": {"value": "PROVEN", "reason": "all 9 required checks ran and passed; coverage is complete",
              "expires_at": "2027-01-24T03:20:10Z"},
  "checked_at": "2026-12-25T03:21:00Z",
  "limits": ["No restore was performed: ..."],
  "tool": {"name": "restoreproof", "version": "0.1.0", "pg_tools": "pg_verifybackup (PostgreSQL) 16.2"}
}
```

## How the verdict is computed

In this order, and the order is the design:

1. `now > expires_at` -> `STALE`, whatever the checks said. Expiry is evaluated
   on every read, so a stored `PROVEN` cannot outlive its evidence.
2. Any required check `FAIL` -> `UNPROVEN`, with the failing checks named. A
   failed check is never reported as green.
3. Required checks that could not run -> `UNPROVEN` if nothing passed, `PARTIAL`
   if something did. The gap is named either way.
4. Every required check ran and passed -> `PROVEN`.

Optional checks (`required: false`) never decide the verdict; they are recorded
and reported.

## Why the markers live outside the backup

A backup can only ever vouch for itself. `backup_label` and `backup_manifest`
are written by the same process that wrote the data, so a backup of the wrong
volume carries a perfectly consistent label and manifest describing the wrong
volume.

The markers are recorded from the source *before* the backup, by a read-only SQL
session, and stored beside the restore point rather than inside it. They hold
the cluster's system identifier, timeline, WAL position, and the exact rows of a
canary table. Verification compares the artifact against them, which is what
makes `wrong-volume` detectable and the canary read meaningful.

## Why the canary is read from heap pages

Reading a table normally needs a server, and starting a server is a restore. So
the snapshot read decodes the relation's heap file directly: page header, item
pointers, tuple header, null bitmap, and column values for the supported types
(`bool`, `int2`, `int4`, `int8`, `text`/`varchar`). Values are normalised to the
text form PostgreSQL prints, so a row recorded by SQL compares exactly against a
row decoded from storage.

Unsupported types, TOASTed values and compressed values are refused, not
approximated: the check returns `UNPROVEN` and says why.
