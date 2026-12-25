# RestoreProof

Grades whether a backup will restore, without restoring it.

A backup tool tells you the copy finished. That is not the same claim as "this
will restore", and the gap between the two is where outages live: a missing
chunk, WAL that stopped early, a corrupted page, a backup of the wrong volume, a
namespace someone deleted last month. RestoreProof checks the artifact, reads
the data, and publishes a verdict with the evidence behind it and an expiry
date. It does not start a server, and it does not touch the source cluster.

Status: v0.1. One engine (PostgreSQL base backups), one artifact layout, CLI
only. The limits are listed below rather than left for you to discover.

## The rule everything hangs off

**A check that did not run is `UNPROVEN`, never green.**

There are four verdicts and no others:

| Verdict | Means |
| --- | --- |
| `PROVEN` | every required check ran and passed, and coverage is complete |
| `PARTIAL` | some required checks passed, others could not run; the gaps are named |
| `UNPROVEN` | nothing conclusive: a check failed, or no required check produced evidence |
| `STALE` | the evidence was good and has expired; re-run to renew it |

A failed check is never reported as green, and neither is a check that could not
run because a tool was missing, a file was absent, or the checker did not know
how to read something. That is the whole design. Everything below is a
consequence of it.

## What it checks

Nine checks, in the order they run. Each one carries evidence lines, not just a
status.

| Check | Question it answers | What it does not prove |
| --- | --- | --- |
| `chunk-integrity` | Is every chunk in every declared volume present, the right size, and the SHA-256 the manifest says? | That the chunks belong to this workload |
| `artifact-assembly` | Does every declared volume's chunk store rebuild its original file tree byte for byte, with every path inside the scratch directory? | That the tree is a working database |
| `pg-verifybackup` | Does PostgreSQL's own verifier accept the file tree against `backup_manifest`? | That the cluster starts, or that WAL is sufficient |
| `consistency-markers` | Do `backup_label`, `backup_manifest` and `pg_control` agree on WAL start, checkpoint and timeline? | Anything about the data pages |
| `snapshot-read` | Does the snapshot identify as the cluster the markers came from, and do the canary table's heap pages hold the rows recorded before the backup? | Every other relation, TOASTed values, indexes |
| `wal-coverage` | Is the WAL range the manifest requires actually present, at full segment size? | That the WAL replays cleanly to consistency |
| `identity` | Is this the PVC and workload the capture record says it is? | That the workload still wants this data |
| `target-exists` | Does the namespace, workload and PVC still exist, per the cluster state snapshot? | The live cluster right now |
| `coverage` | Is anything expected missing from the restore point, and does it declare an expiry? | That the capture was correct |

The snapshot read is the interesting one: it decodes heap pages directly, with no
server running. It walks page headers, item pointers and tuple headers, decodes
the declared column types, and compares the rows against what SQL recorded
before the backup. If the table is not readable, the verdict is not `PROVEN`.

## The adversarial harness, and the published catch rate

A checker that never fails is decoration. So `restoreproof harness` plants ten
real faults into real backups and requires every one to be caught. It also runs
the untouched restore point first and requires `PROVEN`, because a checker that
rejects everything would otherwise score 100%.

| Fault | What it simulates | Verdict | Caught by | Caught |
| --- | --- | --- | --- | --- |
| `missing-chunk` | One chunk of the artifact is deleted from the store, as a lost object or a partial upload would leave it. | UNPROVEN | chunk-integrity, artifact-assembly, pg-verifybackup | yes |
| `truncated-wal` | The WAL segment the backup needs is stored short, as a capture that stopped mid-segment would leave it. The chunk store is rewritten to be internally consistent, so only a WAL-aware check can catch it. | UNPROVEN | wal-coverage | yes |
| `corrupted-page` | One byte inside a stored chunk is flipped, the way bit rot or a bad disk leaves it. The manifest still lists the original digest. | UNPROVEN | chunk-integrity, artifact-assembly, pg-verifybackup | yes |
| `stale-evidence` | The restore point's expiry is moved into the past: every check would still pass, but the evidence is older than the policy allows. | STALE | - | yes |
| `wrong-volume` | The artifact is replaced by a self-consistent backup of a different PVC and workload. Every checksum in it is valid; it is simply not this workload's data. | UNPROVEN | identity | yes |
| `missing-namespace` | The target namespace is gone from the cluster state, as it would be if someone deleted it after the backup was taken. | UNPROVEN | target-exists | yes |
| `path-traversal` | The chunk manifest lists a file whose path walks up out of the scratch directory. Every chunk it references is valid, so the store is self-consistent; the defect is where the file would be written. | UNPROVEN | artifact-assembly | yes |
| `symlink-escape` | The manifest asks for a symlink whose target is an absolute path outside the scratch directory. Recreating it hands anything that later walks the rebuilt tree a path out of the sandbox. | UNPROVEN | artifact-assembly | yes |
| `second-volume-damaged` | The restore point declares two volumes and the second one is missing a chunk. The first volume is perfect, so a checker that grades only the first reports this restore point green. | UNPROVEN | chunk-integrity, artifact-assembly | yes |
| `second-volume-ungraded` | The restore point declares two volumes and the second has no artifact in the restore point. Nothing about that volume was graded, so nothing about it may be reported as covered. | UNPROVEN | chunk-integrity, artifact-assembly, identity | yes |

**Catch rate: 10/10.** Control: an untouched restore point grades `PROVEN`.

| Self-check | What it proves | Result |
| --- | --- | --- |
| `ledger-append-only` | Two verifications of the same restore point in the same second, with the same verdict, must leave two entries with different identities. The second must not replace the first. | pass |

The table above is generated by the tool, not maintained by hand: CI runs
`restoreproof harness --check-readme README.md` and fails if this file disagrees
with what the code actually catches. A published catch rate that drifts from the
code is a false claim.

### What the harness found

`truncated-wal` is caught only by `wal-coverage`. `pg_verifybackup` passes a
backup whose WAL segment has been cut in half, because `backup_manifest` lists
the data files and **no WAL files at all**: in the CI backup it lists 972 files
and not one of them is under `pg_wal/`. WAL sufficiency is not part of what
`pg_verifybackup` checks. If you gate a pipeline on `pg_verifybackup` alone, a
backup with missing or truncated WAL passes your gate and fails at 3am.

## Quick start

```bash
# 1. Record what the source looks like, before the backup. Read-only session.
restoreproof markers \
  --psql "host=127.0.0.1 port=5432 user=postgres dbname=postgres" \
  --canary public.restoreproof_canary \
  --out markers.json \
  --cluster prod --namespace shop --workload postgres --pvc-uid "$PVC_UID"

# 2. Take the backup however you already take it.
pg_basebackup -h 127.0.0.1 -U postgres -D /backups/base -X stream -c fast

# 3. Turn it into a restore point: chunk store, capture record, cluster state.
restoreproof capture --src /backups/base --out /restorepoints/rp-001 \
  --markers markers.json --cluster-state cluster-state.json \
  --cluster prod --namespace shop --workload postgres --pvc-uid "$PVC_UID" --ttl 720h

# 4. Grade it. Writes an entry to the ledger, prints the evidence, exits 0-3.
restoreproof verify --restore-point /restorepoints/rp-001 --ledger ledger

# 5. Prove the checker still catches faults.
restoreproof harness --restore-point /restorepoints/rp-001 --markdown
```

`scripts/` holds the CI versions of these steps, including the read-only cluster
state snapshot (`kubectl get` only).

## Exit codes

CI gates on the verdict, so the codes are part of the interface:

| Code | Verdict |
| --- | --- |
| 0 | `PROVEN` |
| 1 | `PARTIAL` |
| 2 | `UNPROVEN` |
| 3 | `STALE` |
| 4 | the tool could not run (usage, missing input, I/O) |

## The evidence ledger

One JSON entry per verification, appended, never overwritten. The file name
carries the check time, the verdict and a sequence number, and the file is created
exclusively: two runs of the same restore point in the same second leave two
entries, and neither replaces the other. The history of what was believed about a
restore point survives. `restoreproof ledger --dir ledger` prints them with
expiry re-applied: an entry recorded `PROVEN` last month reads `STALE` today
without re-running anything.

An entry holds: what was captured (volumes, database, WAL range), the coverage
map, the markers recorded before the backup, every check with its status and
evidence lines, the verdict with its reason, the check time, the expiry, the tool
version, and the limits of the verdict. See `docs/EVIDENCE.md`, `docs/THREAT-MODEL.md` and
`docs/DESIGN-PRINCIPLES.md`.

## What `PROVEN` does not mean

Printed at the bottom of every verification, and stored in every ledger entry:

- **No restore was performed.** No postmaster was started, no data directory was
  opened for recovery, no WAL was replayed. `PROVEN` means the artifact is intact
  and readable, not that the cluster comes up.
- `pg_verifybackup` checks files against the backup's own manifest. It cannot
  prove the cluster starts, that WAL is sufficient, or that application queries
  return the right rows.
- The snapshot read decodes heap pages for the canary relation only. Not every
  relation, not TOASTed values, not indexes, not full transaction visibility.
- Target existence is graded against a point-in-time cluster state snapshot, not
  a live API call.
- Evidence expires. Past `expires_at` the verdict becomes `STALE` until the
  checks are re-run.

Recovery itself stays unproven without a restore test. RestoreProof narrows what
a restore test has to prove; it does not replace it, and it will not tell you it
did.

## What is not built yet

- K10 and Kanister artifact layouts. v0.1 reads a plain `pg_basebackup` output
  and a RestoreProof chunk store. No K10 API, by design.
- A live cluster API for target existence. Today it grades a snapshot you hand
  it, and refuses to speak for it once the snapshot is more than 24 hours old.
- Page checksums inside data pages, TOAST, compressed values, indexes.
- Other engines (MySQL, MongoDB, Redis).
- An RTO estimate from artifact size and IO profile.
- A scheduled pass so evidence cannot quietly expire. Today expiry is enforced
  when someone asks.

## Development

```bash
go test ./...                                  # unit tests, no cluster needed
go build -o /tmp/restoreproof ./cmd/restoreproof
```

CI (`.github/workflows/ci.yml`) runs the whole thing against a real kind cluster:
it deploys Postgres on a PVC, records markers, takes a real base backup over the
replication protocol, captures it, requires `PROVEN`, then plants all ten faults
and requires 10/10.

No licence file yet: that is the owner's call, not a default.
