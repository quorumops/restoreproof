# Threat model

RestoreProof makes one claim: this restore point is, or is not, backed by
evidence that it will restore. That claim is the thing worth attacking. The tool
has no service of its own, no account, no stored credential and nothing to log
into, so the attack surface is the evidence itself: what the tool reads, who
could have written it, and what the tool does when the convenient answer and the
true one differ.

This is not a general security document. It is the specific list of ways a
verdict can be made to say something false, what the code does about each one
today, and what it does not.

| # | Threat | Status today |
| --- | --- | --- |
| 1 | Evidence forged or edited after the fact | Partly. Entries are append-by-convention and expire on read; nothing binds them to the tool that wrote them |
| 2 | A tampered artifact that still looks self-consistent | Partly. Three checks compare against the artifact's own manifest; two compare against the markers, which live in the same directory |
| 3 | A hostile or lying target cluster | Nothing that establishes authenticity. A freshness limit on a file someone handed the tool |
| 4 | A checker trusted more than it deserves | Partly. A real adversarial harness with a published catch rate, over six faults the author thought of |
| 5 | A verdict that goes stale while everyone assumes it still holds | Partly. Expiry is enforced on every read, and nothing re-runs |

## What the tool trusts

Every input below can change a verdict, and every one is trusted as given.

| Input | Where it comes from | What binds it to its source |
| --- | --- | --- |
| Chunk store and `chunks.json` | the restore point directory | nothing: SHA-256 of each chunk, listed by the manifest beside it |
| `backup_manifest`, `backup_label`, `pg_control` | inside the backup itself | nothing: written by the process that wrote the data |
| `markers.json` | `restoreproof markers`, a read-only SQL session before the backup | nothing: a plain JSON file in the restore point directory |
| `restorepoint.json` | `restoreproof capture` | nothing |
| `cluster-state.json` | `scripts/cluster-state.sh`, a `kubectl get` snapshot | nothing: no API server, kubeconfig, user or resource version recorded |
| `pg_verifybackup`, `pg_controldata` | `PATH`, or `--pg-bindir` | nothing: found and executed, digest not recorded |
| The clock | the host, or `--now` | nothing: an overridden clock is recorded as `checked_at`, indistinguishable from a real reading |
| The ledger directory | whatever filesystem it sits on | nothing: `0644` files, no signature, no chain |

That table is the honest summary of this document. Every row is trusted, and
none of the eight is bound to a source that the writer of the restore point does
not control. The threats below are the consequences.

## 1. Evidence forged or edited after the fact

**What it does today.** One ledger entry per verification, written as
`<UTC check time>-<verdict>.json` under a directory per restore point, and never
rewritten by the tool. Expiry is re-applied on every read: `EffectiveVerdict`
turns a stored `PROVEN` into `STALE` once `expires_at` passes, so the ledger view
ages without re-running anything. Markers are recorded before the backup exists,
from a session opened with `default_transaction_read_only=on`, and verification
compares the artifact against them. That comparison is what makes the artifact
unable to vouch for itself, in the case where the artifact writer and the marker
writer are different parties.

**What it does not.** Nothing binds an entry to the tool, the host or the run
that produced it. There is no signature, no hash chain, no external timestamp,
and no write-once storage. Anyone who can write the ledger directory can add a
`PROVEN` entry with a later `checked_at`, delete the entry they do not like, or
edit one in place, and `restoreproof ledger` will print the forged one first,
because the newest `checked_at` sorts to the top. The filename is the ordering
key, and the filename is data.

The markers are stored inside the restore point directory, next to the artifact
they are supposed to constrain. "Outside the backup's trust domain" is true of
the backup process and false of anyone holding the directory: rewrite the chunk
store, rewrite `markers.json` to match, and every check that compares them
agrees again.

The write is a plain `os.WriteFile` at `0644` with no temp file, no `fsync` and
no rename. A crash mid-write leaves a partial entry, and `LoadLedger` returns an
error on the first unparseable file, so one truncated entry makes
`restoreproof ledger` fail outright rather than report the rest and name the gap.

The file name carries the check time, the verdict and a sequence number, and the
file is opened with `O_CREATE|O_EXCL`: two verifications of the same restore point
in the same second with the same verdict now write two files, and the second
cannot replace the first. An entry is never overwritten by this tool. That closes
the one replacement path there was; it does not make the ledger tamper-evident,
because anyone with write access to the directory can still delete a file or edit
it in place, and nothing in an entry is signed. The append-only property is a
property of this code, not of the storage.

**What would close it.** Pick at least one binding that survives an attacker
with write access to the ledger:

- Sign each entry with a key the ledger host does not hold, and verify on read.
- Chain each entry to the previous one by hash and publish the head somewhere
  the writer cannot rewrite: a second system, a ticket, a git commit.
- Write to append-only storage with object lock or WORM retention, and record the
  object version in the entry.

And for the markers: put the marker file, or a digest of it, somewhere the
artifact writer has no write access to before the backup starts. A marker digest
committed to git, or sent to a second cluster, is enough to make a coordinated
rewrite detectable. Make the ledger write atomic (`temp`, `fsync`, `rename`) and
have `LoadLedger` report a malformed entry as a gap instead of failing the read.

## 2. A tampered artifact that still looks self-consistent

**What it does today.** Every chunk is hashed and checked against
`chunks.json`, and the rebuilt tree is checked file by file against the same
manifest (`chunk-integrity`, `artifact-assembly`). `pg_verifybackup` checks the
tree against `backup_manifest`. `consistency-markers` cross-checks
`backup_label`, `backup_manifest` and `pg_control` for the same start WAL
position, checkpoint and timeline, which is how two different backups stapled
together get caught. `wal-coverage` requires every WAL segment the manifest asks
for to be present at full size, which `pg_verifybackup` does not do. `identity`
compares the manifest's PVC UID and workload against the capture record and the
markers. `snapshot-read` decodes the canary's heap pages and compares the rows
with what SQL recorded before the backup.

The harness plants exactly this class and requires every fault to be caught:
`corrupted-page` flips one byte and leaves the original digest in the manifest,
`truncated-wal` rewrites the chunk store to be internally consistent so only a
WAL-aware check can catch it, and `wrong-volume` swaps in a self-consistent
backup of a different PVC.

**What it does not.** Every value a check compares against comes from inside the
restore point: `chunks.json`, `backup_manifest`, `backup_label`, `pg_control`,
`restorepoint.json`, `markers.json`. Those are the artifact's own claims, plus
one file stored beside it. A tamperer who rewrites the artifact and its manifest
consistently passes chunk-integrity, artifact-assembly and pg_verifybackup; what
is left is identity and snapshot-read, which compare against the markers, and the
markers are covered by threat 1. Against an attacker with write access to the
restore point directory, the chain does not break at one link, it breaks all at
once.

`pg_verifybackup` uses CRC-32C from `backup_manifest`, not a cryptographic
digest, and the manifest is the object being checked. There is no signature or
attestation over the artifact as a whole, and no digest of it published anywhere
the artifact writer does not control.

Two smaller gaps in the same class:

- The rebuild follows the manifest. `Assemble` now refuses absolute paths, `..`
  elements and symlinks whose target leaves the scratch directory, and records
  each refusal as a failure, so a manifest that asks to write outside the root
  fails `artifact-assembly` instead of being followed. What remains is bounded,
  not impossible: everything the checker writes lands inside one scratch
  directory, but it still writes files the artifact chooses, with contents the
  artifact chooses, as whatever user the checker runs as. A manifest naming
  `pg_wal/archive_status` a hundred thousand times is refused but still costs the
  disk and the time. The check bounds the blast radius to the scratch directory;
  it does not make a hostile artifact safe to read, and the deployment answer is
  still to run the rebuild as a user with no write access outside it.
- Multi-volume grading covers the volumes the capture record declares. A volume
  the record does not mention is not graded, because nothing knows it exists, and
  a declared volume whose store is absent is `UNPROVEN` rather than covered. The
  database checks (pg_verifybackup, pg_control, WAL, snapshot read) run against
  the first declared volume whose tree carries a `pg_control` file; a restore
  point that splits its data directory across two volumes is not modelled.

**What would close it.** Anchor identity outside both the artifact and the
restore point directory (threat 1), sign the chunk manifest at capture time with
a key the capture host holds and publish the signature with the artifact, and
verify the signature before reading a single chunk. Run the rebuild as a user
with no write access outside the work directory, so a path that slips past the
path rules still cannot reach anything that matters.

## 3. A hostile or lying target cluster

**What it does today.** `target-exists` grades a cluster state snapshot produced
by `scripts/cluster-state.sh`, which runs `kubectl get` for namespaces,
deployments, statefulsets and PVCs and nothing else. It is read-only by
construction. The check refuses to speak for a snapshot older than 24 hours, and
names the age when it does, so old evidence becomes `UNPROVEN` rather than a
pass.

**What it does not.** The snapshot is an unauthenticated JSON file. Nothing
records which cluster, which API server, which kubeconfig or which user produced
it, and `checkTargetExists` never compares the snapshot's `cluster` field with the
capture record's cluster name. A snapshot taken from the wrong cluster, or
written by hand, is graded as truth.

A hostile API server is the harder case: `kubectl` believes what the server tells
it, so even an honest capture of a lying cluster is a lie about what exists. A
server can report a namespace, workload and PVC UID that are not there, and the
check passes. Nothing in the tool can detect that from a file.

The source side has the same shape. Markers are read from whatever answers the
connection string: a hostile or spoofed server can report any system identifier
and any canary rows, and `snapshot-read` will find them consistent with the
backup. The markers record the system identifier, timeline, server version, WAL
position and canary rows, and no identity of the server that supplied them, such
as a certificate fingerprint or host.

The 24 hour limit is freshness, not authenticity. It bounds how old a lie may
be, not whether it is one.

**What would close it.** For the snapshot: record provenance in the file (API
server URL, kubeconfig context, user, and the `resourceVersion` or UID of each
object read), require it to match the capture record's cluster, and sign the file
on the host that took it. Better, query the live API at verify time, read-only,
and record the API server's identity and the object's `resourceVersion` in the
entry. For the source: record the server's certificate identity or a pinned
fingerprint in the markers, and treat a mismatch as `UNPROVEN`, not a failure to
be explained away.

## 4. A checker trusted more than it deserves

**What it does today.** The harness plants six faults into copies of a real
restore point, requires every one to be caught, and runs an untouched control
that must come back `PROVEN`, because a checker that rejects everything would
otherwise score 100%. The README's catch table is generated by
`restoreproof harness --markdown`, and CI runs `--check-readme README.md` and
fails if the file and the code disagree. Checks that could not run return
`UNPROVEN` or `PARTIAL`, never `PASS`, and every entry carries the `Limits()`
list so the verdict travels with what it does not cover.

**What it does not.** The fault list and the checks were written by the same
person from the same mental model. 6/6 measures the faults someone thought of.
It says nothing about a fault nobody imagined, and nothing about an attacker who
reads the checks and works around them, which is exactly what a tampered artifact
in the wild would be. The catch rate is not a false-negative rate for the world.

The external binaries the checks depend on are found on `PATH` or `--pg-bindir`
and executed. A substituted `pg_verifybackup` that exits 0 makes
`pg-verifybackup` pass. Nothing hashes the binary, and the entry records the
version string the binary reports about itself.

`snapshot-read` is the newest and least-reviewed code in the tool: a heap page
decoder that walks headers, item pointers, tuple headers and a null bitmap, and
decides one of the nine checks. It refuses types it does not understand, which is
the right failure, but a decoder bug that produces a plausible row is a false
pass and the harness would not see it.

The data check covers one relation, chosen before the backup. A backup whose
canary pages are intact and whose other relations are corrupt grades `PROVEN` on
this check. Page checksums are counted and explicitly not verified.

The control runs on the same machine, with the same code, in the same run, so it
tests that the checker is not uniformly hostile, not that it is right.

**What would close it.** Hash each external binary and record the digest in the
entry, refusing to grade when it cannot be hashed. Take the harness past its
author's imagination: mutation fuzzing over real artifacts (bit flips, chunk
swaps, manifest edits, path tricks, reordered files) with a standing rule that
any mutation that slips through becomes a named fault in the table. Check the
checker against an independent implementation of at least the chunk and WAL
checks. Widen the data read beyond the canary, and keep refusing rather than
approximating what it cannot decode.

## 5. A verdict that goes stale while everyone assumes it still holds

**What it does today.** Every restore point carries an expiry, 30 days by
default. `Compute` returns `STALE` before it looks at any check, so expiry wins
over everything, and `EffectiveVerdict` re-applies it on every read of the
ledger. `verify` exits 3 for `STALE`, so a pipeline can gate on it. The
`target-exists` check separately refuses a cluster state snapshot older than 24
hours.

**What it does not.** Nothing re-runs. Expiry is enforced when someone asks, and
the README says so. Between runs the artifact sits there and so does the entry.

The verdict is in the filename: `20261225T031500Z-proven.json`. Anyone reading
the directory, or grepping it from a dashboard, sees `PROVEN`. Only a reader that
goes through `EffectiveVerdict` ages it, so staleness lives in the tool and not in
the file.

Expiry is per restore point, not per input. A `PROVEN` verdict can rest on a
cluster state snapshot that was 23 hours old when the check ran, and stay
`PROVEN` for the remaining 30 days. The 24 hour limit applies at check time and is
not carried as the verdict's own expiry, so the weakest input does not set the
clock.

`--now` lets the caller set the clock. It exists for tests and for re-rendering a
report at a chosen time, and it means a caller can make expired evidence look
fresh. The entry records the time it was told as `checked_at`; nothing records
that the time was supplied rather than observed.

**What would close it.** A scheduled pass that re-verifies before expiry, records
the result as a new entry, and treats the shortest-lived input as the verdict's
expiry. Write the effective verdict at read time rather than trusting the name
the file was born with, or take the verdict out of the filename entirely. Record
when `--now` was used, and refuse an override that is older than the newest entry
in the ledger. Alert on approaching expiry, through a webhook, a metric or an exit
code, rather than waiting to be asked.

## What this model does not cover

- Access control. There is no service, no login and no API. Whoever can run the
  binary and read the restore point can produce a verdict.
- The honesty of the operator. A person who can run `verify` can run it on a
  restore point they built to pass. The ledger makes that visible only to the
  extent threat 1 is closed.
- The backup tool that produced the artifact. If `pg_basebackup` wrote bad pages
  consistently, the canary read is the only check with an independent view, and
  it covers one relation.
- Encryption at rest, key management, and the storage system holding the chunk
  store. Out of scope for v0.1.
- Supply chain. The tool imports only the Go standard library, so there is
  nothing to pin yet. The first dependency changes that, and the design
  principles require a pinned digest and a review at that point.
- Anything that needs a running server. A restore test covers what this tool
  cannot, and the two are complements, not substitutes.
