# Design principles

Twelve rules the code holds itself to. They exist so a reviewer can judge a pull
request against the same standard the tool applies to a backup, without having to
reconstruct the intent behind it.

Each rule is stated as a test. If a change cannot pass the test, it is not ready,
whatever it does for coverage or convenience.

These are rules for changes. Where the current code does not fully meet one,
`docs/THREAT-MODEL.md` names the gap and what would close it, and that is the
honest state rather than an exception.

## 1. A check that did not run is never green

A missing tool, an absent file, an unreadable page and a failed check all end in
`UNPROVEN` or `PARTIAL`, never `PASS`. This is the rule the project exists for: a
verdict that cannot distinguish "checked and fine" from "did not check" is worse
than no verdict, because people build pipelines on it.

**Reviewer checks:** every `return` that yields `StatusPass` is reached only after
the thing being checked was actually read. `TestVerdictLadder` covers the ladder
from missing evidence to `UNPROVEN`.

## 2. A verdict is recomputable from the entry

Everything that decided the verdict is in the ledger entry, and re-running the
grading over the stored checks reproduces the stored verdict. If a verdict
depends on something not written down, it is an opinion.

**Reviewer checks:** `Compute(entry.Checks, entry.Verdict.ExpiresAt,
entry.CheckedAt)` equals `entry.Verdict`. No new field may change a verdict
unless it is also written into the entry.

## 3. Every verdict carries its limits

`Limits()` travels in every entry and prints under every verdict. A `PROVEN` that
does not say "no restore was performed" invites exactly the misreading the tool
was built to prevent.

**Reviewer checks:** a new check adds a line to `Limits()` describing what it does
not prove, or the pull request explains why its limit is already covered.

## 4. Nothing inside the artifact proves the artifact

A check whose expected value comes from the backup's own manifest, label or
control file establishes self-consistency, not authenticity. That is useful and
it is not the same claim, so the README's "what it does not prove" column names
it for every such check, and the evidence lines say which side the expectation
came from.

**Reviewer checks:** for each check, identify where the expected value is stored.
If it is stored inside the artifact, the README row for that check names it.

## 5. Evidence expires, and expiry is evaluated on read

Every restore point carries an expiry, and `STALE` is decided before any check is
looked at. A stored `PROVEN` is aged by the reader, not trusted because it was
true when written.

**Reviewer checks:** `TestVerdictAlwaysCarriesExpiry`, `TestEffectiveVerdictGoesStale`
and `TestEffectiveVerdictOnlyDowngradesLiveVerdicts`. A change that lets a verdict
be read without passing through `EffectiveVerdict` fails review.

## 6. The tool never rewrites the past

Ledger entries are appended, one file per run, named for the time they were
written. Nothing edits or deletes an earlier entry, and no code path overwrites an
existing one. The history of what was believed is the evidence; a tool that
tidies it up destroys it.

**Reviewer checks:** `WriteLedgerEntry` is the only writer, it writes a new path,
and nothing else opens a ledger file for writing. The name carries the check time,
the verdict and a sequence number, and the file is opened `O_CREATE|O_EXCL`, so two
runs in the same second with the same verdict leave two entries and the second
cannot replace the first. A change that opens a ledger file without `O_EXCL`, or
that writes to a path it did not just create, fails review.

## 7. Optional checks never decide a verdict

A check marked `required: false` is recorded and reported and cannot move a
verdict in either direction. Making a failing check optional is not a way to get
to green, and review treats it as a change of claim, not a change of code.

**Reviewer checks:** `Compute` skips `!Required`, and a check can only become
optional with the README row updated to say what is no longer proven.

## 8. Every check ships with a fault it must catch, and a control that must stay green

A new check arrives with a planted fault the harness must catch, and the
untouched restore point must still grade `PROVEN`. A check with no fault behind
it has not been shown to detect anything, and a checker that rejects everything
scores 100% without it.

**Reviewer checks:** the fault list in `internal/harness` names the new check, the
README table gains the row, and `restoreproof harness` still reports all caught
with the control at `PROVEN`.

## 9. Published numbers are generated, not typed

The catch rate in the README is produced by `restoreproof harness --markdown`, and
CI fails when the file and the code disagree. A number a person maintains by hand
drifts from the code, and a drifted number is a false claim.

**Reviewer checks:** the change does not hand-edit the catch table, and
`restoreproof harness --check-readme README.md` passes.

## 10. Refuse, do not approximate

Unsupported column types, TOASTed values, compressed values and unreadable pages
return `UNPROVEN` with the reason. A guessed value that happens to match is
indistinguishable from a verified one once it is in the ledger.

**Reviewer checks:** `TestReadRelationRefusesUnsupportedType` and
`TestReadRelationRejectsBrokenPageHeader`. New decoding paths return an error
rather than a best effort.

## 11. Read-only against everything it grades, and no restore

Markers come from a session opened read-only. Cluster state comes from
`kubectl get`. `verify` writes to its scratch directory and the ledger and
nothing else. No postmaster is started and no WAL is replayed: a claim that needs
a server belongs in a restore test, and mixing the two would make the cheap check
as expensive as the expensive one.

**Reviewer checks:** no new write path into a source or target system, no
`pg_ctl start`, no data directory opened for recovery. `scripts/` only reads.

## 12. Failures are loud, in the exit code and in the entry

The exit code is part of the interface: 0 `PROVEN`, 1 `PARTIAL`, 2 `UNPROVEN`,
3 `STALE`, 4 the tool could not run. A harness miss exits non-zero. A failure
that is only a log line is a failure a pipeline will miss.

**Reviewer checks:** `TestExitCodes`, and every new failure mode either maps to an
existing code or adds one with the README table updated.

## Reviewing a pull request

1. Does it add or change a check? Then rule 8 applies, and rule 3 and rule 4 with
   it.
2. Does it touch how a verdict is computed? Then rule 1, rule 2 and rule 7 apply.
3. Does it touch the README? Rule 9 and `--check-readme` apply.
4. Does it add a dependency, a write path or a network call? Rule 11 applies, and
   the answer is no unless the pull request says why the tool cannot do without
   it.
5. Does it make something unproven look proven? Then nothing else matters.
