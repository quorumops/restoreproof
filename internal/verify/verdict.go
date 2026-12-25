package verify

import (
	"fmt"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/model"
)

// Compute grades the evidence.
//
// The ladder, in order, and the order matters:
//
//  1. Expired evidence is STALE, whatever it used to say.
//  2. Any failed required check is UNPROVEN, never green. A backup whose
//     checksum does not match is not "mostly proven"; it is unproven with a
//     failure recorded.
//  3. A required check that could not run is UNPROVEN. If some required checks
//     passed and others could not run, the verdict is PARTIAL: something was
//     established, and the gap is named.
//  4. PROVEN needs every required check to have run and passed.
//
// There is no path from "did not check" to a green verdict.
func Compute(checks []model.CheckResult, expiresAt, now time.Time) model.Verdict {
	verdict := model.Verdict{ExpiresAt: expiresAt}

	if !expiresAt.IsZero() && now.After(expiresAt) {
		verdict.Value = model.VerdictStale
		verdict.Reason = "evidence expired at " + expiresAt.UTC().Format(time.RFC3339) + " (checked at " + now.UTC().Format(time.RFC3339) + "); re-run the checks to renew it"
		return verdict
	}

	var failed, unproven, passed []string
	for _, c := range checks {
		if !c.Required {
			continue
		}
		switch c.Status {
		case model.StatusFail:
			failed = append(failed, c.Name)
		case model.StatusUnproven:
			unproven = append(unproven, c.Name)
		case model.StatusPass:
			passed = append(passed, c.Name)
		}
	}

	switch {
	case len(failed) > 0:
		verdict.Value = model.VerdictUnproven
		verdict.Reason = fmt.Sprintf("%d required check(s) failed: %s. A failed check is never reported as green",
			len(failed), strings.Join(failed, ", "))
	case len(unproven) > 0 && len(passed) == 0:
		verdict.Value = model.VerdictUnproven
		verdict.Reason = fmt.Sprintf("no required check produced evidence: %s could not run", strings.Join(unproven, ", "))
	case len(unproven) > 0:
		verdict.Value = model.VerdictPartial
		verdict.Reason = fmt.Sprintf("%d required check(s) passed, %d could not run: %s. What passed is evidence; the gaps are not",
			len(passed), len(unproven), strings.Join(unproven, ", "))
	case len(passed) > 0:
		verdict.Value = model.VerdictProven
		verdict.Reason = fmt.Sprintf("all %d required checks ran and passed; coverage is complete", len(passed))
	default:
		verdict.Value = model.VerdictUnproven
		verdict.Reason = "no required checks were recorded, so there is nothing to grade"
	}
	return verdict
}

// ExitCode maps a verdict to a process exit code so CI can gate on it.
func ExitCode(v model.Verdict) int {
	switch v.Value {
	case model.VerdictProven:
		return 0
	case model.VerdictPartial:
		return 1
	case model.VerdictUnproven:
		return 2
	case model.VerdictStale:
		return 3
	}
	return 4
}
