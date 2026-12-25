// Package report renders ledger entries, the ledger itself, and the harness
// catch table. It is deliberately plain text: a verdict is read by a person
// under pressure, or by CI, not by a browser.
package report

import (
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/harness"
	"github.com/quorumops/restoreproof/internal/model"
)

// Entry writes one verification result.
func Entry(w io.Writer, e *model.LedgerEntry, now time.Time) {
	v := e.EffectiveVerdict(now)
	fmt.Fprintf(w, "restore point   %s\n", e.RestorePointID)
	src := describeSource(e.Source)
	if src != "" {
		fmt.Fprintf(w, "source          %s\n", src)
	}
	fmt.Fprintf(w, "checked         %s by %s %s", e.CheckedAt.UTC().Format(time.RFC3339), e.Tool.Name, e.Tool.Version)
	if e.Tool.PGTools != "" {
		fmt.Fprintf(w, " (%s)", e.Tool.PGTools)
	}
	fmt.Fprintln(w)
	if !e.Verdict.ExpiresAt.IsZero() {
		fmt.Fprintf(w, "expires         %s\n", e.Verdict.ExpiresAt.UTC().Format(time.RFC3339))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "verdict         %s\n", v.Value)
	for _, line := range wrap(v.Reason, 76) {
		fmt.Fprintf(w, "                %s\n", line)
	}

	if len(e.Coverage) > 0 {
		fmt.Fprintf(w, "\ncoverage\n")
		for _, c := range e.Coverage {
			fmt.Fprintf(w, "  %-26s %-9s %s\n", c.Asset, c.Status, c.Evidence)
		}
	}

	fmt.Fprintf(w, "\nchecks\n")
	for _, c := range e.Checks {
		required := ""
		if !c.Required {
			required = " (optional)"
		}
		fmt.Fprintf(w, "  %-8s %-20s %5dms%s\n", c.Status, c.Name, c.DurationMS, required)
		if c.Reason != "" {
			fmt.Fprintf(w, "           %s\n", c.Reason)
		}
		for _, ev := range c.Evidence {
			fmt.Fprintf(w, "           - %s\n", ev)
		}
	}

	if len(e.Limits) > 0 {
		fmt.Fprintf(w, "\nwhat this verdict does not cover\n")
		for _, l := range e.Limits {
			for i, line := range wrap(l, 76) {
				if i == 0 {
					fmt.Fprintf(w, "  - %s\n", line)
				} else {
					fmt.Fprintf(w, "    %s\n", line)
				}
			}
		}
	}
}

// Ledger writes the ledger as a table, newest first, with expiry re-applied.
func Ledger(w io.Writer, entries []*model.LedgerEntry, now time.Time) {
	if len(entries) == 0 {
		fmt.Fprintln(w, "the ledger is empty: no verification has been recorded yet")
		return
	}
	fmt.Fprintf(w, "%-28s %-10s %-10s %-20s %s\n", "RESTORE POINT", "VERDICT", "RECORDED", "CHECKED", "EXPIRES")
	for _, e := range entries {
		v := e.EffectiveVerdict(now)
		expires := "-"
		if !v.ExpiresAt.IsZero() {
			expires = v.ExpiresAt.UTC().Format("2006-01-02 15:04")
		}
		fmt.Fprintf(w, "%-28s %-10s %-10s %-20s %s\n",
			trunc(e.RestorePointID, 28), v.Value, e.Verdict.Value,
			e.CheckedAt.UTC().Format("2006-01-02 15:04:05"), expires)
	}
	stale := 0
	for _, e := range entries {
		if e.EffectiveVerdict(now).Value == model.VerdictStale && e.Verdict.Value != model.VerdictStale {
			stale++
		}
	}
	if stale > 0 {
		fmt.Fprintf(w, "\n%d entr(ies) read PROVEN or PARTIAL when recorded and are now STALE: the evidence aged out\n", stale)
	}
}

// Harness writes the catch table for the terminal.
func Harness(w io.Writer, r *harness.Report) {
	fmt.Fprintf(w, "restore point   %s\n", r.RestorePoint)
	fmt.Fprintf(w, "control         %s (clean restore point must be PROVEN)\n", r.CleanVerdict)
	fmt.Fprintf(w, "catch rate      %s\n\n", r.CatchRate)
	fmt.Fprintf(w, "%-20s %-12s %-8s %s\n", "FAULT", "VERDICT", "CAUGHT", "CAUGHT BY")
	for _, f := range r.Faults {
		by := strings.Join(f.FailedChecks, ",")
		if by == "" {
			by = "-"
		}
		caught := "yes"
		if !f.Caught {
			caught = "NO"
		}
		fmt.Fprintf(w, "%-20s %-12s %-8s %s\n", f.ID, f.Verdict, caught, by)
		if !f.Caught && f.Missed != "" {
			fmt.Fprintf(w, "  missed: %s\n", f.Missed)
		}
	}
	for _, n := range r.Notes {
		fmt.Fprintf(w, "\nnote: %s\n", n)
	}
	if len(r.SelfChecks) > 0 {
		fmt.Fprintf(w, "\nself-checks\n")
		for _, sc := range r.SelfChecks {
			result := "pass"
			if !sc.Passed {
				result = "FAIL"
			}
			fmt.Fprintf(w, "  %-6s %-22s %s\n", result, sc.ID, sc.Detail)
		}
	}
}

// HarnessMarkdown is the README table. The README is generated from the harness
// output, never hand-maintained, so the published catch rate cannot drift from
// what the code actually does.
func HarnessMarkdown(r *harness.Report) string {
	var b strings.Builder
	b.WriteString("| Fault | What it simulates | Verdict | Caught by | Caught |\n")
	b.WriteString("| --- | --- | --- | --- | --- |\n")
	for _, f := range r.Faults {
		by := strings.Join(f.FailedChecks, ", ")
		if by == "" {
			by = "-"
		}
		caught := "yes"
		if !f.Caught {
			caught = "**NO**"
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %s |\n", f.ID, f.What, f.Verdict, by, caught)
	}
	fmt.Fprintf(&b, "\n**Catch rate: %s.** Control: an untouched restore point grades `%s`.\n", r.CatchRate, r.CleanVerdict)
	if len(r.SelfChecks) > 0 {
		b.WriteString("\n| Self-check | What it proves | Result |\n")
		b.WriteString("| --- | --- | --- |\n")
		for _, sc := range r.SelfChecks {
			result := "pass"
			if !sc.Passed {
				result = "**FAIL**"
			}
			fmt.Fprintf(&b, "| `%s` | %s | %s |\n", sc.ID, sc.What, result)
		}
	}
	if !r.AllCaught {
		b.WriteString("\n**This release does not catch every fault it plants.** The misses are listed above and are not hidden.\n")
	}
	return b.String()
}

func describeSource(s model.Source) string {
	var parts []string
	if s.Cluster != "" {
		parts = append(parts, s.Cluster)
	}
	if s.Namespace != "" {
		parts = append(parts, s.Namespace)
	}
	if s.Workload != "" {
		parts = append(parts, s.Workload)
	}
	out := strings.Join(parts, "/")
	if s.PVCUID != "" {
		out += "  pvc " + s.PVCUID
	}
	if s.Engine != "" {
		out += "  " + s.Engine + " " + s.Version
	}
	return strings.TrimSpace(out)
}

func wrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	var lines []string
	line := words[0]
	for _, word := range words[1:] {
		if len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = word
			continue
		}
		line += " " + word
	}
	lines = append(lines, line)
	return lines
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "~"
}
