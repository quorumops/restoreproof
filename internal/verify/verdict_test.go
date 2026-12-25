package verify

import (
	"testing"
	"time"

	"github.com/quorumops/restoreproof/internal/model"
)

func at(t time.Time, d time.Duration) time.Time { return t.Add(d) }

func TestVerdictLadder(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	expiry := at(now, 30*24*time.Hour)

	pass := func(name string) model.CheckResult {
		return model.CheckResult{Name: name, Required: true, Status: model.StatusPass}
	}
	fail := func(name string) model.CheckResult {
		return model.CheckResult{Name: name, Required: true, Status: model.StatusFail, Reason: "boom"}
	}
	unproven := func(name string) model.CheckResult {
		return model.CheckResult{Name: name, Required: true, Status: model.StatusUnproven, Reason: "could not run"}
	}

	cases := []struct {
		name   string
		checks []model.CheckResult
		expiry time.Time
		now    time.Time
		want   string
	}{
		{
			name:   "every required check passed is PROVEN",
			checks: []model.CheckResult{pass("a"), pass("b")},
			expiry: expiry, now: now, want: model.VerdictProven,
		},
		{
			name:   "a failed check is never green",
			checks: []model.CheckResult{pass("a"), fail("b")},
			expiry: expiry, now: now, want: model.VerdictUnproven,
		},
		{
			name:   "a check that did not run cannot make PROVEN",
			checks: []model.CheckResult{pass("a"), unproven("b")},
			expiry: expiry, now: now, want: model.VerdictPartial,
		},
		{
			name:   "nothing ran is UNPROVEN, not PARTIAL",
			checks: []model.CheckResult{unproven("a"), unproven("b")},
			expiry: expiry, now: now, want: model.VerdictUnproven,
		},
		{
			name:   "no checks at all is UNPROVEN",
			checks: nil,
			expiry: expiry, now: now, want: model.VerdictUnproven,
		},
		{
			name:   "expired evidence is STALE even if everything passed",
			checks: []model.CheckResult{pass("a")},
			expiry: expiry, now: at(expiry, time.Hour), want: model.VerdictStale,
		},
		{
			name:   "expired evidence that also failed is STALE, the older verdict",
			checks: []model.CheckResult{fail("a")},
			expiry: expiry, now: at(expiry, time.Hour), want: model.VerdictStale,
		},
		{
			name:   "optional checks do not decide the verdict",
			checks: []model.CheckResult{pass("a"), {Name: "extra", Required: false, Status: model.StatusFail}},
			expiry: expiry, now: now, want: model.VerdictProven,
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := Compute(c.checks, c.expiry, c.now)
			if got.Value != c.want {
				t.Fatalf("got %s (%s), want %s", got.Value, got.Reason, c.want)
			}
			if got.Reason == "" {
				t.Fatal("every verdict must carry a reason")
			}
		})
	}
}

func TestVerdictAlwaysCarriesExpiry(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	expiry := at(now, time.Hour)
	got := Compute([]model.CheckResult{{Name: "a", Required: true, Status: model.StatusPass}}, expiry, now)
	if !got.ExpiresAt.Equal(expiry) {
		t.Fatalf("verdict expiry %v, want %v", got.ExpiresAt, expiry)
	}
}

func TestExitCodes(t *testing.T) {
	cases := map[string]int{
		model.VerdictProven:   0,
		model.VerdictPartial:  1,
		model.VerdictUnproven: 2,
		model.VerdictStale:    3,
	}
	for verdict, want := range cases {
		if got := ExitCode(model.Verdict{Value: verdict}); got != want {
			t.Fatalf("%s: exit %d, want %d", verdict, got, want)
		}
	}
}

func TestEffectiveVerdictGoesStale(t *testing.T) {
	now := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	e := &model.LedgerEntry{
		Verdict: model.Verdict{Value: model.VerdictProven, ExpiresAt: at(now, -time.Hour)},
	}
	if got := e.EffectiveVerdict(now).Value; got != model.VerdictStale {
		t.Fatalf("stored PROVEN past its expiry read back as %s, want STALE", got)
	}
	e.Verdict.ExpiresAt = at(now, time.Hour)
	if got := e.EffectiveVerdict(now).Value; got != model.VerdictProven {
		t.Fatalf("live PROVEN read back as %s", got)
	}
}
