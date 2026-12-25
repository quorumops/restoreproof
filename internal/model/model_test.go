package model

import (
	"encoding/json"
	"testing"
	"time"
)

func TestCanaryUnmarshalNormalisesValues(t *testing.T) {
	body := `{"relation":"public.t","relpath":"base/5/16384",
	"columns":[{"name":"id","type":"int4"},{"name":"flag","type":"bool"},{"name":"note","type":"text"}],
	"rows":[[1,true,"a"],[2,false,null]]}`
	var c Canary
	if err := json.Unmarshal([]byte(body), &c); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	want := [][]string{{"1", "t", "a"}, {"2", "f", NullSentinel}}
	if len(c.Rows) != len(want) {
		t.Fatalf("got %d rows, want %d", len(c.Rows), len(want))
	}
	for i := range want {
		for j := range want[i] {
			if c.Rows[i][j] != want[i][j] {
				t.Fatalf("row %d col %d = %q, want %q", i, j, c.Rows[i][j], want[i][j])
			}
		}
	}
}

func TestHashRowsIsStable(t *testing.T) {
	a := [][]string{{"1", "x"}, {"2", "y"}}
	b := [][]string{{"1", "x"}, {"2", "y"}}
	c := [][]string{{"2", "y"}, {"1", "x"}}
	if HashRows(a) != HashRows(b) {
		t.Fatal("identical rows must hash identically")
	}
	if HashRows(a) == HashRows(c) {
		t.Fatal("row order is part of the fingerprint")
	}
}

func TestEffectiveVerdictOnlyDowngradesLiveVerdicts(t *testing.T) {
	now := nowForTest()
	e := &LedgerEntry{Verdict: Verdict{Value: VerdictUnproven, ExpiresAt: now.Add(-1)}}
	if got := e.EffectiveVerdict(now).Value; got != VerdictUnproven {
		t.Fatalf("an UNPROVEN entry past expiry read back as %s", got)
	}
	e.Verdict = Verdict{Value: VerdictStale, ExpiresAt: now.Add(-1)}
	if got := e.EffectiveVerdict(now).Value; got != VerdictStale {
		t.Fatalf("a STALE entry read back as %s", got)
	}
}

func nowForTest() time.Time { return time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC) }
