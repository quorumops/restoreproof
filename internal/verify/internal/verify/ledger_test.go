package verify

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/quorumops/restoreproof/internal/model"
)

func ledgerEntry(reason string, at time.Time) *model.LedgerEntry {
	return &model.LedgerEntry{
		Schema:         model.SchemaLedger,
		RestorePointID: "rp-collision",
		Verdict:        model.Verdict{Value: model.VerdictProven, Reason: reason},
		CheckedAt:      at,
	}
}

// Two verifications of the same restore point, in the same second, with the same
// verdict, must leave two entries. The second must not replace the first.
func TestLedgerEntriesDoNotCollide(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)

	first, err := WriteLedgerEntry(dir, ledgerEntry("first run", at))
	if err != nil {
		t.Fatalf("first write: %v", err)
	}
	firstBody, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	second, err := WriteLedgerEntry(dir, ledgerEntry("second run", at))
	if err != nil {
		t.Fatalf("second write: %v", err)
	}
	if first == second {
		t.Fatalf("two runs in the same second wrote the same file: %s", first)
	}

	entries, err := LoadLedger(dir)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("ledger holds %d entr(ies), want 2", len(entries))
	}
	if entries[0].EntryID == "" || entries[1].EntryID == "" {
		t.Fatal("every entry must carry its identity")
	}
	if entries[0].EntryID == entries[1].EntryID {
		t.Fatalf("both entries carry the same identity: %s", entries[0].EntryID)
	}
	after, err := os.ReadFile(first)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != string(firstBody) {
		t.Fatal("the first entry changed when the second was written")
	}
	if !strings.Contains(string(after), "first run") {
		t.Fatal("the first entry no longer holds its own verdict reason")
	}
}

// Newest first, and same-second entries ordered by sequence number.
func TestLedgerLoadsNewestFirst(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 25, 3, 0, 0, 0, time.UTC)
	for i := 0; i < 3; i++ {
		if _, err := WriteLedgerEntry(dir, ledgerEntry("run", base)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := WriteLedgerEntry(dir, ledgerEntry("later", base.Add(time.Minute))); err != nil {
		t.Fatal(err)
	}
	entries, err := LoadLedger(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("ledger holds %d entr(ies), want 4", len(entries))
	}
	if !entries[0].CheckedAt.Equal(base.Add(time.Minute)) {
		t.Fatalf("newest entry is not first: %s", entries[0].CheckedAt)
	}
	for i := 1; i < len(entries); i++ {
		if entries[i].CheckedAt.After(entries[i-1].CheckedAt) {
			t.Fatal("entries are not ordered newest first")
		}
	}
}
