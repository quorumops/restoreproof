package verify

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/model"
)

// WriteLedgerEntry appends one entry to the ledger. Entries are never
// overwritten: the file name carries the check time, so the history of what was
// believed about a restore point, and when, survives.
func WriteLedgerEntry(dir string, e *model.LedgerEntry) (string, error) {
	id := sanitize(e.RestorePointID)
	entryDir := filepath.Join(dir, id)
	if err := os.MkdirAll(entryDir, 0o755); err != nil {
		return "", err
	}
	stamp := e.CheckedAt.UTC().Format("20060102T150405Z")
	path := filepath.Join(entryDir, stamp+"-"+strings.ToLower(e.Verdict.Value)+".json")
	b, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// LoadLedger reads every entry under a ledger directory, newest first.
func LoadLedger(dir string) ([]*model.LedgerEntry, error) {
	var entries []*model.LedgerEntry
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var e model.LedgerEntry
		if err := json.Unmarshal(b, &e); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if e.Schema != model.SchemaLedger {
			return nil
		}
		entries = append(entries, &e)
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].CheckedAt.After(entries[j].CheckedAt) })
	return entries, nil
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteRune('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "restore-point"
	}
	return out
}

// Stamp is the human-facing time format used in reports.
func Stamp(t time.Time) string {
	return t.UTC().Format(time.RFC3339)
}
