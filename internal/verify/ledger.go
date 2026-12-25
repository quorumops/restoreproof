package verify

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/model"
)

// maxLedgerSeq bounds the search for a free entry name. Reaching it means
// something is wrong with the ledger directory, not that we should overwrite.
const maxLedgerSeq = 1000

// WriteLedgerEntry appends one entry to the ledger. Entries are never
// overwritten: the file is created exclusively, and if that name is already
// taken the next free sequence number is used. Two runs of the same restore
// point, in the same second, with the same verdict, produce two entries.
func WriteLedgerEntry(dir string, e *model.LedgerEntry) (string, error) {
	id := sanitize(e.RestorePointID)
	entryDir := filepath.Join(dir, id)
	if err := os.MkdirAll(entryDir, 0o755); err != nil {
		return "", err
	}
	stamp := e.CheckedAt.UTC().Format("20060102T150405Z")
	base := stamp + "-" + strings.ToLower(e.Verdict.Value)
	for n := 0; n < maxLedgerSeq; n++ {
		path := filepath.Join(entryDir, fmt.Sprintf("%s-%03d.json", base, n))
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		e.EntryID = id + "/" + filepath.Base(path)
		b, merr := json.MarshalIndent(e, "", "  ")
		if merr != nil {
			f.Close()
			os.Remove(path)
			return "", merr
		}
		if _, werr := f.Write(append(b, '\n')); werr != nil {
			f.Close()
			os.Remove(path)
			return "", werr
		}
		if cerr := f.Close(); cerr != nil {
			return "", cerr
		}
		return path, nil
	}
	return "", fmt.Errorf("ledger %s: %d entries already exist for %s at %s; refusing to replace any of them", entryDir, maxLedgerSeq, e.RestorePointID, stamp)
}

// LoadLedger reads every entry under a ledger directory, newest first. Entries
// recorded in the same second are ordered by their file name, which carries the
// sequence number, so the newest write is the newest entry.
func LoadLedger(dir string) ([]*model.LedgerEntry, error) {
	type ref struct {
		path  string
		entry *model.LedgerEntry
	}
	var refs []ref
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
		refs = append(refs, ref{path: path, entry: &e})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(refs, func(i, j int) bool {
		if !refs[i].entry.CheckedAt.Equal(refs[j].entry.CheckedAt) {
			return refs[i].entry.CheckedAt.After(refs[j].entry.CheckedAt)
		}
		return refs[i].path > refs[j].path
	})
	entries := make([]*model.LedgerEntry, len(refs))
	for i, r := range refs {
		entries[i] = r.entry
	}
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
