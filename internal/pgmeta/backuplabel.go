// Package pgmeta reads PostgreSQL backup metadata: backup_label, the base
// backup manifest, pg_controldata output, WAL segment names and heap pages.
// Everything here reads files. Nothing starts a server.
package pgmeta

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/quorumops/restoreproof/internal/model"
)

// ParseBackupLabel reads a base backup's backup_label.
func ParseBackupLabel(path string) (model.BackupLabel, error) {
	var bl model.BackupLabel
	b, err := os.ReadFile(path)
	if err != nil {
		return bl, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		value = strings.TrimSpace(value)
		switch strings.TrimSpace(key) {
		case "START WAL LOCATION":
			bl.StartWALLocation, bl.StartWALFile = splitWALLocation(value)
		case "CHECKPOINT LOCATION":
			bl.CheckpointLocation = firstField(value)
		case "BACKUP METHOD":
			bl.BackupMethod = value
		case "BACKUP FROM":
			bl.BackupFrom = value
		case "START TIME":
			bl.StartTime = value
		case "LABEL":
			bl.Label = value
		case "START TIMELINE":
			bl.StartTimeline, _ = strconv.Atoi(value)
		}
	}
	if bl.StartWALLocation == "" {
		return bl, fmt.Errorf("%s: no START WAL LOCATION line", filepath.Base(path))
	}
	return bl, nil
}

// splitWALLocation turns "0/2000028 (file 000000010000000000000002)" into the
// LSN and the file name.
func splitWALLocation(v string) (string, string) {
	lsn := firstField(v)
	file := ""
	if i := strings.Index(v, "file "); i >= 0 {
		file = strings.TrimSpace(strings.TrimSuffix(v[i+len("file "):], ")"))
	}
	return lsn, file
}

func firstField(v string) string {
	fields := strings.Fields(v)
	if len(fields) == 0 {
		return ""
	}
	return fields[0]
}

// Manifest is the subset of a base backup's backup_manifest that RestoreProof
// uses: the file list and the WAL ranges needed to reach consistency.
type Manifest struct {
	Version   int
	Files     []ManifestFile
	WALRanges []model.WALRange
}

// ManifestFile is one entry of backup_manifest's file list.
type ManifestFile struct {
	Path   string
	Size   int64
	SHA    string
	CRC32C string
}

// ParseManifest reads backup_manifest. It is deliberately tolerant of fields it
// does not use: the manifest format gains fields between major versions.
func ParseManifest(path string) (*Manifest, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	doc, err := parseJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", filepath.Base(path), err)
	}
	m := &Manifest{}
	if v, ok := doc["PostgreSQL-Backup-Manifest-Version"]; ok {
		m.Version = toInt(v)
	}
	for _, f := range toSlice(doc["Files"]) {
		entry, ok := f.(map[string]any)
		if !ok {
			continue
		}
		m.Files = append(m.Files, ManifestFile{
			Path:   toStr(entry["Path"]),
			Size:   int64(toInt(entry["Size"])),
			SHA:    toStr(entry["Checksum"]),
			CRC32C: toStr(entry["Checksum-Algorithm"]),
		})
	}
	for _, r := range toSlice(doc["WAL-Ranges"]) {
		entry, ok := r.(map[string]any)
		if !ok {
			continue
		}
		m.WALRanges = append(m.WALRanges, model.WALRange{
			Timeline: toInt(entry["Timeline"]),
			StartLSN: toStr(entry["Start-LSN"]),
			EndLSN:   toStr(entry["End-LSN"]),
		})
	}
	if len(m.WALRanges) == 0 {
		return m, fmt.Errorf("%s: no WAL-Ranges", filepath.Base(path))
	}
	return m, nil
}
