// Package capture records a restore point: it turns a finished base backup
// into a chunk store plus a capture record, and it records the markers that a
// later verification compares against.
//
// Capture reads. It never writes to a source cluster, and it never starts a
// server.
package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/artifact"
	"github.com/quorumops/restoreproof/internal/model"
	"github.com/quorumops/restoreproof/internal/pgmeta"
)

// Options controls one capture.
type Options struct {
	Src          string
	Out          string
	ID           string
	MarkersPath  string
	ClusterState string
	VolumeName   string
	PVCUID       string
	Workload     string
	Namespace    string
	Cluster      string
	Engine       string
	TTL          time.Duration
	ChunkSize    int64
	Now          time.Time
}

// Run builds a restore point directory from a finished base backup.
func Run(opts Options) (*model.RestorePoint, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.TTL <= 0 {
		opts.TTL = 30 * 24 * time.Hour
	}
	if opts.Engine == "" {
		opts.Engine = "postgresql"
	}
	if opts.VolumeName == "" {
		opts.VolumeName = "pgdata"
	}
	if opts.ID == "" {
		opts.ID = "rp-" + opts.Now.UTC().Format("20060102T150405Z")
	}
	if err := validateSource(opts.Src); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.Out, 0o755); err != nil {
		return nil, err
	}

	label, err := pgmeta.ParseBackupLabel(filepath.Join(opts.Src, "backup_label"))
	if err != nil {
		return nil, fmt.Errorf("this is not a base backup RestoreProof can read: %w", err)
	}
	manifest, err := pgmeta.ParseManifest(filepath.Join(opts.Src, "backup_manifest"))
	if err != nil {
		return nil, fmt.Errorf("this is not a base backup RestoreProof can read: %w", err)
	}

	vol := model.VolumeRef{
		Name:      opts.VolumeName,
		PVCUID:    opts.PVCUID,
		Workload:  opts.Workload,
		Namespace: opts.Namespace,
		Artifact:  filepath.ToSlash(filepath.Join("volumes", opts.VolumeName)),
	}
	storeDir := filepath.Join(opts.Out, vol.Artifact)
	m, err := artifact.Write(opts.Src, storeDir, vol, opts.ChunkSize)
	if err != nil {
		return nil, err
	}
	vol.Files = m.Totals.Files
	vol.Bytes = m.Totals.Bytes
	vol.Chunks = m.Totals.Chunks

	version, _ := os.ReadFile(filepath.Join(opts.Src, "PG_VERSION"))

	rp := &model.RestorePoint{
		Schema:    model.SchemaRestorePoint,
		ID:        opts.ID,
		CreatedAt: opts.Now,
		TTL:       opts.TTL.String(),
		ExpiresAt: opts.Now.Add(opts.TTL),
		Source: model.Source{
			Cluster:   opts.Cluster,
			Namespace: opts.Namespace,
			Workload:  opts.Workload,
			PVCUID:    opts.PVCUID,
			Engine:    opts.Engine,
			Version:   strings.TrimSpace(string(version)),
		},
		Captured: model.Captured{
			Volumes: []model.VolumeRef{vol},
			Database: model.Database{
				Engine:      opts.Engine,
				Method:      "pg_basebackup",
				Format:      "plain",
				Version:     strings.TrimSpace(string(version)),
				BackupLabel: label,
				WALRanges:   manifest.WALRanges,
			},
			WAL: model.WAL{
				Segments:    listWALSegments(filepath.Join(opts.Src, "pg_wal")),
				Timeline:    firstTimeline(label, manifest),
				StartLSN:    manifest.WALRanges[0].StartLSN,
				EndLSN:      manifest.WALRanges[0].EndLSN,
				SegmentSize: 16 << 20,
			},
		},
	}

	if opts.MarkersPath != "" {
		if err := copyInto(opts.MarkersPath, filepath.Join(opts.Out, "markers.json")); err != nil {
			return nil, fmt.Errorf("copy markers: %w", err)
		}
		rp.MarkersFile = "markers.json"
	}
	if opts.ClusterState != "" {
		if err := copyInto(opts.ClusterState, filepath.Join(opts.Out, "cluster-state.json")); err != nil {
			return nil, fmt.Errorf("copy cluster state: %w", err)
		}
		rp.ClusterState = "cluster-state.json"
	}

	b, err := json.MarshalIndent(rp, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(opts.Out, "restorepoint.json"), append(b, '\n'), 0o644); err != nil {
		return nil, err
	}
	return rp, nil
}

func validateSource(src string) error {
	if src == "" {
		return fmt.Errorf("--src is required: point it at a finished pg_basebackup output directory")
	}
	for _, name := range []string{"PG_VERSION", "backup_manifest", "backup_label", "global/pg_control"} {
		path := filepath.Join(src, filepath.FromSlash(name))
		if _, err := os.Stat(path); err != nil {
			return fmt.Errorf("%s is not a plain-format base backup: %s is missing (%v)", src, name, err)
		}
	}
	return nil
}

func listWALSegments(dir string) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		if _, ok := pgmeta.ParseWALSegmentName(e.Name()); ok {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out
}

func firstTimeline(label model.BackupLabel, m *pgmeta.Manifest) int {
	if label.StartTimeline != 0 {
		return label.StartTimeline
	}
	if len(m.WALRanges) > 0 {
		return m.WALRanges[0].Timeline
	}
	return 1
}

func copyInto(src, dst string) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o644)
}
