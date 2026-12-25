// Package verify runs the checks and grades a restore point.
package verify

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

// Version is the tool version stamped into every ledger entry.
const Version = "0.1.0"

// Options controls one verification run.
type Options struct {
	RestorePointDir    string
	WorkDir            string
	KeepWork           bool
	Now                time.Time
	PGBindir           string
	LedgerDir          string
	MaxEvidence        int
	ClusterStateMaxAge time.Duration
}

type state struct {
	opts         Options
	rp           *model.RestorePoint
	rpDir        string
	markers      model.Markers
	markersOK    bool
	clusterState *model.ClusterState
	clusterErr   error
	tools        *pgmeta.Tools
	workRoot     string
	materialized string

	chunks     artifact.ChunkReport
	chunksOK   bool
	assemble   artifact.AssembleReport
	assembleOK bool
	cd         *pgmeta.ControlData
	cdErr      error
	manifest   *pgmeta.Manifest
	manifestOK bool
	label      model.BackupLabel
	labelOK    bool
	coverage   []model.CoverageItem
}

type checkFunc func(*state) (status, reason string, evidence []string)

// Run verifies a restore point and returns its ledger entry.
func Run(opts Options) (*model.LedgerEntry, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	if opts.MaxEvidence <= 0 {
		opts.MaxEvidence = 20
	}
	if opts.ClusterStateMaxAge <= 0 {
		opts.ClusterStateMaxAge = 24 * time.Hour
	}

	st := &state{opts: opts, rpDir: opts.RestorePointDir}

	rp, err := LoadRestorePoint(opts.RestorePointDir)
	if err != nil {
		return nil, err
	}
	st.rp = rp
	if err := st.loadMarkers(); err != nil {
		// A missing or unreadable marker file is not a crash: it is a gap the
		// checks below will report as UNPROVEN.
		st.markersOK = false
	} else {
		st.markersOK = true
	}
	st.clusterState, st.clusterErr = st.loadClusterState()
	st.tools = pgmeta.FindTools(opts.PGBindir)

	workRoot := opts.WorkDir
	cleanup := func() {}
	if workRoot == "" {
		dir, err := os.MkdirTemp("", "restoreproof-")
		if err != nil {
			return nil, err
		}
		workRoot = dir
		if !opts.KeepWork {
			cleanup = func() { os.RemoveAll(dir) }
		}
	}
	defer cleanup()
	st.workRoot = workRoot
	st.materialized = filepath.Join(workRoot, "materialized")

	checks := []model.CheckResult{
		st.run("chunk-integrity", true, (*state).checkChunkIntegrity),
		st.run("artifact-assembly", true, (*state).checkAssembly),
		st.run("pg-verifybackup", true, (*state).checkPGVerifyBackup),
		st.run("consistency-markers", true, (*state).checkConsistency),
		st.run("snapshot-read", true, (*state).checkSnapshotRead),
		st.run("wal-coverage", true, (*state).checkWALCoverage),
		st.run("identity", true, (*state).checkIdentity),
		st.run("target-exists", true, (*state).checkTargetExists),
		st.run("coverage", true, (*state).checkCoverage),
	}

	verdict := Compute(checks, rp.ExpiresAt, opts.Now)

	entry := &model.LedgerEntry{
		Schema:         model.SchemaLedger,
		RestorePointID: rp.ID,
		Source:         rp.Source,
		Captured:       rp.Captured,
		Markers:        st.markers,
		Coverage:       st.coverage,
		Checks:         checks,
		Verdict:        verdict,
		CheckedAt:      opts.Now,
		Limits:         Limits(),
		Tool: model.ToolInfo{
			Name:    "restoreproof",
			Version: Version,
			PGTools: st.tools.Version,
			Host:    hostname(),
		},
	}
	if opts.LedgerDir != "" {
		if _, err := WriteLedgerEntry(opts.LedgerDir, entry); err != nil {
			return entry, err
		}
	}
	return entry, nil
}

func (st *state) run(name string, required bool, fn checkFunc) model.CheckResult {
	start := time.Now()
	status, reason, evidence := fn(st)
	res := model.CheckResult{
		Name:       name,
		Required:   required,
		Status:     status,
		Reason:     reason,
		Evidence:   capEvidence(evidence, st.opts.MaxEvidence),
		DurationMS: time.Since(start).Milliseconds(),
	}
	return res
}

func capEvidence(lines []string, max int) []string {
	if len(lines) == 0 {
		return []string{}
	}
	if len(lines) <= max {
		return lines
	}
	out := append([]string{}, lines[:max]...)
	out = append(out, fmt.Sprintf("... and %d more", len(lines)-max))
	return out
}

// LoadRestorePoint reads restorepoint.json.
func LoadRestorePoint(dir string) (*model.RestorePoint, error) {
	path := filepath.Join(dir, "restorepoint.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var rp model.RestorePoint
	if err := json.Unmarshal(b, &rp); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if rp.Schema != model.SchemaRestorePoint {
		return nil, fmt.Errorf("%s: unexpected schema %q (want %q)", path, rp.Schema, model.SchemaRestorePoint)
	}
	if rp.ID == "" {
		return nil, fmt.Errorf("%s: restore point has no id", path)
	}
	return &rp, nil
}

func (st *state) loadMarkers() error {
	if st.rp.MarkersFile == "" {
		return fmt.Errorf("the capture record names no marker file")
	}
	path := filepath.Join(st.rpDir, st.rp.MarkersFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var m model.Markers
	if err := json.Unmarshal(b, &m); err != nil {
		return err
	}
	if m.Schema != model.SchemaMarkers {
		return fmt.Errorf("%s: unexpected schema %q", path, m.Schema)
	}
	st.markers = m
	return nil
}

func (st *state) loadClusterState() (*model.ClusterState, error) {
	if st.rp.ClusterState == "" {
		return nil, fmt.Errorf("the capture record names no cluster state snapshot")
	}
	path := filepath.Join(st.rpDir, st.rp.ClusterState)
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cs model.ClusterState
	if err := json.Unmarshal(b, &cs); err != nil {
		return nil, err
	}
	return &cs, nil
}

// storeDir returns the chunk store directory of the first volume.
func (st *state) storeDir() (string, model.VolumeRef, bool) {
	if len(st.rp.Captured.Volumes) == 0 {
		return "", model.VolumeRef{}, false
	}
	v := st.rp.Captured.Volumes[0]
	return filepath.Join(st.rpDir, v.Artifact), v, true
}

func (st *state) addCoverage(asset, kind, status, evidence string) {
	st.coverage = append(st.coverage, model.CoverageItem{Asset: asset, Kind: kind, Status: status, Evidence: evidence})
	sort.SliceStable(st.coverage, func(i, j int) bool { return st.coverage[i].Asset < st.coverage[j].Asset })
}

// Limits is the honest list of what a verdict does not cover. It travels in
// every ledger entry so nobody has to remember it.
func Limits() []string {
	return []string{
		"No restore was performed: no postmaster was started, no data directory was opened for recovery, and no WAL was replayed. A PROVEN verdict means the artifact is intact and readable, not that the cluster comes up.",
		"pg_verifybackup checks files against the backup's own manifest. It cannot prove the cluster starts, that WAL is sufficient to reach consistency, or that application queries return the right rows.",
		"The snapshot read decodes heap pages directly for the canary relation only. It does not check every relation, TOASTed values, indexes, or transaction visibility rules beyond xmax.",
		"Target existence is graded against a point-in-time cluster state snapshot, not a live API call.",
		"Evidence expires. Past expires_at the verdict becomes STALE until the checks are re-run.",
	}
}

func hostname() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	return h
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
