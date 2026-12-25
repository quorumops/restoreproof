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

	// vols holds one entry per volume the capture record declares. A restore
	// point that declares two volumes is graded on two.
	vols []*volState
	// materialized is the rebuilt tree the database checks run against: the
	// first declared volume whose tree carries a pg_control file.
	materialized string
	dbVolume     string
	dbVol        *volState

	cd         *pgmeta.ControlData
	cdErr      error
	manifest   *pgmeta.Manifest
	manifestOK bool
	label      model.BackupLabel
	labelOK    bool
	coverage   []model.CoverageItem
}

// volState is one declared volume and everything RestoreProof has established
// about it. A volume whose manifest cannot be read, whose chunks are missing or
// whose tree does not rebuild is not graded, and an ungraded volume is UNPROVEN:
// it is never reported as covered on the strength of another volume's store.
type volState struct {
	ref          model.VolumeRef
	storeDir     string
	manifest     *model.ChunkManifest
	manifestErr  error
	loaded       bool
	chunks       artifact.ChunkReport
	chunksErr    error
	chunked      bool
	assemble     artifact.AssembleReport
	assembleErr  error
	assembled    bool
	materialized string
}

func (v *volState) graded() bool {
	return v.chunked && v.assembled && v.chunksErr == nil && v.assembleErr == nil &&
		v.chunks.OK_() && v.assemble.OK()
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
	for _, v := range rp.Captured.Volumes {
		st.vols = append(st.vols, &volState{
			ref:      v,
			storeDir: filepath.Join(opts.RestorePointDir, v.Artifact),
		})
	}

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

// ensureManifest loads one volume's chunk manifest once.
func (st *state) ensureManifest(i int) (*model.ChunkManifest, error) {
	v := st.vols[i]
	if !v.loaded {
		v.loaded = true
		v.manifest, v.manifestErr = artifact.LoadManifest(v.storeDir)
	}
	return v.manifest, v.manifestErr
}

// materializedDir is where one volume's tree is rebuilt: its own directory, so
// two volumes with the same file names cannot overwrite each other.
func (st *state) materializedDir(i int) string {
	name := st.vols[i].ref.Name
	if name == "" {
		name = fmt.Sprintf("volume-%d", i)
	}
	safe := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			return r
		}
		return '-'
	}, name)
	return filepath.Join(st.workRoot, "materialized", fmt.Sprintf("%02d-%s", i, safe))
}

// pickMaterialized chooses the volume the database checks read: the first one
// whose rebuilt tree carries a pg_control file. With one volume that is that
// volume; with several it is the one holding the data directory, not whichever
// happened to be declared first.
func (st *state) pickMaterialized() {
	for _, v := range st.vols {
		if v.materialized == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(v.materialized, "pg_control")); err == nil {
			st.materialized = v.materialized
			st.dbVolume = v.ref.Name
			st.dbVol = v
			return
		}
	}
	for _, v := range st.vols {
		if v.materialized != "" {
			st.materialized = v.materialized
			st.dbVolume = v.ref.Name
			st.dbVol = v
			return
		}
	}
	st.materialized = filepath.Join(st.workRoot, "materialized")
}

func (st *state) addCoverage(asset, kind, status, evidence string) {
	st.coverage = append(st.coverage, model.CoverageItem{Asset: asset, Kind: kind, Status: status, Evidence: evidence})
	sort.SliceStable(st.coverage, func(i, j int) bool { return st.coverage[i].Asset < st.coverage[j].Asset })
}

// dbAssembled reports whether the database volume's tree was rebuilt, which is
// what the checks that read the data directory depend on.
func (st *state) dbAssembled() bool {
	return st.dbVol != nil && st.dbVol.assembled && st.dbVol.assembleErr == nil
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
