// Package harness is the adversarial half of RestoreProof: it plants real
// faults into real backups and requires the checker to catch every one.
//
// A checker that never fails is decoration. So is a catch rate published
// without a control: if the checker rejected everything it would "catch" every
// fault, so the harness runs a clean restore point first and requires PROVEN.
package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/artifact"
	"github.com/quorumops/restoreproof/internal/model"
	"github.com/quorumops/restoreproof/internal/verify"
)

// Fault is one planted failure.
type Fault struct {
	ID            string
	Title         string
	What          string
	ExpectCheck   string // the check that must not come back PASS
	ExpectVerdict string
	Plant         func(rpDir string, now time.Time) (string, error)
}

// Result is what one fault produced.
type Result struct {
	ID             string   `json:"id"`
	Title          string   `json:"title"`
	What           string   `json:"what"`
	ExpectCheck    string   `json:"expect_check"`
	ExpectVerdict  string   `json:"expect_verdict,omitempty"`
	Verdict        string   `json:"verdict"`
	Caught         bool     `json:"caught"`
	FailedChecks   []string `json:"failed_checks"`
	UnprovenChecks []string `json:"unproven_checks"`
	Missed         string   `json:"missed,omitempty"`
	Evidence       []string `json:"evidence,omitempty"`
}

// Report is the harness output, and the source of the README's catch table.
type Report struct {
	Schema       string      `json:"schema"`
	RestorePoint string      `json:"restore_point"`
	GeneratedAt  time.Time   `json:"generated_at"`
	CleanVerdict string      `json:"clean_verdict"`
	CleanOK      bool        `json:"clean_ok"`
	Faults       []Result    `json:"faults"`
	SelfChecks   []SelfCheck `json:"self_checks"`
	Caught       int         `json:"caught"`
	Total        int         `json:"total"`
	CatchRate    string      `json:"catch_rate"`
	AllCaught    bool        `json:"all_caught"`
	Notes        []string    `json:"notes"`
}

// Options controls a harness run.
type Options struct {
	RestorePointDir string
	WorkDir         string
	Out             string
	Now             time.Time
	PGBindir        string
	LedgerDir       string
}

// Faults is the v0.1 fault list. Each one is a failure that really happens:
// bit rot, a capture that stopped early, a backup of the wrong volume, a target
// that was deleted, and evidence that aged out.
func Faults() []Fault {
	return []Fault{
		{
			ID:            "missing-chunk",
			Title:         "Missing chunk",
			What:          "One chunk of the artifact is deleted from the store, as a lost object or a partial upload would leave it.",
			ExpectCheck:   "chunk-integrity",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantMissingChunk,
		},
		{
			ID:            "truncated-wal",
			Title:         "Truncated WAL",
			What:          "The WAL segment the backup needs is stored short, as a capture that stopped mid-segment would leave it. The chunk store is rewritten to be internally consistent, so only a WAL-aware check can catch it.",
			ExpectCheck:   "wal-coverage",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantTruncatedWAL,
		},
		{
			ID:            "corrupted-page",
			Title:         "Corrupted page",
			What:          "One byte inside a stored chunk is flipped, the way bit rot or a bad disk leaves it. The manifest still lists the original digest.",
			ExpectCheck:   "chunk-integrity",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantCorruptedPage,
		},
		{
			ID:            "stale-evidence",
			Title:         "Stale evidence",
			What:          "The restore point's expiry is moved into the past: every check would still pass, but the evidence is older than the policy allows.",
			ExpectCheck:   "",
			ExpectVerdict: model.VerdictStale,
			Plant:         plantStaleEvidence,
		},
		{
			ID:            "wrong-volume",
			Title:         "Backup of the wrong volume",
			What:          "The artifact is replaced by a self-consistent backup of a different PVC and workload. Every checksum in it is valid; it is simply not this workload's data.",
			ExpectCheck:   "identity",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantWrongVolume,
		},
		{
			ID:            "missing-namespace",
			Title:         "Namespace no longer exists",
			What:          "The target namespace is gone from the cluster state, as it would be if someone deleted it after the backup was taken.",
			ExpectCheck:   "target-exists",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantMissingNamespace,
		},
		{
			ID:            "path-traversal",
			Title:         "Manifest path escapes the scratch directory",
			What:          "The chunk manifest lists a file whose path walks up out of the scratch directory. Every chunk it references is valid, so the store is self-consistent; the defect is where the file would be written.",
			ExpectCheck:   "artifact-assembly",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantPathTraversal,
		},
		{
			ID:            "symlink-escape",
			Title:         "Symlink points outside, and a file follows it",
			What:          "The manifest asks for a symlink whose target is an absolute path outside the scratch directory. Recreating it hands anything that later walks the rebuilt tree a path out of the sandbox.",
			ExpectCheck:   "artifact-assembly",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantSymlinkEscape,
		},
		{
			ID:            "second-volume-damaged",
			Title:         "Second volume has a missing chunk",
			What:          "The restore point declares two volumes and the second one is missing a chunk. The first volume is perfect, so a checker that grades only the first reports this restore point green.",
			ExpectCheck:   "chunk-integrity",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantSecondVolumeDamaged,
		},
		{
			ID:            "second-volume-ungraded",
			Title:         "Second volume has no chunk store at all",
			What:          "The restore point declares two volumes and the second has no artifact in the restore point. Nothing about that volume was graded, so nothing about it may be reported as covered.",
			ExpectCheck:   "coverage",
			ExpectVerdict: model.VerdictUnproven,
			Plant:         plantSecondVolumeUngraded,
		},
	}
}

// Run plants every fault and grades the checker.
func Run(opts Options) (*Report, error) {
	if opts.Now.IsZero() {
		opts.Now = time.Now()
	}
	workDir := opts.WorkDir
	cleanup := func() {}
	if workDir == "" {
		dir, err := os.MkdirTemp("", "restoreproof-harness-")
		if err != nil {
			return nil, err
		}
		workDir = dir
		cleanup = func() { os.RemoveAll(dir) }
	}
	defer cleanup()
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		return nil, err
	}

	rp, err := verify.LoadRestorePoint(opts.RestorePointDir)
	if err != nil {
		return nil, err
	}

	rep := &Report{
		Schema:       model.SchemaHarness,
		RestorePoint: rp.ID,
		GeneratedAt:  opts.Now,
	}

	// Control first: a clean restore point must come back PROVEN. Without this
	// the catch rate below means nothing, because a checker that fails
	// everything would score 100%.
	cleanDir := filepath.Join(workDir, "clean")
	if err := copyTree(opts.RestorePointDir, cleanDir); err != nil {
		return nil, err
	}
	cleanEntry, err := verify.Run(verify.Options{
		RestorePointDir: cleanDir,
		WorkDir:         filepath.Join(workDir, "work-clean"),
		Now:             opts.Now,
		PGBindir:        opts.PGBindir,
	})
	if err != nil {
		return nil, fmt.Errorf("clean control failed to run: %w", err)
	}
	rep.CleanVerdict = cleanEntry.Verdict.Value
	rep.CleanOK = cleanEntry.Verdict.Value == model.VerdictProven
	if !rep.CleanOK {
		rep.Notes = append(rep.Notes, fmt.Sprintf("control failed: the untouched restore point graded %s (%s). A catch rate from a checker that rejects clean backups proves nothing, so this run is not evidence.", cleanEntry.Verdict.Value, cleanEntry.Verdict.Reason))
	}

	for _, f := range Faults() {
		res := Result{
			ID:            f.ID,
			Title:         f.Title,
			What:          f.What,
			ExpectCheck:   f.ExpectCheck,
			ExpectVerdict: f.ExpectVerdict,
		}
		faultDir := filepath.Join(workDir, f.ID)
		if err := copyTree(opts.RestorePointDir, faultDir); err != nil {
			return nil, err
		}
		planted, err := f.Plant(faultDir, opts.Now)
		if err != nil {
			res.Missed = "the harness could not plant this fault: " + err.Error()
			res.Caught = false
			rep.Faults = append(rep.Faults, res)
			continue
		}
		if planted != "" {
			res.Evidence = append(res.Evidence, planted)
		}
		entry, err := verify.Run(verify.Options{
			RestorePointDir: faultDir,
			WorkDir:         filepath.Join(workDir, "work-"+f.ID),
			Now:             opts.Now,
			PGBindir:        opts.PGBindir,
		})
		if err != nil {
			res.Missed = "verification could not run on the planted fault: " + err.Error()
			rep.Faults = append(rep.Faults, res)
			continue
		}
		res.Verdict = entry.Verdict.Value
		for _, c := range entry.Checks {
			switch c.Status {
			case model.StatusFail:
				res.FailedChecks = append(res.FailedChecks, c.Name)
			case model.StatusUnproven:
				res.UnprovenChecks = append(res.UnprovenChecks, c.Name)
			}
		}
		res.Caught = caught(f, res, entry)
		if !res.Caught {
			res.Missed = missedReason(f, res, entry)
		}
		rep.Faults = append(rep.Faults, res)
	}

	rep.Total = len(rep.Faults)
	for _, r := range rep.Faults {
		if r.Caught {
			rep.Caught++
		}
	}
	rep.CatchRate = fmt.Sprintf("%d/%d", rep.Caught, rep.Total)

	// Self-checks: properties of the tool that need no backup. They are part of
	// the same claim, so a failure here is a failure of the harness run.
	rep.SelfChecks = runSelfChecks(opts.Now)
	selfOK := true
	for _, sc := range rep.SelfChecks {
		if !sc.Passed {
			selfOK = false
			rep.Notes = append(rep.Notes, fmt.Sprintf("self-check %s failed: %s", sc.ID, sc.Detail))
		}
	}
	rep.AllCaught = rep.Caught == rep.Total && rep.CleanOK && selfOK

	if opts.Out != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return rep, err
		}
		if err := os.WriteFile(opts.Out, append(b, '\n'), 0o644); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

func caught(f Fault, res Result, entry *model.LedgerEntry) bool {
	if res.Verdict == model.VerdictProven {
		return false
	}
	if f.ExpectVerdict != "" && res.Verdict != f.ExpectVerdict {
		return false
	}
	if f.ExpectCheck == "" {
		return true
	}
	for _, c := range entry.Checks {
		if c.Name != f.ExpectCheck {
			continue
		}
		return c.Status == model.StatusFail || c.Status == model.StatusUnproven
	}
	return false
}

func missedReason(f Fault, res Result, entry *model.LedgerEntry) string {
	if res.Verdict == model.VerdictProven {
		return "the checker returned PROVEN on a backup with this fault planted"
	}
	if f.ExpectVerdict != "" && res.Verdict != f.ExpectVerdict {
		return fmt.Sprintf("verdict was %s, expected %s", res.Verdict, f.ExpectVerdict)
	}
	for _, c := range entry.Checks {
		if c.Name == f.ExpectCheck {
			return fmt.Sprintf("check %s returned %s, expected FAIL or UNPROVEN", f.ExpectCheck, c.Status)
		}
	}
	return "check " + f.ExpectCheck + " did not run"
}

// --- fault planting -------------------------------------------------------

func plantMissingChunk(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := loadStore(rpDir)
	if err != nil {
		return "", err
	}
	for _, f := range m.Files {
		if len(f.Chunks) == 0 {
			continue
		}
		chunk := f.Chunks[0]
		blob := filepath.Join(storeDir, artifact.BlobDir, chunk.SHA256+".chunk")
		if err := os.Remove(blob); err != nil {
			return "", err
		}
		return fmt.Sprintf("deleted chunk %s of %s (offset %d, %d bytes)", short(chunk.SHA256), f.Path, chunk.Offset, chunk.Size), nil
	}
	return "", fmt.Errorf("no chunk to delete")
}

func plantTruncatedWAL(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := loadStore(rpDir)
	if err != nil {
		return "", err
	}
	for i, f := range m.Files {
		if !strings.HasPrefix(f.Path, "pg_wal/") || len(f.Chunks) == 0 {
			continue
		}
		full, err := reassemble(storeDir, f)
		if err != nil {
			return "", err
		}
		cut := len(full) / 2
		piece := full[:cut]
		sum := sha256.Sum256(piece)
		hexsum := hex.EncodeToString(sum[:])
		if err := os.WriteFile(filepath.Join(storeDir, artifact.BlobDir, hexsum+".chunk"), piece, 0o644); err != nil {
			return "", err
		}
		m.Files[i].Size = int64(cut)
		m.Files[i].SHA256 = hexsum
		m.Files[i].Chunks = []model.ChunkRef{{Offset: 0, Size: int64(cut), SHA256: hexsum}}
		if err := artifact.RewriteManifest(storeDir, m); err != nil {
			return "", err
		}
		return fmt.Sprintf("truncated %s from %d to %d bytes and rewrote the chunk manifest to match, so the store is self-consistent and only a WAL-aware check can see it", f.Path, len(full), cut), nil
	}
	return "", fmt.Errorf("no WAL segment found in the artifact")
}

func plantCorruptedPage(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := loadStore(rpDir)
	if err != nil {
		return "", err
	}
	for _, f := range m.Files {
		if !strings.HasPrefix(f.Path, "base/") || len(f.Chunks) == 0 {
			continue
		}
		chunk := f.Chunks[0]
		blob := filepath.Join(storeDir, artifact.BlobDir, chunk.SHA256+".chunk")
		data, err := os.ReadFile(blob)
		if err != nil {
			return "", err
		}
		if len(data) == 0 {
			continue
		}
		pos := len(data) / 2
		data[pos] ^= 0xFF
		if err := os.WriteFile(blob, data, 0o644); err != nil {
			return "", err
		}
		return fmt.Sprintf("flipped one byte at offset %d inside chunk %s of %s, leaving the manifest's digest untouched", pos, short(chunk.SHA256), f.Path), nil
	}
	return "", fmt.Errorf("no data file found in the artifact")
}

func plantStaleEvidence(rpDir string, now time.Time) (string, error) {
	path := filepath.Join(rpDir, "restorepoint.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var rp model.RestorePoint
	if err := json.Unmarshal(b, &rp); err != nil {
		return "", err
	}
	rp.CreatedAt = now.Add(-31 * 24 * time.Hour)
	rp.ExpiresAt = now.Add(-24 * time.Hour)
	rp.TTL = "720h0m0s"
	out, err := json.MarshalIndent(rp, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		return "", err
	}
	return "moved the capture date back 31 days and the expiry back 24 hours", nil
}

func plantWrongVolume(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := loadStore(rpDir)
	if err != nil {
		return "", err
	}
	original := m.Volume.PVCUID
	m.Volume.PVCUID = "11111111-2222-3333-4444-555555555555"
	m.Volume.Workload = "another-workload"
	if err := artifact.RewriteManifest(storeDir, m); err != nil {
		return "", err
	}
	return fmt.Sprintf("replaced the artifact's volume identity with PVC UID %s / workload another-workload (was %s); every chunk still hashes correctly", m.Volume.PVCUID, original), nil
}

func plantMissingNamespace(rpDir string, now time.Time) (string, error) {
	path := filepath.Join(rpDir, "cluster-state.json")
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var cs model.ClusterState
	if err := json.Unmarshal(b, &cs); err != nil {
		return "", err
	}
	rp, err := verify.LoadRestorePoint(rpDir)
	if err != nil {
		return "", err
	}
	target := rp.Source.Namespace
	var kept []string
	for _, n := range cs.Namespaces {
		if n != target {
			kept = append(kept, n)
		}
	}
	cs.Namespaces = kept
	var workloads []model.WorkloadRef
	for _, w := range cs.Workloads {
		if w.Namespace != target {
			workloads = append(workloads, w)
		}
	}
	cs.Workloads = workloads
	var pvcs []model.PVRef
	for _, p := range cs.PVCs {
		if p.Namespace != target {
			pvcs = append(pvcs, p)
		}
	}
	cs.PVCs = pvcs
	out, err := json.MarshalIndent(cs, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		return "", err
	}
	return fmt.Sprintf("removed namespace %q, its workloads and its PVCs from the cluster state snapshot", target), nil
}

// --- self-checks ----------------------------------------------------------

// SelfCheck is a harness test that needs no backup: it proves a property of the
// tool itself. The ledger self-check is here because the ledger is the product,
// and a ledger that can be overwritten is not evidence.
type SelfCheck struct {
	ID     string `json:"id"`
	Title  string `json:"title"`
	What   string `json:"what"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

func runSelfChecks(now time.Time) []SelfCheck {
	return []SelfCheck{selfCheckLedgerAppendOnly(now)}
}

// selfCheckLedgerAppendOnly: two verifications of the same restore point, in the
// same second, with the same verdict, must leave two entries.
func selfCheckLedgerAppendOnly(now time.Time) SelfCheck {
	sc := SelfCheck{
		ID:    "ledger-append-only",
		Title: "The ledger appends, never replaces",
		What:  "Two verifications of the same restore point in the same second, with the same verdict, must leave two entries with different identities. The second must not replace the first.",
	}
	dir, err := os.MkdirTemp("", "restoreproof-ledger-")
	if err != nil {
		sc.Detail = err.Error()
		return sc
	}
	defer os.RemoveAll(dir)
	at := now.UTC().Truncate(time.Second)
	entry := func(reason string) *model.LedgerEntry {
		return &model.LedgerEntry{
			Schema:         model.SchemaLedger,
			RestorePointID: "rp-collision",
			Verdict:        model.Verdict{Value: model.VerdictProven, Reason: reason},
			CheckedAt:      at,
		}
	}
	first, err := verify.WriteLedgerEntry(dir, entry("first run"))
	if err != nil {
		sc.Detail = "the first entry could not be written: " + err.Error()
		return sc
	}
	firstBody, err := os.ReadFile(first)
	if err != nil {
		sc.Detail = err.Error()
		return sc
	}
	second, err := verify.WriteLedgerEntry(dir, entry("second run"))
	if err != nil {
		sc.Detail = "the second entry could not be written: " + err.Error()
		return sc
	}
	if first == second {
		sc.Detail = "two runs in the same second wrote the same file, so the second replaced the first: " + first
		return sc
	}
	entries, err := verify.LoadLedger(dir)
	if err != nil {
		sc.Detail = err.Error()
		return sc
	}
	if len(entries) != 2 {
		sc.Detail = fmt.Sprintf("two runs left %d entr(ies) in the ledger, want 2", len(entries))
		return sc
	}
	if entries[0].EntryID == entries[1].EntryID {
		sc.Detail = "both entries carry the same identity: " + entries[0].EntryID
		return sc
	}
	now2, err := os.ReadFile(first)
	if err != nil {
		sc.Detail = err.Error()
		return sc
	}
	if string(now2) != string(firstBody) {
		sc.Detail = "the first entry changed after the second was written"
		return sc
	}
	sc.Passed = true
	sc.Detail = fmt.Sprintf("two entries in the same second: %s and %s; the first is unchanged", filepath.Base(first), filepath.Base(second))
	return sc
}

func plantPathTraversal(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := loadStore(rpDir)
	if err != nil {
		return "", err
	}
	tmpl, ok := stealableFile(m)
	if !ok {
		return "", fmt.Errorf("no single-chunk file to borrow chunks from")
	}
	escaped := "../../escaped-by-manifest.txt"
	m.Files = append(m.Files, model.FileEntry{
		Path:   escaped,
		Size:   tmpl.Size,
		Mode:   "0644",
		SHA256: tmpl.SHA256,
		Chunks: tmpl.Chunks,
	})
	if err := artifact.RewriteManifest(storeDir, m); err != nil {
		return "", err
	}
	return fmt.Sprintf("added %q to the chunk manifest carrying the valid chunks of %s: the store is self-consistent and every digest checks out, so only the path itself is wrong", escaped, tmpl.Path), nil
}

func plantSymlinkEscape(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := loadStore(rpDir)
	if err != nil {
		return "", err
	}
	link := "escape-link"
	target := "/etc"
	sum := sha256.Sum256([]byte("symlink:" + target))
	m.Files = append(m.Files,
		model.FileEntry{Path: link, Size: 0, Mode: "symlink:" + target, SHA256: hex.EncodeToString(sum[:])},
	)
	if err := artifact.RewriteManifest(storeDir, m); err != nil {
		return "", err
	}
	return fmt.Sprintf("added symlink %q -> %q to the chunk manifest: rebuilt as asked, it points straight out of the scratch directory, and every digest in the store still checks out", link, target), nil
}

func plantSecondVolumeDamaged(rpDir string, now time.Time) (string, error) {
	storeDir, m, err := addSecondVolume(rpDir, "pgwal", true)
	if err != nil {
		return "", err
	}
	for _, f := range m.Files {
		if len(f.Chunks) == 0 {
			continue
		}
		chunk := f.Chunks[0]
		if err := os.Remove(filepath.Join(storeDir, artifact.BlobDir, chunk.SHA256+".chunk")); err != nil {
			return "", err
		}
		return fmt.Sprintf("declared a second volume %q and deleted chunk %s of %s from it; the first volume is untouched and still perfect", "pgwal", short(chunk.SHA256), f.Path), nil
	}
	return "", fmt.Errorf("the copied store has no chunks to damage")
}

func plantSecondVolumeUngraded(rpDir string, now time.Time) (string, error) {
	_, _, err := addSecondVolume(rpDir, "absent", false)
	if err != nil {
		return "", err
	}
	return "declared a second volume \"absent\" whose artifact is not in the restore point at all, so nothing about it can be graded", nil
}

// addSecondVolume declares a second volume on a restore point, optionally
// copying the first volume's chunk store into it so a fault has something to
// damage.
func addSecondVolume(rpDir, name string, copyStore bool) (string, *model.ChunkManifest, error) {
	rp, err := verify.LoadRestorePoint(rpDir)
	if err != nil {
		return "", nil, err
	}
	if len(rp.Captured.Volumes) == 0 {
		return "", nil, fmt.Errorf("restore point has no volumes")
	}
	base := rp.Captured.Volumes[0]
	artifactPath := filepath.ToSlash(filepath.Join("volumes", name))
	storeDir := filepath.Join(rpDir, artifactPath)
	var m *model.ChunkManifest
	if copyStore {
		if err := copyTree(filepath.Join(rpDir, base.Artifact), storeDir); err != nil {
			return "", nil, err
		}
		m, err = artifact.LoadManifest(storeDir)
		if err != nil {
			return "", nil, err
		}
		m.Volume.Name = name
		if err := artifact.RewriteManifest(storeDir, m); err != nil {
			return "", nil, err
		}
	}
	vol := model.VolumeRef{
		Name:      name,
		PVCUID:    base.PVCUID,
		Workload:  base.Workload,
		Namespace: base.Namespace,
		Artifact:  artifactPath,
	}
	if m != nil {
		vol.Files, vol.Bytes, vol.Chunks = m.Totals.Files, m.Totals.Bytes, m.Totals.Chunks
	}
	rp.Captured.Volumes = append(rp.Captured.Volumes, vol)
	b, err := json.MarshalIndent(rp, "", "  ")
	if err != nil {
		return "", nil, err
	}
	if err := os.WriteFile(filepath.Join(rpDir, "restorepoint.json"), append(b, '\n'), 0o644); err != nil {
		return "", nil, err
	}
	return storeDir, m, nil
}

// stealableFile returns a single-chunk file whose valid chunk references a
// fault can borrow, so the fault is about the path and not about the bytes.
func stealableFile(m *model.ChunkManifest) (model.FileEntry, bool) {
	for _, f := range m.Files {
		if len(f.Chunks) == 1 && f.Size > 0 {
			return f, true
		}
	}
	return model.FileEntry{}, false
}

// --- helpers --------------------------------------------------------------

func loadStore(rpDir string) (string, *model.ChunkManifest, error) {
	return loadStoreAt(rpDir, 0)
}

func loadStoreAt(rpDir string, idx int) (string, *model.ChunkManifest, error) {
	rp, err := verify.LoadRestorePoint(rpDir)
	if err != nil {
		return "", nil, err
	}
	if len(rp.Captured.Volumes) <= idx {
		return "", nil, fmt.Errorf("restore point declares %d volume(s), there is no volume %d", len(rp.Captured.Volumes), idx)
	}
	storeDir := filepath.Join(rpDir, rp.Captured.Volumes[idx].Artifact)
	m, err := artifact.LoadManifest(storeDir)
	if err != nil {
		return "", nil, err
	}
	return storeDir, m, nil
}

func reassemble(storeDir string, f model.FileEntry) ([]byte, error) {
	var out []byte
	for _, c := range f.Chunks {
		b, err := os.ReadFile(filepath.Join(storeDir, artifact.BlobDir, c.SHA256+".chunk"))
		if err != nil {
			return nil, err
		}
		out = append(out, b...)
	}
	return out, nil
}

func copyTree(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// SortedFaultIDs is used by reports and tests.
func SortedFaultIDs() []string {
	ids := make([]string, 0, len(Faults()))
	for _, f := range Faults() {
		ids = append(ids, f.ID)
	}
	sort.Strings(ids)
	return ids
}
