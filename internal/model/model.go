// Package model holds the on-disk and in-memory shapes that RestoreProof
// reads and writes. Everything here is JSON-serialisable on purpose: a ledger
// entry is the product, and it has to be readable years later without the tool.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"time"
)

// Schema identifiers. Bump the version when a field changes meaning, not when
// a field is added.
const (
	SchemaRestorePoint = "restoreproof.restorepoint/v1"
	SchemaMarkers      = "restoreproof.markers/v1"
	SchemaChunks       = "restoreproof.chunks/v1"
	SchemaClusterState = "restoreproof.clusterstate/v1"
	SchemaLedger       = "restoreproof.ledger/v1"
	SchemaHarness      = "restoreproof.harness/v1"
)

// Check statuses. A check that did not run is UNPROVEN, never PASS.
const (
	StatusPass     = "PASS"
	StatusFail     = "FAIL"
	StatusUnproven = "UNPROVEN"
)

// Verdicts.
const (
	VerdictProven   = "PROVEN"
	VerdictPartial  = "PARTIAL"
	VerdictUnproven = "UNPROVEN"
	VerdictStale    = "STALE"
)

// Source identifies the workload a restore point came from. It is recorded at
// capture time and is the thing an identity check compares against later.
type Source struct {
	Cluster   string `json:"cluster,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Workload  string `json:"workload,omitempty"`
	PVCUID    string `json:"pvc_uid,omitempty"`
	Engine    string `json:"engine,omitempty"`
	Version   string `json:"version,omitempty"`
}

// VolumeRef is one volume captured into a restore point.
type VolumeRef struct {
	Name      string `json:"name"`
	PVCUID    string `json:"pvc_uid,omitempty"`
	Workload  string `json:"workload,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Artifact  string `json:"artifact"` // relative path to the chunk store
	Files     int    `json:"files"`
	Bytes     int64  `json:"bytes"`
	Chunks    int    `json:"chunks"`
}

// BackupLabel is the parsed backup_label file a PostgreSQL base backup carries.
// It is the artifact's own record of what was captured and from where.
type BackupLabel struct {
	StartWALLocation   string `json:"start_wal_location,omitempty"`
	StartWALFile       string `json:"start_wal_file,omitempty"`
	CheckpointLocation string `json:"checkpoint_location,omitempty"`
	BackupMethod       string `json:"backup_method,omitempty"`
	BackupFrom         string `json:"backup_from,omitempty"`
	StartTime          string `json:"start_time,omitempty"`
	Label              string `json:"label,omitempty"`
	StartTimeline      int    `json:"start_timeline,omitempty"`
}

// WALRange is one entry of the backup manifest's WAL-Ranges list: the range of
// WAL that has to be present for this backup to reach consistency.
type WALRange struct {
	Timeline int    `json:"timeline"`
	StartLSN string `json:"start_lsn"`
	EndLSN   string `json:"end_lsn"`
}

// Database describes the database part of the capture.
type Database struct {
	Engine      string      `json:"engine"`
	Method      string      `json:"method"`
	Format      string      `json:"format"`
	Version     string      `json:"version,omitempty"`
	BackupLabel BackupLabel `json:"backup_label"`
	WALRanges   []WALRange  `json:"wal_ranges"`
}

// WAL describes the WAL captured alongside the data files.
type WAL struct {
	Segments    []string `json:"segments"`
	Timeline    int      `json:"timeline"`
	StartLSN    string   `json:"start_lsn"`
	EndLSN      string   `json:"end_lsn"`
	SegmentSize int64    `json:"segment_size"`
}

// Captured is what the restore point holds, as opposed to what was expected.
type Captured struct {
	Volumes  []VolumeRef `json:"volumes"`
	Database Database    `json:"database"`
	WAL      WAL         `json:"wal"`
}

// CanaryColumn is one column of the canary relation, in storage order.
type CanaryColumn struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

// NullSentinel is how a NULL column value is represented on both sides of the
// comparison: markers read from SQL, and rows read out of the snapshot.
const NullSentinel = "\x00NULL"

// Canary is the table whose contents are recorded before the backup and read
// back out of the snapshot afterwards. It is the only check here that reads
// user data rather than metadata.
type Canary struct {
	Relation    string         `json:"relation"`
	RelPath     string         `json:"relpath"`
	Columns     []CanaryColumn `json:"columns"`
	Rows        [][]string     `json:"rows"`
	Fingerprint string         `json:"fingerprint"`
	OrderBy     string         `json:"order_by,omitempty"`
}

// Markers are recorded against the source cluster before the backup runs, and
// kept outside the backup's own trust domain. If the backup disagrees with the
// markers, the backup is not what it claims to be.
type Markers struct {
	Schema           string    `json:"schema"`
	CapturedAt       time.Time `json:"captured_at"`
	Source           Source    `json:"source"`
	SystemIdentifier string    `json:"system_identifier"`
	Timeline         int       `json:"timeline"`
	ServerVersion    string    `json:"server_version"`
	WALPosition      string    `json:"wal_position,omitempty"`
	Canary           Canary    `json:"canary"`
}

// RestorePoint is the capture record: restorepoint.json at the root of a
// restore point directory.
type RestorePoint struct {
	Schema       string    `json:"schema"`
	ID           string    `json:"id"`
	CreatedAt    time.Time `json:"created_at"`
	TTL          string    `json:"ttl"`
	ExpiresAt    time.Time `json:"expires_at"`
	Source       Source    `json:"source"`
	MarkersFile  string    `json:"markers_file"`
	ClusterState string    `json:"cluster_state_file,omitempty"`
	Captured     Captured  `json:"captured"`
}

// WorkloadRef is one object in a cluster state snapshot.
type WorkloadRef struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Name      string `json:"name"`
}

// PVRef is one persistent volume claim in a cluster state snapshot.
type PVRef struct {
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	UID       string `json:"uid,omitempty"`
	Phase     string `json:"phase,omitempty"`
}

// ClusterState is a point-in-time snapshot of the restore target, produced
// read-only (kubectl get). v0.1 has no cluster API: it grades the snapshot it
// was given and says so.
type ClusterState struct {
	Schema     string        `json:"schema"`
	CapturedAt time.Time     `json:"captured_at"`
	Cluster    string        `json:"cluster,omitempty"`
	Namespaces []string      `json:"namespaces"`
	Workloads  []WorkloadRef `json:"workloads"`
	PVCs       []PVRef       `json:"pvcs"`
}

// ChunkRef points at one stored chunk of one file.
type ChunkRef struct {
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

// FileEntry is one file in a chunk store's manifest.
type FileEntry struct {
	Path   string     `json:"path"`
	Size   int64      `json:"size"`
	Mode   string     `json:"mode,omitempty"`
	SHA256 string     `json:"sha256"`
	Chunks []ChunkRef `json:"chunks"`
}

// ChunkManifest is chunks.json: the index of one volume's chunk store.
type ChunkManifest struct {
	Schema    string      `json:"schema"`
	Volume    VolumeRef   `json:"volume"`
	ChunkSize int64       `json:"chunk_size"`
	Files     []FileEntry `json:"files"`
	Dirs      []string    `json:"dirs,omitempty"`
	Totals    struct {
		Files        int   `json:"files"`
		Bytes        int64 `json:"bytes"`
		Chunks       int   `json:"chunks"`
		UniqueChunks int   `json:"unique_chunks"`
	} `json:"totals"`
}

// CheckResult is one check's outcome plus the evidence lines behind it. The
// evidence is what a human reads at 3am; it is never just "ok".
type CheckResult struct {
	Name       string   `json:"name"`
	Required   bool     `json:"required"`
	Status     string   `json:"status"`
	Reason     string   `json:"reason,omitempty"`
	Evidence   []string `json:"evidence"`
	DurationMS int64    `json:"duration_ms"`
}

// CoverageItem records whether one asset is actually in the restore point.
type CoverageItem struct {
	Asset    string `json:"asset"`
	Kind     string `json:"kind"`
	Status   string `json:"status"` // covered, unproven, missing
	Evidence string `json:"evidence"`
}

// Verdict is the graded answer.
type Verdict struct {
	Value     string    `json:"value"`
	Reason    string    `json:"reason"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ToolInfo records what produced an entry, because a verdict is only as good
// as the checker and the checker changes.
type ToolInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	PGTools string `json:"pg_tools,omitempty"`
	Host    string `json:"host,omitempty"`
}

// LedgerEntry is the artifact. One per verification, append-only.
type LedgerEntry struct {
	Schema string `json:"schema"`
	// EntryID is this entry's identity inside the ledger: the sanitized restore
	// point directory and the file name, which carries the check time, the
	// verdict and a sequence number. Two entries written in the same second have
	// different ids, because neither replaces the other.
	EntryID        string         `json:"entry_id,omitempty"`
	RestorePointID string         `json:"restore_point_id"`
	Source         Source         `json:"source"`
	Captured       Captured       `json:"captured"`
	Markers        Markers        `json:"markers"`
	Coverage       []CoverageItem `json:"coverage"`
	Checks         []CheckResult  `json:"checks"`
	Verdict        Verdict        `json:"verdict"`
	CheckedAt      time.Time      `json:"checked_at"`
	Limits         []string       `json:"limits"`
	Tool           ToolInfo       `json:"tool"`
}

// EffectiveVerdict re-applies expiry to a stored entry. A PROVEN entry whose
// evidence has aged out is STALE, and the ledger says so without needing a
// re-check.
func (e *LedgerEntry) EffectiveVerdict(now time.Time) Verdict {
	if e.Verdict.Value == VerdictProven || e.Verdict.Value == VerdictPartial {
		if !e.Verdict.ExpiresAt.IsZero() && now.After(e.Verdict.ExpiresAt) {
			return Verdict{
				Value:     VerdictStale,
				Reason:    "evidence expired at " + e.Verdict.ExpiresAt.UTC().Format(time.RFC3339) + "; the checks that produced " + e.Verdict.Value + " were not re-run",
				ExpiresAt: e.Verdict.ExpiresAt,
			}
		}
	}
	return e.Verdict
}

// UnmarshalJSON normalises row values to strings so that a marker file written
// by hand, by SQL, or by another tool compares exactly against values decoded
// from heap pages. JSON null becomes NullSentinel; booleans become t/f, the way
// PostgreSQL prints them.
func (c *Canary) UnmarshalJSON(b []byte) error {
	var raw struct {
		Relation    string         `json:"relation"`
		RelPath     string         `json:"relpath"`
		Columns     []CanaryColumn `json:"columns"`
		Rows        [][]any        `json:"rows"`
		Fingerprint string         `json:"fingerprint"`
		OrderBy     string         `json:"order_by"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	c.Relation = raw.Relation
	c.RelPath = raw.RelPath
	c.Columns = raw.Columns
	c.Fingerprint = raw.Fingerprint
	c.OrderBy = raw.OrderBy
	c.Rows = NormalizeRows(raw.Rows)
	return nil
}

// NormalizeRows converts decoded JSON rows into the string form used for
// comparison.
func NormalizeRows(raw [][]any) [][]string {
	out := make([][]string, len(raw))
	for i, row := range raw {
		vals := make([]string, len(row))
		for j, v := range row {
			vals[j] = NormalizeValue(v)
		}
		out[i] = vals
	}
	return out
}

// NormalizeValue renders one decoded JSON value the way PostgreSQL would print
// it in text mode.
func NormalizeValue(v any) string {
	switch t := v.(type) {
	case nil:
		return NullSentinel
	case string:
		return t
	case bool:
		if t {
			return "t"
		}
		return "f"
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	default:
		return fmt.Sprint(t)
	}
}

// HashRows is the fingerprint used to compare the rows recorded before the
// backup with the rows read out of the snapshot. Both sides hash the same JSON.
func HashRows(rows [][]string) string {
	b, _ := json.Marshal(rows)
	sum := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(sum[:])
}
