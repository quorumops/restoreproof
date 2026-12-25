package pgmeta

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/quorumops/restoreproof/internal/model"
)

// buildPage lays out one 8 KiB heap page holding a single two-column tuple
// (int4, text). It mirrors the on-disk layout PostgreSQL writes, which is what
// makes the reader worth testing: the bytes below are the contract.
func buildPage(xmin, xmax uint32, infomask uint16, id int32, note string) []byte {
	page := make([]byte, BlockSize)
	// t_hoff is padded to a 4-byte boundary, which is what PostgreSQL does.
	const hoff = 24
	tupleLen := hoff + 4 + 1 + len(note)
	tupleOff := BlockSize - tupleLen

	tuple := page[tupleOff : tupleOff+tupleLen]
	binary.LittleEndian.PutUint32(tuple[0:], xmin)
	binary.LittleEndian.PutUint32(tuple[4:], xmax)
	binary.LittleEndian.PutUint16(tuple[18:], 2) // t_infomask2: two attributes
	binary.LittleEndian.PutUint16(tuple[20:], infomask)
	tuple[22] = hoff
	binary.LittleEndian.PutUint32(tuple[hoff:], uint32(id))
	tuple[hoff+4] = byte(((len(note) + 1) << 1) | 0x01) // 1-byte varlena header
	copy(tuple[hoff+5:], note)

	binary.LittleEndian.PutUint16(page[12:], uint16(PageHeaderSize+SizeOfItemID)) // pd_lower
	binary.LittleEndian.PutUint16(page[14:], uint16(tupleOff))                    // pd_upper
	binary.LittleEndian.PutUint16(page[16:], BlockSize)                           // pd_special
	binary.LittleEndian.PutUint16(page[18:], 0x2004)                              // pd_pagesize_version
	item := uint32(tupleOff) | (uint32(lpNormal) << 15) | (uint32(tupleLen) << 17)
	binary.LittleEndian.PutUint32(page[PageHeaderSize:], item)
	return page
}

func writeRelation(t *testing.T, pages ...[]byte) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "16384")
	var out []byte
	for _, p := range pages {
		out = append(out, p...)
	}
	if err := os.WriteFile(path, out, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func canaryColumns() []model.CanaryColumn {
	return []model.CanaryColumn{{Name: "id", Type: "int4"}, {Name: "note", Type: "text"}}
}

func TestReadRelationReadsLiveTuple(t *testing.T) {
	// xmax=0, HEAP_HASVARWIDTH|HEAP_XMIN_COMMITTED|HEAP_XMAX_INVALID
	page := buildPage(700, 0, 0x0002|0x0100|0x0800, 1, "row-1")
	read, err := ReadRelation(writeRelation(t, page), canaryColumns())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if read.LiveTuples != 1 || len(read.Rows) != 1 {
		t.Fatalf("live tuples %d, rows %d, want 1 and 1", read.LiveTuples, len(read.Rows))
	}
	if got := read.Rows[0]; got[0] != "1" || got[1] != "row-1" {
		t.Fatalf("row decoded as %v, want [1 row-1]", got)
	}
}

func TestReadRelationSkipsDeletedTuple(t *testing.T) {
	// xmax set and HEAP_XMAX_INVALID clear: the row was deleted.
	page := buildPage(700, 900, 0x0002|0x0100, 1, "row-1")
	read, err := ReadRelation(writeRelation(t, page), canaryColumns())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(read.Rows) != 0 || read.DeadTuples != 1 {
		t.Fatalf("rows %d, dead %d, want 0 and 1", len(read.Rows), read.DeadTuples)
	}
}

func TestReadRelationSkipsAbortedInsert(t *testing.T) {
	page := buildPage(700, 0, 0x0002|heapXminInvalid|0x0800, 1, "row-1")
	read, err := ReadRelation(writeRelation(t, page), canaryColumns())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if len(read.Rows) != 0 {
		t.Fatalf("aborted insert was read as a live row")
	}
}

func TestReadRelationRefusesUnsupportedType(t *testing.T) {
	page := buildPage(700, 0, 0x0002|0x0800, 1, "row-1")
	cols := []model.CanaryColumn{{Name: "id", Type: "int4"}, {Name: "j", Type: "jsonb"}}
	if _, err := ReadRelation(writeRelation(t, page), cols); err == nil {
		t.Fatal("a column type RestoreProof cannot decode must be refused, not guessed")
	}
}

func TestReadRelationRejectsBrokenPageHeader(t *testing.T) {
	page := buildPage(700, 0, 0x0002|0x0800, 1, "row-1")
	binary.LittleEndian.PutUint16(page[12:], 9000) // pd_lower past the page
	if _, err := ReadRelation(writeRelation(t, page), canaryColumns()); err == nil {
		t.Fatal("a page header outside the page must be an error")
	}
}

func TestParseBackupLabel(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backup_label")
	body := `START WAL LOCATION: 0/4000028 (file 000000010000000000000004)
CHECKPOINT LOCATION: 0/4000060
BACKUP METHOD: streamed
BACKUP FROM: primary
START TIME: 2026-12-25 08:47:10 IST
LABEL: pg_basebackup base backup
START TIMELINE: 1
`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	bl, err := ParseBackupLabel(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if bl.StartWALLocation != "0/4000028" || bl.StartWALFile != "000000010000000000000004" {
		t.Fatalf("start WAL parsed as %q / %q", bl.StartWALLocation, bl.StartWALFile)
	}
	if bl.CheckpointLocation != "0/4000060" || bl.StartTimeline != 1 || bl.BackupMethod != "streamed" {
		t.Fatalf("checkpoint/timeline/method parsed as %q / %d / %q", bl.CheckpointLocation, bl.StartTimeline, bl.BackupMethod)
	}
}

func TestParseManifest(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backup_manifest")
	body := `{"PostgreSQL-Backup-Manifest-Version": 2,
 "Files": [{"Path": "PG_VERSION", "Size": 3, "Checksum-Algorithm": "CRC32C", "Checksum": "abcd1234"}],
 "WAL-Ranges": [{"Timeline": 1, "Start-LSN": "0/4000028", "End-LSN": "0/4000100"}],
 "Manifest-Checksum": "deadbeef"}`
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	m, err := ParseManifest(path)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(m.Files) != 1 || m.Files[0].Path != "PG_VERSION" || m.Files[0].Size != 3 {
		t.Fatalf("files parsed as %+v", m.Files)
	}
	if len(m.WALRanges) != 1 || m.WALRanges[0].StartLSN != "0/4000028" || m.WALRanges[0].Timeline != 1 {
		t.Fatalf("wal ranges parsed as %+v", m.WALRanges)
	}
}

func TestLSNRoundTrip(t *testing.T) {
	v, err := ParseLSN("0/4000028")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatLSN(v); got != "0/4000028" {
		t.Fatalf("round trip gave %q", got)
	}
	if got := SegmentName(1, v, 16<<20); got != "000000010000000000000004" {
		t.Fatalf("segment name %q, want 000000010000000000000004", got)
	}
}

func TestSegmentsForRangeSpansBoundary(t *testing.T) {
	start, _ := ParseLSN("0/4000028")
	end, _ := ParseLSN("0/5000010")
	segs := SegmentsForRange(1, start, end, 16<<20)
	if len(segs) != 2 {
		t.Fatalf("got %d segments %v, want 2", len(segs), segs)
	}
	if segs[0] != "000000010000000000000004" || segs[1] != "000000010000000000000005" {
		t.Fatalf("segments %v", segs)
	}
}
