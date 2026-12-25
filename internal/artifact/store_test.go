package artifact

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/quorumops/restoreproof/internal/model"
)

func buildSource(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(filepath.Join(src, "pg_wal", "archive_status"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"PG_VERSION":      []byte("16\n"),
		"base/5/16384":    []byte("page-one-page-two"),
		"pg_wal/00000001": []byte("wal"),
	}
	for name, body := range files {
		target := filepath.Join(src, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return src
}

func TestWriteVerifyAssembleRoundTrip(t *testing.T) {
	src := buildSource(t)
	store := t.TempDir()
	vol := model.VolumeRef{Name: "pgdata", PVCUID: "uid-1", Workload: "postgres"}

	m, err := Write(src, store, vol, 8)
	if err != nil {
		t.Fatalf("write: %v", err)
	}
	if m.Totals.Files != 3 {
		t.Fatalf("captured %d files, want 3", m.Totals.Files)
	}
	if m.Totals.Chunks <= 3 {
		t.Fatalf("chunk size 8 should split files into more than one chunk each, got %d chunks", m.Totals.Chunks)
	}

	rep, err := VerifyChunks(store, m)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if !rep.OK_() || rep.Checked != m.Totals.UniqueChunks {
		t.Fatalf("verify: checked %d, ok %d, missing %d, corrupt %d", rep.Checked, rep.OK, len(rep.Missing), len(rep.Corrupt))
	}

	dst := t.TempDir()
	asm, err := Assemble(store, m, dst)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if !asm.OK() || asm.Files != 3 {
		t.Fatalf("assemble: %+v", asm)
	}
	got, err := os.ReadFile(filepath.Join(dst, "base", "5", "16384"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "page-one-page-two" {
		t.Fatalf("assembled bytes %q", got)
	}
	if info, err := os.Stat(filepath.Join(dst, "pg_wal", "archive_status")); err != nil || !info.IsDir() {
		t.Fatalf("empty directory was not recreated: %v", err)
	}
}

func TestMissingChunkIsCaught(t *testing.T) {
	src := buildSource(t)
	store := t.TempDir()
	m, err := Write(src, store, model.VolumeRef{Name: "pgdata"}, 8)
	if err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(store, BlobDir, m.Files[0].Chunks[0].SHA256+".chunk")
	if err := os.Remove(blob); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyChunks(store, m)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK_() || len(rep.Missing) != 1 {
		t.Fatalf("a deleted chunk was not reported: %+v", rep)
	}
	if _, err := Assemble(store, m, t.TempDir()); err != nil {
		t.Fatalf("assemble should report per-file failures, not abort: %v", err)
	}
}

func TestCorruptChunkIsCaught(t *testing.T) {
	src := buildSource(t)
	store := t.TempDir()
	m, err := Write(src, store, model.VolumeRef{Name: "pgdata"}, 8)
	if err != nil {
		t.Fatal(err)
	}
	blob := filepath.Join(store, BlobDir, m.Files[0].Chunks[0].SHA256+".chunk")
	body, err := os.ReadFile(blob)
	if err != nil {
		t.Fatal(err)
	}
	body[0] ^= 0xFF
	if err := os.WriteFile(blob, body, 0o644); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyChunks(store, m)
	if err != nil {
		t.Fatal(err)
	}
	if rep.OK_() || len(rep.Corrupt) != 1 {
		t.Fatalf("a flipped byte was not reported as corruption: %+v", rep)
	}
	asm, err := Assemble(store, m, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if asm.OK() {
		t.Fatal("assembly reported success on a corrupted chunk")
	}
}

func TestManifestSchemaIsEnforced(t *testing.T) {
	store := t.TempDir()
	if err := os.WriteFile(filepath.Join(store, ManifestName), []byte(`{"schema":"something-else"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadManifest(store); err == nil {
		t.Fatal("a manifest with an unknown schema must be refused")
	}
}
