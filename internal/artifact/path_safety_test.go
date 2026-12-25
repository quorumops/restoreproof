package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"

	"github.com/quorumops/restoreproof/internal/model"
)

// A manifest is untrusted input: it arrives with the artifact, which is the thing
// under suspicion. Nothing in it may cause a write outside the scratch directory.
func TestAssembleRefusesEntriesThatEscapeTheRoot(t *testing.T) {
	src := buildSource(t)
	store := t.TempDir()
	m, err := Write(src, store, model.VolumeRef{Name: "pgdata"}, 8)
	if err != nil {
		t.Fatal(err)
	}
	body := "x"
	sum := sha256.Sum256([]byte(body))
	hexsum := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(store, BlobDir, hexsum+".chunk"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	chunk := model.ChunkRef{Offset: 0, Size: 1, SHA256: hexsum}

	cases := []struct {
		name  string
		entry model.FileEntry
	}{
		{"traversal", model.FileEntry{Path: "../../escaped.txt", Size: 1, SHA256: hexsum, Chunks: []model.ChunkRef{chunk}}},
		{"nested traversal", model.FileEntry{Path: "base/../../../escaped.txt", Size: 1, SHA256: hexsum, Chunks: []model.ChunkRef{chunk}}},
		{"absolute", model.FileEntry{Path: "/tmp/restoreproof-absolute-escape.txt", Size: 1, SHA256: hexsum, Chunks: []model.ChunkRef{chunk}}},
		{"symlink out", model.FileEntry{Path: "escape-link", Mode: "symlink:/etc", SHA256: hexsum}},
		{"symlink relative out", model.FileEntry{Path: "escape-link", Mode: "symlink:../../..", SHA256: hexsum}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			mm := *m
			mm.Files = append(append([]model.FileEntry{}, m.Files...), c.entry)
			rep, err := Assemble(store, &mm, root)
			if err != nil {
				t.Fatalf("assemble: %v", err)
			}
			if rep.Refused != 1 {
				t.Fatalf("refused %d entries, want 1 (%v)", rep.Refused, rep.Refusals)
			}
			if rep.OK() {
				t.Fatal("a manifest entry that escapes the scratch directory was accepted")
			}
			if _, err := os.Lstat(filepath.Join(root, "..", "escaped.txt")); err == nil {
				t.Fatal("a traversing path wrote outside the scratch directory")
			}
			if _, err := os.Lstat("/tmp/restoreproof-absolute-escape.txt"); err == nil {
				t.Fatal("an absolute path wrote outside the scratch directory")
			}
			if _, err := os.Lstat(filepath.Join(root, "escape-link")); err == nil {
				t.Fatal("a symlink pointing outside the scratch directory was created")
			}
		})
	}
}

// A symlink that stays inside the root is still allowed: the rule is containment,
// not a ban on symlinks.
func TestAssembleAllowsContainedSymlink(t *testing.T) {
	src := buildSource(t)
	store := t.TempDir()
	m, err := Write(src, store, model.VolumeRef{Name: "pgdata"}, 8)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("symlink:PG_VERSION"))
	m.Files = append(m.Files, model.FileEntry{
		Path:   "current",
		Mode:   "symlink:PG_VERSION",
		SHA256: hex.EncodeToString(sum[:]),
	})
	root := t.TempDir()
	rep, err := Assemble(store, m, root)
	if err != nil {
		t.Fatalf("assemble: %v", err)
	}
	if !rep.OK() || rep.Refused != 0 {
		t.Fatalf("a symlink that stays inside the root was refused: %+v", rep.Refusals)
	}
	target, err := os.Readlink(filepath.Join(root, "current"))
	if err != nil {
		t.Fatalf("the contained symlink was not created: %v", err)
	}
	if target != "PG_VERSION" {
		t.Fatalf("symlink target %q, want PG_VERSION", target)
	}
}
