// Package artifact stores a backup as content-addressed chunks and puts it
// back together again. The chunk store is the artifact: what sits in object
// storage. Rebuilding the file tree from it is what pg_verifybackup and the
// snapshot read operate on, and rebuilding files is not a restore: no
// postmaster starts, no data directory is opened, nothing is written back to
// any cluster.
package artifact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/quorumops/restoreproof/internal/model"
)

// DefaultChunkSize is 1 MiB. Small enough that a missing chunk points at a
// narrow slice of one file, large enough not to make a million tiny files.
const DefaultChunkSize int64 = 1 << 20

// ManifestName is the index file at the root of a chunk store.
const ManifestName = "chunks.json"

// BlobDir is where chunk blobs live, relative to the store root.
const BlobDir = "chunks"

// Write chunks every regular file under srcDir into storeDir.
func Write(srcDir, storeDir string, vol model.VolumeRef, chunkSize int64) (*model.ChunkManifest, error) {
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if err := os.MkdirAll(filepath.Join(storeDir, BlobDir), 0o755); err != nil {
		return nil, err
	}
	m := &model.ChunkManifest{
		Schema:    model.SchemaChunks,
		Volume:    vol,
		ChunkSize: chunkSize,
	}
	unique := map[string]struct{}{}

	err := filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if info.IsDir() {
			m.Dirs = append(m.Dirs, rel)
			return nil
		}
		if info.Mode()&os.ModeSymlink != 0 {
			// A base backup should not contain symlinks. If one appears, record
			// it as a file with its link target so the manifest is complete.
			target, lerr := os.Readlink(path)
			if lerr != nil {
				return lerr
			}
			sum := sha256.Sum256([]byte("symlink:" + target))
			m.Files = append(m.Files, model.FileEntry{
				Path:   rel,
				Size:   0,
				Mode:   "symlink:" + target,
				SHA256: hex.EncodeToString(sum[:]),
			})
			return nil
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		entry, err := chunkFile(path, rel, info, storeDir, chunkSize, unique)
		if err != nil {
			return err
		}
		m.Files = append(m.Files, entry)
		m.Totals.Files++
		m.Totals.Bytes += entry.Size
		m.Totals.Chunks += len(entry.Chunks)
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.Totals.UniqueChunks = len(unique)
	sort.Slice(m.Files, func(i, j int) bool { return m.Files[i].Path < m.Files[j].Path })
	sort.Strings(m.Dirs)

	if err := writeManifest(storeDir, m); err != nil {
		return nil, err
	}
	return m, nil
}

func chunkFile(path, rel string, info os.FileInfo, storeDir string, chunkSize int64, unique map[string]struct{}) (model.FileEntry, error) {
	f, err := os.Open(path)
	if err != nil {
		return model.FileEntry{}, err
	}
	defer f.Close()

	entry := model.FileEntry{Path: rel, Size: info.Size(), Mode: fmt.Sprintf("%04o", info.Mode().Perm())}
	whole := sha256.New()
	buf := make([]byte, chunkSize)
	var offset int64
	for {
		n, rerr := io.ReadFull(f, buf)
		if n > 0 {
			piece := buf[:n]
			whole.Write(piece)
			sum := sha256.Sum256(piece)
			hexsum := hex.EncodeToString(sum[:])
			blob := filepath.Join(storeDir, BlobDir, hexsum+".chunk")
			if _, seen := unique[hexsum]; !seen {
				if _, statErr := os.Stat(blob); statErr != nil {
					if werr := os.WriteFile(blob, piece, 0o644); werr != nil {
						return model.FileEntry{}, werr
					}
				}
				unique[hexsum] = struct{}{}
			}
			entry.Chunks = append(entry.Chunks, model.ChunkRef{Offset: offset, Size: int64(n), SHA256: hexsum})
			offset += int64(n)
		}
		if rerr == io.EOF || rerr == io.ErrUnexpectedEOF {
			break
		}
		if rerr != nil {
			return model.FileEntry{}, rerr
		}
	}
	entry.SHA256 = hex.EncodeToString(whole.Sum(nil))
	return entry, nil
}

func writeManifest(storeDir string, m *model.ChunkManifest) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(storeDir, ManifestName), append(b, '\n'), 0o644)
}

// LoadManifest reads chunks.json from a store directory.
func LoadManifest(storeDir string) (*model.ChunkManifest, error) {
	b, err := os.ReadFile(filepath.Join(storeDir, ManifestName))
	if err != nil {
		return nil, err
	}
	var m model.ChunkManifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", ManifestName, err)
	}
	if m.Schema != model.SchemaChunks {
		return nil, fmt.Errorf("%s: unexpected schema %q", ManifestName, m.Schema)
	}
	return &m, nil
}

// ChunkReport is the outcome of verifying every chunk blob in a store.
type ChunkReport struct {
	Checked      int
	OK           int
	Missing      []string // "chunk <sha> (file <path> offset <n>)"
	Corrupt      []string
	Unreferenced int
	Bytes        int64
}

// OK reports whether every referenced chunk is present and intact.
func (r ChunkReport) OK_() bool { return len(r.Missing) == 0 && len(r.Corrupt) == 0 }

// VerifyChunks checks every chunk referenced by the manifest: present, right
// size, right SHA-256. A backup with one missing chunk cannot be restored, so
// this is the first thing that has to be true.
func VerifyChunks(storeDir string, m *model.ChunkManifest) (ChunkReport, error) {
	rep := ChunkReport{}
	seen := map[string]struct{}{}
	referenced := map[string]struct{}{}
	for _, f := range m.Files {
		for _, c := range f.Chunks {
			referenced[c.SHA256] = struct{}{}
			if _, done := seen[c.SHA256]; done {
				continue
			}
			seen[c.SHA256] = struct{}{}
			rep.Checked++
			blob := filepath.Join(storeDir, BlobDir, c.SHA256+".chunk")
			info, err := os.Stat(blob)
			if err != nil {
				rep.Missing = append(rep.Missing, fmt.Sprintf("chunk %s (file %s, offset %d, %d bytes): %v", short(c.SHA256), f.Path, c.Offset, c.Size, err))
				continue
			}
			if info.Size() != c.Size {
				rep.Corrupt = append(rep.Corrupt, fmt.Sprintf("chunk %s (file %s, offset %d): size %d, manifest says %d", short(c.SHA256), f.Path, c.Offset, info.Size(), c.Size))
				continue
			}
			sum, err := hashFile(blob)
			if err != nil {
				rep.Corrupt = append(rep.Corrupt, fmt.Sprintf("chunk %s (file %s): %v", short(c.SHA256), f.Path, err))
				continue
			}
			if sum != c.SHA256 {
				rep.Corrupt = append(rep.Corrupt, fmt.Sprintf("chunk %s (file %s, offset %d): content hashes to %s", short(c.SHA256), f.Path, c.Offset, short(sum)))
				continue
			}
			rep.OK++
			rep.Bytes += info.Size()
		}
	}
	entries, err := os.ReadDir(filepath.Join(storeDir, BlobDir))
	if err == nil {
		for _, e := range entries {
			name := strings.TrimSuffix(e.Name(), ".chunk")
			if _, ok := referenced[name]; !ok {
				rep.Unreferenced++
			}
		}
	}
	return rep, nil
}

// AssembleReport is the outcome of rebuilding the file tree.
type AssembleReport struct {
	Files    int
	Bytes    int64
	Failures []string
	Dirs     int
}

// OK reports whether every file came back byte for byte.
func (r AssembleReport) OK() bool { return len(r.Failures) == 0 }

// Assemble rebuilds the file tree from the chunk store into dst.
//
// This is not a restore. It writes files into a scratch directory and checks
// them against the manifest; no server is started and no data directory is
// opened for recovery.
func Assemble(storeDir string, m *model.ChunkManifest, dst string) (AssembleReport, error) {
	rep := AssembleReport{}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return rep, err
	}
	for _, d := range m.Dirs {
		if err := os.MkdirAll(filepath.Join(dst, filepath.FromSlash(d)), 0o755); err != nil {
			return rep, err
		}
		rep.Dirs++
	}
	for _, f := range m.Files {
		target := filepath.Join(dst, filepath.FromSlash(f.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return rep, err
		}
		if strings.HasPrefix(f.Mode, "symlink:") {
			if err := os.Symlink(strings.TrimPrefix(f.Mode, "symlink:"), target); err != nil {
				rep.Failures = append(rep.Failures, fmt.Sprintf("%s: %v", f.Path, err))
				continue
			}
			continue
		}
		if err := assembleFile(storeDir, f, target); err != nil {
			rep.Failures = append(rep.Failures, fmt.Sprintf("%s: %v", f.Path, err))
			continue
		}
		rep.Files++
		rep.Bytes += f.Size
	}
	return rep, nil
}

func assembleFile(storeDir string, f model.FileEntry, target string) error {
	out, err := os.OpenFile(target, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer out.Close()
	whole := sha256.New()
	var written int64
	for _, c := range f.Chunks {
		blob := filepath.Join(storeDir, BlobDir, c.SHA256+".chunk")
		piece, err := os.ReadFile(blob)
		if err != nil {
			return fmt.Errorf("chunk %s at offset %d: %w", short(c.SHA256), c.Offset, err)
		}
		sum := sha256.Sum256(piece)
		if hex.EncodeToString(sum[:]) != c.SHA256 {
			return fmt.Errorf("chunk %s at offset %d: content does not match its name", short(c.SHA256), c.Offset)
		}
		if _, err := out.Write(piece); err != nil {
			return err
		}
		whole.Write(piece)
		written += int64(len(piece))
	}
	if written != f.Size {
		return fmt.Errorf("assembled %d bytes, manifest says %d", written, f.Size)
	}
	if got := hex.EncodeToString(whole.Sum(nil)); got != f.SHA256 {
		return fmt.Errorf("assembled file hashes to %s, manifest says %s", short(got), short(f.SHA256))
	}
	return nil
}

// Identity returns the volume identity the store claims for itself.
func Identity(m *model.ChunkManifest) (name, pvcUID, workload string) {
	return m.Volume.Name, m.Volume.PVCUID, m.Volume.Workload
}

// RewriteManifest writes a manifest back to a store, used by the fault harness
// to plant self-consistent faults.
func RewriteManifest(storeDir string, m *model.ChunkManifest) error {
	m.Totals.Files = len(m.Files)
	m.Totals.Bytes = 0
	m.Totals.Chunks = 0
	unique := map[string]struct{}{}
	for _, f := range m.Files {
		m.Totals.Bytes += f.Size
		m.Totals.Chunks += len(f.Chunks)
		for _, c := range f.Chunks {
			unique[c.SHA256] = struct{}{}
		}
	}
	m.Totals.UniqueChunks = len(unique)
	return writeManifest(storeDir, m)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}
