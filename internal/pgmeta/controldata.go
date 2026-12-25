package pgmeta

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Tools locates the PostgreSQL binaries RestoreProof shells out to.
type Tools struct {
	Bindir           string
	PGVerifyBackup   string
	PGControlData    string
	PGBaseBackup     string
	Psql             string
	Version          string
	Missing          []string
	ResolvedFromPath string
}

// FindTools resolves the PostgreSQL binaries. Order: explicit bindir, PATH,
// then pg_config --bindir. Whatever cannot be found is recorded, not guessed:
// a check that cannot run is UNPROVEN.
func FindTools(explicitBindir string) *Tools {
	t := &Tools{}
	lookup := func(name string) string {
		if explicitBindir != "" {
			p := filepath.Join(explicitBindir, name)
			if _, err := os.Stat(p); err == nil {
				t.ResolvedFromPath = explicitBindir
				return p
			}
		}
		if p, err := exec.LookPath(name); err == nil {
			t.ResolvedFromPath = filepath.Dir(p)
			return p
		}
		if explicitBindir == "" {
			if out, err := exec.Command("pg_config", "--bindir").Output(); err == nil {
				dir := strings.TrimSpace(string(out))
				p := filepath.Join(dir, name)
				if _, err := os.Stat(p); err == nil {
					t.ResolvedFromPath = dir
					return p
				}
			}
		}
		return ""
	}
	t.PGVerifyBackup = lookup("pg_verifybackup")
	t.PGControlData = lookup("pg_controldata")
	t.PGBaseBackup = lookup("pg_basebackup")
	t.Psql = lookup("psql")
	for name, path := range map[string]string{
		"pg_verifybackup": t.PGVerifyBackup,
		"pg_controldata":  t.PGControlData,
		"pg_basebackup":   t.PGBaseBackup,
		"psql":            t.Psql,
	} {
		if path == "" {
			t.Missing = append(t.Missing, name)
		}
	}
	t.Bindir = t.ResolvedFromPath
	if t.PGVerifyBackup != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if out, err := exec.CommandContext(ctx, t.PGVerifyBackup, "--version").Output(); err == nil {
			t.Version = strings.TrimSpace(string(out))
		}
	}
	return t
}

// ControlData is the part of pg_controldata that RestoreProof reads.
type ControlData struct {
	Version          string
	SystemIdentifier string
	ClusterState     string
	CheckpointLSN    string
	RedoLSN          string
	Timeline         int
	Raw              map[string]string
	Command          string
}

// ReadControlData runs pg_controldata against a data directory or backup and
// parses its output. It reads files only; no server is started.
func ReadControlData(bin, dataDir string) (*ControlData, error) {
	if bin == "" {
		return nil, fmt.Errorf("pg_controldata not found")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, dataDir)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("pg_controldata: %s", firstLine(msg))
	}
	cd := &ControlData{Raw: map[string]string{}, Command: bin + " " + dataDir}
	for _, line := range strings.Split(stdout.String(), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		cd.Raw[key] = value
		switch key {
		case "pg_control version number":
			cd.Version = value
		case "Database system identifier":
			cd.SystemIdentifier = value
		case "Database cluster state":
			cd.ClusterState = value
		case "Latest checkpoint location":
			cd.CheckpointLSN = value
		case "Latest checkpoint's REDO location":
			cd.RedoLSN = value
		case "Latest checkpoint's TimeLineID":
			fmt.Sscanf(value, "%d", &cd.Timeline)
		}
	}
	if cd.SystemIdentifier == "" {
		return cd, fmt.Errorf("pg_controldata produced no system identifier")
	}
	return cd, nil
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
