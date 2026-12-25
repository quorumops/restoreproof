// Command restoreproof grades whether a backup will restore, without restoring
// it.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/capture"
	"github.com/quorumops/restoreproof/internal/harness"
	"github.com/quorumops/restoreproof/internal/model"
	"github.com/quorumops/restoreproof/internal/report"
	"github.com/quorumops/restoreproof/internal/verify"
)

const usage = `restoreproof grades whether a backup will restore, without restoring it.

Every verdict is PROVEN, PARTIAL, UNPROVEN or STALE, carries the evidence lines
behind it, and expires. A check that did not run is UNPROVEN, never green.

usage:
  restoreproof markers  --psql CONN --out markers.json   record what the source looks like before the backup
  restoreproof capture  --src BACKUPDIR --out RP         turn a finished base backup into a restore point
  restoreproof verify   --restore-point RP               grade it
  restoreproof ledger   --dir LEDGER                     show every verdict recorded, with expiry re-applied
  restoreproof harness  --restore-point RP               plant faults and publish the catch rate
  restoreproof version

exit codes for verify: 0 PROVEN, 1 PARTIAL, 2 UNPROVEN, 3 STALE, 4 error.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(4)
	}
	var err error
	code := 0
	switch os.Args[1] {
	case "markers":
		err = cmdMarkers(os.Args[2:])
	case "capture":
		err = cmdCapture(os.Args[2:])
	case "verify":
		code, err = cmdVerify(os.Args[2:])
	case "ledger":
		err = cmdLedger(os.Args[2:])
	case "harness":
		code, err = cmdHarness(os.Args[2:])
	case "version":
		fmt.Printf("restoreproof %s\n", verify.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", os.Args[1], usage)
		os.Exit(4)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "restoreproof: %v\n", err)
		if code == 0 {
			code = 4
		}
	}
	os.Exit(code)
}

func pgBindir(flagValue string) string {
	if flagValue != "" {
		return flagValue
	}
	return os.Getenv("RESTOREPROOF_PG_BINDIR")
}

func parseNow(s string) (time.Time, error) {
	if s == "" {
		return time.Now(), nil
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return time.Time{}, fmt.Errorf("--now must be RFC3339, e.g. 2026-12-25T08:00:00Z: %w", err)
	}
	return t, nil
}

func cmdMarkers(args []string) error {
	fs := flag.NewFlagSet("markers", flag.ExitOnError)
	conn := fs.String("psql", "", "libpq connection string for the source cluster, e.g. \"host=127.0.0.1 port=5432 user=postgres dbname=postgres\"")
	canary := fs.String("canary", "public.restoreproof_canary", "canary relation whose rows are recorded before the backup")
	out := fs.String("out", "markers.json", "where to write the markers")
	cluster := fs.String("cluster", "", "cluster name to record")
	namespace := fs.String("namespace", "", "namespace to record")
	workload := fs.String("workload", "", "workload name to record")
	pvcUID := fs.String("pvc-uid", "", "PVC UID to record (the volume identity the backup must match later)")
	nowFlag := fs.String("now", "", "override the clock (RFC3339), for tests")
	jsonOut := fs.Bool("json", false, "print the markers as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return err
	}
	m, err := capture.CaptureMarkers(capture.MarkerOptions{
		Conn:   *conn,
		Canary: *canary,
		Out:    *out,
		Now:    now,
		Source: model.Source{Cluster: *cluster, Namespace: *namespace, Workload: *workload, PVCUID: *pvcUID},
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(m)
	}
	fmt.Printf("markers written to %s\n", *out)
	fmt.Printf("  system identifier  %s\n", m.SystemIdentifier)
	fmt.Printf("  server version     %s (timeline %d, WAL %s)\n", m.ServerVersion, m.Timeline, m.WALPosition)
	fmt.Printf("  canary             %s at %s: %d rows, %s\n", m.Canary.Relation, m.Canary.RelPath, len(m.Canary.Rows), m.Canary.Fingerprint)
	return nil
}

func cmdCapture(args []string) error {
	fs := flag.NewFlagSet("capture", flag.ExitOnError)
	src := fs.String("src", "", "finished pg_basebackup output directory (plain format)")
	out := fs.String("out", "", "restore point directory to create")
	id := fs.String("id", "", "restore point id (default rp-<timestamp>)")
	markers := fs.String("markers", "", "markers.json recorded before the backup")
	clusterState := fs.String("cluster-state", "", "cluster-state.json snapshot of the restore target")
	volume := fs.String("volume-name", "pgdata", "volume name")
	pvcUID := fs.String("pvc-uid", "", "PVC UID this backup came from")
	workload := fs.String("workload", "", "workload name")
	namespace := fs.String("namespace", "", "namespace")
	cluster := fs.String("cluster", "", "cluster name")
	ttl := fs.Duration("ttl", 30*24*time.Hour, "how long the evidence is good for")
	chunkSize := fs.Int64("chunk-size", 1<<20, "chunk size in bytes")
	nowFlag := fs.String("now", "", "override the clock (RFC3339)")
	jsonOut := fs.Bool("json", false, "print the capture record as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("--out is required")
	}
	rp, err := capture.Run(capture.Options{
		Src:          *src,
		Out:          *out,
		ID:           *id,
		MarkersPath:  *markers,
		ClusterState: *clusterState,
		VolumeName:   *volume,
		PVCUID:       *pvcUID,
		Workload:     *workload,
		Namespace:    *namespace,
		Cluster:      *cluster,
		TTL:          *ttl,
		ChunkSize:    *chunkSize,
		Now:          now,
	})
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(rp)
	}
	fmt.Printf("restore point %s written to %s\n", rp.ID, *out)
	for _, v := range rp.Captured.Volumes {
		fmt.Printf("  volume %-12s %d files, %d chunks, %d bytes\n", v.Name, v.Files, v.Chunks, v.Bytes)
	}
	fmt.Printf("  database        %s, backup_label starts at WAL %s\n", rp.Captured.Database.Method, rp.Captured.Database.BackupLabel.StartWALLocation)
	fmt.Printf("  WAL             %d segment(s) captured, %s to %s\n", len(rp.Captured.WAL.Segments), rp.Captured.WAL.StartLSN, rp.Captured.WAL.EndLSN)
	fmt.Printf("  expires         %s\n", rp.ExpiresAt.UTC().Format(time.RFC3339))
	return nil
}

func cmdVerify(args []string) (int, error) {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	rp := fs.String("restore-point", "", "restore point directory")
	ledgerDir := fs.String("ledger", "", "ledger directory to append the entry to")
	workDir := fs.String("workdir", "", "scratch directory for the rebuilt file tree")
	keep := fs.Bool("keep", false, "keep the rebuilt file tree for inspection")
	nowFlag := fs.String("now", "", "override the clock (RFC3339)")
	bindir := fs.String("pg-bindir", "", "directory holding pg_verifybackup and pg_controldata")
	jsonOut := fs.Bool("json", false, "print the ledger entry as JSON")
	if err := fs.Parse(args); err != nil {
		return 4, err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return 4, err
	}
	if *rp == "" {
		return 4, fmt.Errorf("--restore-point is required")
	}
	entry, err := verify.Run(verify.Options{
		RestorePointDir: *rp,
		LedgerDir:       *ledgerDir,
		WorkDir:         *workDir,
		KeepWork:        *keep,
		Now:             now,
		PGBindir:        pgBindir(*bindir),
	})
	if err != nil {
		return 4, err
	}
	if *jsonOut {
		if err := printJSON(entry); err != nil {
			return 4, err
		}
	} else {
		report.Entry(os.Stdout, entry, now)
	}
	return verify.ExitCode(entry.EffectiveVerdict(now)), nil
}

func cmdLedger(args []string) error {
	fs := flag.NewFlagSet("ledger", flag.ExitOnError)
	dir := fs.String("dir", "ledger", "ledger directory")
	nowFlag := fs.String("now", "", "override the clock (RFC3339)")
	jsonOut := fs.Bool("json", false, "print the entries as JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return err
	}
	entries, err := verify.LoadLedger(*dir)
	if err != nil {
		return err
	}
	if *jsonOut {
		return printJSON(entries)
	}
	report.Ledger(os.Stdout, entries, now)
	return nil
}

func cmdHarness(args []string) (int, error) {
	fs := flag.NewFlagSet("harness", flag.ExitOnError)
	rp := fs.String("restore-point", "", "restore point directory to plant faults into")
	workDir := fs.String("workdir", "", "scratch directory for the fault copies")
	out := fs.String("out", "", "write the harness report as JSON here")
	nowFlag := fs.String("now", "", "override the clock (RFC3339)")
	bindir := fs.String("pg-bindir", "", "directory holding pg_verifybackup and pg_controldata")
	jsonOut := fs.Bool("json", false, "print the harness report as JSON")
	markdown := fs.Bool("markdown", false, "print the README catch table")
	checkReadme := fs.String("check-readme", "", "fail if this file does not contain the current catch table")
	if err := fs.Parse(args); err != nil {
		return 4, err
	}
	now, err := parseNow(*nowFlag)
	if err != nil {
		return 4, err
	}
	if *rp == "" {
		return 4, fmt.Errorf("--restore-point is required")
	}
	rep, err := harness.Run(harness.Options{
		RestorePointDir: *rp,
		WorkDir:         *workDir,
		Out:             *out,
		Now:             now,
		PGBindir:        pgBindir(*bindir),
	})
	if err != nil {
		return 4, err
	}
	table := report.HarnessMarkdown(rep)
	switch {
	case *jsonOut:
		if err := printJSON(rep); err != nil {
			return 4, err
		}
	case *markdown:
		fmt.Print(table)
	default:
		report.Harness(os.Stdout, rep)
	}
	if *checkReadme != "" {
		body, err := os.ReadFile(*checkReadme)
		if err != nil {
			return 4, err
		}
		if !strings.Contains(normalize(string(body)), normalize(table)) {
			return 4, fmt.Errorf("%s does not contain the current catch table; regenerate it with `restoreproof harness --markdown` and paste it in. A published catch rate that drifts from the code is a false claim", *checkReadme)
		}
		fmt.Printf("\n%s matches the harness output\n", filepath.Base(*checkReadme))
	}
	if !rep.AllCaught {
		return 2, fmt.Errorf("the harness is not satisfied: %s caught, control %s", rep.CatchRate, rep.CleanVerdict)
	}
	return 0, nil
}

func printJSON(v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	os.Stdout.Write(append(b, '\n'))
	return nil
}

func normalize(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.TrimSpace(s)
}
