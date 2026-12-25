package capture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/model"
)

// MarkerOptions controls the pre-backup marker capture.
type MarkerOptions struct {
	Conn    string
	PsqlBin string
	Canary  string
	Out     string
	Source  model.Source
	Now     time.Time
}

// CaptureMarkers records what the source cluster looks like before the backup
// runs: identity, WAL position, and the exact contents of a canary table.
//
// The markers are the outside view of the backup. They are written before the
// backup exists and kept outside its trust domain, so a backup cannot vouch for
// itself.
//
// Everything here is a read. The session is opened read-only, so a mistake in a
// query cannot change the source cluster.
func CaptureMarkers(o MarkerOptions) (*model.Markers, error) {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.Canary == "" {
		o.Canary = "public.restoreproof_canary"
	}
	if o.PsqlBin == "" {
		bin, err := exec.LookPath("psql")
		if err != nil {
			return nil, fmt.Errorf("psql not found: markers need a client to read the source cluster: %w", err)
		}
		o.PsqlBin = bin
	}

	m := &model.Markers{
		Schema:     model.SchemaMarkers,
		CapturedAt: o.Now,
		Source:     o.Source,
	}

	sysID, err := psqlScalar(o, "SELECT system_identifier FROM pg_control_system()")
	if err != nil {
		return nil, fmt.Errorf("read system identifier: %w", err)
	}
	m.SystemIdentifier = sysID

	timeline, err := psqlScalar(o, "SELECT timeline_id FROM pg_control_checkpoint()")
	if err != nil {
		return nil, fmt.Errorf("read timeline: %w", err)
	}
	m.Timeline, _ = strconv.Atoi(timeline)

	version, err := psqlScalar(o, "SELECT current_setting('server_version')")
	if err != nil {
		return nil, fmt.Errorf("read server version: %w", err)
	}
	m.ServerVersion = version
	m.Source.Version = version

	if lsn, err := psqlScalar(o, "SELECT pg_current_wal_lsn()"); err == nil {
		m.WALPosition = lsn
	}

	canary := model.Canary{Relation: o.Canary}
	relPath, err := psqlScalar(o, fmt.Sprintf("SELECT pg_relation_filepath('%s')", o.Canary))
	if err != nil {
		return nil, fmt.Errorf("canary relation %s: %w (create it before capturing markers, or pass --canary)", o.Canary, err)
	}
	canary.RelPath = relPath

	cols, err := psqlColumns(o, o.Canary)
	if err != nil {
		return nil, err
	}
	canary.Columns = cols
	canary.OrderBy = cols[0].Name

	rows, err := psqlRows(o, o.Canary, cols)
	if err != nil {
		return nil, err
	}
	canary.Rows = rows
	canary.Fingerprint = model.HashRows(rows)
	m.Canary = canary

	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	if o.Out != "" {
		if err := os.WriteFile(o.Out, append(b, '\n'), 0o644); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func psqlColumns(o MarkerOptions, relation string) ([]model.CanaryColumn, error) {
	q := fmt.Sprintf(`SELECT a.attname || '|' || format_type(a.atttypid, a.atttypmod)
FROM pg_attribute a
WHERE a.attrelid = '%s'::regclass AND a.attnum > 0 AND NOT a.attisdropped
ORDER BY a.attnum`, relation)
	out, err := psqlQuery(o, q)
	if err != nil {
		return nil, fmt.Errorf("read columns of %s: %w", relation, err)
	}
	var cols []model.CanaryColumn
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, typ, ok := strings.Cut(line, "|")
		if !ok {
			continue
		}
		cols = append(cols, model.CanaryColumn{Name: name, Type: mapType(typ)})
	}
	if len(cols) == 0 {
		return nil, fmt.Errorf("relation %s has no readable columns", relation)
	}
	return cols, nil
}

// mapType keeps the storage type RestoreProof decodes against. Unknown types
// keep their SQL name, and the snapshot read refuses them rather than guessing.
func mapType(sqlType string) string {
	switch sqlType {
	case "integer":
		return "int4"
	case "smallint":
		return "int2"
	case "bigint":
		return "int8"
	case "boolean":
		return "bool"
	case "text", "character varying", "character":
		return "text"
	}
	return sqlType
}

func psqlRows(o MarkerOptions, relation string, cols []model.CanaryColumn) ([][]string, error) {
	names := make([]string, len(cols))
	for i, c := range cols {
		names[i] = quoteIdent(c.Name)
	}
	list := strings.Join(names, ", ")
	q := fmt.Sprintf("SELECT json_agg(json_build_array(%s)) FROM (SELECT %s FROM %s ORDER BY %s) s",
		list, list, relation, names[0])
	out, err := psqlQuery(o, q)
	if err != nil {
		return nil, fmt.Errorf("read rows of %s: %w", relation, err)
	}
	out = strings.TrimSpace(out)
	if out == "" || out == "null" {
		return [][]string{}, nil
	}
	var raw [][]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil {
		return nil, fmt.Errorf("parse rows of %s: %w", relation, err)
	}
	return model.NormalizeRows(raw), nil
}

func psqlScalar(o MarkerOptions, sql string) (string, error) {
	out, err := psqlQuery(o, sql)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(out), nil
}

// psqlQuery runs one read-only query. PGOPTIONS puts the session in read-only
// mode, so even a mistake cannot write to the source cluster.
func psqlQuery(o MarkerOptions, sql string) (string, error) {
	args := []string{"-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1"}
	if o.Conn != "" {
		args = append(args, "-d", o.Conn)
	}
	args = append(args, "-c", sql)
	cmd := exec.Command(o.PsqlBin, args...)
	cmd.Env = append(os.Environ(),
		"PGOPTIONS=-c default_transaction_read_only=on",
		"PGCONNECT_TIMEOUT=15",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return "", fmt.Errorf("%s", msg)
	}
	return stdout.String(), nil
}

func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}
