package verify

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/quorumops/restoreproof/internal/artifact"
	"github.com/quorumops/restoreproof/internal/model"
	"github.com/quorumops/restoreproof/internal/pgmeta"
)

// checkChunkIntegrity: is every chunk in every declared volume present and
// intact?
func (st *state) checkChunkIntegrity() (string, string, []string) {
	if len(st.vols) == 0 {
		return model.StatusUnproven, "the restore point declares no volume, so there is no artifact to check", nil
	}
	var evidence, problems []string
	for i, v := range st.vols {
		m, err := st.ensureManifest(i)
		if err != nil {
			v.chunksErr = err
			problems = append(problems, fmt.Sprintf("volume %q: the chunk manifest could not be read (%v), so this volume has no index and cannot be graded", v.ref.Name, err))
			continue
		}
		rep, err := artifact.VerifyChunks(v.storeDir, m)
		v.chunks, v.chunksErr, v.chunked = rep, err, true
		if err != nil {
			problems = append(problems, fmt.Sprintf("volume %q: chunk verification stopped with an error: %v", v.ref.Name, err))
			continue
		}
		evidence = append(evidence,
			fmt.Sprintf("volume %q: %d files, %d chunks (%d unique), %s declared", v.ref.Name, m.Totals.Files, m.Totals.Chunks, m.Totals.UniqueChunks, humanBytes(m.Totals.Bytes)),
			fmt.Sprintf("volume %q: checked %d unique chunks: %d present with matching size and SHA-256", v.ref.Name, rep.Checked, rep.OK),
		)
		if rep.Unreferenced > 0 {
			evidence = append(evidence, fmt.Sprintf("volume %q: %d blob(s) in the store are not referenced by the manifest (harmless, reported for completeness)", v.ref.Name, rep.Unreferenced))
		}
		if !rep.OK_() {
			problems = append(problems, fmt.Sprintf("volume %q: %d chunk(s) missing and %d corrupt; this volume's artifact cannot be rebuilt byte for byte", v.ref.Name, len(rep.Missing), len(rep.Corrupt)))
			evidence = append(evidence, rep.Missing...)
			evidence = append(evidence, rep.Corrupt...)
		}
	}
	if len(problems) > 0 {
		return model.StatusFail, fmt.Sprintf("%d of %d declared volume(s) could not be verified intact", len(problems), len(st.vols)), append(evidence, problems...)
	}
	return model.StatusPass, "", evidence
}

// checkAssembly: does every declared volume's chunk store rebuild its original
// file tree, and does every file hash match its manifest?
func (st *state) checkAssembly() (string, string, []string) {
	if len(st.vols) == 0 {
		return model.StatusUnproven, "the restore point declares no volume", nil
	}
	var evidence, problems, refusals []string
	files, bytes := 0, int64(0)
	for i, v := range st.vols {
		m, err := st.ensureManifest(i)
		if err != nil {
			v.assembleErr = err
			problems = append(problems, fmt.Sprintf("volume %q: no readable chunk manifest, so it was not rebuilt", v.ref.Name))
			continue
		}
		dst := st.materializedDir(i)
		rep, err := artifact.Assemble(v.storeDir, m, dst)
		v.assemble, v.assembleErr, v.assembled = rep, err, true
		if err != nil {
			problems = append(problems, fmt.Sprintf("volume %q: rebuilding the file tree failed: %v", v.ref.Name, err))
			continue
		}
		v.materialized = dst
		files += rep.Files
		bytes += rep.Bytes
		evidence = append(evidence, fmt.Sprintf("volume %q: rebuilt %d files (%s) and %d directories into a scratch directory; no server was started", v.ref.Name, rep.Files, humanBytes(rep.Bytes), rep.Dirs))
		if rep.Refused > 0 {
			refusals = append(refusals, rep.Refusals...)
			problems = append(problems, fmt.Sprintf("volume %q: the manifest names %d path(s) or symlink target(s) that would write outside the scratch directory; every one was refused and nothing outside it was written", v.ref.Name, rep.Refused))
		}
		if len(rep.Failures) > 0 {
			problems = append(problems, fmt.Sprintf("volume %q: %d file(s) did not rebuild to their recorded SHA-256", v.ref.Name, len(rep.Failures)))
			evidence = append(evidence, rep.Failures...)
		}
	}
	st.pickMaterialized()
	if len(problems) > 0 {
		return model.StatusFail, strings.Join(problems, "; "), append(append(evidence, refusals...), problems...)
	}
	evidence = append(evidence, fmt.Sprintf("all %d file(s) across %d volume(s) match the SHA-256 recorded in their chunk manifests", files, len(st.vols)))
	return model.StatusPass, "", evidence
}

// checkPGVerifyBackup: run PostgreSQL's own verifier over the rebuilt tree.
func (st *state) checkPGVerifyBackup() (string, string, []string) {
	if st.tools.PGVerifyBackup == "" {
		return model.StatusUnproven, "pg_verifybackup was not found on this host, so the file tree was not checked against the backup manifest", []string{"set --pg-bindir or RESTOREPROOF_PG_BINDIR, or put pg_verifybackup on PATH"}
	}
	if !st.dbAssembled() {
		return model.StatusUnproven, "did not run: the file tree could not be rebuilt from the chunk store", nil
	}
	manifestPath := filepath.Join(st.materialized, "backup_manifest")
	if _, err := os.Stat(manifestPath); err != nil {
		return model.StatusFail, "the backup has no backup_manifest, so there is nothing for pg_verifybackup to check against", []string{err.Error()}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, st.tools.PGVerifyBackup, "-m", manifestPath, st.materialized)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	evidence := []string{"command: " + st.tools.PGVerifyBackup + " -m <materialized>/backup_manifest <materialized>"}
	for _, line := range outputLines(stdout.String(), stderr.String()) {
		evidence = append(evidence, "  "+line)
	}
	if err != nil {
		if ctx.Err() != nil {
			return model.StatusUnproven, "pg_verifybackup timed out after 10 minutes", evidence
		}
		return model.StatusFail, "pg_verifybackup rejected the backup: " + firstLine(stderr.String(), err), evidence
	}
	evidence = append(evidence, "pg_verifybackup checks every file it lists against the CRC-32C in backup_manifest; it does not prove the cluster starts")
	return model.StatusPass, "", evidence
}

// checkConsistency: do backup_label, backup_manifest and pg_control agree?
// Artifacts that disagree are how a "backup" turns out to be two different
// backups stapled together.
func (st *state) checkConsistency() (string, string, []string) {
	if !st.dbAssembled() {
		return model.StatusUnproven, "did not run: the file tree could not be rebuilt from the chunk store", nil
	}
	st.ensureLabelAndManifest()
	st.ensureControlData()

	var evidence []string
	var problems []string

	if !st.labelOK {
		problems = append(problems, "backup_label is missing or unreadable: the artifact carries no record of when the backup started or from which WAL position")
	} else {
		evidence = append(evidence, fmt.Sprintf("backup_label: start WAL %s (file %s), checkpoint %s, method %s, from %s, started %s",
			st.label.StartWALLocation, st.label.StartWALFile, st.label.CheckpointLocation, st.label.BackupMethod, st.label.BackupFrom, st.label.StartTime))
	}
	if !st.manifestOK {
		problems = append(problems, "backup_manifest is missing or unreadable: there is no file list or WAL range to check against")
	}
	if st.cdErr != nil {
		problems = append(problems, "pg_control could not be read: "+st.cdErr.Error())
	}

	if st.labelOK && st.manifestOK && len(st.manifest.WALRanges) > 0 {
		start, err := pgmeta.ParseLSN(st.label.StartWALLocation)
		if err == nil {
			mstart, merr := pgmeta.ParseLSN(st.manifest.WALRanges[0].StartLSN)
			if merr == nil {
				if start == mstart {
					evidence = append(evidence, fmt.Sprintf("backup_label START WAL LOCATION and backup_manifest WAL-Ranges start agree at %s", st.label.StartWALLocation))
				} else {
					problems = append(problems, fmt.Sprintf("backup_label says the backup starts at WAL %s but backup_manifest says %s: these files are not from the same backup", st.label.StartWALLocation, st.manifest.WALRanges[0].StartLSN))
				}
			}
		}
		if st.label.StartTimeline != 0 && st.manifest.WALRanges[0].Timeline != 0 && st.label.StartTimeline != st.manifest.WALRanges[0].Timeline {
			problems = append(problems, fmt.Sprintf("timeline mismatch: backup_label says %d, backup_manifest says %d", st.label.StartTimeline, st.manifest.WALRanges[0].Timeline))
		}
	}

	if st.labelOK && st.cdErr == nil && st.cd != nil {
		if eqLSN(st.label.CheckpointLocation, st.cd.CheckpointLSN) {
			evidence = append(evidence, fmt.Sprintf("backup_label CHECKPOINT LOCATION and pg_control's latest checkpoint agree at %s", st.cd.CheckpointLSN))
		} else {
			problems = append(problems, fmt.Sprintf("backup_label checkpoint is %s but pg_control's latest checkpoint is %s: pg_control was written by a different checkpoint than the one this backup is built on", st.label.CheckpointLocation, st.cd.CheckpointLSN))
		}
		if st.cd.RedoLSN != "" && !eqLSN(st.label.StartWALLocation, st.cd.RedoLSN) {
			evidence = append(evidence, fmt.Sprintf("note: pg_control's redo location is %s and backup_label starts at %s (differs, which happens after a checkpoint during the backup)", st.cd.RedoLSN, st.label.StartWALLocation))
		}
		evidence = append(evidence, fmt.Sprintf("pg_control: system identifier %s, cluster state %q, timeline %d", st.cd.SystemIdentifier, st.cd.ClusterState, st.cd.Timeline))
	}

	if len(problems) > 0 {
		return model.StatusFail, strings.Join(problems, "; "), append(evidence, problems...)
	}
	return model.StatusPass, "", evidence
}

// checkSnapshotRead: read the snapshot itself. pg_control for identity and
// consistency, then the canary relation's heap pages for actual data.
func (st *state) checkSnapshotRead() (string, string, []string) {
	if !st.dbAssembled() {
		return model.StatusUnproven, "did not run: the file tree could not be rebuilt from the chunk store", nil
	}
	st.ensureControlData()
	if st.cdErr != nil {
		return model.StatusUnproven, "pg_controldata could not read pg_control, so the snapshot could not be identified", []string{st.cdErr.Error()}
	}
	evidence := []string{
		fmt.Sprintf("pg_control: system identifier %s, cluster state %q, timeline %d, checkpoint %s", st.cd.SystemIdentifier, st.cd.ClusterState, st.cd.Timeline, st.cd.CheckpointLSN),
	}
	var problems []string

	if st.markersOK && st.markers.SystemIdentifier != "" {
		if st.markers.SystemIdentifier == st.cd.SystemIdentifier {
			evidence = append(evidence, fmt.Sprintf("system identifier matches the marker taken before the backup (%s)", st.markers.SystemIdentifier))
		} else {
			problems = append(problems, fmt.Sprintf("the snapshot is from system identifier %s but the markers were taken from %s: this is a backup of a different cluster", st.cd.SystemIdentifier, st.markers.SystemIdentifier))
		}
	} else {
		evidence = append(evidence, "no system identifier marker was recorded before the backup, so cluster identity could not be compared")
	}

	canary := st.markers.Canary
	if !st.markersOK || canary.Relation == "" || canary.RelPath == "" {
		return model.StatusUnproven,
			"no canary relation was recorded before the backup, so no table contents could be checked",
			append(evidence, "without a canary, this check only reads metadata; record one with `restoreproof markers`")
	}
	relPath := filepath.Join(st.materialized, filepath.FromSlash(canary.RelPath))
	read, err := pgmeta.ReadRelation(relPath, canary.Columns)
	if err != nil {
		problems = append(problems, fmt.Sprintf("the canary relation %s (%s) could not be read out of the snapshot: %v", canary.Relation, canary.RelPath, err))
		return model.StatusFail, strings.Join(problems, "; "), append(evidence, problems...)
	}
	evidence = append(evidence,
		fmt.Sprintf("read %s from %s: %d pages, %d live tuples, %d dead or unused, no server started", canary.Relation, canary.RelPath, read.Pages, read.LiveTuples, read.DeadTuples),
	)
	if read.ChecksummedPages > 0 {
		evidence = append(evidence, fmt.Sprintf("%d page(s) carry a checksum; RestoreProof v0.1 does not verify page checksums, so that part is unproven", read.ChecksummedPages))
	}
	evidence = append(evidence, read.Notes...)

	got := model.HashRows(read.Rows)
	want := canary.Fingerprint
	if want == "" {
		want = model.HashRows(canary.Rows)
	}
	if len(read.Rows) != len(canary.Rows) {
		problems = append(problems, fmt.Sprintf("the snapshot holds %d rows in %s, the markers recorded %d", len(read.Rows), canary.Relation, len(canary.Rows)))
	} else if got != want {
		problems = append(problems, fmt.Sprintf("row contents differ from the markers (%s): recorded %s, read %s", canary.Relation, short(want), short(got)))
		for i := range read.Rows {
			if !sameRow(read.Rows[i], canary.Rows[i]) {
				problems = append(problems, fmt.Sprintf("first difference at row %d: recorded %v, read %v", i, canary.Rows[i], read.Rows[i]))
				break
			}
		}
	} else {
		evidence = append(evidence, fmt.Sprintf("all %d rows match the rows recorded before the backup (%s)", len(read.Rows), short(want)))
	}

	if len(problems) > 0 {
		return model.StatusFail, strings.Join(problems, "; "), append(evidence, problems...)
	}
	return model.StatusPass, "", evidence
}

// checkWALCoverage: is the WAL needed to reach consistency actually present,
// whole and unbroken?
func (st *state) checkWALCoverage() (string, string, []string) {
	if !st.dbAssembled() {
		return model.StatusUnproven, "did not run: the file tree could not be rebuilt from the chunk store", nil
	}
	st.ensureLabelAndManifest()
	if !st.manifestOK || len(st.manifest.WALRanges) == 0 {
		return model.StatusUnproven, "the backup manifest carries no WAL range, so the WAL requirement is unknown", nil
	}
	rng := st.manifest.WALRanges[0]
	start, err := pgmeta.ParseLSN(rng.StartLSN)
	if err != nil {
		return model.StatusUnproven, "the manifest's start LSN could not be parsed", []string{err.Error()}
	}
	end, err := pgmeta.ParseLSN(rng.EndLSN)
	if err != nil {
		return model.StatusUnproven, "the manifest's end LSN could not be parsed", []string{err.Error()}
	}
	st.ensureControlData()
	segSize := pgmeta.SegmentSizeFromControl(st.cd)
	timeline := rng.Timeline
	if timeline == 0 && st.labelOK {
		timeline = st.label.StartTimeline
	}
	if timeline == 0 {
		timeline = 1
	}

	required := pgmeta.SegmentsForRange(timeline, start, end, segSize)
	walDir := filepath.Join(st.materialized, "pg_wal")
	var evidence []string
	var problems []string
	present := 0
	for _, seg := range required {
		path := filepath.Join(walDir, seg)
		info, err := os.Stat(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("WAL segment %s is missing; recovery needs WAL from %s to %s on timeline %d", seg, rng.StartLSN, rng.EndLSN, timeline))
			continue
		}
		if info.Size() != segSize {
			problems = append(problems, fmt.Sprintf("WAL segment %s is %d bytes, expected %d: the capture stopped early and this segment cannot be replayed to its end", seg, info.Size(), segSize))
			continue
		}
		present++
	}
	evidence = append(evidence, fmt.Sprintf("manifest requires WAL %s to %s on timeline %d: %d segment(s), %s each",
		rng.StartLSN, rng.EndLSN, timeline, len(required), humanBytes(segSize)))
	evidence = append(evidence, fmt.Sprintf("%d of %d required segment(s) present at full size in pg_wal", present, len(required)))
	if len(st.rp.Captured.WAL.Segments) > 0 {
		evidence = append(evidence, fmt.Sprintf("capture recorded %d WAL segment(s): %s", len(st.rp.Captured.WAL.Segments), strings.Join(st.rp.Captured.WAL.Segments, ", ")))
	}
	if len(problems) > 0 {
		return model.StatusFail, fmt.Sprintf("%d WAL problem(s): the backup cannot reach a consistent point from the WAL it carries", len(problems)), append(evidence, problems...)
	}
	return model.StatusPass, "", evidence
}

// checkIdentity: is every declared volume the artifact the capture record says
// it is?
func (st *state) checkIdentity() (string, string, []string) {
	if len(st.vols) == 0 {
		return model.StatusUnproven, "the restore point declares no volume", nil
	}
	var evidence, problems, gaps []string
	for i, v := range st.vols {
		m, err := st.ensureManifest(i)
		if err != nil {
			problems = append(problems, fmt.Sprintf("volume %q: the chunk manifest could not be read, so its identity could not be checked: %v", v.ref.Name, err))
			continue
		}
		name, pvcUID, workload := artifact.Identity(m)
		evidence = append(evidence,
			fmt.Sprintf("volume %q: artifact says volume %q, PVC UID %q, workload %q", v.ref.Name, name, pvcUID, workload),
			fmt.Sprintf("volume %q: capture record says volume %q, PVC UID %q", v.ref.Name, v.ref.Name, v.ref.PVCUID),
		)
		if name != v.ref.Name {
			problems = append(problems, fmt.Sprintf("volume %q: volume name mismatch: artifact is %q, capture record expects %q", v.ref.Name, name, v.ref.Name))
		}
		if pvcUID == "" || v.ref.PVCUID == "" {
			gaps = append(gaps, fmt.Sprintf("volume %q: no PVC UID recorded on one side, so a volume swap cannot be ruled out", v.ref.Name))
		} else if pvcUID != v.ref.PVCUID {
			problems = append(problems, fmt.Sprintf("volume %q: PVC UID mismatch: artifact holds %s, capture record expects %s: this is another volume's backup", v.ref.Name, pvcUID, v.ref.PVCUID))
		}
		wantWorkload := v.ref.Workload
		if wantWorkload == "" {
			wantWorkload = st.rp.Source.Workload
		}
		if workload != "" && wantWorkload != "" && workload != wantWorkload {
			problems = append(problems, fmt.Sprintf("volume %q: workload mismatch: artifact is %q, capture record expects %q", v.ref.Name, workload, wantWorkload))
		}
	}
	// The markers were taken from the live cluster before the backup. One of the
	// declared volumes must be the volume they saw.
	if st.markersOK && st.markers.Source.PVCUID != "" {
		matched := false
		for i := range st.vols {
			if m, err := st.ensureManifest(i); err == nil {
				if _, uid, _ := artifact.Identity(m); uid == st.markers.Source.PVCUID {
					matched = true
					break
				}
			}
		}
		if !matched {
			problems = append(problems, fmt.Sprintf("PVC UID mismatch against the pre-backup markers: markers saw %s, and no declared volume's artifact carries it", st.markers.Source.PVCUID))
		}
	}

	if len(problems) > 0 {
		return model.StatusFail, strings.Join(problems, "; "), append(evidence, problems...)
	}
	if len(gaps) > 0 {
		return model.StatusUnproven, strings.Join(gaps, "; "), append(evidence, gaps...)
	}
	evidence = append(evidence, fmt.Sprintf("all %d volume(s) match the capture record and the pre-backup markers", len(st.vols)))
	return model.StatusPass, "", evidence
}

// checkTargetExists: does the place this backup would be restored into still
// exist, as of the cluster state snapshot RestoreProof was given?
func (st *state) checkTargetExists() (string, string, []string) {
	if st.clusterErr != nil {
		return model.StatusUnproven, "no usable cluster state snapshot, so the restore target was not checked", []string{st.clusterErr.Error()}
	}
	cs := st.clusterState
	if cs == nil {
		return model.StatusUnproven, "no cluster state snapshot, so the restore target was not checked", nil
	}
	evidence := []string{fmt.Sprintf("cluster state snapshot taken %s (%d namespaces, %d workloads, %d PVCs)",
		cs.CapturedAt.UTC().Format(time.RFC3339), len(cs.Namespaces), len(cs.Workloads), len(cs.PVCs))}

	if age := st.opts.Now.Sub(cs.CapturedAt); age > st.opts.ClusterStateMaxAge {
		return model.StatusUnproven,
			fmt.Sprintf("the cluster state snapshot is %s old (limit %s), so it cannot speak for the target now", age.Round(time.Minute), st.opts.ClusterStateMaxAge),
			append(evidence, "re-capture the cluster state with scripts/cluster-state.sh and verify again")
	}

	ns := st.rp.Source.Namespace
	workload := st.rp.Source.Workload
	if ns == "" {
		return model.StatusUnproven, "the capture record names no namespace, so there is no target to check", evidence
	}
	var problems []string
	found := false
	for _, n := range cs.Namespaces {
		if n == ns {
			found = true
			break
		}
	}
	if !found {
		problems = append(problems, fmt.Sprintf("namespace %q does not exist in the cluster state: restoring into it would fail or land somewhere unintended", ns))
	} else {
		evidence = append(evidence, fmt.Sprintf("namespace %q exists", ns))
	}
	if workload != "" {
		foundWorkload := false
		for _, w := range cs.Workloads {
			if w.Namespace == ns && w.Name == workload {
				foundWorkload = true
				break
			}
		}
		if !foundWorkload {
			problems = append(problems, fmt.Sprintf("workload %q is not present in namespace %q", workload, ns))
		} else {
			evidence = append(evidence, fmt.Sprintf("workload %q is present in namespace %q", workload, ns))
		}
	}
	if st.rp.Source.PVCUID != "" {
		foundPVC := false
		for _, p := range cs.PVCs {
			if p.Namespace == ns && p.UID == st.rp.Source.PVCUID {
				foundPVC = true
				evidence = append(evidence, fmt.Sprintf("PVC %q (UID %s) is present, phase %q", p.Name, p.UID, p.Phase))
				break
			}
		}
		if !foundPVC {
			problems = append(problems, fmt.Sprintf("no PVC in namespace %q carries UID %s: the volume this backup came from is gone or was replaced", ns, st.rp.Source.PVCUID))
		}
	}
	if len(problems) > 0 {
		return model.StatusFail, strings.Join(problems, "; "), append(evidence, problems...)
	}
	return model.StatusPass, "", evidence
}

// checkCoverage: the map of what the restore point actually contains, and
// whether anything expected is missing from it.
func (st *state) checkCoverage() (string, string, []string) {
	var problems []string
	var evidence []string
	var ungraded []string

	for i, v := range st.vols {
		status := "unproven"
		detail := ""
		if m, err := st.ensureManifest(i); err != nil {
			detail = fmt.Sprintf("not graded: no readable chunk store (%v)", err)
		} else if !v.graded() {
			detail = "not graded: its chunks or its rebuilt tree did not pass"
		} else {
			status = "covered"
			detail = fmt.Sprintf("%d files, %s in the chunk store, rebuilt and verified", m.Totals.Files, humanBytes(m.Totals.Bytes))
		}
		st.addCoverage("volume:"+v.ref.Name, "volume", status, detail)
		evidence = append(evidence, fmt.Sprintf("volume:%s %s (%s)", v.ref.Name, status, detail))
		if status != "covered" {
			ungraded = append(ungraded, fmt.Sprintf("volume %q: %s", v.ref.Name, detail))
		}
	}
	if len(st.vols) == 0 {
		problems = append(problems, "the capture record lists no volumes")
		st.addCoverage("volume:*", "volume", "missing", "no volumes recorded")
	}

	dbStatus := "missing"
	dbDetail := "no backup_label, so there is no database capture to speak of"
	if st.labelOK {
		dbStatus = "covered"
		dbDetail = fmt.Sprintf("%s backup taken with %s at %s", st.rp.Captured.Database.Engine, st.label.BackupMethod, st.label.StartTime)
	}
	st.addCoverage("database:"+st.rp.Captured.Database.Engine, "database", dbStatus, dbDetail)
	evidence = append(evidence, fmt.Sprintf("database:%s %s (%s)", st.rp.Captured.Database.Engine, dbStatus, dbDetail))
	if dbStatus != "covered" {
		problems = append(problems, "the database capture has no backup_label")
	}

	walStatus := "missing"
	walDetail := "no WAL captured: this backup cannot be replayed to a consistent point"
	if st.manifestOK && len(st.manifest.WALRanges) > 0 {
		walStatus = "covered"
		walDetail = fmt.Sprintf("WAL %s to %s on timeline %d", st.manifest.WALRanges[0].StartLSN, st.manifest.WALRanges[0].EndLSN, st.manifest.WALRanges[0].Timeline)
	}
	st.addCoverage("wal:"+fmt.Sprintf("%d", st.rp.Captured.WAL.Timeline), "wal", walStatus, walDetail)
	evidence = append(evidence, fmt.Sprintf("wal %s (%s)", walStatus, walDetail))
	if walStatus != "covered" {
		problems = append(problems, "no WAL range is recorded, so point-in-time recovery is not covered")
	}

	canaryStatus := "missing"
	canaryDetail := "no canary relation recorded before the backup"
	if st.markersOK && st.markers.Canary.Relation != "" {
		canaryStatus = "covered"
		canaryDetail = fmt.Sprintf("%s with %d row(s) recorded", st.markers.Canary.Relation, len(st.markers.Canary.Rows))
	}
	st.addCoverage("canary:"+st.markers.Canary.Relation, "canary", canaryStatus, canaryDetail)
	evidence = append(evidence, fmt.Sprintf("canary %s (%s)", canaryStatus, canaryDetail))
	if canaryStatus != "covered" {
		problems = append(problems, "no canary relation was recorded, so table contents cannot be checked")
	}

	expiryStatus := "covered"
	expiryDetail := "expires " + st.rp.ExpiresAt.UTC().Format(time.RFC3339)
	if st.rp.ExpiresAt.IsZero() {
		expiryStatus = "missing"
		expiryDetail = "the capture record declares no expiry, so a verdict from it could never go stale"
		problems = append(problems, "no expiry declared on the restore point")
	}
	st.addCoverage("expiry", "expiry", expiryStatus, expiryDetail)
	evidence = append(evidence, fmt.Sprintf("expiry %s (%s)", expiryStatus, expiryDetail))

	if len(problems) > 0 {
		return model.StatusFail, strings.Join(problems, "; "), evidence
	}
	if len(ungraded) > 0 {
		return model.StatusUnproven,
			fmt.Sprintf("%d of %d declared volume(s) could not be graded: %s. A volume nobody graded is UNPROVEN, never covered", len(ungraded), len(st.vols), strings.Join(ungraded, "; ")),
			evidence
	}
	return model.StatusPass, "", evidence
}

func (st *state) ensureControlData() {
	if st.cd != nil || st.cdErr != nil {
		return
	}
	if st.tools.PGControlData == "" {
		st.cdErr = fmt.Errorf("pg_controldata was not found on this host")
		return
	}
	cd, err := pgmeta.ReadControlData(st.tools.PGControlData, st.materialized)
	st.cd = cd
	st.cdErr = err
}

func (st *state) ensureLabelAndManifest() {
	if !st.labelOK {
		bl, err := pgmeta.ParseBackupLabel(filepath.Join(st.materialized, "backup_label"))
		if err == nil {
			st.label = bl
			st.labelOK = true
		}
	}
	if !st.manifestOK {
		m, err := pgmeta.ParseManifest(filepath.Join(st.materialized, "backup_manifest"))
		if err == nil {
			st.manifest = m
			st.manifestOK = true
		}
	}
}

func outputLines(streams ...string) []string {
	var out []string
	for _, s := range streams {
		for _, line := range strings.Split(s, "\n") {
			line = strings.TrimRight(line, "\r")
			if strings.TrimSpace(line) == "" {
				continue
			}
			out = append(out, line)
		}
	}
	return out
}

func firstLine(s string, fallback error) string {
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			return strings.TrimSpace(line)
		}
	}
	if fallback != nil {
		return fallback.Error()
	}
	return ""
}

func eqLSN(a, b string) bool {
	av, aerr := pgmeta.ParseLSN(a)
	bv, berr := pgmeta.ParseLSN(b)
	if aerr != nil || berr != nil {
		return strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	return av == bv
}

func sameRow(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func short(s string) string {
	if len(s) > 16 {
		return s[:16] + "..."
	}
	return s
}

func humanBytes(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
