package pgmeta

import (
	"fmt"
	"strconv"
	"strings"
)

// ParseLSN turns "0/2000028" into a byte offset.
func ParseLSN(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	hi, lo, ok := strings.Cut(s, "/")
	if !ok {
		return 0, fmt.Errorf("bad LSN %q", s)
	}
	h, err := strconv.ParseUint(hi, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("bad LSN %q: %w", s, err)
	}
	l, err := strconv.ParseUint(lo, 16, 32)
	if err != nil {
		return 0, fmt.Errorf("bad LSN %q: %w", s, err)
	}
	return h<<32 | l, nil
}

// FormatLSN renders an LSN the way PostgreSQL does.
func FormatLSN(v uint64) string {
	return fmt.Sprintf("%X/%X", v>>32, v&0xFFFFFFFF)
}

// SegmentName is the WAL file name that contains lsn.
func SegmentName(timeline int, lsn uint64, segSize int64) string {
	if segSize <= 0 {
		segSize = 16 << 20
	}
	segNo := lsn / uint64(segSize)
	perLog := uint64(0x100000000) / uint64(segSize)
	return fmt.Sprintf("%08X%08X%08X", timeline, segNo/perLog, segNo%perLog)
}

// SegmentsForRange lists every WAL segment needed to cover [start, end].
func SegmentsForRange(timeline int, start, end uint64, segSize int64) []string {
	if segSize <= 0 {
		segSize = 16 << 20
	}
	if end < start {
		start, end = end, start
	}
	first := start / uint64(segSize)
	last := end / uint64(segSize)
	out := make([]string, 0, last-first+1)
	for seg := first; seg <= last; seg++ {
		out = append(out, SegmentName(timeline, seg*uint64(segSize), segSize))
	}
	return out
}

// ParseWALSegmentName checks a file name and returns its timeline and segment.
func ParseWALSegmentName(name string) (timeline int, ok bool) {
	if len(name) != 24 {
		return 0, false
	}
	t, err := strconv.ParseUint(name[:8], 16, 32)
	if err != nil {
		return 0, false
	}
	if _, err := strconv.ParseUint(name[8:], 16, 64); err != nil {
		return 0, false
	}
	return int(t), true
}

// SegmentSizeFromControl reads "Bytes per WAL segment" out of pg_controldata.
func SegmentSizeFromControl(cd *ControlData) int64 {
	if cd == nil {
		return 16 << 20
	}
	if v, ok := cd.Raw["Bytes per WAL segment"]; ok {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n > 0 {
			return n
		}
	}
	return 16 << 20
}
