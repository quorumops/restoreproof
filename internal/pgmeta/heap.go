package pgmeta

import (
	"encoding/binary"
	"fmt"
	"os"

	"github.com/quorumops/restoreproof/internal/model"
)

// PostgreSQL page layout constants. These are wire-format facts, stable across
// major versions for the layouts used here.
const (
	BlockSize      = 8192
	PageHeaderSize = 24
	SizeOfItemID   = 4

	// ItemIdData.lp_flags
	lpUnused   = 0
	lpNormal   = 1
	lpRedirect = 2
	lpDead     = 3

	// t_infomask bits used here.
	heapHasNull     = 0x0001
	heapHasVarWidth = 0x0002
	heapXminInvalid = 0x0200
	heapXmaxInvalid = 0x0800
	heapXmaxIsMulti = 0x1000

	// TupleHeaderData layout.
	tupleHeaderSize = 23
)

// NullSentinel is how a NULL column value is represented on both sides of the
// comparison: markers read from SQL, and rows read out of the snapshot.
const NullSentinel = model.NullSentinel

// RelationRead is what a no-server read of one relation produced.
type RelationRead struct {
	Rows             [][]string
	Pages            int
	LiveTuples       int
	DeadTuples       int
	ChecksummedPages int
	Notes            []string
}

// ReadRelation reads the rows of one relation straight out of its heap file.
//
// This is the check that proves the snapshot holds the data, not just files
// that hash correctly: it walks page headers, item pointers and tuple headers
// and decodes column values. It supports the small set of column types a canary
// table needs. Anything else is reported as unsupported rather than guessed at,
// and the caller turns that into UNPROVEN.
func ReadRelation(basePath string, cols []model.CanaryColumn) (*RelationRead, error) {
	read := &RelationRead{}
	if len(cols) == 0 {
		return read, fmt.Errorf("no columns declared for relation")
	}
	for _, c := range cols {
		if _, _, err := typeAlign(c.Type); err != nil {
			return read, fmt.Errorf("unsupported column type %q for %s", c.Type, c.Name)
		}
	}
	pageNo := 0
	for {
		path := basePath
		if pageNo > 0 {
			// Segments of a large relation are named .1, .2, ...
			path = fmt.Sprintf("%s.%d", basePath, pageNo)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			if pageNo > 0 {
				break
			}
			return read, err
		}
		if len(data)%BlockSize != 0 {
			read.Notes = append(read.Notes, fmt.Sprintf("%s: size %d is not a multiple of %d", path, len(data), BlockSize))
		}
		for off := 0; off+BlockSize <= len(data); off += BlockSize {
			page := data[off : off+BlockSize]
			if err := readPage(read, page, cols); err != nil {
				return read, fmt.Errorf("page %d: %w", read.Pages, err)
			}
			read.Pages++
		}
		pageNo++
	}
	return read, nil
}

func readPage(read *RelationRead, page []byte, cols []model.CanaryColumn) error {
	lower := int(binary.LittleEndian.Uint16(page[12:14]))
	upper := int(binary.LittleEndian.Uint16(page[14:16]))
	checksum := binary.LittleEndian.Uint16(page[8:10])
	if checksum != 0 {
		read.ChecksummedPages++
	}
	if lower < PageHeaderSize || lower > BlockSize || upper < lower || upper > BlockSize {
		return fmt.Errorf("page header out of bounds: lower=%d upper=%d", lower, upper)
	}
	nItems := (lower - PageHeaderSize) / SizeOfItemID
	for i := 0; i < nItems; i++ {
		raw := binary.LittleEndian.Uint32(page[PageHeaderSize+i*SizeOfItemID:])
		lpOff := int(raw & 0x7FFF)
		lpFlags := int((raw >> 15) & 0x03)
		lpLen := int((raw >> 17) & 0x7FFF)
		switch lpFlags {
		case lpNormal:
			if lpOff+lpLen > BlockSize || lpLen < tupleHeaderSize {
				return fmt.Errorf("item %d points outside the page (off=%d len=%d)", i, lpOff, lpLen)
			}
			values, live, err := decodeTuple(page[lpOff:lpOff+lpLen], cols)
			if err != nil {
				return fmt.Errorf("item %d: %w", i, err)
			}
			if live {
				read.LiveTuples++
				read.Rows = append(read.Rows, values)
			} else {
				read.DeadTuples++
			}
		case lpRedirect:
			// HOT redirect: the tuple lives elsewhere on the page.
			continue
		default:
			read.DeadTuples++
		}
	}
	return nil
}

func decodeTuple(tuple []byte, cols []model.CanaryColumn) ([]string, bool, error) {
	xmax := binary.LittleEndian.Uint32(tuple[4:8])
	infomask := binary.LittleEndian.Uint16(tuple[20:22])
	hoff := int(tuple[22])
	if hoff < tupleHeaderSize || hoff > len(tuple) {
		return nil, false, fmt.Errorf("bad t_hoff %d", hoff)
	}
	if infomask&heapXminInvalid != 0 {
		return nil, false, nil // aborted insert
	}
	live := xmax == 0 || infomask&heapXmaxInvalid != 0 || infomask&heapXmaxIsMulti != 0
	if !live {
		return nil, false, nil
	}

	var nullBits []byte
	if infomask&heapHasNull != 0 {
		n := (len(cols) + 7) / 8
		if tupleHeaderSize+n > len(tuple) {
			return nil, false, fmt.Errorf("null bitmap out of bounds")
		}
		nullBits = tuple[tupleHeaderSize : tupleHeaderSize+n]
	}

	values := make([]string, len(cols))
	off := hoff
	for i, c := range cols {
		if nullBits != nil && nullBits[i/8]&(1<<(uint(i)%8)) != 0 {
			values[i] = NullSentinel
			continue
		}
		align, size, err := typeAlign(c.Type)
		if err != nil {
			return nil, false, err
		}
		off = alignUp(off, align)
		if off > len(tuple) {
			return nil, false, fmt.Errorf("column %s starts past the tuple", c.Name)
		}
		if size > 0 {
			if off+size > len(tuple) {
				return nil, false, fmt.Errorf("column %s runs past the tuple", c.Name)
			}
			values[i] = formatFixed(c.Type, tuple[off:off+size])
			off += size
			continue
		}
		value, consumed, err := readVarlena(tuple[off:])
		if err != nil {
			return nil, false, fmt.Errorf("column %s: %w", c.Name, err)
		}
		values[i] = value
		off += consumed
	}
	return values, true, nil
}

// typeAlign returns the alignment and fixed width for a supported column type.
// Width 0 means variable length.
func typeAlign(typ string) (align int, size int, err error) {
	switch typ {
	case "bool":
		return 1, 1, nil
	case "int2", "smallint":
		return 2, 2, nil
	case "int4", "integer", "int":
		return 4, 4, nil
	case "int8", "bigint":
		return 8, 8, nil
	case "text", "varchar", "character varying", "bpchar", "char":
		return 1, 0, nil
	}
	return 0, 0, fmt.Errorf("unsupported type %q", typ)
}

func formatFixed(typ string, b []byte) string {
	switch typ {
	case "bool":
		if b[0] != 0 {
			return "t"
		}
		return "f"
	case "int2":
		return fmt.Sprintf("%d", int16(binary.LittleEndian.Uint16(b)))
	case "int4", "integer", "int":
		return fmt.Sprintf("%d", int32(binary.LittleEndian.Uint32(b)))
	case "int8", "bigint":
		return fmt.Sprintf("%d", int64(binary.LittleEndian.Uint64(b)))
	}
	return ""
}

// readVarlena decodes a varlena value and returns it with its total length.
// External (TOAST pointer) and compressed values are refused: reading those
// needs the toast relation and a decompressor, and pretending otherwise would
// turn a gap into a green tick.
func readVarlena(b []byte) (string, int, error) {
	if len(b) == 0 {
		return "", 0, fmt.Errorf("varlena past end of tuple")
	}
	if b[0]&0x01 == 0x01 {
		if b[0] == 0x01 {
			return "", 0, fmt.Errorf("column is an external TOAST pointer; RestoreProof v0.1 does not read TOAST")
		}
		total := int((b[0] >> 1) & 0x7F)
		if total < 1 || total > len(b) {
			return "", 0, fmt.Errorf("bad 1-byte varlena header")
		}
		return string(b[1:total]), total, nil
	}
	if len(b) < 4 {
		return "", 0, fmt.Errorf("truncated 4-byte varlena header")
	}
	hdr := binary.LittleEndian.Uint32(b[:4])
	if b[0]&0x02 == 0x02 {
		return "", 0, fmt.Errorf("column is compressed; RestoreProof v0.1 does not decompress")
	}
	total := int(hdr >> 2)
	if total < 4 || total > len(b) {
		return "", 0, fmt.Errorf("bad 4-byte varlena header")
	}
	return string(b[4:total]), total, nil
}

func alignUp(off, align int) int {
	if align <= 1 {
		return off
	}
	return (off + align - 1) &^ (align - 1)
}
