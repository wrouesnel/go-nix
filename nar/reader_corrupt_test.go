package nar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// readAllNAR reads a whole NAR, returning the first error
// (nil if it reached io.EOF cleanly).
func readAllNAR(data []byte) error {
	nr := NewReader(bytes.NewReader(data))
	for {
		_, err := nr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := io.Copy(io.Discard, nr); err != nil {
			return err
		}
	}
}

func validNARs(t *testing.T) map[string][]byte {
	t.Helper()
	nars := make(map[string][]byte)
	for _, test := range narTests {
		if test.err {
			continue
		}
		data, err := os.ReadFile(filepath.Join("testdata", test.dataFile))
		if err != nil {
			t.Fatal(err)
		}
		if err := readAllNAR(data); err != nil {
			t.Fatalf("%s: %v", test.dataFile, err)
		}
		nars[test.dataFile] = data
	}
	return nars
}

// narString is a length-prefixed string in a NAR.
type narString struct {
	off   int // offset of the length field
	value []byte
}

// tokenize splits a NAR into its length-prefixed strings.
// File contents count as one string.
func tokenize(t *testing.T, data []byte) []narString {
	t.Helper()
	var toks []narString
	for off := 0; off < len(data); {
		n := int(binary.LittleEndian.Uint64(data[off:]))
		toks = append(toks, narString{off: off, value: data[off+8 : off+8+n]})
		off += 8 + PadStringSize(n)
	}
	return toks
}

var structuralTokens = map[string]bool{
	Magic: true, "(": true, ")": true, TypeToken: true, TypeRegular: true, TypeDirectory: true,
	TypeSymlink: true, EntryToken: true, NameToken: true, NodeToken: true, ContentsToken: true,
	TargetToken: true, ExecutableToken: true,
}

// cutPoints returns the offsets at which to cut a NAR in tests:
// every offset for small NARs; for large ones, the offsets around
// every string boundary and a sample of offsets inside file contents.
func cutPoints(t *testing.T, data []byte) []int {
	if len(data) <= 4096 {
		points := make([]int, len(data))
		for i := range points {
			points[i] = i
		}
		return points
	}
	seen := make(map[int]bool)
	var points []int
	add := func(n int) {
		if n >= 0 && n < len(data) && !seen[n] {
			seen[n] = true
			points = append(points, n)
		}
	}
	for _, tok := range tokenize(t, data) {
		for d := -1; d <= 9; d++ {
			add(tok.off + d)
		}
		end := tok.off + 8 + PadStringSize(len(tok.value))
		for d := -8; d <= 0; d++ {
			add(end + d)
		}
	}
	for n := 0; n < len(data); n += 997 {
		add(n)
	}
	return points
}

func TestReaderTruncated(t *testing.T) {
	// Every proper prefix of a valid NAR is invalid.
	for name, data := range validNARs(t) {
		for _, n := range cutPoints(t, data) {
			if err := readAllNAR(data[:n]); err == nil {
				t.Errorf("%s truncated to %d of %d bytes: read without error", name, n, len(data))
			}
		}
	}
}

func TestReaderCorruptTokens(t *testing.T) {
	for name, data := range validNARs(t) {
		for _, tok := range tokenize(t, data) {
			if !structuralTokens[string(tok.value)] {
				continue
			}
			// Changing a byte of a structural token must be detected.
			for i := range tok.value {
				corrupt := bytes.Clone(data)
				corrupt[tok.off+8+i] ^= 0x20
				if err := readAllNAR(corrupt); err == nil {
					t.Errorf("%s: token %q at %d with byte %d flipped: read without error", name, tok.value, tok.off, i)
				}
			}
			// So must changing its length.
			for _, delta := range []int64{-1, 1, 1 << 20, 1 << 62} {
				corrupt := bytes.Clone(data)
				binary.LittleEndian.PutUint64(corrupt[tok.off:], uint64(int64(len(tok.value))+delta))
				if err := readAllNAR(corrupt); err == nil {
					t.Errorf("%s: token %q at %d with length %+d: read without error", name, tok.value, tok.off, delta)
				}
			}
		}
	}
}

func TestReaderNonZeroPadding(t *testing.T) {
	for name, data := range validNARs(t) {
		for _, tok := range tokenize(t, data) {
			padStart := tok.off + 8 + len(tok.value)
			padEnd := tok.off + 8 + PadStringSize(len(tok.value))
			for i := padStart; i < padEnd; i++ {
				corrupt := bytes.Clone(data)
				corrupt[i] = 1
				if err := readAllNAR(corrupt); err == nil {
					t.Errorf("%s: padding byte %d after %q set: read without error", name, i, tok.value)
				}
			}
		}
	}
}

func TestReaderSpecificErrors(t *testing.T) {
	// Builders for hand-made NARs.
	str := func(s string) []byte {
		b := binary.LittleEndian.AppendUint64(nil, uint64(len(s)))
		b = append(b, s...)
		return append(b, make([]byte, PadStringSize(len(s))-len(s))...)
	}
	cat := func(parts ...string) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, str(p)...)
		}
		return b
	}
	sizeAndContents := func(size uint64, contents string) []byte {
		b := binary.LittleEndian.AppendUint64(nil, size)
		b = append(b, contents...)
		return append(b, make([]byte, PadStringSize(len(contents))-len(contents))...)
	}
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	entry := func(name string, node ...[]byte) []byte {
		return join(cat("entry", "(", "name", name, "node"), join(node...), cat(")"))
	}
	file := cat("(", "type", "regular", "contents")
	file = join(file, sizeAndContents(1, "x"), cat(")"))
	dir := func(entries ...[]byte) []byte {
		return join(cat("(", "type", "directory"), join(entries...), cat(")"))
	}

	valid := join(cat(Magic), dir(entry("a", file)))
	if err := readAllNAR(valid); err != nil {
		t.Fatalf("hand-made NAR invalid: %v", err)
	}

	tests := map[string][]byte{
		"Empty":           nil,
		"WrongMagic":      join(cat("nix-archive-2"), file),
		"BadNodeType":     join(cat(Magic, "(", "type", "fifo")),
		"BadRegularToken": join(cat(Magic, "(", "type", "regular", "size")),
		"ExecutableNotEmpty": join(cat(Magic, "(", "type", "regular", "executable", "yes", "contents"),
			sizeAndContents(1, "x"), cat(")")),
		"ExecutableNoContents": join(cat(Magic, "(", "type", "regular", "executable", "", "target"),
			sizeAndContents(1, "x"), cat(")")),
		"HugeFile":          join(cat(Magic, "(", "type", "regular", "contents"), sizeAndContents(1<<63, "")),
		"SymlinkNoTarget":   join(cat(Magic, "(", "type", "symlink", "contents", "x", ")")),
		"SymlinkNotClosed":  join(cat(Magic, "(", "type", "symlink", "target", "x", "(")),
		"SymlinkTooLong":    join(cat(Magic, "(", "type", "symlink", "target"), sizeAndContents(SymlinkTargetMaxLen+1, "")),
		"DirectoryBadToken": join(cat(Magic), cat("(", "type", "directory", "file")),
		"EntryNoParen":      join(cat(Magic), cat("(", "type", "directory", "entry", "name")),
		"EntryNoName":       join(cat(Magic), cat("(", "type", "directory", "entry", "(", "node")),
		"EntryNameTooLong":  join(cat(Magic), cat("(", "type", "directory", "entry", "(", "name"), sizeAndContents(EntryNameMaxLen+1, "")),
		"EntryNameSlash":    join(cat(Magic), dir(entry("a/b", file))),
		"EntryNameDotDot":   join(cat(Magic), dir(entry("..", file))),
		"EntryNameEmpty":    join(cat(Magic), dir(entry("", file))),
		"EntryNameNul":      join(cat(Magic), dir(entry("a\x00", file))),
		"EntryNameUTF8":     join(cat(Magic), dir(entry("\xff", file))),
		"EntryNoNode":       join(cat(Magic), cat("(", "type", "directory", "entry", "(", "name", "a", "type")),
		"EntryBadNode":      join(cat(Magic), cat("(", "type", "directory", "entry", "(", "name", "a", "node", "(", "type", "fifo")),
		"EntryNotClosed":    join(cat(Magic), dir(join(cat("entry", "(", "name", "a", "node"), file, cat("(")))),
		"EntriesUnsorted":   join(cat(Magic), dir(entry("b", file), entry("a", file))),
		"EntriesDuplicate":  join(cat(Magic), dir(entry("a", file), entry("a", file))),
		"NestedNotClosed": join(cat(Magic), cat("(", "type", "directory", "entry", "(", "name", "d", "node"),
			cat("(", "type", "directory"), cat(")"), cat("(")),
		"FileNotClosed":     join(cat(Magic, "(", "type", "regular", "contents"), sizeAndContents(1, "x"), cat("(")),
		"RootFileTrailing":  join(cat(Magic), file, []byte{0}),
		"RootDirTrailing":   join(valid, []byte{0}),
		"LongToken":         join(cat(Magic, "("), str("typetypetypetypetype")),
		"TruncatedContents": join(cat(Magic, "(", "type", "regular", "contents"), binary.LittleEndian.AppendUint64(nil, 100), []byte("short")),
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			err := readAllNAR(data)
			if err == nil {
				t.Fatal("read without error")
			}
			// Errors are sticky.
			nr := NewReader(bytes.NewReader(data))
			var first error
			for i := 0; i < 100 && first == nil; i++ {
				if _, err := nr.Next(); err != nil && err != io.EOF {
					first = err
				}
				io.Copy(io.Discard, nr)
			}
			if first == nil {
				return
			}
			if _, err := nr.Next(); err == nil || err == io.EOF {
				t.Errorf("Next after error %v = %v; want an error", first, err)
			}
		})
	}
}

// errReader fails after returning data.
type errReader struct {
	data []byte
	err  error
}

func (r *errReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, r.err
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestReaderUnderlyingError(t *testing.T) {
	// Errors from the underlying reader are returned, wherever they happen.
	sentinel := errors.New("sentinel")
	for name, data := range validNARs(t) {
		for _, n := range cutPoints(t, data) {
			nr := NewReader(&errReader{data: data[:n], err: sentinel})
			var err error
			for err == nil {
				_, err = nr.Next()
				if err == nil {
					_, err = io.Copy(io.Discard, nr)
				}
			}
			if !errors.Is(err, sentinel) {
				t.Errorf("%s failing after %d bytes: error = %v; want %v", name, n, err, sentinel)
			}
		}
	}
}

func TestReaderReadSpecial(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "symlink.nar"))
	if err != nil {
		t.Fatal(err)
	}
	nr := NewReader(bytes.NewReader(data))
	if _, err := nr.Next(); err != nil {
		t.Fatal(err)
	}
	if n, err := nr.Read(make([]byte, 8)); n != 0 || err != io.EOF {
		t.Errorf("Read on symlink = %d, %v; want 0, EOF", n, err)
	}
}

func TestReaderSkipContents(t *testing.T) {
	// Next skips unread contents; truncation or errors while skipping are reported.
	sentinel := errors.New("sentinel")
	for name, data := range validNARs(t) {
		for _, n := range append(cutPoints(t, data), len(data)) {
			for _, r := range []io.Reader{bytes.NewReader(data[:n]), &errReader{data: data[:n], err: sentinel}} {
				nr := NewReader(r)
				var err error
				for err == nil {
					_, err = nr.Next() // never read contents
				}
				if n == len(data) {
					if _, failing := r.(*errReader); failing {
						if !errors.Is(err, sentinel) {
							t.Errorf("%s: error at final EOF check = %v; want %v", name, err, sentinel)
						}
					} else if err != io.EOF {
						t.Errorf("%s: skipping all contents: %v", name, err)
					}
					continue
				}
				if err == io.EOF {
					t.Errorf("%s cut at %d: skipping contents reached EOF without error", name, n)
				}
			}
		}
	}
}
