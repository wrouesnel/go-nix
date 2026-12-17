package nar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestListingUnmarshalJSONErrors(t *testing.T) {
	tests := map[string]string{
		"NotJSON":             `{`,
		"NotObject":           `[]`,
		"NoVersion":           `{"root":{"type":"directory"}}`,
		"BadVersion":          `{"version":"1","root":{"type":"directory"}}`,
		"Version2":            `{"version":2,"root":{"type":"directory"}}`,
		"UnknownKey":          `{"version":1,"root":{"type":"directory"},"extra":1}`,
		"NoRoot":              `{"version":1}`,
		"RootNotObject":       `{"version":1,"root":[]}`,
		"NoType":              `{"version":1,"root":{}}`,
		"TypeNotString":       `{"version":1,"root":{"type":1}}`,
		"UnknownType":         `{"version":1,"root":{"type":"fifo"}}`,
		"SizeOnDirectory":     `{"version":1,"root":{"type":"directory","size":1}}`,
		"BadSize":             `{"version":1,"root":{"type":"regular","size":"1"}}`,
		"NegativeSize":        `{"version":1,"root":{"type":"regular","size":-1}}`,
		"TargetOnRegular":     `{"version":1,"root":{"type":"regular","target":"x"}}`,
		"BadTarget":           `{"version":1,"root":{"type":"symlink","target":1}}`,
		"NoTarget":            `{"version":1,"root":{"type":"symlink"}}`,
		"ExecutableOnSymlink": `{"version":1,"root":{"type":"symlink","target":"x","executable":true}}`,
		"BadExecutable":       `{"version":1,"root":{"type":"regular","executable":"yes"}}`,
		"OffsetOnDirectory":   `{"version":1,"root":{"type":"directory","narOffset":1}}`,
		"BadOffset":           `{"version":1,"root":{"type":"regular","narOffset":"1"}}`,
		"NegativeOffset":      `{"version":1,"root":{"type":"regular","narOffset":-1}}`,
		"EntriesOnRegular":    `{"version":1,"root":{"type":"regular","entries":{}}}`,
		"BadEntries":          `{"version":1,"root":{"type":"directory","entries":[]}}`,
		"BadEntryName":        `{"version":1,"root":{"type":"directory","entries":{"a/b":{"type":"regular"}}}}`,
		"DotDotEntry":         `{"version":1,"root":{"type":"directory","entries":{"..":{"type":"regular"}}}}`,
		"BadNestedEntry":      `{"version":1,"root":{"type":"directory","entries":{"a":{"type":"directory","entries":{"b":{"type":"x"}}}}}}`,
		"UnknownField":        `{"version":1,"root":{"type":"regular","mode":420}}`,
		"NullRoot":            `{"version":1,"root":null}`,
		"NullEntry":           `{"version":1,"root":{"type":"directory","entries":{"a":null}}}`,
		"EmptyTarget":         `{"version":1,"root":{"type":"symlink","target":""}}`,
		"TrailingBrace":       `{"version":1,"root":{"type":"directory"}}}`,
		"TrailingValue":       `{"version":1,"root":{"type":"directory"}} {}`,
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			ls := wantListing()
			// Call UnmarshalJSON directly: json.Unmarshal would reject
			// malformed JSON before calling it.
			if err := ls.UnmarshalJSON([]byte(data)); err == nil {
				t.Fatal("Unmarshal = <nil>; want error")
			}
			if ls.Root.Entries == nil {
				t.Error("UnmarshalJSON modified the listing on error")
			}
		})
	}

	// Executable false is a plain regular file; nested entries record their names.
	ls := new(Listing)
	data := `{"version":1,"root":{"type":"directory","entries":{"d":{"type":"directory","entries":{"f":{"type":"regular","executable":false,"size":3,"narOffset":8}}}}}}`
	if err := json.Unmarshal([]byte(data), ls); err != nil {
		t.Fatal(err)
	}
	f := ls.Root.Entries["d"].Entries["f"]
	if f.Path != "f" || f.Mode != modeRegular || f.Size != 3 || f.ContentOffset != 8 {
		t.Errorf("nested file = %+v", f.Header)
	}
}

func TestListingMarshalJSONErrors(t *testing.T) {
	tests := map[string]*Listing{
		"EmptyTarget": {Root: ListingNode{Header: Header{Mode: modeSymlink}}},
		"UnknownType": {Root: ListingNode{Header: Header{Mode: fs.ModeNamedPipe}}},
		"NilEntry":    {Root: ListingNode{Header: Header{Mode: modeDirectory}, Entries: map[string]*ListingNode{"a": nil}}},
		"NestedError": {Root: ListingNode{Header: Header{Mode: modeDirectory}, Entries: map[string]*ListingNode{
			"a": {Header: Header{Path: "a", Mode: modeSymlink}},
		}}},
	}
	for name, ls := range tests {
		if _, err := json.Marshal(ls); err == nil {
			t.Errorf("%s: Marshal = <nil>; want error", name)
		}
	}

	// Names and targets that need escaping are escaped.
	ls := &Listing{Root: ListingNode{Header: Header{Mode: modeDirectory}, Entries: map[string]*ListingNode{
		`q"uote`: {Header: Header{Path: `q"uote`, Mode: modeSymlink, LinkTarget: "back\\slash\n"}},
	}}}
	data, err := json.Marshal(ls)
	if err != nil {
		t.Fatal(err)
	}
	back := new(Listing)
	if err := json.Unmarshal(data, back); err != nil {
		t.Fatalf("Unmarshal(%s): %v", data, err)
	}
	if got := back.Root.Entries[`q"uote`]; got == nil || got.LinkTarget != "back\\slash\n" {
		t.Errorf("round trip of %s = %+v", data, got)
	}
}

func TestListErrors(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "invalid-order.nar"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := List(bytes.NewReader(data)); err == nil {
		t.Error("List(invalid-order.nar) = <nil>; want error")
	}
	sentinel := errors.New("sentinel")
	if _, err := List(&errReader{err: sentinel}); !errors.Is(err, sentinel) {
		t.Errorf("List(failing reader) = %v; want %v", err, sentinel)
	}
	if _, err := List(strings.NewReader("")); err == nil {
		t.Error("List(empty) = <nil>; want error")
	}
}

func TestListingMarshalRegular(t *testing.T) {
	for _, mode := range []fs.FileMode{modeRegular, modeExecutable} {
		ls := &Listing{Root: ListingNode{Header: Header{Mode: mode, Size: 5, ContentOffset: 96}}}
		data, err := json.Marshal(ls)
		if err != nil {
			t.Fatal(err)
		}
		back := new(Listing)
		if err := json.Unmarshal(data, back); err != nil {
			t.Fatal(err)
		}
		if back.Root.Header != ls.Root.Header {
			t.Errorf("round trip of %s = %+v; want %+v", data, back.Root.Header, ls.Root.Header)
		}
	}
}

func TestListingLookup(t *testing.T) {
	ls := wantListing()
	if ls.lookup("") != &ls.Root {
		t.Error(`lookup("") is not the root`)
	}
	for _, missing := range []string{"nope", "nope/deeper"} {
		if got := ls.lookup(missing); got != nil {
			t.Errorf("lookup(%q) = %+v; want nil", missing, got)
		}
	}
}

// bigContentsNAR returns a NAR with large files between small entries.
func bigContentsNAR(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	nw := NewWriter(&buf)
	write := func(hdr *Header, data []byte) {
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := nw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	big := bytes.Repeat([]byte("0123456789abcdef"), 40000) // 640 KB
	write(&Header{Mode: fs.ModeDir}, nil)
	write(&Header{Path: "a", Mode: 0o444, Size: int64(len(big))}, big)
	write(&Header{Path: "b", Mode: 0o444, Size: 3}, []byte("abc"))
	write(&Header{Path: "c", Mode: 0o555, Size: int64(len(big) - 5)}, big[5:])
	write(&Header{Path: "d", Mode: fs.ModeSymlink, LinkTarget: "a"}, nil)
	write(&Header{Path: "e", Mode: 0o444, Size: 70000}, big[:70000])
	if err := nw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// countingFile counts the bytes read from a file.
type countingFile struct {
	*os.File
	read int64
}

func (f *countingFile) Read(p []byte) (int, error) {
	n, err := f.File.Read(p)
	f.read += int64(n)
	return n, err
}

// noSeekFile is a file whose Seek always fails, like a pipe.
type noSeekFile struct{ *os.File }

func (noSeekFile) Seek(int64, int) (int64, error) { return 0, errors.New("illegal seek") }

func TestListSkipping(t *testing.T) {
	data := bigContentsNAR(t)
	want, err := List(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "big.nar")
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	open := func() *os.File {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	check := func(name string, r io.Reader) {
		t.Helper()
		got, err := List(r)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("%s: listing differs (-want +got):\n%s", name, diff)
		}
	}

	cf := &countingFile{File: open()}
	check("Seekable", cf)
	if cf.read > int64(len(data))/4 {
		t.Errorf("listing a seekable file read %d of %d bytes; want it to seek past contents", cf.read, len(data))
	}
	check("SeekFails", noSeekFile{open()})
	check("NotSeeker", struct{ io.Reader }{open()})

	pr, pw := io.Pipe()
	go func() { pw.CloseWithError(writeAll(pw, data)) }()
	check("Pipe", pr)

	// A file cut short inside skipped contents is an error, however it is read.
	short := filepath.Join(t.TempDir(), "short.nar")
	if err := os.WriteFile(short, data[:300000], 0o644); err != nil {
		t.Fatal(err)
	}
	for name, wrap := range map[string]func(*os.File) io.Reader{
		"Seekable":  func(f *os.File) io.Reader { return f },
		"SeekFails": func(f *os.File) io.Reader { return noSeekFile{f} },
	} {
		f, err := os.Open(short)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := List(wrap(f)); err == nil {
			t.Errorf("List(truncated, %s) = <nil>; want error", name)
		}
		f.Close()
	}
}

func writeAll(w io.Writer, data []byte) error {
	_, err := w.Write(data)
	return err
}

func TestAppendJSONString(t *testing.T) {
	for _, s := range []string{"", "plain-name_1.2+x", "q\"uote", "back\\slash", "new\nline", "\x00\x1f",
		"<tag>&amp;", "ünïcode", "\u2028\u2029", "\xff\xfe invalid", "tab\t", "\x7f"} {
		want, _ := json.Marshal(s)
		if got := appendJSONString([]byte("prefix"), s); string(got) != "prefix"+string(want) {
			t.Errorf("appendJSONString(%q) = %s; want prefix%s", s, got, want)
		}
	}
}
