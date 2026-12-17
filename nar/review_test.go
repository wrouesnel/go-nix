package nar

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// narStrings encodes strings as NAR strings.
func narStrings(parts ...string) []byte {
	var b []byte
	for _, s := range parts {
		b = binary.LittleEndian.AppendUint64(b, uint64(len(s)))
		b = append(b, s...)
		b = append(b, make([]byte, PadStringSize(len(s))-len(s))...)
	}
	return b
}

// deepNAR returns a NAR of depth nested directories named name.
func deepNAR(depth int, name string) []byte {
	b := narStrings(Magic, "(", "type", "directory")
	for range depth {
		b = append(b, narStrings("entry", "(", "name", name, "node", "(", "type", "directory")...)
	}
	for range depth {
		b = append(b, narStrings(")", ")")...)
	}
	return append(b, narStrings(")")...)
}

func TestReaderPathMaxLen(t *testing.T) {
	name := strings.Repeat("a", EntryNameMaxLen)
	ok := (PathMaxLen + 1) / (len(name) + 1) // depth whose path fits
	if err := readAllNAR(deepNAR(ok, name)); err != nil {
		t.Errorf("depth %d: %v", ok, err)
	}
	if err := readAllNAR(deepNAR(ok+1, name)); err == nil {
		t.Errorf("depth %d (path over %d bytes): read without error", ok+1, PathMaxLen)
	}
	if _, err := List(bytes.NewReader(deepNAR(ok+1, name))); err == nil {
		t.Errorf("List of depth %d: no error", ok+1)
	}
	// Listing JSON is limited in the same way.
	var js strings.Builder
	js.WriteString(`{"version":1,"root":`)
	for range ok + 1 {
		js.WriteString(`{"type":"directory","entries":{"` + name + `":`)
	}
	js.WriteString(`{"type":"directory"}`)
	for range ok + 1 {
		js.WriteString(`}}`)
	}
	js.WriteString(`}`)
	if err := new(Listing).UnmarshalJSON([]byte(js.String())); err == nil {
		t.Errorf("UnmarshalJSON of depth %d: no error", ok+1)
	}
}

func TestReaderSymlinkTargetEmpty(t *testing.T) {
	data := narStrings(Magic, "(", "type", "symlink", "target", "", ")")
	if err := readAllNAR(data); err == nil {
		t.Error("empty symlink target read without error")
	}
}

func TestNonUTF8Names(t *testing.T) {
	// Nix places no encoding requirement on names.
	var buf bytes.Buffer
	nw := NewWriter(&buf)
	for _, hdr := range []*Header{
		{Mode: fs.ModeDir},
		{Path: "a\xff", Mode: 0o644},
	} {
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := nw.Close(); err != nil {
		t.Fatal(err)
	}
	ls, err := List(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if ls.Root.Entries["a\xff"] == nil {
		t.Errorf("entries = %v", ls.Root.Entries)
	}
	// JSON cannot represent the name, so marshaling fails
	// rather than naming another file.
	if out, err := ls.MarshalJSON(); err == nil {
		t.Errorf("MarshalJSON = %s; want error", out)
	}
	link := &Listing{Root: ListingNode{Header: Header{Mode: modeSymlink, LinkTarget: "\xff"}}}
	if out, err := link.MarshalJSON(); err == nil {
		t.Errorf("MarshalJSON of non-UTF-8 target = %s; want error", out)
	}
}

func TestWriterRejectedHeaderWritesNothing(t *testing.T) {
	// After a rejected header, the archive can be continued
	// and is still valid.
	tests := map[string][]*Header{
		"RootNegativeSize": {
			{Path: "a", Mode: 0o644, Size: -1},
			{Path: "a", Mode: 0o644},
		},
		"OutOfOrder": {
			{Path: "b", Mode: 0o644},
			{Path: "a", Mode: 0o644},
			{Path: "c", Mode: 0o644},
		},
		"UnsupportedMode": {
			{Path: "a", Mode: fs.ModeNamedPipe},
			{Path: "b", Mode: 0o644},
		},
		"SymlinkTargetTooLong": {
			{Path: "a", Mode: fs.ModeSymlink, LinkTarget: strings.Repeat("x", SymlinkTargetMaxLen+1)},
			{Path: "b", Mode: fs.ModeSymlink, LinkTarget: strings.Repeat("x", SymlinkTargetMaxLen)},
		},
		"SymlinkTargetEmpty": {
			{Path: "a", Mode: fs.ModeSymlink},
			{Path: "b", Mode: 0o644},
		},
		"PathTooLong": {
			{Path: strings.Repeat("a/", PathMaxLen/2) + "ab", Mode: 0o644},
			{Path: "b", Mode: 0o644},
		},
	}
	for name, hdrs := range tests {
		var buf bytes.Buffer
		nw := NewWriter(&buf)
		failures := 0
		for _, hdr := range hdrs {
			if err := nw.WriteHeader(hdr); err != nil {
				failures++
			}
		}
		if failures != 1 {
			t.Errorf("%s: %d headers rejected; want 1", name, failures)
		}
		if err := nw.Close(); err != nil {
			t.Errorf("%s: Close: %v", name, err)
			continue
		}
		if err := readAllNAR(buf.Bytes()); err != nil {
			t.Errorf("%s: archive invalid: %v", name, err)
		}
	}
}

func TestWriterSymlinkContentOffset(t *testing.T) {
	var buf bytes.Buffer
	nw := NewWriter(&buf)
	hdrs := []*Header{
		{Mode: fs.ModeDir},
		{Path: "a", Mode: 0o644, Size: 3},
		{Path: "b", Mode: fs.ModeSymlink, LinkTarget: "target"},
	}
	for _, hdr := range hdrs {
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if hdr.Mode.IsRegular() {
			io.WriteString(nw, "abc")
		}
	}
	if err := nw.Close(); err != nil {
		t.Fatal(err)
	}
	nr := NewReader(bytes.NewReader(buf.Bytes()))
	for i := 0; ; i++ {
		hdr, err := nr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.ContentOffset != hdrs[i].ContentOffset && !hdr.Mode.IsDir() {
			t.Errorf("%s: Writer ContentOffset = %d; Reader = %d", hdr.Path, hdrs[i].ContentOffset, hdr.ContentOffset)
		}
	}
	if off := hdrs[2].ContentOffset; string(buf.Bytes()[off:off+6]) != "target" {
		t.Errorf("symlink ContentOffset %d does not point at the target", off)
	}
}

func TestWriterExecutableBit(t *testing.T) {
	// Like Nix, only the owner's executable bit counts.
	for mode, want := range map[fs.FileMode]bool{0o645: false, 0o011: false, 0o744: true, 0o100: true} {
		var buf bytes.Buffer
		nw := NewWriter(&buf)
		if err := nw.WriteHeader(&Header{Mode: mode}); err != nil {
			t.Fatal(err)
		}
		if err := nw.Close(); err != nil {
			t.Fatal(err)
		}
		hdr, err := NewReader(&buf).Next()
		if err != nil {
			t.Fatal(err)
		}
		if got := hdr.Mode&0o100 != 0; got != want {
			t.Errorf("mode %v: executable = %t; want %t", mode, got, want)
		}
	}
}

func TestWriterTruncateNotSupported(t *testing.T) {
	start := func(t *testing.T, w io.Writer) *Writer {
		nw := NewWriter(w)
		if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 10}); err != nil {
			t.Fatal(err)
		}
		return nw
	}
	t.Run("Pipe", func(t *testing.T) {
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()
		defer pw.Close()
		go io.Copy(io.Discard, pr)
		nw := start(t, pw)
		if err := nw.Truncate(5); !errors.Is(err, ErrTruncateNotSupported) {
			t.Errorf("Truncate on a pipe = %v; want ErrTruncateNotSupported", err)
		}
		// The archive can still be written.
		if _, err := nw.Write(make([]byte, 10)); err != nil {
			t.Error(err)
		}
	})
	t.Run("NotAtEnd", func(t *testing.T) {
		name := filepath.Join(t.TempDir(), "nar")
		if err := os.WriteFile(name, make([]byte, 4096), 0o644); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(name, os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		nw := start(t, f)
		if err := nw.Truncate(5); !errors.Is(err, ErrTruncateNotSupported) {
			t.Errorf("Truncate not at the end = %v; want ErrTruncateNotSupported", err)
		}
		if info, err := f.Stat(); err != nil || info.Size() != 4096 {
			t.Errorf("file changed: %v, %v", info.Size(), err)
		}
		if _, err := nw.Write(make([]byte, 10)); err != nil {
			t.Error(err)
		}
		if err := nw.Close(); err != nil {
			t.Error(err)
		}
	})
}

func TestNewFSChecksListing(t *testing.T) {
	file := func(off, size int64) *Listing {
		return &Listing{Root: ListingNode{Header: Header{Mode: 0o444, ContentOffset: off, Size: size}}}
	}
	nar := bytes.NewReader(make([]byte, 100))
	tests := map[string]struct {
		r  io.ReaderAt
		ls *Listing
	}{
		"PastEnd":        {nar, file(90, 20)},
		"Huge":           {nar, file(0, math.MaxInt64)},
		"Overflow":       {struct{ io.ReaderAt }{nar}, file(10, math.MaxInt64)},
		"NegativeSize":   {nar, file(0, -1)},
		"NegativeOffset": {nar, file(-1, 1)},
		"UnknownType":    {nar, &Listing{Root: ListingNode{Header: Header{Mode: fs.ModeNamedPipe}}}},
		"NilEntry": {nar, &Listing{Root: ListingNode{
			Header:  Header{Mode: fs.ModeDir},
			Entries: map[string]*ListingNode{"a": nil},
		}}},
		"NestedPastEnd": {nar, &Listing{Root: ListingNode{
			Header:  Header{Mode: fs.ModeDir},
			Entries: map[string]*ListingNode{"a": {Header: Header{Path: "a", Mode: 0o444, ContentOffset: 99, Size: 2}}},
		}}},
	}
	for name, test := range tests {
		if _, err := NewFS(test.r, test.ls); err == nil {
			t.Errorf("%s: NewFS = <nil>; want error", name)
		}
	}
	// Without a size, the end cannot be checked.
	if _, err := NewFS(struct{ io.ReaderAt }{nar}, file(90, 20)); err != nil {
		t.Errorf("NewFS without a size: %v", err)
	}
	if _, err := NewFS(nar, file(90, 10)); err != nil {
		t.Errorf("NewFS of contents ending at the end: %v", err)
	}
	// An *os.File's size comes from Stat.
	name := filepath.Join(t.TempDir(), "nar")
	if err := os.WriteFile(name, make([]byte, 100), 0o644); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := NewFS(f, file(90, 20)); err == nil {
		t.Error("NewFS(*os.File) past the end = <nil>; want error")
	}
}

func TestDumperRootNotFiltered(t *testing.T) {
	fsys := dumpTreeFS()
	for path, want := range map[string]string{
		"root":          ":d---------",
		"root/a.txt":    ":----------",
		"root/sub/link": ":L---------",
	} {
		d := &Dumper{
			ReadLink:   mapReadLink(fsys),
			FilterFunc: func(string, fs.FileMode) bool { return false },
		}
		var buf bytes.Buffer
		if err := d.Dump(&buf, fsys, path); err != nil {
			t.Errorf("Dump(%q): %v", path, err)
			continue
		}
		if got := strings.Join(listNAR(t, buf.Bytes()), ","); got != want {
			t.Errorf("Dump(%q) = %s; want %s", path, got, want)
		}
	}
}

func TestDumpPathTrailingSlash(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "x")
	if err := os.MkdirAll(filepath.Join(dir, "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "f"), []byte("f"), 0o644); err != nil {
		t.Fatal(err)
	}
	var want, got bytes.Buffer
	if err := DumpPath(&want, dir); err != nil {
		t.Fatal(err)
	}
	if err := DumpPath(&got, dir+"/"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want.Bytes(), got.Bytes()) {
		t.Errorf("DumpPath(%q) differs from DumpPath(%q): %v", dir+"/", dir, listNAR(t, got.Bytes()))
	}
}

func TestDumpPathSwappedForSymlink(t *testing.T) {
	// An entry replaced by a symlink between being listed and opened
	// must not pull outside content into the archive.
	setup := func(t *testing.T) (root, secret string) {
		tmp := t.TempDir()
		secret = filepath.Join(tmp, "secret")
		if err := os.MkdirAll(secret, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(secret, "f"), []byte("SECRET"), 0o644); err != nil {
			t.Fatal(err)
		}
		root = filepath.Join(tmp, "root")
		if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "f"), []byte("public"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "g"), []byte("public"), 0o644); err != nil {
			t.Fatal(err)
		}
		return root, secret
	}
	swap := func(t *testing.T, path, target string) {
		if err := os.RemoveAll(path); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	tests := map[string]func(root, secret string) (name, target string){
		"FileToOutside": func(root, secret string) (string, string) {
			return filepath.Join(root, "f"), filepath.Join(secret, "f")
		},
		"FileToInside": func(root, secret string) (string, string) {
			return filepath.Join(root, "f"), "g"
		},
		"DirToOutside": func(root, secret string) (string, string) {
			return filepath.Join(root, "sub"), secret
		},
	}
	for name, pick := range tests {
		t.Run(name, func(t *testing.T) {
			root, secret := setup(t)
			victim, target := pick(root, secret)
			swapped := false
			var buf bytes.Buffer
			err := DumpPathFilter(&buf, root, func(path string, mode fs.FileMode) bool {
				if path == victim && !swapped {
					swapped = true
					swap(t, victim, target)
				}
				return true
			})
			if !swapped {
				t.Fatal("filter never saw", victim)
			}
			if bytes.Contains(buf.Bytes(), []byte("SECRET")) {
				t.Error("archive contains outside content")
			}
			if err == nil {
				t.Error("DumpPathFilter = <nil>; want error")
			}
		})
	}
}

func TestSameFile(t *testing.T) {
	fsys := dumpTreeFS()
	file, _ := fs.Stat(fsys, "root/a.txt")
	other, _ := fs.Stat(fsys, "root/sub/b.txt")
	dir, _ := fs.Stat(fsys, "root")
	if !sameFile(file, file) || !sameFile(dir, dir) {
		t.Error("sameFile(x, x) = false")
	}
	if sameFile(file, dir) || sameFile(file, other) {
		t.Error("sameFile of different files = true")
	}
	osFile, err := os.Stat("dump.go")
	if err != nil {
		t.Fatal(err)
	}
	osOther, err := os.Stat("writer.go")
	if err != nil {
		t.Fatal(err)
	}
	if !sameFile(osFile, osFile) || sameFile(osFile, osOther) {
		t.Error("sameFile on os files wrong")
	}
}

func TestDumpPathMoreErrors(t *testing.T) {
	tmp := t.TempDir()
	// A symlink at the root.
	link := filepath.Join(tmp, "link")
	if err := os.Symlink("target", link); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := DumpPath(&buf, link); err != nil {
		t.Fatal(err)
	}
	hdr, err := NewReader(&buf).Next()
	if err != nil || hdr.LinkTarget != "target" {
		t.Errorf("root symlink = %+v, %v", hdr, err)
	}

	// A WriterFunc whose header write fails.
	if err := os.WriteFile(filepath.Join(tmp, "f"), []byte("f"), 0o644); err != nil {
		t.Fatal(err)
	}
	called := false
	err = DumpPath(failWriter{}, filepath.Join(tmp, "f"), WithWriterFunc(func(*Writer, *Header, string) error {
		called = true
		return nil
	}))
	if err == nil || called {
		t.Errorf("DumpPath to a failing writer = %v (WriterFunc called: %t); want error", err, called)
	}

	// A directory that cannot be opened.
	if os.Getuid() != 0 {
		locked := filepath.Join(tmp, "locked")
		if err := os.Mkdir(locked, 0o000); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(locked, 0o755)
		if err := DumpPath(io.Discard, locked); err == nil {
			t.Error("DumpPath of an unreadable directory = <nil>")
		}
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }
