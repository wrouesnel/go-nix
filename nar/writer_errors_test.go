package nar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"testing"
)

// writeNARTo writes test entries to w, returning the first error.
func writeNARTo(w io.Writer, entries []testEntry) error {
	nw := NewWriter(w)
	for _, ent := range entries {
		hdr := new(Header)
		*hdr = *ent.header
		if err := nw.WriteHeader(hdr); err != nil {
			return err
		}
		if ent.data != "" {
			if _, err := io.WriteString(nw, ent.data); err != nil {
				return err
			}
		}
	}
	return nw.Close()
}

func TestWriterUnderlyingError(t *testing.T) {
	// A write error at any point is returned, and is sticky.
	sentinel := errors.New("sentinel")
	for _, test := range narTests {
		if test.err || test.ignoreContents {
			continue
		}
		var full bytes.Buffer
		if err := writeNARTo(&full, test.want); err != nil {
			t.Fatal(err)
		}
		for limit := 0; limit < full.Len(); limit++ {
			w := &limitWriter{n: limit, err: sentinel}
			if err := writeNARTo(w, test.want); !errors.Is(err, sentinel) {
				t.Errorf("%s: writer failing after %d bytes: error = %v; want %v", test.name, limit, err, sentinel)
			}
		}
	}

	// Every method reports a stored error.
	nw := NewWriter(&limitWriter{n: 0, err: sentinel})
	if err := nw.WriteHeader(&Header{Path: "", Mode: fs.ModeDir}); !errors.Is(err, sentinel) {
		t.Fatalf("WriteHeader = %v; want %v", err, sentinel)
	}
	if err := nw.WriteHeader(&Header{Path: "b", Mode: 0o644}); !errors.Is(err, sentinel) {
		t.Errorf("WriteHeader after error = %v", err)
	}
	if _, err := nw.Write([]byte("x")); !errors.Is(err, sentinel) {
		t.Errorf("Write after error = %v", err)
	}
	if err := nw.Truncate(1); !errors.Is(err, sentinel) {
		t.Errorf("Truncate after error = %v", err)
	}
	if _, err := nw.Skip(1); !errors.Is(err, sentinel) {
		t.Errorf("Skip after error = %v", err)
	}
	if err := nw.Close(); !errors.Is(err, sentinel) {
		t.Errorf("Close after error = %v", err)
	}
}

// limitWriter accepts n bytes, then fails with err.
type limitWriter struct {
	n   int
	err error
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		n := w.n
		w.n = 0
		return n, w.err
	}
	w.n -= len(p)
	return len(p), nil
}

func TestWriterHeaderErrors(t *testing.T) {
	dir := &Header{Mode: fs.ModeDir}
	file := func(path string, size int64) *Header { return &Header{Path: path, Mode: 0o644, Size: size} }
	tests := map[string][]*Header{
		"AbsolutePath":       {dir, {Path: "/a", Mode: 0o644}},
		"TrailingSlash":      {dir, {Path: "a/", Mode: 0o644}},
		"DoubleSlash":        {dir, {Path: "a//b", Mode: 0o644}},
		"DotDot":             {dir, {Path: "..", Mode: 0o644}},
		"Dot":                {dir, {Path: "a/./b", Mode: 0o644}},
		"Nul":                {dir, {Path: "a\x00", Mode: 0o644}},
		"NegativeSize":       {dir, file("a", -1)},
		"RootNegativeSize":   {file("", -1)},
		"NamedPipe":          {dir, {Path: "a", Mode: fs.ModeNamedPipe}},
		"Unsorted":           {dir, file("b", 0), file("a", 0)},
		"Duplicate":          {dir, file("a", 0), file("a", 0)},
		"RootTwice":          {dir, dir},
		"ChildOfFile":        {dir, file("a", 0), file("a/b", 0)},
		"AfterRootFile":      {file("", 0), file("a", 0)},
		"AfterRootSymlink":   {{Mode: fs.ModeSymlink, LinkTarget: "x"}, file("a", 0)},
		"BytesRemaining":     {dir, file("a", 1), file("b", 0)},
		"BackIntoClosedDir":  {dir, file("a/x", 0), file("b", 0), file("a/y", 0)},
		"EmptyPathAfterRoot": {dir, file("a", 0), file("", 0)},
	}
	for name, hdrs := range tests {
		t.Run(name, func(t *testing.T) {
			nw := NewWriter(io.Discard)
			var err error
			for _, hdr := range hdrs {
				if err = nw.WriteHeader(hdr); err != nil {
					break
				}
			}
			if err == nil {
				t.Error("all headers written without error")
			}
		})
	}
}

func TestWriterWriteTooLong(t *testing.T) {
	var buf bytes.Buffer
	nw := NewWriter(&buf)
	if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 3}); err != nil {
		t.Fatal(err)
	}
	n, err := nw.Write([]byte("abcdef"))
	if n != 3 || !errors.Is(err, ErrWriteTooLong) {
		t.Errorf("Write(6 bytes) on 3-byte file = %d, %v; want 3, %v", n, err, ErrWriteTooLong)
	}
	if err := nw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := readAllNAR(buf.Bytes()); err != nil {
		t.Errorf("NAR after a long write is invalid: %v", err)
	}
}

func TestWriterClose(t *testing.T) {
	t.Run("Twice", func(t *testing.T) {
		nw := NewWriter(io.Discard)
		if err := nw.WriteHeader(&Header{Mode: fs.ModeDir}); err != nil {
			t.Fatal(err)
		}
		if err := nw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := nw.Close(); err == nil {
			t.Error("second Close = <nil>")
		}
		if err := nw.WriteHeader(&Header{Path: "a", Mode: 0o644}); err == nil {
			t.Error("WriteHeader after Close = <nil>")
		}
	})
	t.Run("RootSymlink", func(t *testing.T) {
		var buf bytes.Buffer
		nw := NewWriter(&buf)
		if err := nw.WriteHeader(&Header{Mode: fs.ModeSymlink, LinkTarget: "x"}); err != nil {
			t.Fatal(err)
		}
		if err := nw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := readAllNAR(buf.Bytes()); err != nil {
			t.Error(err)
		}
		if err := nw.WriteHeader(&Header{Path: "a", Mode: 0o644}); err == nil {
			t.Error("WriteHeader after Close = <nil>")
		}
	})
	t.Run("BytesRemaining", func(t *testing.T) {
		nw := NewWriter(io.Discard)
		if err := nw.WriteHeader(&Header{Mode: fs.ModeDir}); err != nil {
			t.Fatal(err)
		}
		if err := nw.WriteHeader(&Header{Path: "a", Mode: 0o644, Size: 2}); err != nil {
			t.Fatal(err)
		}
		if err := nw.Close(); err == nil || !strings.Contains(err.Error(), "remaining") {
			t.Errorf("Close with bytes remaining = %v", err)
		}
	})
}

// fakeFile is a truncateSeeker whose operations can fail.
type fakeFile struct {
	bytes.Buffer
	pos                   int64
	seekErr, truncateErr  error
	failSeekAfterTruncate bool
	failSeekEnd           bool // only seeking to the end fails
	truncated             bool
}

func (f *fakeFile) Write(p []byte) (int, error) {
	n, err := f.Buffer.Write(p)
	f.pos += int64(n)
	return n, err
}

func (f *fakeFile) Truncate(size int64) error {
	if f.truncateErr != nil {
		return f.truncateErr
	}
	f.truncated = true
	return nil
}

func (f *fakeFile) Seek(offset int64, whence int) (int64, error) {
	if f.seekErr != nil && (!f.failSeekAfterTruncate || f.truncated) && (!f.failSeekEnd || whence == io.SeekEnd) {
		return 0, f.seekErr
	}
	if whence == io.SeekStart {
		f.pos = offset
	}
	return f.pos, nil
}

func TestWriterTruncateErrors(t *testing.T) {
	sentinel := errors.New("sentinel")
	tests := map[string]*fakeFile{
		"Seek":              {seekErr: sentinel},
		"Truncate":          {truncateErr: sentinel},
		"SeekAfterTruncate": {seekErr: sentinel, failSeekAfterTruncate: true},
		"SeekEnd":           {seekErr: sentinel, failSeekEnd: true},
	}
	for name, f := range tests {
		t.Run(name, func(t *testing.T) {
			nw := NewWriter(f)
			if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 5}); err != nil {
				t.Fatal(err)
			}
			if err := nw.Truncate(5); !errors.Is(err, sentinel) {
				t.Errorf("Truncate = %v; want %v", err, sentinel)
			}
		})
	}
	// A failed seek after extending the file leaves the writer unusable,
	// since the file position is unknown.
	f := &fakeFile{seekErr: sentinel, failSeekAfterTruncate: true}
	nw := NewWriter(f)
	if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 5}); err != nil {
		t.Fatal(err)
	}
	nw.Truncate(5)
	if _, err := nw.Write([]byte("x")); !errors.Is(err, sentinel) {
		t.Errorf("Write after failed seek = %v; want %v", err, sentinel)
	}
}

func TestValidatePath(t *testing.T) {
	for _, good := range []string{"", "a", "a/b", "a/b/c.d", "..a", "a.."} {
		if err := ValidatePath(good); err != nil {
			t.Errorf("ValidatePath(%q) = %v", good, err)
		}
	}
	for _, bad := range []string{"/", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a\x00b", strings.Repeat("a/", PathMaxLen/2) + "ab"} {
		if err := ValidatePath(bad); err == nil {
			t.Errorf("ValidatePath(%q) = <nil>", bad)
		}
	}
}

// stringLimitWriter is a limitWriter that also implements io.StringWriter.
type stringLimitWriter struct{ limitWriter }

func (w *stringLimitWriter) WriteString(s string) (int, error) { return w.Write([]byte(s)) }

func TestWriterDeepPaths(t *testing.T) {
	// New directories several levels deep, names near the buffer size and
	// long names fill the write buffer between flushes. The result must be
	// valid, and a write error at any point must be returned.
	long := strings.Repeat("n", 250)
	longer := strings.Repeat("m", EntryNameMaxLen)
	entries := []testEntry{
		{header: &Header{Mode: fs.ModeDir}},
		{header: &Header{Path: "a/b/c/d/e/f/g/h/i/j/k/l/m/file", Mode: 0o644, Size: 3}, data: "abc"},
		{header: &Header{Path: "a/b/" + long + "/" + longer + "/x", Mode: 0o755, Size: 1}, data: "x"},
		{header: &Header{Path: "z/" + longer, Mode: fs.ModeSymlink, LinkTarget: strings.Repeat("t", 300)}},
	}
	var buf bytes.Buffer
	if err := writeNARTo(&buf, entries); err != nil {
		t.Fatal(err)
	}
	// Reading back must give every entry, with the implied directories.
	nr := NewReader(bytes.NewReader(buf.Bytes()))
	got := make(map[string]*Header)
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got[hdr.Path] = hdr
	}
	for _, ent := range entries {
		hdr := got[ent.header.Path]
		if hdr == nil || hdr.Mode.Type() != ent.header.Mode.Type() ||
			(hdr.Mode.IsRegular() && hdr.Mode&0o100 != ent.header.Mode&0o100) || hdr.LinkTarget != ent.header.LinkTarget {
			t.Errorf("entry %.40q = %+v; want mode %v", ent.header.Path, hdr, ent.header.Mode)
		}
		for dir := path.Dir(ent.header.Path); dir != "."; dir = path.Dir(dir) {
			if d := got[dir]; d == nil || !d.Mode.IsDir() {
				t.Errorf("implied directory %.40q missing", dir)
			}
		}
	}

	sentinel := errors.New("sentinel")
	for limit := 0; limit < buf.Len(); limit++ {
		for _, w := range []io.Writer{&limitWriter{n: limit, err: sentinel}, &stringLimitWriter{limitWriter{n: limit, err: sentinel}}} {
			if err := writeNARTo(w, entries); !errors.Is(err, sentinel) {
				t.Errorf("%T failing after %d bytes: error = %v; want %v", w, limit, err, sentinel)
			}
		}
	}
}

func TestWriterContentWriteErrorSticky(t *testing.T) {
	// After a failed write of file contents, the archive cannot be continued.
	sentinel := errors.New("sentinel")
	var full bytes.Buffer
	nw := NewWriter(&full)
	nw.WriteHeader(&Header{Mode: 0o644, Size: 10})
	headerLen := full.Len()

	w := &limitWriter{n: headerLen + 4, err: sentinel}
	nw = NewWriter(w)
	if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 10}); err != nil {
		t.Fatal(err)
	}
	if n, err := nw.Write([]byte("0123456789")); n != 4 || !errors.Is(err, sentinel) {
		t.Fatalf("Write = %d, %v; want 4, %v", n, err, sentinel)
	}
	w.n = 1 << 20 // the writer recovers, but the archive must not
	if _, err := nw.Write([]byte("456789")); !errors.Is(err, sentinel) {
		t.Errorf("Write after failed write = %v; want %v", err, sentinel)
	}
	if err := nw.Close(); !errors.Is(err, sentinel) {
		t.Errorf("Close after failed write = %v; want %v", err, sentinel)
	}
}

func TestBufWriterErrors(t *testing.T) {
	sentinel := errors.New("sentinel")

	// Write flushes buffered data first and reports a failure.
	bw := &bufWriter{w: &limitWriter{n: 4, err: sentinel}}
	bw.string("buffered")
	if _, err := bw.Write([]byte("x")); !errors.Is(err, sentinel) {
		t.Errorf("Write with failing flush = %v; want %v", err, sentinel)
	}

	// pad does nothing after an error.
	before := bw.bufLen
	bw.pad()
	if bw.bufLen != before {
		t.Error("pad wrote after an error")
	}

	// pad reports a failed flush when padding overflows the buffer.
	bw = &bufWriter{w: &limitWriter{n: 0, err: sentinel}, off: 1, bufLen: int16(len(bufWriter{}.buf))}
	bw.pad()
	if !errors.Is(bw.err, sentinel) {
		t.Errorf("pad with failing flush: err = %v; want %v", bw.err, sentinel)
	}
}
