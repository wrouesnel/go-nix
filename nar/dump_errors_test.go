package nar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
)

// faultFS wraps a file system, failing chosen operations.
type faultFS struct {
	fstest.MapFS
	failReadDir map[string]bool        // ReadDir of these directories fails
	failOpen    map[string]bool        // Open of these files fails
	failRead    map[string]bool        // Read of these files fails
	failInfo    map[string]bool        // DirEntry.Info of these entries fails
	infoMode    map[string]fs.FileMode // DirEntry.Info of these entries reports this mode
	failStat    map[string]bool        // Stat of these opened files fails
	plainDirs   bool                   // opened directories cannot be read
}

var errFault = errors.New("injected fault")

func (f *faultFS) ReadDir(name string) ([]fs.DirEntry, error) {
	if f.failReadDir[name] {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errFault}
	}
	entries, err := f.MapFS.ReadDir(name)
	return f.wrapEntries(name, entries), err
}

// wrapEntries makes entries of the directory name subject to the faults.
func (f *faultFS) wrapEntries(name string, entries []fs.DirEntry) []fs.DirEntry {
	for i, ent := range entries {
		p := ent.Name()
		if name != "." {
			p = name + "/" + p
		}
		entries[i] = faultEntry{ent, f, p}
	}
	return entries
}

func (f *faultFS) Open(name string) (fs.File, error) {
	if f.failOpen[name] {
		return nil, &fs.PathError{Op: "open", Path: name, Err: errFault}
	}
	file, err := f.MapFS.Open(name)
	if err != nil {
		return file, err
	}
	if f.failStat[name] {
		return statFailFile{file}, nil
	}
	if dir, ok := file.(fs.ReadDirFile); ok {
		if f.plainDirs {
			return struct{ fs.File }{dir}, nil
		}
		return faultDir{dir, f, name}, nil
	}
	if f.failRead[name] {
		return faultFile{file}, nil
	}
	return file, nil
}

// faultDir is a directory opened from a faultFS.
type faultDir struct {
	fs.ReadDirFile
	fsys *faultFS
	name string
}

func (d faultDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if d.fsys.failReadDir[d.name] {
		return nil, &fs.PathError{Op: "readdir", Path: d.name, Err: errFault}
	}
	entries, err := d.ReadDirFile.ReadDir(n)
	return d.fsys.wrapEntries(d.name, entries), err
}

type faultFile struct{ fs.File }

type statFailFile struct{ fs.File }

func (statFailFile) Stat() (fs.FileInfo, error) { return nil, errFault }

func (faultFile) Read([]byte) (int, error) { return 0, errFault }

type faultEntry struct {
	fs.DirEntry
	fsys *faultFS
	path string
}

func (e faultEntry) Info() (fs.FileInfo, error) {
	if e.fsys.failInfo[e.path] {
		return nil, errFault
	}
	info, err := e.DirEntry.Info()
	if mode, ok := e.fsys.infoMode[e.path]; ok && err == nil {
		return modeInfo{info, mode}, nil
	}
	return info, err
}

type modeInfo struct {
	fs.FileInfo
	mode fs.FileMode
}

func (i modeInfo) Mode() fs.FileMode { return i.mode }

func dumpTreeFS() fstest.MapFS {
	return fstest.MapFS{
		"root/a.txt":     {Data: []byte("a"), Mode: 0o644},
		"root/sub/b.txt": {Data: []byte("bb"), Mode: 0o755},
		"root/sub/link":  {Data: []byte("b.txt"), Mode: fs.ModeSymlink | 0o777},
		"root/empty":     {Mode: fs.ModeDir | 0o755},
		"other":          {Data: []byte("o"), Mode: 0o644},
	}
}

// mapReadLink reads symlink targets stored as MapFS file data.
func mapReadLink(fsys fstest.MapFS) func(string) (string, error) {
	return func(path string) (string, error) {
		f := fsys[path]
		if f == nil || f.Mode.Type() != fs.ModeSymlink {
			return "", &fs.PathError{Op: "readlink", Path: path, Err: fs.ErrInvalid}
		}
		return string(f.Data), nil
	}
}

// listNAR returns the paths and modes in a NAR, as "path:mode" strings.
func listNAR(t *testing.T, data []byte) []string {
	t.Helper()
	nr := NewReader(bytes.NewReader(data))
	var got []string
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			return got
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, hdr.Path+":"+hdr.Mode.Type().String())
	}
}

func TestDumperPaths(t *testing.T) {
	fsys := dumpTreeFS()
	d := &Dumper{ReadLink: mapReadLink(fsys)}
	tests := []struct {
		path string
		want string
	}{
		{"root/sub", ":d---------,b.txt:----------,link:L---------"},
		{"root/sub/b.txt", ":----------"},
		{"root/sub/link", ":L---------"},
		{"root/empty", ":d---------"},
		{".", ":d---------,other:----------,root:d---------,root/a.txt:----------," +
			"root/empty:d---------,root/sub:d---------,root/sub/b.txt:----------,root/sub/link:L---------"},
	}
	for _, test := range tests {
		var buf bytes.Buffer
		if err := d.Dump(&buf, fsys, test.path); err != nil {
			t.Errorf("Dump(%q): %v", test.path, err)
			continue
		}
		if got := strings.Join(listNAR(t, buf.Bytes()), ","); got != test.want {
			t.Errorf("Dump(%q) entries = %s; want %s", test.path, got, test.want)
		}
	}
}

func TestDumperErrors(t *testing.T) {
	optErr := errors.New("option failed")
	failingOpt := func(*dumpOptions) error { return optErr }
	tests := []struct {
		name   string
		fsys   func() *faultFS
		dumper Dumper
		path   string
		opts   []DumpOptions
		want   error  // if not nil, errors.Is must match
		substr string // if not empty, the error must contain it
	}{
		{name: "Missing", path: "root/nope", want: fs.ErrNotExist},
		{name: "MissingParent", path: "nope/x", want: fs.ErrNotExist},
		{name: "Option", path: "root", opts: []DumpOptions{failingOpt}, want: optErr},
		{name: "NoReadLink", path: "root/sub", substr: "cannot process symlink"},
		{
			name: "ReadLinkFails", path: "root/sub",
			dumper: Dumper{ReadLink: func(string) (string, error) { return "", errFault }},
			want:   errFault,
		},
		{
			name: "ReadDirFails", path: "root",
			fsys: func() *faultFS { return &faultFS{failReadDir: map[string]bool{"root/sub": true}} },
			want: errFault,
		},
		{
			name: "RootReadDirFails", path: "root/sub",
			fsys: func() *faultFS { return &faultFS{failReadDir: map[string]bool{"root": true}} },
			want: errFault,
		},
		{
			name: "OpenFails", path: "root",
			fsys: func() *faultFS { return &faultFS{failOpen: map[string]bool{"root/a.txt": true}} },
			want: errFault,
		},
		{
			name: "ReadFails", path: "root",
			fsys: func() *faultFS { return &faultFS{failRead: map[string]bool{"root/sub/b.txt": true}} },
			want: errFault,
		},
		{
			name: "InfoFails", path: "root",
			fsys: func() *faultFS { return &faultFS{failInfo: map[string]bool{"root/a.txt": true}} },
			want: errFault,
		},
		{
			name: "RootInfoFails", path: "root/a.txt",
			fsys: func() *faultFS { return &faultFS{failInfo: map[string]bool{"root/a.txt": true}} },
			want: errFault,
		},
		{
			name: "StatFails", path: "root",
			fsys: func() *faultFS { return &faultFS{failStat: map[string]bool{"root/a.txt": true}} },
			want: errFault,
		},
		{
			name: "DirNotReadable", path: "root",
			fsys:   func() *faultFS { return &faultFS{plainDirs: true} },
			substr: "not implemented",
		},
		{
			name: "ModeChanged", path: "root",
			fsys: func() *faultFS {
				return &faultFS{infoMode: map[string]fs.FileMode{"root/a.txt": fs.ModeNamedPipe}}
			},
			substr: "changed mode",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			fsys := &faultFS{}
			if test.fsys != nil {
				fsys = test.fsys()
			}
			fsys.MapFS = dumpTreeFS()
			err := test.dumper.Dump(io.Discard, fsys, test.path, test.opts...)
			if err == nil {
				t.Fatal("Dump = <nil>; want error")
			}
			if test.want != nil && !errors.Is(err, test.want) {
				t.Errorf("Dump = %v; want %v", err, test.want)
			}
			if test.substr != "" && !strings.Contains(err.Error(), test.substr) {
				t.Errorf("Dump = %v; want it to contain %q", err, test.substr)
			}
		})
	}
}

func TestDumperFilter(t *testing.T) {
	fsys := dumpTreeFS()
	var seen []string
	d := &Dumper{
		ReadLink: mapReadLink(fsys),
		FilterFunc: func(path string, mode fs.FileMode) bool {
			seen = append(seen, path+":"+mode.Type().String())
			return path != "root/sub" && path != "root/a.txt"
		},
	}
	var buf bytes.Buffer
	if err := d.Dump(&buf, fsys, "root"); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(listNAR(t, buf.Bytes()), ","), ":d---------,empty:d---------"; got != want {
		t.Errorf("entries = %s; want %s", got, want)
	}
	// A filtered directory is not descended into; paths are the file system paths.
	// As in Nix, the root is not filtered.
	if got, want := strings.Join(seen, ","), "root/a.txt:----------,root/empty:d---------,root/sub:d---------"; got != want {
		t.Errorf("filter calls = %s; want %s", got, want)
	}

	// Filtering out a symlink.
	d.FilterFunc = func(path string, mode fs.FileMode) bool { return mode.Type() != fs.ModeSymlink }
	buf.Reset()
	if err := d.Dump(&buf, fsys, "root/sub"); err != nil {
		t.Fatal(err)
	}
	if got, want := strings.Join(listNAR(t, buf.Bytes()), ","), ":d---------,b.txt:----------"; got != want {
		t.Errorf("entries without symlinks = %s; want %s", got, want)
	}
}

func TestDumperWriteErrors(t *testing.T) {
	// A write error at any point of a dump is returned.
	fsys := dumpTreeFS()
	d := &Dumper{ReadLink: mapReadLink(fsys)}
	var full bytes.Buffer
	if err := d.Dump(&full, fsys, "root"); err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("sentinel")
	for limit := 0; limit < full.Len(); limit += 8 {
		if err := d.Dump(&limitWriter{n: limit, err: sentinel}, fsys, "root"); !errors.Is(err, sentinel) {
			t.Errorf("writer failing after %d bytes: Dump = %v; want %v", limit, err, sentinel)
		}
	}
	for _, path := range []string{"root/a.txt", "root/sub/link"} {
		if err := d.Dump(&limitWriter{err: sentinel}, fsys, path); !errors.Is(err, sentinel) {
			t.Errorf("Dump(%q) to failing writer = %v; want %v", path, err, sentinel)
		}
	}
}

func TestDumpPathErrors(t *testing.T) {
	dir := t.TempDir()
	if err := DumpPath(io.Discard, filepath.Join(dir, "nope")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("DumpPath(missing) = %v; want %v", err, fs.ErrNotExist)
	}

	optErr := errors.New("option failed")
	if err := DumpPath(io.Discard, dir, func(*dumpOptions) error { return optErr }); !errors.Is(err, optErr) {
		t.Errorf("DumpPath(failing option) = %v; want %v", err, optErr)
	}

	// Symlinks are read from the real file system, relative to the dumped path's parent.
	root := filepath.Join(dir, "root")
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../target", filepath.Join(root, "sub", "link")); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := DumpPath(&buf, root); err != nil {
		t.Fatal(err)
	}
	nr := NewReader(bytes.NewReader(buf.Bytes()))
	found := false
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if hdr.Path == "sub/link" {
			found = hdr.LinkTarget == "../target"
		}
	}
	if !found {
		t.Error("sub/link -> ../target not in the dump")
	}

	// A directory that cannot be read is an error, not an incomplete archive.
	if os.Geteuid() != 0 {
		locked := filepath.Join(root, "sub")
		if err := os.Chmod(locked, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(locked, 0o755)
		if err := DumpPath(io.Discard, root); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("DumpPath(unreadable subdirectory) = %v; want %v", err, fs.ErrPermission)
		}
	}
}

// brokenFS fails every operation.
type brokenFS struct{}

func (brokenFS) Open(name string) (fs.File, error) {
	return nil, &fs.PathError{Op: "open", Path: name, Err: errFault}
}

func TestDumperBrokenFS(t *testing.T) {
	for _, path := range []string{".", "x", "x/y"} {
		if err := new(Dumper).Dump(io.Discard, brokenFS{}, path); !errors.Is(err, errFault) {
			t.Errorf("Dump(%q) = %v; want %v", path, err, errFault)
		}
	}
}
