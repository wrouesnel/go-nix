package nar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	slashpath "path"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
)

// testTreeFS returns test's entries as a file system rooted at "root",
// and a ReadLink function for its symlinks.
func testTreeFS(entries []testEntry) (fstest.MapFS, func(string) (string, error)) {
	fsys := make(fstest.MapFS)
	symlinks := make(map[string]string)
	for _, ent := range entries {
		path := slashpath.Join("root", ent.header.Path)
		fsys[path] = &fstest.MapFile{
			Mode: ent.header.Mode,
			Data: []byte(ent.data),
		}
		if ent.header.Mode.Type() == fs.ModeSymlink {
			symlinks[path] = ent.header.LinkTarget
		}
	}
	readLink := func(path string) (string, error) {
		target, ok := symlinks[path]
		if !ok {
			return "", &fs.PathError{Op: "readlink", Path: path, Err: fs.ErrInvalid}
		}
		return target, nil
	}
	return fsys, readLink
}

func TestDumperWriterFunc(t *testing.T) {
	for _, test := range narTests {
		if test.err || test.ignoreContents {
			continue
		}
		want := readTestData(t, test.dataFile)

		// Each way of supplying the contents must give the expected NAR,
		// and the Dumper field and the option must behave the same.
		supplies := map[string]func(fsys fs.FS) WriteFunc{
			"Write": func(fsys fs.FS) WriteFunc {
				return func(w *Writer, hdr *Header, fsPath string) error {
					data, err := fs.ReadFile(fsys, fsPath)
					if err != nil {
						return err
					}
					_, err = w.Write(data)
					return err
				}
			},
			"Skip": func(fsys fs.FS) WriteFunc {
				return func(w *Writer, hdr *Header, fsPath string) error {
					data, err := fs.ReadFile(fsys, fsPath)
					if err != nil {
						return err
					}
					uw, err := w.Skip(hdr.Size)
					if err != nil {
						return err
					}
					_, err = uw.Write(data)
					return err
				}
			},
		}
		for supplyName, supply := range supplies {
			for _, viaOption := range []bool{false, true} {
				name := test.name + "/" + supplyName + "/Field"
				if viaOption {
					name = test.name + "/" + supplyName + "/Option"
				}
				t.Run(name, func(t *testing.T) {
					fsys, readLink := testTreeFS(test.want)
					var calls []string
					wf := supply(fsys)
					counted := func(w *Writer, hdr *Header, fsPath string) error {
						calls = append(calls, fsPath)
						if got := w.Offset(); got != hdr.ContentOffset {
							t.Errorf("%s: Offset() = %d; want hdr.ContentOffset = %d", fsPath, got, hdr.ContentOffset)
						}
						return wf(w, hdr, fsPath)
					}
					d := &Dumper{ReadLink: readLink}
					var opts []DumpOptions
					if viaOption {
						opts = append(opts, WithWriterFunc(counted))
					} else {
						d.WriterFunc = counted
					}

					var buf bytes.Buffer
					if err := d.Dump(&buf, fsys, "root", opts...); err != nil {
						t.Fatal(err)
					}
					if diff := cmp.Diff(want, buf.Bytes()); diff != "" {
						t.Errorf("-want +got:\n%s", diff)
					}

					var wantCalls []string
					for _, ent := range test.want {
						if ent.header.Mode.IsRegular() {
							wantCalls = append(wantCalls, slashpath.Join("root", ent.header.Path))
						}
					}
					if diff := cmp.Diff(wantCalls, calls); diff != "" {
						t.Errorf("WriteFunc calls (-want +got):\n%s", diff)
					}
				})
			}
		}
	}

	t.Run("Error", func(t *testing.T) {
		fsys := fstest.MapFS{"a": &fstest.MapFile{Mode: 0o644, Data: []byte("x")}}
		sentinel := errors.New("sentinel")
		d := &Dumper{WriterFunc: func(*Writer, *Header, string) error { return sentinel }}
		if err := d.Dump(io.Discard, fsys, "a"); !errors.Is(err, sentinel) {
			t.Errorf("Dump = %v; want %v", err, sentinel)
		}
	})

	t.Run("ShortSupply", func(t *testing.T) {
		// A WriteFunc that supplies too few bytes must make the dump fail.
		fsys := fstest.MapFS{"a": &fstest.MapFile{Mode: 0o644, Data: []byte("xyz")}}
		d := &Dumper{WriterFunc: func(w *Writer, hdr *Header, fsPath string) error {
			_, err := w.Write([]byte("x"))
			return err
		}}
		err := d.Dump(io.Discard, fsys, "a")
		if err == nil || !strings.Contains(err.Error(), "remaining") {
			t.Errorf("Dump = %v; want bytes remaining error", err)
		}
	})
}

func TestDumpPathWriterFunc(t *testing.T) {
	// Mirror a store-style use: dump a directory from the real file system,
	// opening each file by joining fsPath to the dumped path's parent
	// and copying it straight to the underlying writer with Skip.
	parent := t.TempDir()
	root := filepath.Join(parent, "root")
	files := map[string]string{
		"a.txt":     "hello\n",
		"dir/b.txt": "world, with more bytes\n",
		"dir/empty": "",
		"dir/sub/c": "c",
	}
	for name, data := range files {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	var want bytes.Buffer
	if err := DumpPath(&want, root); err != nil {
		t.Fatal(err)
	}

	var got bytes.Buffer
	var seen []string
	err := DumpPath(&got, root, WithWriterFunc(func(w *Writer, hdr *Header, fsPath string) error {
		seen = append(seen, fsPath)
		if hdr.Size == 0 {
			return nil
		}
		f, err := os.Open(filepath.Join(parent, filepath.FromSlash(fsPath)))
		if err != nil {
			return err
		}
		defer f.Close()
		uw, err := w.Skip(hdr.Size)
		if err != nil {
			return err
		}
		_, err = io.Copy(uw, f)
		return err
	}))
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want.Bytes(), got.Bytes()); diff != "" {
		t.Errorf("-want +got:\n%s", diff)
	}
	wantSeen := []string{"root/a.txt", "root/dir/b.txt", "root/dir/empty", "root/dir/sub/c"}
	if diff := cmp.Diff(wantSeen, seen); diff != "" {
		t.Errorf("fsPath values (-want +got):\n%s", diff)
	}

	// The result must read back to the same files.
	nr := NewReader(&got)
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if !hdr.Mode.IsRegular() {
			continue
		}
		data, err := io.ReadAll(nr)
		if err != nil {
			t.Fatal(err)
		}
		if want := files[hdr.Path]; string(data) != want {
			t.Errorf("%s = %q; want %q", hdr.Path, data, want)
		}
	}
}
