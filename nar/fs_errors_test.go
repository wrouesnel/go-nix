package nar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strings"
	"testing"
)

// testFS builds an FS over a listing of a root directory with the given
// entries, each a regular file (contents "data" at offset 0),
// or a symlink if the value starts with "->".
func testFS(t *testing.T, entries map[string]string) *FS {
	t.Helper()
	root := &ListingNode{Header: Header{Mode: modeDirectory}, Entries: map[string]*ListingNode{}}
	for path, v := range entries {
		dir := root
		parts := strings.Split(path, "/")
		for i, name := range parts[:len(parts)-1] {
			next := dir.Entries[name]
			if next == nil {
				next = &ListingNode{
					Header:  Header{Path: strings.Join(parts[:i+1], "/"), Mode: modeDirectory},
					Entries: map[string]*ListingNode{},
				}
				dir.Entries[name] = next
			}
			dir = next
		}
		node := &ListingNode{Header: Header{Path: path, Mode: modeRegular, Size: 4}}
		if target, ok := strings.CutPrefix(v, "->"); ok {
			node.Header = Header{Path: path, Mode: modeSymlink, LinkTarget: target, Size: int64(len(target))}
		}
		dir.Entries[parts[len(parts)-1]] = node
	}
	fsys, err := NewFS(strings.NewReader("data"), &Listing{Root: *root})
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

func TestFSSymlinkLoops(t *testing.T) {
	fsys := testFS(t, map[string]string{
		"self":  "->self",
		"a":     "->b",
		"b":     "->a",
		"d/up":  "->../d/up",
		"loopd": "->loopd/x",
		"file":  "",
		"abs":   "->/etc/passwd",
		"out":   "->../escape",
	})
	for _, name := range []string{"self", "a", "b", "d/up", "loopd", "self/x"} {
		if _, err := fsys.Open(name); !errors.Is(err, errSymlinkLoop) {
			t.Errorf("Open(%q) = %v; want %v", name, err, errSymlinkLoop)
		}
		if _, err := fsys.Stat(name); !errors.Is(err, errSymlinkLoop) {
			t.Errorf("Stat(%q) = %v; want %v", name, err, errSymlinkLoop)
		}
	}
	// Absolute targets and targets outside the archive cannot be followed.
	for _, name := range []string{"abs", "out"} {
		if _, err := fsys.Open(name); err == nil {
			t.Errorf("Open(%q) = <nil>; want error", name)
		}
	}
	// ReadLink does not follow the link itself.
	if got, err := fsys.ReadLink("self"); got != "self" || err != nil {
		t.Errorf("ReadLink(self) = %q, %v", got, err)
	}
}

func TestFSSymlinkChain(t *testing.T) {
	// A chain of exactly maxSymlinks links resolves; one more does not.
	entries := map[string]string{"target": ""}
	for i := 0; i < maxSymlinks+1; i++ {
		next := fmt.Sprintf("l%d", i+1)
		if i == maxSymlinks {
			next = "target"
		}
		entries[fmt.Sprintf("l%d", i)] = "->" + next
	}
	fsys := testFS(t, entries)
	if _, err := fsys.Stat("l1"); err != nil {
		t.Errorf("Stat(chain of %d links) = %v", maxSymlinks, err)
	}
	if _, err := fsys.Stat("l0"); !errors.Is(err, errSymlinkLoop) {
		t.Errorf("Stat(chain of %d links) = %v; want %v", maxSymlinks+1, err, errSymlinkLoop)
	}
}

func TestFSErrors(t *testing.T) {
	fsys := testFS(t, map[string]string{
		"file":     "",
		"dir/f":    "",
		"dir/link": "->f",
		"dirlink":  "->dir",
	})
	tests := []struct {
		name string
		op   func() error
		want error
	}{
		{"OpenMissing", func() error { _, err := fsys.Open("nope"); return err }, fs.ErrNotExist},
		{"OpenInvalid", func() error { _, err := fsys.Open("/file"); return err }, fs.ErrInvalid},
		{"OpenThroughFile", func() error { _, err := fsys.Open("file/x"); return err }, fs.ErrNotExist},
		{"StatMissing", func() error { _, err := fsys.Stat("dir/nope"); return err }, fs.ErrNotExist},
		{"ReadDirMissing", func() error { _, err := fsys.ReadDir("nope"); return err }, fs.ErrNotExist},
		{"ReadDirFile", func() error { _, err := fsys.ReadDir("file"); return err }, nil},
		{"ReadLinkDot", func() error { _, err := fsys.ReadLink("."); return err }, fs.ErrInvalid},
		{"ReadLinkInvalid", func() error { _, err := fsys.ReadLink("a/../b"); return err }, fs.ErrInvalid},
		{"ReadLinkMissingParent", func() error { _, err := fsys.ReadLink("nope/link"); return err }, fs.ErrNotExist},
		{"ReadLinkMissing", func() error { _, err := fsys.ReadLink("dir/nope"); return err }, fs.ErrNotExist},
		{"ReadLinkNotLink", func() error { _, err := fsys.ReadLink("file"); return err }, nil},
	}
	for _, test := range tests {
		err := test.op()
		var pathErr *fs.PathError
		if !errors.As(err, &pathErr) {
			t.Errorf("%s: error = %v; want a *fs.PathError", test.name, err)
			continue
		}
		if test.want != nil && !errors.Is(err, test.want) {
			t.Errorf("%s: error = %v; want %v", test.name, err, test.want)
		}
	}

	// ReadLink resolves symlinks in the parent directory.
	if got, err := fsys.ReadLink("dirlink/link"); got != "f" || err != nil {
		t.Errorf("ReadLink(dirlink/link) = %q, %v; want f", got, err)
	}
	if entries, err := fsys.ReadDir("dirlink"); err != nil || len(entries) != 2 {
		t.Errorf("ReadDir(dirlink) = %v, %v; want 2 entries", entries, err)
	}
}

func TestFSDir(t *testing.T) {
	fsys := testFS(t, map[string]string{"a": "", "b": "", "c": ""})
	f, err := fsys.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Read(make([]byte, 1)); err == nil {
		t.Error("Read on a directory = <nil>; want error")
	}
	info, err := f.Stat()
	if err != nil || !info.IsDir() || info.Name() != "" {
		t.Errorf("Stat() = %v, %v", info, err)
	}
	if sys, ok := info.Sys().(*Header); !ok || sys.Mode != modeDirectory {
		t.Errorf("Sys() = %#v; want the root *Header", info.Sys())
	}
	if !info.ModTime().Equal(info.ModTime()) || info.ModTime().Unix() != 0 {
		t.Errorf("ModTime() = %v; want the Unix epoch", info.ModTime())
	}

	dir := f.(fs.ReadDirFile)
	var names []string
	for {
		entries, err := dir.ReadDir(2)
		for _, e := range entries {
			names = append(names, e.Name())
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if strings.Join(names, ",") != "a,b,c" {
		t.Errorf("paged ReadDir names = %v; want a,b,c", names)
	}
	if entries, err := dir.ReadDir(-1); len(entries) != 0 || err != nil {
		t.Errorf("ReadDir(-1) after the end = %v, %v; want none, <nil>", entries, err)
	}
}

func TestValidateFilename(t *testing.T) {
	for _, good := range []string{"a", "..a", ".hidden", strings.Repeat("x", EntryNameMaxLen), "ünïcode"} {
		if err := ValidateFilename(good); err != nil {
			t.Errorf("ValidateFilename(%.20q) = %v", good, err)
		}
	}
	for _, bad := range []string{"", ".", "..", "a/b", "a\x00", "\xff", strings.Repeat("x", EntryNameMaxLen+1)} {
		if err := ValidateFilename(bad); err == nil {
			t.Errorf("ValidateFilename(%.20q) = <nil>", bad)
		}
	}
}

func TestFSDirEntry(t *testing.T) {
	fsys := testFS(t, map[string]string{"dir/f": "", "link": "->dir"})
	entries, err := fsys.ReadDir(".")
	if err != nil || len(entries) != 2 {
		t.Fatalf("ReadDir(.) = %v, %v", entries, err)
	}
	dir, link := entries[0], entries[1]
	if dir.Name() != "dir" || !dir.IsDir() || dir.Type() != fs.ModeDir {
		t.Errorf("dir entry = %v", dir)
	}
	if link.Name() != "link" || link.IsDir() || link.Type() != fs.ModeSymlink {
		t.Errorf("link entry = %v", link)
	}
	if info, err := link.Info(); err != nil || info.Mode().Type() != fs.ModeSymlink || info.Name() != "link" {
		t.Errorf("link.Info() = %v, %v", info, err)
	}
	if got, want := fmt.Sprint(dir), fs.FormatDirEntry(dir); got != want || !strings.Contains(got, "dir") {
		t.Errorf("String() = %q; want %q", got, want)
	}
}
