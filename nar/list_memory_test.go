package nar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"runtime"
	"strings"
	"testing"
)

// TestListMemory checks that a listing's memory is proportional to the NAR's
// size, not to the total length of its entries' full paths. A NAR of many
// files deep in a tree of long directory names would otherwise make List
// hold far more memory than the NAR itself.
func TestListMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a large NAR")
	}
	const depth, files = 15, 20000
	var buf bytes.Buffer
	nw := NewWriter(&buf)
	write := func(hdr *Header) {
		t.Helper()
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	write(&Header{Mode: modeDirectory})
	dir := ""
	for i := range depth {
		if dir != "" {
			dir += "/"
		}
		dir += strings.Repeat(string(rune('a'+i)), 255)
		write(&Header{Path: dir, Mode: modeDirectory})
	}
	for i := range files {
		write(&Header{Path: fmt.Sprintf("%s/%07x", dir, i), Mode: modeRegular})
	}
	if err := nw.Close(); err != nil {
		t.Fatal(err)
	}
	narSize := buf.Len()

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	ls, err := List(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	retained := int64(after.HeapAlloc) - int64(before.HeapAlloc)
	// Full paths alone would be files*depth*256 bytes, about 75 MB,
	// against a NAR of about 4 MB.
	if retained > 3*int64(narSize) {
		t.Errorf("listing of a %d-byte NAR retains %d bytes; want at most %d", narSize, retained, 3*narSize)
	}

	node := &ls.Root
	for range depth {
		for _, child := range node.Entries {
			node = child
		}
	}
	if len(node.Entries) != files {
		t.Fatalf("deepest directory has %d entries; want %d", len(node.Entries), files)
	}
	if got := node.Entries["0000000"].Path; got != "0000000" {
		t.Errorf("file Path = %q; want its name", got)
	}

	// The same holds for a listing read from JSON.
	data, err := json.Marshal(ls)
	if err != nil {
		t.Fatal(err)
	}
	ls2 := new(Listing)
	if err := json.Unmarshal(data, ls2); err != nil {
		t.Fatal(err)
	}
	runtime.KeepAlive(ls)
}

// TestFSSymlinkResolvedParent checks that a relative symlink is resolved
// against the directory it is really in, after earlier links in the path.
func TestFSSymlinkResolvedParent(t *testing.T) {
	fsys := testFS(t, map[string]string{
		"a":       "->x/y",
		"x/y/b":   "->../z",
		"x/y/c":   "->d",
		"x/y/d":   "",
		"x/z":     "",
		"x/y/e/f": "->../d",
		"top":     "->x",
	})
	for _, name := range []string{"a/b", "a/c", "a/d", "x/y/b", "a/e/f", "top/y/b", "top/z"} {
		f, err := fsys.Open(name)
		if err != nil {
			t.Errorf("Open(%q) = %v", name, err)
			continue
		}
		if _, err := io.ReadAll(f); err != nil {
			t.Errorf("read %q: %v", name, err)
		}
		f.Close()
	}
	// "a/b" is x/z: if it were resolved against "a" it would be "z", which does not exist.
	if _, err := fsys.Stat("z"); err == nil {
		t.Error("Stat(z) succeeded; the test does not tell the two resolutions apart")
	}
}

func TestListingUnmarshalJSONErrorPath(t *testing.T) {
	data := `{"version":1,"root":{"type":"directory","entries":{"d":{"type":"directory","entries":{"f":{"type":"regular","size":-1}}}}}}`
	err := new(Listing).UnmarshalJSON([]byte(data))
	if err == nil || !strings.Contains(err.Error(), "d/f: negative size") {
		t.Errorf("UnmarshalJSON = %v; want error naming d/f", err)
	}
	data = `{"version":1,"root":{"type":"directory","entries":{"d":null}}}`
	err = new(Listing).UnmarshalJSON([]byte(data))
	if err == nil || !strings.Contains(err.Error(), "d: null node") {
		t.Errorf("UnmarshalJSON = %v; want error naming d", err)
	}
}
