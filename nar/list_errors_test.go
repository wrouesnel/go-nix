package nar

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			ls := wantListing()
			if err := json.Unmarshal([]byte(data), ls); err == nil {
				t.Fatal("Unmarshal = <nil>; want error")
			}
			if ls.Root.Entries == nil {
				t.Error("UnmarshalJSON modified the listing on error")
			}
		})
	}

	// Executable false is a plain regular file; nested paths are recorded.
	ls := new(Listing)
	data := `{"version":1,"root":{"type":"directory","entries":{"d":{"type":"directory","entries":{"f":{"type":"regular","executable":false,"size":3,"narOffset":8}}}}}}`
	if err := json.Unmarshal([]byte(data), ls); err != nil {
		t.Fatal(err)
	}
	f := ls.Root.Entries["d"].Entries["f"]
	if f.Path != "d/f" || f.Mode != modeRegular || f.Size != 3 || f.ContentOffset != 8 {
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
