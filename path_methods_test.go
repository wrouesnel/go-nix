package nix

import (
	"encoding/json"
	slashpath "path"
	"strings"
	"testing"
)

func TestCleanStoreDirectory(t *testing.T) {
	tests := []struct {
		in   string
		want StoreDirectory
		err  bool
	}{
		{"/nix/store", "/nix/store", false},
		{"/nix/store/", "/nix/store", false},
		{"/nix//store/../store", "/nix/store", false},
		{"/", "/", false},
		{"nix/store", "", true},
		{"", "", true},
	}
	for _, test := range tests {
		got, err := CleanStoreDirectory(test.in)
		if got != test.want || (err != nil) != test.err {
			t.Errorf("CleanStoreDirectory(%q) = %q, %v; want %q, error=%t", test.in, got, err, test.want, test.err)
		}
	}
}

func TestStoreDirectoryFromEnvironment(t *testing.T) {
	tests := []struct {
		env  string
		want StoreDirectory
		err  bool
	}{
		{"", DefaultStoreDirectory, false},
		{"/opt/store/", "/opt/store", false},
		{"relative/store", "", true},
	}
	for _, test := range tests {
		t.Setenv("NIX_STORE_DIR", test.env)
		got, err := StoreDirectoryFromEnvironment()
		if got != test.want || (err != nil) != test.err {
			t.Errorf("with NIX_STORE_DIR=%q: StoreDirectoryFromEnvironment() = %q, %v; want %q, error=%t", test.env, got, err, test.want, test.err)
		}
	}
}

func TestStorePathParts(t *testing.T) {
	const p StorePath = "/nix/store/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv"
	if got := p.Dir(); got != DefaultStoreDirectory {
		t.Errorf("Dir() = %q", got)
	}
	if got := p.Base(); got != "ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv" {
		t.Errorf("Base() = %q", got)
	}
	if got := p.Digest(); got != "ib3sh3pcz10wsmavxvkdbayhqivbghlq" {
		t.Errorf("Digest() = %q", got)
	}
	if got := p.Name(); got != "hello-2.12.1.drv" {
		t.Errorf("Name() = %q", got)
	}
	if !p.IsDerivation() {
		t.Error("IsDerivation() = false")
	}

	var empty StorePath
	if empty.Dir() != "" || empty.Base() != "" || empty.Digest() != "" || empty.Name() != "" || empty.IsDerivation() {
		t.Error("empty StorePath has non-empty parts")
	}
	// Unvalidated short paths must not panic.
	short := StorePath("/nix/store/abc")
	if short.Digest() != "" || short.Name() != "" {
		t.Errorf("short path Digest, Name = %q, %q; want empty", short.Digest(), short.Name())
	}
}

func TestStorePathText(t *testing.T) {
	const p StorePath = "/nix/store/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv"
	b, err := p.MarshalText()
	if err != nil || string(b) != string(p) {
		t.Errorf("MarshalText() = %q, %v", b, err)
	}
	if _, err := StorePath("").MarshalText(); err == nil {
		t.Error("empty MarshalText() did not return an error")
	}

	var got StorePath
	if err := got.UnmarshalText([]byte("/nix/store/./ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv")); err != nil || got != p {
		t.Errorf("UnmarshalText = %q, %v; want %q (cleaned)", got, err, p)
	}
	if err := got.UnmarshalText([]byte("/nix/store/bad")); err == nil {
		t.Error("UnmarshalText of invalid path did not return an error")
	}
	if got != p {
		t.Errorf("UnmarshalText modified the path on error: %q", got)
	}

	// Store paths work as JSON values and map keys.
	in := map[StorePath][]StorePath{p: {p}}
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out map[StorePath][]StorePath
	if err := json.Unmarshal(data, &out); err != nil || len(out[p]) != 1 || out[p][0] != p {
		t.Errorf("JSON round trip = %v, %v (from %s)", out, err, data)
	}
}

func TestIsCleanAbs(t *testing.T) {
	for _, p := range []string{
		"", "/", "//", "/a", "/a/", "a", "a/b", "/a/b", "/a//b", "/.", "/..", "/a/.", "/a/..",
		"/a/./b", "/a/../b", "/.a", "/..a", "/a.", "/a..", "/a/.b/c", "/a/..b/c", "/...", "/a/...",
		"/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
	} {
		if got, want := isCleanAbs(p), slashpath.IsAbs(p) && slashpath.Clean(p) == p; got != want {
			t.Errorf("isCleanAbs(%q) = %t; want %t", p, got, want)
		}
	}
}

func FuzzIsCleanAbs(f *testing.F) {
	for _, p := range []string{"/", "/a/b", "/a/../b", "//", "/./", "/nix/store/x-y"} {
		f.Add(p)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if got, want := isCleanAbs(p), slashpath.IsAbs(p) && slashpath.Clean(p) == p; got != want {
			t.Errorf("isCleanAbs(%q) = %t; want %t", p, got, want)
		}
		if sp, err := ParseStorePath(p); err == nil {
			if got, want := string(sp.Dir()), slashpath.Dir(string(sp)); got != want {
				t.Errorf("ParseStorePath(%q).Dir() = %q; want %q", p, got, want)
			}
			if string(sp) != slashpath.Clean(p) {
				t.Errorf("ParseStorePath(%q) = %q; want %q", p, sp, slashpath.Clean(p))
			}
		}
	})
}

func TestStorePathInDir(t *testing.T) {
	paths := []StorePath{
		"/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
		"/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
		"/nix/store2/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
		"/nix/store/sub/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
		"/nix/stor/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
		"",
	}
	dirs := []StoreDirectory{"/nix/store", "/", "/nix/store2", "/nix", "/nix/stor", "/nix/store/sub"}
	for _, p := range paths {
		for _, dir := range dirs {
			if got, want := p.inDir(dir), p != "" && p.Dir() == dir; got != want {
				t.Errorf("StorePath(%q).inDir(%q) = %t; want %t", p, dir, got, want)
			}
		}
	}
}

func TestStorePathPartsMatchPathPackage(t *testing.T) {
	for _, p := range []StorePath{
		"/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1",
		"/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello.drv",
		"/a/b/c/s66mzxpvicwk07gjbjfw9izjfa797vsw-x",
	} {
		if got, want := p.Base(), slashpath.Base(string(p)); got != want {
			t.Errorf("%q.Base() = %q; want %q", p, got, want)
		}
		if got, want := string(p.Dir()), slashpath.Dir(string(p)); got != want {
			t.Errorf("%q.Dir() = %q; want %q", p, got, want)
		}
		if got, want := p.IsDerivation(), strings.HasSuffix(slashpath.Base(string(p)), ".drv"); got != want {
			t.Errorf("%q.IsDerivation() = %t; want %t", p, got, want)
		}
	}
}

func TestStoreDirectoryObjectUnclean(t *testing.T) {
	const name = "s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1"
	for _, dir := range []StoreDirectory{"/nix//store", "/nix/store/", "/nix/./store"} {
		p, err := dir.Object(name)
		if err != nil || p != "/nix/store/"+name {
			t.Errorf("StoreDirectory(%q).Object(name) = %q, %v; want /nix/store/%s", dir, p, err, name)
		}
	}
	if p, err := StoreDirectory("/nix/store").Object("tooshort"); err == nil {
		t.Errorf("Object(tooshort) = %q; want error", p)
	}
}

func TestParseStorePathDotNames(t *testing.T) {
	const digest = "/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-"
	// Nix's checkName rejects "." and ".." as the first dash-separated component.
	for _, name := range []string{".", "..", ".-foo", "..-foo", ".-", "..-"} {
		if p, err := ParseStorePath(digest + name); err == nil {
			t.Errorf("ParseStorePath(%q) = %q; want error", digest+name, p)
		}
	}
	for _, name := range []string{".foo", "..foo", "...", "...-foo", "a.", "a..", ".a-b", "-.", "x-.-y"} {
		if _, err := ParseStorePath(digest + name); err != nil {
			t.Errorf("ParseStorePath(%q): %v", digest+name, err)
		}
	}
}
