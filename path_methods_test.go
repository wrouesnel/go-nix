package nix

import (
	"encoding/json"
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
