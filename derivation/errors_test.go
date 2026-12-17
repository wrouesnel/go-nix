package derivation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/wrouesnel/go-nix"
	"github.com/wrouesnel/go-nix/nixbase32"
)

func TestUnmarshalTextTruncated(t *testing.T) {
	// Every proper prefix of a valid derivation is an error,
	// and a failed parse leaves the receiver unchanged.
	for _, name := range fixtures(t) {
		_, data := readFixture(t, name)
		for n := 0; n < len(data); n++ {
			d := minimal()
			if err := d.UnmarshalText(data[:n]); err == nil {
				t.Errorf("%s: UnmarshalText(first %d of %d bytes) = <nil>", name, n, len(data))
				break
			}
			if d.Name() != "test" {
				t.Errorf("%s: failed UnmarshalText modified the receiver", name)
				break
			}
		}
	}
}

func TestUnmarshalTextCorrupt(t *testing.T) {
	// Replacing any structural byte with another is an error or a
	// different, valid derivation: it never panics or reads out of range.
	_, data := readFixture(t, "4wvvbi4jwn0prsdxb7vs673qa5h9gr7x-foo.drv")
	for i, c := range data {
		if !strings.ContainsRune(`()[],"\`, rune(c)) {
			continue
		}
		for _, r := range []byte(`()[],"\x`) {
			if r == c {
				continue
			}
			corrupt := bytes.Clone(data)
			corrupt[i] = r
			new(Derivation).UnmarshalText(corrupt)
		}
	}
}

func TestReadDerivationErrors(t *testing.T) {
	sentinel := errors.New("sentinel")
	if _, err := ReadDerivation(errReader{sentinel}); !errors.Is(err, sentinel) {
		t.Errorf("ReadDerivation(failing reader) = %v; want %v", err, sentinel)
	}
	if _, err := ReadDerivation(strings.NewReader("Derive(")); err == nil {
		t.Error("ReadDerivation(truncated) = <nil>")
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestWriteDerivation(t *testing.T) {
	for _, name := range fixtures(t) {
		drv, data := readFixture(t, name)
		var buf bytes.Buffer
		if err := drv.WriteDerivation(&buf); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(buf.Bytes(), data) {
			t.Errorf("%s: WriteDerivation does not reproduce the file", name)
		}
	}
	sentinel := errors.New("sentinel")
	if err := minimal().WriteDerivation(failWriter{sentinel}); !errors.Is(err, sentinel) {
		t.Errorf("WriteDerivation(failing writer) = %v; want %v", err, sentinel)
	}
}

type failWriter struct{ err error }

func (w failWriter) Write([]byte) (int, error) { return 0, w.err }

func TestPathsInvalidName(t *testing.T) {
	// A name that is not valid in a store path is an error,
	// for every kind of path.
	d := minimal()
	d.Env["name"] = "bad name"
	if _, err := d.DrvPath(nix.DefaultStoreDirectory); err == nil {
		t.Error("DrvPath with an invalid name = <nil>")
	}
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths (input-addressed) with an invalid name = <nil>")
	}
	d.Outputs = map[string]*Output{"out": {
		Path:          "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test",
		HashAlgorithm: "sha256",
		Hash:          strings.Repeat("0", 64),
	}}
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths (fixed-output) with an invalid name = <nil>")
	}
}

func TestCalculateOutputPathsText(t *testing.T) {
	// A text-hashed fixed output has the path Nix's makeTextPath gives
	// for its hash with no references: the path builtins.toFile would give
	// a file with the same name and contents.
	contents := sha256.Sum256([]byte("hello\n"))
	d := minimal()
	d.Outputs = map[string]*Output{"out": {
		Path:          "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test",
		HashAlgorithm: "text:sha256",
		Hash:          hex.EncodeToString(contents[:]),
	}}
	paths, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := sha256.Sum256([]byte("text:sha256:" + hex.EncodeToString(contents[:]) + ":/nix/store:test"))
	var compressed [20]byte
	nix.CompressHash(compressed[:], fingerprint[:])
	want := nix.StorePath("/nix/store/" + nixbase32.EncodeToString(compressed[:]) + "-test")
	if paths["out"] != want {
		t.Errorf("text output path = %s; want %s", paths["out"], want)
	}

	// Text hashing is only defined for sha256.
	d.Outputs["out"].HashAlgorithm = "text:sha1"
	d.Outputs["out"].Hash = strings.Repeat("0", 40)
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths with text:sha1 = <nil>")
	}
}

func TestCalculateDrvReplacementErrors(t *testing.T) {
	d := minimal()
	d.Outputs = map[string]*Output{}
	if _, err := d.CalculateDrvReplacement(nil); err == nil {
		t.Error("CalculateDrvReplacement with no outputs = <nil>")
	}
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths with no outputs = <nil>")
	}

	d = minimal()
	d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"] = []string{"out"}
	if _, err := d.CalculateDrvReplacement(nil); err == nil {
		t.Error("CalculateDrvReplacement without input replacements = <nil>")
	}

	// An input whose replacement cannot be computed is reported.
	const input nix.StorePath = "/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"
	lookup := func(nix.StorePath) (*Derivation, error) {
		bad := minimal()
		bad.Outputs = map[string]*Output{}
		return bad, nil
	}
	if _, err := d.InputReplacements(lookup); err == nil || !strings.Contains(err.Error(), string(input)) {
		t.Errorf("InputReplacements with an input with no outputs = %v; want an error naming %s", err, input)
	}
}

func TestInputReplacementsLookupReturnsNil(t *testing.T) {
	d := minimal()
	d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"] = []string{"out"}
	lookup := func(nix.StorePath) (*Derivation, error) { return nil, nil }
	if _, err := d.InputReplacements(lookup); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("InputReplacements with a lookup returning nil = %v; want a not found error", err)
	}
}

func TestMakeStorePathRejectsSlash(t *testing.T) {
	// A name with a slash must not produce a path to some other object.
	name := "x/" + strings.Repeat("0", 32) + "-y"
	if p, err := makeStorePath(nix.DefaultStoreDirectory, "text", strings.Repeat("0", 64), name); err == nil {
		t.Errorf("makeStorePath(name %q) = %s; want error", name, p)
	}
	for _, dir := range []nix.StoreDirectory{"/nix/store", "/"} {
		p, err := makeStorePath(dir, "text", strings.Repeat("0", 64), "ok")
		if err != nil || p.Dir() != dir {
			t.Errorf("makeStorePath(%s) = %s, %v", dir, p, err)
		}
	}
}
