package derivation

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func TestInputReplacementsMissingOutput(t *testing.T) {
	drv, _ := readFixture(t, "4wvvbi4jwn0prsdxb7vs673qa5h9gr7x-foo.drv")
	for input := range drv.InputDerivations {
		drv.InputDerivations[input] = []string{"doesnotexist"}
	}
	if _, err := drv.InputReplacements(fixtureLookup(t)); err == nil || !strings.Contains(err.Error(), "doesnotexist") {
		t.Errorf("InputReplacements = %v; want an error naming the missing output", err)
	}
}

func TestValidateReview(t *testing.T) {
	const fixed = "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test"
	tests := map[string]func(d *Derivation){
		"UncleanInputSource": func(d *Derivation) {
			d.InputSources = []nix.StorePath{"/nix/store//0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar"}
		},
		"DotInputDerivation": func(d *Derivation) {
			d.InputDerivations["/nix/store/./0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"] = []string{"out"}
		},
		"MixedStoreDirectories": func(d *Derivation) {
			d.InputSources = []nix.StorePath{"/other/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar"}
		},
		"InvalidName": func(d *Derivation) { d.Env["name"] = "has space" },
		"DotName":     func(d *Derivation) { d.Env["name"] = ".-x" },
		"FixedWrongPath": func(d *Derivation) {
			d.Outputs = map[string]*Output{"out": {Path: fixed, HashAlgorithm: "r:sha256", Hash: strings.Repeat("0", 64)}}
		},
	}
	for name, mutate := range tests {
		d := minimal()
		mutate(d)
		if err := d.Validate(); err == nil {
			t.Errorf("%s: Validate() = <nil>; want error", name)
		}
	}

	// Floating outputs may use different methods with the same hash algorithm.
	d := minimal()
	d.Outputs = map[string]*Output{"out": {HashAlgorithm: "r:sha256"}, "dev": {HashAlgorithm: "sha256"}}
	if err := d.Validate(); err != nil {
		t.Errorf("floating outputs with mixed methods: %v", err)
	}
	d.Outputs["dev"].HashAlgorithm = "sha512"
	if err := d.Validate(); err == nil {
		t.Error("floating outputs with different algorithms: Validate() = <nil>")
	}

	// A fixed output's replacement uses the path its hash gives.
	bar, _ := readFixture(t, "0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv")
	want, err := bar.CalculateDrvReplacement(nil)
	if err != nil {
		t.Fatal(err)
	}
	bar.Outputs["out"].Path = fixed
	if got, err := bar.CalculateDrvReplacement(nil); err != nil || got != want {
		t.Errorf("replacement with a wrong recorded path = %s, %v; want %s", got, err, want)
	}
}

func TestUnmarshalTextUnsortedInputs(t *testing.T) {
	const out = `("out","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","","")`
	for name, inputs := range map[string]string{
		"OutputsUnsorted": `[("/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv",["out","dev"])],[]`,
		"OutputsDup":      `[("/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv",["out","out"])],[]`,
		"SourcesUnsorted": `[],["/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-b","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-a"]`,
	} {
		text := `Derive([` + out + `],` + inputs + `,"x86_64-linux","/bin/sh",[],[("name","test")])`
		if err := new(Derivation).UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%s: UnmarshalText = <nil>; want error", name)
		}
	}
}

func TestJSONNewerFormat(t *testing.T) {
	// `nix derivation show` in newer versions of Nix splits the method out
	// of hashAlgo, prints impure outputs as "impure": true, prints input
	// derivations as objects and adds the name.
	data := []byte(`{
		"name": "bar",
		"outputs": {"out": {"hash": "08813cbee9903c62be4c5027726a418a300da4500b2d369d3af9286f4815ceba",
			"hashAlgo": "sha256", "method": "nar",
			"path": "/nix/store/4q0pg5zpfmznxscq3avycvf9xdvx50n3-bar"}},
		"inputSrcs": [],
		"inputDrvs": {"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": {"dynamicOutputs": {}, "outputs": ["out"]}},
		"system": "x86_64-linux", "builder": "/bin/sh", "args": [],
		"env": {"name": "bar"}
	}`)
	var d Derivation
	if err := json.Unmarshal(data, &d); err != nil {
		t.Fatal(err)
	}
	if got := d.Outputs["out"].HashAlgorithm; got != "r:sha256" {
		t.Errorf("HashAlgorithm = %q; want r:sha256", got)
	}
	if got := d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"]; len(got) != 1 || got[0] != "out" {
		t.Errorf("input outputs = %q; want [out]", got)
	}
	paths, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := paths["out"], nix.StorePath("/nix/store/4q0pg5zpfmznxscq3avycvf9xdvx50n3-bar"); got != want {
		t.Errorf("output path = %s; want %s", got, want)
	}

	// Impure outputs.
	var o Output
	if err := json.Unmarshal([]byte(`{"hashAlgo":"sha256","method":"nar","impure":true}`), &o); err != nil {
		t.Fatal(err)
	}
	if k, err := o.Kind(); k != Impure || err != nil {
		t.Errorf("impure output Kind() = %v, %v", k, err)
	}
	if out, _ := json.Marshal(&o); string(out) != `{"hashAlgo":"r:sha256","impure":true}` {
		t.Errorf("impure output marshals to %s", out)
	}

	for name, bad := range map[string]string{
		"UnknownTopLevel": `{"outputs":{},"extra":1}`,
		"UnknownOutput":   `{"outputs":{"out":{"path":"/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","colour":"red"}}}`,
		"UnknownMethod":   `{"outputs":{"out":{"hashAlgo":"sha256","method":"git"}}}`,
		"MethodTwice":     `{"outputs":{"out":{"hashAlgo":"r:sha256","method":"nar"}}}`,
		"ImpureWithHash":  `{"outputs":{"out":{"hashAlgo":"sha256","hash":"00","impure":true}}}`,
		"DynamicOutputs":  `{"inputDrvs":{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv":{"dynamicOutputs":{"out":{}},"outputs":[]}}}`,
		"InputDrvNotList": `{"inputDrvs":{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv":5}}`,
		"NameMismatch":    `{"name":"a","env":{"name":"b"}}`,
		"WrongType":       `{"system":"new","builder":5}`,
	} {
		d := minimal()
		if err := d.UnmarshalJSON([]byte(bad)); err == nil {
			t.Errorf("%s: UnmarshalJSON = <nil>; want error", name)
		}
		if d.Platform != "x86_64-linux" {
			t.Errorf("%s: failed UnmarshalJSON changed the derivation", name)
		}
	}

	// Decoding replaces the derivation rather than merging into it.
	d2 := minimal()
	d2.Env["stale"] = "1"
	if err := json.Unmarshal([]byte(`{"env":{"name":"x"}}`), d2); err != nil {
		t.Fatal(err)
	}
	if _, ok := d2.Env["stale"]; ok || len(d2.Outputs) != 0 {
		t.Errorf("UnmarshalJSON merged into the old value: %+v", d2)
	}

	// Empty fields are written as empty lists and objects, as Nix does.
	out, err := json.Marshal(&Derivation{InputDerivations: map[nix.StorePath][]string{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": nil}})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "null") {
		t.Errorf("Marshal wrote null: %s", out)
	}
}

func TestReviewCoverage(t *testing.T) {
	// A fixed-output derivation with a name that is invalid in a store path.
	bar, _ := readFixture(t, "0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv")
	bar.Env["name"] = "bad name"
	if _, err := bar.CalculateDrvReplacement(nil); err == nil {
		t.Error("CalculateDrvReplacement with an invalid name = <nil>")
	}
	foo, _ := readFixture(t, "4wvvbi4jwn0prsdxb7vs673qa5h9gr7x-foo.drv")
	lookup := func(nix.StorePath) (*Derivation, error) { return bar, nil }
	if _, err := foo.InputReplacements(lookup); err == nil {
		t.Error("InputReplacements with an input with an invalid name = <nil>")
	}

	// Several distinct replacements are written sorted.
	d := minimal()
	d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a.drv"] = []string{"out"}
	d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b.drv"] = []string{"out"}
	repl := map[nix.StorePath]string{
		"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a.drv": "bbbb",
		"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b.drv": "aaaa",
	}
	aterm, err := d.appendATerm(nil, false, repl)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(aterm), `[("aaaa",["out"]),("bbbb",["out"])]`) {
		t.Errorf("replaced inputs not sorted: %s", aterm)
	}

	// Each method in the newer JSON format.
	for method, want := range map[string]string{"flat": "sha256", "nar": "r:sha256", "text": "text:sha256"} {
		var o Output
		if err := json.Unmarshal([]byte(`{"hashAlgo":"sha256","method":"`+method+`"}`), &o); err != nil || o.HashAlgorithm != want {
			t.Errorf("method %s: HashAlgorithm = %q, %v; want %q", method, o.HashAlgorithm, err, want)
		}
	}
	if err := new(Output).UnmarshalJSON([]byte(`{} {}`)); err == nil {
		t.Error("Output.UnmarshalJSON with trailing data = <nil>")
	}
}
