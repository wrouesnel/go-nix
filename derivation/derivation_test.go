package derivation

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/wrouesnel/go-nix"
)

// fixtures returns the names of the .drv files in testdata.
// Each is named after the store path Nix wrote it to.
func fixtures(tb testing.TB) []string {
	tb.Helper()
	names, err := filepath.Glob(filepath.Join("testdata", "*.drv"))
	if err != nil {
		tb.Fatal(err)
	}
	if len(names) < 15 {
		tb.Fatalf("found only %d fixtures", len(names))
	}
	for i := range names {
		names[i] = filepath.Base(names[i])
	}
	return names
}

func readFixture(tb testing.TB, name string) (*Derivation, []byte) {
	tb.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		tb.Fatal(err)
	}
	drv, err := ReadDerivation(bytes.NewReader(data))
	if err != nil {
		tb.Fatalf("ReadDerivation(%s): %v", name, err)
	}
	return drv, data
}

// fixtureLookup looks derivations up in testdata.
func fixtureLookup(tb testing.TB) func(nix.StorePath) (*Derivation, error) {
	return func(path nix.StorePath) (*Derivation, error) {
		data, err := os.ReadFile(filepath.Join("testdata", path.Base()))
		if err != nil {
			return nil, err
		}
		return ReadDerivation(bytes.NewReader(data))
	}
}

func TestFixtures(t *testing.T) {
	verifiedOutputs := 0
	for _, name := range fixtures(t) {
		t.Run(name, func(t *testing.T) {
			drv, data := readFixture(t, name)

			// Writing must reproduce the file byte for byte.
			got, err := drv.MarshalText()
			if err != nil {
				t.Fatal("MarshalText:", err)
			}
			if !bytes.Equal(got, data) {
				t.Errorf("MarshalText() =\n%s\nwant\n%s", got, data)
			}
			var buf bytes.Buffer
			if err := drv.WriteDerivation(&buf); err != nil || !bytes.Equal(buf.Bytes(), data) {
				t.Errorf("WriteDerivation wrote different bytes (err=%v)", err)
			}

			// The .drv path must match the one Nix chose.
			drvPath, err := drv.DrvPath(nix.DefaultStoreDirectory)
			if err != nil {
				t.Fatal("DrvPath:", err)
			}
			if want := nix.DefaultStoreDirectory.Join(name); string(drvPath) != want {
				t.Errorf("DrvPath() = %s; want %s", drvPath, want)
			}

			// The output paths must match the ones Nix computed,
			// if all the inputs are fixtures too.
			replacements, err := drv.InputReplacements(fixtureLookup(t))
			if errors.Is(err, os.ErrNotExist) {
				t.Logf("skipping output paths: %v", err)
				return
			}
			if err != nil {
				t.Fatal("InputReplacements:", err)
			}
			paths, err := drv.CalculateOutputPaths(nix.DefaultStoreDirectory, replacements)
			if err != nil {
				t.Fatal("CalculateOutputPaths:", err)
			}
			want := make(map[string]nix.StorePath)
			for outputName, o := range drv.Outputs {
				want[outputName] = o.Path
			}
			if diff := cmp.Diff(want, paths); diff != "" {
				t.Errorf("CalculateOutputPaths (-want +got):\n%s", diff)
			}
			verifiedOutputs++
		})
	}
	if verifiedOutputs < 10 {
		t.Errorf("verified output paths of only %d fixtures", verifiedOutputs)
	}
}

func TestFixtureContents(t *testing.T) {
	drv, _ := readFixture(t, "m5j1yp47lw1psd9n6bzina1167abbprr-bash44-023.drv")
	wantOutputs := map[string]*Output{
		"out": {
			Path:          "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-bash44-023",
			HashAlgorithm: "sha256",
			Hash:          "4fec236f3fbd3d0c47b893fdfa9122142a474f6ef66c20ffb6c0f4864dd591b6",
		},
	}
	if diff := cmp.Diff(wantOutputs, drv.Outputs); diff != "" {
		t.Errorf("Outputs (-want +got):\n%s", diff)
	}
	if drv.Platform != "builtin" || drv.Builder != "builtin:fetchurl" {
		t.Errorf("Platform, Builder = %q, %q; want builtin, builtin:fetchurl", drv.Platform, drv.Builder)
	}
	if got, want := drv.Env["url"], "https://ftpmirror.gnu.org/bash/bash-4.4-patches/bash44-023"; got != want {
		t.Errorf(`Env["url"] = %q; want %q`, got, want)
	}
	if got := drv.Name(); got != "bash44-023" {
		t.Errorf("Name() = %q; want bash44-023", got)
	}
	if kind, err := drv.Type(); kind != FixedOutput || err != nil {
		t.Errorf("Type() = %v, %v; want %v, <nil>", kind, err, FixedOutput)
	}

	// Escaped JSON in the environment must unescape to valid JSON.
	drv, _ = readFixture(t, "292w8yzv5nn7nhdpxcs8b7vby2p27s09-nested-json.drv")
	var nested struct{ Hello string }
	if err := json.Unmarshal([]byte(drv.Env["json"]), &nested); err != nil {
		t.Fatal(err)
	}
	if nested.Hello != "moto\n" {
		t.Errorf("nested Hello = %q; want %q", nested.Hello, "moto\n")
	}

	// Structured attributes keep the name in __json.
	drv, _ = readFixture(t, "9lj1lkjm2ag622mh4h9rpy6j607an8g2-structured-attrs.drv")
	if _, ok := drv.Env["name"]; ok {
		t.Error("structured-attrs fixture has a name variable; test is not testing __json")
	}
	if got := drv.Name(); got != "structured-attrs" {
		t.Errorf("Name() = %q; want structured-attrs", got)
	}

	// Inputs.
	drv, _ = readFixture(t, "4wvvbi4jwn0prsdxb7vs673qa5h9gr7x-foo.drv")
	wantInputs := map[nix.StorePath][]string{
		"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": {"out"},
	}
	if diff := cmp.Diff(wantInputs, drv.InputDerivations); diff != "" {
		t.Errorf("InputDerivations (-want +got):\n%s", diff)
	}
}

func TestJSON(t *testing.T) {
	jsonFiles, err := filepath.Glob(filepath.Join("testdata", "*.drv.json"))
	if err != nil {
		t.Fatal(err)
	}
	if len(jsonFiles) == 0 {
		t.Fatal("no JSON fixtures")
	}
	for _, jsonFile := range jsonFiles {
		name := strings.TrimSuffix(filepath.Base(jsonFile), ".json")
		t.Run(name, func(t *testing.T) {
			drv, data := readFixture(t, name)
			drvPath, err := drv.DrvPath(nix.DefaultStoreDirectory)
			if err != nil {
				t.Fatal(err)
			}

			// Marshaling must match `nix show-derivation`, ignoring key order.
			got, err := json.Marshal(map[nix.StorePath]*Derivation{drvPath: drv})
			if err != nil {
				t.Fatal(err)
			}
			wantJSON, err := os.ReadFile(jsonFile)
			if err != nil {
				t.Fatal(err)
			}
			var gotAny, wantAny any
			if err := json.Unmarshal(got, &gotAny); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(wantJSON, &wantAny); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(wantAny, gotAny); diff != "" {
				t.Errorf("JSON (-want +got):\n%s", diff)
			}

			// Unmarshaling Nix's JSON must give the same derivation,
			// unless it has bytes that are not UTF-8, which JSON cannot hold.
			if !utf8.Valid(data) {
				return
			}
			var decoded map[nix.StorePath]*Derivation
			if err := json.Unmarshal(wantJSON, &decoded); err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(drv, decoded[drvPath], cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("unmarshaled JSON (-want +got):\n%s", diff)
			}
		})
	}
}

// minimal returns a valid input-addressed derivation for tests to modify.
func minimal() *Derivation {
	return &Derivation{
		Outputs: map[string]*Output{
			"out": {Path: "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test"},
		},
		InputSources:     []nix.StorePath{},
		InputDerivations: map[nix.StorePath][]string{},
		Platform:         "x86_64-linux",
		Builder:          "/bin/sh",
		Arguments:        []string{},
		Env:              map[string]string{"name": "test"},
	}
}

func TestEscaping(t *testing.T) {
	drv := minimal()
	tricky := "quote\" backslash\\ newline\n return\r tab\t utf8 ✓ latin1 \xe9 nul \x00 end"
	drv.Builder = tricky
	drv.Platform = tricky
	drv.Arguments = []string{tricky, "", `-c`, `echo "$out"`}
	drv.Env["tricky"] = tricky
	drv.Env[tricky] = "as a key"
	drv.Outputs[tricky] = &Output{Path: "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test-dev"}
	drv.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"] = []string{tricky, "out"}

	text, err := drv.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{"\n", "\r", "\t"} {
		if bytes.Contains(text, []byte(raw)) {
			t.Errorf("MarshalText output contains unescaped %q", raw)
		}
	}
	got := new(Derivation)
	if err := got.UnmarshalText(text); err != nil {
		t.Fatalf("UnmarshalText(%s): %v", text, err)
	}
	// MarshalText sorts input derivation outputs, as Nix stores them.
	drv.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"] = []string{"out", tricky}
	if diff := cmp.Diff(drv, got); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}
}

func TestUnmarshalTextEscapes(t *testing.T) {
	// Nix writes only the escapes \", \\, \n, \r and \t.
	text := `Derive([("out","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","","")],[],[],"a\\b","\\\"",["\n\r\t"],[("name","test")])`
	drv := new(Derivation)
	if err := drv.UnmarshalText([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if drv.Platform != `a\b` {
		t.Errorf("Platform = %q; want %q", drv.Platform, `a\b`)
	}
	// Nix would read any other escaped byte as itself, but never writes one,
	// so such a file is not in canonical form.
	bad := strings.Replace(text, `"a\\b"`, `"a\qb"`, 1)
	if err := new(Derivation).UnmarshalText([]byte(bad)); err == nil {
		t.Errorf("UnmarshalText(%s) = <nil>; want error for \\q", bad)
	}
	if drv.Builder != `\"` {
		t.Errorf("Builder = %q; want %q", drv.Builder, `\"`)
	}
	if diff := cmp.Diff([]string{"\n\r\t"}, drv.Arguments); diff != "" {
		t.Errorf("Arguments (-want +got):\n%s", diff)
	}
}

func TestUnmarshalTextErrors(t *testing.T) {
	const out = `("out","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","","")`
	valid := `Derive([` + out + `],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`
	if err := new(Derivation).UnmarshalText([]byte(valid)); err != nil {
		t.Fatalf("valid input failed: %v", err)
	}
	tests := map[string]string{
		"Empty":              ``,
		"WrongPrefix":        `Derivation(` + valid[len("Derive("):],
		"Versioned":          `DrvWithVersion("xp-dyn-drv",[],[],[],"","",[],[])`,
		"Truncated":          valid[:len(valid)-1],
		"TrailingData":       valid + "\n",
		"TrailingComma":      `Derive([` + out + `,],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"LeadingComma":       `Derive([,` + out + `],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"ShortOutput":        `Derive([("out","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","")],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"LongOutput":         `Derive([("out","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","","","")],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"UnsortedOutputs":    `Derive([("b","","",""),("a","","","")],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"DuplicateOutputs":   `Derive([` + out + `,` + out + `],[],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"UnsortedEnv":        `Derive([` + out + `],[],[],"x86_64-linux","/bin/sh",[],[("name","test"),("a","b")])`,
		"DuplicateEnv":       `Derive([` + out + `],[],[],"x86_64-linux","/bin/sh",[],[("name","test"),("name","test")])`,
		"UnsortedInputDrvs":  `Derive([` + out + `],[("/nix/store/b.drv",["out"]),("/nix/store/a.drv",["out"])],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
		"UnquotedString":     `Derive([` + out + `],[],[],x86_64-linux,"/bin/sh",[],[("name","test")])`,
		"UnterminatedString": `Derive([` + out + `],[],[],"x86_64-linux`,
		"UnterminatedEscape": `Derive([` + out + `],[],[],"x86_64-linux\`,
		"MissingField":       `Derive([` + out + `],[],[],"x86_64-linux","/bin/sh",[])`,
		"ExtraField":         `Derive([` + out + `],[],[],"x86_64-linux","/bin/sh",[],[("name","test")],[])`,
		"Whitespace":         `Derive([` + out + `], [],[],"x86_64-linux","/bin/sh",[],[("name","test")])`,
	}
	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			d := minimal()
			err := d.UnmarshalText([]byte(text))
			if err == nil {
				t.Fatalf("UnmarshalText(%q) = <nil>; want error", text)
			}
			if diff := cmp.Diff(minimal(), d); diff != "" {
				t.Errorf("UnmarshalText modified the derivation on error:\n%s", diff)
			}
		})
	}
}

func TestReadDerivationValidates(t *testing.T) {
	// Well formed ATerm, but no name.
	text := `Derive([("out","/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test","","")],[],[],"x86_64-linux","/bin/sh",[],[])`
	if _, err := ReadDerivation(strings.NewReader(text)); err == nil {
		t.Error("ReadDerivation accepted a derivation without a name")
	}
}

func TestOutputKind(t *testing.T) {
	const path = "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test"
	const hash = "4fec236f3fbd3d0c47b893fdfa9122142a474f6ef66c20ffb6c0f4864dd591b6"
	tests := []struct {
		name string
		out  Output
		want OutputKind
		err  bool
	}{
		{"InputAddressed", Output{Path: path}, InputAddressed, false},
		{"Deferred", Output{}, Deferred, false},
		{"FixedFlat", Output{Path: path, HashAlgorithm: "sha256", Hash: hash}, FixedOutput, false},
		{"FixedRecursive", Output{Path: path, HashAlgorithm: "r:sha256", Hash: hash}, FixedOutput, false},
		{"FixedText", Output{Path: path, HashAlgorithm: "text:sha256", Hash: hash}, FixedOutput, false},
		// Nix writes fixed-output hashes only in lowercase base16.
		{"FixedBase32Hash", Output{Path: path, HashAlgorithm: "sha256", Hash: "1dlism6qdx60nvzj0v7ndr7lfahl4a8zmzckp13hqgdx7xpj7v2g"}, 0, true},
		{"FixedUpperBase16Hash", Output{Path: path, HashAlgorithm: "sha256", Hash: strings.ToUpper(hash)}, 0, true},
		{"TextSHA1", Output{Path: path, HashAlgorithm: "text:sha1", Hash: strings.Repeat("0", 40)}, 0, true},
		{"FloatingTextSHA1", Output{HashAlgorithm: "text:sha1"}, 0, true},
		{"Floating", Output{HashAlgorithm: "r:sha256"}, Floating, false},
		{"Impure", Output{HashAlgorithm: "r:sha256", Hash: "impure"}, Impure, false},
		{"HashWithoutAlgorithm", Output{Path: path, Hash: hash}, 0, true},
		{"UnknownAlgorithm", Output{Path: path, HashAlgorithm: "r:sha3", Hash: hash}, 0, true},
		{"BadHash", Output{Path: path, HashAlgorithm: "sha256", Hash: "xyz"}, 0, true},
		{"WrongHashLength", Output{Path: path, HashAlgorithm: "sha1", Hash: hash}, 0, true},
		{"FixedWithoutPath", Output{HashAlgorithm: "sha256", Hash: hash}, 0, true},
		{"FloatingWithPath", Output{Path: path, HashAlgorithm: "r:sha256"}, 0, true},
		{"ImpureWithPath", Output{Path: path, HashAlgorithm: "r:sha256", Hash: "impure"}, 0, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := test.out.Kind()
			if got != test.want || (err != nil) != test.err {
				t.Errorf("Kind() = %v, %v; want %v, error=%t", got, err, test.want, test.err)
			}
		})
	}
	for k := InputAddressed; k <= Impure; k++ {
		if s := k.String(); s == "" || strings.HasPrefix(s, "OutputKind(") {
			t.Errorf("OutputKind(%d).String() = %q", k, s)
		}
	}
	if s := OutputKind(0).String(); s != "OutputKind(0)" {
		t.Errorf("OutputKind(0).String() = %q", s)
	}
}

func TestValidate(t *testing.T) {
	const hash = "4fec236f3fbd3d0c47b893fdfa9122142a474f6ef66c20ffb6c0f4864dd591b6"
	tests := []struct {
		name   string
		modify func(d *Derivation)
		err    bool
	}{
		{"Minimal", func(d *Derivation) {}, false},
		{"MultipleOutputs", func(d *Derivation) {
			d.Outputs["dev"] = &Output{Path: "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test-dev"}
		}, false},
		{"FloatingMultipleOutputs", func(d *Derivation) {
			// Content-addressed derivations may have several floating outputs.
			d.Outputs = map[string]*Output{
				"out": {HashAlgorithm: "r:sha256"},
				"dev": {HashAlgorithm: "r:sha256"},
			}
		}, false},
		{"DeferredMultipleOutputs", func(d *Derivation) {
			d.Outputs = map[string]*Output{"out": {}, "dev": {}}
		}, false},
		{"StructuredAttrs", func(d *Derivation) {
			delete(d.Env, "name")
			d.Env["__json"] = `{"name":"test"}`
		}, false},
		{"InputsSorted", func(d *Derivation) {
			d.InputSources = []nix.StorePath{
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a",
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b",
			}
			d.InputDerivations = map[nix.StorePath][]string{
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": {"dev", "out"},
			}
		}, false},

		{"NoOutputs", func(d *Derivation) { d.Outputs = map[string]*Output{} }, true},
		{"EmptyOutputName", func(d *Derivation) { d.Outputs[""] = d.Outputs["out"] }, true},
		{"InvalidOutputPath", func(d *Derivation) { d.Outputs["out"].Path = "/nix/store/bad" }, true},
		{"FixedMultipleOutputs", func(d *Derivation) {
			d.Outputs = map[string]*Output{
				"out": {Path: "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test", HashAlgorithm: "sha256", Hash: hash},
				"dev": {Path: "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test-dev", HashAlgorithm: "sha256", Hash: hash},
			}
		}, true},
		{"FixedNotOut", func(d *Derivation) {
			d.Outputs = map[string]*Output{
				"bin": {Path: "/nix/store/x9cyj78gzd1wjf0xsiad1pa3ricbj566-test", HashAlgorithm: "sha256", Hash: hash},
			}
		}, true},
		{"MixedKinds", func(d *Derivation) { d.Outputs["dev"] = &Output{HashAlgorithm: "r:sha256"} }, true},
		{"FloatingDifferentAlgorithms", func(d *Derivation) {
			d.Outputs = map[string]*Output{
				"out": {HashAlgorithm: "r:sha256"},
				"dev": {HashAlgorithm: "r:sha512"},
			}
		}, true},
		{"InvalidOutput", func(d *Derivation) { d.Outputs["out"].Hash = "x" }, true},
		{"InputSourcesUnsorted", func(d *Derivation) {
			d.InputSources = []nix.StorePath{
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b",
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a",
			}
		}, true},
		{"InputSourcesDuplicate", func(d *Derivation) {
			d.InputSources = []nix.StorePath{
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a",
				"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a",
			}
		}, true},
		{"InputSourceInvalid", func(d *Derivation) { d.InputSources = []nix.StorePath{"/tmp/x"} }, true},
		{"InputDrvInvalid", func(d *Derivation) {
			d.InputDerivations = map[nix.StorePath][]string{"/nix/store/x.drv": {"out"}}
		}, true},
		{"InputDrvNotDrv", func(d *Derivation) {
			d.InputDerivations = map[nix.StorePath][]string{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar": {"out"}}
		}, true},
		{"InputDrvNoOutputs", func(d *Derivation) {
			d.InputDerivations = map[nix.StorePath][]string{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": {}}
		}, true},
		{"InputDrvEmptyOutput", func(d *Derivation) {
			d.InputDerivations = map[nix.StorePath][]string{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": {""}}
		}, true},
		{"InputDrvOutputsUnsorted", func(d *Derivation) {
			d.InputDerivations = map[nix.StorePath][]string{"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv": {"out", "dev"}}
		}, true},
		{"NoPlatform", func(d *Derivation) { d.Platform = "" }, true},
		{"NoBuilder", func(d *Derivation) { d.Builder = "" }, true},
		{"EmptyEnvName", func(d *Derivation) { d.Env[""] = "x" }, false}, // Nix allows it.
		{"NoName", func(d *Derivation) { delete(d.Env, "name") }, true},
		{"StructuredAttrsNoName", func(d *Derivation) {
			delete(d.Env, "name")
			d.Env["__json"] = `{}`
		}, true},
		{"StructuredAttrsBadJSON", func(d *Derivation) {
			d.Env["__json"] = `{`
		}, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			d := minimal()
			test.modify(d)
			err := d.Validate()
			if (err != nil) != test.err {
				t.Errorf("Validate() = %v; want error=%t", err, test.err)
			}
		})
	}
}

func TestCalculateOutputPathsKinds(t *testing.T) {
	d := minimal()
	d.Outputs = map[string]*Output{"out": {HashAlgorithm: "r:sha256"}}
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths on a floating derivation did not return an error")
	}
	if _, err := d.CalculateDrvReplacement(nil); err == nil {
		t.Error("CalculateDrvReplacement on a floating derivation did not return an error")
	}

	d = minimal()
	delete(d.Env, "name")
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths without a name did not return an error")
	}
	if _, err := d.DrvPath(nix.DefaultStoreDirectory); err == nil {
		t.Error("DrvPath without a name did not return an error")
	}

	d = minimal()
	d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bar.drv"] = []string{"out"}
	if _, err := d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil); err == nil {
		t.Error("CalculateOutputPaths without input replacements did not return an error")
	}
}

func TestCalculateOutputPathsStoreDirectory(t *testing.T) {
	// Paths in another store directory must differ from /nix/store's
	// and be in that directory.
	drv, _ := readFixture(t, "4wvvbi4jwn0prsdxb7vs673qa5h9gr7x-foo.drv")
	replacements, err := drv.InputReplacements(fixtureLookup(t))
	if err != nil {
		t.Fatal(err)
	}
	const dir nix.StoreDirectory = "/opt/store"
	paths, err := drv.CalculateOutputPaths(dir, replacements)
	if err != nil {
		t.Fatal(err)
	}
	for name, p := range paths {
		if p.Dir() != dir {
			t.Errorf("output %s = %s; not in %s", name, p, dir)
		}
		if p.Base() == drv.Outputs[name].Path.Base() {
			t.Errorf("output %s has the same name in %s as in /nix/store", name, dir)
		}
	}
	drvPath, err := drv.DrvPath(dir)
	if err != nil || drvPath.Dir() != dir {
		t.Errorf("DrvPath(%s) = %s, %v", dir, drvPath, err)
	}
}

func TestInputReplacements(t *testing.T) {
	t.Run("Merged", func(t *testing.T) {
		// Two inputs with the same replacement are merged, with their outputs
		// combined, as Nix does.
		d := minimal()
		d.InputDerivations = map[nix.StorePath][]string{
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a.drv": {"out"},
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b.drv": {"dev", "out"},
		}
		replacements := map[nix.StorePath]string{
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a.drv": "same",
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b.drv": "same",
		}
		got, err := d.appendATerm(nil, false, replacements)
		if err != nil {
			t.Fatal(err)
		}
		if want := `[("same",["dev","out"])]`; !bytes.Contains(got, []byte(want)) {
			t.Errorf("ATerm %s does not contain %s", got, want)
		}
	})

	t.Run("Cycle", func(t *testing.T) {
		const a, b nix.StorePath = "/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a.drv", "/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-b.drv"
		drvs := map[nix.StorePath]*Derivation{a: minimal(), b: minimal()}
		drvs[a].InputDerivations[b] = []string{"out"}
		drvs[b].InputDerivations[a] = []string{"out"}
		_, err := drvs[a].InputReplacements(func(p nix.StorePath) (*Derivation, error) { return drvs[p], nil })
		if err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Errorf("InputReplacements = %v; want cycle error", err)
		}
	})

	t.Run("LookupError", func(t *testing.T) {
		d := minimal()
		d.InputDerivations["/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-a.drv"] = []string{"out"}
		sentinel := errors.New("sentinel")
		_, err := d.InputReplacements(func(nix.StorePath) (*Derivation, error) { return nil, sentinel })
		if !errors.Is(err, sentinel) {
			t.Errorf("InputReplacements = %v; want %v", err, sentinel)
		}
	})

	t.Run("Memoized", func(t *testing.T) {
		// A diamond dependency is looked up once.
		const top, left, right, bottom nix.StorePath = "/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-top.drv",
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-left.drv",
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-right.drv",
			"/nix/store/0hm2f1psjpcwg8fijsmr4wwxrx59s092-bottom.drv"
		drvs := map[nix.StorePath]*Derivation{top: minimal(), left: minimal(), right: minimal(), bottom: minimal()}
		drvs[top].InputDerivations[left] = []string{"out"}
		drvs[top].InputDerivations[right] = []string{"out"}
		drvs[left].InputDerivations[bottom] = []string{"out"}
		drvs[right].InputDerivations[bottom] = []string{"out"}
		lookups := make(map[nix.StorePath]int)
		_, err := drvs[top].InputReplacements(func(p nix.StorePath) (*Derivation, error) {
			lookups[p]++
			return drvs[p], nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if lookups[bottom] != 1 {
			t.Errorf("bottom looked up %d times; want 1", lookups[bottom])
		}
	})
}

func FuzzUnmarshalText(f *testing.F) {
	for _, name := range fixtures(f) {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		d := new(Derivation)
		if err := d.UnmarshalText(data); err != nil {
			return
		}
		// Anything that parses must re-encode to text that parses
		// to the same derivation and re-encodes identically.
		text, err := d.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		d2 := new(Derivation)
		if err := d2.UnmarshalText(text); err != nil {
			t.Fatalf("re-encoded text does not parse: %v\n%s", err, text)
		}
		text2, err := d2.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(text, text2) {
			t.Fatalf("encoding not stable:\n%s\n%s", text, text2)
		}
		// Validation and path computation must not panic.
		if d.Validate() == nil {
			d.DrvPath(nix.DefaultStoreDirectory)
			d.CalculateOutputPaths(nix.DefaultStoreDirectory, nil)
		}
	})
}

func BenchmarkReadDerivation(b *testing.B) {
	data, err := os.ReadFile(filepath.Join("testdata", "cl5fr6hlr6hdqza2vgb9qqy5s26wls8i-jq-1.6.drv"))
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		if _, err := ReadDerivation(bytes.NewReader(data)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkMarshalText(b *testing.B) {
	drv, data := readFixture(b, "cl5fr6hlr6hdqza2vgb9qqy5s26wls8i-jq-1.6.drv")
	b.ReportAllocs()
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		if _, err := drv.MarshalText(); err != nil {
			b.Fatal(err)
		}
	}
}

func TestJSONFloatingOutputs(t *testing.T) {
	// Outputs without a path (floating, deferred) must marshal,
	// omitting "path" as Nix does, and round trip.
	d := minimal()
	d.Outputs = map[string]*Output{
		"out": {HashAlgorithm: "r:sha256"},
		"dev": {HashAlgorithm: "r:sha256"},
	}
	data, err := json.Marshal(d)
	if err != nil {
		t.Fatal("Marshal:", err)
	}
	if bytes.Contains(data, []byte(`"path"`)) {
		t.Errorf("JSON %s contains a path for floating outputs", data)
	}
	got := new(Derivation)
	if err := json.Unmarshal(data, got); err != nil {
		t.Fatal("Unmarshal:", err)
	}
	if diff := cmp.Diff(d, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("round trip (-want +got):\n%s", diff)
	}
}
