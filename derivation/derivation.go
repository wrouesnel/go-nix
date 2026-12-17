// Package derivation reads, writes and validates Nix store derivations
// (.drv files), and computes their store paths and output paths.
//
// Derivations are stored in ATerm format. [Derivation.UnmarshalText] and
// [ReadDerivation] parse that format, and [Derivation.MarshalText] and
// [Derivation.WriteDerivation] produce it byte-for-byte as Nix does.
package derivation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/wrouesnel/go-nix"
)

// Derivation is a Nix store derivation.
// The JSON field names match the output of `nix show-derivation`.
type Derivation struct {
	// Outputs maps output names (such as "out") to their outputs.
	Outputs map[string]*Output `json:"outputs"`

	// InputSources are the store paths of non-derivation inputs,
	// sorted in lexicographic order without duplicates.
	InputSources []nix.StorePath `json:"inputSrcs"`

	// InputDerivations maps the store paths of input derivations
	// to the names of the outputs used from each,
	// which are sorted in lexicographic order without duplicates.
	InputDerivations map[nix.StorePath][]string `json:"inputDrvs"`

	// Platform is the system type the derivation builds on, such as "x86_64-linux".
	Platform string `json:"system"`

	// Builder is the program that builds the derivation.
	Builder string `json:"builder"`

	// Arguments are the arguments passed to Builder.
	Arguments []string `json:"args"`

	// Env is the builder's environment.
	Env map[string]string `json:"env"`
}

// Name returns the derivation's name: the "name" environment variable,
// or for a derivation with structured attributes, the "name" attribute.
// It returns the empty string if the derivation has no name.
func (d *Derivation) Name() string {
	if structured, ok := d.Env["__json"]; ok {
		var attrs struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal([]byte(structured), &attrs); err != nil {
			return ""
		}
		return attrs.Name
	}
	return d.Env["name"]
}

// Type returns the kind of all the derivation's outputs.
// Nix does not allow a derivation to mix kinds of output,
// so Type returns an error if they differ or are invalid.
func (d *Derivation) Type() (OutputKind, error) {
	if len(d.Outputs) == 0 {
		return 0, errors.New("derivation has no outputs")
	}
	var kind OutputKind
	floatingAlgo := ""
	first := true
	for name, o := range d.Outputs {
		k, err := o.Kind()
		if err != nil {
			return 0, fmt.Errorf("output %q: %w", name, err)
		}
		if first {
			kind = k
			first = false
		} else if k != kind {
			return 0, fmt.Errorf("derivation mixes %v and %v outputs", kind, k)
		}
		if k == Floating {
			// Like Nix, require the same hash algorithm, whatever the method.
			_, typ, _ := parseHashAlgorithm(o.HashAlgorithm) // Kind has checked it.
			if floatingAlgo != "" && typ.String() != floatingAlgo {
				return 0, errors.New("floating content-addressed outputs use different hash algorithms")
			}
			floatingAlgo = typ.String()
		}
	}
	if kind == FixedOutput {
		if len(d.Outputs) != 1 {
			return 0, errors.New("fixed-output derivation has more than one output")
		}
		if _, ok := d.Outputs["out"]; !ok {
			return 0, errors.New(`fixed-output derivation's output is not named "out"`)
		}
	}
	return kind, nil
}

// Validate reports whether the derivation is well formed:
// it has at least one output, its outputs are of one valid kind,
// its store paths are canonical and in one store directory,
// a fixed output's path is the one its hash gives,
// its inputs are sorted and unique,
// and it has a valid name, a platform and a builder.
func (d *Derivation) Validate() error {
	kind, err := d.Type()
	if err != nil {
		return err
	}
	name := d.Name()
	if name == "" {
		return errors.New("derivation has no name")
	}
	// The name must be valid in the derivation's own store path.
	if _, err := nix.DefaultStoreDirectory.Object(strings.Repeat("0", 32) + "-" + name + ".drv"); err != nil {
		return fmt.Errorf("derivation name %q: %w", name, err)
	}

	var dir nix.StoreDirectory
	checkPath := func(what string, p nix.StorePath) error {
		parsed, err := nix.ParseStorePath(string(p))
		if err != nil {
			return fmt.Errorf("%s: %w", what, err)
		}
		if parsed != p {
			return fmt.Errorf("%s: %s is not in canonical form (%s)", what, p, parsed)
		}
		if dir == "" {
			dir = p.Dir()
		} else if p.Dir() != dir {
			return fmt.Errorf("%s: %s is not in store directory %s", what, p, dir)
		}
		return nil
	}

	for _, outputName := range sortedKeys(d.Outputs) {
		o := d.Outputs[outputName]
		if outputName == "" {
			return errors.New("empty output name")
		}
		if o.Path == "" {
			continue
		}
		if err := checkPath(fmt.Sprintf("output %q", outputName), o.Path); err != nil {
			return err
		}
		if kind == FixedOutput {
			want, err := fixedOutputPath(o.Path.Dir(), name, o)
			if err != nil {
				return fmt.Errorf("output %q: %w", outputName, err)
			}
			if o.Path != want {
				return fmt.Errorf("output %q: path %s does not match its hash (want %s)", outputName, o.Path, want)
			}
		}
	}

	for _, drvPath := range sortedKeys(d.InputDerivations) {
		if err := checkPath("input derivation", drvPath); err != nil {
			return err
		}
		if !drvPath.IsDerivation() {
			return fmt.Errorf("input derivation %s is not a .drv", drvPath)
		}
		outputNames := d.InputDerivations[drvPath]
		if len(outputNames) == 0 {
			return fmt.Errorf("input derivation %s uses no outputs", drvPath)
		}
		for i, o := range outputNames {
			if o == "" {
				return fmt.Errorf("input derivation %s: empty output name", drvPath)
			}
			if i > 0 && o <= outputNames[i-1] {
				return fmt.Errorf("input derivation %s: outputs not sorted and unique (%q after %q)", drvPath, o, outputNames[i-1])
			}
		}
	}

	for i, src := range d.InputSources {
		if err := checkPath("input source", src); err != nil {
			return err
		}
		if i > 0 && src <= d.InputSources[i-1] {
			return fmt.Errorf("input sources not sorted and unique (%s after %s)", src, d.InputSources[i-1])
		}
	}

	if d.Platform == "" {
		return errors.New("platform is empty")
	}
	if d.Builder == "" {
		return errors.New("builder is empty")
	}
	return nil
}

// Output is an output of a [Derivation].
// Which fields are set depends on its [OutputKind].
type Output struct {
	// Path is the output's store path, if it is known before building.
	Path nix.StorePath `json:"path,omitempty"`
	// HashAlgorithm is the content-addressing method and hash algorithm
	// of a content-addressed output, such as "r:sha256" or "sha1".
	// A "r:" prefix means the hash is of the output's NAR serialization;
	// a "text:" prefix means the output is a text file;
	// no prefix means the hash is of the output file's contents.
	HashAlgorithm string `json:"hashAlgo,omitempty"`
	// Hash is the expected hash of a fixed output in base16,
	// or "impure" for an impure output.
	Hash string `json:"hash,omitempty"`
}

// OutputKind is the kind of a derivation output.
type OutputKind int8

const (
	// InputAddressed outputs have paths computed from the derivation's inputs.
	InputAddressed OutputKind = 1 + iota
	// Deferred outputs are input-addressed, but their paths depend on
	// content-addressed inputs and are not known until those are built.
	Deferred
	// FixedOutput outputs are content-addressed with a hash known in advance.
	FixedOutput
	// Floating outputs are content-addressed with a hash known only after building.
	Floating
	// Impure outputs are built without sandboxing and have no fixed path.
	Impure
)

// String returns a name for the kind, such as "fixed-output".
func (k OutputKind) String() string {
	switch k {
	case InputAddressed:
		return "input-addressed"
	case Deferred:
		return "deferred"
	case FixedOutput:
		return "fixed-output"
	case Floating:
		return "floating content-addressed"
	case Impure:
		return "impure"
	default:
		return fmt.Sprintf("OutputKind(%d)", int8(k))
	}
}

// Kind returns the output's kind, following the rules Nix uses to read
// outputs from a derivation, or an error if the fields are inconsistent.
func (o *Output) Kind() (OutputKind, error) {
	if o.HashAlgorithm == "" {
		if o.Hash != "" {
			return 0, errors.New("hash without hash algorithm")
		}
		if o.Path == "" {
			return Deferred, nil
		}
		return InputAddressed, nil
	}
	method, typ, err := parseHashAlgorithm(o.HashAlgorithm)
	if err != nil {
		return 0, err
	}
	if method == methodText && typ != nix.SHA256 {
		return 0, fmt.Errorf("hash algorithm %q: text hashing requires sha256", o.HashAlgorithm)
	}
	switch o.Hash {
	case "impure":
		if o.Path != "" {
			return 0, errors.New("impure output has a path")
		}
		return Impure, nil
	case "":
		if o.Path != "" {
			return 0, errors.New("floating content-addressed output has a path")
		}
		return Floating, nil
	default:
		h, err := o.fixedHash()
		if err != nil {
			return 0, err
		}
		if o.Hash != h.RawBase16() {
			// Nix writes fixed-output hashes in lowercase base16 only.
			return 0, fmt.Errorf("output hash %q is not in lowercase base16", o.Hash)
		}
		if o.Path == "" {
			return 0, errors.New("fixed output has no path")
		}
		return FixedOutput, nil
	}
}

// fixedHash parses the hash of a fixed output.
func (o *Output) fixedHash() (nix.Hash, error) {
	_, typ, err := parseHashAlgorithm(o.HashAlgorithm)
	if err != nil {
		return nix.Hash{}, err
	}
	h, err := nix.ParseHash(typ.String() + ":" + o.Hash)
	if err != nil {
		return nix.Hash{}, fmt.Errorf("output hash: %w", err)
	}
	return h, nil
}

// Content-addressing methods, as they prefix Output.HashAlgorithm.
const (
	methodFlat      = ""
	methodRecursive = "r:"
	methodText      = "text:"
)

// parseHashAlgorithm splits an Output.HashAlgorithm into its method prefix
// and hash type.
func parseHashAlgorithm(s string) (method string, typ nix.HashType, err error) {
	switch {
	case strings.HasPrefix(s, methodRecursive):
		method = methodRecursive
	case strings.HasPrefix(s, methodText):
		method = methodText
	}
	typ, err = nix.ParseHashType(s[len(method):])
	if err != nil {
		return "", 0, fmt.Errorf("hash algorithm %q: %w", s, err)
	}
	return method, typ, nil
}

// derivationJSON is a derivation as `nix show-derivation` and
// `nix derivation show` print it.
type derivationJSON struct {
	// Name is printed by newer versions of Nix.
	Name             string                            `json:"name,omitempty"`
	Outputs          map[string]*Output                `json:"outputs"`
	InputSources     []nix.StorePath                   `json:"inputSrcs"`
	InputDerivations map[nix.StorePath]json.RawMessage `json:"inputDrvs"`
	Platform         string                            `json:"system"`
	Builder          string                            `json:"builder"`
	Arguments        []string                          `json:"args"`
	Env              map[string]string                 `json:"env"`
}

// MarshalJSON encodes the derivation as a JSON object
// in the format of `nix show-derivation`.
// Like Nix, it replaces bytes that are not valid UTF-8 with U+FFFD,
// so derivations with such strings do not survive a JSON round trip.
func (d *Derivation) MarshalJSON() ([]byte, error) {
	j := derivationJSON{
		Outputs:          d.Outputs,
		InputSources:     d.InputSources,
		InputDerivations: make(map[nix.StorePath]json.RawMessage, len(d.InputDerivations)),
		Platform:         d.Platform,
		Builder:          d.Builder,
		Arguments:        d.Arguments,
		Env:              d.Env,
	}
	// Like Nix, write empty lists and objects rather than null.
	if j.Outputs == nil {
		j.Outputs = map[string]*Output{}
	}
	if j.InputSources == nil {
		j.InputSources = []nix.StorePath{}
	}
	if j.Arguments == nil {
		j.Arguments = []string{}
	}
	if j.Env == nil {
		j.Env = map[string]string{}
	}
	for path, outputs := range d.InputDerivations {
		if outputs == nil {
			outputs = []string{}
		}
		raw, _ := json.Marshal(outputs) // Marshaling strings cannot fail.
		j.InputDerivations[path] = raw
	}
	return json.Marshal(&j)
}

// UnmarshalJSON decodes a JSON object in the format of
// `nix show-derivation`, or of `nix derivation show` from newer
// versions of Nix. It returns an error for fields it does not know,
// rather than silently misreading a format it does not support.
func (d *Derivation) UnmarshalJSON(data []byte) error {
	var j derivationJSON
	if err := decodeStrict(data, &j); err != nil {
		return fmt.Errorf("unmarshal derivation: %w", err)
	}
	drv := Derivation{
		Outputs:          j.Outputs,
		InputSources:     j.InputSources,
		InputDerivations: make(map[nix.StorePath][]string, len(j.InputDerivations)),
		Platform:         j.Platform,
		Builder:          j.Builder,
		Arguments:        j.Arguments,
		Env:              j.Env,
	}
	for path, raw := range j.InputDerivations {
		outputs, err := unmarshalInputOutputs(raw)
		if err != nil {
			return fmt.Errorf("unmarshal derivation: input derivation %s: %w", path, err)
		}
		drv.InputDerivations[path] = outputs
	}
	if j.Name != "" && j.Name != drv.Name() {
		return fmt.Errorf("unmarshal derivation: name %q does not match environment name %q", j.Name, drv.Name())
	}
	*d = drv
	return nil
}

// unmarshalInputOutputs decodes the outputs used from an input derivation:
// a list of names, or in newer versions of Nix an object with
// "outputs" and (unsupported) "dynamicOutputs".
func unmarshalInputOutputs(raw json.RawMessage) ([]string, error) {
	var outputs []string
	if err := json.Unmarshal(raw, &outputs); err == nil {
		return outputs, nil
	}
	var obj struct {
		Outputs        []string                   `json:"outputs"`
		DynamicOutputs map[string]json.RawMessage `json:"dynamicOutputs"`
	}
	if err := decodeStrict(raw, &obj); err != nil {
		return nil, err
	}
	if len(obj.DynamicOutputs) > 0 {
		return nil, errors.New("dynamic outputs are not supported")
	}
	return obj.Outputs, nil
}

// outputJSON is an output as either format of Nix's JSON prints it.
type outputJSON struct {
	Path     nix.StorePath `json:"path,omitempty"`
	HashAlgo string        `json:"hashAlgo,omitempty"`
	Hash     string        `json:"hash,omitempty"`
	// Method is printed by newer versions of Nix, with HashAlgo then
	// holding only the hash algorithm.
	Method string `json:"method,omitempty"`
	Impure bool   `json:"impure,omitempty"`
}

// MarshalJSON encodes the output as `nix show-derivation` does.
func (o *Output) MarshalJSON() ([]byte, error) {
	j := outputJSON{Path: o.Path, HashAlgo: o.HashAlgorithm, Hash: o.Hash}
	if o.Hash == "impure" {
		j.Hash = ""
		j.Impure = true
	}
	return json.Marshal(&j)
}

// UnmarshalJSON decodes an output in either format of Nix's JSON.
func (o *Output) UnmarshalJSON(data []byte) error {
	var j outputJSON
	if err := decodeStrict(data, &j); err != nil {
		return err
	}
	out := Output{Path: j.Path, HashAlgorithm: j.HashAlgo, Hash: j.Hash}
	if j.Method != "" {
		if strings.Contains(j.HashAlgo, ":") {
			return fmt.Errorf("output has method %q and hash algorithm %q with a method", j.Method, j.HashAlgo)
		}
		switch j.Method {
		case "flat":
			out.HashAlgorithm = methodFlat + j.HashAlgo
		case "nar":
			out.HashAlgorithm = methodRecursive + j.HashAlgo
		case "text":
			out.HashAlgorithm = methodText + j.HashAlgo
		default:
			return fmt.Errorf("unsupported output method %q", j.Method)
		}
	}
	if j.Impure {
		if j.Hash != "" {
			return errors.New("impure output has a hash")
		}
		out.Hash = "impure"
	}
	*o = out
	return nil
}

// decodeStrict decodes JSON into v, rejecting unknown fields and trailing data.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if len(bytes.TrimSpace(data[dec.InputOffset():])) > 0 {
		return errors.New("data after JSON value")
	}
	return nil
}
