// Package derivation reads, writes and validates Nix store derivations
// (.drv files), and computes their store paths and output paths.
//
// Derivations are stored in ATerm format. [Derivation.UnmarshalText] and
// [ReadDerivation] parse that format, and [Derivation.MarshalText] and
// [Derivation.WriteDerivation] produce it byte-for-byte as Nix does.
package derivation

import (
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
			if floatingAlgo != "" && o.HashAlgorithm != floatingAlgo {
				return 0, errors.New("floating content-addressed outputs use different hash algorithms")
			}
			floatingAlgo = o.HashAlgorithm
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
// its inputs are sorted, unique store paths,
// and it has a name, a platform and a builder.
func (d *Derivation) Validate() error {
	if _, err := d.Type(); err != nil {
		return err
	}
	for name, o := range d.Outputs {
		if name == "" {
			return errors.New("empty output name")
		}
		if o.Path != "" {
			if _, err := nix.ParseStorePath(string(o.Path)); err != nil {
				return fmt.Errorf("output %q: %w", name, err)
			}
		}
	}

	for drvPath, outputNames := range d.InputDerivations {
		if _, err := nix.ParseStorePath(string(drvPath)); err != nil {
			return fmt.Errorf("input derivation: %w", err)
		}
		if !drvPath.IsDerivation() {
			return fmt.Errorf("input derivation %s is not a .drv", drvPath)
		}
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
		if _, err := nix.ParseStorePath(string(src)); err != nil {
			return fmt.Errorf("input source: %w", err)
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
	for k := range d.Env {
		if k == "" {
			return errors.New("empty environment variable name")
		}
	}
	if d.Name() == "" {
		return errors.New("derivation has no name")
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
	if _, _, err := parseHashAlgorithm(o.HashAlgorithm); err != nil {
		return 0, err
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
		if _, err := o.fixedHash(); err != nil {
			return 0, err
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

// derivationJSON has Derivation's fields without its methods,
// so JSON encoding uses the fields rather than the ATerm text methods.
type derivationJSON Derivation

// MarshalJSON encodes the derivation as a JSON object
// in the format of `nix show-derivation`.
// Like Nix, it replaces bytes that are not valid UTF-8 with U+FFFD,
// so derivations with such strings do not survive a JSON round trip.
func (d *Derivation) MarshalJSON() ([]byte, error) {
	return json.Marshal((*derivationJSON)(d))
}

// UnmarshalJSON decodes a JSON object
// in the format of `nix show-derivation`.
func (d *Derivation) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, (*derivationJSON)(d))
}
