package derivation

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"

	"github.com/wrouesnel/go-nix"
	"github.com/wrouesnel/go-nix/nixbase32"
)

// makeStorePath computes a store path the way Nix's makeStorePath does:
// from the fingerprint "<typ>:sha256:<hashHex>:<dir>:<name>".
func makeStorePath(dir nix.StoreDirectory, typ, hashHex, name string) (nix.StorePath, error) {
	if strings.Contains(name, "/") {
		return "", fmt.Errorf("store path name %q contains a slash", name)
	}
	var stack [256]byte
	fp := append(stack[:0], typ...)
	fp = append(fp, ":sha256:"...)
	fp = append(fp, hashHex...)
	fp = append(fp, ':')
	fp = append(fp, dir...)
	fp = append(fp, ':')
	fp = append(fp, name...)
	sum := sha256.Sum256(fp)
	var compressed [20]byte
	nix.CompressHash(compressed[:], sum[:])
	var digest [32]byte
	nixbase32.Encode(digest[:], compressed[:])
	return nix.ParseStorePath(string(dir) + "/" + string(digest[:]) + "-" + name)
}

func sha256Hex(s []byte) string {
	sum := sha256.Sum256(s)
	return hex.EncodeToString(sum[:])
}

// DrvPath returns the store path of the derivation's .drv file in dir,
// as Nix computes it when writing the derivation to the store.
func (d *Derivation) DrvPath(dir nix.StoreDirectory) (nix.StorePath, error) {
	name := d.Name()
	if name == "" {
		return "", fmt.Errorf("derivation path: derivation has no name")
	}
	aterm := d.aterm()

	// The type lists the derivation's references: its input sources
	// and input derivations, sorted.
	refs := make([]string, 0, len(d.InputSources)+len(d.InputDerivations))
	for _, src := range d.InputSources {
		refs = append(refs, string(src))
	}
	for drvPath := range d.InputDerivations {
		refs = append(refs, string(drvPath))
	}
	slices.Sort(refs)
	refs = slices.Compact(refs)
	typ := new(strings.Builder)
	typ.WriteString("text")
	for _, ref := range refs {
		typ.WriteString(":")
		typ.WriteString(ref)
	}

	p, err := makeStorePath(dir, typ.String(), sha256Hex(aterm), name+".drv")
	if err != nil {
		return "", fmt.Errorf("derivation path: %w", err)
	}
	return p, nil
}

// fixedOutputPath returns the store path in dir of a fixed output
// of a derivation with the given name, as its hash determines it.
// The output must be one whose Kind is FixedOutput.
func fixedOutputPath(dir nix.StoreDirectory, name string, o *Output) (nix.StorePath, error) {
	// Kind has checked the hash, and that text hashing uses sha256.
	h, _ := o.fixedHash()
	method, typ, _ := parseHashAlgorithm(o.HashAlgorithm)
	switch {
	case method == methodRecursive && typ == nix.SHA256:
		return makeStorePath(dir, "source", h.RawBase16(), name)
	case method == methodText:
		return makeStorePath(dir, "text", h.RawBase16(), name)
	default:
		inner := sha256Hex([]byte("fixed:out:" + method + typ.String() + ":" + h.RawBase16() + ":"))
		return makeStorePath(dir, "output:out", inner, name)
	}
}

// CalculateDrvReplacement returns the string that replaces the derivation's
// path in the ATerm of derivations that depend on it, when computing their
// output paths (the base16 "hash modulo" in Nix's terms).
//
// For a fixed-output derivation, the replacement depends only on its output.
// Otherwise it depends on the derivation's own inputs,
// so inputReplacements must map each of d's input derivations to its replacement;
// [Derivation.InputReplacements] computes them.
func (d *Derivation) CalculateDrvReplacement(inputReplacements map[nix.StorePath]string) (string, error) {
	kind, err := d.Type()
	if err != nil {
		return "", err
	}
	switch kind {
	case FixedOutput:
		o := d.Outputs["out"]
		h, _ := o.fixedHash() // Type has checked the hash.
		// Like Nix, use the path the hash gives, not the one recorded.
		path, err := fixedOutputPath(o.Path.Dir(), d.Name(), o)
		if err != nil {
			return "", err
		}
		return sha256Hex([]byte("fixed:out:" + o.HashAlgorithm + ":" + h.RawBase16() + ":" + string(path))), nil
	case InputAddressed:
		if inputReplacements == nil {
			inputReplacements = map[nix.StorePath]string{}
		}
		aterm, err := d.appendATerm(make([]byte, 0, d.atermSize()), false, inputReplacements)
		if err != nil {
			return "", err
		}
		return sha256Hex(aterm), nil
	default:
		return "", fmt.Errorf("cannot compute replacement for a derivation with %v outputs", kind)
	}
}

// CalculateOutputPaths returns the store paths in dir of the derivation's outputs,
// keyed by output name.
// inputReplacements must map each of d's input derivations to its replacement,
// as for [Derivation.CalculateDrvReplacement];
// it is not used for fixed-output derivations.
//
// Only input-addressed and fixed-output derivations have output paths
// known before building; for other kinds CalculateOutputPaths returns an error.
func (d *Derivation) CalculateOutputPaths(dir nix.StoreDirectory, inputReplacements map[nix.StorePath]string) (map[string]nix.StorePath, error) {
	name := d.Name()
	if name == "" {
		return nil, fmt.Errorf("output paths: derivation has no name")
	}
	kind, err := d.Type()
	if err != nil {
		return nil, fmt.Errorf("output paths: %w", err)
	}

	paths := make(map[string]nix.StorePath, len(d.Outputs))
	switch kind {
	case FixedOutput:
		p, err := fixedOutputPath(dir, name, d.Outputs["out"])
		if err != nil {
			return nil, fmt.Errorf("output paths: %w", err)
		}
		paths["out"] = p
	case InputAddressed:
		if inputReplacements == nil {
			inputReplacements = map[nix.StorePath]string{}
		}
		aterm, err := d.appendATerm(make([]byte, 0, d.atermSize()), true, inputReplacements)
		if err != nil {
			return nil, fmt.Errorf("output paths: %w", err)
		}
		masked := sha256Hex(aterm)
		for outputName := range d.Outputs {
			pathName := name
			if outputName != "out" {
				pathName += "-" + outputName
			}
			p, err := makeStorePath(dir, "output:"+outputName, masked, pathName)
			if err != nil {
				return nil, fmt.Errorf("output paths: %w", err)
			}
			paths[outputName] = p
		}
	default:
		return nil, fmt.Errorf("output paths: %v outputs have no path until built", kind)
	}
	return paths, nil
}

// InputReplacements computes the replacement of each of d's input derivations,
// recursively, for use with [Derivation.CalculateOutputPaths].
// lookup returns the derivation stored at a path.
func (d *Derivation) InputReplacements(lookup func(nix.StorePath) (*Derivation, error)) (map[nix.StorePath]string, error) {
	memo := make(map[nix.StorePath]string)
	// outputs records the output names of each input derivation looked up.
	outputs := make(map[nix.StorePath]map[string]*Output)
	var replacement func(path nix.StorePath, used []string, visiting map[nix.StorePath]bool) (string, error)
	replacement = func(path nix.StorePath, used []string, visiting map[nix.StorePath]bool) (string, error) {
		if r, ok := memo[path]; ok {
			return r, checkOutputsExist(path, used, outputs[path])
		}
		if visiting[path] {
			return "", fmt.Errorf("input derivation cycle at %s", path)
		}
		visiting[path] = true
		defer delete(visiting, path)

		drv, err := lookup(path)
		if err != nil {
			return "", fmt.Errorf("input derivation %s: %w", path, err)
		}
		if drv == nil {
			return "", fmt.Errorf("input derivation %s: not found", path)
		}
		if err := checkOutputsExist(path, used, drv.Outputs); err != nil {
			return "", err
		}
		outputs[path] = drv.Outputs
		var inputs map[nix.StorePath]string
		if kind, _ := drv.Type(); kind != FixedOutput {
			inputs = make(map[nix.StorePath]string, len(drv.InputDerivations))
			for input := range drv.InputDerivations {
				if inputs[input], err = replacement(input, drv.InputDerivations[input], visiting); err != nil {
					return "", err
				}
			}
		}
		r, err := drv.CalculateDrvReplacement(inputs)
		if err != nil {
			return "", fmt.Errorf("input derivation %s: %w", path, err)
		}
		memo[path] = r
		return r, nil
	}

	result := make(map[nix.StorePath]string, len(d.InputDerivations))
	visiting := make(map[nix.StorePath]bool)
	for input := range d.InputDerivations {
		r, err := replacement(input, d.InputDerivations[input], visiting)
		if err != nil {
			return nil, err
		}
		result[input] = r
	}
	return result, nil
}

// checkOutputsExist returns an error, as Nix does,
// if an input derivation does not have every output used from it.
func checkOutputsExist(path nix.StorePath, used []string, outputs map[string]*Output) error {
	for _, name := range used {
		if _, ok := outputs[name]; !ok {
			return fmt.Errorf("input derivation %s has no output %q", path, name)
		}
	}
	return nil
}
