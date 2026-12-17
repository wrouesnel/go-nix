package derivation

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wrouesnel/go-nix"
)

const (
	derivePrefix            = "Derive("
	deriveWithVersionPrefix = "DrvWithVersion("
)

// ReadDerivation reads a derivation in ATerm format from r
// and checks it with [Derivation.Validate].
func ReadDerivation(r io.Reader) (*Derivation, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read derivation: %w", err)
	}
	drv := new(Derivation)
	if err := drv.UnmarshalText(data); err != nil {
		return nil, err
	}
	if err := drv.Validate(); err != nil {
		return nil, fmt.Errorf("read derivation: %w", err)
	}
	return drv, nil
}

// UnmarshalText parses a derivation in ATerm format, replacing d's contents.
// It requires the canonical form Nix writes: outputs, input derivations
// and environment variables sorted by name without duplicates.
// It does not otherwise validate the derivation; see [Derivation.Validate].
func (d *Derivation) UnmarshalText(data []byte) error {
	p := &atermParser{data: data, text: string(data)}
	drv, err := p.derivation()
	if err != nil {
		return fmt.Errorf("parse derivation: offset %d: %w", p.pos, err)
	}
	*d = *drv
	return nil
}

type atermParser struct {
	data []byte
	// text is data as a string. Strings without escapes are substrings of it,
	// so parsing allocates once for all of them.
	text string
	pos  int
}

func (p *atermParser) derivation() (*Derivation, error) {
	if bytes.HasPrefix(p.data, []byte(deriveWithVersionPrefix)) {
		return nil, errors.New("versioned derivations (DrvWithVersion) are not supported")
	}
	if !bytes.HasPrefix(p.data, []byte(derivePrefix)) {
		return nil, fmt.Errorf("missing %q", derivePrefix)
	}
	p.pos = len(derivePrefix)

	drv := &Derivation{
		Outputs:          make(map[string]*Output),
		InputSources:     []nix.StorePath{},
		InputDerivations: make(map[nix.StorePath][]string),
		Arguments:        []string{},
		Env:              make(map[string]string),
	}

	// Outputs: [("name","path","hashAlgo","hash"),...]
	prev := ""
	err := p.list(func(i int) error {
		fields, err := p.tuple(4)
		if err != nil {
			return err
		}
		name := fields[0]
		if i > 0 && name <= prev {
			return fmt.Errorf("output %q not sorted after %q", name, prev)
		}
		prev = name
		drv.Outputs[name] = &Output{
			Path:          nix.StorePath(fields[1]),
			HashAlgorithm: fields[2],
			Hash:          fields[3],
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("outputs: %w", err)
	}
	if err := p.expect(','); err != nil {
		return nil, err
	}

	// Input derivations: [("path",["output",...]),...]
	prev = ""
	err = p.list(func(i int) error {
		if err := p.expect('('); err != nil {
			return err
		}
		path, err := p.string()
		if err != nil {
			return err
		}
		if i > 0 && path <= prev {
			return fmt.Errorf("input derivation %s not sorted after %s", path, prev)
		}
		prev = path
		if err := p.expect(','); err != nil {
			return err
		}
		outputs, err := p.stringList()
		if err != nil {
			return err
		}
		if err := checkSortedUnique(outputs); err != nil {
			return fmt.Errorf("input derivation %s: outputs: %w", path, err)
		}
		drv.InputDerivations[nix.StorePath(path)] = outputs
		return p.expect(')')
	})
	if err != nil {
		return nil, fmt.Errorf("input derivations: %w", err)
	}
	if err := p.expect(','); err != nil {
		return nil, err
	}

	// Input sources: ["path",...]
	srcs, err := p.stringList()
	if err == nil {
		err = checkSortedUnique(srcs)
	}
	if err != nil {
		return nil, fmt.Errorf("input sources: %w", err)
	}
	for _, src := range srcs {
		drv.InputSources = append(drv.InputSources, nix.StorePath(src))
	}
	if err := p.expect(','); err != nil {
		return nil, err
	}

	if drv.Platform, err = p.string(); err != nil {
		return nil, fmt.Errorf("platform: %w", err)
	}
	if err := p.expect(','); err != nil {
		return nil, err
	}
	if drv.Builder, err = p.string(); err != nil {
		return nil, fmt.Errorf("builder: %w", err)
	}
	if err := p.expect(','); err != nil {
		return nil, err
	}
	if drv.Arguments, err = p.stringList(); err != nil {
		return nil, fmt.Errorf("arguments: %w", err)
	}
	if err := p.expect(','); err != nil {
		return nil, err
	}

	// Environment: [("name","value"),...]
	prev = ""
	err = p.list(func(i int) error {
		fields, err := p.tuple(2)
		if err != nil {
			return err
		}
		if i > 0 && fields[0] <= prev {
			return fmt.Errorf("environment variable %q not sorted after %q", fields[0], prev)
		}
		prev = fields[0]
		drv.Env[fields[0]] = fields[1]
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("environment: %w", err)
	}
	if err := p.expect(')'); err != nil {
		return nil, err
	}
	if p.pos != len(p.data) {
		return nil, errors.New("trailing data after derivation")
	}
	return drv, nil
}

func (p *atermParser) expect(c byte) error {
	if p.pos >= len(p.data) {
		return fmt.Errorf("expected %q, got end of input", c)
	}
	if p.data[p.pos] != c {
		return fmt.Errorf("expected %q, got %q", c, p.data[p.pos])
	}
	p.pos++
	return nil
}

// checkSortedUnique returns an error if list is not sorted without duplicates.
func checkSortedUnique[S ~string](list []S) error {
	for i := 1; i < len(list); i++ {
		if list[i] <= list[i-1] {
			return fmt.Errorf("%q not sorted after %q", list[i], list[i-1])
		}
	}
	return nil
}

// list parses a bracketed, comma-separated list, calling elem to parse each element.
func (p *atermParser) list(elem func(i int) error) error {
	if err := p.expect('['); err != nil {
		return err
	}
	for i := 0; ; i++ {
		// An empty list. After a ',', the ',' case below rejects a ']'.
		if i == 0 && p.pos < len(p.data) && p.data[p.pos] == ']' {
			p.pos++
			return nil
		}
		if err := elem(i); err != nil {
			return err
		}
		if p.pos >= len(p.data) {
			return errors.New("unterminated list")
		}
		switch p.data[p.pos] {
		case ',':
			p.pos++
			if p.pos < len(p.data) && p.data[p.pos] == ']' {
				return errors.New("unexpected ']' after ','")
			}
		case ']':
			p.pos++
			return nil
		default:
			return fmt.Errorf("expected ',' or ']', got %q", p.data[p.pos])
		}
	}
}

func (p *atermParser) stringList() ([]string, error) {
	list := []string{}
	err := p.list(func(int) error {
		s, err := p.string()
		list = append(list, s)
		return err
	})
	return list, err
}

// tuple parses a parenthesized tuple of exactly n strings.
func (p *atermParser) tuple(n int) ([]string, error) {
	if err := p.expect('('); err != nil {
		return nil, err
	}
	fields := make([]string, n)
	for i := range fields {
		if i > 0 {
			if err := p.expect(','); err != nil {
				return nil, err
			}
		}
		var err error
		if fields[i], err = p.string(); err != nil {
			return nil, err
		}
	}
	return fields, p.expect(')')
}

// string parses a quoted string. Like Nix, it maps the escapes \n, \r and \t
// to their control characters and any other escaped byte to itself.
func (p *atermParser) string() (string, error) {
	if err := p.expect('"'); err != nil {
		return "", err
	}
	start := p.pos
	// Fast path: no escapes.
	for p.pos < len(p.data) {
		switch p.data[p.pos] {
		case '"':
			s := p.text[start:p.pos]
			p.pos++
			return s, nil
		case '\\':
			return p.escapedString(start)
		}
		p.pos++
	}
	return "", errors.New("unterminated string")
}

func (p *atermParser) escapedString(start int) (string, error) {
	buf := slices.Clone(p.data[start:p.pos])
	for p.pos < len(p.data) {
		c := p.data[p.pos]
		p.pos++
		switch c {
		case '"':
			return string(buf), nil
		case '\\':
			if p.pos >= len(p.data) {
				return "", errors.New("unterminated string")
			}
			c = p.data[p.pos]
			p.pos++
			switch c {
			case 'n':
				c = '\n'
			case 'r':
				c = '\r'
			case 't':
				c = '\t'
			case '"', '\\':
			default:
				// Nix reads any other escaped byte as itself, but never writes
				// one, so it would not survive a round trip.
				return "", fmt.Errorf("non-canonical escape \\%c", c)
			}
		}
		buf = append(buf, c)
	}
	return "", errors.New("unterminated string")
}

// MarshalText returns the derivation in ATerm format. It never fails.
func (d *Derivation) MarshalText() ([]byte, error) {
	return d.aterm(), nil
}

// aterm returns the derivation in ATerm format.
func (d *Derivation) aterm() []byte {
	// appendATerm fails only for a missing input replacement.
	b, _ := d.appendATerm(make([]byte, 0, d.atermSize()), false, nil)
	return b
}

// WriteDerivation writes the derivation in ATerm format to w.
func (d *Derivation) WriteDerivation(w io.Writer) error {
	_, err := w.Write(d.aterm())
	return err
}

// appendATerm appends the derivation in ATerm format to buf.
//
// If maskOutputs is true, output paths and environment variables named
// after outputs are written as empty strings.
// If inputReplacements is not nil, each input derivation path is replaced
// by its entry, merging the output names of inputs with the same replacement.
// Both are used to compute the derivation's hash modulo its outputs and inputs.
func (d *Derivation) appendATerm(buf []byte, maskOutputs bool, inputReplacements map[nix.StorePath]string) ([]byte, error) {
	// Without replacements, each input derivation is written as it is,
	// sorting its outputs only if they need it.
	// With replacements, inputs with the same replacement are merged.
	var inputs []replacedInput
	if inputReplacements != nil {
		inputs = make([]replacedInput, 0, len(d.InputDerivations))
		for drvPath, outputs := range d.InputDerivations {
			r, ok := inputReplacements[drvPath]
			if !ok {
				return nil, fmt.Errorf("no replacement for input derivation %s", drvPath)
			}
			inputs = append(inputs, replacedInput{r, outputs})
		}
		inputs = mergeReplacedInputs(inputs)
	}

	buf = append(buf, derivePrefix...)

	buf = append(buf, '[')
	for i, name := range sortedKeys(d.Outputs) {
		if i > 0 {
			buf = append(buf, ',')
		}
		o := d.Outputs[name]
		path := string(o.Path)
		if maskOutputs {
			path = ""
		}
		buf = append(buf, '(')
		buf = appendString(buf, name)
		buf = append(buf, ',')
		buf = appendString(buf, path)
		buf = append(buf, ',')
		buf = appendString(buf, o.HashAlgorithm)
		buf = append(buf, ',')
		buf = appendString(buf, o.Hash)
		buf = append(buf, ')')
	}
	buf = append(buf, "],["...)

	if inputs != nil {
		for i, in := range inputs {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, '(')
			buf = appendString(buf, in.replacement)
			buf = append(buf, ',')
			buf = appendStringList(buf, in.outputs)
			buf = append(buf, ')')
		}
	} else {
		for i, path := range sortedKeys(d.InputDerivations) {
			if i > 0 {
				buf = append(buf, ',')
			}
			buf = append(buf, '(')
			buf = appendString(buf, string(path))
			buf = append(buf, ',')
			buf = appendStringList(buf, sortedUnique(d.InputDerivations[path]))
			buf = append(buf, ')')
		}
	}
	buf = append(buf, "],"...)

	buf = appendStringList(buf, sortedUnique(d.InputSources))
	buf = append(buf, ',')
	buf = appendString(buf, d.Platform)
	buf = append(buf, ',')
	buf = appendString(buf, d.Builder)
	buf = append(buf, ',')
	buf = appendStringList(buf, d.Arguments)
	buf = append(buf, ",["...)

	for i, k := range sortedKeys(d.Env) {
		if i > 0 {
			buf = append(buf, ',')
		}
		v := d.Env[k]
		if maskOutputs {
			if _, isOutput := d.Outputs[k]; isOutput {
				v = ""
			}
		}
		buf = append(buf, '(')
		buf = appendString(buf, k)
		buf = append(buf, ',')
		buf = appendString(buf, v)
		buf = append(buf, ')')
	}
	buf = append(buf, "])"...)
	return buf, nil
}

func appendStringList[S ~string](buf []byte, list []S) []byte {
	buf = append(buf, '[')
	for i, s := range list {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendString(buf, string(s))
	}
	return append(buf, ']')
}

// appendString appends s as a quoted string, escaping it as Nix does.
func appendString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !needsEscape[c] {
			continue
		}
		// Copy the run of bytes before c at once.
		buf = append(buf, s[start:i]...)
		start = i + 1
		switch c {
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			buf = append(buf, '\\', c)
		}
	}
	buf = append(buf, s[start:]...)
	return append(buf, '"')
}

// needsEscape marks the bytes appendString escapes.
var needsEscape = [256]bool{'"': true, '\\': true, '\n': true, '\r': true, '\t': true}

// atermSize returns the length of the derivation's ATerm
// when no string needs escaping, a close estimate otherwise.
func (d *Derivation) atermSize() int {
	// Each string is quoted and followed by a separator.
	const perString = len(`"",`)
	n := len(derivePrefix) + len("[],[],[],,,[],[])")
	for name, o := range d.Outputs {
		n += len("(),") + len(name) + len(o.Path) + len(o.HashAlgorithm) + len(o.Hash) + 4*perString
	}
	for path, outputs := range d.InputDerivations {
		n += len("(,[]),") + len(path) + perString
		for _, o := range outputs {
			n += len(o) + perString
		}
	}
	for _, src := range d.InputSources {
		n += len(src) + perString
	}
	n += len(d.Platform) + len(d.Builder) + 2*perString
	for _, arg := range d.Arguments {
		n += len(arg) + perString
	}
	for k, v := range d.Env {
		n += len("(),") + len(k) + len(v) + 2*perString
	}
	return n
}

// replacedInput is an input derivation's replacement and the outputs used.
type replacedInput struct {
	replacement string
	outputs     []string
}

// mergeReplacedInputs sorts inputs by replacement, merging the outputs of
// inputs with the same replacement and sorting each input's outputs.
func mergeReplacedInputs(inputs []replacedInput) []replacedInput {
	slices.SortFunc(inputs, func(a, b replacedInput) int {
		return strings.Compare(a.replacement, b.replacement)
	})
	merged := inputs[:0]
	for i := 0; i < len(inputs); {
		j := i + 1
		for j < len(inputs) && inputs[j].replacement == inputs[i].replacement {
			j++
		}
		in := inputs[i]
		if j-i == 1 {
			in.outputs = sortedUnique(in.outputs)
		} else {
			var outputs []string
			for _, other := range inputs[i:j] {
				outputs = append(outputs, other.outputs...)
			}
			slices.Sort(outputs)
			in.outputs = slices.Compact(outputs)
		}
		merged = append(merged, in)
		i = j
	}
	return merged
}

// sortedUnique returns list sorted without duplicates,
// copying it only if it is not already.
func sortedUnique[S ~string](list []S) []S {
	for i := 1; i < len(list); i++ {
		if list[i-1] >= list[i] {
			list = slices.Clone(list)
			slices.Sort(list)
			return slices.Compact(list)
		}
	}
	return list
}

func sortedKeys[K ~string, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
