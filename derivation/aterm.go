package derivation

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"slices"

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
	p := &atermParser{data: data}
	drv, err := p.derivation()
	if err != nil {
		return fmt.Errorf("parse derivation: offset %d: %w", p.pos, err)
	}
	*d = *drv
	return nil
}

type atermParser struct {
	data []byte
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
			s := string(p.data[start:p.pos])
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
	b, _ := d.appendATerm(nil, false, nil)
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
	inputs := make(map[string][]string, len(d.InputDerivations))
	for drvPath, outputs := range d.InputDerivations {
		key := string(drvPath)
		if inputReplacements != nil {
			r, ok := inputReplacements[drvPath]
			if !ok {
				return nil, fmt.Errorf("no replacement for input derivation %s", drvPath)
			}
			key = r
		}
		merged := append(inputs[key], outputs...)
		slices.Sort(merged)
		inputs[key] = slices.Compact(merged)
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

	for i, path := range sortedKeys(inputs) {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = append(buf, '(')
		buf = appendString(buf, path)
		buf = append(buf, ',')
		buf = appendStringList(buf, inputs[path])
		buf = append(buf, ')')
	}
	buf = append(buf, "],"...)

	srcs := make([]string, len(d.InputSources))
	for i, src := range d.InputSources {
		srcs[i] = string(src)
	}
	slices.Sort(srcs)
	buf = appendStringList(buf, slices.Compact(srcs))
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

func appendStringList(buf []byte, list []string) []byte {
	buf = append(buf, '[')
	for i, s := range list {
		if i > 0 {
			buf = append(buf, ',')
		}
		buf = appendString(buf, s)
	}
	return append(buf, ']')
}

// appendString appends s as a quoted string, escaping it as Nix does.
func appendString(buf []byte, s string) []byte {
	buf = append(buf, '"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			buf = append(buf, '\\', c)
		case '\n':
			buf = append(buf, '\\', 'n')
		case '\r':
			buf = append(buf, '\\', 'r')
		case '\t':
			buf = append(buf, '\\', 't')
		default:
			buf = append(buf, c)
		}
	}
	return append(buf, '"')
}

func sortedKeys[K ~string, V any](m map[K]V) []K {
	keys := make([]K, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
