package nix

import (
	"bytes"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
)

// NARInfoExtension is the file extension for a file containing NAR information.
const NARInfoExtension = ".narinfo"

// NARInfoMIMEType is the MIME content type for a .narinfo file.
const NARInfoMIMEType = "text/x-nix-narinfo"

// NARInfo represents a parsed .narinfo file.
type NARInfo struct {
	// StorePath is the absolute path of this store object
	// (e.g. "/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1").
	// Nix requires this field to be set.
	StorePath StorePath
	// URL is the path to download to the (possibly compressed) .nar file,
	// relative to the .narinfo file's directory.
	// Nix requires this field to be set.
	URL string
	// Compression is the algorithm used for the file referenced by URL.
	// If empty, defaults to "bzip2".
	Compression CompressionType
	// FileHash is the hash of the file referenced by URL.
	// If Compression is [NoCompression] and FileHash is the zero hash,
	// then NARHash will be used.
	FileHash Hash
	// FileSize is the size of the file referenced by URL in bytes.
	// If Compression is [NoCompression] and FileSize is zero,
	// then NARSize will be used.
	FileSize int64
	// NARHash is the hash of the decompressed .nar file.
	// Nix requires this field to be set.
	NARHash Hash
	// NARSize is the size of the decompressed .nar file in bytes.
	// Nix requires this field to be set.
	NARSize int64
	// References is the set of other store objects that this store object references.
	References []StorePath
	// Deriver is the name of the store object that is the store derivation
	// of this store object.
	Deriver StorePath
	// System is a deprecated field.
	//
	// Deprecated: Ignore this field.
	System string
	// Sig is a set of signatures for this object.
	Sig []*Signature
	// CA is an optional content-addressability assertion.
	CA ContentAddress
	// Extra holds fields this package does not know, in the order they
	// appeared, so that a .narinfo file can be rewritten (for example,
	// re-signed) without losing them. [NARInfo.MarshalText] writes them
	// after the known fields.
	Extra []NARInfoField
}

// A NARInfoField is a "Key: Value" line of a .narinfo file
// that [NARInfo] has no field for.
type NARInfoField struct {
	Key   string
	Value string
}

// validExtraKey reports whether key can be written as an extra field
// and read back as one.
func validExtraKey(key string) bool {
	if key == "" || key == "Sig" || narInfoFields[key] != 0 {
		return false
	}
	return !strings.ContainsAny(key, ":\r\n")
}

// Clone returns a deep copy of an info struct.
func (info *NARInfo) Clone() *NARInfo {
	info2 := new(NARInfo)
	*info2 = *info
	info2.References = append([]StorePath(nil), info.References...)
	info2.Sig = append([]*Signature(nil), info.Sig...)
	info2.Extra = append([]NARInfoField(nil), info.Extra...)
	return info2
}

// Directory returns the store directory of the store object.
func (info *NARInfo) StoreDirectory() StoreDirectory {
	return info.StorePath.Dir()
}

// IsValid reports whether the NAR information fields are valid.
func (info *NARInfo) IsValid() bool {
	return info.validate() == nil
}

// AddSignatures adds signatures that are not already present in info.
func (info *NARInfo) AddSignatures(sigs ...*Signature) {
addLoop:
	for _, newSig := range sigs {
		for _, oldSig := range info.Sig {
			if oldSig.name == newSig.name && bytes.Equal(oldSig.data, newSig.data) {
				continue addLoop
			}
		}
		info.Sig = append(info.Sig, newSig)
	}
}

// validateFingerprint validates the subset of fields needed for [NARInfo.WriteFingerprint].
func (info *NARInfo) validateForFingerprint() error {
	if err := info.validateFields(true); err != nil {
		return err
	}
	// Signatures rest on the NAR hash, so like Nix, require SHA-256.
	if info.NARHash.Type() != SHA256 {
		return fmt.Errorf("nar hash is %v, not sha256", info.NARHash.Type())
	}
	return nil
}

// checkCanonical returns an error if p is not a valid store path
// in canonical form, as [ParseStorePath] returns it.
// A path that is valid but not canonical, such as "/nix//store/...",
// would be written out and signed in a form other than the one
// a reader parses.
func checkCanonical(p StorePath) error {
	parsed, err := ParseStorePath(string(p))
	if err != nil {
		return err
	}
	if parsed != p {
		return fmt.Errorf("%q is not in canonical form (%s)", p, parsed)
	}
	return nil
}

// validateFields is validateForFingerprint, checking each reference
// only if checkRefs is true.
func (info *NARInfo) validateFields(checkRefs bool) error {
	if info.StorePath == "" {
		return fmt.Errorf("store path empty")
	}
	if err := checkCanonical(info.StorePath); err != nil {
		return fmt.Errorf("store path: %v", err)
	}
	if info.NARHash.IsZero() {
		return fmt.Errorf("nar hash not set")
	}
	if info.NARSize == 0 {
		return fmt.Errorf("nar size not set")
	}
	if info.NARSize < 0 {
		return fmt.Errorf("negative nar size")
	}
	if !checkRefs {
		return nil
	}
	dir := info.StorePath.Dir()
	for _, ref := range info.References {
		if err := checkCanonical(ref); err != nil {
			return fmt.Errorf("reference: %v", err)
		}
		if !ref.inDir(dir) {
			return fmt.Errorf("reference directory = %q (expect %q)", ref.Dir(), dir)
		}
	}
	return nil
}

func (info *NARInfo) validate() error {
	return info.validateAll(true)
}

// validateAll is validate, checking each reference only if checkRefs is true.
func (info *NARInfo) validateAll(checkRefs bool) error {
	if err := info.validateFields(checkRefs); err != nil {
		return err
	}
	if info.URL == "" {
		return fmt.Errorf("url empty")
	}
	// Values are written one per line, so a newline would inject fields.
	if strings.ContainsAny(info.URL, "\r\n") {
		return fmt.Errorf("url contains a newline")
	}
	if strings.ContainsAny(info.System, "\r\n") {
		return fmt.Errorf("system contains a newline")
	}
	if !info.Compression.IsKnown() {
		return fmt.Errorf("unknown compression %q", info.Compression)
	}
	for _, f := range info.Extra {
		if !validExtraKey(f.Key) {
			return fmt.Errorf("invalid extra field name %q", f.Key)
		}
		if strings.ContainsAny(f.Value, "\r\n") {
			return fmt.Errorf("extra field %s contains a newline", f.Key)
		}
	}

	if info.FileSize < 0 {
		return fmt.Errorf("negative file size")
	}
	if info.Compression == NoCompression {
		if info.FileSize != 0 && info.FileSize != info.NARSize {
			return fmt.Errorf("compression = %q and file size (%d) != nar size (%d)",
				NoCompression, info.FileSize, info.NARSize)
		}
		if !info.FileHash.IsZero() && !info.FileHash.Equal(info.NARHash) {
			return fmt.Errorf("compression = %q and file hash (%v) != nar hash (%v)",
				NoCompression, info.FileHash, info.NARHash)
		}
	}

	if info.Deriver != "" {
		if err := checkCanonical(info.Deriver); err != nil {
			return fmt.Errorf("deriver: %v", err)
		}
		if !info.Deriver.inDir(info.StorePath.Dir()) {
			return fmt.Errorf("deriver directory = %q (expect %q)", info.Deriver.Dir(), info.StorePath.Dir())
		}
	}

	return nil
}

// WriteFingerprint writes the store object's "fingerprint" to the given writer.
// The fingerprint is the string used for signing.
func (info *NARInfo) WriteFingerprint(w io.Writer) error {
	buf, err := info.fingerprint()
	if err != nil {
		return err
	}
	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("compute nix store object fingerprint for %s: %w", info.StorePath, err)
	}
	return nil
}

// Fingerprint returns the store object's "fingerprint", the string that
// [SignNARInfo] signs: "1;<store path>;<nar hash>;<nar size>;<references>",
// with the NAR hash in base32 and the references sorted, deduplicated and
// separated by commas. It returns an error if info cannot be signed,
// for example because its NAR hash is not SHA-256.
func (info *NARInfo) Fingerprint() (string, error) {
	buf, err := info.fingerprint()
	if err != nil {
		return "", err
	}
	return string(buf), nil
}

// fingerprint returns the store object's fingerprint in a buffer of the right size.
func (info *NARInfo) fingerprint() ([]byte, error) {
	// "1;", three ';' separators, a base32 hash of up to 64 bytes with
	// its type, and a 20-digit size.
	n := 128 + len(info.StorePath)
	for _, ref := range info.References {
		n += len(",") + len(ref)
	}
	return info.appendFingerprint(make([]byte, 0, n))
}

// appendFingerprint appends the store object's fingerprint to dst:
// "1;<store path>;<nar hash>;<nar size>;<sorted, deduplicated references>".
func (info *NARInfo) appendFingerprint(dst []byte) ([]byte, error) {
	if err := info.validateForFingerprint(); err != nil {
		return dst, fmt.Errorf("compute nix store object fingerprint: %v", err)
	}
	dst = append(dst, "1;"...)
	dst = append(dst, info.StorePath...)
	dst = append(dst, ';')
	dst = info.NARHash.appendBase32(dst)
	dst = append(dst, ';')
	dst = strconv.AppendInt(dst, info.NARSize, 10)
	dst = append(dst, ';')

	refs := info.References
	if !slices.IsSorted(refs) {
		refs = slices.Clone(refs)
		slices.Sort(refs)
	}
	for i, ref := range refs {
		if i > 0 {
			if ref == refs[i-1] {
				continue // Deduplicate on the fly.
			}
			dst = append(dst, ',')
		}
		dst = append(dst, ref...)
	}
	return dst, nil
}

// unknownDeriver is the Deriver value some binary caches use
// for a store object with no known deriver.
const unknownDeriver = "unknown-deriver"

// UnmarshalText decodes a .narinfo file.
// A Deriver of "unknown-deriver" is treated as no deriver, as Nix does.
// It returns an error if a field other than Sig appears more than once.
// On error, info is unchanged.
//
// The store path may be in any store directory, and is cleaned as
// [ParseStorePath] cleans it, so "/nix/store/../../etc/..." is read as
// "/etc/...". Like Nix, callers that expect a particular store directory
// must check [NARInfo.StoreDirectory] themselves.
func (info *NARInfo) UnmarshalText(src []byte) error {
	parsed := new(NARInfo)
	if err := parsed.unmarshalText(src); err != nil {
		return fmt.Errorf("unmarshal narinfo: %v", err)
	}
	*info = *parsed
	return nil
}

// narInfoFields maps the narinfo fields that may appear only once
// to a bit, for detecting duplicates.
var narInfoFields = map[string]uint16{
	"StorePath":   1 << 0,
	"URL":         1 << 1,
	"Compression": 1 << 2,
	"FileHash":    1 << 3,
	"FileSize":    1 << 4,
	"NarHash":     1 << 5,
	"NarSize":     1 << 6,
	"References":  1 << 7,
	"Deriver":     1 << 8,
	"System":      1 << 9,
	"CA":          1 << 10,
}

func (info *NARInfo) unmarshalText(src []byte) error {
	newline := []byte("\n")
	var seen uint16
	var references [][]byte
	var referencesLineno int
	var deriverObject []byte
	var deriverLineno int
	for lineno := 1; len(src) > 0; lineno++ {
		i := bytes.IndexByte(src, ':')
		if i < 0 {
			return fmt.Errorf("line %d: could not find ':'", lineno)
		}
		if i+len(": ") > len(src) {
			return fmt.Errorf("line %d: %w", lineno, io.ErrUnexpectedEOF)
		}
		if src[i+1] != ' ' {
			// Nix skips the byte after the colon without checking it, so
			// "References:\n" would swallow the next line into the value.
			return fmt.Errorf("line %d: expected ': ' after %q", lineno+bytes.Count(src[:i], newline), src[:i])
		}
		// Converting key to a string only to index or switch on it,
		// or in an error, keeps it from allocating for every line.
		key := src[:i]
		lineno += bytes.Count(src[:i+len(": ")], newline)
		src = src[i+len(": "):]

		i = bytes.IndexByte(src, '\n')
		if i < 0 {
			return fmt.Errorf("line %d: missing newline", lineno)
		}
		value := src[:i]
		src = src[i+1:]

		if bit := narInfoFields[string(key)]; bit != 0 {
			if seen&bit != 0 {
				return fmt.Errorf("line %d: duplicate %s", lineno, string(key))
			}
			seen |= bit
		}

		switch string(key) {
		case "StorePath":
			if len(value) == 0 {
				return fmt.Errorf("line %d: empty StorePath", lineno)
			}
			var err error
			info.StorePath, err = ParseStorePath(string(value))
			if err != nil {
				return fmt.Errorf("line %d: %v", lineno, err)
			}
		case "URL":
			info.URL = string(value)
		case "Compression":
			// Like Nix, treat an empty value as the default, bzip2.
			info.Compression = compressionType(value)
			if info.Compression != "" && !info.Compression.IsKnown() {
				return fmt.Errorf("line %d: unknown compression %q", lineno, info.Compression)
			}
		case "FileHash":
			if err := info.FileHash.UnmarshalText(value); err != nil {
				return fmt.Errorf("line %d: FileHash: %v", lineno, err)
			}
		case "FileSize":
			var err error
			info.FileSize, err = strconv.ParseInt(string(value), 10, 64)
			if err != nil {
				return fmt.Errorf("line %d: FileSize: %v", lineno, err)
			}
			if info.FileSize < 0 {
				return fmt.Errorf("line %d: FileSize is negative", lineno)
			}
		case "NarHash":
			if err := info.NARHash.UnmarshalText(value); err != nil {
				return fmt.Errorf("line %d: NarHash: %v", lineno, err)
			}
		case "NarSize":
			var err error
			info.NARSize, err = strconv.ParseInt(string(value), 10, 64)
			if err != nil {
				return fmt.Errorf("line %d: NarSize: %v", lineno, err)
			}
			if info.NARSize <= 0 {
				return fmt.Errorf("line %d: NarSize is non-positive", lineno)
			}
		case "References":
			references = splitReferences(value)
			referencesLineno = lineno
		case "Deriver":
			deriverObject = value
			deriverLineno = lineno
		case "System":
			info.System = string(value)
		case "Sig":
			sig := new(Signature)
			if err := sig.UnmarshalText(value); err != nil {
				return fmt.Errorf("line %d: Sig: %v", lineno, err)
			}
			info.Sig = append(info.Sig, sig)
		case "CA":
			if err := info.CA.UnmarshalText(value); err != nil {
				return fmt.Errorf("line %d: CA: %v", lineno, err)
			}
		default:
			// Like Nix, accept fields it does not know. Keep them,
			// unless they could not be written back as they were read.
			if validExtraKey(string(key)) && bytes.IndexByte(value, '\r') < 0 {
				info.Extra = append(info.Extra, NARInfoField{Key: string(key), Value: string(value)})
			}
		}
	}

	if info.Compression == "" {
		info.Compression = Bzip2
	}
	if info.Compression == NoCompression {
		if info.FileHash.IsZero() {
			info.FileHash = info.NARHash
		}
		if info.FileSize == 0 {
			info.FileSize = info.NARSize
		}
	}

	if info.StorePath == "" {
		return fmt.Errorf("store path empty")
	}
	// Like Nix, treat the placeholder "unknown-deriver"
	// (written by Cachix and some other caches) as no deriver.
	if deriverLineno > 0 && string(deriverObject) != unknownDeriver {
		var err error
		info.Deriver, err = joinObject(info.StoreDirectory(), deriverObject)
		if err != nil {
			return fmt.Errorf("line %d: Deriver: %v", deriverLineno, err)
		}
	}
	if len(references) > 0 {
		refs, err := joinReferences(info.StoreDirectory(), references)
		if err != nil {
			return fmt.Errorf("line %d: References: %v", referencesLineno, err)
		}
		info.References = refs
	}

	// joinReferences has parsed every reference in the store directory.
	return info.validateAll(false)
}

// joinObject returns the store path in dir of the object name.
func joinObject(dir StoreDirectory, name []byte) (StorePath, error) {
	prefix := string(dir)
	if prefix == "/" {
		prefix = ""
	}
	if bytes.IndexByte(name, '/') >= 0 {
		return "", fmt.Errorf("invalid object name %q", name)
	}
	// As in joinReferences, ParseStorePath checks the rest of the name.
	return ParseStorePath(prefix + "/" + string(name))
}

// joinReferences returns the store paths in dir of the object names in names.
// The paths share one allocation: a store object's references
// are parsed and discarded together.
func joinReferences(dir StoreDirectory, names [][]byte) ([]StorePath, error) {
	prefix := string(dir)
	if prefix == "/" {
		prefix = ""
	}
	n := 0
	for _, name := range names {
		if bytes.IndexByte(name, '/') >= 0 {
			return nil, fmt.Errorf("invalid object name %q", name)
		}
		n += len(prefix) + len("/") + len(name)
	}
	var sb strings.Builder
	sb.Grow(n)
	for _, name := range names {
		sb.WriteString(prefix)
		sb.WriteByte('/')
		sb.Write(name)
	}
	all := sb.String()

	refs := make([]StorePath, len(names))
	start := 0
	for i, name := range names {
		end := start + len(prefix) + len("/") + len(name)
		// The name has no slash, so it is the path's last element, and it
		// cannot be "." or "..", which are too short to be store object names:
		// ParseStorePath checks the rest.
		ref, err := ParseStorePath(all[start:end])
		if err != nil {
			return nil, err
		}
		refs[i] = ref
		start = end
	}
	return refs, nil
}

// MarshalText encodes the information as a .narinfo file.
func (info *NARInfo) MarshalText() ([]byte, error) {
	if err := info.validate(); err != nil {
		return nil, fmt.Errorf("marshal narinfo: %v", err)
	}

	buf := make([]byte, 0, info.marshaledSizeHint())
	buf = append(buf, "StorePath: "...)
	buf = append(buf, info.StorePath...)
	buf = append(buf, "\nURL: "...)
	buf = append(buf, info.URL...)
	buf = append(buf, "\nCompression: "...)
	compression := info.Compression
	if compression == "" {
		compression = Bzip2
	}
	buf = append(buf, compression...)
	if !info.FileHash.IsZero() {
		buf = append(buf, "\nFileHash: "...)
		buf = info.FileHash.appendBase32(buf)
	}
	if info.FileSize != 0 {
		buf = append(buf, "\nFileSize: "...)
		buf = strconv.AppendInt(buf, info.FileSize, 10)
	}
	buf = append(buf, "\nNarHash: "...)
	buf = info.NARHash.appendBase32(buf)
	buf = append(buf, "\nNarSize: "...)
	buf = strconv.AppendInt(buf, info.NARSize, 10)
	if len(info.References) > 0 {
		buf = append(buf, "\nReferences:"...)
		for _, ref := range info.References {
			buf = append(buf, ' ')
			buf = append(buf, ref.Base()...)
		}
	}
	if info.Deriver != "" {
		buf = append(buf, "\nDeriver: "...)
		buf = append(buf, info.Deriver.Base()...)
	}
	if info.System != "" {
		buf = append(buf, "\nSystem: "...)
		buf = append(buf, info.System...)
	}
	for _, sig := range info.Sig {
		if sig == nil {
			return nil, fmt.Errorf("marshal narinfo: nil signature")
		}
		buf = append(buf, "\nSig: "...)
		buf = appendKey(buf, sig.name, sig.data)
	}
	if !info.CA.IsZero() {
		buf = append(buf, "\nCA: "...)
		caData, err := info.CA.MarshalText()
		if err != nil {
			return nil, fmt.Errorf("marshal narinfo: %v", err)
		}
		buf = append(buf, caData...)
	}
	for _, f := range info.Extra {
		buf = append(buf, '\n')
		buf = append(buf, f.Key...)
		buf = append(buf, ": "...)
		buf = append(buf, f.Value...)
	}
	buf = append(buf, "\n"...)
	return buf, nil
}

// marshaledSizeHint returns an upper bound, in the common case,
// on the length of [NARInfo.MarshalText]'s result.
func (info *NARInfo) marshaledSizeHint() int {
	// Field names, hashes of up to 64 bytes in base32 with their type,
	// two 20-digit sizes and a content address.
	n := 256 + len(info.StorePath) + len(info.URL) + len(info.Compression) + len(info.System) + len(info.Deriver)
	for _, ref := range info.References {
		n += len(" ") + len(ref)
	}
	for _, f := range info.Extra {
		n += len("\n: ") + len(f.Key) + len(f.Value)
	}
	for _, sig := range info.Sig {
		if sig != nil {
			n += len("\nSig: ") + keyTextLen(sig.name, sig.data)
		}
	}
	return n
}

// compressionType returns the CompressionType named by b,
// without allocating for the known types.
func compressionType(b []byte) CompressionType {
	switch string(b) {
	case string(NoCompression):
		return NoCompression
	case string(Gzip):
		return Gzip
	case string(Bzip2):
		return Bzip2
	case string(XZ):
		return XZ
	case string(Zstandard):
		return Zstandard
	case string(Lzip):
		return Lzip
	case string(LZ4):
		return LZ4
	case string(Brotli):
		return Brotli
	default:
		return CompressionType(b)
	}
}

// CompressionType is an enumeration of compression algorithms used in [NARInfo].
type CompressionType string

// Compression types.
const (
	NoCompression CompressionType = "none"
	Gzip          CompressionType = "gzip"
	Bzip2         CompressionType = "bzip2"
	XZ            CompressionType = "xz"
	Zstandard     CompressionType = "zstd"
	Lzip          CompressionType = "lzip"
	LZ4           CompressionType = "lz4"
	Brotli        CompressionType = "br"
)

// IsKnown reports whether ct is one of the known compression types.
func (ct CompressionType) IsKnown() bool {
	switch ct {
	case "", NoCompression, Gzip, Bzip2, XZ, Zstandard, Lzip, LZ4, Brotli:
		return true
	default:
		return false
	}
}

// splitReferences splits a References value into names
// on the separators Nix uses: spaces and tabs.
func splitReferences(value []byte) [][]byte {
	var names [][]byte
	for len(value) > 0 {
		i := bytes.IndexAny(value, " \t")
		if i < 0 {
			return append(names, value)
		}
		if i > 0 {
			names = append(names, value[:i])
		}
		value = value[i+1:]
	}
	return names
}
