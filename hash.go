package nix

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"slices"

	"github.com/wrouesnel/go-nix/nixbase32"
)

// base64Encoding is the Nix base64 alphabet.
var base64Encoding = base64.StdEncoding

// HashType is an enumeration of algorithms supported by [Hash].
type HashType int8

// Hash algorithms.
// Applications must not depend on the exact numeric values.
const (
	MD5 HashType = 1 + iota
	SHA1
	SHA256
	SHA512
)

// ParseHashType matches a string to its hash type,
// returning an error if the string does not name a hash type.
func ParseHashType(s string) (HashType, error) {
	if typ := hashTypeNamed(s); typ != 0 {
		return typ, nil
	}
	return 0, fmt.Errorf("%q is not a hash type", s)
}

// hashTypeNamed returns the hash type with the given name, or 0.
func hashTypeNamed(name string) HashType {
	switch name {
	case "md5":
		return MD5
	case "sha1":
		return SHA1
	case "sha256":
		return SHA256
	case "sha512":
		return SHA512
	default:
		return 0
	}
}

// IsValid reports whether typ is one of the known hash algorithms.
func (typ HashType) IsValid() bool {
	return typ == MD5 || typ == SHA1 || typ == SHA256 || typ == SHA512
}

// Size returns the size of a hash produced by this type in bytes.
func (typ HashType) Size() int {
	switch typ {
	case 0:
		return 0
	case MD5:
		return md5.Size
	case SHA1:
		return sha1.Size
	case SHA256:
		return sha256.Size
	case SHA512:
		return sha512.Size
	default:
		panic("invalid hash type")
	}
}

// String returns the name of the hash algorithm.
func (typ HashType) String() string {
	switch typ {
	case MD5:
		return "md5"
	case SHA1:
		return "sha1"
	case SHA256:
		return "sha256"
	case SHA512:
		return "sha512"
	default:
		return fmt.Sprintf("HashType(%d)", int(typ))
	}
}

// A Hash is an output of a hash algorithm.
// The zero value is an empty hash with no type.
type Hash struct {
	_    [0]func() // Prevent comparisons for future-proofing.
	typ  HashType
	hash [sha512.Size]byte
}

// NewHash returns a new hash with the given type and raw bytes.
// NewHash panics if the type is invalid
// or the length of the raw bytes do not match the type's length.
func NewHash(typ HashType, bits []byte) Hash {
	if !typ.IsValid() {
		panic("invalid hash type")
	}
	if len(bits) != typ.Size() {
		panic("hash size does not match hash type")
	}
	h := Hash{typ: typ}
	copy(h.hash[:], bits)
	return h
}

// ParseHash parses a hash
// in the format "<type>:<base16|base32|base64>" or "<type>-<base64>"
// (a [Subresource Integrity hash expression]).
// It is a wrapper around [Hash.UnmarshalText].
//
// [Subresource Integrity hash expression]: https://www.w3.org/TR/SRI/#the-integrity-attribute
func ParseHash(s string) (Hash, error) {
	var h Hash
	// Hashes are short: parse from a copy on the stack.
	var buf [256]byte
	var b []byte
	if len(s) <= len(buf) {
		b = buf[:copy(buf[:], s)]
	} else {
		b = []byte(s)
	}
	if err := h.UnmarshalText(b); err != nil {
		return Hash{}, err
	}
	return h, nil
}

// Type returns the hash's algorithm.
// It returns zero for a zero Hash.
func (h Hash) Type() HashType {
	return h.typ
}

// IsZero reports whether the hash is the zero hash.
func (h Hash) IsZero() bool {
	return h.typ == 0
}

// Equal reports whether h == h2.
func (h Hash) Equal(h2 Hash) bool {
	return h.typ == h2.typ && h.hash == h2.hash
}

// Bytes appends the raw bytes of the hash to dst
// and returns the resulting slice.
func (h Hash) Bytes(dst []byte) []byte {
	return append(dst, h.hash[:h.typ.Size()]...)
}

// String returns the result of [Hash.SRI]
// or "<nil>" if the hash is the zero Hash.
func (h Hash) String() string {
	if h.typ == 0 {
		return "<nil>"
	}
	return h.SRI()
}

// Base16 encodes the hash with base16 (i.e. hex)
// prefixed by the hash type separated by a colon.
func (h Hash) Base16() string {
	return h.encodeString(true, encBase16)
}

// RawBase16 encodes the hash with base16 (i.e. hex).
func (h Hash) RawBase16() string {
	return h.encodeString(false, encBase16)
}

// Base32 encodes the hash with base32
// prefixed by the hash type separated by a colon.
func (h Hash) Base32() string {
	return h.encodeString(true, encBase32)
}

// appendBase32 appends the result of [Hash.Base32] to dst.
func (h Hash) appendBase32(dst []byte) []byte {
	return h.appendEncoding(dst, true, encBase32)
}

// RawBase32 encodes the hash with base32.
func (h Hash) RawBase32() string {
	return h.encodeString(false, encBase32)
}

// Base64 encodes the hash with base64
// prefixed by the hash type separated by a colon.
func (h Hash) Base64() string {
	return h.encodeString(true, encBase64)
}

// RawBase64 encodes the hash with base64.
func (h Hash) RawBase64() string {
	return h.encodeString(false, encBase64)
}

// SRI returns the hash in the format of a [Subresource Integrity hash expression]
// (e.g. "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=").
//
// [Subresource Integrity hash expression]: https://www.w3.org/TR/SRI/#the-integrity-attribute
func (h Hash) SRI() string {
	if h.typ == 0 {
		return ""
	}
	var buf [maxEncodedHashLen]byte
	b := h.appendEncoding(buf[:0], true, encBase64)
	b[len(h.typ.String())] = '-'
	return string(b)
}

// MarshalText formats the hash as a [Subresource Integrity hash expression]
// (e.g. "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=").
// It returns an error if h is the zero Hash.
//
// [Subresource Integrity hash expression]: https://www.w3.org/TR/SRI/#the-integrity-attribute
func (h Hash) MarshalText() ([]byte, error) {
	if h.typ == 0 {
		return nil, fmt.Errorf("cannot marshal zero hash")
	}
	buf := h.appendEncoding(nil, true, encBase64)
	buf[len(h.typ.String())] = '-'
	return buf, nil
}

// UnmarshalText parses a hash
// in the format "<type>:<base16|base32|base64>" or "<type>-<base64>"
// (a [Subresource Integrity hash expression]).
//
// [Subresource Integrity hash expression]: https://www.w3.org/TR/SRI/#the-integrity-attribute
func (h *Hash) UnmarshalText(s []byte) error {
	// Parse into a new value so that h is unchanged on error
	// and no bytes of a previous, longer hash are left behind.
	var parsed Hash
	sep := [1]byte{':'}
	prefix, rest, hasPrefix := bytes.Cut(s, sep[:])
	isSRI := false
	if !hasPrefix {
		sep[0] = '-'
		prefix, rest, isSRI = bytes.Cut(s, sep[:])
		if !isSRI {
			return fmt.Errorf("parse hash %q: missing prefix", string(s))
		}
	}
	// A switch on string(prefix) does not allocate, unlike a call with it.
	switch string(prefix) {
	case "md5":
		parsed.typ = MD5
	case "sha1":
		parsed.typ = SHA1
	case "sha256":
		parsed.typ = SHA256
	case "sha512":
		parsed.typ = SHA512
	default:
		return fmt.Errorf("parse hash %q: %q is not a hash type", string(s), string(prefix))
	}
	size := parsed.typ.Size()
	switch {
	case isSRI && len(rest) != base64Encoding.EncodedLen(size):
		return fmt.Errorf("parse hash %q: wrong length for SRI of type %v", string(s), parsed.typ)
	case len(rest) == hex.EncodedLen(size):
		if _, err := hex.Decode(parsed.hash[:size], rest); err != nil {
			return fmt.Errorf("parse hash %q: %v", string(s), err)
		}
	case len(rest) == nixbase32.EncodedLen(size):
		if _, err := nixbase32.Decode(parsed.hash[:size], rest); err != nil {
			return fmt.Errorf("parse hash %q: %v", string(s), err)
		}
	case len(rest) == base64Encoding.EncodedLen(size):
		// The decoded length of a padded encoding may exceed size by up to 2 bytes.
		var buf [len(parsed.hash) + 2]byte
		n, err := base64Encoding.Decode(buf[:], rest)
		if err != nil {
			return fmt.Errorf("parse hash %q: %v", string(s), err)
		}
		if n != size {
			return fmt.Errorf("parse hash %q: wrong length for hash of type %v", string(s), parsed.typ)
		}
		copy(parsed.hash[:size], buf[:n])
	default:
		return fmt.Errorf("parse hash %q: wrong length for hash of type %v", string(s), parsed.typ)
	}
	*h = parsed
	return nil
}

// A hashEncoding is a way to encode a hash's bytes.
type hashEncoding int8

const (
	encBase16 hashEncoding = iota
	encBase32
	encBase64
)

// maxEncodedHashLen is the longest encoding of a hash with its type:
// "sha512:" and 128 base16 digits.
const maxEncodedHashLen = len("sha512:") + 2*sha512.Size

// encodeString returns the hash in the given encoding, with its type if includeType.
func (h Hash) encodeString(includeType bool, enc hashEncoding) string {
	var buf [maxEncodedHashLen]byte
	return string(h.appendEncoding(buf[:0], includeType, enc))
}

// appendEncoding appends the hash in the given encoding to dst,
// preceded by its type and a colon if includeType.
// It appends nothing for the zero Hash.
func (h Hash) appendEncoding(dst []byte, includeType bool, enc hashEncoding) []byte {
	if h.typ == 0 {
		return dst
	}
	if includeType {
		dst = append(dst, h.typ.String()...)
		dst = append(dst, ':')
	}
	src := h.hash[:h.typ.Size()]
	switch enc {
	case encBase16:
		return hex.AppendEncode(dst, src)
	case encBase32:
		n := nixbase32.EncodedLen(len(src))
		dst = slices.Grow(dst, n)
		nixbase32.Encode(dst[len(dst):len(dst)+n], src)
		return dst[:len(dst)+n]
	default:
		return base64Encoding.AppendEncode(dst, src)
	}
}

// Hasher is a common interface for hash algorithms to produce [Hash] values
// from byte streams.
// Hasher implements [hash.Hash].
type Hasher struct {
	typ  HashType
	hash hash.Hash
}

// NewHasher returns a new Hasher object for the given algorithm.
// NewHasher panics if the hash type is invalid.
func NewHasher(typ HashType) *Hasher {
	h := &Hasher{typ: typ}
	switch typ {
	case MD5:
		h.hash = md5.New()
	case SHA1:
		h.hash = sha1.New()
	case SHA256:
		h.hash = sha256.New()
	case SHA512:
		h.hash = sha512.New()
	default:
		panic("invalid hash type")
	}
	return h
}

// Type returns the type passed into [NewHasher].
func (h *Hasher) Type() HashType {
	return h.typ
}

// Write adds more data to the running hash.
// It never returns an error.
func (h *Hasher) Write(p []byte) (n int, err error) {
	return h.hash.Write(p)
}

// WriteString adds more data to the running hash.
// It never returns an error.
func (h *Hasher) WriteString(s string) (n int, err error) {
	return io.WriteString(h.hash, s)
}

// Sum appends the current hash to b and returns the resulting slice.
// It does not change the underlying hash state.
func (h *Hasher) Sum(b []byte) []byte {
	return h.hash.Sum(b)
}

// SumHash returns the current [Hash] value.
// It does not change the underlying hash state.
func (h *Hasher) SumHash() Hash {
	h2 := Hash{typ: h.typ}
	h.hash.Sum(h2.hash[:0])
	return h2
}

// Reset resets the hasher to its initial state.
func (h *Hasher) Reset() {
	h.hash.Reset()
}

// Size returns the number of bytes [Hasher.Sum] will return.
func (h *Hasher) Size() int {
	return h.hash.Size()
}

// BlockSize returns the hash's underlying block size.
func (h *Hasher) BlockSize() int {
	return h.hash.BlockSize()
}

// CompressHash compresses the src byte slice (usually a hash digest)
// into the given dst byte slice by cyclically XORing bytes together.
// If len(dst) >= len(src), dst[:len(src)] will be a copy of src
// and dst[len(src):] will not be modified.
// If dst is empty, CompressHash does nothing.
func CompressHash(dst, src []byte) {
	if len(dst) == 0 {
		return
	}
	n := copy(dst, src)
	if n == len(src) {
		return
	}
	for i := n; i < len(src); i++ {
		dst[i%len(dst)] ^= src[i]
	}
}
