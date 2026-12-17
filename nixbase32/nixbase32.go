/*
Package nixbase32 implements the slightly odd "base32" encoding that's used
in Nix.

Nix uses a custom alphabet. Contrary to other implementations (RFC4648),
encoding to "nix base32" also reads in characters in reverse order (and
doesn't use any padding), which makes adopting encoding/base32 hard.
*/
package nixbase32

import (
	"fmt"
	"strings"
)

// alphabet contains the list of valid characters for the Nix base32 alphabet.
const alphabet = "0123456789abcdfghijklmnpqrsvwxyz"

// invalidDigit marks bytes outside the alphabet in decodeTable.
const invalidDigit = 0xff

// decodeTable maps each byte to its value in alphabet, or invalidDigit.
var decodeTable = func() (t [256]byte) {
	for i := range t {
		t[i] = invalidDigit
	}
	for i := 0; i < len(alphabet); i++ {
		t[alphabet[i]] = byte(i)
	}
	return t
}()

// DecodeString returns the bytes represented by the nixbase32 string s or
// returns an error.
func DecodeString(s string) ([]byte, error) {
	dst := make([]byte, DecodedLen(len(s)))
	n, err := Decode(dst, []byte(s))
	return dst[:n], err
}

// Decode decodes src using nixbase32.
// It writes at most [DecodedLen] of len(src) bytes to dst
// and returns the number of bytes written.
// dst must have room for [DecodedLen] of len(src) bytes.
func Decode(dst, src []byte) (n int, err error) {
	maxDstSize := DecodedLen(len(src))
	clear(dst[:maxDstSize])
	for n := 0; n < len(src); n++ {
		b := uint64(n) * 5
		i := int(b / 8)
		j := int(b % 8)

		c := src[len(src)-n-1]
		digit := decodeTable[c]
		if digit == invalidDigit {
			return min(i, maxDstSize), fmt.Errorf("decode base32: character %q not in Nix alphabet", c)
		}
		if i >= maxDstSize {
			// The digit lies entirely in the padding, so it must be zero.
			if digit != 0 {
				return maxDstSize, fmt.Errorf("decode base32: non-zero padding")
			}
			continue
		}

		// OR the main pattern
		dst[i] |= digit << j
		// calculate the "carry pattern"
		carry := digit >> (8 - j)
		if i+1 < maxDstSize {
			dst[i+1] |= carry
		} else if carry != 0 {
			// but have a nonzero carry, the encoding is invalid.
			return i, fmt.Errorf("decode base32: non-zero padding")
		}
	}
	return maxDstSize, nil
}

// ValidateString returns an error if s is not valid nixbase32.
func ValidateString(src string) error {
	for i := 0; i < len(src); i++ {
		if decodeTable[src[i]] == invalidDigit {
			return fmt.Errorf("decode base32: character %q not in Nix alphabet", src[i])
		}
	}
	// The first digit of src is the most significant. Bits at or above
	// limit do not fit in the decoded bytes, so they must be zero.
	// Only the first two digits can hold such bits.
	limit := 8 * DecodedLen(len(src))
	for n := len(src) - 1; n >= 0 && 5*n+5 > limit; n-- {
		digit := decodeTable[src[len(src)-n-1]]
		if 5*n >= limit {
			if digit != 0 {
				return fmt.Errorf("decode base32: non-zero padding")
			}
		} else if digit>>(limit-5*n) != 0 {
			return fmt.Errorf("decode base32: non-zero padding")
		}
	}
	return nil
}

// EncodedLen returns the length in bytes of the base32 encoding of an input
// buffer of length n.
func EncodedLen(n int) int {
	return (n*8 + 4) / 5
}

// DecodedLen returns the length in bytes of the decoded data
// corresponding to n bytes of base32-encoded data.
// If we have bits that don't fit into here, they are padding and must
// be 0.
func DecodedLen(n int) int {
	return (n * 5) / 8
}

// Encode encodes src using nixbase32,
// writing [EncodedLen] of len(src) bytes to dst.
func Encode(dst, src []byte) {
	n := EncodedLen(len(src))
	dst = dst[:0:n]
	for n = n - 1; n >= 0; n-- {
		b := uint64(n) * 5
		i := int(b / 8)
		j := int(b % 8)
		c := src[i] >> j
		if i+1 < len(src) {
			c |= src[i+1] << (8 - j)
		}
		dst = append(dst, alphabet[c&0x1f])
	}
}

// EncodeToString returns the nixbase32 encoding of src.
func EncodeToString(src []byte) string {
	n := EncodedLen(len(src))
	var dst strings.Builder
	dst.Grow(n)
	for n = n - 1; n >= 0; n-- {
		b := uint64(n) * 5
		i := int(b / 8)
		j := int(b % 8)
		c := src[i] >> j
		if i+1 < len(src) {
			c |= src[i+1] << (8 - j)
		}
		dst.WriteByte(alphabet[c&0x1f])
	}
	return dst.String()
}

// Is reports whether the given byte is part of the nixbase32 alphabet.
func Is(c byte) bool {
	return '0' <= c && c <= '9' ||
		'a' <= c && c <= 'z' && c != 'e' && c != 'o' && c != 'u' && c != 't'
}
