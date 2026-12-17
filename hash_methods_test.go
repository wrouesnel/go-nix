package nix

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"strings"
	"testing"
)

func mustPanic(t *testing.T, name string, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Errorf("%s did not panic", name)
		}
	}()
	f()
}

func TestHashType(t *testing.T) {
	sizes := map[HashType]int{MD5: md5.Size, SHA1: sha1.Size, SHA256: sha256.Size, SHA512: sha512.Size, 0: 0}
	for typ, want := range sizes {
		if got := typ.Size(); got != want {
			t.Errorf("%v.Size() = %d; want %d", typ, got, want)
		}
		if typ == 0 {
			continue
		}
		if !typ.IsValid() {
			t.Errorf("%v.IsValid() = false", typ)
		}
		parsed, err := ParseHashType(typ.String())
		if parsed != typ || err != nil {
			t.Errorf("ParseHashType(%q) = %v, %v; want %v, <nil>", typ.String(), parsed, err, typ)
		}
	}
	for _, bad := range []HashType{0, 5, -1} {
		if bad.IsValid() {
			t.Errorf("%v.IsValid() = true", bad)
		}
	}
	if got := HashType(9).String(); got != "HashType(9)" {
		t.Errorf("HashType(9).String() = %q", got)
	}
	mustPanic(t, "HashType(9).Size()", func() { HashType(9).Size() })
	for _, bad := range []string{"", "SHA256", "sha3", "HashType(1)"} {
		if _, err := ParseHashType(bad); err == nil {
			t.Errorf("ParseHashType(%q) did not return an error", bad)
		}
	}
}

func TestNewHash(t *testing.T) {
	for _, test := range hashTests {
		bits, err := hex.DecodeString(test.base16)
		if err != nil {
			t.Fatal(err)
		}
		h := NewHash(test.typ, bits)
		if got := h.Bytes(nil); !bytes.Equal(got, bits) {
			t.Errorf("NewHash(%v, %x).Bytes(nil) = %x", test.typ, bits, got)
		}
		if got := h.Bytes([]byte{1}); !bytes.Equal(got, append([]byte{1}, bits...)) {
			t.Errorf("Bytes appended %x", got)
		}
		parsed, err := ParseHash(test.typ.String() + ":" + test.base16)
		if err != nil || !parsed.Equal(h) {
			t.Errorf("NewHash(%v, %x) != ParseHash", test.typ, bits)
		}
	}
	mustPanic(t, "NewHash with invalid type", func() { NewHash(0, nil) })
	mustPanic(t, "NewHash with wrong length", func() { NewHash(SHA256, make([]byte, 31)) })
}

func TestHashEncodings(t *testing.T) {
	for _, test := range hashTests {
		h, err := ParseHash(test.typ.String() + ":" + test.base16)
		if err != nil {
			t.Fatal(err)
		}
		prefix := test.typ.String() + ":"
		checks := []struct{ name, got, want string }{
			{"Base16", h.Base16(), prefix + test.base16},
			{"RawBase16", h.RawBase16(), test.base16},
			{"Base64", h.Base64(), prefix + test.base64(t)},
			{"RawBase64", h.RawBase64(), test.base64(t)},
			{"SRI", h.SRI(), test.sri(t)},
			{"String", h.String(), test.sri(t)},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s.%s() = %q; want %q", test.sri(t), c.name, c.got, c.want)
			}
		}
		// Every encoding must parse back to the same hash.
		for _, enc := range []string{h.Base16(), h.Base32(), h.Base64(), h.SRI()} {
			back, err := ParseHash(enc)
			if err != nil || !back.Equal(h) {
				t.Errorf("ParseHash(%q) = %v, %v; want %v", enc, back, err, h)
			}
		}
	}

	var zero Hash
	if got := zero.String(); got != "<nil>" {
		t.Errorf("zero.String() = %q; want <nil>", got)
	}
	if !zero.IsZero() || zero.Type() != 0 {
		t.Error("zero Hash is not zero")
	}
	if _, err := zero.MarshalText(); err == nil {
		t.Error("zero.MarshalText() did not return an error")
	}
	if got := zero.Base16() + zero.RawBase32() + zero.Base64(); got != "" {
		t.Errorf("zero hash encodings = %q; want empty", got)
	}
	if got := zero.Bytes(nil); len(got) != 0 {
		t.Errorf("zero.Bytes(nil) = %x; want empty", got)
	}
}

func TestHashUnmarshalTextErrors(t *testing.T) {
	sha256Hex := strings.Repeat("ab", 32)
	tests := []string{
		"",
		"sha256",
		"sha3:" + sha256Hex,
		"sha256:" + sha256Hex[:63],
		"sha256:" + strings.Repeat("zz", 32),       // bad hex
		"sha256:" + strings.Repeat("e", 52),        // bad base32 alphabet
		"sha256:" + strings.Repeat("z", 52),        // base32 non-zero padding
		"sha256:" + strings.Repeat("!", 44),        // bad base64
		"sha256:" + strings.Repeat("A", 44),        // base64 without padding: decodes to 33 bytes
		"sha256-" + sha256Hex,                      // SRI must be base64
		"sha256-" + strings.Repeat("A", 42) + "=A", // SRI right length, bad padding
	}
	for _, s := range tests {
		h := mustParseHash(t, "sha512:"+strings.Repeat("ff", 64))
		before := h
		if err := h.UnmarshalText([]byte(s)); err == nil {
			t.Errorf("UnmarshalText(%q) = <nil>; want error", s)
			continue
		}
		if !h.Equal(before) {
			t.Errorf("UnmarshalText(%q) modified the hash on error: %v", s, h)
		}
	}
}

func TestHashUnmarshalTextReuse(t *testing.T) {
	// Parsing a short hash into a Hash that held a longer one
	// must give a hash equal to a freshly parsed one.
	const s = "sha256:ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
	h := mustParseHash(t, "sha512:"+strings.Repeat("ff", 64))
	if err := h.UnmarshalText([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if want := mustParseHash(t, s); !h.Equal(want) {
		t.Errorf("reused Hash = %v; not Equal to %v", h, want)
	}
}

func TestHasher(t *testing.T) {
	refs := map[HashType]func() hash.Hash{MD5: md5.New, SHA1: sha1.New, SHA256: sha256.New, SHA512: sha512.New}
	for typ, newRef := range refs {
		h := NewHasher(typ)
		ref := newRef()
		if h.Type() != typ {
			t.Errorf("Type() = %v; want %v", h.Type(), typ)
		}
		if h.Size() != ref.Size() || h.BlockSize() != ref.BlockSize() {
			t.Errorf("%v: Size, BlockSize = %d, %d; want %d, %d", typ, h.Size(), h.BlockSize(), ref.Size(), ref.BlockSize())
		}
		if _, err := h.Write([]byte("hello ")); err != nil {
			t.Fatal(err)
		}
		if _, err := h.WriteString("world"); err != nil {
			t.Fatal(err)
		}
		ref.Write([]byte("hello world"))
		want := ref.Sum(nil)
		if got := h.Sum([]byte{7}); !bytes.Equal(got, append([]byte{7}, want...)) {
			t.Errorf("%v: Sum = %x; want 07%x", typ, got, want)
		}
		if got := h.SumHash(); !got.Equal(NewHash(typ, want)) {
			t.Errorf("%v: SumHash = %v; want %x", typ, got, want)
		}
		h.Reset()
		ref.Reset()
		if got, want := h.SumHash(), NewHash(typ, ref.Sum(nil)); !got.Equal(want) {
			t.Errorf("%v: after Reset, SumHash = %v; want %v", typ, got, want)
		}
	}
	mustPanic(t, "NewHasher(0)", func() { NewHasher(0) })
}

func TestCompressHash(t *testing.T) {
	src := []byte{1, 2, 3, 4, 5, 6, 7}
	tests := []struct {
		dstLen int
		want   []byte
	}{
		{3, []byte{1 ^ 4 ^ 7, 2 ^ 5, 3 ^ 6}},
		{7, src},
		{1, []byte{1 ^ 2 ^ 3 ^ 4 ^ 5 ^ 6 ^ 7}},
	}
	for _, test := range tests {
		dst := make([]byte, test.dstLen)
		CompressHash(dst, src)
		if !bytes.Equal(dst, test.want) {
			t.Errorf("CompressHash(len %d) = %v; want %v", test.dstLen, dst, test.want)
		}
	}
	// A longer dst gets a copy, and the rest is left alone.
	dst := bytes.Repeat([]byte{0xff}, 9)
	CompressHash(dst, src)
	if want := append(append([]byte{}, src...), 0xff, 0xff); !bytes.Equal(dst, want) {
		t.Errorf("CompressHash(len 9) = %v; want %v", dst, want)
	}
	// An empty dst does nothing (it used to panic).
	CompressHash(nil, src)

	// A store path digest is the 20-byte compression of a sha256,
	// as in the path of the hello fixture's fingerprint.
	sum := sha256.Sum256([]byte("hello"))
	var digest [20]byte
	CompressHash(digest[:], sum[:])
	for i := range digest {
		want := sum[i]
		if i+20 < len(sum) {
			want ^= sum[i+20]
		}
		if digest[i] != want {
			t.Fatalf("digest[%d] = %#x; want %#x", i, digest[i], want)
		}
	}
}

func TestHashAppendBase32(t *testing.T) {
	if got := (Hash{}).appendBase32([]byte("x")); string(got) != "x" {
		t.Errorf("zero appendBase32 = %q; want %q", got, "x")
	}
	for _, test := range hashTests {
		h := mustParseHash(t, test.typ.String()+":"+test.base16)
		if got, want := string(h.appendBase32([]byte("x"))), "x"+h.Base32(); got != want {
			t.Errorf("appendBase32 = %q; want %q", got, want)
		}
	}
}

func TestHashZeroAndLongInput(t *testing.T) {
	var zero Hash
	if zero.SRI() != "" || zero.Base32() != "" || zero.RawBase16() != "" {
		t.Errorf("zero hash encodings = %q, %q, %q; want empty", zero.SRI(), zero.Base32(), zero.RawBase16())
	}
	long := "sha256:" + strings.Repeat("0", 300)
	if _, err := ParseHash(long); err == nil {
		t.Error("ParseHash(300 digits) = <nil>")
	}
}
