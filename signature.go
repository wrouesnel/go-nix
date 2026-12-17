package nix

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"io"
	"unicode"
)

func marshalKey(name string, data []byte) []byte {
	return appendKey(make([]byte, 0, keyTextLen(name, data)), name, data)
}

// keyTextLen returns the length of the "<name>:<base64 data>" encoding.
func keyTextLen(name string, data []byte) int {
	return len(name) + len(":") + base64.StdEncoding.EncodedLen(len(data))
}

// appendKey appends the "<name>:<base64 data>" encoding to dst.
func appendKey(dst []byte, name string, data []byte) []byte {
	dst = append(dst, name...)
	dst = append(dst, ':')
	return base64.StdEncoding.AppendEncode(dst, data)
}

// validateKeyName reports whether name can be used as a key name
// in the "<name>:<base64 data>" encoding.
func validateKeyName(name []byte) error {
	if len(name) == 0 {
		return fmt.Errorf("name is empty")
	}
	if bytes.IndexByte(name, ':') != -1 {
		return fmt.Errorf("name %q contains ':'", name)
	}
	if bytes.IndexFunc(name, unicode.IsSpace) != -1 {
		return fmt.Errorf("name %q contains spaces", name)
	}
	return nil
}

func unmarshalKey(s []byte, wantDataSize int) (name string, data []byte, err error) {
	nameBytes, base64Data, ok := bytes.Cut(s, []byte(":"))
	if !ok {
		return "", nil, fmt.Errorf("missing ':'")
	}
	if err := validateKeyName(nameBytes); err != nil {
		return "", nil, err
	}

	data = make([]byte, base64.StdEncoding.DecodedLen(len(base64Data)))
	n, err := base64.StdEncoding.Decode(data, base64Data)
	if err != nil {
		return "", nil, err
	}
	data = data[:n]
	if len(data) != wantDataSize {
		return "", nil, fmt.Errorf("expected %d base64 characters (got %d)",
			base64.StdEncoding.EncodedLen(wantDataSize), len(base64Data))
	}
	return string(nameBytes), data, nil
}

// A PublicKey is a Nix public signing key.
type PublicKey struct {
	name string
	data ed25519.PublicKey
}

// ParsePublicKey parses the string encoding of a public key.
// It is a wrapper around [PublicKey.UnmarshalText].
func ParsePublicKey(s string) (*PublicKey, error) {
	pub := new(PublicKey)
	if err := pub.UnmarshalText([]byte(s)); err != nil {
		return nil, err
	}
	return pub, nil
}

// Name returns the public key's identifier.
func (pub *PublicKey) Name() string {
	return pub.name
}

// String formats the public key as "<name>:<base64 data>".
func (pub *PublicKey) String() string {
	return string(marshalKey(pub.name, pub.data))
}

// MarshalText formats the public key as "<name>:<base64 data>".
// It returns an error if pub is nil.
func (pub *PublicKey) MarshalText() ([]byte, error) {
	if pub == nil {
		return nil, fmt.Errorf("marshal nix public key: cannot marshal nil")
	}
	return marshalKey(pub.name, pub.data), nil
}

// UnmarshalText parses the string encoding of a public key.
// On error, pub is unchanged.
func (pub *PublicKey) UnmarshalText(data []byte) error {
	name, key, err := unmarshalKey(data, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("unmarshal nix public key %q: %v", data, err)
	}
	pub.name, pub.data = name, key
	return nil
}

// A PrivateKey is a Nix private signing key.
// It is used to produce a [Signature]
// for a Nix store object (represented by [NARInfo]).
type PrivateKey struct {
	name string
	data ed25519.PrivateKey
}

// GenerateKey generates a Nix signing key using entropy from rand.
// If rand is nil, [crypto/rand.Reader] will be used.
// The name must be non-empty and must not contain ':' or spaces.
func GenerateKey(name string, rand io.Reader) (*PublicKey, *PrivateKey, error) {
	if err := validateKeyName([]byte(name)); err != nil {
		return nil, nil, fmt.Errorf("generate nix signing key: %v", err)
	}
	pub, pk, err := ed25519.GenerateKey(rand)
	if err != nil {
		return nil, nil, fmt.Errorf("generate nix signing key: %v", err)
	}
	return &PublicKey{name: name, data: pub}, &PrivateKey{name: name, data: pk}, nil
}

// ParsePrivateKey parses the string encoding of a private key.
// It is a wrapper around [PrivateKey.UnmarshalText].
func ParsePrivateKey(s string) (*PrivateKey, error) {
	pk := new(PrivateKey)
	if err := pk.UnmarshalText([]byte(s)); err != nil {
		return nil, err
	}
	return pk, nil
}

// Name returns the private key's identifier.
func (pk *PrivateKey) Name() string {
	return pk.name
}

// String formats the private key as "<name>:<base64 data>".
func (pk *PrivateKey) String() string {
	return string(marshalKey(pk.name, pk.data))
}

// PublicKey returns the public portion of the private key.
func (pk *PrivateKey) PublicKey() *PublicKey {
	return &PublicKey{
		name: pk.name,
		data: pk.data.Public().(ed25519.PublicKey),
	}
}

// MarshalText formats the private key as "<name>:<base64 data>".
// It returns an error if pub is nil.
func (pk *PrivateKey) MarshalText() ([]byte, error) {
	if pk == nil {
		return nil, fmt.Errorf("marshal nix private key: cannot marshal nil")
	}
	return marshalKey(pk.name, pk.data), nil
}

// UnmarshalText parses the string encoding of a private key.
// It returns an error if the public half of the key does not match its seed.
// On error, pk is unchanged.
func (pk *PrivateKey) UnmarshalText(data []byte) error {
	name, key, err := unmarshalKey(data, ed25519.PrivateKeySize)
	if err != nil {
		return fmt.Errorf("unmarshal nix private key: %v", err)
	}
	derived := ed25519.NewKeyFromSeed(key[:ed25519.SeedSize])
	if !bytes.Equal(derived, key) {
		return fmt.Errorf("unmarshal nix private key %s: public key does not match seed", name)
	}
	pk.name, pk.data = name, key
	return nil
}

// SignNARInfo signs the given [NARInfo] with the private key.
func SignNARInfo(pk *PrivateKey, info *NARInfo) (*Signature, error) {
	if pk == nil || len(pk.data) != ed25519.PrivateKeySize {
		// A zero PrivateKey would make ed25519.Sign panic.
		return nil, fmt.Errorf("sign %s: not a valid private key", info.StorePath)
	}
	fingerprint, err := info.fingerprint()
	if err != nil {
		return nil, fmt.Errorf("sign %s with %s: %v", info.StorePath, pk.name, err)
	}
	return &Signature{
		name: pk.name,
		data: ed25519.Sign(pk.data, fingerprint),
	}, nil
}

// A Signature is a signature of a Nix store object
// created by a [PrivateKey].
type Signature struct {
	name string
	data []byte
}

// ParseSignature parses the string encoding of a signature.
// It is a wrapper around [Signature.UnmarshalText].
func ParseSignature(s string) (*Signature, error) {
	pub := new(Signature)
	if err := pub.UnmarshalText([]byte(s)); err != nil {
		return nil, err
	}
	return pub, nil
}

// Name returns the identifier of the [PrivateKey] used to produce this signature.
func (sig *Signature) Name() string {
	return sig.name
}

// String formats the signature as "<key name>:<base64 data>".
func (sig *Signature) String() string {
	return string(marshalKey(sig.name, sig.data))
}

// MarshalText formats the signature as "<key name>:<base64 data>".
// It returns an error if pub is nil.
func (sig *Signature) MarshalText() ([]byte, error) {
	if sig == nil {
		return nil, fmt.Errorf("marshal nix signature: cannot marshal nil")
	}
	return marshalKey(sig.name, sig.data), nil
}

// UnmarshalText parses the string encoding of a signature.
// On error, sig is unchanged.
func (sig *Signature) UnmarshalText(data []byte) error {
	name, sigData, err := unmarshalKey(data, ed25519.SignatureSize)
	if err != nil {
		return fmt.Errorf("unmarshal nix signature %q: %v", data, err)
	}
	sig.name, sig.data = name, sigData
	return nil
}

// VerifyNARInfo verifies that a signature for a [NARInfo]
// matches the signature of the same name in a list of trusted keys.
// The trusted key list should not contain more than one key with the same name.
func VerifyNARInfo(trusted []*PublicKey, info *NARInfo, sig *Signature) error {
	if info.StorePath == "" {
		return fmt.Errorf("verify nar info: empty store path")
	}
	var foundPub *PublicKey
	for _, pub := range trusted {
		if pub.Name() == sig.Name() {
			foundPub = pub
			break
		}
	}
	if foundPub == nil {
		return fmt.Errorf("verify %s: key %s unknown", info.StorePath, sig.Name())
	}
	if len(foundPub.data) != ed25519.PublicKeySize {
		// A zero PublicKey would make ed25519.Verify panic.
		return fmt.Errorf("verify %s: key %s is not a valid public key", info.StorePath, sig.Name())
	}

	fingerprint, err := info.fingerprint()
	if err != nil {
		return fmt.Errorf("verify %s: %v", info.StorePath, err)
	}
	if !ed25519.Verify(foundPub.data, fingerprint, sig.data) {
		return fmt.Errorf("verify %s: signature for key %s is invalid", info.StorePath, sig.Name())
	}
	return nil
}
