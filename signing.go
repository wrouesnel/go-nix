package nix

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"fmt"
	"io"
	"slices"
)

// Sign signs info with pk and adds the signature,
// unless info already has the identical signature.
// It reports whether it added the signature.
// Signatures from other keys, including other signatures
// with pk's name, are kept: see [NARInfo.SignReplace].
func (info *NARInfo) Sign(pk *PrivateKey) (added bool, err error) {
	sig, err := SignNARInfo(pk, info)
	if err != nil {
		return false, err
	}
	for _, old := range info.Sig {
		if old != nil && old.name == sig.name && bytes.Equal(old.data, sig.data) {
			return false, nil
		}
	}
	info.Sig = append(info.Sig, sig)
	return true, nil
}

// SignReplace signs info with pk, replacing any other signatures
// with pk's name, such as ones made before a field changed
// or by an earlier key of the same name.
// It reports whether info's signatures changed.
func (info *NARInfo) SignReplace(pk *PrivateKey) (changed bool, err error) {
	sig, err := SignNARInfo(pk, info)
	if err != nil {
		return false, err
	}
	found := false
	n := 0
	for _, old := range info.Sig {
		if old != nil && old.name == sig.name {
			if !found && bytes.Equal(old.data, sig.data) {
				found = true
			} else {
				n++
			}
		}
	}
	if found && n == 0 {
		return false, nil
	}
	info.RemoveSignatures(sig.name)
	info.Sig = append(info.Sig, sig)
	return true, nil
}

// RemoveSignatures removes the signatures made by keys with any of the given names,
// and nil signatures, keeping the order of the rest.
// It returns the number of signatures removed.
func (info *NARInfo) RemoveSignatures(names ...string) int {
	before := len(info.Sig)
	info.Sig = slices.DeleteFunc(info.Sig, func(sig *Signature) bool {
		return sig == nil || slices.Contains(names, sig.name)
	})
	return before - len(info.Sig)
}

// VerifiedSignatures returns the signatures of info that verify
// against a trusted key of the same name, in the order they appear.
// As in Nix, a signature is only checked against keys with its name.
// It returns an error only if info cannot be signed at all,
// for example because its NAR hash is not SHA-256;
// an unsigned or untrusted info yields an empty list.
func (info *NARInfo) VerifiedSignatures(trusted []*PublicKey) ([]*Signature, error) {
	fingerprint, err := info.fingerprint()
	if err != nil {
		return nil, fmt.Errorf("verify %s: %v", info.StorePath, err)
	}
	var verified []*Signature
	for _, sig := range info.Sig {
		if sig == nil {
			continue
		}
		for _, pub := range trusted {
			if pub != nil && pub.name == sig.name && len(pub.data) == ed25519.PublicKeySize &&
				ed25519.Verify(pub.data, fingerprint, sig.data) {
				verified = append(verified, sig)
				break
			}
		}
	}
	return verified, nil
}

// ParsePublicKeys reads public keys from r, in the format of Nix's
// trusted-public-keys setting: keys separated by spaces, tabs or newlines.
// A "#" at the start of a word begins a comment that runs to the end of the line.
func ParsePublicKeys(r io.Reader) ([]*PublicKey, error) {
	var keys []*PublicKey
	err := scanKeyWords(r, func(lineno int, word []byte) error {
		pub := new(PublicKey)
		if err := pub.UnmarshalText(word); err != nil {
			return fmt.Errorf("parse public keys: line %d: %v", lineno, err)
		}
		keys = append(keys, pub)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// ParsePrivateKeys reads private keys from r, in the same format as [ParsePublicKeys].
// Errors name the line of a bad key, but do not include any of it.
func ParsePrivateKeys(r io.Reader) ([]*PrivateKey, error) {
	var keys []*PrivateKey
	err := scanKeyWords(r, func(lineno int, word []byte) error {
		pk := new(PrivateKey)
		if err := pk.UnmarshalText(word); err != nil {
			// The error may quote the key's name, but never its data.
			return fmt.Errorf("parse private keys: line %d: %v", lineno, err)
		}
		keys = append(keys, pk)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return keys, nil
}

// scanKeyWords calls f with each word of r outside comments,
// and the line it is on.
func scanKeyWords(r io.Reader, f func(lineno int, word []byte) error) error {
	s := bufio.NewScanner(r)
	for lineno := 1; s.Scan(); lineno++ {
		for _, word := range bytes.Fields(s.Bytes()) {
			if word[0] == '#' {
				break
			}
			if err := f(lineno, word); err != nil {
				return err
			}
		}
	}
	if err := s.Err(); err != nil {
		return fmt.Errorf("parse keys: %w", err)
	}
	return nil
}
