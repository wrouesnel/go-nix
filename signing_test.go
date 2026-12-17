package nix

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/google/go-cmp/cmp"
)

const extraNARInfo = "StorePath: /nix/store/syd87l2rxw8cbsxmxl853h0r6pdwhwjr-curl-7.82.0-bin\n" +
	"URL: nar/1.nar\n" +
	"Compression: none\n" +
	"X-Zeta: last\n" +
	"NarHash: sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0\n" +
	"NarSize: 196040\n" +
	"X-Alpha:  two spaces\n" +
	"X-Zeta: again\n" +
	"Bad\nKey: dropped\n" +
	"X-CR: dropped\r\n"

func signingInfo(t *testing.T) *NARInfo {
	t.Helper()
	info := new(NARInfo)
	if err := info.UnmarshalText([]byte(extraNARInfo)); err != nil {
		t.Fatal(err)
	}
	return info
}

func TestNARInfoExtra(t *testing.T) {
	info := signingInfo(t)
	want := []NARInfoField{
		{"X-Zeta", "last"},
		{"X-Alpha", " two spaces"},
		{"X-Zeta", "again"},
	}
	if diff := cmp.Diff(want, info.Extra); diff != "" {
		t.Errorf("Extra (-want +got):\n%s", diff)
	}

	text, err := info.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(string(text), "\nX-Zeta: last\nX-Alpha:  two spaces\nX-Zeta: again\n") {
		t.Errorf("MarshalText() = %q; want extra fields at the end, in order", text)
	}
	got := new(NARInfo)
	if err := got.UnmarshalText(text); err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, got.Extra); diff != "" {
		t.Errorf("round trip Extra (-want +got):\n%s", diff)
	}

	clone := info.Clone()
	clone.Extra[0].Value = "changed"
	if info.Extra[0].Value != "last" {
		t.Error("Clone shares Extra")
	}

	for _, f := range []NARInfoField{
		{"", "x"},
		{"Sig", "x"},
		{"StorePath", "x"},
		{"A:B", "x"},
		{"A\nB", "x"},
		{"A\rB", "x"},
		{"X", "a\nStorePath: /evil"},
		{"X", "a\r"},
	} {
		bad := info.Clone()
		bad.Extra = []NARInfoField{f}
		if text, err := bad.MarshalText(); err == nil {
			t.Errorf("MarshalText() with Extra %q = %q, <nil>; want error", f, text)
		}
	}
}

func TestNARInfoSign(t *testing.T) {
	pk, err := ParsePrivateKey(test1SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := pk.PublicKey()
	_, other, err := GenerateKey("other", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, sameName, err := GenerateKey("test1", nil)
	if err != nil {
		t.Fatal(err)
	}

	info := signingInfo(t)
	if got, err := info.VerifiedSignatures([]*PublicKey{pub}); err != nil || len(got) != 0 {
		t.Errorf("unsigned VerifiedSignatures = %v, %v; want [], <nil>", got, err)
	}
	if added, err := info.Sign(pk); !added || err != nil {
		t.Fatalf("Sign = %t, %v; want true, <nil>", added, err)
	}
	if added, err := info.Sign(pk); added || err != nil {
		t.Errorf("second Sign = %t, %v; want false, <nil>", added, err)
	}
	if added, err := info.Sign(sameName); !added || err != nil {
		t.Fatalf("Sign(same name) = %t, %v; want true, <nil>", added, err)
	}
	if added, err := info.Sign(other); !added || err != nil {
		t.Fatalf("Sign(other) = %t, %v; want true, <nil>", added, err)
	}
	if len(info.Sig) != 3 {
		t.Fatalf("len(Sig) = %d; want 3", len(info.Sig))
	}

	got, err := info.VerifiedSignatures([]*PublicKey{nil, {name: "test1"}, other.PublicKey(), pub})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0] != info.Sig[0] || got[1] != info.Sig[2] {
		t.Errorf("VerifiedSignatures = %v; want %v and %v", got, info.Sig[0], info.Sig[2])
	}

	withNil := info.Clone()
	withNil.Sig = append([]*Signature{nil}, withNil.Sig...)
	if got, err := withNil.VerifiedSignatures([]*PublicKey{pub}); err != nil || len(got) != 1 {
		t.Errorf("VerifiedSignatures with a nil signature = %v, %v; want 1 signature", got, err)
	}

	// SignReplace drops the other test1 signature and keeps other's.
	info.Sig = append(info.Sig, nil)
	if changed, err := info.SignReplace(pk); !changed || err != nil {
		t.Fatalf("SignReplace = %t, %v; want true, <nil>", changed, err)
	}
	if len(info.Sig) != 2 || info.Sig[0].Name() != "other" || info.Sig[1].Name() != "test1" {
		t.Fatalf("Sig after SignReplace = %v", info.Sig)
	}
	if changed, err := info.SignReplace(pk); changed || err != nil {
		t.Errorf("second SignReplace = %t, %v; want false, <nil>", changed, err)
	}
	// A duplicate of the same signature is cleaned up too.
	info.Sig = append(info.Sig, info.Sig[1])
	if changed, err := info.SignReplace(pk); !changed || err != nil || len(info.Sig) != 2 {
		t.Errorf("SignReplace with duplicate = %t, %v, %d sigs; want true, <nil>, 2", changed, err, len(info.Sig))
	}

	if n := info.RemoveSignatures("test1", "missing"); n != 1 || len(info.Sig) != 1 || info.Sig[0].Name() != "other" {
		t.Errorf("RemoveSignatures = %d, leaving %v", n, info.Sig)
	}

	// Errors: a zero key, and an info that cannot be signed.
	if _, err := info.Sign(new(PrivateKey)); err == nil {
		t.Error("Sign(zero key) did not return an error")
	}
	if _, err := info.SignReplace(nil); err == nil {
		t.Error("SignReplace(nil) did not return an error")
	}
	unsignable := info.Clone()
	unsignable.NARHash = mustParseHash(t, "sha1:0mdqa9w1p6cmli6976v4wi0sw9r4p5pr")
	if _, err := unsignable.VerifiedSignatures([]*PublicKey{pub}); err == nil {
		t.Error("VerifiedSignatures with sha1 nar hash did not return an error")
	}
}

func TestParseKeys(t *testing.T) {
	pubs, err := ParsePublicKeys(strings.NewReader(
		"# trusted keys\n" +
			"\n" +
			"  " + nixosPublicKey + "\t" + test1PublicKey + " # trailing comment " + test1PublicKey + "\n" +
			test1PublicKey + "#not-a-comment-start\n"))
	if err == nil {
		t.Errorf("ParsePublicKeys with a key glued to '#' = %v, <nil>; want error", pubs)
	}

	pubs, err = ParsePublicKeys(strings.NewReader(
		"# trusted keys\n\n  " + nixosPublicKey + "\t" + test1PublicKey + " # comment " + test1PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range pubs {
		names = append(names, p.String())
	}
	if diff := cmp.Diff([]string{nixosPublicKey, test1PublicKey}, names); diff != "" {
		t.Errorf("ParsePublicKeys (-want +got):\n%s", diff)
	}

	pks, err := ParsePrivateKeys(strings.NewReader(test1SecretKey + "\n"))
	if err != nil || len(pks) != 1 || pks[0].String() != test1SecretKey {
		t.Errorf("ParsePrivateKeys = %v, %v", pks, err)
	}
	if pks, err := ParsePrivateKeys(strings.NewReader("")); err != nil || len(pks) != 0 {
		t.Errorf("ParsePrivateKeys(empty) = %v, %v", pks, err)
	}

	// Errors name the line but never contain private key material.
	secretData := test1SecretKey[len("test1:"):]
	broken := "test1:" + secretData[:len(secretData)-4] + "AAA="
	_, err = ParsePrivateKeys(strings.NewReader("# keys\n" + broken + "\n"))
	if err == nil || !strings.Contains(err.Error(), "line 2") || strings.Contains(err.Error(), secretData[:16]) {
		t.Errorf("ParsePrivateKeys(bad) error = %v; want error naming line 2 without key data", err)
	}
	if _, err := ParsePrivateKeys(strings.NewReader(test1PublicKey)); err == nil {
		t.Error("ParsePrivateKeys(public key) did not return an error")
	}

	readErr := errors.New("boom")
	if _, err := ParsePublicKeys(iotest.ErrReader(readErr)); !errors.Is(err, readErr) {
		t.Errorf("ParsePublicKeys(failing reader) = %v; want %v", err, readErr)
	}
	if _, err := ParsePrivateKeys(iotest.ErrReader(readErr)); !errors.Is(err, readErr) {
		t.Errorf("ParsePrivateKeys(failing reader) = %v; want %v", err, readErr)
	}
}

func TestNARInfoFingerprint(t *testing.T) {
	info := &NARInfo{
		StorePath: "/nix/store/syd87l2rxw8cbsxmxl853h0r6pdwhwjr-curl-7.82.0-bin",
		NARHash:   mustParseHash(t, "sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0"),
		NARSize:   196040,
		References: []StorePath{
			"/nix/store/j5jxw3iy7bbz4a57fh9g2xm2gxmyal8h-zlib-1.2.12",
			"/nix/store/0jqd0rlxzra1rs38rdxl43yh6rxchgc6-curl-7.82.0",
			"/nix/store/j5jxw3iy7bbz4a57fh9g2xm2gxmyal8h-zlib-1.2.12",
		},
	}
	const want = "1;/nix/store/syd87l2rxw8cbsxmxl853h0r6pdwhwjr-curl-7.82.0-bin;" +
		"sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0;196040;" +
		"/nix/store/0jqd0rlxzra1rs38rdxl43yh6rxchgc6-curl-7.82.0,/nix/store/j5jxw3iy7bbz4a57fh9g2xm2gxmyal8h-zlib-1.2.12"
	if got, err := info.Fingerprint(); got != want || err != nil {
		t.Errorf("Fingerprint() = %q, %v; want %q, <nil>", got, err, want)
	}
	info.NARHash = mustParseHash(t, "sha1:0mdqa9w1p6cmli6976v4wi0sw9r4p5pr")
	if got, err := info.Fingerprint(); err == nil {
		t.Errorf("Fingerprint() with sha1 nar hash = %q, <nil>; want error", got)
	}
}
