package nix

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func testNARInfo(t *testing.T) *NARInfo {
	t.Helper()
	return &NARInfo{
		StorePath:   "/nix/store/syd87l2rxw8cbsxmxl853h0r6pdwhwjr-curl-7.82.0-bin",
		URL:         "nar/1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0.nar",
		Compression: NoCompression,
		NARHash:     mustParseHash(t, "sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0"),
		NARSize:     196040,
		References: []StorePath{
			"/nix/store/0jqd0rlxzra1rs38rdxl43yh6rxchgc6-curl-7.82.0",
			"/nix/store/6w8g7njm4mck5dmjxws0z1xnrxvl81xa-glibc-2.34-115",
		},
	}
}

func TestKeyText(t *testing.T) {
	pub, err := ParsePublicKey(test1PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := pub.MarshalText(); err != nil || string(b) != test1PublicKey {
		t.Errorf("PublicKey.MarshalText() = %q, %v", b, err)
	}
	pk, err := ParsePrivateKey(test1SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := pk.MarshalText(); err != nil || string(b) != test1SecretKey {
		t.Error("PrivateKey.MarshalText() did not round trip")
	}
	sig, err := ParseSignature("test1:519iiVLx/c4Rdt5DNt6Y2Jm6hcWE9+XY69ygiWSZCNGVcmOcyL64uVAJ3cV8vaTusIZdbTnYo9Y7vDNeTmmMBQ==")
	if err != nil {
		t.Fatal(err)
	}
	if sig.Name() != "test1" {
		t.Errorf("Signature.Name() = %q", sig.Name())
	}
	if b, err := sig.MarshalText(); err != nil || string(b) != sig.String() {
		t.Errorf("Signature.MarshalText() = %q, %v", b, err)
	}

	if _, err := (*PublicKey)(nil).MarshalText(); err == nil {
		t.Error("nil PublicKey.MarshalText() did not return an error")
	}
	if _, err := (*PrivateKey)(nil).MarshalText(); err == nil {
		t.Error("nil PrivateKey.MarshalText() did not return an error")
	}
	if _, err := (*Signature)(nil).MarshalText(); err == nil {
		t.Error("nil Signature.MarshalText() did not return an error")
	}
}

func TestKeyParseErrors(t *testing.T) {
	data32 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	tests := []string{
		"",
		"nocolon",
		":" + data32,
		"has space:" + data32,
		"tab\tname:" + data32,
		"name:!!!!",
		"name:" + base64.StdEncoding.EncodeToString(make([]byte, 31)),
		"name:" + base64.StdEncoding.EncodeToString(make([]byte, 33)),
	}
	for _, s := range tests {
		pub, _ := ParsePublicKey(test1PublicKey)
		if err := pub.UnmarshalText([]byte(s)); err == nil {
			t.Errorf("PublicKey.UnmarshalText(%q) = <nil>; want error", s)
		}
		if pub.String() != test1PublicKey {
			t.Errorf("PublicKey.UnmarshalText(%q) modified the key on error", s)
		}
		if _, err := ParsePublicKey(s); err == nil {
			t.Errorf("ParsePublicKey(%q) = <nil>; want error", s)
		}
		if _, err := ParsePrivateKey(s); err == nil {
			t.Errorf("ParsePrivateKey(%q) = <nil>; want error", s)
		}
		if _, err := ParseSignature(s); err == nil {
			t.Errorf("ParseSignature(%q) = <nil>; want error", s)
		}
	}

	pk, _ := ParsePrivateKey(test1SecretKey)
	if err := pk.UnmarshalText([]byte("x")); err == nil || pk.String() != test1SecretKey {
		t.Errorf("PrivateKey.UnmarshalText error = %v, key changed = %t", err, pk.String() != test1SecretKey)
	}
	sig, _ := ParseSignature("test1:519iiVLx/c4Rdt5DNt6Y2Jm6hcWE9+XY69ygiWSZCNGVcmOcyL64uVAJ3cV8vaTusIZdbTnYo9Y7vDNeTmmMBQ==")
	before := sig.String()
	if err := sig.UnmarshalText([]byte("x")); err == nil || sig.String() != before {
		t.Error("Signature.UnmarshalText modified the signature on error")
	}

	// A private key whose public half does not match its seed
	// would produce signatures that never verify.
	_, raw, err := unmarshalKey([]byte(test1SecretKey), ed25519.PrivateKeySize)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	corrupt := "test1:" + base64.StdEncoding.EncodeToString(raw)
	_, err = ParsePrivateKey(corrupt)
	if err == nil {
		t.Fatal("ParsePrivateKey accepted a key whose public half does not match its seed")
	}
	if strings.Contains(err.Error(), corrupt[len("test1:"):]) {
		t.Error("private key error message contains the key")
	}
}

func TestGenerateKey(t *testing.T) {
	seed := bytes.NewReader(bytes.Repeat([]byte{42}, ed25519.SeedSize))
	pub, pk, err := GenerateKey("my-cache-1", seed)
	if err != nil {
		t.Fatal(err)
	}
	if pub.Name() != "my-cache-1" || pk.Name() != "my-cache-1" {
		t.Errorf("names = %q, %q", pub.Name(), pk.Name())
	}
	if pk.PublicKey().String() != pub.String() {
		t.Error("GenerateKey's public key does not match the private key's")
	}
	// Generated keys must survive their own encoding.
	pk2, err := ParsePrivateKey(pk.String())
	if err != nil || pk2.String() != pk.String() {
		t.Errorf("ParsePrivateKey(generated) = %v, %v", pk2, err)
	}
	pub2, err := ParsePublicKey(pub.String())
	if err != nil || pub2.String() != pub.String() {
		t.Errorf("ParsePublicKey(generated) = %v, %v", pub2, err)
	}

	// Signatures from a generated key verify only with its public key.
	info := testNARInfo(t)
	sig, err := SignNARInfo(pk, info)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNARInfo([]*PublicKey{pub}, info, sig); err != nil {
		t.Errorf("VerifyNARInfo with generated key: %v", err)
	}
	other, _, err := GenerateKey("my-cache-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyNARInfo([]*PublicKey{other}, info, sig); err == nil {
		t.Error("VerifyNARInfo accepted a signature from a different key with the same name")
	}

	for _, bad := range []string{"", "a:b", "a b", "a\nb"} {
		if _, _, err := GenerateKey(bad, nil); err == nil {
			t.Errorf("GenerateKey(%q) did not return an error", bad)
		}
	}
	if _, _, err := GenerateKey("short-entropy", bytes.NewReader([]byte{1})); err == nil {
		t.Error("GenerateKey with too little entropy did not return an error")
	}
}

func TestSignVerifyErrors(t *testing.T) {
	pk, err := ParsePrivateKey(test1SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	pub := pk.PublicKey()
	info := testNARInfo(t)
	sig, err := SignNARInfo(pk, info)
	if err != nil {
		t.Fatal(err)
	}

	// Any change to a fingerprinted field invalidates the signature.
	tampered := []func(*NARInfo){
		func(i *NARInfo) { i.NARSize++ },
		func(i *NARInfo) { i.NARHash = mustParseHash(t, "sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80") },
		func(i *NARInfo) { i.References = i.References[:1] },
		func(i *NARInfo) { i.StorePath = "/nix/store/0jqd0rlxzra1rs38rdxl43yh6rxchgc6-curl-7.82.0" },
	}
	for i, tamper := range tampered {
		info2 := info.Clone()
		tamper(info2)
		if err := VerifyNARInfo([]*PublicKey{pub}, info2, sig); err == nil {
			t.Errorf("tamper #%d: VerifyNARInfo accepted the signature", i)
		}
	}
	// Fields outside the fingerprint do not affect it.
	info2 := info.Clone()
	info2.URL = "elsewhere.nar"
	info2.References = []StorePath{info.References[1], info.References[0], info.References[0]}
	if err := VerifyNARInfo([]*PublicKey{pub}, info2, sig); err != nil {
		t.Errorf("VerifyNARInfo after reordering and duplicating references: %v", err)
	}

	if err := VerifyNARInfo([]*PublicKey{pub}, new(NARInfo), sig); err == nil {
		t.Error("VerifyNARInfo accepted an empty NARInfo")
	}
	bad := info.Clone()
	bad.NARSize = 0
	if err := VerifyNARInfo([]*PublicKey{pub}, bad, sig); err == nil {
		t.Error("VerifyNARInfo accepted a NARInfo without a size")
	}
	if _, err := SignNARInfo(pk, bad); err == nil {
		t.Error("SignNARInfo accepted a NARInfo without a size")
	}
}

func TestWriteFingerprint(t *testing.T) {
	info := testNARInfo(t)
	info.References = append(info.References, info.References[0])
	var buf bytes.Buffer
	if err := info.WriteFingerprint(&buf); err != nil {
		t.Fatal(err)
	}
	const want = "1;/nix/store/syd87l2rxw8cbsxmxl853h0r6pdwhwjr-curl-7.82.0-bin;" +
		"sha256:1b4sb93wp679q4zx9k1ignby1yna3z7c4c2ri3wphylbc2dwsys0;196040;" +
		"/nix/store/0jqd0rlxzra1rs38rdxl43yh6rxchgc6-curl-7.82.0,/nix/store/6w8g7njm4mck5dmjxws0z1xnrxvl81xa-glibc-2.34-115"
	if got := buf.String(); got != want {
		t.Errorf("fingerprint =\n%s\nwant\n%s", got, want)
	}

	invalid := []func(*NARInfo){
		func(i *NARInfo) { i.StorePath = "" },
		func(i *NARInfo) { i.StorePath = "/nix/store/bad" },
		func(i *NARInfo) { i.NARHash = Hash{} },
		func(i *NARInfo) { i.NARSize = 0 },
		func(i *NARInfo) { i.NARSize = -1 },
		func(i *NARInfo) { i.References = []StorePath{""} },
		func(i *NARInfo) { i.References = []StorePath{"/nix/store/bad"} },
		func(i *NARInfo) { i.References = []StorePath{"/opt/store/0jqd0rlxzra1rs38rdxl43yh6rxchgc6-curl-7.82.0"} },
	}
	for i, modify := range invalid {
		info2 := testNARInfo(t)
		modify(info2)
		if err := info2.WriteFingerprint(new(bytes.Buffer)); err == nil {
			t.Errorf("invalid #%d: WriteFingerprint = <nil>; want error", i)
		}
	}

	// Write errors are reported.
	sentinel := errors.New("sentinel")
	for limit := 0; limit < len(want); limit += 7 {
		w := &limitWriter{n: limit, err: sentinel}
		if err := info.WriteFingerprint(w); !errors.Is(err, sentinel) {
			t.Errorf("WriteFingerprint with writer failing after %d bytes = %v; want %v", limit, err, sentinel)
		}
	}
}

// limitWriter accepts n bytes, then fails with err.
type limitWriter struct {
	n   int
	err error
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		n := w.n
		w.n = 0
		return n, w.err
	}
	w.n -= len(p)
	return len(p), nil
}

func TestNARInfoValidation(t *testing.T) {
	if !testNARInfo(t).IsValid() {
		t.Fatalf("test NARInfo is invalid: %v", testNARInfo(t).validate())
	}
	invalid := map[string]func(*NARInfo){
		"NoURL":                 func(i *NARInfo) { i.URL = "" },
		"URLNewline":            func(i *NARInfo) { i.URL = "x.nar\nSig: forged:AAAA" },
		"URLCarriageReturn":     func(i *NARInfo) { i.URL = "x.nar\r" },
		"SystemNewline":         func(i *NARInfo) { i.System = "x86_64-linux\nCA: x" },
		"UnknownCompression":    func(i *NARInfo) { i.Compression = "rar" },
		"NegativeFileSize":      func(i *NARInfo) { i.FileSize = -1 },
		"NoCompressionSize":     func(i *NARInfo) { i.FileSize = i.NARSize + 1 },
		"NoCompressionHash":     func(i *NARInfo) { i.FileHash = mustParseHash(t, "sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80") },
		"DeriverOtherDirectory": func(i *NARInfo) { i.Deriver = "/opt/store/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv" },
		"NoNARHash":             func(i *NARInfo) { i.NARHash = Hash{} },
	}
	for name, modify := range invalid {
		info := testNARInfo(t)
		modify(info)
		if info.IsValid() {
			t.Errorf("%s: IsValid() = true", name)
		}
		if _, err := info.MarshalText(); err == nil {
			t.Errorf("%s: MarshalText() = <nil>; want error", name)
		}
	}

	for _, ct := range []CompressionType{"", NoCompression, Gzip, Bzip2, XZ, Zstandard, Lzip, LZ4, Brotli} {
		if !ct.IsKnown() {
			t.Errorf("%q.IsKnown() = false", ct)
		}
	}
	if CompressionType("rar").IsKnown() {
		t.Error(`"rar".IsKnown() = true`)
	}
}

func TestAddSignatures(t *testing.T) {
	a := mustParseSignature(t, "test1:519iiVLx/c4Rdt5DNt6Y2Jm6hcWE9+XY69ygiWSZCNGVcmOcyL64uVAJ3cV8vaTusIZdbTnYo9Y7vDNeTmmMBQ==")
	aCopy := mustParseSignature(t, a.String())
	b := mustParseSignature(t, "cache.nixos.org-1:TsTTb3WGTZKphvYdBHXwo6weVILmTytUjLB+vcX89fOjjRicCHmKA4RCPMVLkj6TMJ4GMX3HPVWRdD1hkeKZBQ==")
	info := testNARInfo(t)
	info.AddSignatures(a)
	info.AddSignatures(aCopy, b, b)
	if len(info.Sig) != 2 || info.Sig[0] != a || info.Sig[1] != b {
		t.Errorf("Sig = %v; want [%v %v]", info.Sig, a, b)
	}
}
