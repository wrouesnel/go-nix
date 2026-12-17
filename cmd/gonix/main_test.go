package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/wrouesnel/go-nix"
	"github.com/wrouesnel/go-nix/nar"
)

// run runs gonix with args and stdin, returning its standard output.
func run(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCommand()
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetIn(strings.NewReader(stdin))
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// testNAR writes a NAR of a small tree to a file and returns its path.
//
//	/          directory
//	/a         directory
//	/a/x       regular, "x"
//	/a-c       regular, "ac"
//	/ab        executable, "ab!"
//	/link      symlink -> a/x
func testNAR(t *testing.T) string {
	t.Helper()
	var buf bytes.Buffer
	nw := nar.NewWriter(&buf)
	write := func(hdr *nar.Header, data string) {
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := nw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	write(&nar.Header{Mode: os.ModeDir}, "")
	write(&nar.Header{Path: "a", Mode: os.ModeDir}, "")
	write(&nar.Header{Path: "a/x", Mode: 0o444, Size: 1}, "x")
	write(&nar.Header{Path: "a-c", Mode: 0o444, Size: 2}, "ac")
	write(&nar.Header{Path: "ab", Mode: 0o555, Size: 3}, "ab!")
	write(&nar.Header{Path: "link", Mode: os.ModeSymlink, LinkTarget: "a/x"}, "")
	if err := nw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "test.nar")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestNARCat(t *testing.T) {
	archive := testNAR(t)
	for _, file := range []string{"/a/x", "a/x"} {
		if out, err := run(t, "", "nar", "cat", archive, file); out != "x" || err != nil {
			t.Errorf("nar cat %s = %q, %v; want \"x\"", file, out, err)
		}
	}
	if out, err := run(t, "", "nar", "cat", archive, "/a-c"); out != "ac" || err != nil {
		t.Errorf("nar cat /a-c = %q, %v; want \"ac\"", out, err)
	}
	for _, file := range []string{"/a", "/link", "/nope", "/"} {
		if _, err := run(t, "", "nar", "cat", archive, file); err == nil {
			t.Errorf("nar cat %s = <nil>; want error", file)
		}
	}
	if _, err := run(t, "", "nar", "cat", archive+".missing", "/a/x"); err == nil {
		t.Error("nar cat on a missing archive = <nil>")
	}
	corrupt := filepath.Join(t.TempDir(), "corrupt.nar")
	os.WriteFile(corrupt, []byte("not a nar"), 0o644)
	if _, err := run(t, "", "nar", "cat", corrupt, "/a/x"); err == nil {
		t.Error("nar cat on a corrupt archive = <nil>")
	}
}

func TestNARList(t *testing.T) {
	archive := testNAR(t)
	const (
		root = "dr-xr-xr-x /\n"
		a    = "dr-xr-xr-x /a\n"
		ax   = "-r--r--r-- /a/x (1 bytes)\n"
		ac   = "-r--r--r-- /a-c (2 bytes)\n"
		ab   = "-r-xr-xr-x /ab (3 bytes)\n"
		link = "Lrwxrwxrwx /link -> a/x\n"
	)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{archive}, root + a + ac + ab + link},
		{[]string{"-R", archive}, root + a + ax + ac + ab + link},
		{[]string{archive, "/a"}, a + ax},
		{[]string{archive, "a/"}, a + ax},
		{[]string{archive, "/a-c"}, ac}, // sorts after "a/x" as a string, but follows /a's subtree
		{[]string{archive, "/ab"}, ab},  // "/a" is not a prefix of "/ab"
		{[]string{archive, "/link"}, link},
		{[]string{archive, "/a/x"}, ax},
	}
	for _, test := range tests {
		args := append([]string{"nar", "ls"}, test.args...)
		out, err := run(t, "", args...)
		if err != nil || out != test.want {
			t.Errorf("gonix %s = %q, %v; want %q", strings.Join(args, " "), out, err, test.want)
		}
	}
	for _, args := range [][]string{{archive, "/nope"}, {archive, "/a/nope"}, {archive + ".missing"}} {
		if _, err := run(t, "", append([]string{"nar", "ls"}, args...)...); err == nil {
			t.Errorf("nar ls %v = <nil>; want error", args)
		}
	}
	corrupt := filepath.Join(t.TempDir(), "corrupt.nar")
	os.WriteFile(corrupt, []byte("not a nar"), 0o644)
	if _, err := run(t, "", "nar", "ls", corrupt); err == nil {
		t.Error("nar ls on a corrupt archive = <nil>")
	}
}

func TestNARDump(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a")
	if err := os.WriteFile(p, []byte{0x1}, 0o444); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join("..", "..", "nar", "testdata", "1byte-regular.nar"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := run(t, "", "nar", "dump", p)
	if err != nil || out != string(want) {
		t.Errorf("nar dump = %q, %v; want %q", out, err, want)
	}
	if _, err := run(t, "", "nar", "dump", filepath.Join(dir, "nope")); err == nil {
		t.Error("nar dump of a missing path = <nil>")
	}
}

func TestHashFileAndPath(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a")
	if err := os.WriteFile(p, []byte{0x1}, 0o444); err != nil {
		t.Fatal(err)
	}
	narData, err := os.ReadFile(filepath.Join("..", "..", "nar", "testdata", "1byte-regular.nar"))
	if err != nil {
		t.Fatal(err)
	}
	fileSum := sha256.Sum256([]byte{0x1})
	narSum := sha256.Sum256(narData)

	out, err := run(t, "", "hash", "file", p)
	if want := nix.NewHash(nix.SHA256, fileSum[:]).String() + "\n"; err != nil || out != want {
		t.Errorf("hash file = %q, %v; want %q", out, err, want)
	}
	// hash path hashes the NAR serialization, not the file's contents.
	out, err = run(t, "", "hash", "path", p)
	if want := nix.NewHash(nix.SHA256, narSum[:]).String() + "\n"; err != nil || out != want {
		t.Errorf("hash path = %q, %v; want %q", out, err, want)
	}
	out, err = run(t, "", "hash", "file", "--type", "sha1", p, p)
	if err != nil || strings.Count(out, "sha1-") != 2 {
		t.Errorf("hash file --type sha1 (twice) = %q, %v", out, err)
	}
	for _, args := range [][]string{
		{"hash", "file", filepath.Join(dir, "nope")},
		{"hash", "file", dir}, // a directory cannot be read as a file
		{"hash", "path", filepath.Join(dir, "nope")},
		{"hash", "file", "--type", "crc32", p},
	} {
		if _, err := run(t, "", args...); err == nil {
			t.Errorf("gonix %v = <nil>; want error", args)
		}
	}
}

func TestHashToBase(t *testing.T) {
	sum := sha256.Sum256([]byte("hello"))
	h := nix.NewHash(nix.SHA256, sum[:])
	for _, input := range []string{h.Base16(), h.Base32(), h.SRI(), h.RawBase16(), h.RawBase32()} {
		for cmd, want := range map[string]string{
			"to-base16": h.RawBase16(),
			"to-base32": h.RawBase32(),
			"to-base64": h.RawBase64(),
			"to-sri":    h.SRI(),
		} {
			out, err := run(t, "", "hash", cmd, input)
			if err != nil || out != want+"\n" {
				t.Errorf("hash %s %s = %q, %v; want %q", cmd, input, out, err, want)
			}
		}
	}
	// --type applies to hashes without a prefix.
	sum1 := sha256.Sum256(nil)
	h1 := nix.NewHash(nix.SHA1, sum1[:20])
	if out, err := run(t, "", "hash", "to-sri", "--type", "sha1", h1.RawBase16()); err != nil || out != h1.SRI()+"\n" {
		t.Errorf("hash to-sri --type sha1 = %q, %v; want %q", out, err, h1.SRI())
	}
	for _, bad := range []string{"nope", "sha256:nope", hex.EncodeToString(sum[:4])} {
		if _, err := run(t, "", "hash", "to-base32", bad); err == nil {
			t.Errorf("hash to-base32 %q = <nil>; want error", bad)
		}
	}
}

func TestKey(t *testing.T) {
	secret, err := run(t, "", "key", "generate-secret", "--key-name", "cache.example.org-1")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, "cache.example.org-1:") {
		t.Errorf("generate-secret = %q; want the key name as a prefix", secret)
	}
	pub, err := run(t, " \n"+secret+"\n", "key", "convert-secret-to-public")
	if err != nil {
		t.Fatal(err)
	}
	var key nix.PrivateKey
	if err := key.UnmarshalText([]byte(strings.TrimSpace(secret))); err != nil {
		t.Fatal(err)
	}
	if want := key.PublicKey().String() + "\n"; pub != want {
		t.Errorf("convert-secret-to-public = %q; want %q", pub, want)
	}

	if _, err := run(t, "", "key", "generate-secret"); err == nil {
		t.Error("generate-secret without --key-name = <nil>")
	}
	if _, err := run(t, "", "key", "generate-secret", "--key-name", "bad name"); err == nil {
		t.Error("generate-secret with an invalid name = <nil>")
	}
	if _, err := run(t, "garbage", "key", "convert-secret-to-public"); err == nil {
		t.Error("convert-secret-to-public of garbage = <nil>")
	}
	if _, err := run(t, "", "key", "convert-secret-to-public"); err == nil {
		t.Error("convert-secret-to-public of nothing = <nil>")
	}
}

func TestHashTypeFlag(t *testing.T) {
	typ := nix.SHA512
	f := (*hashTypeFlag)(&typ)
	if f.String() != "sha512" || f.Type() == "" {
		t.Errorf("String, Type = %q, %q", f.String(), f.Type())
	}
}

type failWriter struct{}

func (failWriter) Write(p []byte) (int, error) { return 0, os.ErrClosed }

func TestNARListWriteError(t *testing.T) {
	if err := runNARList(failWriter{}, testNAR(t), "/", false); err == nil {
		t.Error("runNARList to a failing writer = <nil>")
	}
}

type failReader struct{}

func (failReader) Read(p []byte) (int, error) { return 0, os.ErrClosed }

func TestKeyReadError(t *testing.T) {
	if err := runKeyConvertSecretToPublic(new(bytes.Buffer), failReader{}); err == nil {
		t.Error("convert-secret-to-public with a failing stdin = <nil>")
	}
}
