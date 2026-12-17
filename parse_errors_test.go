package nix

import (
	"strings"
	"testing"
)

const testNARInfoText = "StorePath: /nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1\n" +
	"URL: nar/1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq.nar.xz\n" +
	"Compression: xz\n" +
	"FileHash: sha256:1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq\n" +
	"FileSize: 50088\n" +
	"NarHash: sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80\n" +
	"NarSize: 226488\n" +
	"References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8\n" +
	"Deriver: ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv\n" +
	"System: x86_64-linux\n" +
	"Sig: cache.nixos.org-1:8ijECciSFzWHwwGVOIVYdp2fOIOJAfmzGHPQVwpktfTQJF6kMPPDre7UtFw3o+VqenC5P8RikKOAAfN7CvPEAg==\n" +
	"CA: fixed:r:sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80\n"

func TestNARInfoAllFields(t *testing.T) {
	info := new(NARInfo)
	if err := info.UnmarshalText([]byte(testNARInfoText)); err != nil {
		t.Fatal(err)
	}
	if info.System != "x86_64-linux" || !info.CA.IsRecursiveFile() || len(info.Sig) != 1 {
		t.Errorf("System, CA, Sig = %q, %v, %v", info.System, info.CA, info.Sig)
	}
	got, err := info.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != testNARInfoText {
		t.Errorf("MarshalText() =\n%s\nwant\n%s", got, testNARInfoText)
	}

	// A zero-hash content address cannot be marshaled.
	info.CA = TextContentAddress(Hash{})
	if _, err := info.MarshalText(); err == nil {
		t.Error("MarshalText with a zero-hash CA did not return an error")
	}
	// Nor can an empty signature.
	info.CA = ContentAddress{}
	info.Sig = []*Signature{nil}
	if _, err := info.MarshalText(); err == nil {
		t.Error("MarshalText with a nil signature did not return an error")
	}
}

func TestNARInfoUnmarshalTextErrors(t *testing.T) {
	replace := func(old, new string) string {
		if !strings.Contains(testNARInfoText, old) {
			t.Fatalf("test text does not contain %q", old)
		}
		return strings.Replace(testNARInfoText, old, new, 1)
	}
	lineOf := func(key string) string {
		for _, line := range strings.SplitAfter(testNARInfoText, "\n") {
			if strings.HasPrefix(line, key+":") {
				return line
			}
		}
		t.Fatalf("no %s line", key)
		return ""
	}
	tests := map[string]string{
		"NoColon":            "StorePath\n",
		"NoSpaceAfterColon":  "StorePath:",
		"NoNewline":          strings.TrimSuffix(testNARInfoText, "\n"),
		"EmptyStorePath":     replace("StorePath: /nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1", "StorePath: "),
		"BadStorePath":       replace("StorePath: /nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1", "StorePath: /nix/store/x"),
		"NoStorePath":        replace(lineOf("StorePath"), ""),
		"UnknownCompression": replace("Compression: xz", "Compression: rar"),
		"BadFileHash":        replace("FileHash: sha256:", "FileHash: sha3:"),
		"BadFileSize":        replace("FileSize: 50088", "FileSize: lots"),
		"NegativeFileSize":   replace("FileSize: 50088", "FileSize: -1"),
		"BadNarHash":         replace("NarHash: sha256:", "NarHash: md5:"),
		"BadNarSize":         replace("NarSize: 226488", "NarSize: -1"),
		"NonNumericNarSize":  replace("NarSize: 226488", "NarSize: big"),
		"BadReference":       replace("References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References: glibc"),
		// A name with a slash would name an object outside the store directory.
		"ReferenceEscapes":  replace("References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References: ../x/3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8"),
		"ReferenceSubdir":   replace("References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References: sub/3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8"),
		"ReferenceAbsolute": replace("References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References: /3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8"),
		"ReferenceDot":      replace("References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References: ."),
		"DeriverEscapes":    replace(lineOf("Deriver"), "Deriver: ../x/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv\n"),
		"DeriverSubdir":     replace(lineOf("Deriver"), "Deriver: sub/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv\n"),
		"BadSig":            replace("Sig: cache.nixos.org-1:", "Sig: cache.nixos.org-1:x"),
		"BadCA":             replace("CA: fixed:", "CA: unfixed:"),
		"NoURL":             replace(lineOf("URL"), ""),
	}
	// Every field except Sig may appear only once,
	// even when its first value is empty.
	for _, key := range []string{"StorePath", "URL", "Compression", "FileHash", "FileSize", "NarHash", "NarSize", "References", "Deriver", "System", "CA"} {
		line := lineOf(key)
		tests["Duplicate"+key] = testNARInfoText + line
	}
	tests["DuplicateEmptyURL"] = replace(lineOf("URL"), "URL: \n"+lineOf("URL"))
	tests["DuplicateEmptySystem"] = replace(lineOf("System"), "System: \n"+lineOf("System"))

	for name, text := range tests {
		t.Run(name, func(t *testing.T) {
			info := new(NARInfo)
			if err := info.UnmarshalText([]byte(testNARInfoText)); err != nil {
				t.Fatal(err)
			}
			before := info.Clone()
			if err := info.UnmarshalText([]byte(text)); err == nil {
				t.Fatalf("UnmarshalText = <nil>; want error for:\n%s", text)
			}
			if info.StorePath != before.StorePath || info.URL != before.URL || len(info.Sig) != len(before.Sig) {
				t.Error("UnmarshalText modified the NARInfo on error")
			}
		})
	}

	// Several signatures and unknown fields are fine.
	info := new(NARInfo)
	text := testNARInfoText + lineOf("Sig") + "Unknown: field\n"
	if err := info.UnmarshalText([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if len(info.Sig) != 2 {
		t.Errorf("len(Sig) = %d; want 2", len(info.Sig))
	}
}

func TestCacheInfoUnmarshalTextErrors(t *testing.T) {
	tests := map[string]string{
		"BadPriority":      "Priority: high\n",
		"RelativeStoreDir": "StoreDir: nix/store\n",
	}
	for name, text := range tests {
		info := &CacheInfo{StoreDirectory: "/keep", Priority: 7}
		if err := info.UnmarshalText([]byte(text)); err == nil {
			t.Errorf("%s: UnmarshalText = <nil>; want error", name)
		}
		if info.StoreDirectory != "/keep" || info.Priority != 7 {
			t.Errorf("%s: UnmarshalText modified the CacheInfo on error: %+v", name, info)
		}
	}

	info := new(CacheInfo)
	if err := info.UnmarshalText([]byte("StoreDir: /opt/store/\n\nWantMassQuery: 0\nOther: x\n")); err != nil {
		t.Fatal(err)
	}
	if info.StoreDirectory != "/opt/store" || info.WantMassQuery {
		t.Errorf("got %+v; want cleaned /opt/store, WantMassQuery false", info)
	}
}

func TestContentAddressErrors(t *testing.T) {
	const sha256Hash = "sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80"
	tests := []string{
		"",
		"text",
		"other:" + sha256Hash,
		"fixed:r:",
		"fixed:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80",
		"fixed:sha256:tooshort",
		"text:sha1:kpcd173cq987hw957sx6m0868wv3x6d9",
	}
	for _, s := range tests {
		_, err := ParseContentAddress(s)
		if err == nil {
			t.Errorf("ParseContentAddress(%q) = <nil>; want error", s)
			continue
		}
		if s == "fixed:sha256:tooshort" && !strings.Contains(err.Error(), "wrong length") {
			t.Errorf("ParseContentAddress(%q) error %q does not say why", s, err)
		}
	}

	ca := RecursiveFileContentAddress(mustParseHash(t, sha256Hash))
	if err := ca.UnmarshalText([]byte("bad")); err == nil {
		t.Error("UnmarshalText(bad) = <nil>")
	}
	if !ca.IsRecursiveFile() {
		t.Error("UnmarshalText modified the content address on error")
	}
	if _, err := (ContentAddress{}).MarshalText(); err == nil {
		t.Error("zero ContentAddress MarshalText() = <nil>")
	}
	if _, err := FlatFileContentAddress(Hash{}).MarshalText(); err == nil {
		t.Error("zero-hash ContentAddress MarshalText() = <nil>")
	}
	if !TextContentAddress(mustParseHash(t, sha256Hash)).IsText() || ca.IsText() || !ca.IsFixed() {
		t.Error("IsText/IsFixed wrong")
	}
	if !ca.Equal(ca) || ca.Equal(FlatFileContentAddress(ca.Hash())) {
		t.Error("Equal wrong")
	}
}

func TestNARInfoCompressionNames(t *testing.T) {
	for _, c := range []CompressionType{NoCompression, Gzip, Bzip2, XZ, Zstandard, Lzip, LZ4, Brotli} {
		text := strings.Replace(testNARInfoText, "Compression: xz", "Compression: "+string(c), 1)
		if c == NoCompression {
			// Without compression, the file is the NAR.
			text = strings.Replace(text, "FileHash: sha256:1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq\n", "", 1)
			text = strings.Replace(text, "FileSize: 50088\n", "", 1)
		}
		info := new(NARInfo)
		if err := info.UnmarshalText([]byte(text)); err != nil {
			t.Errorf("%s: %v", c, err)
			continue
		}
		if info.Compression != c {
			t.Errorf("Compression = %q; want %q", info.Compression, c)
		}
	}
}

func TestNARInfoRootStoreDirectory(t *testing.T) {
	// A store in "/" is unusual but valid.
	text := "StorePath: /s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1\n" +
		"URL: nar/x.nar\n" +
		"Compression: none\n" +
		"NarHash: sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80\n" +
		"NarSize: 226488\n" +
		"References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8\n" +
		"Deriver: ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv\n"
	info := new(NARInfo)
	if err := info.UnmarshalText([]byte(text)); err != nil {
		t.Fatal(err)
	}
	if got := string(info.References[0]); got != "/3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8" {
		t.Errorf("reference = %q", got)
	}
	if got := string(info.Deriver); got != "/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv" {
		t.Errorf("deriver = %q", got)
	}
}

func TestNARInfoMissingSpaceAfterColon(t *testing.T) {
	for _, tc := range []struct {
		text, want string
	}{
		{strings.Replace(testNARInfoText, "References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References:", 1),
			`line 8: expected ': ' after "References"`},
		{strings.Replace(testNARInfoText, "URL: ", "URL:", 1), `line 2: expected ': ' after "URL"`},
		{"StorePath: /nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1\nX\nY:\n", `line 3: expected ': ' after "X\nY"`},
	} {
		err := new(NARInfo).UnmarshalText([]byte(tc.text))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("UnmarshalText(%q) = %v; want error containing %q", tc.text, err, tc.want)
		}
	}
}
