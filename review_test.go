package nix

import (
	"io"
	"strings"
	"testing"
)

func TestCacheInfoReview(t *testing.T) {
	// Nix skips lines without a colon.
	var info CacheInfo
	if err := info.UnmarshalText([]byte("junk\nStoreDir: /nix/store\nPriority: 30\n")); err != nil {
		t.Fatal(err)
	}
	if info.Priority != 30 {
		t.Errorf("Priority = %d; want 30", info.Priority)
	}

	for _, dir := range []StoreDirectory{"/nix/store\nPriority: 1", "relative"} {
		if out, err := (&CacheInfo{StoreDirectory: dir}).MarshalText(); err == nil {
			t.Errorf("MarshalText(StoreDirectory=%q) = %q, <nil>; want error", dir, out)
		}
	}
}

func TestRootStoreDirectoryParsePath(t *testing.T) {
	const obj = "/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1"
	p, sub, err := StoreDirectory("/").ParsePath(obj + "/bin/hello")
	if err != nil || p != obj || sub != "bin/hello" {
		t.Errorf(`StoreDirectory("/").ParsePath = %q, %q, %v; want %q, "bin/hello", <nil>`, p, sub, err, obj)
	}
}

func TestNARInfoReview(t *testing.T) {
	base := func() *NARInfo {
		info := new(NARInfo)
		if err := info.UnmarshalText([]byte(testNARInfoText)); err != nil {
			t.Fatal(err)
		}
		return info
	}

	t.Run("DeriverInjection", func(t *testing.T) {
		info := base()
		info.Deriver = info.Deriver + "\nReferences: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8"
		if out, err := info.MarshalText(); err == nil {
			t.Errorf("MarshalText = %s; want error", out)
		}
		info.Deriver = "/nix/store/short"
		if err := info.validate(); err == nil {
			t.Error("validate() with an invalid deriver = <nil>")
		}
	})

	t.Run("UncleanStorePath", func(t *testing.T) {
		info := base()
		info.StorePath = StorePath(strings.Replace(string(info.StorePath), "/nix/store/", "/nix//store/./", 1))
		if _, err := info.MarshalText(); err == nil {
			t.Error("MarshalText with an unclean store path = <nil>")
		}
		_, pk, err := GenerateKey("test", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := SignNARInfo(pk, info); err == nil {
			t.Error("SignNARInfo with an unclean store path = <nil>")
		}
		info = base()
		info.References = append(info.References, "/nix/store//3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8")
		if err := info.validate(); err == nil {
			t.Error("validate() with an unclean reference = <nil>")
		}
	})

	t.Run("FingerprintNeedsSHA256", func(t *testing.T) {
		info := base()
		info.NARHash = NewHasher(SHA512).SumHash()
		if err := info.WriteFingerprint(io.Discard); err == nil {
			t.Error("Fingerprint with a sha512 nar hash = <nil>")
		}
	})

	t.Run("ZeroPublicKey", func(t *testing.T) {
		info := base()
		if err := VerifyNARInfo([]*PublicKey{{name: info.Sig[0].Name()}}, info, info.Sig[0]); err == nil {
			t.Error("VerifyNARInfo with a zero key = <nil>")
		}
	})

	t.Run("ParseLikeNix", func(t *testing.T) {
		text := strings.Replace(testNARInfoText, "Compression: xz", "Compression: ", 1)
		text = strings.Replace(text, "FileSize: 50088", "FileSize: 0", 1)
		info := new(NARInfo)
		if err := info.UnmarshalText([]byte(text)); err != nil {
			t.Fatal(err)
		}
		if info.Compression != Bzip2 {
			t.Errorf("Compression = %q; want bzip2", info.Compression)
		}
		// Nix splits references only on spaces and tabs.
		for _, sep := range []string{"\v", "\f", "\u00a0", "\u2003"} {
			text := strings.Replace(testNARInfoText, "References: ", "References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8"+sep, 1)
			if err := new(NARInfo).UnmarshalText([]byte(text)); err == nil {
				t.Errorf("References separated by %q: UnmarshalText = <nil>; want error", sep)
			}
		}
		if err := info.UnmarshalText([]byte(strings.Replace(testNARInfoText, "References: 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8", "References: ", 1))); err != nil || len(info.References) != 0 {
			t.Errorf("empty References: %v, %v", info.References, err)
		}
		text = strings.Replace(testNARInfoText, "References: ", "References: \t 3n58xw4373jp0ljirf06d8077j15pc4j-glibc-2.37-8\t \t", 1)
		if err := info.UnmarshalText([]byte(text)); err != nil {
			t.Error(err)
		}
	})
}
