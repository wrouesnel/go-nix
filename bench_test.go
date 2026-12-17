package nix

import (
	"crypto/sha256"
	"fmt"
	"io"
	"slices"
	"testing"

	"github.com/wrouesnel/go-nix/nixbase32"
)

const benchStorePath = "/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1"

// benchStorePaths returns n distinct, valid store paths.
func benchStorePaths(n int) []StorePath {
	paths := make([]StorePath, n)
	for i := range paths {
		sum := sha256.Sum256([]byte(fmt.Sprint(i)))
		var digest [20]byte
		CompressHash(digest[:], sum[:])
		paths[i] = StorePath(fmt.Sprintf("/nix/store/%s-package-%d.%d", nixbase32.EncodeToString(digest[:]), i, i%7))
	}
	// Nix writes references sorted.
	slices.Sort(paths)
	return paths
}

// benchNARInfo returns a signed NARInfo with nrefs references and its text.
func benchNARInfo(tb testing.TB, nrefs int) (*NARInfo, []byte, *PublicKey) {
	tb.Helper()
	info := &NARInfo{
		StorePath:   benchStorePath,
		URL:         "nar/1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq.nar.xz",
		Compression: XZ,
		FileHash:    mustParseHash(tb, "sha256:1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq"),
		FileSize:    50088,
		NARHash:     mustParseHash(tb, "sha256:0yzhigwjl6bws649vcs2asa4lbs8hg93hyix187gc7s7a74w5h80"),
		NARSize:     226488,
		References:  benchStorePaths(nrefs),
		Deriver:     "/nix/store/ib3sh3pcz10wsmavxvkdbayhqivbghlq-hello-2.12.1.drv",
	}
	pub, pk, err := GenerateKey("cache.example.org-1", zeroReader{})
	if err != nil {
		tb.Fatal(err)
	}
	sig, err := SignNARInfo(pk, info)
	if err != nil {
		tb.Fatal(err)
	}
	info.Sig = []*Signature{sig}
	text, err := info.MarshalText()
	if err != nil {
		tb.Fatal(err)
	}
	return info, text, pub
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func BenchmarkParseStorePath(b *testing.B) {
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := ParseStorePath(benchStorePath); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStorePathParts(b *testing.B) {
	p := StorePath(benchStorePath)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = p.Dir()
		_ = p.Digest()
		_ = p.Name()
		_ = p.IsDerivation()
	}
}

func BenchmarkStorePathUnmarshalText(b *testing.B) {
	data := []byte(benchStorePath)
	b.ReportAllocs()
	var p StorePath
	for i := 0; i < b.N; i++ {
		if err := p.UnmarshalText(data); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkParseHash(b *testing.B) {
	for _, s := range []string{
		"sha256:1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq",
		"sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=",
		"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
	} {
		b.Run(s[:10], func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, err := ParseHash(s); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkHashString(b *testing.B) {
	h := mustParseHash(b, "sha256:1nhgq6wcggx0plpy4991h3ginj6hipsdslv4fd4zml1n707j26yq")
	b.Run("Base32", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = h.Base32()
		}
	})
	b.Run("SRI", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = h.SRI()
		}
	})
}

var benchRefCounts = []int{2, 200}

func BenchmarkNARInfoUnmarshalText(b *testing.B) {
	for _, n := range benchRefCounts {
		_, text, _ := benchNARInfo(b, n)
		b.Run(fmt.Sprintf("Refs%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				info := new(NARInfo)
				if err := info.UnmarshalText(text); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkNARInfoMarshalText(b *testing.B) {
	for _, n := range benchRefCounts {
		info, text, _ := benchNARInfo(b, n)
		b.Run(fmt.Sprintf("Refs%d", n), func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(text)))
			for i := 0; i < b.N; i++ {
				if _, err := info.MarshalText(); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkNARInfoFingerprint(b *testing.B) {
	for _, n := range benchRefCounts {
		info, _, _ := benchNARInfo(b, n)
		b.Run(fmt.Sprintf("Refs%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := info.WriteFingerprint(io.Discard); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerifyNARInfo(b *testing.B) {
	for _, n := range benchRefCounts {
		info, _, pub := benchNARInfo(b, n)
		// Several trusted keys, as a substituter configuration has.
		trusted := []*PublicKey{pub}
		for i := 0; i < 3; i++ {
			other, _, err := GenerateKey(fmt.Sprintf("other-%d", i), nil)
			if err != nil {
				b.Fatal(err)
			}
			trusted = append([]*PublicKey{other}, trusted...)
		}
		b.Run(fmt.Sprintf("Refs%d", n), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if err := VerifyNARInfo(trusted, info, info.Sig[0]); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSignNARInfo(b *testing.B) {
	info, _, _ := benchNARInfo(b, 2)
	_, pk, err := GenerateKey("cache.example.org-1", nil)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := SignNARInfo(pk, info); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAddSignatures(b *testing.B) {
	// Merging signatures from several caches into a NARInfo that has some.
	info, _, _ := benchNARInfo(b, 2)
	var sigs []*Signature
	for i := 0; i < 8; i++ {
		_, pk, err := GenerateKey(fmt.Sprintf("cache-%d", i), nil)
		if err != nil {
			b.Fatal(err)
		}
		sig, err := SignNARInfo(pk, info)
		if err != nil {
			b.Fatal(err)
		}
		sigs = append(sigs, sig)
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		clone := info.Clone()
		clone.AddSignatures(sigs[:4]...)
		clone.AddSignatures(sigs...)
	}
}
