package derivation

import (
	"testing"

	"github.com/wrouesnel/go-nix"
)

const benchFixture = "cl5fr6hlr6hdqza2vgb9qqy5s26wls8i-jq-1.6.drv"

// memoryLookup reads every fixture once and looks derivations up in memory.
func memoryLookup(tb testing.TB) func(nix.StorePath) (*Derivation, error) {
	drvs := make(map[string]*Derivation)
	for _, name := range fixtures(tb) {
		drvs[name], _ = readFixture(tb, name)
	}
	return func(p nix.StorePath) (*Derivation, error) {
		drv := drvs[p.Base()]
		if drv == nil {
			tb.Fatalf("%s not in testdata", p)
		}
		return drv, nil
	}
}

func BenchmarkDrvPath(b *testing.B) {
	drv, _ := readFixture(b, benchFixture)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := drv.DrvPath(nix.DefaultStoreDirectory); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCalculateOutputPaths(b *testing.B) {
	drv, _ := readFixture(b, benchFixture)
	// Not all of jq's inputs are in testdata; any replacements will do.
	repl := make(map[nix.StorePath]string)
	for input := range drv.InputDerivations {
		repl[input] = sha256Hex([]byte(input))
	}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := drv.CalculateOutputPaths(nix.DefaultStoreDirectory, repl); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkInputReplacements(b *testing.B) {
	drv, _ := readFixture(b, "4wvvbi4jwn0prsdxb7vs673qa5h9gr7x-foo.drv")
	lookup := memoryLookup(b)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		if _, err := drv.InputReplacements(lookup); err != nil {
			b.Fatal(err)
		}
	}
}
