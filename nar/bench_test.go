package nar

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// benchTreeNAR returns a NAR shaped like a package tree:
// dirs directories of files small files each, with some symlinks.
func benchTreeNAR(tb testing.TB, dirs, files int) []byte {
	tb.Helper()
	var buf bytes.Buffer
	nw := NewWriter(&buf)
	write := func(hdr *Header, data string) {
		if err := nw.WriteHeader(hdr); err != nil {
			tb.Fatal(err)
		}
		if data != "" {
			if _, err := io.WriteString(nw, data); err != nil {
				tb.Fatal(err)
			}
		}
	}
	write(&Header{Mode: fs.ModeDir}, "")
	write(&Header{Path: "lib", Mode: fs.ModeDir}, "")
	for d := 0; d < dirs; d++ {
		dir := fmt.Sprintf("lib/module%04d", d)
		write(&Header{Path: dir, Mode: fs.ModeDir}, "")
		for f := 0; f < files; f++ {
			data := fmt.Sprintf("contents of file %d in %s\n", f, dir)
			write(&Header{Path: fmt.Sprintf("%s/file%04d.py", dir, f), Mode: 0o444, Size: int64(len(data))}, data)
		}
		write(&Header{Path: dir + "/link", Mode: fs.ModeSymlink, LinkTarget: "file0000.py"}, "")
	}
	if err := nw.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func benchNARs(tb testing.TB) map[string][]byte {
	big, err := os.ReadFile(filepath.Join("testdata", "nar_1094wph9z4nwlgvsd53abfz8i117ykiv5dwnq9nnhz846s7xqd7d.nar"))
	if err != nil {
		tb.Fatal(err)
	}
	return map[string][]byte{
		"Coreutils": big,
		"Tree5000":  benchTreeNAR(tb, 100, 50),
	}
}

func BenchmarkReaderHeaders(b *testing.B) {
	// Reading headers only, skipping contents, as indexing does.
	for name, data := range benchNARs(b) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			r := bytes.NewReader(nil)
			for i := 0; i < b.N; i++ {
				r.Reset(data)
				nr := NewReader(r)
				for {
					if _, err := nr.Next(); err == io.EOF {
						break
					} else if err != nil {
						b.Fatal(err)
					}
				}
			}
		})
	}
}

func BenchmarkList(b *testing.B) {
	for name, data := range benchNARs(b) {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(data)))
			r := bytes.NewReader(nil)
			for i := 0; i < b.N; i++ {
				r.Reset(data)
				if _, err := List(r); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkListingJSON(b *testing.B) {
	for name, data := range benchNARs(b) {
		ls, err := List(bytes.NewReader(data))
		if err != nil {
			b.Fatal(err)
		}
		js, err := json.Marshal(ls)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(name+"/Marshal", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(js)))
			for i := 0; i < b.N; i++ {
				if _, err := ls.MarshalJSON(); err != nil {
					b.Fatal(err)
				}
			}
		})
		b.Run(name+"/Unmarshal", func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(js)))
			for i := 0; i < b.N; i++ {
				if err := new(Listing).UnmarshalJSON(js); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkFS(b *testing.B) {
	data := benchTreeNAR(b, 100, 50)
	ls, err := List(bytes.NewReader(data))
	if err != nil {
		b.Fatal(err)
	}
	fsys, err := NewFS(bytes.NewReader(data), ls)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("Stat", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := fsys.Stat("lib/module0042/file0017.py"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("StatThroughSymlink", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := fsys.Stat("lib/module0042/link"); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("OpenRead", func(b *testing.B) {
		b.ReportAllocs()
		buf := make([]byte, 128)
		for i := 0; i < b.N; i++ {
			f, err := fsys.Open("lib/module0042/file0017.py")
			if err != nil {
				b.Fatal(err)
			}
			if _, err := f.Read(buf); err != nil {
				b.Fatal(err)
			}
			f.Close()
		}
	})
	b.Run("ReadDir", func(b *testing.B) {
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			if _, err := fsys.ReadDir("lib/module0042"); err != nil {
				b.Fatal(err)
			}
		}
	})
}
