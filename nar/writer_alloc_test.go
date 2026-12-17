package nar

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
)

// writeTestNAR writes test's entries to nw, supplying the contents of each
// regular file with supply. It checks that WriteHeader reports the expected
// ContentOffset without modifying the shared test table.
func writeTestNAR(t *testing.T, nw *Writer, entries []testEntry, supply func(hdr *Header, data string) error) {
	t.Helper()
	for i, ent := range entries {
		hdr := new(Header)
		*hdr = *ent.header
		hdr.ContentOffset = -1
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatalf("WriteHeader#%d(%+v): %v", i+1, ent.header, err)
		}
		if !hdr.Mode.IsRegular() {
			continue
		}
		if hdr.ContentOffset != ent.header.ContentOffset {
			t.Errorf("WriteHeader#%d set ContentOffset = %d; want %d", i+1, hdr.ContentOffset, ent.header.ContentOffset)
		}
		if hdr.Size > 0 {
			if err := supply(hdr, ent.data); err != nil {
				t.Fatalf("supplying contents #%d: %v", i+1, err)
			}
		}
	}
	if err := nw.Close(); err != nil {
		t.Fatal("Close:", err)
	}
}

func readTestData(t *testing.T, name string) []byte {
	t.Helper()
	want, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return want
}

func createTemp(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "out.nar"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func TestWriterTruncate(t *testing.T) {
	for _, test := range narTests {
		if test.ignoreContents || test.err {
			continue
		}
		want := readTestData(t, test.dataFile)

		t.Run(test.name+"/Holes", func(t *testing.T) {
			// Allocating every file must give the expected NAR with
			// each file's contents zeroed.
			f := createTemp(t)
			wantHoles := bytes.Clone(want)
			nw := NewWriter(f)
			writeTestNAR(t, nw, test.want, func(hdr *Header, data string) error {
				clear(wantHoles[hdr.ContentOffset : hdr.ContentOffset+hdr.Size])
				return nw.Truncate(hdr.Size)
			})
			got, err := os.ReadFile(f.Name())
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(wantHoles, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("-want +got:\n%s", diff)
			}
		})

		t.Run(test.name+"/Backfill", func(t *testing.T) {
			// Filling the allocated space at ContentOffset afterwards
			// must give the expected NAR.
			f := createTemp(t)
			nw := NewWriter(f)
			type fill struct {
				off  int64
				data string
			}
			var fills []fill
			writeTestNAR(t, nw, test.want, func(hdr *Header, data string) error {
				fills = append(fills, fill{hdr.ContentOffset, data})
				return nw.Truncate(hdr.Size)
			})
			for _, fl := range fills {
				if _, err := f.WriteAt([]byte(fl.data), fl.off); err != nil {
					t.Fatal(err)
				}
			}
			got, err := os.ReadFile(f.Name())
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("-want +got:\n%s", diff)
			}
		})

		t.Run(test.name+"/MixedWithWrite", func(t *testing.T) {
			// Writing the first byte and allocating the rest
			// must leave only the rest zeroed.
			f := createTemp(t)
			wantHoles := bytes.Clone(want)
			nw := NewWriter(f)
			writeTestNAR(t, nw, test.want, func(hdr *Header, data string) error {
				if _, err := io.WriteString(nw, data[:1]); err != nil {
					return err
				}
				clear(wantHoles[hdr.ContentOffset+1 : hdr.ContentOffset+hdr.Size])
				return nw.Truncate(hdr.Size - 1)
			})
			got, err := os.ReadFile(f.Name())
			if err != nil {
				t.Fatal(err)
			}
			if diff := cmp.Diff(wantHoles, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("-want +got:\n%s", diff)
			}
		})
	}

	t.Run("NonZeroStartPosition", func(t *testing.T) {
		// A NAR written after a prefix in the same file
		// must allocate relative to the file's position, not the NAR's offset.
		const prefix = "PREFIX--"
		f := createTemp(t)
		if _, err := f.WriteString(prefix); err != nil {
			t.Fatal(err)
		}
		nw := NewWriter(f)
		writeTestNAR(t, nw, narTests[1].want, func(hdr *Header, data string) error {
			if err := nw.Truncate(hdr.Size); err != nil {
				return err
			}
			_, err := f.WriteAt([]byte(data), int64(len(prefix))+hdr.ContentOffset)
			return err
		})
		got, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		want := append([]byte(prefix), readTestData(t, narTests[1].dataFile)...)
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("-want +got:\n%s", diff)
		}
	})

	t.Run("NotSupported", func(t *testing.T) {
		nw := NewWriter(new(bytes.Buffer))
		if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 5}); err != nil {
			t.Fatal(err)
		}
		if err := nw.Truncate(5); !errors.Is(err, ErrTruncateNotSupported) {
			t.Errorf("Truncate(5) = %v; want %v", err, ErrTruncateNotSupported)
		}
		// The writer is still usable.
		if _, err := io.WriteString(nw, "hello"); err != nil {
			t.Error("Write after failed Truncate:", err)
		}
		if err := nw.Close(); err != nil {
			t.Error("Close:", err)
		}
	})

	t.Run("TooLong", func(t *testing.T) {
		f := createTemp(t)
		nw := NewWriter(f)
		hdr := &Header{Mode: 0o644, Size: 5}
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if err := nw.Truncate(6); !errors.Is(err, ErrWriteTooLong) {
			t.Errorf("Truncate(6) = %v; want %v", err, ErrWriteTooLong)
		}
		if got, want := nw.Offset(), hdr.ContentOffset+5; got != want {
			t.Errorf("Offset() = %d; want %d", got, want)
		}
		if err := nw.Truncate(1); !errors.Is(err, ErrWriteTooLong) {
			t.Errorf("Truncate(1) after full allocation = %v; want %v", err, ErrWriteTooLong)
		}
		if err := nw.Close(); err != nil {
			t.Error("Close:", err)
		}
	})

	t.Run("Negative", func(t *testing.T) {
		f := createTemp(t)
		nw := NewWriter(f)
		if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 5}); err != nil {
			t.Fatal(err)
		}
		if err := nw.Truncate(-1); err == nil {
			t.Error("Truncate(-1) did not return an error")
		}
	})

	t.Run("Zero", func(t *testing.T) {
		f := createTemp(t)
		nw := NewWriter(f)
		hdr := &Header{Mode: 0o644, Size: 5}
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if err := nw.Truncate(0); err != nil {
			t.Error("Truncate(0):", err)
		}
		if got := nw.Offset(); got != hdr.ContentOffset {
			t.Errorf("Offset() = %d; want %d", got, hdr.ContentOffset)
		}
	})

	t.Run("SpecialTypes", func(t *testing.T) {
		for _, mode := range []fs.FileMode{fs.ModeDir, fs.ModeSymlink} {
			f := createTemp(t)
			nw := NewWriter(f)
			if err := nw.WriteHeader(&Header{Mode: mode, LinkTarget: "x", Size: 5}); err != nil {
				t.Fatal(err)
			}
			if err := nw.Truncate(5); !errors.Is(err, ErrWriteTooLong) {
				t.Errorf("Truncate on %v = %v; want %v", mode, err, ErrWriteTooLong)
			}
		}
	})
}

func TestWriterSkip(t *testing.T) {
	for _, test := range narTests {
		if test.ignoreContents || test.err {
			continue
		}
		t.Run(test.name, func(t *testing.T) {
			// Skipping each file and writing its contents directly to the
			// underlying writer must give the expected NAR.
			buf := new(bytes.Buffer)
			nw := NewWriter(buf)
			writeTestNAR(t, nw, test.want, func(hdr *Header, data string) error {
				w, err := nw.Skip(hdr.Size)
				if err != nil {
					return err
				}
				if w != io.Writer(buf) {
					t.Errorf("Skip returned %T; want the underlying writer", w)
				}
				if got, want := int64(buf.Len()), hdr.ContentOffset; got != want {
					t.Errorf("underlying writer has %d bytes after Skip; want %d (buffer flushed)", got, want)
				}
				_, err = io.WriteString(w, data)
				return err
			})
			want := readTestData(t, test.dataFile)
			if diff := cmp.Diff(want, buf.Bytes(), cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("-want +got:\n%s", diff)
			}
		})
	}

	t.Run("TooLong", func(t *testing.T) {
		nw := NewWriter(io.Discard)
		hdr := &Header{Mode: 0o644, Size: 5}
		if err := nw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if w, err := nw.Skip(6); !errors.Is(err, ErrWriteTooLong) || w == nil {
			t.Errorf("Skip(6) = %v, %v; want underlying writer, %v", w, err, ErrWriteTooLong)
		}
		if got, want := nw.Offset(), hdr.ContentOffset+5; got != want {
			t.Errorf("Offset() = %d; want %d", got, want)
		}
		if _, err := nw.Skip(1); !errors.Is(err, ErrWriteTooLong) {
			t.Errorf("Skip(1) after full skip = %v; want %v", err, ErrWriteTooLong)
		}
	})

	t.Run("Negative", func(t *testing.T) {
		nw := NewWriter(io.Discard)
		if err := nw.WriteHeader(&Header{Mode: 0o644, Size: 5}); err != nil {
			t.Fatal(err)
		}
		if _, err := nw.Skip(-1); err == nil {
			t.Error("Skip(-1) did not return an error")
		}
	})

	t.Run("SpecialTypes", func(t *testing.T) {
		for _, mode := range []fs.FileMode{fs.ModeDir, fs.ModeSymlink} {
			nw := NewWriter(io.Discard)
			if err := nw.WriteHeader(&Header{Mode: mode, LinkTarget: "x", Size: 5}); err != nil {
				t.Fatal(err)
			}
			if w, err := nw.Skip(5); !errors.Is(err, ErrWriteTooLong) || w != nil {
				t.Errorf("Skip on %v = %v, %v; want <nil>, %v", mode, w, err, ErrWriteTooLong)
			}
		}
	})
}

func TestWriterEmptyWrite(t *testing.T) {
	nw := NewWriter(io.Discard)
	if err := nw.WriteHeader(&Header{Mode: 0o644}); err != nil {
		t.Fatal(err)
	}
	if n, err := nw.Write(nil); n != 0 || err != nil {
		t.Errorf("Write(nil) on empty file = %d, %v; want 0, <nil>", n, err)
	}
	if err := nw.Close(); err != nil {
		t.Error("Close:", err)
	}

	nw = NewWriter(io.Discard)
	if err := nw.WriteHeader(&Header{Mode: fs.ModeDir}); err != nil {
		t.Fatal(err)
	}
	if n, err := nw.Write(nil); n != 0 || err != nil {
		t.Errorf("Write(nil) on directory = %d, %v; want 0, <nil>", n, err)
	}
	if _, err := nw.Write([]byte("x")); !errors.Is(err, ErrWriteTooLong) {
		t.Errorf("Write(data) on directory = %v; want %v", err, ErrWriteTooLong)
	}
	if err := nw.Close(); err != nil {
		t.Error("Close:", err)
	}
}
