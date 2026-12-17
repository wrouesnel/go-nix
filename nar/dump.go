package nar

import (
	"fmt"
	"io"
	"io/fs"
	"os"
	slashpath "path"
	"path/filepath"
	"sort"
)

// SourceFilterFunc is the interface for creating source filters.
// If the function returns true, the file is copied to the Nix store, otherwise it is omitted.
// This mimics the behaviour of the Nix function [builtins.filterSource].
//
// [builtins.filterSource]: https://nixos.org/manual/nix/stable/language/builtins.html#builtins-filterSource
type SourceFilterFunc func(path string, mode fs.FileMode) bool

// A WriteFunc supplies the contents of a regular file during a dump,
// in place of copying the file into w.
// It is called after w.WriteHeader(hdr), so hdr.ContentOffset holds
// the offset of the file's contents in the archive,
// and it must supply exactly hdr.Size bytes using
// [Writer.Write], [Writer.Truncate] or [Writer.Skip].
// fsPath is the file's path in the file system being dumped:
// for [DumpPath] and [DumpPathFilter], that is relative to the parent
// directory of the dumped path.
type WriteFunc func(w *Writer, hdr *Header, fsPath string) error

// DumpOptions changes the behavior of [DumpPath], [DumpPathFilter] and [Dumper.Dump].
type DumpOptions func(dopts *dumpOptions) error

// WithWriterFunc makes a dump supply the contents of regular files with writeFunc.
func WithWriterFunc(writeFunc WriteFunc) DumpOptions {
	return func(dopts *dumpOptions) error {
		dopts.writerFunc = writeFunc
		return nil
	}
}

// DumpPath will serialize a path on the local file system to NAR format,
// and write it to the passed writer.
func DumpPath(w io.Writer, path string, opts ...DumpOptions) error {
	return DumpPathFilter(w, path, nil, opts...)
}

// DumpPathFilter will serialize a path on the local file system to NAR format,
// and write it to the passed writer, filtering out any files where the filter
// function returns false.
func DumpPathFilter(w io.Writer, path string, filter SourceFilterFunc, opts ...DumpOptions) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	parent := filepath.Dir(path)

	dopts := &dumpOptions{
		nw:         NewWriter(w),
		filterFunc: filter,
		fsys:       os.DirFS(parent),
		fsPathToFilterPath: func(p string) string {
			return filepath.Join(parent, filepath.FromSlash(p))
		},
		readlink: func(p string) (string, error) {
			return os.Readlink(filepath.Join(parent, filepath.FromSlash(p)))
		},
	}

	for _, optFn := range opts {
		if err := optFn(dopts); err != nil {
			return fmt.Errorf("dump nar: %w", err)
		}
	}

	return dump(filepath.Base(path), fs.FileInfoToDirEntry(info), dopts)
}

// A Dumper contains options for creating a NAR from a filesystem object.
type Dumper struct {
	// FilterFunc filters out files if not nil.
	FilterFunc SourceFilterFunc
	// ReadLink returns the link target of the given path of the filesystem.
	ReadLink func(string) (string, error)
	// WriterFunc, if not nil, supplies the contents of regular files
	// instead of copying them from the file system.
	WriterFunc WriteFunc
}

// Dump serializes an object in the given filesystem to NAR format,
// writing it to the given writer.
func (d *Dumper) Dump(w io.Writer, fsys fs.FS, path string, opts ...DumpOptions) error {
	rootEntry, err := lstatFS(fsys, path)
	if err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}

	dopts := &dumpOptions{
		nw:         NewWriter(w),
		filterFunc: d.FilterFunc,
		fsys:       fsys,
		readlink:   d.ReadLink,
		writerFunc: d.WriterFunc,
	}

	for _, optFn := range opts {
		if err := optFn(dopts); err != nil {
			return fmt.Errorf("dump nar: %w", err)
		}
	}

	return dump(path, rootEntry, dopts)
}

type dumpOptions struct {
	nw                 *Writer
	fsys               fs.FS
	filterFunc         SourceFilterFunc
	readlink           func(string) (string, error)
	fsPathToFilterPath func(string) string
	writerFunc         WriteFunc
	// copyBuf is the buffer for copying file contents, shared by all files.
	copyBuf []byte
}

func (d *dumpOptions) filter(fsPath string, mode fs.FileMode) bool {
	if d.filterFunc == nil {
		return true
	}
	filterPath := fsPath
	if d.fsPathToFilterPath != nil {
		filterPath = d.fsPathToFilterPath(fsPath)
	}
	return d.filterFunc(filterPath, mode)
}

func dump(path string, lstatEntry fs.DirEntry, opts *dumpOptions) error {
	var err error
	if lstatEntry.IsDir() {
		err = dumpRecursive(path, opts)
	} else {
		err = dumpSingle("", path, lstatEntry, opts)
	}
	if err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	if opts.nw.state == writerStateInit {
		// The filter excluded the root.
		return fmt.Errorf("dump nar: entire path is excluded")
	}
	if err := opts.nw.Close(); err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	return nil
}

func dumpRecursive(rootPath string, opts *dumpOptions) error {
	return fs.WalkDir(opts.fsys, rootPath, func(path string, ent fs.DirEntry, err error) error {
		if err != nil {
			// A directory that cannot be read, or a root that cannot be stat'ed.
			// Skipping it would silently produce an incomplete archive.
			return err
		}
		var outPath string
		switch {
		case path == rootPath:
			outPath = ""
		case rootPath == ".":
			outPath = path
		default:
			outPath = path[len(rootPath)+len("/"):]
		}
		return dumpSingle(outPath, path, ent, opts)
	})
}

func dumpSingle(outPath string, fsPath string, ent fs.DirEntry, opts *dumpOptions) error {
	switch ent.Type() {
	case 0:
		info, err := ent.Info()
		if err != nil {
			return err
		}
		mode := info.Mode()
		if mode.Type() != 0 {
			return fmt.Errorf("%s changed mode from listing=%v to stat=%v", fsPath, ent.Type(), mode)
		}
		if !opts.filter(fsPath, mode) {
			return nil
		}

		hdr := &Header{
			Path: outPath,
			Mode: mode,
			Size: info.Size(),
		}
		err = opts.nw.WriteHeader(hdr)
		if err != nil {
			return err
		}
		if opts.writerFunc != nil {
			err = opts.writerFunc(opts.nw, hdr, fsPath)
			if err != nil {
				return err
			}
		} else {
			f, err := opts.fsys.Open(fsPath)
			if err != nil {
				return err
			}
			if opts.copyBuf == nil {
				opts.copyBuf = make([]byte, 32<<10)
			}
			// Hide f's WriteTo method, which would allocate its own buffer
			// for every file, so that io.CopyBuffer uses ours.
			_, err = io.CopyBuffer(opts.nw, struct{ io.Reader }{f}, opts.copyBuf)
			f.Close()
			if err != nil {
				return err
			}
		}
	case fs.ModeDir:
		if !opts.filter(fsPath, fs.ModeDir|0o555) {
			return fs.SkipDir
		}
		err := opts.nw.WriteHeader(&Header{
			Path: outPath,
			Mode: fs.ModeDir,
		})
		if err != nil {
			return err
		}
	case fs.ModeSymlink:
		if !opts.filter(fsPath, fs.ModeSymlink|0o777) {
			return nil
		}
		if opts.readlink == nil {
			return fmt.Errorf("cannot process symlink %q on given filesystem", outPath)
		}
		target, err := opts.readlink(fsPath)
		if err != nil {
			return err
		}
		err = opts.nw.WriteHeader(&Header{
			Path:       outPath,
			Mode:       fs.ModeSymlink,
			LinkTarget: target,
		})
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("unknown type %v for file %v", ent.Type(), fsPath)
	}
	return nil
}

func lstatFS(fsys fs.FS, name string) (fs.DirEntry, error) {
	if name == "." {
		info, err := fs.Stat(fsys, ".")
		if err != nil {
			return nil, err
		}
		return fs.FileInfoToDirEntry(info), nil
	}
	parent := slashpath.Dir(name)
	entries, err := fs.ReadDir(fsys, parent)
	if err != nil {
		return nil, &fs.PathError{
			Op:   "lstat",
			Path: name,
			Err:  err,
		}
	}
	base := slashpath.Base(name)
	i := sort.Search(len(entries), func(i int) bool {
		return entries[i].Name() >= base
	})
	if i >= len(entries) || entries[i].Name() != base {
		return nil, &fs.PathError{
			Op:   "lstat",
			Path: name,
			Err:  fs.ErrNotExist,
		}
	}
	return entries[i], nil
}
