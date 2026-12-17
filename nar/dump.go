package nar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	slashpath "path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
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
//
// If path is a directory, the dump cannot follow a symlink out of it,
// even one swapped in while the dump runs, and each file is checked to be
// the one listed, so a concurrent change gives an error
// rather than an archive with other content.
func DumpPathFilter(w io.Writer, path string, filter SourceFilterFunc, opts ...DumpOptions) error {
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	parent, base := filepath.Dir(path), filepath.Base(path)

	dopts := &dumpOptions{
		nw:         NewWriter(w),
		filterFunc: filter,
		fsPathToFilterPath: func(p string) string {
			return filepath.Join(parent, filepath.FromSlash(p))
		},
	}
	rootName := filepath.ToSlash(base)
	if info.IsDir() {
		root, err := os.OpenRoot(path)
		if err != nil {
			return fmt.Errorf("dump nar: %w", err)
		}
		defer root.Close()
		// The walk checks that the root is the directory lstat'ed above.
		dopts.fsys = root.FS()
		dopts.readlink = func(p string) (string, error) {
			return root.Readlink(filepath.FromSlash(p))
		}
		// Paths in the root are below path; callbacks, which are never
		// given the root itself, get them relative to its parent.
		if name := rootName; name != "." && name != "/" {
			dopts.callbackPath = func(p string) string { return name + "/" + p }
		}
		rootName = "."
	} else {
		dopts.fsys = os.DirFS(parent)
		dopts.readlink = func(p string) (string, error) {
			return os.Readlink(filepath.Join(parent, filepath.FromSlash(p)))
		}
	}

	for _, optFn := range opts {
		if err := optFn(dopts); err != nil {
			return fmt.Errorf("dump nar: %w", err)
		}
	}

	return dump(rootName, info, dopts)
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
// The filter, if any, is applied to each file below path, but not to path,
// as in Nix's builtins.filterSource.
// Each regular file and directory is checked, when it is opened, to be
// the one listed: for a file system from the os package, by device and inode,
// and otherwise by type and size.
func (d *Dumper) Dump(w io.Writer, fsys fs.FS, path string, opts ...DumpOptions) error {
	rootEntry, err := lstatFS(fsys, path)
	if err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	rootInfo, err := rootEntry.Info()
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

	return dump(path, rootInfo, dopts)
}

type dumpOptions struct {
	nw         *Writer
	fsys       fs.FS
	filterFunc SourceFilterFunc
	readlink   func(string) (string, error)
	// callbackPath, if not nil, maps a path in fsys
	// to the path given to the filter and writerFunc.
	callbackPath func(string) string
	// fsPathToFilterPath, if not nil, further maps the path given to the filter.
	fsPathToFilterPath func(string) string
	writerFunc         WriteFunc
	// copyBuf is the buffer for copying file contents, shared by all files.
	copyBuf []byte
}

func (d *dumpOptions) pathForCallback(fsPath string) string {
	if d.callbackPath == nil {
		return fsPath
	}
	return d.callbackPath(fsPath)
}

func (d *dumpOptions) filter(fsPath string, mode fs.FileMode) bool {
	if d.filterFunc == nil {
		return true
	}
	filterPath := d.pathForCallback(fsPath)
	if d.fsPathToFilterPath != nil {
		filterPath = d.fsPathToFilterPath(filterPath)
	}
	return d.filterFunc(filterPath, mode)
}

func dump(path string, info fs.FileInfo, opts *dumpOptions) error {
	if err := dumpEntry("", path, info, opts); err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	if err := opts.nw.Close(); err != nil {
		return fmt.Errorf("dump nar: %w", err)
	}
	return nil
}

// dumpEntry writes the file system object at fsPath, whose lstat
// information is info, to the archive at outPath, and anything below it.
func dumpEntry(outPath, fsPath string, info fs.FileInfo, opts *dumpOptions) error {
	mode := info.Mode()
	switch mode.Type() {
	case 0:
		hdr := &Header{
			Path: outPath,
			Mode: mode,
			Size: info.Size(),
		}
		if opts.writerFunc != nil {
			if err := opts.nw.WriteHeader(hdr); err != nil {
				return err
			}
			return opts.writerFunc(opts.nw, hdr, opts.pathForCallback(fsPath))
		}
		f, err := openSame(opts.fsys, fsPath, info)
		if err != nil {
			return err
		}
		defer f.Close()
		if err := opts.nw.WriteHeader(hdr); err != nil {
			return err
		}
		if opts.copyBuf == nil {
			opts.copyBuf = make([]byte, 32<<10)
		}
		// Hide f's WriteTo method, which would allocate its own buffer
		// for every file, so that io.CopyBuffer uses ours.
		_, err = io.CopyBuffer(opts.nw, struct{ io.Reader }{f}, opts.copyBuf)
		return err
	case fs.ModeDir:
		entries, err := readDirSame(opts.fsys, fsPath, info)
		if err != nil {
			return err
		}
		if err := opts.nw.WriteHeader(&Header{Path: outPath, Mode: fs.ModeDir}); err != nil {
			return err
		}
		for _, ent := range entries {
			childInfo, err := ent.Info()
			if err != nil {
				return err
			}
			if childInfo.Mode().Type() != ent.Type() {
				return fmt.Errorf("%s changed mode from listing=%v to stat=%v", fsPath, ent.Type(), childInfo.Mode())
			}
			childFSPath := ent.Name()
			if fsPath != "." {
				childFSPath = fsPath + "/" + ent.Name()
			}
			if !opts.filter(childFSPath, childInfo.Mode()) {
				continue
			}
			childOutPath := ent.Name()
			if outPath != "" {
				childOutPath = outPath + "/" + ent.Name()
			}
			if err := dumpEntry(childOutPath, childFSPath, childInfo, opts); err != nil {
				return err
			}
		}
		return nil
	case fs.ModeSymlink:
		if opts.readlink == nil {
			return fmt.Errorf("cannot process symlink %q on given filesystem", fsPath)
		}
		target, err := opts.readlink(fsPath)
		if err != nil {
			return err
		}
		return opts.nw.WriteHeader(&Header{
			Path:       outPath,
			Mode:       fs.ModeSymlink,
			LinkTarget: target,
		})
	default:
		return fmt.Errorf("unknown type %v for file %v", mode.Type(), fsPath)
	}
}

// openSame opens the file at name in fsys and checks that it is
// the one described by info, which came from lstat.
func openSame(fsys fs.FS, name string, info fs.FileInfo) (fs.File, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, err
	}
	opened, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if !sameFile(info, opened) {
		f.Close()
		return nil, fmt.Errorf("%s changed during dump", name)
	}
	return f, nil
}

// readDirSame reads the directory at name in fsys, sorted by name,
// after checking that it is the one described by info.
func readDirSame(fsys fs.FS, name string, info fs.FileInfo) ([]fs.DirEntry, error) {
	f, err := openSame(fsys, name, info)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dir, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errors.New("not implemented")}
	}
	entries, err := dir.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int {
		return strings.Compare(a.Name(), b.Name())
	})
	return entries, nil
}

// sameFile reports whether a and b describe the same file.
// For files from the os package, it compares device and inode;
// otherwise, it can only compare type and, for regular files, size.
func sameFile(a, b fs.FileInfo) bool {
	// os.SameFile reports false for information not from the os package.
	if os.SameFile(a, a) && os.SameFile(b, b) {
		return os.SameFile(a, b)
	}
	if a.Mode().Type() != b.Mode().Type() {
		return false
	}
	return !a.Mode().IsRegular() || a.Size() == b.Size()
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
