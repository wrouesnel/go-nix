package nar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	slashpath "path"
	"slices"
	"strings"
)

// FS implements [fs.FS] for a NAR file.
type FS struct {
	r  io.ReaderAt
	ls *Listing
}

// NewFS returns a new [FS] from a NAR listing
// and a random access reader to the NAR file.
// The listing should not be modified while the returned FS is in use.
func NewFS(r io.ReaderAt, ls *Listing) (*FS, error) {
	return &FS{r, ls}, nil
}

// Open opens the named file.
func (fsys *FS) Open(name string) (fs.File, error) {
	inode, err := fsys.find(name)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: name, Err: err}
	}
	if inode.Mode.IsDir() {
		return newFSDir(inode), nil
	}
	f := &fsFile{inode: inode}
	f.r = *io.NewSectionReader(fsys.r, inode.ContentOffset, inode.Size)
	return f, nil
}

// ReadDir reads the named directory
// and returns a list of directory entries sorted by filename.
func (fsys *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	inode, err := fsys.find(name)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	if !inode.Mode.IsDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fmt.Errorf("not a directory")}
	}
	return newFSDir(inode).entries, nil
}

// Stat returns a [fs.FileInfo] describing the file.
func (fsys *FS) Stat(name string) (fs.FileInfo, error) {
	inode, err := fsys.find(name)
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return inode.FileInfo(), nil
}

// maxSymlinks is the most symbolic links find follows when resolving a path,
// matching Linux's limit.
const maxSymlinks = 40

// errSymlinkLoop is returned when resolving a path follows too many symbolic links.
var errSymlinkLoop = errors.New("too many levels of symbolic links")

func (fsys *FS) find(path string) (*ListingNode, error) {
	followed := 0
	return fsys.findFollowing(path, &followed)
}

// findFollowing resolves path, counting the symbolic links it follows in *followed
// so that cycles end in an error instead of unbounded recursion.
func (fsys *FS) findFollowing(path string, followed *int) (*ListingNode, error) {
	if !fs.ValidPath(path) {
		return nil, fs.ErrInvalid
	}
	if path == "." {
		return &fsys.ls.Root, nil
	}
	curr := &fsys.ls.Root

	for path != "" {
		i := strings.IndexByte(path, '/')
		end := i + 1
		if i < 0 {
			i = len(path)
			end = i
		}
		name := path[:i]
		next := curr.Entries[name]
		if next == nil {
			return nil, fs.ErrNotExist
		}

		if next.Mode.Type() == fs.ModeSymlink {
			if slashpath.IsAbs(next.LinkTarget) {
				return nil, fmt.Errorf("cannot resolve symlink to %s", next.LinkTarget)
			}
			*followed++
			if *followed > maxSymlinks {
				return nil, errSymlinkLoop
			}
			parent := curr.Path
			if parent == "" {
				parent = "."
			}
			var err error
			next, err = fsys.findFollowing(slashpath.Join(parent, next.LinkTarget), followed)
			if err != nil {
				return nil, err
			}
		}
		curr = next
		path = path[end:]
	}
	return curr, nil
}

// ReadLink returns the destination of the named symbolic link.
func (fsys *FS) ReadLink(name string) (string, error) {
	if name == "." || !fs.ValidPath(name) {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	parent, base := slashpath.Split(name)
	parentNode := &fsys.ls.Root
	if parent != "" {
		var err error
		parentNode, err = fsys.find(strings.TrimSuffix(parent, "/"))
		if err != nil {
			return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
		}
	}
	inode := parentNode.Entries[base]
	if inode == nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrNotExist}
	}
	if inode.Mode.Type() != fs.ModeSymlink {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fmt.Errorf("not a symlink")}
	}
	return inode.LinkTarget, nil
}

type fsFile struct {
	inode *ListingNode
	r     io.SectionReader
}

func (f *fsFile) Stat() (fs.FileInfo, error) {
	return f.inode.FileInfo(), nil
}

func (f *fsFile) Read(p []byte) (int, error) {
	return f.r.Read(p)
}

func (f *fsFile) Seek(offset int64, whence int) (int64, error) {
	return f.r.Seek(offset, whence)
}

func (f *fsFile) ReadAt(p []byte, off int64) (int, error) {
	return f.r.ReadAt(p, off)
}

func (f *fsFile) Close() error {
	return nil
}

type fsDir struct {
	inode   *ListingNode
	entries []fs.DirEntry
}

func newFSDir(inode *ListingNode) *fsDir {
	names := make([]string, 0, len(inode.Entries))
	for name := range inode.Entries {
		names = append(names, name)
	}
	slices.Sort(names)
	f := &fsDir{
		inode:   inode,
		entries: make([]fs.DirEntry, len(names)),
	}
	for i, name := range names {
		f.entries[i] = nodeDirEntry{inode.Entries[name]}
	}
	return f
}

// nodeDirEntry is an [fs.DirEntry] for a listing node.
// It holds only a pointer, so storing it in an interface does not allocate.
type nodeDirEntry struct {
	node *ListingNode
}

func (e nodeDirEntry) Name() string               { return e.node.FileInfo().Name() }
func (e nodeDirEntry) IsDir() bool                { return e.node.Mode.IsDir() }
func (e nodeDirEntry) Type() fs.FileMode          { return e.node.Mode.Type() }
func (e nodeDirEntry) Info() (fs.FileInfo, error) { return e.node.FileInfo(), nil }
func (e nodeDirEntry) String() string             { return fs.FormatDirEntry(e) }

func (f *fsDir) Stat() (fs.FileInfo, error) {
	return f.inode.FileInfo(), nil
}

func (f *fsDir) Read(p []byte) (int, error) {
	return 0, fmt.Errorf("read: is a directory")
}

func (f *fsDir) ReadDir(n int) ([]fs.DirEntry, error) {
	if n <= 0 {
		entries := f.entries
		f.entries = nil
		return entries, nil
	}
	if len(f.entries) == 0 {
		return nil, io.EOF
	}
	entries := f.entries
	if n < len(entries) {
		entries = entries[:n:n]
		f.entries = f.entries[n:]
	} else {
		f.entries = nil
	}
	return entries, nil
}

func (f *fsDir) Close() error {
	return nil
}
