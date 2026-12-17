package nar

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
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
//
// NewFS returns an error if the listing is inconsistent: a nil entry,
// an unknown file type, or a regular file whose contents have a negative
// size or offset or would end past the end of the NAR.
// It can check the end only if r has a Size() int64 method,
// as [*bytes.Reader] and [*io.SectionReader] do,
// or a Stat method, as [*os.File] does.
// A listing from an untrusted source may still point a file's contents
// at other parts of the NAR; [List] produces listings that do not.
func NewFS(r io.ReaderAt, ls *Listing) (*FS, error) {
	narSize := int64(-1)
	switch r := r.(type) {
	case interface{ Size() int64 }:
		narSize = r.Size()
	case interface{ Stat() (fs.FileInfo, error) }:
		if info, err := r.Stat(); err == nil && info.Mode().IsRegular() {
			narSize = info.Size()
		}
	}
	if err := checkListing(&ls.Root, narSize); err != nil {
		return nil, fmt.Errorf("nar: new fs: %w", err)
	}
	return &FS{r, ls}, nil
}

// checkListing returns an error if the listing rooted at root
// is inconsistent, as described by [NewFS].
// narSize is the size of the NAR, or -1 if it is unknown.
func checkListing(root *ListingNode, narSize int64) error {
	stack := []*ListingNode{root}
	for len(stack) > 0 {
		node := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch node.Mode.Type() {
		case 0: // regular
			if node.Size < 0 || node.ContentOffset < 0 {
				return fmt.Errorf("%s: negative size or offset", formatLastPath(node.Path))
			}
			if node.Size > math.MaxInt64-node.ContentOffset ||
				(narSize >= 0 && node.ContentOffset+node.Size > narSize) {
				return fmt.Errorf("%s: contents end past the end of the NAR", formatLastPath(node.Path))
			}
		case fs.ModeDir:
			for name, child := range node.Entries {
				if child == nil {
					return fmt.Errorf("%s: entry %q is nil", formatLastPath(node.Path), name)
				}
				stack = append(stack, child)
			}
		case fs.ModeSymlink:
		default:
			return fmt.Errorf("%s: unknown file type %v", formatLastPath(node.Path), node.Mode)
		}
	}
	return nil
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
	node, _, err := fsys.findFollowing(path, &followed)
	return node, err
}

// findFollowing resolves path, counting the symbolic links it follows in *followed
// so that cycles end in an error instead of unbounded recursion.
// It also returns the path of the node it finds, with symbolic links resolved.
func (fsys *FS) findFollowing(path string, followed *int) (*ListingNode, string, error) {
	if !fs.ValidPath(path) {
		return nil, "", fs.ErrInvalid
	}
	if path == "." {
		return &fsys.ls.Root, "", nil
	}
	curr := &fsys.ls.Root
	// The path of curr is resolved + "/" + path[start:pos] (without the slash
	// if either part is empty). Listing nodes hold only their names,
	// so this is tracked here, and only built when a symbolic link needs it.
	resolved := ""
	start := 0
	join := func(end int) string {
		rest := strings.TrimSuffix(path[start:end], "/")
		switch {
		case resolved == "":
			return rest
		case rest == "":
			return resolved
		default:
			return resolved + "/" + rest
		}
	}

	for pos := 0; pos < len(path); {
		i := strings.IndexByte(path[pos:], '/')
		end := pos + i + 1
		if i < 0 {
			i = len(path) - pos
			end = len(path)
		}
		name := path[pos : pos+i]
		next := curr.Entries[name]
		if next == nil {
			return nil, "", fs.ErrNotExist
		}

		if next.Mode.Type() == fs.ModeSymlink {
			if slashpath.IsAbs(next.LinkTarget) {
				return nil, "", fmt.Errorf("cannot resolve symlink to %s", next.LinkTarget)
			}
			*followed++
			if *followed > maxSymlinks {
				return nil, "", errSymlinkLoop
			}
			parent := join(pos)
			if parent == "" {
				parent = "."
			}
			var err error
			next, resolved, err = fsys.findFollowing(slashpath.Join(parent, next.LinkTarget), followed)
			if err != nil {
				return nil, "", err
			}
			start = end
		}
		curr = next
		pos = end
	}
	return curr, join(len(path)), nil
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
