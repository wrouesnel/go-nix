package nar

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	slashpath "path"
	"strings"
)

// ErrWriteTooLong is the error returned by [Writer.Write]
// when more bytes are written tha declared in a file's Header.Size.
var ErrWriteTooLong = errors.New("nar: write too long")

// ErrTruncateNotSupported is the error returned by [Writer.Truncate]
// when the underlying writer does not support sparse allocation.
var ErrTruncateNotSupported = errors.New("nar: underlying writer cannot sparse allocate")

const (
	writerStateInit int8 = iota
	writerStateRoot
	writerStateFile
	writerStateSpecial
	writerStateEnd
)

// Writer provides sequential writing of a NAR archive.
// [Writer.WriteHeader] begins a new file with the provided [Header],
// and then Writer can be treated as an [io.Writer] to supply that file's data.
type Writer struct {
	bw bufWriter

	state int8
	// lastPathDir is true if the path named by lastPath is a directory.
	lastPathDir bool
	// remaining is the number of bytes left in a regular file.
	remaining int64
	// lastPath is the path of the last file system object written to the archive.
	lastPath string
}

// NewWriter returns a new [Writer] writing to w.
func NewWriter(w io.Writer) *Writer {
	return &Writer{bw: bufWriter{w: w}}
}

// WriteHeader writes hdr and prepares to accept the file's contents.
// The Header.Size field determines how many bytes can be written for the next file.
// If the current file is not fully written, then WriteHeader returns an error.
// Any parent directories named in Header.Path that haven't been written yet
// will automatically be written.
//
// If WriteHeader is called with a Header.Path that is
// equal to or ordered lexicographically before the paths of previous calls to WriteHeader,
// then WriteHeader will return an error.
//
// For regular files, WriteHeader sets hdr.ContentOffset
// to the offset in the archive where the file's contents begin.
func (nw *Writer) WriteHeader(hdr *Header) error {
	if nw.bw.err != nil {
		return nw.bw.err
	}

	// Check everything that can fail before writing anything,
	// so that a rejected header leaves the archive as it was.
	if err := ValidatePath(hdr.Path); err != nil {
		return fmt.Errorf("nar: %w", err)
	}
	if err := checkHeader(hdr); err != nil {
		return err
	}
	if hdr.Path == "" && (nw.state == writerStateFile || nw.state == writerStateSpecial) {
		// Without this check, the root would be written again inside itself,
		// producing a corrupt archive.
		return fmt.Errorf("nar: root file system object already written")
	}
	lastPath, lastPathDir := nw.lastPath, nw.lastPathDir
	switch nw.state {
	case writerStateInit, writerStateRoot:
		if hdr.Path != "" {
			// The root is an implicit directory.
			lastPath, lastPathDir = "", true
		}
	case writerStateFile:
		if nw.lastPath == "" {
			return fmt.Errorf("nar: archive root is a file")
		}
		if nw.remaining > 0 {
			return fmt.Errorf("nar: %d bytes remaining on %s", nw.remaining, formatLastPath(nw.lastPath))
		}
	case writerStateSpecial:
	case writerStateEnd:
		return fmt.Errorf("nar: root file system object already written")
	default:
		panic("unreachable")
	}
	pop, newDirs, err := treeDelta(lastPath, lastPathDir, hdr.Path)
	if err != nil {
		return err
	}

	// From here on, only the underlying writer can fail,
	// and bufWriter keeps its error.
	switch nw.state {
	case writerStateInit:
		nw.bw.string(Magic)
		fallthrough
	case writerStateRoot:
		if hdr.Path != "" {
			nw.bw.string("(")
			nw.bw.string(TypeToken)
			nw.bw.string(TypeDirectory)
		}
	case writerStateFile:
		nw.finishFile()
		nw.bw.string(")") // finish directory entry
	}
	nw.node(hdr, pop, newDirs)
	if hdr.Path == "" && hdr.Mode.Type() == fs.ModeSymlink {
		nw.state = writerStateEnd
	}
	return nw.bw.err
}

// checkHeader returns an error if hdr cannot be written.
func checkHeader(hdr *Header) error {
	switch hdr.Mode.Type() {
	case 0: // regular
		if hdr.Size < 0 {
			return fmt.Errorf("nar: %s: negative size", formatLastPath(hdr.Path))
		}
	case fs.ModeDir:
	case fs.ModeSymlink:
		if hdr.LinkTarget == "" {
			return fmt.Errorf("nar: %s: empty symlink target", formatLastPath(hdr.Path))
		}
		if len(hdr.LinkTarget) > SymlinkTargetMaxLen {
			return fmt.Errorf("nar: %s: symlink target longer than %d bytes", formatLastPath(hdr.Path), SymlinkTargetMaxLen)
		}
	default:
		return fmt.Errorf("nar: %s: cannot support mode %v", formatLastPath(hdr.Path), hdr.Mode)
	}
	return nil
}

// node writes hdr's node, after closing pop directories
// and opening the slash-separated directories newDirs,
// as treeDelta computed them.
func (nw *Writer) node(hdr *Header, pop int, newDirs string) {
	for i := 0; i < pop; i++ {
		nw.bw.string(")") // directory
		nw.bw.string(")") // parent's entry
	}
	for newDirs != "" {
		name := firstPathComponent(newDirs)
		nw.bw.string(EntryToken)
		nw.bw.string("(")
		nw.bw.string(NameToken)
		nw.bw.string(name)
		nw.bw.string(NodeToken)
		nw.bw.string("(")
		nw.bw.string(TypeToken)
		nw.bw.string(TypeDirectory)

		newDirs = newDirs[len(name):]
		if len(newDirs) >= len("/") {
			newDirs = newDirs[len("/"):]
		}
	}
	if hdr.Path != "" {
		name := slashpath.Base(hdr.Path)
		nw.bw.string(EntryToken)
		nw.bw.string("(")
		nw.bw.string(NameToken)
		nw.bw.string(name)
		nw.bw.string(NodeToken)
	}

	switch hdr.Mode.Type() {
	case 0: // regular
		nw.bw.string("(")
		nw.bw.string(TypeToken)
		nw.bw.string(TypeRegular)
		// Like Nix, use only the owner's executable bit.
		if hdr.Mode&0o100 != 0 {
			nw.bw.string(ExecutableToken)
			nw.bw.string("")
		}
		nw.bw.string(ContentsToken)
		nw.bw.uint64(uint64(hdr.Size))
		nw.state = writerStateFile
		nw.remaining = hdr.Size
	case fs.ModeDir:
		nw.bw.string("(")
		nw.bw.string(TypeToken)
		nw.bw.string(TypeDirectory)
		nw.state = writerStateSpecial
	case fs.ModeSymlink:
		nw.bw.string("(")
		nw.bw.string(TypeToken)
		nw.bw.string(TypeSymlink)
		nw.bw.string(TargetToken)
		// The target's bytes follow its 8-byte length.
		targetOffset := nw.bw.off + int64(nw.bw.bufLen) + 8
		nw.bw.string(hdr.LinkTarget)
		nw.bw.string(")")
		if hdr.Path != "" {
			nw.bw.string(")")
		}
		nw.state = writerStateSpecial
		nw.bw.flush()
		hdr.ContentOffset = targetOffset
		nw.lastPath = hdr.Path
		nw.lastPathDir = false
		return
	}
	nw.bw.flush()
	// Update the header in memory so it has an accurate position of the start
	// of the file for any callback users.
	hdr.ContentOffset = nw.Offset()
	nw.lastPath = hdr.Path
	nw.lastPathDir = hdr.Mode.IsDir()
}

// truncateSeeker is the set of operations [Writer.Truncate] needs from the
// underlying writer to allocate space without writing it. *os.File implements it.
type truncateSeeker interface {
	Truncate(size int64) error
	Seek(offset int64, whence int) (int64, error)
}

// Write writes to the current file in the NAR archive.
// Write returns the error [ErrWriteTooLong]
// if more than Header.Size bytes are written after WriteHeader.
//
// Calling Write with data on special types like [fs.ModeDir] and [fs.ModeSymlink]
// returns (0, [ErrWriteTooLong]) regardless of what the Header.Size claims.
// An empty write succeeds unless an earlier write failed,
// as for [archive/tar.Writer].
func (nw *Writer) Write(p []byte) (n int, err error) {
	if nw.bw.err != nil {
		return 0, nw.bw.err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if nw.state != writerStateFile || nw.remaining <= 0 {
		return 0, ErrWriteTooLong
	}
	tooLong := len(p) > int(nw.remaining)
	if tooLong {
		p = p[:nw.remaining]
	}
	if len(p) > 0 {
		n, err = nw.bw.Write(p)
		if err == nil && tooLong {
			err = ErrWriteTooLong
		}
	}
	nw.remaining -= int64(n)
	return n, err
}

// Truncate allocates the next size bytes of the current file's contents
// without writing them, by extending the underlying writer with Truncate
// and seeking past the new space. On file systems that support sparse files,
// the allocated region is a hole that reads as zeroes until it is filled in,
// for example at offsets derived from Header.ContentOffset.
//
// The underlying writer must implement Truncate(int64) error and
// Seek(int64, int) (int64, error), as *os.File does,
// and its current position must be its end;
// otherwise Truncate returns [ErrTruncateNotSupported].
// Truncate may be mixed with [Writer.Write] for the same file.
//
// Truncate returns the error [ErrWriteTooLong]
// if more than Header.Size bytes are allocated or written after WriteHeader,
// after allocating the remaining bytes.
// Calling Truncate on special types like [fs.ModeDir] and [fs.ModeSymlink]
// returns [ErrWriteTooLong] regardless of what the Header.Size claims.
func (nw *Writer) Truncate(size int64) error {
	// Flush any buffered data so the underlying file position is accurate.
	nw.bw.flush()
	if nw.bw.err != nil {
		return nw.bw.err
	}
	if nw.state != writerStateFile || (nw.remaining <= 0 && size != 0) {
		return ErrWriteTooLong
	}
	if size < 0 {
		return fmt.Errorf("nar: truncate: negative size")
	}
	ts, ok := nw.bw.w.(truncateSeeker)
	if !ok {
		return ErrTruncateNotSupported
	}

	tooLong := size > nw.remaining
	if tooLong {
		size = nw.remaining
	}
	if size > 0 {
		pos, err := ts.Seek(0, io.SeekCurrent)
		if err != nil {
			// For example, a pipe.
			return fmt.Errorf("%w: %w", ErrTruncateNotSupported, err)
		}
		end, err := ts.Seek(0, io.SeekEnd)
		if err == nil && end != pos {
			_, err = ts.Seek(pos, io.SeekStart)
			if err == nil {
				return fmt.Errorf("%w: position %d is not the end (%d)", ErrTruncateNotSupported, pos, end)
			}
		}
		if err != nil {
			nw.bw.err = fmt.Errorf("nar: truncate: %w", err)
			return nw.bw.err
		}
		if err := ts.Truncate(pos + size); err != nil {
			return fmt.Errorf("nar: truncate: %w", err)
		}
		if _, err := ts.Seek(pos+size, io.SeekStart); err != nil {
			nw.bw.err = fmt.Errorf("nar: truncate: %w", err)
			return nw.bw.err
		}
		nw.remaining -= size
		nw.bw.off += size
	}
	if tooLong {
		return ErrWriteTooLong
	}
	return nil
}

// Skip advances the current file by size bytes without writing them
// and returns the underlying writer, so the caller can write those bytes itself,
// for example with io.Copy to let the runtime use sendfile or splice.
// Any buffered archive data is flushed first, so the underlying writer is
// positioned at the start of the skipped bytes.
// The caller must write exactly the skipped number of bytes to the returned writer
// before calling any other method of nw, and must not retain the writer.
// Misuse corrupts the archive.
//
// Skip returns the error [ErrWriteTooLong]
// if more than Header.Size bytes are skipped or written after WriteHeader,
// after skipping the remaining bytes; the returned writer is still valid
// for those bytes.
// Calling Skip on special types like [fs.ModeDir] and [fs.ModeSymlink]
// returns (nil, [ErrWriteTooLong]) regardless of what the Header.Size claims.
func (nw *Writer) Skip(size int64) (io.Writer, error) {
	// Flush any buffered data so the underlying writer is positioned
	// at the start of the skipped bytes.
	nw.bw.flush()
	if nw.bw.err != nil {
		return nil, nw.bw.err
	}
	if nw.state != writerStateFile || (nw.remaining <= 0 && size != 0) {
		return nil, ErrWriteTooLong
	}
	if size < 0 {
		return nil, fmt.Errorf("nar: skip: negative size")
	}
	tooLong := size > nw.remaining
	if tooLong {
		size = nw.remaining
	}
	nw.remaining -= size
	nw.bw.off += size
	if tooLong {
		return nw.bw.w, ErrWriteTooLong
	}
	return nw.bw.w, nil
}

// Offset returns how many bytes have been written to the underlying writer.
// This can be used to determine the "narOffset" of a regular file's contents
// if called immediately after the [Writer.WriteHeader] call
// and before the first call to [Writer.Write].
func (nw *Writer) Offset() int64 {
	return nw.bw.off
}

// Close writes the footer of the NAR archive.
// It does not close the underlying writer.
// If the current file (from a prior call to [Writer.WriteHeader])
// is not fully written, then Close returns an error.
func (nw *Writer) Close() error {
	if nw.bw.err != nil {
		return nw.bw.err
	}
	switch nw.state {
	case writerStateInit, writerStateRoot:
		return fmt.Errorf("nar: close: no object written")
	case writerStateFile:
		if nw.remaining > 0 {
			return fmt.Errorf("nar: close: %d bytes remaining on %s", nw.remaining, formatLastPath(nw.lastPath))
		}
		nw.finishFile()
		if nw.lastPath != "" {
			nw.bw.string(")") // finish directory entry
		}
	case writerStateEnd:
		nw.bw.err = errors.New("nar: writer closed")
		return nil
	}

	pop := strings.Count(nw.lastPath, "/")
	if nw.lastPath != "" && nw.lastPathDir {
		pop++
	}
	for i := 0; i < pop; i++ {
		nw.bw.string(")") // directory
		nw.bw.string(")") // parent's entry
	}
	if nw.lastPath != "" || nw.lastPathDir {
		nw.bw.string(")") // root directory
	}

	nw.bw.flush()
	prevErr := nw.bw.err
	if nw.bw.err == nil {
		nw.bw.err = errors.New("nar: writer closed")
	}
	return prevErr
}

// finishFile pads the current file's contents and closes its node.
// Errors are recorded in nw.bw and reported by its next flush.
func (nw *Writer) finishFile() {
	nw.bw.pad()
	nw.bw.string(")")
}

// bufWriter implements buffered NAR string writing.
type bufWriter struct {
	w io.Writer
	// off is the number of bytes written to w.
	// It does not include bytes written to buf.
	off int64
	// err is the first error returned by w.
	err error
	// buf is a temporary buffer used for writing.
	// Its length is a multiple of StringAlign
	// that is sufficient to hold any of the known tokens in the NAR format.
	buf    [256]byte
	bufLen int16
}

// Write passes through a write to the underlying writer.
// Like all bufWriter methods, it records the first error,
// so the archive cannot be continued after a failed write.
func (bw *bufWriter) Write(p []byte) (n int, err error) {
	bw.flush()
	if bw.err != nil {
		return 0, bw.err
	}
	n, err = bw.w.Write(p)
	bw.off += int64(n)
	if err != nil {
		bw.err = fmt.Errorf("nar: %w", err)
		return n, bw.err
	}
	return n, nil
}

// flush writes any buffered data to the underlying writer.
func (bw *bufWriter) flush() {
	if bw.err != nil || bw.bufLen == 0 {
		return
	}
	n, err := bw.w.Write(bw.buf[:bw.bufLen])
	copy(bw.buf[:], bw.buf[n:bw.bufLen])
	bw.bufLen -= int16(n)
	bw.off += int64(n)
	if err != nil {
		bw.err = fmt.Errorf("nar: %w", err)
	}
}

// uint64 writes a little-endian 64-bit integer.
func (bw *bufWriter) uint64(x uint64) {
	if bw.err != nil {
		return
	}
	bw.pad()
	if int(bw.bufLen)+8 > len(bw.buf) {
		bw.flush()
		if bw.err != nil {
			return
		}
	}
	binary.LittleEndian.PutUint64(bw.buf[bw.bufLen:], x)
	bw.bufLen += 8
}

// string writes a string prefixed by its length.
func (bw *bufWriter) string(s string) {
	bw.uint64(uint64(len(s)))
	if len(s) == 0 || bw.err != nil {
		return
	}
	n := PadStringSize(len(s))
	if n > len(bw.buf) {
		bw.longString(s)
		return
	}

	if int(bw.bufLen)+n > len(bw.buf) {
		// String *will* fit in buffer once flushed.
		nn := copy(bw.buf[bw.bufLen:], s)
		s = s[nn:]
		bw.bufLen += int16(nn)
		for ; bw.bufLen < int16(len(bw.buf)); bw.bufLen++ {
			bw.buf[bw.bufLen] = 0
		}
		bw.flush()
		if bw.err != nil {
			return
		}
	}

	// String fits in buffer.
	nn := copy(bw.buf[bw.bufLen:], s)
	bw.bufLen += int16(nn)
	bw.pad()
}

func (bw *bufWriter) longString(s string) {
	// Less common case: string/token does not fit in buffer.
	// Try to use WriteString if possible, otherwise multiple Writes.

	if sw, ok := bw.w.(io.StringWriter); ok {
		bw.flush()
		if bw.err != nil {
			return
		}

		n, err := sw.WriteString(s)
		bw.off += int64(n)
		if err != nil {
			bw.err = fmt.Errorf("nar: %w", err)
			return
		}
	} else {
		for i := 0; i < len(s); {
			if int(bw.bufLen) >= len(bw.buf) {
				bw.flush()
				if bw.err != nil {
					return
				}
			}
			n := copy(bw.buf[bw.bufLen:], s[i:])
			bw.bufLen += int16(n)
			i += n
		}
	}

	bw.pad()
}

// pad writes zero bytes until bw.off+bw.bufLen is evenly divisible by StringAlign.
func (bw *bufWriter) pad() {
	if bw.err != nil {
		return
	}
	n := StringPaddingLength(int(bw.off%StringAlign) + int(bw.bufLen))
	if int(bw.bufLen)+n > len(bw.buf) {
		n -= len(bw.buf) - int(bw.bufLen)
		for ; int(bw.bufLen) < len(bw.buf); bw.bufLen++ {
			bw.buf[bw.bufLen] = 0
		}
		bw.flush()
		if bw.err != nil {
			return
		}
	}
	for n > 0 {
		bw.buf[bw.bufLen] = 0
		bw.bufLen++
		n--
	}
}

// treeDelta computes the directory ends (pops) and/or new directories to be created
// in order to advance from one path to another.
func treeDelta(oldPath string, oldIsDir bool, newPath string) (pop int, newDirs string, err error) {
	newParent, _ := slashpath.Split(newPath)
	if shared := oldPath + "/"; strings.HasPrefix(newPath, shared) {
		if !oldIsDir {
			return 0, "", fmt.Errorf("%s is not a directory", formatLastPath(oldPath))
		}
		newDirs = strings.TrimSuffix(newParent[len(shared):], "/")
		return pop, strings.TrimSuffix(newDirs, "/"), nil
	}

	var shared string
	switch {
	case oldIsDir && oldPath == "":
		shared = oldPath
	case oldIsDir && oldPath != "":
		shared = oldPath + "/"
	default:
		shared, _ = slashpath.Split(oldPath)
	}
	for ; !strings.HasPrefix(newParent, shared); pop++ {
		shared, _ = slashpath.Split(strings.TrimSuffix(shared, "/"))
	}

	if oldPath != "" && newPath != "" {
		newName := firstPathComponent(newPath[len(shared):])
		oldName := firstPathComponent(oldPath[len(shared):])
		if newName <= oldName {
			return 0, "", fmt.Errorf("%s is not ordered after %s",
				formatLastPath(newPath[:len(shared)+len(newName)]),
				formatLastPath(oldPath[:len(shared)+len(oldName)]))
		}
	}

	newDirs = strings.TrimSuffix(newParent[len(shared):], "/")
	return pop, newDirs, nil
}

func firstPathComponent(path string) string {
	i := strings.IndexByte(path, '/')
	if i == -1 {
		return path
	}
	return path[:i]
}

func formatLastPath(s string) string {
	if s == "" {
		return "<root filesystem object>"
	}
	return s
}

// ValidatePath reports whether origPath is a valid path inside a NAR:
// empty (the root), or slash-separated names that each pass [ValidateFilename],
// with no leading, trailing or repeated slashes,
// and at most [PathMaxLen] bytes long.
func ValidatePath(origPath string) error {
	if origPath == "" {
		return nil
	}
	if len(origPath) > PathMaxLen {
		return fmt.Errorf("path %.40q... longer than %d bytes", origPath, PathMaxLen)
	}
	path := origPath
	for {
		elemEnd := strings.IndexByte(path, '/')
		if elemEnd == -1 {
			elemEnd = len(path)
		}
		if path[:elemEnd] == "" {
			return fmt.Errorf("%q has empty elements", origPath)
		}
		if err := ValidateFilename(path[:elemEnd]); err != nil {
			return err
		}
		if elemEnd == len(path) {
			return nil
		}
		path = path[elemEnd+1:]
	}
}
