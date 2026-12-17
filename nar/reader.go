package nar

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
)

var (
	errInvalid      = errors.New("nar: invalid data")
	errTrailingData = errors.New("nar: trailing data")
)

const (
	readerStateFirst int8 = iota
	readerStateFile
	readerStateDirectoryStart
	readerStateDirectory
)

// Reader provides sequential access to the contents of a NAR archive.
// [Reader.Next] advances to the next file in the archive (including the first),
// and then Reader can be treated as an [io.Reader] to access the file's data.
//
// Readers do not read ahead and thus perform many small (8-byte) reads.
// Pass a [bufio.Reader] into [NewReader] if this is a concern for your application.
type Reader struct {
	r   io.Reader
	off int64
	// buf is a temporary buffer used for reading.
	// Its length is a multiple of StringAlign
	// that is sufficient to hold any of the known tokens in the NAR format.
	buf   [16]byte
	state int8

	allowTrailingData bool

	// padding is the number of padding bytes that trail after the file contents
	// (only valid if state == readerStateFile).
	padding int8
	// hasRoot is true if the root file system object is a directory.
	hasRoot bool
	// remaining is the number of bytes remaining in file contents
	// (only valid if state == readerStateFile).
	remaining int64
	// dir is the current directory's path ("" for the root).
	dir string
	// nameBuf holds an entry name as it is read.
	nameBuf [EntryNameMaxLen + 1]byte
	// strBuf holds a symlink target as it is read.
	strBuf []byte
	// skip is used to discard file contents
	// when the underlying reader cannot skip them itself.
	skip io.LimitedReader
	// nameStack contains the last encountered name for each open directory.
	nameStack []string
	// err is the error to return for future calls to Next or Read.
	err error
}

// NewReader creates a new [Reader] reading from r.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: r}
}

// AllowTrailingData causes the Reader to halt reading
// when it reaches the end of the NAR data.
// By default, the Reader returns an error
// if there is data after the NAR footer.
func (nr *Reader) AllowTrailingData() {
	nr.allowTrailingData = true
}

// Next advances to the next entry in the NAR archive.
// The Header.Size determines how many bytes can be read for the next file.
// Any remaining data in the current file is automatically discarded.
// At the end of the archive, Next returns the error [io.EOF].
func (nr *Reader) Next() (_ *Header, err error) {
	if nr.err != nil {
		return nil, nr.err
	}
	defer func() {
		if err != nil && nr.err == nil {
			nr.err = errInvalid
		}
	}()

	switch nr.state {
	case readerStateFirst:
		if err := nr.expect(Magic); err != nil {
			return nil, fmt.Errorf("nar: magic number: %w", err)
		}
		hdr := new(Header)
		if err := nr.node(hdr); err != nil {
			return nil, fmt.Errorf("nar: %w", err)
		}
		switch nr.state {
		case readerStateFirst:
			// Self-contained first Next call (symlink).
			// Will return error on next call to Next.
			nr.verifyEOF()
		case readerStateDirectoryStart:
			nr.hasRoot = true
		}
		return hdr, nil
	case readerStateFile:
		// Advance to end of file.
		n, err := nr.discard(nr.remaining)
		nr.off += n
		if err == io.EOF || err == nil && n < nr.remaining {
			err = io.ErrUnexpectedEOF
		}
		if err != nil {
			nr.err = fmt.Errorf("nar: %w", err)
			return nil, nr.err
		}
		nr.remaining = 0
		if err := nr.read(nr.buf[:nr.padding]); err != nil {
			nr.err = fmt.Errorf("nar: %w", err)
			return nil, nr.err
		}
		if !isZero(nr.buf[:nr.padding]) {
			return nil, fmt.Errorf("nar: %s: non-zero padding after contents", formatLastPath(nr.lastPath()))
		}
		if err := nr.expect(")"); err != nil {
			return nil, fmt.Errorf("nar: %w", err)
		}

		// Now advance to next header.
		if !nr.hasRoot {
			nr.verifyEOF()
			return nil, nr.err
		}
		nr.state = readerStateDirectory
		fallthrough
	case readerStateDirectory, readerStateDirectoryStart:
		// Close out the previous entry's parenthesis.
		if nr.state != readerStateDirectoryStart {
			if err := nr.expect(")"); err != nil {
				return nil, fmt.Errorf("nar: %w", err)
			}
			nr.state = readerStateDirectory
		}

	popLoop:
		for {
			n, err := nr.readSmallString()
			if err != nil {
				return nil, fmt.Errorf("nar: %w", err)
			}
			switch string(nr.buf[:n]) {
			case ")":
				// Pop up a directory.
				if len(nr.nameStack) == 1 {
					nr.verifyEOF()
					return nil, nr.err
				}
				// Close out the directory entry's parenthesis.
				if err := nr.expect(")"); err != nil {
					return nil, fmt.Errorf("nar: %w", err)
				}

				nr.nameStack[len(nr.nameStack)-1] = "" // clear for GC
				nr.nameStack = nr.nameStack[:len(nr.nameStack)-1]
				nr.dir = nr.dir[:max(strings.LastIndexByte(nr.dir, '/'), 0)]
			case EntryToken:
				break popLoop
			default:
				return nil, fmt.Errorf("nar: directory: got %q token (expected \")\" or %q)", nr.buf[:n], EntryToken)
			}
		}

		if err := nr.expect("("); err != nil {
			return nil, fmt.Errorf("nar: directory: %w", err)
		}
		if err := nr.expect(NameToken); err != nil {
			return nil, fmt.Errorf("nar: directory: %w", err)
		}
		nameBytes, err := nr.readStringInto(nr.nameBuf[:], EntryNameMaxLen)
		if err != nil {
			return nil, fmt.Errorf("nar: directory: entry name: %w", err)
		}
		if len(nr.dir)+len("/")+len(nameBytes) > PathMaxLen {
			return nil, fmt.Errorf("nar: directory: path of %q in %.40q... longer than %d bytes", nameBytes, nr.dir, PathMaxLen)
		}
		// Build the path in one allocation; the name is its last element.
		var path string
		if nr.dir == "" {
			path = string(nameBytes)
		} else {
			path = nr.dir + "/" + string(nameBytes)
		}
		name := path[len(path)-len(nameBytes):]
		if err := ValidateFilename(name); err != nil {
			return nil, fmt.Errorf("nar: directory: entry name: %v", err)
		}
		if last := nr.nameStack[len(nr.nameStack)-1]; last >= name {
			return nil, fmt.Errorf("nar: directory: entry name %q >= %q", last, name)
		}
		nr.nameStack[len(nr.nameStack)-1] = name
		if err := nr.expect(NodeToken); err != nil {
			return nil, fmt.Errorf("nar: directory: %w", err)
		}
		hdr := &Header{Path: path}
		if err := nr.node(hdr); err != nil {
			return nil, fmt.Errorf("nar: %w", err)
		}
		return hdr, nil
	default:
		panic("unreachable")
	}
}

// Read reads from the current file in the NAR archive.
// It returns (0, io.EOF) when it reaches the end of that file,
// until [Reader.Next] is called to advance to the next file.
//
// Calling Read on special types like [fs.ModeDir] and [fs.ModeSymlink]
// returns (0, io.EOF).
func (nr *Reader) Read(p []byte) (n int, err error) {
	if nr.state != readerStateFile || nr.remaining <= 0 {
		// Special files or EOF always should report io.EOF,
		// even if there are other errors present.
		return 0, io.EOF
	}
	if nr.err != nil {
		return 0, nr.err
	}
	if int64(len(p)) > nr.remaining {
		p = p[:nr.remaining]
	}
	n, err = nr.r.Read(p)
	nr.off += int64(n)
	nr.remaining -= int64(n)
	if err == io.EOF {
		// Files have a closing parenthesis token,
		// so encountering an EOF from the underlying reader is always unexpected.
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		nr.err = fmt.Errorf("nar: %w", err)
	}
	if nr.remaining <= 0 {
		// If we've hit the regular file's contents boundary,
		// let the Read report success (since we did return all the bytes)
		// but then the next call to Next will fail.
		err = nil
	}
	return n, err
}

func (nr *Reader) node(hdr *Header) error {
	if err := nr.expect("("); err != nil {
		return err
	}
	if err := nr.expect("type"); err != nil {
		return err
	}
	n, err := nr.readSmallString()
	if err != nil {
		return fmt.Errorf("type: %w", err)
	}
	switch string(nr.buf[:n]) {
	case TypeRegular:
		n, err := nr.readSmallString()
		if err != nil {
			return fmt.Errorf("regular: %w", err)
		}
		hdr.Mode = modeRegular
		switch string(nr.buf[:n]) {
		case ExecutableToken:
			hdr.Mode = modeExecutable
			if err := nr.expect(""); err != nil {
				return err
			}
			if err := nr.expect(ContentsToken); err != nil {
				return err
			}
		case ContentsToken:
			// Do nothing.
		default:
			return fmt.Errorf("regular: got %q token (expected %q or %q)", nr.buf[:n], ExecutableToken, ContentsToken)
		}
		unsignedSize, err := nr.readInt()
		if err != nil {
			return err
		}
		if unsignedSize >= 1<<63 {
			return fmt.Errorf("file too large (%d bytes)", unsignedSize)
		}
		hdr.Size = int64(unsignedSize)
		hdr.ContentOffset = nr.off
		nr.state = readerStateFile
		nr.remaining = int64(unsignedSize)
		nr.padding = int8(StringPaddingLength(int(unsignedSize % StringAlign)))
	case TypeDirectory:
		nr.dir = hdr.Path
		hdr.Mode = modeDirectory
		nr.state = readerStateDirectoryStart
		nr.nameStack = append(nr.nameStack, "")
	case TypeSymlink:
		if err := nr.expect(TargetToken); err != nil {
			return fmt.Errorf("symlink: %w", err)
		}
		hdr.ContentOffset = nr.off + 8
		if cap(nr.strBuf) == 0 {
			nr.strBuf = make([]byte, 0, 256)
		}
		target, err := nr.readStringInto(nr.strBuf[:cap(nr.strBuf)], SymlinkTargetMaxLen)
		if target != nil && cap(target) > cap(nr.strBuf) {
			nr.strBuf = target[:0]
		}
		hdr.LinkTarget = string(target)
		if err != nil {
			return fmt.Errorf("symlink target: %w", err)
		}
		if len(target) == 0 {
			// No file system can hold an empty symlink target.
			return errors.New("symlink target empty")
		}
		hdr.Size = int64(len(hdr.LinkTarget))
		hdr.Mode = modeSymlink
		if err := nr.expect(")"); err != nil {
			return err
		}
		if nr.state == readerStateDirectoryStart {
			nr.state = readerStateDirectory
		}
	default:
		return fmt.Errorf("invalid node type %q", nr.buf[:n])
	}
	return nil
}

// verifyEOF consumes a single byte to verify that the reader is at EOF.
// r.err will always be non-nil after verifyEOF returns.
func (nr *Reader) verifyEOF() {
	if nr.allowTrailingData {
		nr.err = io.EOF
		return
	}

	switch _, err := io.ReadFull(nr.r, nr.buf[:1]); err {
	case nil:
		nr.off++
		nr.err = errTrailingData
	case io.EOF:
		nr.err = io.EOF
	default:
		nr.err = fmt.Errorf("nar: at eof: %w", err)
	}
}

func (nr *Reader) read(p []byte) error {
	// Most reads are whole tokens that one Read returns in full,
	// so try that before io.ReadFull's loop.
	n, err := nr.r.Read(p)
	if n < len(p) && (err == nil || err == io.EOF && n > 0) {
		var nn int
		nn, err = io.ReadFull(nr.r, p[n:])
		n += nn
	} else if n == len(p) {
		err = nil
	}
	nr.off += int64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		nr.err = err
		return err
	}
	return nil
}

func (nr *Reader) readInt() (uint64, error) {
	if err := nr.read(nr.buf[:8]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(nr.buf[:8]), nil
}

// readSmallString reads a small string into r.buf,
// returning how many bytes were read.
// Because of the NAR file structure,
// any [io.EOF] is treated as [io.ErrUnexpectedEOF].
func (nr *Reader) readSmallString() (n int, err error) {
	nn, err := nr.readInt()
	if err != nil {
		return 0, err
	}
	if nn > uint64(len(nr.buf)) {
		return 0, fmt.Errorf("got string of length %d (max %d in this context)", nn, len(nr.buf))
	}
	if err := nr.read(nr.buf[:PadStringSize(int(nn))]); err != nil {
		return 0, err
	}
	if !isZero(nr.buf[nn:PadStringSize(int(nn))]) {
		return 0, errNonZeroPadding
	}
	return int(nn), nil
}

var errNonZeroPadding = errors.New("non-zero string padding")

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

// readStringInto reads a string of at most maxLength bytes,
// using buf if it is large enough for the string and its padding.
// It returns the string's bytes, which are only valid until the next read.
func (nr *Reader) readStringInto(buf []byte, maxLength int) ([]byte, error) {
	n, err := nr.readInt()
	if err != nil {
		return nil, err
	}
	if n > uint64(maxLength) {
		return nil, fmt.Errorf("got string of length %d (max %d in this context)", n, maxLength)
	}
	// The string is followed by up to StringAlign-1 bytes of padding.
	// Read it in two parts so buf need only hold the string.
	if int(n) > len(buf) {
		buf = make([]byte, n)
	}
	buf = buf[:n]
	if err := nr.read(buf); err != nil {
		return nil, err
	}
	padding := nr.buf[:StringPaddingLength(int(n))]
	if err := nr.read(padding); err != nil {
		return nil, err
	}
	if !isZero(padding) {
		return nil, errNonZeroPadding
	}
	return buf, nil
}

// lastPath returns the path of the entry most recently read.
func (nr *Reader) lastPath() string {
	if len(nr.nameStack) == 0 {
		return ""
	}
	name := nr.nameStack[len(nr.nameStack)-1]
	if nr.dir == "" {
		return name
	}
	return nr.dir + "/" + name
}

// discard skips n bytes of the underlying reader, returning how many it skipped.
// It uses the reader's own way of skipping if it has one,
// so that skipping file contents need not read them.
func (nr *Reader) discard(n int64) (int64, error) {
	if n == 0 {
		return 0, nil
	}
	switch r := nr.r.(type) {
	case skipper:
		return r.skip(n)
	case *bufio.Reader:
		if n <= math.MaxInt {
			nn, err := r.Discard(int(n))
			return int64(nn), err
		}
	}
	nr.skip = io.LimitedReader{R: nr.r, N: n}
	nn, err := io.Copy(io.Discard, &nr.skip)
	nr.skip.R = nil
	return nn, err
}

// A skipper is a reader that can skip bytes without reading them.
type skipper interface {
	skip(n int64) (int64, error)
}

func (nr *Reader) expect(s string) error {
	n, err := nr.readSmallString()
	if err != nil {
		return err
	}
	// Under gc compiler, string conversion will not allocate.
	// https://github.com/golang/go/wiki/CompilerOptimizations#conversion-for-string-comparison
	if string(nr.buf[:n]) != s {
		return fmt.Errorf("got %q token (expected %q token)", string(nr.buf[:n]), s)
	}
	return nil
}
