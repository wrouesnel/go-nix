package nar

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math"
	slashpath "path"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ListingExtension is the file extension for a file containing NAR listing JSON.
const ListingExtension = ".ls"

// ListingMIMEType is the MIME content type for a .ls file.
const ListingMIMEType = "application/json"

// Listing is the parsed representation of a ".ls" file,
// an index of a NAR file.
type Listing struct {
	Root ListingNode
}

// List indexes a NAR file.
// It reads r to the end, buffering its reads,
// and if r is an [io.Seeker], it seeks past file contents instead of reading them.
func List(r io.Reader) (*Listing, error) {
	nr := NewReader(newListReader(r))
	ls := new(Listing)
	for {
		hdr, err := nr.Next()
		if err == io.EOF {
			return ls, nil
		}
		if err != nil {
			return ls, fmt.Errorf("index nar: %w", err)
		}

		if hdr.Path == "" {
			ls.Root.Header = *hdr
		} else {
			parent, name := slashpath.Split(hdr.Path)
			parent = strings.TrimSuffix(parent, "/")
			curr := ls.lookup(parent)
			if curr.Entries == nil {
				curr.Entries = make(map[string]*ListingNode)
			}
			// Keep only the name, copied so that it does not hold on to
			// the full path: see [ListingNode].
			name = strings.Clone(name)
			node := &ListingNode{Header: *hdr}
			node.Path = name
			curr.Entries[name] = node
		}
	}
}

// lookup returns the node for the given path or nil if not found.
// The path is assumed to be an unrooted, slash-separated sequence of path elements,
// like "x/y/z".
// Path should not contain elements that are "." or ".." or the empty string,
// except for the special case that the root of the archive is the empty string.
func (ls *Listing) lookup(path string) *ListingNode {
	curr := &ls.Root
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
			return nil
		}
		curr = next
		path = path[end:]
	}
	return curr
}

// MarshalJSON encodes a listing to JSON.
func (ls *Listing) MarshalJSON() ([]byte, error) {
	var buf []byte
	var err error
	buf = append(buf, `{"version":1,"root":`...)
	buf, err = ls.Root.marshal(buf)
	if err != nil {
		return nil, err
	}
	buf = append(buf, `}`...)
	return buf, nil
}

// UnmarshalJSON decodes a listing from JSON.
// On error, ls is unchanged.
func (ls *Listing) UnmarshalJSON(data []byte) error {
	var doc struct {
		Version *int             `json:"version"`
		Root    *listingNodeJSON `json:"root"`
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("unmarshal nar listing: %w", err)
	}
	if len(bytes.TrimSpace(data[dec.InputOffset():])) > 0 {
		return fmt.Errorf("unmarshal nar listing: data after listing")
	}
	if doc.Version == nil {
		return fmt.Errorf("unmarshal nar listing: version missing")
	}
	if *doc.Version != 1 {
		return fmt.Errorf("unmarshal nar listing: unsupported version %d", *doc.Version)
	}
	if doc.Root == nil {
		return fmt.Errorf("unmarshal nar listing: missing root")
	}
	var root ListingNode
	if err := root.fromJSON("", 0, doc.Root); err != nil {
		return fmt.Errorf("unmarshal nar listing: %v", err)
	}
	ls.Root = root
	return nil
}

// listingNodeJSON is a node of the listing JSON.
// Pointers tell fields that are absent from zero values.
type listingNodeJSON struct {
	Type       string                      `json:"type"`
	Size       *int64                      `json:"size"`
	Executable *bool                       `json:"executable"`
	NAROffset  *int64                      `json:"narOffset"`
	Target     *string                     `json:"target"`
	Entries    map[string]*listingNodeJSON `json:"entries"`
}

// ListingNode is an entry in a [Listing].
//
// Its Header's Path is the entry's name in its parent directory
// (empty for the root), not its full path as [Reader] returns it.
// Full paths would make a listing's memory grow with the depth of the tree
// as well as the number of entries, far beyond the size of the NAR:
// as it is, a listing's memory is proportional to the NAR's size.
type ListingNode struct {
	Header
	Entries map[string]*ListingNode
}

func (node *ListingNode) marshal(dst []byte) ([]byte, error) {
	dst = append(dst, `{"type":"`...)
	switch node.Mode.Type() {
	case 0:
		dst = append(dst, TypeRegular...)
		dst = append(dst, `","executable":`...)
		if node.Mode&0o111 != 0 {
			dst = append(dst, "true"...)
		} else {
			dst = append(dst, "false"...)
		}
		dst = append(dst, `,"size":`...)
		dst = strconv.AppendInt(dst, node.Size, 10)
		dst = append(dst, `,"narOffset":`...)
		dst = strconv.AppendInt(dst, node.ContentOffset, 10)
	case fs.ModeDir:
		dst = append(dst, TypeDirectory...)
		dst = append(dst, `","entries":{`...)
		names := make([]string, 0, len(node.Entries))
		for name := range node.Entries {
			names = append(names, name)
		}
		sort.Strings(names)
		for i, name := range names {
			if i > 0 {
				dst = append(dst, ',')
			}
			if !utf8.ValidString(name) {
				// JSON would replace the invalid bytes, naming another file.
				return nil, fmt.Errorf("marshal nar listing: entry name %q is not UTF-8", name)
			}
			dst = appendJSONString(dst, name)
			dst = append(dst, ':')
			child := node.Entries[name]
			if child == nil {
				return nil, fmt.Errorf("marshal nar listing: entry %q is nil", name)
			}
			var err error
			dst, err = child.marshal(dst)
			if err != nil {
				return nil, err
			}
		}
		dst = append(dst, '}')
	case fs.ModeSymlink:
		dst = append(dst, TypeSymlink...)
		dst = append(dst, `","target":`...)
		if node.LinkTarget == "" {
			return dst, fmt.Errorf("marshal nar listing: symlink target empty")
		}
		if !utf8.ValidString(node.LinkTarget) {
			return dst, fmt.Errorf("marshal nar listing: symlink target %q is not UTF-8", node.LinkTarget)
		}
		dst = appendJSONString(dst, node.LinkTarget)
	default:
		return dst, fmt.Errorf("marshal nar listing: unknown type %v", node.Mode)
	}
	dst = append(dst, '}')
	return dst, nil
}

// fromJSON fills in node, named name, from its JSON.
// pathLen is the length of its full path in the NAR.
func (node *ListingNode) fromJSON(name string, pathLen int, j *listingNodeJSON) error {
	if j == nil {
		return fmt.Errorf("null node")
	}
	node.Path = name
	switch j.Type {
	case TypeRegular:
		node.Mode = modeRegular
		if j.Executable != nil && *j.Executable {
			node.Mode = modeExecutable
		}
		if j.Size != nil {
			if *j.Size < 0 {
				return fmt.Errorf("negative size")
			}
			node.Size = *j.Size
		}
		if j.NAROffset != nil {
			if *j.NAROffset < 0 {
				return fmt.Errorf("negative content offset")
			}
			node.ContentOffset = *j.NAROffset
		}
	case TypeDirectory:
		node.Mode = modeDirectory
	case TypeSymlink:
		node.Mode = modeSymlink
		if j.Target == nil || *j.Target == "" {
			return fmt.Errorf("symlink target not set")
		}
		node.LinkTarget = *j.Target
	case "":
		return fmt.Errorf("missing type")
	default:
		return fmt.Errorf("type: unknown type %q", j.Type)
	}
	if node.Mode.Type() != 0 {
		switch {
		case j.Size != nil:
			return fmt.Errorf("size set on %s", j.Type)
		case j.Executable != nil:
			return fmt.Errorf("executable set on %s", j.Type)
		case j.NAROffset != nil:
			return fmt.Errorf("narOffset set on %s", j.Type)
		}
	}
	if j.Target != nil && node.Mode.Type() != fs.ModeSymlink {
		return fmt.Errorf("target set on %s", j.Type)
	}
	if j.Entries != nil {
		if node.Mode.Type() != fs.ModeDir {
			return fmt.Errorf("entries set on %s", j.Type)
		}
		node.Entries = make(map[string]*ListingNode, len(j.Entries))
		for name, child := range j.Entries {
			if err := ValidateFilename(name); err != nil {
				return fmt.Errorf("entries: %v", err)
			}
			childLen := len(name)
			if pathLen > 0 {
				childLen += pathLen + len("/")
			}
			if childLen > PathMaxLen {
				return fmt.Errorf("path of %q longer than %d bytes", name, PathMaxLen)
			}
			newNode := new(ListingNode)
			if err := newNode.fromJSON(name, childLen, child); err != nil {
				if pe, ok := err.(*listingPathError); ok {
					pe.path = name + "/" + pe.path
					return pe
				}
				return &listingPathError{name, err}
			}
			node.Entries[name] = newNode
		}
	}
	return nil
}

// listingPathError is an error in the listing JSON of the entry at path.
// fromJSON builds the path as the error returns up the tree,
// so that a valid listing never needs full paths.
type listingPathError struct {
	path string
	err  error
}

func (e *listingPathError) Error() string { return e.path + ": " + e.err.Error() }

// appendJSONString appends s as a JSON string, exactly as [json.Marshal] encodes it.
func appendJSONString(dst []byte, s string) []byte {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c >= 0x80 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			// Needs escaping, or is not ASCII: let encoding/json handle it.
			js, _ := json.Marshal(s) // Marshaling a string cannot fail.
			return append(dst, js...)
		}
	}
	dst = append(dst, '"')
	dst = append(dst, s...)
	return append(dst, '"')
}

// listReader buffers reads for List and skips by seeking where it can.
type listReader struct {
	br *bufio.Reader
	r  io.Reader
	// seeker is r as an io.Seeker, or nil if it cannot seek.
	seeker io.Seeker
}

// minSeekSkip is the smallest skip, beyond the buffered data,
// done by seeking instead of reading.
const minSeekSkip = 64 << 10

func newListReader(r io.Reader) io.Reader {
	switch r.(type) {
	case *bytes.Reader, *strings.Reader:
		// Reading from memory needs no buffer.
		return r
	}
	lr := &listReader{br: bufio.NewReaderSize(r, 32<<10), r: r}
	lr.seeker, _ = r.(io.Seeker)
	return lr
}

func (lr *listReader) Read(p []byte) (int, error) {
	return lr.br.Read(p)
}

func (lr *listReader) skip(n int64) (int64, error) {
	buffered := int64(lr.br.Buffered())
	if lr.seeker == nil || n-buffered < minSeekSkip {
		var skipped int64
		for skipped < n {
			// Discard takes an int, which may be 32 bits.
			nn, err := lr.br.Discard(int(min(n-skipped, math.MaxInt32)))
			skipped += int64(nn)
			if err != nil {
				return skipped, err
			}
		}
		return skipped, nil
	}
	lr.br.Discard(int(buffered)) // Discarding buffered data cannot fail.
	if _, err := lr.seeker.Seek(n-buffered, io.SeekCurrent); err != nil {
		// The reader cannot seek after all (a pipe, say). Read instead.
		lr.seeker = nil
		lr.br.Reset(lr.r)
		nn, err := lr.skip(n - buffered)
		return buffered + nn, err
	}
	lr.br.Reset(lr.r)
	return n, nil
}
