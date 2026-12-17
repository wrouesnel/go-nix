/*
Package nar implements access to Nix Archive (NAR) files.

Nix Archive is a file format for storing a directory or a single file
in a binary reproducible format. This is the format that is being used to
pack and distribute Nix build results. It doesn't store any timestamps or
similar fields available in conventional filesystems. .nar files can be read
and written in a streaming manner.
*/
package nar

import (
	"fmt"
	"io/fs"
	"strings"
	"time"
)

// Extension is the file extension for a file containing a Nix Archive.
const Extension = ".nar"

// MIMEType is the MIME content type for a Nix Archive file.
const MIMEType = "application/x-nix-nar"

// A Header represents a single header in a NAR archive.
// Some fields may not be populated.
type Header struct {
	// Path is a UTF-8 encoded, unrooted, slash-separated sequence of path elements,
	// like "x/y/z".
	// Path will not contain elements that are "." or ".." or the empty string,
	// except for the special case that the root of the archive is the empty string.
	Path string
	// Mode is the type of the file system object.
	// During writing, the permission bits are ignored
	// except the owner's executable bit (0o100) for a regular file:
	// as in Nix, the file is marked as executable if it is set.
	Mode fs.FileMode
	// Size is the size of a regular file in bytes
	// or the length of LinkTarget for a symlink.
	//
	// [Writer.WriteHeader] will only use this field for regular files.
	Size int64
	// LinkTarget is the target of a symlink.
	LinkTarget string
	// ContentOffset is the position in the NAR file
	// (in bytes from the beginning of the NAR file)
	// where a regular file's data begins
	// or a symlink's target begins.
	// The following Size bytes in the file are the regular file's content
	// or the symlink's target.
	//
	// [Writer.WriteHeader] ignores this field's value and sets it.
	ContentOffset int64
}

// Modes returned from parsing,
// set with representative permission bits.
const (
	modeRegular    fs.FileMode = 0o444
	modeExecutable fs.FileMode = 0o555
	modeDirectory  fs.FileMode = fs.ModeDir | 0o555
	modeSymlink    fs.FileMode = fs.ModeSymlink | 0o777
)

// FileInfo returns an fs.FileInfo for the Header.
func (h *Header) FileInfo() fs.FileInfo {
	return headerFileInfo{h}
}

type headerFileInfo struct {
	h *Header
}

func (fi headerFileInfo) Mode() fs.FileMode  { return fi.h.Mode }
func (fi headerFileInfo) Size() int64        { return fi.h.Size }
func (fi headerFileInfo) IsDir() bool        { return fi.h.Mode.IsDir() }
func (fi headerFileInfo) ModTime() time.Time { return time.Unix(0, 0) }
func (fi headerFileInfo) Sys() any           { return fi.h }

func (fi headerFileInfo) Name() string {
	if fi.h.Path == "" {
		return ""
	}
	// A valid header path (see ValidatePath) has no trailing slash,
	// so its name follows the last slash.
	return fi.h.Path[strings.LastIndexByte(fi.h.Path, '/')+1:]
}

// Tokens
const (
	Magic = "nix-archive-1"

	TypeRegular   = "regular"
	TypeDirectory = "directory"
	TypeSymlink   = "symlink"

	TypeToken = "type"

	ExecutableToken = "executable"
	ContentsToken   = "contents"
	TargetToken     = "target"

	EntryToken = "entry"
	NameToken  = "name"
	NodeToken  = "node"
)

// Limits on the lengths of names, symlink targets and paths in a NAR.
// They are Linux's limits, so a NAR within them can be unpacked there.
// Readers and writers enforce them, which also bounds the memory used
// to hold the paths of a hostile, deeply nested archive.
const (
	EntryNameMaxLen     = 255
	SymlinkTargetMaxLen = 4095
	// PathMaxLen is the longest path, such as "a/b/c", inside a NAR.
	PathMaxLen = 4095
)

const StringAlign = 8

// PadStringSize returns the smallest integer >= n
// that is evenly divisible by [stringAlign].
func PadStringSize(n int) int {
	return (n + StringAlign - 1) &^ (StringAlign - 1)
}

// StringPaddingLength returns the difference between
// the result of [padStringSize] of n
// and the n.
func StringPaddingLength(n int) int {
	return (^n + 1) & (StringAlign - 1)
}

func ValidateFilename(name string) error {
	if name == "" {
		return fmt.Errorf("empty filename")
	}
	if len(name) > EntryNameMaxLen {
		return fmt.Errorf("filename longer than %d characters", EntryNameMaxLen)
	}
	if name == "." || name == ".." {
		return fmt.Errorf("filename %q is reserved", name)
	}
	if i := strings.IndexAny(name, "\x00/"); i != -1 {
		return fmt.Errorf("%q not allowed in filename", name[i])
	}
	return nil
}
