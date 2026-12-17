package nix

import (
	"fmt"
	"os"
	slashpath "path"
	"path/filepath"
	"strings"

	"github.com/wrouesnel/go-nix/nixbase32"
)

// StoreDirectory is the absolute path of a Nix store in the local filesystem.
type StoreDirectory string

// DefaultStoreDirectory is the default Nix store directory.
const DefaultStoreDirectory StoreDirectory = "/nix/store"

// CleanStoreDirectory cleans an absolute slash-separated path as a [StoreDirectory].
// It returns an error if the path is not absolute.
func CleanStoreDirectory(path string) (StoreDirectory, error) {
	if !slashpath.IsAbs(path) {
		return "", fmt.Errorf("store directory %q is not absolute", path)
	}
	return StoreDirectory(slashpath.Clean(path)), nil
}

// StoreDirectoryFromEnvironment returns the Nix store directory in use
// based on the NIX_STORE_DIR environment variable,
// falling back to [DefaultStoreDirectory] if not set.
func StoreDirectoryFromEnvironment() (StoreDirectory, error) {
	dir := os.Getenv("NIX_STORE_DIR")
	if dir == "" {
		return DefaultStoreDirectory, nil
	}
	if !filepath.IsAbs(dir) {
		return "", fmt.Errorf("find nix store directory: %q is not absolute", dir)
	}
	return StoreDirectory(filepath.Clean(dir)), nil
}

// Object returns the store path for the given store object name.
func (dir StoreDirectory) Object(name string) (StorePath, error) {
	var joined string
	if isCleanAbs(string(dir)) && dir != "/" {
		joined = string(dir) + "/" + name
	} else {
		joined = dir.Join(name)
	}
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return "", fmt.Errorf("parse nix store path %s: invalid object name %q", joined, name)
	}
	storePath, err := ParseStorePath(joined)
	if err != nil {
		return "", err
	}
	return storePath, nil
}

// Join joins any number of path elements to the store directory
// separated by slashes.
func (dir StoreDirectory) Join(elem ...string) string {
	return slashpath.Join(append([]string{string(dir)}, elem...)...)
}

// ParsePath verifies that a given absolute slash-separated path
// begins with the store directory
// and names either a store object or a file inside a store object.
// On success, it returns the store object's name
// and the relative path inside the store object, if any.
func (dir StoreDirectory) ParsePath(path string) (storePath StorePath, sub string, err error) {
	if !slashpath.IsAbs(string(dir)) {
		return "", "", fmt.Errorf("parse nix store path %s: directory %s not absolute", path, dir)
	}
	if !slashpath.IsAbs(path) {
		return "", "", fmt.Errorf("parse nix store path %s: not absolute", path)
	}
	cleaned := slashpath.Clean(path)
	dirPrefix := slashpath.Clean(string(dir))
	if dirPrefix != "/" {
		dirPrefix += "/"
	}
	tail, ok := cutPrefix(cleaned, dirPrefix)
	if !ok {
		return "", "", fmt.Errorf("parse nix store path %s: outside %s", path, dir)
	}
	childName, sub, _ := strings.Cut(tail, "/")
	storePath, err = ParseStorePath(cleaned[:len(dirPrefix)+len(childName)])
	if err != nil {
		return "", "", err
	}
	return storePath, sub, nil
}

// StorePath is a Nix [store path]:
// the absolute path of a Nix [store object] in the filesystem.
// For example: "/nix/store/s66mzxpvicwk07gjbjfw9izjfa797vsw-hello-2.12.1".
//
// [store object]: https://nixos.org/manual/nix/stable/glossary.html#gloss-store-object
// [store path]: https://nixos.org/manual/nix/stable/glossary.html#gloss-store-path
type StorePath string

const (
	objectNameDigestLength = 32
	maxObjectNameLength    = objectNameDigestLength + 1 + 211
)

// ParseStorePath parses an absolute slash-separated path as a [store path]
// (i.e. an immediate child of a Nix store directory).
// The path is cleaned first, as [path.Clean] does,
// and may be in any store directory:
// use [StorePath.Dir] to check which.
//
// [store path]: https://nixos.org/manual/nix/stable/glossary.html#gloss-store-path
func ParseStorePath(path string) (StorePath, error) {
	if !slashpath.IsAbs(path) {
		return "", fmt.Errorf("parse nix store path %s: not absolute", path)
	}
	cleaned := path
	if !isCleanAbs(path) {
		cleaned = slashpath.Clean(path)
	}
	base := cleaned[strings.LastIndexByte(cleaned, '/')+1:]
	if len(base) < objectNameDigestLength+len("-")+1 {
		return "", fmt.Errorf("parse nix store path %s: %q is too short", path, base)
	}
	if len(base) > maxObjectNameLength {
		return "", fmt.Errorf("parse nix store path %s: %q is too long", path, base)
	}
	// The digest's alphabet is a subset of the name characters,
	// so checking the digest and then the name checks every character.
	if err := nixbase32.ValidateString(base[:objectNameDigestLength]); err != nil {
		return "", fmt.Errorf("parse nix store path %s: %v", path, err)
	}
	if base[objectNameDigestLength] != '-' {
		return "", fmt.Errorf("parse nix store path %s: digest not separated by dash", path)
	}
	for i := objectNameDigestLength + 1; i < len(base); i++ {
		if !isNameChar(base[i]) {
			return "", fmt.Errorf("parse nix store path %s: %q contains illegal character %q", path, base, base[i])
		}
	}
	// Like Nix's checkName, reject names whose first dash-separated
	// component is "." or "..".
	if name := base[objectNameDigestLength+1:]; name == "." || name == ".." ||
		strings.HasPrefix(name, ".-") || strings.HasPrefix(name, "..-") {
		return "", fmt.Errorf("parse nix store path %s: invalid name %q", path, name)
	}
	return StorePath(cleaned), nil
}

// Dir returns the path's directory.
func (path StorePath) Dir() StoreDirectory {
	if path == "" {
		return ""
	}
	// A StorePath is clean, so its directory is everything before the last slash.
	i := strings.LastIndexByte(string(path), '/')
	if i <= 0 {
		return "/"
	}
	return StoreDirectory(path[:i])
}

// Base returns the last element of the path.
func (path StorePath) Base() string {
	if path == "" {
		return ""
	}
	// A StorePath is clean, so its name is everything after the last slash.
	return string(path[strings.LastIndexByte(string(path), '/')+1:])
}

// IsDerivation reports whether the name ends in ".drv".
func (path StorePath) IsDerivation() bool {
	return strings.HasSuffix(string(path), ".drv")
}

// Digest returns the digest part of the name.
func (path StorePath) Digest() string {
	base := path.Base()
	if len(base) < objectNameDigestLength {
		return ""
	}
	return string(base[:objectNameDigestLength])
}

// Name returns the part of the name after the digest.
func (path StorePath) Name() string {
	base := path.Base()
	if len(base) <= objectNameDigestLength+len("-") {
		return ""
	}
	return string(base[objectNameDigestLength+len("-"):])
}

// MarshalText returns a byte slice of the path
// or an error if it's empty.
func (path StorePath) MarshalText() ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("marshal nix store path: empty")
	}
	return []byte(path), nil
}

// UnmarshalText validates and cleans the path in the same way as [ParseStorePath]
// and stores it into *path. On error, *path is unchanged.
func (path *StorePath) UnmarshalText(data []byte) error {
	parsed, err := ParseStorePath(string(data))
	if err != nil {
		return err
	}
	*path = parsed
	return nil
}

// isCleanAbs reports whether path is an absolute path
// that [path.Clean] would return unchanged.
func isCleanAbs(path string) bool {
	if len(path) == 0 || path[0] != '/' {
		return false
	}
	if len(path) == 1 {
		return true
	}
	// Check each element after a slash: it must not be empty, "." or "..".
	for i := 0; ; {
		rest := path[i+1:]
		if rest == "" || rest[0] == '/' {
			return false
		}
		if rest[0] == '.' && (len(rest) == 1 || rest[1] == '/' ||
			rest[1] == '.' && (len(rest) == 2 || rest[2] == '/')) {
			return false
		}
		j := strings.IndexByte(rest, '/')
		if j < 0 {
			return true
		}
		i += 1 + j
	}
}

func cutPrefix(s, prefix string) (after string, found bool) {
	if !strings.HasPrefix(s, prefix) {
		return s, false
	}
	return s[len(prefix):], true
}

// nameChars marks the bytes allowed in a store object name.
var nameChars = func() (t [256]bool) {
	for c := 0; c < len(t); c++ {
		t[c] = 'a' <= c && c <= 'z' ||
			'A' <= c && c <= 'Z' ||
			'0' <= c && c <= '9' ||
			c == '+' || c == '-' || c == '.' || c == '_' || c == '?' || c == '='
	}
	return t
}()

func isNameChar(c byte) bool {
	return nameChars[c]
}

// inDir reports whether the store path is an object in dir.
// It is equivalent to path.Dir() == dir, without searching path.
func (path StorePath) inDir(dir StoreDirectory) bool {
	if dir == "/" {
		return len(path) > 1 && path[0] == '/' && strings.LastIndexByte(string(path), '/') == 0
	}
	// A store path's object name has no slash,
	// so its directory ends at the slash after dir.
	return len(path) > len(dir) && path[len(dir)] == '/' && string(path[:len(dir)]) == string(dir) &&
		strings.IndexByte(string(path[len(dir)+1:]), '/') < 0
}
