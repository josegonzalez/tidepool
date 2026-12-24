package homesync

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/objstore"
)

// Keys under a home's prefix.
const (
	// ManifestKey is the home's manifest.
	ManifestKey = "manifest.json"
	// BlobsPrefix holds the home's file contents, by SHA-256.
	BlobsPrefix = "blobs/"
)

var hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// BlobKey is the key of the blob with the hex SHA-256 hash.
func BlobKey(hash string) string { return BlobsPrefix + hash }

// Prefix is the object storage prefix of the user's home, under the
// configured base prefix: <base>/homes/<user id>/.
func Prefix(base, userID string) string {
	base = strings.Trim(base, "/")
	if base != "" {
		base += "/"
	}
	return base + "homes/" + userID + "/"
}

// CheckOp checks an operation a Broker is asked to presign, by its key
// relative to the home's prefix: the manifest (GET, HEAD or PUT), a blob
// (GET, HEAD, PUT or DELETE) or the blobs' listing (LIST of BlobsPrefix).
// The manifest is never deleted, only replaced.
func CheckOp(op Op) error {
	switch {
	case op.Op == objstore.OpList:
		if op.Key != BlobsPrefix {
			return fmt.Errorf("a listing is of %q only", BlobsPrefix)
		}
	case op.Key == ManifestKey:
		if op.Op != objstore.OpGet && op.Op != objstore.OpHead && op.Op != objstore.OpPut {
			return fmt.Errorf("the manifest can't take %s", op.Op)
		}
	case strings.HasPrefix(op.Key, BlobsPrefix) && hashRE.MatchString(strings.TrimPrefix(op.Key, BlobsPrefix)):
		if op.Op != objstore.OpGet && op.Op != objstore.OpHead && op.Op != objstore.OpPut && op.Op != objstore.OpDelete {
			return fmt.Errorf("a blob can't take %s", op.Op)
		}
	default:
		return fmt.Errorf("%q isn't a key of a home", op.Key)
	}
	if op.Op == objstore.OpPut && (op.Size < 0 || op.Size > MaxObject) {
		return fmt.Errorf("a PUT's size must be from 0 to %d", int64(MaxObject))
	}
	if op.HomeBytes < 0 {
		return errors.New("home_bytes can't be negative")
	}
	return nil
}

// Writes reports whether op changes the home: PUT or DELETE.
func (op Op) Writes() bool { return op.Op == objstore.OpPut || op.Op == objstore.OpDelete }

// MaxObject is the largest object one PUT can store (S3's limit): a
// larger file isn't pushed, and the push says so.
const MaxObject = 5 << 30

// Entry types.
const (
	TypeDir     = "dir"
	TypeFile    = "file"
	TypeSymlink = "symlink"
)

// Entry is one path of a home.
type Entry struct {
	// Path is clean, slash-separated and relative to the home.
	Path string `json:"path"`
	Type string `json:"type"`
	// Mode is the permission bits.
	Mode uint32 `json:"mode"`
	// MTime is the modification time in Unix nanoseconds.
	MTime int64  `json:"mtime"`
	Size  int64  `json:"size,omitempty"`
	Hash  string `json:"hash,omitempty"`
	// Target is a link's target, as written.
	Target string `json:"target,omitempty"`
}

// ManifestVersion is the manifest format's version.
const ManifestVersion = 1

// Manifest is a home as pushed.
type Manifest struct {
	Version int `json:"version"`
	// VMID is the server that pushed it, and PushedAt when.
	VMID     string    `json:"vm_id,omitempty"`
	PushedAt time.Time `json:"pushed_at"`
	Entries  []Entry   `json:"entries"`
}

// MaxManifest bounds a manifest's encoding.
const MaxManifest = 256 << 20

// MaxEntries bounds a manifest's entries.
const MaxEntries = 1_000_000

// ReadManifest reads and checks a manifest.
func ReadManifest(r io.Reader) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(io.LimitReader(r, MaxManifest))
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("homesync: reading the manifest: %w", err)
	}
	if err := m.Check(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Check checks a manifest: its version, and that each path is clean,
// relative, unique and not under a link, with a known type and a blob
// for each file.
func (m Manifest) Check() error {
	if m.Version != ManifestVersion {
		return fmt.Errorf("homesync: the manifest's version %d isn't %d", m.Version, ManifestVersion)
	}
	if len(m.Entries) > MaxEntries {
		return fmt.Errorf("homesync: the manifest has more than %d entries", MaxEntries)
	}
	types := make(map[string]string, len(m.Entries))
	for _, e := range m.Entries {
		if e.Path == "" || path.Clean(e.Path) != e.Path || path.IsAbs(e.Path) || e.Path == "." ||
			e.Path == ".." || strings.HasPrefix(e.Path, "../") || strings.ContainsAny(e.Path, "\x00") {
			return fmt.Errorf("homesync: the manifest's path %q isn't clean and relative", e.Path)
		}
		if _, dup := types[e.Path]; dup {
			return fmt.Errorf("homesync: the manifest names %q twice", e.Path)
		}
		switch e.Type {
		case TypeDir:
		case TypeFile:
			if !hashRE.MatchString(e.Hash) || e.Size < 0 {
				return fmt.Errorf("homesync: the manifest's file %q has no blob", e.Path)
			}
		case TypeSymlink:
			if e.Target == "" || strings.ContainsAny(e.Target, "\x00") {
				return fmt.Errorf("homesync: the manifest's link %q has no target", e.Path)
			}
		default:
			return fmt.Errorf("homesync: the manifest's %q has the unknown type %q", e.Path, e.Type)
		}
		types[e.Path] = e.Type
	}
	for _, e := range m.Entries {
		for dir := path.Dir(e.Path); dir != "."; dir = path.Dir(dir) {
			if t, ok := types[dir]; ok && t != TypeDir {
				return fmt.Errorf("homesync: the manifest's %q is under %q, which isn't a directory", e.Path, dir)
			}
		}
	}
	return nil
}

// Sort sorts the entries by path, so a directory comes before what is in
// it.
func (m *Manifest) Sort() {
	sort.Slice(m.Entries, func(i, j int) bool { return m.Entries[i].Path < m.Entries[j].Path })
}

// Bytes is the total size of the manifest's distinct blobs.
func (m Manifest) Bytes() int64 {
	var n int64
	seen := map[string]bool{}
	for _, e := range m.Entries {
		if e.Type == TypeFile && !seen[e.Hash] {
			seen[e.Hash] = true
			n += e.Size
		}
	}
	return n
}

// Hashes are the manifest's blobs.
func (m Manifest) Hashes() map[string]int64 {
	out := map[string]int64{}
	for _, e := range m.Entries {
		if e.Type == TypeFile {
			out[e.Hash] = e.Size
		}
	}
	return out
}

// errNoManifest means the home has no manifest: it was never pushed.
var errNoManifest = errors.New("homesync: the home has no manifest")
