package homeseed

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"os"
	"path"
	"strings"
	"syscall"
)

// Owned is a file Tidepool wrote into the home, with the digest of what
// it wrote (Digest).
type Owned struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

// RemoveRequest is the files to remove, and the key of their digests.
type RemoveRequest struct {
	Key   []byte  `json:"key"`
	Files []Owned `json:"files"`
}

// What became of a file Remove was asked for.
const (
	// Removed means the file held what Tidepool wrote and was removed.
	Removed = "removed"
	// Gone means nothing is at the path.
	Gone = "gone"
	// Changed means what is at the path isn't what Tidepool wrote, so
	// it was left: other content, or another kind of file, there or in
	// place of one of its folders.
	Changed = "changed"
	// Unknown means it couldn't be told or the removal failed, so the
	// file may still be there.
	Unknown = "unknown"
)

// Removal is what became of a file, and why when it wasn't removed.
type Removal struct {
	Path   string `json:"path"`
	Status string `json:"status"`
	Reason string `json:"reason,omitempty"`
}

// Digest is the hex HMAC-SHA-256 of content with the key, so that a
// record of what was written says nothing of a value without its key.
func Digest(key, content []byte) string {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// Remove removes from root, the home, each of the request's files that
// still holds what its digest says Tidepool wrote. As Apply, it follows
// no link: a path that is one, or has one among its folders, is left.
// Only a path whose folders could all be read counts as gone.
func Remove(root *os.Root, req RemoveRequest) []Removal {
	out := make([]Removal, 0, len(req.Files))
	for _, f := range req.Files {
		status, why := removeOwned(root, req.Key, f)
		out = append(out, Removal{Path: f.Path, Status: status, Reason: why})
	}
	return out
}

// RemoveDir is Remove in the home at dir, held to what ApplyDir is.
func RemoveDir(dir string, req RemoveRequest) ([]Removal, error) {
	root, err := openOwned(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return Remove(root, req), nil
}

func removeOwned(root *os.Root, key []byte, o Owned) (status, why string) {
	if err := CheckPath(o.Path); err != nil {
		return Unknown, "the path " + err.Error()
	}
	a := applier{root: root}
	cur := ""
	if parent := path.Dir(o.Path); parent != "." {
		for part := range strings.SplitSeq(parent, "/") {
			cur = path.Join(cur, part)
			k, err := a.kindOf(cur)
			switch {
			case err != nil:
				return Unknown, "reading " + cur + ": " + err.Error()
			case k == kindMissing:
				return Gone, ""
			case k == kindLink:
				return Changed, cur + " is a symbolic link, which isn't followed"
			case k != kindDir:
				return Changed, cur + " isn't a directory"
			}
		}
	}
	k, err := a.kindOf(o.Path)
	switch {
	case err != nil:
		return Unknown, skipReason(k, err)
	case k == kindMissing:
		return Gone, ""
	case k != kindFile:
		return Changed, skipReason(k, nil)
	}
	// Not blocking: a pipe put in the file's place never holds it up.
	f, err := root.OpenFile(o.Path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return Unknown, "reading it: " + err.Error()
	}
	defer func() { _ = f.Close() }()
	read, err := f.Stat()
	if err != nil {
		return Unknown, "reading it: " + err.Error()
	}
	h := hmac.New(sha256.New, key)
	if _, err := io.Copy(h, f); err != nil {
		return Unknown, "reading it: " + err.Error()
	}
	if !hmac.Equal([]byte(hex.EncodeToString(h.Sum(nil))), []byte(o.Digest)) {
		return Changed, "it changed since Tidepool wrote it"
	}
	// The file at the path is still the one that was read, unchanged.
	if now, err := root.Lstat(o.Path); err != nil || !os.SameFile(read, now) || now.Size() != read.Size() || !now.ModTime().Equal(read.ModTime()) {
		return Unknown, "it changed while it was read"
	}
	if err := root.Remove(o.Path); err != nil {
		return Unknown, "removing it: " + err.Error()
	}
	return Removed, ""
}
