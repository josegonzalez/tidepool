package homeseed

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRemove: a file goes only while it holds what the digest says,
// through folders that are folders, and only what is surely gone or
// surely something else is told from what can't be told.
func TestRemove(t *testing.T) {
	t.Parallel()
	home, root := openHome(t)
	elsewhere := t.TempDir()
	const ours = "value"
	put := func(p, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range []string{"a/ours", "a/unreadable", "dots/aws/creds", "file", "folder/x", "closed/x", "fixed/x"} {
		put(filepath.Join(home, p), ours)
	}
	put(filepath.Join(home, "a/edited"), ours+"\n")
	put(filepath.Join(elsewhere, "creds"), ours)
	for p, target := range map[string]string{"aws": "dots/aws", "out": elsewhere, "linked": "file"} {
		if err := os.Symlink(target, filepath.Join(home, p)); err != nil {
			t.Fatal(err)
		}
	}
	for p, mode := range map[string]os.FileMode{"a/unreadable": 0, "closed": 0, "fixed": 0o500} {
		if err := os.Chmod(filepath.Join(home, p), mode); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(home, p), 0o700) })
	}
	key := []byte("key")
	// The reasons are how the actual ones start.
	want := []Removal{
		{"a/ours", Removed, ""},
		{"a/edited", Changed, "it changed since Tidepool wrote it"},
		{"a/none", Gone, ""},
		{"none/x", Gone, ""},
		{"aws/creds", Changed, "aws is a symbolic link, which isn't followed"},
		{"out/creds", Changed, "out is a symbolic link, which isn't followed"},
		{"linked", Changed, "it is a symbolic link, which isn't followed"},
		{"folder", Changed, "it is a directory"},
		{"file/x", Changed, "file isn't a directory"},
		{"../outside", Unknown, "the path "},
	}
	if os.Geteuid() != 0 {
		want = append(want, Removal{"a/unreadable", Unknown, "reading it: "}, Removal{"closed/x", Unknown, "reading it: "},
			Removal{"closed/y/x", Unknown, "reading closed/y: "}, Removal{"fixed/x", Unknown, "removing it: "})
	}
	req := RemoveRequest{Key: key}
	for _, w := range want {
		req.Files = append(req.Files, Owned{Path: w.Path, Digest: Digest(key, []byte(ours))})
	}
	for i, got := range Remove(root, req) {
		w := want[i]
		if got.Path != w.Path || got.Status != w.Status || !strings.HasPrefix(got.Reason, w.Reason) || (w.Reason == "") != (got.Reason == "") {
			t.Errorf("got %+v, want %+v", got, w)
		}
	}
	if _, err := os.Lstat(filepath.Join(home, "a/ours")); !os.IsNotExist(err) {
		t.Errorf("a/ours is still there: %v", err)
	}
	for _, p := range []string{"a/edited", "dots/aws/creds", "file", "folder/x", "linked"} {
		if _, err := os.Lstat(filepath.Join(home, p)); err != nil {
			t.Errorf("%s went: %v", p, err)
		}
	}
	if readFile(t, filepath.Join(elsewhere, "creds")) != ours {
		t.Error("a file outside the home went")
	}
	// Another key's digest matches nothing.
	if got := Remove(root, RemoveRequest{Key: []byte("other"), Files: []Owned{{"file", Digest(key, []byte(ours))}}}); got[0].Status != Changed {
		t.Errorf("another key = %+v", got)
	}
	// RemoveDir takes only a home of the user's.
	req.Files = []Owned{{"file", Digest(key, []byte(ours))}}
	if got, err := RemoveDir(home, req); err != nil || got[0].Status != Removed {
		t.Errorf("RemoveDir = %+v, %v", got, err)
	}
	if _, err := RemoveDir(filepath.Join(home, "none"), req); err == nil {
		t.Error("a home that isn't there worked")
	}
}
