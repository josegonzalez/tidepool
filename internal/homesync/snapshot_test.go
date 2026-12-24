package homesync_test

import (
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
)

func TestSnapshotKeys(t *testing.T) {
	t.Parallel()
	if got := homesync.SnapshotPrefix("/base/", "u1"); got != "base/home-snapshots/u1/" {
		t.Errorf("SnapshotPrefix = %q", got)
	}
	if got := homesync.SnapshotPrefix("", "u1"); got != "home-snapshots/u1/" {
		t.Errorf("SnapshotPrefix without a base = %q", got)
	}
	// A snapshot prefix is never under a home's, so a home's presigns
	// can't reach it.
	if strings.HasPrefix(homesync.SnapshotPrefix("b", "u1"), homesync.Prefix("b", "u1")) {
		t.Error("snapshots are under the home")
	}
	if got := homesync.SnapshotManifestKey("abc"); got != "manifests/abc.json" {
		t.Errorf("SnapshotManifestKey = %q", got)
	}
	for _, bad := range []string{"", "../x", "a/b", strings.Repeat("a", 65)} {
		if got := homesync.SnapshotManifestKey(bad); got != "" {
			t.Errorf("SnapshotManifestKey(%q) = %q", bad, got)
		}
	}
	if got := homesync.SnapshotIDOf("manifests/abc.json"); got != "abc" {
		t.Errorf("SnapshotIDOf = %q", got)
	}
	for _, bad := range []string{"manifests/abc", "blobs/abc.json", "manifests/a b.json", "xmanifests/abc.json"} {
		if got := homesync.SnapshotIDOf(bad); got != "" {
			t.Errorf("SnapshotIDOf(%q) = %q", bad, got)
		}
	}
	h := strings.Repeat("a", 64)
	if got := homesync.HashOf("blobs/" + h); got != h {
		t.Errorf("HashOf = %q", got)
	}
	for _, bad := range []string{"blobs/abc", h, "manifest.json"} {
		if got := homesync.HashOf(bad); got != "" {
			t.Errorf("HashOf(%q) = %q", bad, got)
		}
	}
}

func TestManifestWithout(t *testing.T) {
	t.Parallel()
	h := strings.Repeat("b", 64)
	man := homesync.Manifest{Version: homesync.ManifestVersion, VMID: "vm", Entries: []homesync.Entry{
		{Path: ".cache", Type: homesync.TypeDir},
		{Path: ".cache/x", Type: homesync.TypeFile, Hash: h, Size: 3},
		{Path: "src", Type: homesync.TypeDir},
		{Path: "src/main.go", Type: homesync.TypeFile, Hash: h, Size: 3},
		{Path: "src/node_modules", Type: homesync.TypeDir},
		{Path: "src/node_modules/y", Type: homesync.TypeFile, Hash: h, Size: 3},
	}}
	got := man.Without(homesync.NewMatcher([]string{"~/.cache", "node_modules"}))
	if got.VMID != "vm" || len(got.Entries) != 2 || got.Entries[0].Path != "src" || got.Entries[1].Path != "src/main.go" {
		t.Errorf("Without = %+v", got.Entries)
	}
	if err := got.Check(); err != nil {
		t.Error(err)
	}
}
