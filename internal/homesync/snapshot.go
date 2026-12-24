package homesync

import (
	"regexp"
	"strings"
)

// Snapshots of a sync home (PRD §7.29) live beside the homes, under
// <base>/home-snapshots/<user id>/: a manifest per snapshot,
// manifests/<snapshot id>.json, and one pool of content-addressed blobs,
// blobs/<sha256>, shared by all the user's snapshots. Only the control
// server reads and writes them, with its own keys: CheckOp takes keys
// relative to a home's prefix only, so no agent is ever presigned a
// snapshot's key, and a snapshot never names a blob of the live home,
// whose pushes delete blobs freely.

// SnapshotPrefix is the object storage prefix of the user's home
// snapshots, under the configured base prefix.
func SnapshotPrefix(base, userID string) string {
	base = strings.Trim(base, "/")
	if base != "" {
		base += "/"
	}
	return base + "home-snapshots/" + userID + "/"
}

// SnapshotManifestsPrefix holds a user's snapshot manifests, relative to
// SnapshotPrefix.
const SnapshotManifestsPrefix = "manifests/"

var snapshotIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// SnapshotManifestKey is the key of the snapshot's manifest, relative to
// SnapshotPrefix; "" for an id that isn't one.
func SnapshotManifestKey(snapshotID string) string {
	if !snapshotIDRE.MatchString(snapshotID) {
		return ""
	}
	return SnapshotManifestsPrefix + snapshotID + ".json"
}

// SnapshotIDOf is the snapshot id of a manifest key relative to
// SnapshotPrefix, "" for a key that isn't one.
func SnapshotIDOf(key string) string {
	id, ok := strings.CutSuffix(strings.TrimPrefix(key, SnapshotManifestsPrefix), ".json")
	if !ok || !strings.HasPrefix(key, SnapshotManifestsPrefix) || !snapshotIDRE.MatchString(id) {
		return ""
	}
	return id
}

// HashOf is the hash of a blob key relative to a home's or snapshots'
// prefix, "" for a key that isn't one.
func HashOf(key string) string {
	h, ok := strings.CutPrefix(key, BlobsPrefix)
	if !ok || !hashRE.MatchString(h) {
		return ""
	}
	return h
}

// Without returns the manifest without the entries m excludes, as a
// snapshot keeps it: an excluded directory takes what is in it along.
func (man Manifest) Without(m Matcher) Manifest {
	out := Manifest{Version: man.Version, VMID: man.VMID, PushedAt: man.PushedAt, Entries: make([]Entry, 0, len(man.Entries))}
	for _, e := range man.Entries {
		if !m.Excluded(e.Path, e.Type == TypeDir) {
			out.Entries = append(out.Entries, e)
		}
	}
	return out
}
