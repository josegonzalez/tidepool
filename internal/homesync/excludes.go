// Package homesync is sync home mode (PRD §7.9.5): a home kept in
// S3-compatible object storage, under its owner's prefix, as content
// addressed blobs (blobs/<sha256>) and one manifest (manifest.json) that
// names every directory, file and link with its mode, time, size and
// blob.
//
// The agent runs the Engine as the home's owner (never as root), so
// nothing in the home, such as a link to /etc, can make it read or
// write past what the owner can. It holds no object storage keys: every
// request is a URL the control server presigned for the owner's prefix,
// through a Broker.
//
// Excludes (the template's home.excludes and the user's own) are
// exported for snapshots of sync homes (§7.29), which leave out the same
// paths.
package homesync

import (
	"path"
	"slices"
	"strings"

	"github.com/josegonzalez/tidepool/internal/config"
)

// StateFile is where the Engine keeps the manifest it last restored or
// pushed, relative to the home. It is always excluded.
const StateFile = ".tidepool-sync-state"

// Excludes are a sync home's exclude patterns: the template's defaults
// (home.excludes), then the user's own, without repeats.
func Excludes(set config.TemplateSettings, user []string) []string {
	out := make([]string, 0, len(set.Home.Excludes)+len(user))
	for _, p := range slices.Concat(set.Home.Excludes, user) {
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}

// Matcher reports whether a home-relative path is excluded.
type Matcher struct {
	rules []rule
}

type rule struct {
	glob     string
	anchored bool
	dirOnly  bool
}

// NewMatcher returns a Matcher for patterns, skipping any that
// config.CheckExclude refuses. StateFile is always excluded.
func NewMatcher(patterns []string) Matcher {
	var m Matcher
	for _, p := range append(slices.Clone(patterns), "~/"+StateFile) {
		if config.CheckExclude(p) != nil {
			continue
		}
		r := rule{dirOnly: strings.HasSuffix(p, "/")}
		g := strings.TrimSuffix(p, "/")
		if strings.HasPrefix(g, "~/") {
			g, r.anchored = strings.TrimPrefix(g, "~/"), true
		}
		if strings.Contains(g, "/") {
			r.anchored = true
		}
		r.glob = g
		m.rules = append(m.rules, r)
	}
	return m
}

// Excluded reports whether rel, a clean slash-separated path relative
// to the home, is excluded, itself or as inside an excluded directory.
// dir says whether rel is a directory.
func (m Matcher) Excluded(rel string, dir bool) bool {
	parts := strings.Split(rel, "/")
	for i := range parts {
		// Every ancestor is a directory; rel itself is one when dir is.
		isDir := i < len(parts)-1 || dir
		for _, r := range m.rules {
			if r.dirOnly && !isDir {
				continue
			}
			if r.anchored {
				if ok, _ := path.Match(r.glob, strings.Join(parts[:i+1], "/")); ok {
					return true
				}
				continue
			}
			if ok, _ := path.Match(r.glob, parts[i]); ok {
				return true
			}
		}
	}
	return false
}
