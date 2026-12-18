package tofu

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// A module says which of the modes beyond a server's own it supports in
// ManifestFile at its root (§7.3.2), and each runs as a root module of
// its own in a folder of the module with a fixed name: the volume modes
// in volume, the snapshot modes in snapshot, and regions and sizes in
// catalog. A module without the file supports none of them.

// ManifestFile is the file a module lists its optional modes in.
const ManifestFile = "tidepool.json"

// maxManifest is the largest ManifestFile read.
const maxManifest = 64 << 10

// The folders of a module's optional modes.
const (
	folderVolume   = "volume"
	folderSnapshot = "snapshot"
	folderCatalog  = "catalog"
)

// folderOf returns the folder an optional mode runs in, or "" for a mode
// that isn't optional.
func folderOf(m providers.Mode) string {
	switch m {
	case providers.ModeVolumeCreate, providers.ModeVolumeAttach, providers.ModeVolumeDetach,
		providers.ModeVolumeDelete, providers.ModeVolumeResize, providers.ModeVolumeFromSnapshot:
		return folderVolume
	case providers.ModeSnapshotCreate, providers.ModeSnapshotDelete:
		return folderSnapshot
	case providers.ModeRegions, providers.ModeSizes:
		return folderCatalog
	}
	return ""
}

// manifest is ManifestFile.
type manifest struct {
	Modes []providers.Mode `json:"modes"`
}

// readManifest returns the optional modes the module in dir supports. A
// missing ManifestFile supports none; one that isn't valid, or lists a
// mode whose folder the module doesn't have, is an error. A strict
// (database provider's) module's file can't be a link; the module is
// still checked whole when it is copied, before anything runs.
func readManifest(dir string, strict bool) (map[providers.Mode]bool, error) {
	p := filepath.Clean(filepath.Join(dir, ManifestFile))
	if strict {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			return map[providers.Mode]bool{}, nil
		}
		if err == nil && !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("the module's %s isn't a file; a module can't have links", ManifestFile)
		}
	}
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return map[providers.Mode]bool{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", ManifestFile, err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", ManifestFile, err)
	}
	if len(b) > maxManifest {
		return nil, fmt.Errorf("the module's %s is over %d KiB", ManifestFile, maxManifest>>10)
	}
	return parseManifest(dir, b)
}

func parseManifest(dir string, b []byte) (map[providers.Mode]bool, error) {
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || !atEnd(dec) {
		msg := "it must be one JSON object with only a modes list"
		if err != nil {
			msg += ": " + err.Error()
		}
		return nil, fmt.Errorf("the module's %s is invalid: %s", ManifestFile, msg)
	}
	out := map[providers.Mode]bool{}
	for _, mode := range m.Modes {
		folder := folderOf(mode)
		if folder == "" {
			return nil, fmt.Errorf("the module's %s lists %q, which isn't one of %s", ManifestFile, mode, optionalModes())
		}
		if out[mode] {
			return nil, fmt.Errorf("the module's %s lists %s twice", ManifestFile, mode)
		}
		fi, err := os.Stat(filepath.Join(dir, folder))
		if err != nil || !fi.IsDir() {
			return nil, fmt.Errorf("the module's %s lists %s, but the module has no %s folder", ManifestFile, mode, folder)
		}
		out[mode] = true
	}
	return out, nil
}

// atEnd reports whether nothing but white space follows what dec read.
func atEnd(dec *json.Decoder) bool {
	_, err := dec.Token()
	return err == io.EOF
}

// optionalModes lists the modes a module may list in its ManifestFile.
func optionalModes() string {
	var out []string
	for _, m := range providers.Modes {
		if folderOf(m) != "" {
			out = append(out, string(m))
		}
	}
	slices.Sort(out)
	b, _ := json.Marshal(out)
	return string(b)
}
