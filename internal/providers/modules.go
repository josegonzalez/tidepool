package providers

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// The modules of database OpenTofu providers (§7.3.2) are folders in the
// scripts folder, <data_dir>/providers, chosen by name like scripts. A
// module can run any command as the server's user (a local-exec
// provisioner is built in), so the same rules hold for the whole folder:
// it, every file and folder in it, and every folder above it up to /
// must be owned by the server's user or root and not be writable by
// group or others. Links are refused anywhere in it, so nothing in it
// can point outside. The module is copied into the call's own directory
// before it runs, so the folder itself can stay read-only.

// Module limits: how many files and folders a module may have, and how
// many bytes its files may hold together.
const (
	MaxModuleEntries = 1000
	MaxModuleBytes   = 16 << 20
)

// ResolveModule returns the path of the module folder called name in
// dir, checked as the package describes.
func ResolveModule(dir, name string) (string, error) {
	if !ValidScriptName(name) {
		return "", &ScriptError{Name: name, Msg: "must be the name of a folder in the scripts folder, without a slash"}
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", &ScriptError{Name: name, Msg: "can't be read: the scripts folder " + dir + " doesn't exist"}
	}
	path := filepath.Join(root, name)
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "", &ScriptError{Name: name, Msg: "isn't in the scripts folder " + dir}
	}
	if err != nil {
		return "", &ScriptError{Name: name, Msg: "can't be read: " + err.Error()}
	}
	if !fi.IsDir() {
		return "", &ScriptError{Name: name, Msg: "isn't a folder"}
	}
	// The folders above it, as for a script.
	for d := root; ; d = filepath.Dir(d) {
		di, err := os.Stat(d)
		if err != nil {
			return "", &ScriptError{Name: name, Msg: "can't be read: " + err.Error()}
		}
		if msg := unsafeOwnership(d, di); msg != "" {
			return "", &ScriptError{Name: name, Msg: "is in a folder that " + msg}
		}
		if filepath.Dir(d) == d {
			break
		}
	}
	if err := CheckModuleTree(path); err != nil {
		return "", &ScriptError{Name: name, Msg: err.Error()}
	}
	return path, nil
}

// CheckModuleTree checks the module folder at path and everything in
// it: only folders and regular files, owned by the server's user or
// root, not writable by group or others, and within the limits.
func CheckModuleTree(path string) error {
	entries, size := 0, int64(0)
	return filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return fmt.Errorf("can't be read: %w", err)
		}
		if SkipInModule(path, p, d) {
			return fs.SkipDir
		}
		fi, err := d.Info()
		if err != nil {
			return fmt.Errorf("can't be read: %w", err)
		}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			return fmt.Errorf("holds a link (%s); a module can't have links", p)
		case !fi.IsDir() && !fi.Mode().IsRegular():
			return fmt.Errorf("holds %s, which is neither a file nor a folder", p)
		}
		if msg := unsafeOwnership(p, fi); msg != "" {
			return errors.New("holds a file that " + msg)
		}
		entries++
		if !fi.IsDir() {
			size += fi.Size()
		}
		if entries > MaxModuleEntries || size > MaxModuleBytes {
			return fmt.Errorf("is over %d files or %d MiB", MaxModuleEntries, MaxModuleBytes>>20)
		}
		return nil
	})
}

// SkipInModule reports whether the folder at p in the module at root is
// one a call neither checks nor copies: a .terraform folder an operator's
// own tofu init left, or a .git folder, which calls don't use.
func SkipInModule(root, p string, d fs.DirEntry) bool {
	return p != root && d.IsDir() && SkippedModuleFolder(d.Name())
}

// SkippedModuleFolder reports whether a module's folder of the name is
// left out of its checks and copies.
func SkippedModuleFolder(name string) bool { return name == ".terraform" || name == ".git" }

// ListModules returns the names of the module folders in dir a provider
// can use, sorted. A folder that doesn't exist has none.
func ListModules(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("providers: reading the scripts folder: %w", err)
	}
	out := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if _, err := ResolveModule(dir, e.Name()); err == nil {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}
