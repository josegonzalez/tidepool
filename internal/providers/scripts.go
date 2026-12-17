package providers

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/josegonzalez/tidepool/internal/config"
)

// The scripts of database providers (§7.3.1) are files in the scripts
// folder, <data_dir>/providers, which whoever runs the server fills:
// browsers and the API only choose one by its file name, and never write
// or upload one. A name is checked when it is saved and again on every
// call, as the folder can change in between.
//
// Like sshd's StrictModes, a script, and every directory from it up to
// /, must be owned by the server's user or root and not be
// writable by group or others, so only those who could change the server
// itself can change what a provider runs. The script is run by the path
// checked, not by an open descriptor: running an open file (fexecve)
// doesn't work for #! scripts, which most are. Between the check and the
// run, only the owners above can swap the file.

// ScriptDir returns the scripts folder of a data directory.
func ScriptDir(dataDir string) string { return filepath.Join(dataDir, config.ProvidersDir) }

// ScriptError is a script name that can't be used, and why.
type ScriptError struct {
	Name string
	Msg  string
}

func (e *ScriptError) Error() string {
	return fmt.Sprintf("providers: the script %q %s", e.Name, e.Msg)
}

// ValidScriptName reports whether name is a plain file name: not empty,
// no slash, not . or .., and no NUL.
func ValidScriptName(name string) bool {
	return name != "" && name != "." && name != ".." && len(name) <= 255 &&
		!strings.ContainsAny(name, "/\\\x00")
}

// ResolveScript returns the path to run for the script called name in
// dir: the file it names with every symlink resolved, which must be a
// regular, executable file inside dir.
func ResolveScript(dir, name string) (string, error) {
	if !ValidScriptName(name) {
		return "", &ScriptError{Name: name, Msg: "must be the name of a file in the scripts folder, without a slash"}
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", &ScriptError{Name: name, Msg: "can't be read: the scripts folder " + dir + " doesn't exist"}
	}
	real, err := filepath.EvalSymlinks(filepath.Join(root, name))
	if errors.Is(err, fs.ErrNotExist) {
		return "", &ScriptError{Name: name, Msg: "isn't in the scripts folder " + dir}
	}
	if err != nil {
		return "", &ScriptError{Name: name, Msg: "can't be read: " + err.Error()}
	}
	if !strings.HasPrefix(real, root+string(filepath.Separator)) {
		return "", &ScriptError{Name: name, Msg: "is a link to a file outside the scripts folder " + dir}
	}
	fi, err := os.Stat(real)
	if err != nil {
		return "", &ScriptError{Name: name, Msg: "can't be read: " + err.Error()}
	}
	if !fi.Mode().IsRegular() {
		return "", &ScriptError{Name: name, Msg: "isn't a regular file"}
	}
	if fi.Mode().Perm()&0o111 == 0 {
		return "", &ScriptError{Name: name, Msg: "isn't executable"}
	}
	if msg := unsafeOwnership(real, fi); msg != "" {
		return "", &ScriptError{Name: name, Msg: msg}
	}
	// Every folder up to / counts, as with sshd's StrictModes: one that
	// another user can write, even a sticky one such as /tmp, lets them
	// put another file in the script's place.
	for d := filepath.Dir(real); ; d = filepath.Dir(d) {
		di, err := os.Stat(d)
		if err != nil {
			return "", &ScriptError{Name: name, Msg: "can't be read: " + err.Error()}
		}
		if msg := unsafeOwnership(d, di); msg != "" {
			return "", &ScriptError{Name: name, Msg: "is in a folder that " + msg}
		}
		if filepath.Dir(d) == d {
			return real, nil
		}
	}
}

// unsafeOwnership returns why the file at path, as fi describes it,
// could be changed by someone other than the server's user or root, or
// "" when it can't.
func unsafeOwnership(path string, fi os.FileInfo) string {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Sprintf("is writable by group or others (%s is %#o)", path, fi.Mode().Perm())
	}
	if uid := fileOwner(fi); uid != 0 && uid != os.Geteuid() {
		return fmt.Sprintf("is owned by another user (%s is owned by uid %d)", path, uid)
	}
	return ""
}

// fileOwner returns the uid owning a file.
func fileOwner(fi os.FileInfo) int {
	return int(fi.Sys().(*syscall.Stat_t).Uid)
}

// ListScripts returns the names of the scripts in dir a provider can
// use, sorted: the executable regular files directly in it, and the links
// to one inside it. A folder that doesn't exist has none.
func ListScripts(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("providers: reading the scripts folder: %w", err)
	}
	out := []string{}
	for _, e := range entries {
		if _, err := ResolveScript(dir, e.Name()); err == nil {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}
