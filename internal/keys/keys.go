// Package keys loads and stores the control server's long-lived keys in
// <data_dir>/keys (PRD §8.7.1, §9): the SSH CA, the TLS CA and the OIDC
// signing key of internal/pki.
//
// Every key goes through a Source, which reads and writes a key's bytes
// by name. Dir is the plain-file Source: each key is a file of its own,
// written with mode 0600 in a directory only the server's user can open,
// synced with its directory entry so a crash can't lose a key something
// was already issued with. A key is read without following a symbolic
// link, and refused when it isn't a regular file, when group or others
// can read or write it, or when another user owns it or its directory,
// or others can write to the directory. External KMS wrapping (§8.7.3) is a Source that wraps another
// one, sealing on Create and opening on Load, so the code that uses keys
// doesn't change.
package keys

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Source reads and writes keys by name, such as "ssh-ca.key". It is safe
// for concurrent use.
type Source interface {
	// Load returns the key's bytes, or an error wrapping fs.ErrNotExist
	// when there is none.
	Load(name string) ([]byte, error)
	// Create stores a new key, durably before it returns. It fails with
	// an error wrapping fs.ErrExist when the key already exists, and
	// never replaces one.
	Create(name string, data []byte) error
	// Describe names where the key is kept, for errors, such as its
	// path.
	Describe(name string) string
	// Remove deletes a key, durably before it returns, as when a
	// rotated key is retired (PRD §8.7.4). A key that is already gone
	// is no error.
	Remove(name string) error
}

// Dir is the plain-file Source for a directory, normally
// <data_dir>/keys.
type Dir string

// DirIn returns the Dir of a data directory.
func DirIn(dataDir string) Dir { return Dir(filepath.Join(dataDir, "keys")) }

// Describe returns the key's path.
func (d Dir) Describe(name string) string { return filepath.Join(string(d), name) }

// Load reads the key file with ReadFile, after CheckDir on the
// directory.
func (d Dir) Load(name string) ([]byte, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	if err := CheckDir(string(d)); err != nil {
		return nil, err
	}
	return ReadFile(d.Describe(name))
}

// euid is the server's user id; a variable so tests can be another
// user.
var euid = os.Geteuid

// owner returns a file's owner, where the system reports one.
func owner(fi fs.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Uid), true
}

// CheckDir refuses a keys directory that group or others can write to,
// or that another user owns, since either could swap a key file.
func CheckDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s can be written by group or others (mode %#o); make it 0700", dir, fi.Mode().Perm())
	}
	if uid, ok := owner(fi); ok && uid != euid() {
		return fmt.Errorf("%s is owned by user %d, not the server's user %d", dir, uid, euid())
	}
	return nil
}

// ReadFile reads a key file without following a symbolic link, and
// checks the file it opened: it must be a regular file, at most 1 MiB,
// owned by the server's user, that group and others can't read or
// write. A missing file is an error wrapping fs.ErrNotExist.
func ReadFile(path string) ([]byte, error) {
	f, err := os.OpenFile(filepath.Clean(path), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, syscall.ELOOP) {
		return nil, fmt.Errorf("%s is a symbolic link, not a regular file", path)
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	case fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s can be read or written by others (mode %#o); make it 0600", path, fi.Mode().Perm())
	}
	if uid, ok := owner(fi); ok && uid != euid() {
		return nil, fmt.Errorf("%s is owned by user %d, not the server's user %d", path, uid, euid())
	}
	b, err := io.ReadAll(io.LimitReader(f, maxKeySize+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxKeySize {
		return nil, fmt.Errorf("%s is over %d bytes", path, maxKeySize)
	}
	return b, nil
}

// ReadFileFollow is ReadFile for a key file the operator placed outside
// the keys directory, such as a secret mounted through symbolic links:
// it resolves the links once, then reads the file they lead to with
// ReadFile's checks.
func ReadFileFollow(path string) ([]byte, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	return ReadFile(target)
}

// maxKeySize bounds a key file, which is a few PEM blocks at most.
const maxKeySize = 1 << 20

// Create writes a new key file with mode 0600, making the directory with
// mode 0700 when it is missing, and syncs the file and the directory.
// A file that already exists is left alone and fs.ErrExist returned.
func (d Dir) Create(name string, data []byte) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := os.MkdirAll(string(d), 0o700); err != nil {
		return fmt.Errorf("making the keys directory: %w", err)
	}
	if err := CheckDir(string(d)); err != nil {
		return err
	}
	path := d.Describe(name)
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(string(d))
	}
	if err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("writing %s: %w", path, err)
	}
	return nil
}

// Remove deletes the key file and syncs the directory. A missing file
// is no error.
func (d Dir) Remove(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := CheckDir(string(d)); err != nil {
		return err
	}
	err := os.Remove(d.Describe(name))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return syncDir(string(d))
}

// syncDir flushes a directory's entries to disk; a variable so tests can
// make it fail.
var syncDir = func(dir string) error {
	f, err := os.Open(filepath.Clean(dir))
	if err != nil {
		return err
	}
	err = f.Sync()
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// checkName refuses a name that isn't a plain file name.
func checkName(name string) error {
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		return fmt.Errorf("keys: %q is not a key name", name)
	}
	return nil
}

// Spec describes one key for Ensure.
type Spec struct {
	// Name is the key's name in the Source, such as "ssh-ca.key".
	Name string
	// Label names the key in errors, such as "SSH CA".
	Label string
	// Missing says, when the key is missing but was in use, what was
	// issued with it and how to recover.
	Missing string
	// Generate makes the bytes of a new key.
	Generate func() ([]byte, error)
}

// Ensure returns the key's bytes and whether it made them. When the key is
// missing it makes one with Generate and stores it, unless inUse says
// something was issued with the missing key, when it refuses rather than
// make a new key that would silently replace it.
func Ensure(src Source, s Spec, inUse bool) (data []byte, created bool, err error) {
	data, err = src.Load(s.Name)
	if err == nil {
		return data, false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, false, fmt.Errorf("keys: reading the %s: %w", s.Label, err)
	}
	if inUse {
		return nil, false, fmt.Errorf("keys: the %s %s is missing, and %s", s.Label, src.Describe(s.Name), s.Missing)
	}
	data, err = s.Generate()
	if err != nil {
		return nil, false, fmt.Errorf("keys: making the %s: %w", s.Label, err)
	}
	err = src.Create(s.Name, data)
	if errors.Is(err, fs.ErrExist) {
		// Made by another process since it was read.
		data, err = src.Load(s.Name)
		if err != nil {
			return nil, false, fmt.Errorf("keys: reading the %s: %w", s.Label, err)
		}
		return data, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("keys: writing the %s: %w", s.Label, err)
	}
	return data, true, nil
}
