package tofu

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// BackendFile is the file Tidepool adds to the copy of a module, to keep
// its state in the http backend; a module can't have a file of that name.
const BackendFile = "tidepool_backend.tf"

const backendHCL = `# Added by Tidepool: the module's state is kept in Tidepool's database.
terraform {
  backend "http" {}
}
`

// copyModule copies the module folder src into dst, which it makes:
// folders and regular files only, without .terraform and .git folders
// or local state files, within the module limits. A database provider's
// module (strict) can't hold links; a declared one's links, and src
// itself, are followed, so a module mounted from a ConfigMap or a
// Secret works. The limits end a loop of links.
func copyModule(src, dst string, strict bool) error {
	if !strict {
		root, err := filepath.EvalSymlinks(src)
		if err != nil {
			return err
		}
		src = root
	}
	c := &copier{strict: strict, entries: 1}
	return c.dir(src, dst, "")
}

type copier struct {
	strict  bool
	entries int
	size    int64
}

func (c *copier) dir(src, dst, rel string) error {
	if err := os.Mkdir(dst, 0o700); err != nil {
		return err
	}
	list, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	for _, e := range list {
		name := e.Name()
		p, target, r := filepath.Join(src, name), filepath.Join(dst, name), filepath.Join(rel, name)
		if c.entries++; c.entries > providers.MaxModuleEntries {
			return fmt.Errorf("the module is over %d files", providers.MaxModuleEntries)
		}
		typ := e.Type()
		if typ&fs.ModeSymlink != 0 {
			if c.strict {
				return fmt.Errorf("the module holds a link (%s); a module can't have links", r)
			}
			fi, err := os.Stat(p)
			if err != nil {
				return fmt.Errorf("the module's link %s can't be followed: %w", r, err)
			}
			typ = fi.Mode().Type()
		}
		switch {
		case typ.IsDir():
			if providers.SkippedModuleFolder(name) {
				continue
			}
			if err := c.dir(p, target, r); err != nil {
				return err
			}
			continue
		case !typ.IsRegular():
			return fmt.Errorf("the module holds %s, which is neither a file nor a folder", r)
		case strings.HasPrefix(name, "terraform.tfstate"):
			// A local state isn't used; the state is in the backend.
			continue
		}
		n, err := copyFile(p, target)
		if c.size += n; c.size > providers.MaxModuleBytes {
			return fmt.Errorf("the module is over %d MiB", providers.MaxModuleBytes>>20)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func copyFile(src, dst string) (int64, error) {
	in, err := os.Open(filepath.Clean(src))
	if err != nil {
		return 0, err
	}
	defer func() { _ = in.Close() }()
	fi, err := in.Stat()
	if err != nil {
		return 0, err
	}
	// A file its owner can run stays runnable, such as a provider plugin
	// in the module's terraform.d/plugins; no copy is anyone else's.
	mode := os.FileMode(0o600)
	if fi.Mode().Perm()&0o100 != 0 {
		mode = 0o700
	}
	out, err := os.OpenFile(filepath.Clean(dst), os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(out, io.LimitReader(in, providers.MaxModuleBytes+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	return n, err
}

// addBackend writes BackendFile into the module copy dir.
func addBackend(dir string) error {
	f, err := os.OpenFile(filepath.Clean(filepath.Join(dir, BackendFile)), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("the module has a file named %s, which Tidepool adds", BackendFile)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(backendHCL)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}
