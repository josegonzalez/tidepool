package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestRemoveTreeMountsAsRoot has the kernel bind mounts of the same file
// system in the folder that RemoveTree removes, and at it: what is mounted
// stays. Only root can mount (CI's test job).
func TestRemoveTreeMountsAsRoot(t *testing.T) {
	t.Parallel()
	if os.Geteuid() != 0 {
		t.Skip("only root can mount")
	}
	// The thread has the mounts to itself, and ends with the test.
	runtime.LockOSThread()
	if err := unix.Unshare(unix.CLONE_NEWNS); errors.Is(err, unix.EPERM) {
		t.Skip("mounting isn't allowed here")
	} else if err != nil {
		t.Fatal(err)
	}
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	kept := filepath.Join(root, "srv/keep/file")
	if err := errors.Join(os.MkdirAll(filepath.Dir(kept), 0o700), os.WriteFile(kept, nil, 0o600),
		os.MkdirAll(filepath.Join(root, "var/home"), 0o700), os.Symlink("var/home", filepath.Join(root, "home"))); err != nil {
		t.Fatal(err)
	}
	for name, at := range map[string]string{"in it": "a/b", "the folder itself": "."} {
		home := filepath.Join(root, "home/ivy")
		target := filepath.Join(home, at)
		if err := os.MkdirAll(target, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := unix.Mount(filepath.Dir(kept), target, "", unix.MS_BIND, ""); err != nil {
			t.Fatal(err)
		}
		// The id is that of what is there, so only the mount is in the way.
		id := func() folderID {
			fi, err := os.Stat(home)
			if err != nil {
				t.Fatal(err)
			}
			return idOf(fi)
		}
		err := HostSystem{Root: root}.RemoveTree(t.Context(), "/home/ivy", 0, id())
		if err == nil || !strings.Contains(err.Error(), "something is mounted at") {
			t.Errorf("%s = %v", name, err)
		}
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("%s: what is mounted was emptied: %v", name, err)
		}
		if err := unix.Unmount(target, 0); err != nil {
			t.Fatal(err)
		}
		if err := (HostSystem{Root: root}).RemoveTree(t.Context(), "/home/ivy", 0, id()); err != nil {
			t.Errorf("%s, once unmounted = %v", name, err)
		}
	}
}
