package providers_test

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/providers"
)

// scriptsDir makes a scripts folder holding the files named, each
// executable.
func scriptsDir(t *testing.T, names ...string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "providers")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestResolveScript(t *testing.T) {
	t.Parallel()
	dir := scriptsDir(t, "ok.sh", "target.sh")
	outside := filepath.Join(filepath.Dir(dir), "outside.sh")
	if err := os.WriteFile(outside, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "plain"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for link, to := range map[string]string{"in.sh": "target.sh", "out.sh": outside, "dangling.sh": "gone.sh", "up.sh": "../outside.sh"} {
		if err := os.Symlink(to, filepath.Join(dir, link)); err != nil {
			t.Fatal(err)
		}
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"ok.sh": "ok.sh", "in.sh": "target.sh"} {
		got, err := providers.ResolveScript(dir, name)
		if err != nil || got != filepath.Join(real, want) {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	for name, msg := range map[string]string{
		"":                       "without a slash",
		".":                      "without a slash",
		"..":                     "without a slash",
		"a/b":                    "without a slash",
		"../ok.sh":               "without a slash",
		"nul\x00":                "without a slash",
		"missing.sh":             "isn't in the scripts folder",
		"dangling.sh":            "isn't in the scripts folder",
		"out.sh":                 "outside the scripts folder",
		"up.sh":                  "outside the scripts folder",
		"plain":                  "isn't executable",
		"sub":                    "isn't a regular file",
		strings.Repeat("a", 256): "without a slash",
	} {
		_, err := providers.ResolveScript(dir, name)
		se, ok := errors.AsType[*providers.ScriptError](err)
		if !ok || !strings.Contains(se.Msg, msg) || !strings.Contains(err.Error(), "the script") {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := providers.ResolveScript(filepath.Join(dir, "nope"), "ok.sh"); err == nil || !strings.Contains(err.Error(), "doesn't exist") {
		t.Errorf("no folder: %v", err)
	}
	// A path the OS can't read through is refused too.
	if _, err := providers.ResolveScript(dir, "ok.sh/x"); err == nil {
		t.Error("a path below a file resolved")
	}
	if _, err := providers.ResolveScript(filepath.Join(dir, "ok.sh"), "x"); err == nil || !strings.Contains(err.Error(), "can't be read") {
		t.Errorf("a file as the folder: %v", err)
	}
}

// TestScriptStrictModes checks a script, or a folder on its way, that
// group or others can write is refused, as sshd's StrictModes does.
func TestScriptStrictModes(t *testing.T) {
	t.Parallel()
	dir := scriptsDir(t, "open.sh", "ok.sh")
	sub := filepath.Join(dir, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "inner.sh"), []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("sub/inner.sh", filepath.Join(dir, "linked.sh")); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, "open.sh"), 0o772); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(sub, 0o770); err != nil {
		t.Fatal(err)
	}
	for name, msg := range map[string]string{
		"open.sh":   "is writable by group or others",
		"linked.sh": "is in a folder that is writable by group or others",
	} {
		if _, err := providers.ResolveScript(dir, name); err == nil || !strings.Contains(err.Error(), msg) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := providers.ResolveScript(dir, "ok.sh"); err != nil {
		t.Errorf("ok.sh: %v", err)
	}
	// The folder itself counts too.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := providers.ResolveScript(dir, "ok.sh"); err == nil || !strings.Contains(err.Error(), "in a folder") {
		t.Errorf("an open folder: %v", err)
	}
	if got, err := providers.ListScripts(dir); err != nil || len(got) != 0 {
		t.Errorf("listed from an open folder: %v, %v", got, err)
	}
	// So does every folder above it, up to /.
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	above := filepath.Dir(dir)
	if err := os.Chmod(above, 0o1777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(above, 0o700) })
	if _, err := providers.ResolveScript(dir, "ok.sh"); err == nil || !strings.Contains(err.Error(), "in a folder") {
		t.Errorf("an open folder above: %v", err)
	}
}

func TestListScripts(t *testing.T) {
	t.Parallel()
	dir := scriptsDir(t, "b.sh", "a.sh")
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "runs"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err := providers.ListScripts(dir)
	if err != nil || !slices.Equal(got, []string{"a.sh", "b.sh"}) {
		t.Errorf("scripts = %v, %v", got, err)
	}
	if got, err := providers.ListScripts(filepath.Join(dir, "nope")); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no folder = %v, %v", got, err)
	}
	if _, err := providers.ListScripts(filepath.Join(dir, "a.sh")); err == nil {
		t.Error("a file as the folder listed")
	}
}
