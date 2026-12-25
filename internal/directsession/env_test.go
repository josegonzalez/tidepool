package directsession

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
)

func TestSecretEnvFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := SecretEnvFile(dir, os.Getuid())
	vars := map[string]string{"NPM_TOKEN": "s3cret", "MULTI": "line one\nline two=x", "EMPTY": ""}
	if err := os.WriteFile(file, EncodeSecretEnv(vars), 0o600); err != nil {
		t.Fatal(err)
	}
	any := func(os.FileInfo) bool { return true }
	want := []string{"EMPTY=", "MULTI=line one\nline two=x", "NPM_TOKEN=s3cret"}
	if got := readSecretEnv(file, any); !slices.Equal(got, want) {
		t.Errorf("read %q, want %q", got, want)
	}
	// A file root doesn't own gives nothing: a user can't plant one.
	if os.Geteuid() != 0 {
		if got := ReadSecretEnv(file); got != nil {
			t.Errorf("a file root doesn't own gave %q", got)
		}
	}
	// So does a file in a folder that isn't trusted, a missing file and
	// a folder in the file's place.
	calls := 0
	fileOnly := func(os.FileInfo) bool { calls++; return calls == 1 }
	if got := readSecretEnv(file, fileOnly); got != nil {
		t.Errorf("a file in an open folder gave %q", got)
	}
	if got := readSecretEnv(SecretEnvFile(dir, -1), any); got != nil {
		t.Errorf("a missing file gave %q", got)
	}
	if got := readSecretEnv(dir, any); got != nil {
		t.Errorf("a folder gave %q", got)
	}
	// A file past the limit, which the agent never writes, gives none.
	large := SecretEnvFile(dir, 7)
	if err := os.WriteFile(large, append([]byte("A="), make([]byte, MaxSecretEnv)...), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := readSecretEnv(large, any); got != nil {
		t.Errorf("a file past the limit gave %d variables", len(got))
	}
	// Records whose names aren't variables are left out.
	if got := parseSecretEnv([]byte("OK=1\x00BAD NAME=2\x00=3\x00novalue\x001X=4\x00")); !slices.Equal(got, []string{"OK=1"}) {
		t.Errorf("parsed %q", got)
	}
	// A secret replaces the variable's earlier value.
	if got := withEnv([]string{"A=1", "NPM_TOKEN=old"}, []string{"NPM_TOKEN=new"}); !slices.Equal(got, []string{"A=1", "NPM_TOKEN=new"}) {
		t.Errorf("withEnv = %q", got)
	}
	// With no folder named, the server's is read, which isn't there.
	if got := (WrapOptions{}).secretEnv([]string{"A=1"}); !slices.Equal(got, []string{"A=1"}) {
		t.Errorf("the default folder gave %q", got)
	}

	// The login shell gives the account's own shell its secrets.
	var env []string
	exec := func(_ string, _, e []string) error {
		env = e
		return errors.New("no exec in tests")
	}
	_, errW, _ := os.Pipe()
	defer func() { _ = errW.Close() }()
	Shell(context.Background(), ShellOptions{Args: []string{"-tidepool-shell"}, Exec: exec, Wrap: WrapOptions{Shell: "/bin/sh",
		Environ: []string{"A=1", "NPM_TOKEN=old"}, Stderr: errW, SecretEnvDir: dir, trusted: any}})
	if !slices.Contains(env, "NPM_TOKEN=s3cret") || slices.Contains(env, "NPM_TOKEN=old") || !slices.Contains(env, "A=1") {
		t.Errorf("the shell's environment = %q", env)
	}
}
