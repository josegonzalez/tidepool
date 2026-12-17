package providers_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// moduleIn makes a module folder called name in the scripts folder dir.
func moduleIn(t *testing.T, dir, name string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"main.tf", "sub/x.tf"} {
		if err := os.WriteFile(filepath.Join(p, f), []byte("# "+f+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

func TestResolveModule(t *testing.T) {
	t.Parallel()
	dir := scriptsDir(t, "script.sh")
	moduleIn(t, dir, "ok")
	moduleIn(t, filepath.Dir(dir), "outside")
	if err := os.Symlink("ok", filepath.Join(dir, "linked")); err != nil {
		t.Fatal(err)
	}
	inner := moduleIn(t, dir, "has-link")
	if err := os.Symlink("/etc/passwd", filepath.Join(inner, "sub", "evil.tf")); err != nil {
		t.Fatal(err)
	}
	open := moduleIn(t, dir, "open")
	if err := os.Chmod(filepath.Join(open, "sub", "x.tf"), 0o622); err != nil {
		t.Fatal(err)
	}
	fifo := moduleIn(t, dir, "fifo")
	if err := syscall.Mkfifo(filepath.Join(fifo, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	many := moduleIn(t, dir, "many")
	for i := range providers.MaxModuleEntries {
		if err := os.WriteFile(filepath.Join(many, strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A .terraform folder an operator's own init left is skipped.
	cached := moduleIn(t, dir, "cached")
	if err := os.MkdirAll(filepath.Join(cached, ".terraform", "x"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(cached, ".terraform", "x"), 0o777); err != nil {
		t.Fatal(err)
	}
	// So is a checkout's .git folder.
	if err := os.MkdirAll(filepath.Join(cached, ".git", "objects"), 0o777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(cached, ".git", "objects"), 0o777); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ok", "cached"} {
		if got, err := providers.ResolveModule(dir, name); err != nil || got != filepath.Join(real, name) {
			t.Errorf("%s = %q, %v", name, got, err)
		}
	}
	for name, msg := range map[string]string{
		"":           "without a slash",
		"../outside": "without a slash",
		"missing":    "isn't in the scripts folder",
		"script.sh":  "isn't a folder",
		"linked":     "isn't a folder",
		"has-link":   "holds a link",
		"open":       "writable by group or others",
		"fifo":       "neither a file nor a folder",
		"many":       "is over 1000 files",
	} {
		_, err := providers.ResolveModule(dir, name)
		se, ok := errors.AsType[*providers.ScriptError](err)
		if !ok || !strings.Contains(se.Msg, msg) {
			t.Errorf("%q: %v", name, err)
		}
	}
	if _, err := providers.ResolveModule(filepath.Join(dir, "nope"), "ok"); err == nil || !strings.Contains(err.Error(), "doesn't exist") {
		t.Errorf("no folder: %v", err)
	}
	if _, err := providers.ResolveModule(dir, "script.sh/x"); err == nil {
		t.Error("a path below a file resolved")
	}
	got, err := providers.ListModules(dir)
	if err != nil || !slices.Equal(got, []string{"cached", "ok"}) {
		t.Errorf("modules = %v, %v", got, err)
	}
	if got, err := providers.ListModules(filepath.Join(dir, "nope")); err != nil || got == nil || len(got) != 0 {
		t.Errorf("no folder = %v, %v", got, err)
	}
	if _, err := providers.ListModules(filepath.Join(dir, "script.sh")); err == nil {
		t.Error("a file as the folder listed")
	}
	// The folders above count, as for scripts.
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if _, err := providers.ResolveModule(dir, "ok"); err == nil || !strings.Contains(err.Error(), "in a folder") {
		t.Errorf("an open folder: %v", err)
	}
}

func TestModuleTooBig(t *testing.T) {
	t.Parallel()
	dir := scriptsDir(t)
	m := moduleIn(t, dir, "big")
	f, err := os.Create(filepath.Join(m, "big"))
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(providers.MaxModuleBytes + 1); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if _, err := providers.ResolveModule(dir, "big"); err == nil || !strings.Contains(err.Error(), "MiB") {
		t.Errorf("too big: %v", err)
	}
	unreadable := moduleIn(t, dir, "unreadable")
	if err := os.Chmod(filepath.Join(unreadable, "sub"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(unreadable, "sub"), 0o700) })
	if os.Geteuid() != 0 {
		if _, err := providers.ResolveModule(dir, "unreadable"); err == nil || !strings.Contains(err.Error(), "can't be read") {
			t.Errorf("unreadable: %v", err)
		}
	}
}

func TestOpenTofuDatabaseProvider(t *testing.T) {
	t.Parallel()
	h := newDB(t)
	ctx := context.Background()
	dir := providers.ScriptDir(h.cfg.Storage.DataDir)
	moduleIn(t, dir, "do")
	moduleIn(t, dir, "aws-mod")
	typ := config.ProviderTypeOpenTofu
	for _, tc := range []struct {
		in   providers.Input
		want string
	}{
		{providers.Input{Name: ptr("t"), Type: &typ}, "module.path is required"},
		{providers.Input{Name: ptr("t"), Type: &typ, Module: ptr("nope")}, "module.path isn't in the scripts folder"},
		{providers.Input{Name: ptr("t"), Type: &typ, Module: ptr("do"), Script: ptr("aws.sh")}, "script is for script providers"},
		{providers.Input{Name: ptr("t"), Script: ptr("aws.sh"), Module: ptr("do")}, "module is for opentofu providers"},
		{providers.Input{Name: ptr("t"), Type: &typ, Module: ptr("do"), Timeout: ptr(-time.Second)}, "module.timeout must not be negative"},
	} {
		if _, err := h.svc.Create(ctx, tc.in); err == nil || !strings.HasPrefix(err.Error(), tc.want) {
			t.Errorf("%+v: %v, want %q", tc.in, err, tc.want)
		}
	}
	p, err := h.svc.Create(ctx, providers.Input{Name: ptr("tofu"), Type: &typ, Module: ptr("do"),
		Env: map[string]*string{"KEY": ptr("v")}})
	if err != nil {
		t.Fatal(err)
	}
	if p.Type != typ || p.Module.Path != "do" || p.Script.Path != "" || p.Module.Timeout != config.DefaultProviderTimeout {
		t.Errorf("created %+v", p)
	}
	if got, err := h.svc.Modules(); err != nil || !slices.Equal(got, []string{"aws-mod", "do"}) {
		t.Errorf("modules = %v, %v", got, err)
	}
	// A call gets the module folder resolved.
	if _, err := h.svc.Call(ctx, "tofu", "vm:1", providers.Request{Mode: providers.ModeStatus}); err != nil {
		t.Fatal(err)
	}
	real, _ := filepath.EvalSymlinks(filepath.Join(dir, "do"))
	if d := h.made[0]; d.Module.Path != real || d.Type != typ || d.Script.Path != "" {
		t.Errorf("made %+v", d)
	}
	// Another module clears the values, as another script does; a
	// script can't be given to it.
	if _, err := h.svc.Update(ctx, p.ID, providers.Input{Script: ptr("aws.sh")}); err == nil || !strings.Contains(err.Error(), "script is for") {
		t.Errorf("script on opentofu: %v", err)
	}
	up, err := h.svc.Update(ctx, p.ID, providers.Input{Module: ptr("aws-mod")})
	if err != nil || up.Module.Path != "aws-mod" || up.Env[0].Set {
		t.Errorf("update = %+v, %v", up, err)
	}
	if a := h.actions(); !strings.Contains(a[0], `"env_cleared":["KEY"]`) {
		t.Errorf("audit = %v", a)
	}
	// A module changed after it was chosen is refused at the call.
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "aws-mod", "evil.tf")); err != nil {
		t.Fatal(err)
	}
	_, err = h.svc.Call(ctx, "tofu", "vm:1", providers.Request{Mode: providers.ModeStatus})
	if pe, ok := errors.AsType[*providers.Error](err); !ok || pe.Kind != providers.KindStart || !strings.Contains(err.Error(), "holds a link") {
		t.Errorf("err = %v", err)
	}
	// A call's request names the provider and the resource.
	if err := h.svc.DeleteState(ctx, "tofu", "vm:1"); err != nil {
		t.Fatal(err)
	}
}

func TestRequestStateKey(t *testing.T) {
	t.Parallel()
	r := providers.Request{ProviderID: "id", Resource: "vm:1"}
	if r.StateKey() != "id/vm:1" || providers.StatePrefix("id") != "id/" {
		t.Errorf("key = %s, prefix = %s", r.StateKey(), providers.StatePrefix("id"))
	}
}
