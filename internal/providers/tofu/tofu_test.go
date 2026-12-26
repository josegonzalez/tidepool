package tofu

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

// tofuBinary returns the real OpenTofu, or skips the test without it.
// CI installs it through mise, so there the tests always run.
func tofuBinary(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("tofu")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("tofu isn't installed; CI must install it (mise install)")
		}
		t.Skip("tofu isn't installed: run `mise install` to run the OpenTofu tests")
	}
	return p
}

// env is one test's OpenTofu runner setup.
type env struct {
	st      *store.Store
	backend *Backend
	opts    Options
	dataDir string
}

func newEnv(t *testing.T, bin string, key []byte, encrypt bool) *env {
	t.Helper()
	st := storetest.New(t)
	b := NewBackend(BackendOptions{Store: st})
	t.Cleanup(func() { _ = b.Close() })
	dir := t.TempDir()
	o := config.OpenTofu{Binary: bin, StateEncryption: encrypt}
	return &env{st: st, backend: b, dataDir: dir, opts: Options{
		RunDir:   filepath.Join(dir, config.ProviderRunsDir),
		CacheDir: filepath.Join(dir, config.ProviderCacheDir, "tofu"),
		OpenTofu: func() config.OpenTofu { return o },
		Key:      key, Backend: b, Store: st,
	}}
}

// shortDir is a temporary folder in /tmp, removed after the test, for
// Unix sockets: t.TempDir is too long for them on macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "tp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.RemoveAll(dir); err != nil {
			t.Error(err)
		}
	})
	return dir
}

func testModule(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs("testdata/module")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func (e *env) runner(path string) *Runner {
	return New(config.Provider{Name: "tofu", Type: config.ProviderTypeOpenTofu,
		Module: config.ProviderModule{Path: path, Timeout: config.Duration(time.Minute)}}, e.opts)
}

// describe is err with the provider's log, for a failure message.
func describe(err error) string {
	if pe, ok := errors.AsType[*providers.Error](err); ok {
		return pe.Error() + "\n" + pe.Stderr
	}
	return err.Error()
}

func testKey() []byte { return []byte("0123456789abcdef0123456789abcdef") }

// TestTofuConforms runs with encrypted states, as the product does. It is
// the only pass of the conformance suite that does (test/tofudocker).
func TestTofuConforms(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	providertest.Run(t, func(t *testing.T) providers.Provider {
		return newEnv(t, bin, testKey(), true).runner(testModule(t))
	})
}

func TestStateEncrypted(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	e := newEnv(t, bin, testKey(), true)
	r := e.runner(testModule(t))
	req := providers.Request{Mode: providers.ModeCreate, ProviderID: "p", Resource: "vm:1",
		VM: &providers.VM{ID: "1"}, UserData: "very-secret-user-data"}
	if _, err := r.Call(context.Background(), req); err != nil {
		t.Fatal(describe(err))
	}
	var state, inputs []byte
	if err := e.st.DB().QueryRow(`SELECT state FROM provider_state WHERE resource_key = 'p/vm:1' AND kind = 'tofu'`).Scan(&state); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DB().QueryRow(`SELECT state FROM provider_state WHERE resource_key = 'p/vm:1' AND kind = 'tofu-inputs'`).Scan(&inputs); err != nil {
		t.Fatal(err)
	}
	for _, b := range [][]byte{state, inputs} {
		if strings.Contains(string(b), "very-secret-user-data") {
			t.Errorf("stored in the clear: %.200s", b)
		}
	}
	if !strings.Contains(string(state), "encrypted_data") {
		t.Errorf("state isn't encrypted: %.200s", state)
	}
	if enc, err := HasEncryptedState(context.Background(), e.st); err != nil || !enc {
		t.Errorf("HasEncryptedState = %v, %v", enc, err)
	}
}

func storedState(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	var state []byte
	if err := st.DB().QueryRow(`SELECT state FROM provider_state WHERE resource_key = ? AND kind = 'tofu'`, key).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return string(state)
}

// TestStateMigrates saves a state unencrypted, then turns encryption on:
// the next call reads it and saves it encrypted; turned off again, it
// is read and saved unencrypted.
func TestStateMigrates(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	e := newEnv(t, bin, testKey(), false)
	o := config.OpenTofu{Binary: bin}
	e.opts.OpenTofu = func() config.OpenTofu { return o }
	r := e.runner(testModule(t))
	ctx := context.Background()
	req := providers.Request{Mode: providers.ModeCreate, ProviderID: "p", Resource: "vm:1", VM: &providers.VM{ID: "1"}}
	if _, err := r.Call(ctx, req); err != nil {
		t.Fatal(describe(err))
	}
	if s := storedState(t, e.st, "p/vm:1"); strings.Contains(s, "encrypted_data") || !strings.Contains(s, "terraform_data") {
		t.Fatalf("state = %.200s", s)
	}
	o.StateEncryption = true
	req.Mode = providers.ModeStop
	if _, err := r.Call(ctx, req); err != nil {
		t.Fatal(describe(err))
	}
	if s := storedState(t, e.st, "p/vm:1"); !strings.Contains(s, "encrypted_data") {
		t.Fatalf("not encrypted after migrating: %.200s", s)
	}
	o.StateEncryption = false
	req.Mode = providers.ModeStart
	if _, err := r.Call(ctx, req); err != nil {
		t.Fatal(describe(err))
	}
	if s := storedState(t, e.st, "p/vm:1"); strings.Contains(s, "encrypted_data") {
		t.Fatalf("still encrypted: %.200s", s)
	}
}

// TestModuleSource fetches the module with tofu init -from-module.
func TestModuleSource(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	e := newEnv(t, bin, nil, false)
	r := New(config.Provider{Name: "src", Type: config.ProviderTypeOpenTofu,
		Module: config.ProviderModule{Source: testModule(t), Timeout: config.Duration(time.Minute)}}, e.opts)
	resp, err := r.Call(context.Background(), providers.Request{Mode: providers.ModeCreate, ProviderID: "p", Resource: "vm:1",
		VM: &providers.VM{ID: "7"}})
	if err != nil {
		t.Fatal(describe(err))
	}
	var cr providers.CreateResult
	if err := resp.Decode(&cr); err != nil || cr.InstanceID != "i-7" {
		t.Errorf("create = %+v, %v", cr, err)
	}
	if s := storedState(t, e.st, "p/vm:1"); strings.Contains(s, "encrypted_data") {
		t.Errorf("encrypted without a key: %.200s", s)
	}
}

// providerModule writes a module that needs a provider OpenTofu finds
// in the module's implied local mirror, so init needs no registry. The
// provider is a stub that can't start, so apply fails after init.
func providerModule(t *testing.T) string {
	t.Helper()
	return pluginModule(t, []byte("#!/bin/sh\nexit 1\n"))
}

// pluginModule is providerModule with stub as the provider.
func pluginModule(t *testing.T, stub []byte) string {
	t.Helper()
	dir := t.TempDir()
	plat := filepath.Join(dir, "terraform.d", "plugins", "example.com", "test", "stub", "1.0.0", runtime.GOOS+"_"+runtime.GOARCH)
	if err := os.MkdirAll(plat, 0o700); err != nil {
		t.Fatal(err)
	}
	exectest.Write(t, filepath.Join(plat, "terraform-provider-stub_v1.0.0"), string(stub))
	main := `terraform {
  required_providers {
    stub = { source = "example.com/test/stub" }
  }
}
variable "tidepool_user_data" {
  type      = string
  sensitive = true
  default   = ""
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.tf"), []byte(main), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestPluginCache keeps the lock file the first init writes for a
// module that ships none, so later calls install from the plugin cache.
func TestPluginCache(t *testing.T) {
	t.Parallel()
	e := newEnv(t, tofuBinary(t), nil, false)
	mod := providerModule(t)
	r := e.runner(mod)
	call := func() string {
		t.Helper()
		_, err := r.Call(context.Background(), providers.Request{Mode: providers.ModeCreate, ProviderID: "p", Resource: "vm:1",
			VM: &providers.VM{ID: "7"}})
		pe, ok := errors.AsType[*providers.Error](err)
		if !ok {
			t.Fatalf("the stub provider started: %v", err)
		}
		return pe.Stderr
	}
	if log := call(); strings.Contains(log, "Detected previously-installed") || !strings.Contains(log, "Installing example.com/test/stub") {
		t.Fatalf("first init: %s", log)
	}
	k, err := loadLock(context.Background(), e.st, lockKey("p", ""))
	if err != nil || k == nil || !strings.Contains(k.Lock, `provider "example.com/test/stub"`) {
		t.Fatalf("kept lock = %+v, %v", k, err)
	}
	if log := call(); !strings.Contains(log, "Reusing previous version of example.com/test/stub from the dependency lock file") ||
		!strings.Contains(log, "Using example.com/test/stub v1.0.0 from the shared cache directory") {
		t.Errorf("second init: %s", log)
	}
	// A changed module doesn't take the lock file kept for the old one.
	if err := os.WriteFile(filepath.Join(mod, "extra.tf"), []byte("locals {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if log := call(); strings.Contains(log, "Reusing previous version") {
		t.Errorf("changed module: %s", log)
	}
	k2, err := loadLock(context.Background(), e.st, lockKey("p", ""))
	if err != nil || k2 == nil || k2.Module == k.Module {
		t.Errorf("kept lock after the change = %+v, %v", k2, err)
	}
}

// TestPluginSocket runs a module whose provider makes its Unix socket as
// go-plugin does (helper_test.go), for a provider with a 64-character
// name and a data directory in t.TempDir, which is long on macOS: the
// socket's path fits, in the call's own socket folder.
func TestPluginSocket(t *testing.T) {
	t.Parallel()
	bin := tofuBinary(t)
	// The test binary is the plugin, run by a script since it is over
	// the module's size limit.
	stub := []byte("#!/bin/sh\nexec " + shellQuote(self(t)) + " \"$@\"\n")
	e := newEnv(t, bin, nil, false)
	record := filepath.Join(t.TempDir(), "plugin")
	name := strings.Repeat("p", 64)
	r := New(config.Provider{Name: name, Type: config.ProviderTypeOpenTofu,
		Env:    config.EnvFromMap(map[string]string{"FAKE_PLUGIN": record}),
		Module: config.ProviderModule{Path: pluginModule(t, stub), Timeout: config.Duration(time.Minute)}}, e.opts)
	_, err := r.Call(context.Background(), providers.Request{Mode: providers.ModeCreate, ProviderID: "p", Resource: "vm:1",
		VM: &providers.VM{ID: "7"}})
	if _, ok := errors.AsType[*providers.Error](err); !ok {
		t.Fatalf("the stub provider served: %v", err)
	}
	b, rerr := os.ReadFile(record)
	if rerr != nil {
		t.Fatalf("the stub provider didn't run: %v\n%s", rerr, describe(err))
	}
	socket, listenErr, _ := strings.Cut(string(b), "\n")
	if listenErr != "" {
		t.Fatalf("listening on %s (%d bytes): %s", socket, len(socket), listenErr)
	}
	socketDir := filepath.Dir(socket)
	if filepath.Dir(socketDir) != filepath.Clean(os.TempDir()) || !strings.HasPrefix(filepath.Base(socketDir), "tp") {
		t.Errorf("socket = %s, not in a call's folder of %s", socket, os.TempDir())
	}
	if _, err := os.Stat(socketDir); !os.IsNotExist(err) {
		t.Errorf("the socket folder is left: %v", err)
	}
	if left, _ := os.ReadDir(e.opts.RunDir); len(left) != 0 {
		t.Errorf("run folders left: %v", left)
	}
}
