package tofu

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/providers/script"
)

func self(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fakeRig is a runner whose OpenTofu is the fake.
type fakeRig struct {
	*env
	r    *Runner
	dir  string
	decl config.Provider
}

func fake(t *testing.T, clk clock.Clock, behavior string, vars map[string]string) *fakeRig {
	t.Helper()
	e := newEnv(t, self(t), testKey(), true)
	e.opts.Clock = clk
	dir := t.TempDir()
	env := map[string]string{"FAKE_TOFU": behavior, "FAKE_DIR": dir, "GORACE": "atexit_sleep_ms=0"}
	maps.Copy(env, vars)
	decl := config.Provider{Name: "fake", Type: config.ProviderTypeOpenTofu, Env: config.EnvFromMap(env),
		Module: config.ProviderModule{Path: testModule(t), Timeout: config.Duration(time.Minute)}}
	return &fakeRig{env: e, r: New(decl, e.opts), dir: dir, decl: decl}
}

func (f *fakeRig) calls(t *testing.T) []fakeCall {
	t.Helper()
	file, err := os.Open(filepath.Join(f.dir, "calls"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	var out []fakeCall
	sc := bufio.NewScanner(file)
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		var c fakeCall
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func req(mode providers.Mode) providers.Request {
	return providers.Request{Version: 1, Provider: "fake", Mode: mode, ProviderID: "pid", Resource: "vm:1"}
}

func createReq() providers.Request {
	r := req(providers.ModeCreate)
	r.VM = &providers.VM{ID: "1", Name: "box", Owner: "alice"}
	r.Region, r.Labels, r.UserData = "local", map[string]string{"tidepool.vm": "1"}, "#cloud-config\n$(nope)"
	r.Template = &providers.Template{ID: "t", Image: "img"}
	return r
}

func must(t *testing.T, r *Runner, rq providers.Request) providers.Response {
	t.Helper()
	resp, err := r.Call(context.Background(), rq)
	if err != nil {
		t.Fatal(describe(err))
	}
	return resp
}

func mustFail(t *testing.T, r *Runner, rq providers.Request, kind providers.Kind) *providers.Error {
	t.Helper()
	_, err := r.Call(context.Background(), rq)
	pe, ok := errors.AsType[*providers.Error](err)
	if !ok || pe.Kind != kind {
		t.Fatalf("err = %v, want %s", err, kind)
	}
	return pe
}

func envOf(c fakeCall) map[string]string {
	m := map[string]string{}
	for _, kv := range c.Env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestFakeLifecycle(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"instance_id":{"value":"i-1"},` +
		`"addresses":{"value":{"public":["192.0.2.1"],"private":[]}},"cost_estimate":{"value":{"hourly_cents":2}}}`})
	resp := must(t, f.r, createReq())
	var cr providers.CreateResult
	if err := resp.Decode(&cr); err != nil || cr.InstanceID != "i-1" || cr.Addresses.Public[0] != "192.0.2.1" {
		t.Errorf("create = %+v, %v", cr, err)
	}
	if resp.CostEstimate == nil || resp.CostEstimate.HourlyCents != 2 || resp.State.Set {
		t.Errorf("response = %+v", resp)
	}
	calls := f.calls(t)
	if len(calls) != 3 || calls[0].Args[1] != "init" || calls[1].Args[1] != "apply" || calls[2].Args[1] != "output" {
		t.Fatalf("calls = %+v", calls)
	}
	apply := calls[1]
	for _, want := range []string{"-auto-approve", "-input=false", "-no-color"} {
		if !slices.Contains(apply.Args, want) {
			t.Errorf("apply args = %v, missing %s", apply.Args, want)
		}
	}
	e := envOf(apply)
	runDir := e["HOME"]
	if !strings.HasSuffix(apply.Dir, runDir) || apply.Args[0] != "-chdir="+filepath.Join(runDir, "module") {
		t.Errorf("chdir = %s, dir = %s, HOME = %s", apply.Args[0], apply.Dir, runDir)
	}
	vm, _ := apply.Vars["tidepool_vm"].(map[string]any)
	if vm["id"] != "1" || vm["name"] != "box" || vm["owner"] != "alice" || vm["region"] != "local" ||
		apply.Vars["tidepool_power"] != "on" || apply.Vars["tidepool_user_data"] != "#cloud-config\n$(nope)" {
		t.Errorf("vars = %v", apply.Vars)
	}
	if opts, ok := apply.Vars["tidepool_provider_options"].(map[string]any); !ok || len(opts) != 0 {
		t.Errorf("provider options = %v", apply.Vars["tidepool_provider_options"])
	}
	if !slices.Contains(apply.Files, BackendFile) || !slices.Contains(apply.Files, "main.tf") {
		t.Errorf("files = %v", apply.Files)
	}
	if e["PATH"] != "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" ||
		e["TMPDIR"] != runDir || e["TF_DATA_DIR"] != filepath.Join(runDir, "data") ||
		e["TF_PLUGIN_CACHE_DIR"] != f.opts.CacheDir || e["TF_CLI_CONFIG_FILE"] != os.DevNull || e["TF_INPUT"] != "0" ||
		e["TIDEPOOL_PROVIDER"] != "fake" || e["TIDEPOOL_PROVIDER_MODE"] != "create" {
		t.Errorf("env = %v", e)
	}
	// The plugins' sockets go in a folder of the call's own in the
	// temporary folder, removed with the run.
	socketDir := e["PLUGIN_UNIX_SOCKET_DIR"]
	if filepath.Dir(socketDir) != filepath.Clean(os.TempDir()) {
		t.Errorf("PLUGIN_UNIX_SOCKET_DIR = %s", socketDir)
	}
	if _, err := os.Stat(socketDir); !os.IsNotExist(err) {
		t.Errorf("the socket folder is left: %v", err)
	}
	// The run folder is named without the provider's name, so it stays
	// short.
	if filepath.Dir(runDir) != f.opts.RunDir || len(filepath.Base(runDir)) != script.RunNameLen {
		t.Errorf("run folder = %s", runDir)
	}
	if !strings.Contains(e["TF_ENCRYPTION"], `"enforced":true`) || strings.Contains(e["TF_ENCRYPTION"], "unencrypted") {
		t.Errorf("TF_ENCRYPTION = %s", e["TF_ENCRYPTION"])
	}
	pw := e["TF_HTTP_PASSWORD"]
	if pw == "" || e["TF_HTTP_USERNAME"] == "" || !strings.HasSuffix(e["TF_HTTP_ADDRESS"], "/tofu/state/pid%2Fvm:1") {
		t.Errorf("backend env = %v", e)
	}
	for _, c := range calls {
		for _, a := range c.Args {
			if strings.Contains(a, pw) {
				t.Errorf("the password is in the arguments: %v", c.Args)
			}
		}
	}
	if _, err := os.Stat(runDir); !os.IsNotExist(err) {
		t.Errorf("the run directory is left: %v", err)
	}

	must(t, f.r, req(providers.ModeStop))
	calls = f.calls(t)
	if stop := calls[4]; stop.Vars["tidepool_power"] != "off" || stop.Vars["tidepool_user_data"] != "#cloud-config\n$(nope)" {
		t.Errorf("stop vars = %v", stop.Vars)
	}
	status := func(want string) {
		t.Helper()
		var st providers.StatusResult
		if err := must(t, f.r, req(providers.ModeStatus)).Decode(&st); err != nil || st.State != want {
			t.Errorf("status = %+v, %v; want %s", st, err, want)
		}
	}
	status(providers.StateStopped)
	if refresh := f.calls(t)[7]; !slices.Contains(refresh.Args, "-refresh-only") {
		t.Errorf("status args = %v", refresh.Args)
	}
	list := func(labels map[string]string) []providers.Instance {
		t.Helper()
		var lr providers.ListResult
		rq := providers.Request{Mode: providers.ModeList, ProviderID: "pid", Labels: labels}
		if err := must(t, f.r, rq).Decode(&lr); err != nil {
			t.Fatal(err)
		}
		return lr.Instances
	}
	if got := list(map[string]string{"tidepool.vm": "1"}); len(got) != 1 || got[0].InstanceID != "i-1" || got[0].State != providers.StateStopped {
		t.Errorf("list = %+v", got)
	}
	if got := list(map[string]string{"tidepool.vm": "2"}); len(got) != 0 {
		t.Errorf("list of another = %+v", got)
	}
	must(t, f.r, req(providers.ModeStart))
	status(providers.StateRunning)
	n := len(f.calls(t))
	must(t, f.r, req(providers.ModeDestroy))
	if d := f.calls(t)[n+1]; d.Args[1] != "destroy" || len(f.calls(t)) != n+2 {
		t.Errorf("destroy = %+v", f.calls(t)[n:])
	}
	var rows int
	_ = f.st.DB().QueryRow(`SELECT count(*) FROM provider_state`).Scan(&rows)
	if rows != 0 {
		t.Errorf("%d rows left after destroy", rows)
	}
	n = len(f.calls(t))
	status(providers.StateGone)
	must(t, f.r, req(providers.ModeDestroy))
	if len(f.calls(t)) != n {
		t.Error("tofu ran for a resource that is gone")
	}
	_ = mustFail(t, f.r, req(providers.ModeStart), providers.KindStart)
}

func TestFakeFailures(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		behavior, outputs string
		kind              providers.Kind
		log               string
	}{
		{"fail", "", providers.KindExit, "boom"},
		{"fail-init", "", providers.KindExit, "init failed"},
		{"fail-output", "", providers.KindResponse, "$ tofu output"},
		{"big-output", "", providers.KindResponse, ""},
		{"ok", "nope", providers.KindResponse, ""},
		{"ok", `{"instance_id":{"value":1}}`, providers.KindResponse, ""},
		{"ok", `{"instance_id":{"value":"i"},"addresses":{"value":{"v6":[]}}}`, providers.KindResponse, ""},
		{"ok", `{"instance_id":{"value":"i"},"cost_estimate":{"value":{"x":1}}}`, providers.KindResponse, ""},
		{"ok", `{"instance_id":{"value":null}}`, providers.KindResponse, ""},
	} {
		f := fake(t, nil, tc.behavior, map[string]string{"FAKE_OUTPUTS": tc.outputs})
		pe := mustFail(t, f.r, createReq(), tc.kind)
		if !strings.Contains(pe.Stderr, tc.log) || !pe.Degrades() {
			t.Errorf("%s %s: log = %q", tc.behavior, tc.outputs, pe.Stderr)
		}
		// A failed create keeps its inputs, so whatever it made can
		// be destroyed.
		rec, err := loadRecord(context.Background(), f.st, testKey(), "pid/vm:1")
		if err != nil || rec == nil || rec.InstanceID != "" {
			t.Errorf("%s: record = %+v, %v", tc.behavior, rec, err)
		}
	}
	// It is listed as pending, without an id, so reconciliation sees it;
	// start and stop refuse it rather than create it afresh.
	f0 := fake(t, nil, "fail", nil)
	_ = mustFail(t, f0.r, createReq(), providers.KindExit)
	var list providers.ListResult
	if err := must(t, f0.r, providers.Request{Mode: providers.ModeList, ProviderID: "pid"}).Decode(&list); err != nil ||
		len(list.Instances) != 1 || list.Instances[0].State != providers.StatePending || list.Instances[0].InstanceID != "" {
		t.Errorf("list = %+v, %v", list, err)
	}
	for _, mode := range []providers.Mode{providers.ModeStart, providers.ModeStop} {
		if pe := mustFail(t, f0.r, req(mode), providers.KindStart); !strings.Contains(pe.Error(), "didn't finish") {
			t.Errorf("%s: %v", mode, pe)
		}
	}
	// A module that answers no instance after a refresh reports the
	// instance gone.
	f := fake(t, nil, "ok", nil)
	must(t, f.r, createReq())
	f.r.decl.Env = append(f.r.decl.Env, config.EnvVar{Name: "FAKE_OUTPUTS", Value: `{}`})
	var st providers.StatusResult
	if err := must(t, f.r, req(providers.ModeStatus)).Decode(&st); err != nil || st.State != providers.StateGone {
		t.Errorf("status = %+v, %v", st, err)
	}
}

func TestFakeRefusals(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", nil)
	// A module without tidepool.json supports none of the optional modes.
	f.r.decl.Module.Path = bareModule(t)
	for _, m := range []providers.Mode{providers.ModeVolumeCreate, providers.ModeSnapshotCreate, providers.ModeRegions, providers.ModeSizes} {
		pe := mustFail(t, f.r, req(m), providers.KindUnsupported)
		if !errors.Is(pe, providers.ErrUnsupported) || pe.Degrades() {
			t.Errorf("%s: %v", m, pe)
		}
	}
	if _, err := os.Stat(filepath.Join(f.dir, "calls")); !os.IsNotExist(err) {
		t.Errorf("OpenTofu ran for an unsupported mode: %v", err)
	}
	// A mode that isn't one.
	_ = mustFail(t, f.r, req("nope"), providers.KindUnsupported)
	f.r.decl.Module.Path = testModule(t)
	noResource := createReq()
	noResource.Resource = ""
	_ = mustFail(t, f.r, noResource, providers.KindStart)
	_ = mustFail(t, f.r, providers.Request{Mode: providers.ModeList}, providers.KindStart)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := f.r.Call(ctx, createReq()); err == nil {
		t.Error("a cancelled call ran")
	}

	// No binary, and encryption without a key.
	g := fake(t, nil, "ok", nil)
	o := config.OpenTofu{Binary: filepath.Join(t.TempDir(), "missing"), StateEncryption: true}
	g.r.opts.OpenTofu = func() config.OpenTofu { return o }
	_ = mustFail(t, g.r, createReq(), providers.KindStart)
	o.Binary = self(t)
	g.r.opts.Key = nil
	pe := mustFail(t, g.r, createReq(), providers.KindStart)
	if !strings.Contains(pe.Error(), "restart") {
		t.Errorf("no key: %v", pe)
	}

	// A module that has Tidepool's backend file, or a link in a database
	// provider's module.
	mod := t.TempDir()
	writeFile(t, filepath.Join(mod, BackendFile), "")
	h := fake(t, nil, "ok", nil)
	h.r.decl.Module.Path, h.r.decl.Module.Strict = mod, true
	_ = mustFail(t, h.r, createReq(), providers.KindStart)
	_ = os.Remove(filepath.Join(mod, BackendFile))
	if err := os.Symlink("/etc/passwd", filepath.Join(mod, "x.tf")); err != nil {
		t.Fatal(err)
	}
	_ = mustFail(t, h.r, createReq(), providers.KindStart)

	// A closed backend, and a run directory that can't be made.
	h = fake(t, nil, "ok", nil)
	_ = h.backend.Close()
	_ = mustFail(t, h.r, createReq(), providers.KindStart)
	h = fake(t, nil, "ok", nil)
	blocker := filepath.Join(t.TempDir(), "file")
	writeFile(t, blocker, "")
	h.r.opts.RunDir = filepath.Join(blocker, "runs")
	_ = mustFail(t, h.r, createReq(), providers.KindStart)
	h.r.opts.RunDir, h.r.opts.CacheDir = t.TempDir(), filepath.Join(blocker, "cache")
	_ = mustFail(t, h.r, createReq(), providers.KindStart)

	// A temporary folder too long for the plugins' sockets, or missing:
	// the call is refused before OpenTofu runs, and its folders removed.
	long := filepath.Join(t.TempDir(), strings.Repeat("d", 100))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tmp := range []string{long, filepath.Join(long, "missing")} {
		h = fake(t, nil, "ok", nil)
		h.r.opts.SocketTemp = tmp
		pe = mustFail(t, h.r, createReq(), providers.KindStart)
		if !strings.Contains(pe.Error(), "socket") {
			t.Errorf("%s: %v", tmp, pe)
		}
		if left, _ := os.ReadDir(h.r.opts.RunDir); len(left) != 0 {
			t.Errorf("run folders left: %v", left)
		}
		if _, err := os.Stat(filepath.Join(h.dir, "calls")); !os.IsNotExist(err) {
			t.Errorf("OpenTofu ran: %v", err)
		}
	}
	if pe := mustFail(t, h.r, createReq(), providers.KindStart); strings.Contains(pe.Error(), "TMPDIR") {
		t.Errorf("missing folder: %v", pe)
	}
	if left, _ := os.ReadDir(long); len(left) != 0 {
		t.Errorf("socket folders left: %v", left)
	}

	// A long data directory works: the sockets aren't in it.
	h = fake(t, nil, "ok", nil)
	h.r.opts.RunDir = filepath.Join(h.dataDir, strings.Repeat("d", 100), config.ProviderRunsDir)
	must(t, h.r, createReq())

	// A record the key doesn't open.
	h = fake(t, nil, "ok", nil)
	must(t, h.r, createReq())
	h.r.opts.Key = []byte("another key of thirty-two bytes!")
	_ = mustFail(t, h.r, req(providers.ModeStatus), providers.KindStart)
	_ = mustFail(t, h.r, providers.Request{Mode: providers.ModeList, ProviderID: "pid"}, providers.KindStart)
}

func TestCheckSocketDir(t *testing.T) {
	t.Parallel()
	if maxSocketPath("linux") != 107 || maxSocketPath("darwin") != 103 || maxSocketPath("freebsd") != 103 {
		t.Errorf("maxSocketPath = %d, %d, %d", maxSocketPath("linux"), maxSocketPath("darwin"), maxSocketPath("freebsd"))
	}
	// /tmp/tp<up to 10 digits>, the socket folder on Linux.
	if err := checkSocketDir("/tmp/tp1234567890", 103); err != nil {
		t.Error(err)
	}
	fits := strings.Repeat("d", 103-socketName)
	if err := checkSocketDir(fits, 103); err != nil {
		t.Errorf("%d bytes: %v", len(fits), err)
	}
	err := checkSocketDir(fits+"d", 103)
	if err == nil || !strings.Contains(err.Error(), "TMPDIR") || !strings.Contains(err.Error(), "up to 104 bytes") ||
		!strings.Contains(err.Error(), "at least 1 bytes shorter") {
		t.Errorf("one byte over: %v", err)
	}
	// What a socket of the longest name allowed takes on this system.
	dir := shortDir(t)
	long := filepath.Join(dir, strings.Repeat("s", maxSocketPath(runtime.GOOS)-socketName-len(dir)-1))
	if err := os.Mkdir(long, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := checkSocketDir(long, maxSocketPath(runtime.GOOS)); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", filepath.Join(long, "plugin"+strings.Repeat("9", 10)))
	if err != nil {
		t.Fatalf("a socket checkSocketDir allows: %v", err)
	}
	_ = l.Close()
	if _, err := net.Listen("unix", filepath.Join(long, "plugin"+strings.Repeat("9", 11))); err == nil {
		t.Error("a socket one byte longer listens: the limit is too low")
	}
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestFakeEnvironment(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", map[string]string{"TF_HTTP_ADDRESS": "http://evil", "TF_ENCRYPTION": "evil", "TF_HTTP_SKIP_CERT_VERIFICATION": "1",
		"PLUGIN_UNIX_SOCKET_DIR": "/evil"})
	f.r.decl.PassEnv = []string{"FAKE_PASSED", "FAKE_UNSET"}
	f.r.opts.LookupEnv = func(name string) (string, bool) {
		if name == "FAKE_PASSED" {
			return "yes", true
		}
		return "", false
	}
	must(t, f.r, createReq())
	e := envOf(f.calls(t)[1])
	if strings.Contains(e["TF_HTTP_ADDRESS"], "evil") || strings.Contains(e["TF_ENCRYPTION"], "evil") ||
		strings.Contains(e["PLUGIN_UNIX_SOCKET_DIR"], "evil") {
		t.Errorf("a provider's variable replaced Tidepool's: %v", e)
	}
	if _, ok := e["TF_HTTP_SKIP_CERT_VERIFICATION"]; ok || e["FAKE_PASSED"] != "yes" {
		t.Errorf("env = %v", e)
	}
	if _, ok := e["FAKE_UNSET"]; ok {
		t.Error("an unset variable was passed")
	}

	// Without a key, no encryption is configured.
	g := fake(t, nil, "ok", nil)
	g.r.opts.Key = nil
	o := config.OpenTofu{Binary: self(t)}
	g.r.opts.OpenTofu = func() config.OpenTofu { return o }
	must(t, g.r, createReq())
	if _, ok := envOf(g.calls(t)[1])["TF_ENCRYPTION"]; ok {
		t.Error("TF_ENCRYPTION without a key")
	}
}

func TestFakeLogCut(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "big-log", nil)
	pe := mustFail(t, f.r, createReq(), providers.KindExit)
	if !strings.HasPrefix(pe.Stderr, script.TruncatedMarker) || !strings.HasSuffix(pe.Stderr, "THE END") {
		t.Errorf("log = %.100q...", pe.Stderr)
	}
}

func TestFakeStoreFails(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", nil)
	must(t, f.r, createReq())
	_ = f.st.Close()
	_ = mustFail(t, f.r, req(providers.ModeStatus), providers.KindStart)
	_ = mustFail(t, f.r, providers.Request{Mode: providers.ModeList, ProviderID: "pid"}, providers.KindStart)
	if err := saveRecord(context.Background(), f.st, nil, "k", &record{}, time.Now()); err == nil {
		t.Error("saveRecord: no error")
	}
	if err := deleteResource(context.Background(), f.st, "k"); err == nil {
		t.Error("deleteResource: no error")
	}
}

func TestFakeModuleSource(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", nil)
	src := "git::https://user:s3cret@example.com/mod.git?ref=v1"
	f.r.decl.Module = config.ProviderModule{Source: src, Timeout: config.Duration(time.Minute)}
	must(t, f.r, createReq())
	calls := f.calls(t)
	// The source reaches OpenTofu in its environment, for the fetch
	// only, never in its arguments.
	if len(calls) != 4 || !slices.Contains(calls[0].Env, "TF_CLI_ARGS_init=-from-module='"+src+"'") ||
		!slices.Contains(calls[0].Args, "-backend=false") || len(calls[0].Files) != 0 || calls[1].Args[1] != "init" {
		t.Errorf("calls = %+v", calls)
	}
	for _, c := range calls {
		if strings.Contains(strings.Join(c.Args, " "), "s3cret") {
			t.Errorf("the source is in the arguments: %v", c.Args)
		}
	}
	for _, c := range calls[1:] {
		if slices.ContainsFunc(c.Env, func(e string) bool { return strings.HasPrefix(e, "TF_CLI_ARGS") }) {
			t.Errorf("TF_CLI_ARGS_init reached %v", c.Args)
		}
	}
	// The log shows the source without its credentials.
	f.r.decl.Env = append(f.r.decl.Env, config.EnvVar{Name: "FAKE_TOFU", Value: "fail-init"})
	slices.SortStableFunc(f.r.decl.Env, func(a, b config.EnvVar) int { return strings.Compare(a.Name, b.Name) })
	pe := mustFail(t, f.r, createReq(), providers.KindExit)
	if strings.Contains(pe.Stderr, "s3cret") || !strings.Contains(pe.Stderr, "https://***@example.com/mod.git?ref=***") {
		t.Errorf("log = %q", pe.Stderr)
	}
	if got := shellQuote("a'b"); got != `'a'\''b'` {
		t.Errorf("shellQuote = %s", got)
	}
}

// The user data's lines, a join token among them, stay out of the log
// even when a module shows them.
func TestFakeLogRedactsUserData(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "fail", nil)
	rq := createReq()
	rq.UserData = "#cloud-config\nruncmd:\n  - tidepool-agent join --token jt_0123456789abcdef\n"
	pe := mustFail(t, f.r, rq, providers.KindExit)
	if strings.Contains(pe.Stderr, "jt_0123456789abcdef") || !strings.Contains(pe.Stderr, "runcmd:") ||
		!strings.Contains(pe.Stderr, "***") {
		t.Errorf("log = %q", pe.Stderr)
	}
}

func readiness(t *testing.T) (string, func()) {
	t.Helper()
	dir, err := os.MkdirTemp("", "ready")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p := filepath.Join(dir, "s")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return p, func() {
		t.Helper()
		_ = l.(*net.UnixListener).SetDeadline(time.Now().Add(30 * time.Second))
		c, err := l.Accept()
		if err != nil {
			t.Errorf("the fake never became ready: %v", err)
			return
		}
		_ = c.Close()
	}
}

func TestFakeInterrupted(t *testing.T) {
	t.Parallel()
	providertest.RunInterrupted(t, func(t *testing.T) (providers.Provider, providertest.Hang) {
		clk := clock.NewFake(time.Unix(0, 0))
		p, ready := readiness(t)
		started := make(chan struct{})
		go func() {
			ready()
			close(started)
		}()
		f := fake(t, clk, "hang", map[string]string{"FAKE_READY": p})
		rq := createReq()
		return f.r, providertest.Hang{Started: started, Expire: func() { clk.Advance(time.Minute) }, Request: &rq}
	})
}

// deadlineCtx is a context whose deadline passes when the test says.
type deadlineCtx struct {
	context.Context
	done chan struct{}
}

func (c deadlineCtx) Done() <-chan struct{} { return c.done }

func (c deadlineCtx) Err() error {
	select {
	case <-c.done:
		return context.DeadlineExceeded
	default:
		return nil
	}
}

// TestFinishedWhenInterrupted runs a module whose apply finishes once it
// gets SIGTERM: the call succeeds and is recorded, whatever ended it.
func TestFinishedWhenInterrupted(t *testing.T) {
	t.Parallel()
	for name, interrupt := range map[string]func(cancel context.CancelFunc, clk *clock.Fake, dl deadlineCtx){
		"cancelled": func(cancel context.CancelFunc, _ *clock.Fake, _ deadlineCtx) { cancel() },
		"timed out": func(_ context.CancelFunc, clk *clock.Fake, _ deadlineCtx) { clk.Advance(time.Minute) },
		"deadline":  func(_ context.CancelFunc, _ *clock.Fake, dl deadlineCtx) { close(dl.done) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			clk := clock.NewFake(time.Unix(0, 0))
			p, ready := readiness(t)
			f := fake(t, clk, "finish-on-term", map[string]string{"FAKE_READY": p})
			dl := deadlineCtx{Context: context.Background(), done: make(chan struct{})}
			ctx, cancel := context.WithCancel(dl)
			defer cancel()
			type res struct {
				resp providers.Response
				err  error
			}
			done := make(chan res, 1)
			go func() {
				resp, err := f.r.Call(ctx, createReq())
				done <- res{resp, err}
			}()
			ready()
			interrupt(cancel, clk, dl)
			got := <-done
			if got.err != nil {
				t.Fatal(describe(got.err))
			}
			if rec, err := loadRecord(context.Background(), f.st, testKey(), "pid/vm:1"); err != nil || rec == nil || rec.InstanceID != "i-1" {
				t.Errorf("record = %+v, %v", rec, err)
			}
		})
	}
}

func TestFactory(t *testing.T) {
	t.Parallel()
	f := Factory(Options{})
	if _, err := f(config.Provider{Name: "x", Type: config.ProviderTypeScript}); err == nil {
		t.Error("script: no error")
	}
	p, err := f(config.Provider{Name: "x", Type: config.ProviderTypeOpenTofu})
	if err != nil || p.(*Runner).opts.KillDelay == 0 {
		t.Errorf("opentofu: %v", err)
	}
}

// A cancelled call gives OpenTofu opentofu.cancel_grace to write its
// state, until the server starts shutting down, which cuts it to the
// kill delay.
func TestCancelGrace(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Unix(0, 0))
	p, ready := readiness(t)
	f := fake(t, clk, "ignore-term", map[string]string{"FAKE_READY": p})
	o := f.r.opts.OpenTofu()
	o.CancelGrace = config.Duration(2 * time.Minute)
	f.r.opts.OpenTofu = func() config.OpenTofu { return o }
	stopping := make(chan struct{})
	f.r.opts.Stopping = stopping
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := f.r.Call(ctx, createReq())
		done <- err
	}()
	ready()
	cancel()
	// The call's timeout and the kill after the grace.
	if err := clk.BlockUntil(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	clk.Advance(script.DefaultKillDelay)
	select {
	case err := <-done:
		t.Fatalf("killed within the grace: %v", err)
	default:
	}
	close(stopping)
	if err := clk.BlockUntil(context.Background(), 3); err != nil {
		t.Fatal(err)
	}
	clk.Advance(script.DefaultKillDelay)
	if pe, ok := errors.AsType[*providers.Error](<-done); !ok || pe.Kind != providers.KindCancelled {
		t.Errorf("err = %v", pe)
	}
	// What was created before is kept, so it can still be destroyed.
	if rec, err := loadRecord(context.Background(), f.st, testKey(), "pid/vm:1"); err != nil || rec == nil {
		t.Errorf("record = %+v, %v", rec, err)
	}
}

// TestOutOfRangeEstimate checks a module's estimate out of range is
// dropped, with why, and the create still succeeds (§7.21.2).
func TestOutOfRangeEstimate(t *testing.T) {
	t.Parallel()
	f := fake(t, nil, "ok", map[string]string{"FAKE_OUTPUTS": `{"instance_id":{"value":"i-1"},` +
		`"addresses":{"value":{"public":[],"private":[]}},"cost_estimate":{"value":{"hourly_cents":-3}}}`})
	resp := must(t, f.r, createReq())
	if resp.CostEstimate != nil || !strings.Contains(resp.CostProblem, "the hourly rate -3") {
		t.Errorf("response = %+v", resp)
	}
}
