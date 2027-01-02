package script

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/exectest"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
)

// self is the test binary, which acts as the fake script.
func self(t *testing.T) string {
	t.Helper()
	p, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// fake returns a Runner of the test binary with the behavior and env.
func fake(t *testing.T, clk clock.Clock, behavior string, env map[string]string) *Runner {
	t.Helper()
	decl := config.Provider{Name: "fake", Type: config.ProviderTypeScript,
		Script: config.ProviderScript{Path: self(t), Timeout: config.Duration(time.Minute)}}
	// A race build otherwise waits a second as it exits.
	vars := map[string]string{"FAKE_PROVIDER": behavior, "GORACE": "atexit_sleep_ms=0"}
	for k, v := range env {
		vars[k] = v
	}
	b, _ := json.Marshal(vars)
	if err := (&decl.Env).UnmarshalJSON(b); err != nil {
		t.Fatal(err)
	}
	return New(decl, Options{RunDir: filepath.Join(t.TempDir(), "runs"), Clock: clk})
}

func call(t *testing.T, r *Runner, mode providers.Mode) (providers.Response, *providers.Error) {
	t.Helper()
	resp, err := r.Call(context.Background(), providers.Request{Version: 1, Provider: "fake", Mode: mode})
	if err == nil {
		return resp, nil
	}
	var pe *providers.Error
	if !errors.As(err, &pe) {
		t.Fatalf("err = %v, not a *providers.Error", err)
	}
	return resp, pe
}

func TestScriptConforms(t *testing.T) {
	t.Parallel()
	providertest.Run(t, func(t *testing.T) providers.Provider {
		return fake(t, nil, "cloud", map[string]string{"FAKE_DIR": t.TempDir()})
	})
}

func TestScriptInterrupted(t *testing.T) {
	t.Parallel()
	providertest.RunInterrupted(t, func(t *testing.T) (providers.Provider, providertest.Hang) {
		clk := clock.NewFake(time.Unix(0, 0))
		p, ready := readiness(t)
		started := make(chan struct{})
		go func() {
			ready()
			close(started)
		}()
		return fake(t, clk, "hang", map[string]string{"FAKE_READY": p}),
			providertest.Hang{Started: started, Expire: func() { clk.Advance(time.Minute) }}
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

// TestFinishedWhenInterrupted runs a script that answers, with a state,
// once it gets SIGTERM: its response is returned whatever ended the call.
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
			r := fake(t, clk, "finish-on-term", map[string]string{"FAKE_READY": p})
			dl := deadlineCtx{Context: context.Background(), done: make(chan struct{})}
			ctx, cancel := context.WithCancel(dl)
			defer cancel()
			type res struct {
				resp providers.Response
				err  error
			}
			done := make(chan res, 1)
			go func() {
				resp, err := r.Call(ctx, providers.Request{Mode: providers.ModeRegions})
				done <- res{resp, err}
			}()
			ready()
			interrupt(cancel, clk, dl)
			got := <-done
			if got.err != nil {
				t.Fatalf("err = %v", got.err)
			}
			if !got.resp.State.Set || string(got.resp.State.Value) != `{"done":true}` {
				t.Errorf("state = %+v", got.resp.State)
			}
		})
	}
}

// TestInterruptedBadOutput checks a script that exits 0 with output that
// isn't a response, once interrupted, is reported as interrupted.
func TestInterruptedBadOutput(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Unix(0, 0))
	p, ready := readiness(t)
	r := fake(t, clk, "finish-on-term", map[string]string{"FAKE_READY": p, "FAKE_BAD_OUTPUT": "1"})
	ctx, cancel := context.WithCancel(context.Background())
	done := start(t, ctx, r)
	ready()
	cancel()
	got := <-done
	if got.pe == nil || got.pe.Kind != providers.KindCancelled {
		t.Errorf("err = %+v", got.pe)
	}
}

func TestRequestEnvironmentAndArguments(t *testing.T) {
	t.Setenv("TIDEPOOL_AUTH_SESSION_SECRET", "server-secret")
	t.Setenv("PASSED_ON", "passed")
	r := fake(t, nil, "echo", map[string]string{"PATH": "/custom/bin", "TOKEN": "s3cret"})
	r.decl.PassEnv = []string{"PASSED_ON", "NOT_SET"}
	req := providers.Request{Version: 1, Provider: "fake", Mode: providers.ModeCreate, Region: "r1",
		UserData: "#!/bin/sh\necho $(id) `id`; 'q' \"q\"\n", Labels: map[string]string{"a": "b"},
		Template: &providers.Template{Image: "img"}}
	resp, err := r.Call(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Request providers.Request `json:"request"`
		Args    []string          `json:"args"`
		Env     []string          `json:"env"`
		Cwd     string            `json:"cwd"`
	}
	if err := resp.Decode(&got); err != nil {
		t.Fatal(err)
	}
	if got.Request.UserData != req.UserData || got.Request.Region != "r1" || got.Request.Labels["a"] != "b" ||
		got.Request.Template.Image != "img" || string(got.Request.State) != "null" {
		t.Errorf("request = %+v", got.Request)
	}
	if !slices.Equal(got.Args, []string{"create"}) {
		t.Errorf("args = %v", got.Args)
	}
	got.Env = slices.DeleteFunc(got.Env, func(e string) bool {
		return strings.HasPrefix(e, "GOCOVERDIR=") || strings.HasPrefix(e, "GORACE=")
	})
	var home string
	for _, e := range got.Env {
		if v, ok := strings.CutPrefix(e, "HOME="); ok {
			home = v
		}
	}
	if filepath.Dir(home) != r.opts.RunDir || filepath.Base(got.Cwd) != filepath.Base(home) {
		t.Errorf("cwd = %s and HOME = %s, not a directory of %s", got.Cwd, home, r.opts.RunDir)
	}
	// The directory is named without the provider's name, so it stays
	// short.
	if name := filepath.Base(home); len(name) != RunNameLen || strings.Contains(name, "fake") {
		t.Errorf("run directory name = %q", name)
	}
	want := []string{
		"FAKE_PROVIDER=echo", "HOME=" + home, "LANG=C.UTF-8", "PASSED_ON=passed", "PATH=/custom/bin",
		"TIDEPOOL_PROVIDER=fake", "TIDEPOOL_PROVIDER_MODE=create", "TMPDIR=" + home, "TOKEN=s3cret",
	}
	if !slices.Equal(got.Env, want) {
		t.Errorf("env = %v\nwant %v", got.Env, want)
	}
	// The working directory is removed after the call.
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Errorf("working directory left behind: %v", err)
	}
}

func TestDefaultPath(t *testing.T) {
	t.Parallel()
	r := fake(t, nil, "echo", nil)
	resp, err := r.Call(context.Background(), providers.Request{Mode: providers.ModeRegions})
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Env []string `json:"env"`
	}
	if err := json.Unmarshal(resp.Result, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(got.Env, "PATH="+DefaultPath) {
		t.Errorf("env = %v", got.Env)
	}
}

// Exit 73 says that nothing was made, for a mode that makes a volume or a
// snapshot, and when the script wrote no result as well.
func TestExitNothingMade(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, exit, stdout string
		mode               providers.Mode
		want               bool
	}{
		{"volume", "73", "", providers.ModeVolumeCreate, true},
		{"snapshot", "73", "", providers.ModeSnapshotCreate, true},
		{"restore", "73", "", providers.ModeVolumeFromSnapshot, true},
		{"with a blank line", "73", "\n", providers.ModeVolumeCreate, false},
		{"with an id", "73", `{"result":{"volume_id":"v"}}`, providers.ModeVolumeCreate, false},
		{"with a broken id", "73", `{"result":{"volume_id":"v`, providers.ModeVolumeCreate, false},
		{"another mode", "73", "", providers.ModeStop, false},
		{"a server", "73", "", providers.ModeCreate, false},
		{"an ordinary exit", "1", "", providers.ModeVolumeCreate, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := fake(t, nil, "exit", map[string]string{"FAKE_EXIT": tc.exit, "FAKE_STDOUT": tc.stdout})
			_, pe := call(t, r, tc.mode)
			if pe == nil || pe.Kind != providers.KindExit || !pe.Degrades() || pe.MadeNothing() != tc.want {
				t.Errorf("err = %+v, want made nothing %v", pe, tc.want)
			}
		})
	}
}

// TestExitNothingMadeCutShort checks a result past the most a script may
// write, which is cut off, isn't taken for none.
func TestExitNothingMadeCutShort(t *testing.T) {
	t.Parallel()
	r := fake(t, nil, "exit", map[string]string{"FAKE_EXIT": "73", "FAKE_FLOOD": "1", "FAKE_STDOUT": `{"result":{"volume_id":"v"}}`})
	if _, pe := call(t, r, providers.ModeVolumeCreate); pe == nil || pe.Kind != providers.KindExit || pe.MadeNothing() {
		t.Errorf("err = %+v, want one that may have made it", pe)
	}
}

func TestExitStatuses(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, exit, stdout string
		kind               providers.Kind
		code               int
	}{
		{"unsupported", "64", "", providers.KindUnsupported, 64},
		{"failure", "1", `{"result":{}}`, providers.KindExit, 1},
		{"not json", "0", "nope", providers.KindResponse, 0},
		{"two objects", "0", "{} {}", providers.KindResponse, 0},
		{"unknown key", "0", `{"results":{}}`, providers.KindResponse, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := fake(t, nil, "exit", map[string]string{"FAKE_EXIT": tc.exit, "FAKE_STDOUT": tc.stdout, "FAKE_STDERR": "diagnostics\n"})
			_, pe := call(t, r, providers.ModeStop)
			if pe == nil || pe.Kind != tc.kind || pe.ExitCode != tc.code || pe.Stderr != "diagnostics\n" || pe.Provider != "fake" || pe.Mode != providers.ModeStop {
				t.Fatalf("err = %+v (stderr %q)", pe, pe.Stderr)
			}
			if (tc.kind == providers.KindUnsupported) != errors.Is(pe, providers.ErrUnsupported) {
				t.Errorf("errors.Is(ErrUnsupported) wrong for %v", pe)
			}
			if pe.Error() == "" {
				t.Error("empty message")
			}
		})
	}
}

func TestSuccess(t *testing.T) {
	t.Parallel()
	r := fake(t, nil, "exit", map[string]string{"FAKE_EXIT": "0",
		"FAKE_STDOUT": `{"result":{"regions":["a"]},"state":{"k":1},"cost_estimate":{"hourly_cents":2.5}}`})
	resp, pe := call(t, r, providers.ModeRegions)
	if pe != nil {
		t.Fatal(pe)
	}
	if !resp.State.Set || string(resp.State.Value) != `{"k":1}` || resp.CostEstimate.HourlyCents != 2.5 {
		t.Errorf("resp = %+v", resp)
	}
	// Empty output is an empty response.
	r = fake(t, nil, "exit", map[string]string{"FAKE_EXIT": "0"})
	resp, pe = call(t, r, providers.ModeStop)
	if pe != nil || resp.State.Set || resp.Result != nil {
		t.Errorf("empty: %+v %v", resp, pe)
	}
}

func TestOutputLimits(t *testing.T) {
	t.Parallel()
	_, pe := call(t, fake(t, nil, "big-stdout", nil), providers.ModeRegions)
	if pe == nil || pe.Kind != providers.KindResponse || !strings.Contains(pe.Error(), "over") {
		t.Errorf("big stdout: %v", pe)
	}
	_, pe = call(t, fake(t, nil, "big-stderr", nil), providers.ModeRegions)
	if pe == nil || pe.Kind != providers.KindExit {
		t.Fatalf("big stderr: %v", pe)
	}
	if !strings.HasPrefix(pe.Stderr, TruncatedMarker) || !strings.HasSuffix(pe.Stderr, "THE END") ||
		len(pe.Stderr) != len(TruncatedMarker)+providers.MaxStderr {
		t.Errorf("stderr is %d bytes: %.40q...", len(pe.Stderr), pe.Stderr)
	}
}

func TestStartFailures(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	notExec := filepath.Join(dir, "plain")
	if err := os.WriteFile(notExec, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "missing"), notExec} {
		r := New(config.Provider{Name: "p", Script: config.ProviderScript{Path: path, Timeout: config.Duration(time.Minute)}},
			Options{RunDir: filepath.Join(dir, "runs")})
		_, pe := call(t, r, providers.ModeRegions)
		if pe == nil || pe.Kind != providers.KindStart || !pe.Degrades() {
			t.Errorf("%s: %v", path, pe)
		}
	}
	// A run directory that can't be made.
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New(config.Provider{Name: "p", Script: config.ProviderScript{Path: self(t), Timeout: config.Duration(time.Minute)}},
		Options{RunDir: filepath.Join(blocker, "runs")})
	if _, pe := call(t, r, providers.ModeRegions); pe == nil || pe.Kind != providers.KindStart {
		t.Errorf("run dir: %v", pe)
	}
}

func TestShellScript(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "provider.sh")
	script := "#!/bin/sh\nset -eu\n[ \"$1\" = regions ] || exit 64\ncat >/dev/null\necho 'working' >&2\n" +
		"printf '%s\\n' '{\"result\":{\"regions\":[\"one\"]}}'\n"
	exectest.Write(t, path, script)
	r := New(config.Provider{Name: "sh", Script: config.ProviderScript{Path: path, Timeout: config.Duration(time.Minute)}},
		Options{RunDir: filepath.Join(t.TempDir(), "runs")})
	resp, pe := call(t, r, providers.ModeRegions)
	if pe != nil {
		t.Fatal(pe)
	}
	var got providers.RegionsResult
	if err := resp.Decode(&got); err != nil || !slices.Equal(got.Regions, []string{"one"}) {
		t.Errorf("regions = %v, %v", got, err)
	}
	if _, pe := call(t, r, providers.ModeSizes); pe == nil || pe.Kind != providers.KindUnsupported {
		t.Errorf("sizes: %v", pe)
	}
}

func TestNoReadLargeRequest(t *testing.T) {
	t.Parallel()
	r := fake(t, nil, "no-read", nil)
	_, err := r.Call(context.Background(), providers.Request{Mode: providers.ModeCreate, UserData: strings.Repeat("u", 1<<20)})
	if err != nil {
		t.Fatal(err)
	}
}

// readiness listens on a Unix socket the fake script connects to once it
// is ready, and returns its path and a function that waits for that.
// The wait fails the test, rather than hanging it, if the script never
// connects.
func readiness(t *testing.T) (string, func()) {
	t.Helper()
	// Unix socket paths are short; t.TempDir's can be too long.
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
			t.Fatalf("the script never became ready: %v", err)
		}
		_ = c.Close()
	}
}

type outcome struct {
	pe *providers.Error
}

func start(t *testing.T, ctx context.Context, r *Runner) <-chan outcome {
	t.Helper()
	done := make(chan outcome, 1)
	go func() {
		_, err := r.Call(ctx, providers.Request{Mode: providers.ModeCreate})
		var pe *providers.Error
		errors.As(err, &pe)
		done <- outcome{pe}
	}()
	return done
}

func TestTimeout(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Unix(0, 0))
	p, ready := readiness(t)
	r := fake(t, clk, "hang", map[string]string{"FAKE_READY": p})
	done := start(t, context.Background(), r)
	ready()
	clk.Advance(time.Minute)
	got := <-done
	if got.pe == nil || got.pe.Kind != providers.KindTimeout || !got.pe.Degrades() || got.pe.ExitCode != -1 {
		t.Errorf("err = %+v", got.pe)
	}
}

func TestKillAfterTermIgnored(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Unix(0, 0))
	p, ready := readiness(t)
	r := fake(t, clk, "ignore-term", map[string]string{"FAKE_READY": p})
	ctx, cancel := context.WithCancel(context.Background())
	done := start(t, ctx, r)
	ready()
	cancel()
	// The kill timer joins the timeout's once SIGTERM is sent.
	if err := clk.BlockUntil(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-done:
		t.Fatalf("returned before the kill: %+v", got.pe)
	default:
	}
	clk.Advance(DefaultKillDelay)
	got := <-done
	if got.pe == nil || got.pe.Kind != providers.KindCancelled || got.pe.Degrades() {
		t.Errorf("err = %+v", got.pe)
	}
}

func TestCancelledBeforeStart(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := fake(t, nil, "echo", nil).Call(ctx, providers.Request{Mode: providers.ModeRegions})
	var pe *providers.Error
	if !errors.As(err, &pe) || pe.Kind != providers.KindCancelled {
		t.Errorf("err = %v", err)
	}
}

func TestInvalidStateNotSent(t *testing.T) {
	t.Parallel()
	_, err := fake(t, nil, "echo", nil).Call(context.Background(), providers.Request{Mode: providers.ModeStatus, State: json.RawMessage("{")})
	var pe *providers.Error
	if !errors.As(err, &pe) || pe.Kind != providers.KindStart {
		t.Errorf("err = %v", err)
	}
}

func TestLeftoverProcessesKilled(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := fake(t, nil, "orphan", map[string]string{"FAKE_DIR": dir})
	// The child holds stdout open; the call returns only once it is
	// killed with the group.
	if _, pe := call(t, r, providers.ModeRegions); pe != nil {
		t.Fatal(pe)
	}
}

func TestEscapedProcessBackstop(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	clk := clock.NewFake(time.Unix(0, 0))
	r := fake(t, clk, "orphan", map[string]string{"FAKE_DIR": dir, "FAKE_SETSID": "1"})
	done := make(chan *providers.Error, 1)
	go func() {
		_, pe := call(t, r, providers.ModeRegions)
		done <- pe
	}()
	// The timeout timer, and the backstop once the script has exited.
	if err := clk.BlockUntil(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "child"))
	if err != nil {
		t.Fatal(err)
	}
	pid, _ := strconv.Atoi(string(b))
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	clk.Advance(DefaultKillDelay)
	if pe := <-done; pe != nil {
		t.Errorf("err = %v", pe)
	}
}

func TestFactory(t *testing.T) {
	t.Parallel()
	f := Factory(Options{RunDir: t.TempDir()})
	if _, err := f(config.Provider{Name: "x", Type: config.ProviderTypeScript}); err != nil {
		t.Error(err)
	}
	if _, err := f(config.Provider{Name: "x", Type: "opentofu"}); err == nil {
		t.Error("opentofu: no error")
	}
}

// TestExecTail runs a process whose standard output is kept from its
// end, as OpenTofu's log is.
func TestExecTail(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// The fake writes its coverage to TMPDIR.
	env := []string{"FAKE_PROVIDER=big-stdout", "GORACE=atexit_sleep_ms=0", "TMPDIR=" + dir}
	res, err := Exec(context.Background(), Command{Path: self(t), Args: []string{"regions"}, Dir: dir, Env: env,
		TailStdout: true, MaxStdout: 10})
	if err != nil {
		t.Fatal(err)
	}
	if got := string(res.Stdout); got != TruncatedMarker+`xxxxxxxx"}` || res.Code != 0 {
		t.Errorf("stdout = %q, code %d", got, res.Code)
	}
}

// TestExecHurry gives a stopped process its long KillDelay, until Hurry
// closes (a server shutting down), which cuts it to HurryDelay.
func TestExecHurry(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Unix(0, 0))
	p, ready := readiness(t)
	env := []string{"FAKE_PROVIDER=ignore-term", "FAKE_READY=" + p, "GORACE=atexit_sleep_ms=0"}
	hurry := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan Result, 1)
	go func() {
		res, err := Exec(ctx, Command{Path: self(t), Args: []string{"create"}, Dir: t.TempDir(), Env: env,
			KillDelay: 2 * time.Minute, Hurry: hurry, HurryDelay: DefaultKillDelay, Clock: clk})
		if err != nil {
			t.Error(err)
		}
		done <- res
	}()
	ready()
	cancel()
	if err := clk.BlockUntil(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	// Well within the grace, it is still running.
	clk.Advance(time.Minute)
	select {
	case res := <-done:
		t.Fatalf("killed within the grace: %+v", res)
	default:
	}
	close(hurry)
	if err := clk.BlockUntil(context.Background(), 2); err != nil {
		t.Fatal(err)
	}
	clk.Advance(DefaultKillDelay)
	if res := <-done; res.Code != -1 {
		t.Errorf("code = %d, want killed", res.Code)
	}
}
