package agent

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// The fake binaries' contents name their versions, which fakeVersion
// reads as `version` would print them.
func bin(version string) string { return "binary " + version }

func fakeVersion(_ context.Context, path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	v, ok := strings.CutPrefix(string(b), "binary ")
	if !ok {
		return "", errors.New("exit status 2")
	}
	return v + "\n", nil
}

// execCall is one exec: the binary in place then, and the upgrade's
// state.
type execCall struct {
	path, data string
	mode       os.FileMode
	args       []string
	state      upgradeState
}

// upgrading is an agent whose upgrades exec a fake that records each
// call and fails, as exec does when it can't run the binary.
type upgrading struct {
	*Agent
	exe, dir string
	logs     *logtest.Buffer

	mu    sync.Mutex
	execs []execCall
	// release, when set, holds each of the machine's commands until it
	// is closed.
	release chan struct{}
}

func (u *upgrading) calls() []execCall {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]execCall(nil), u.execs...)
}

func (u *upgrading) read(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(u.exe)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// newUpgrading returns an agent of vm1 of version, running from a
// binary of that version, with its state in dir.
func (e *env) newUpgrading(t *testing.T, version, dir string) *upgrading {
	t.Helper()
	u := &upgrading{exe: filepath.Join(t.TempDir(), "tidepool"), dir: dir, logs: &logtest.Buffer{}}
	//exectest:never-run the tests replace exec, and check the mode.
	if err := os.WriteFile(u.exe, []byte(bin(version)), 0o750); err != nil { // #nosec G306 -- a test binary.
		t.Fatal(err)
	}
	a, err := New(Options{URL: e.url, CAPEM: e.pki.TLSCAPEM(), StateDir: dir, JoinToken: e.joinToken, Version: version,
		Backoff: Backoff{Min: time.Second, Max: time.Minute, Rand: func() float64 { return 0 }},
		Clock:   e.clock, Logger: slog.New(slog.NewJSONHandler(u.logs, nil)),
		Executable: u.exe, Arch: "amd64", Args: []string{"tidepool", "agent"}, RunVersion: fakeVersion, System: u.machine(t),
		Exec: func(path string, args, _ []string) error {
			b, _ := os.ReadFile(path)
			fi, _ := os.Stat(path)
			st, _ := loadUpgrade(dir)
			u.mu.Lock()
			u.execs = append(u.execs, execCall{path: path, data: string(b), mode: fi.Mode().Perm(), args: args, state: st})
			u.mu.Unlock()
			return errors.New("exec failed")
		}})
	if err != nil {
		t.Fatal(err)
	}
	u.Agent = a
	return u
}

// TestUpgradeInstallsAndExecs has the control server run 2.0.0: the
// agent downloads its binary, checks it, puts it in place of its own
// and execs it with its arguments. The fake exec fails, so the agent
// puts the old binary back and reports the failure in its next hello,
// and doesn't try that binary again.
func TestUpgradeInstallsAndExecs(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	run(t, u.Agent)

	eventually(t, "an exec", func() bool { return len(u.calls()) == 1 })
	c := u.calls()[0]
	if c.path != u.exe || c.data != bin("2.0.0") || c.mode != 0o750 || strings.Join(c.args, " ") != "tidepool agent" {
		t.Errorf("exec = %+v", c)
	}
	if p := c.state.Pending; p == nil || p.From != "1.0.0" || p.To != "2.0.0" || len(p.SHA256) != 64 {
		t.Errorf("state at exec = %+v", c.state)
	}
	eventually(t, "the failure audited", func() bool { return strings.Contains(e.audited(t), "agent.upgrade_failed failure") })
	if got := u.read(t); got != bin("1.0.0") {
		t.Errorf("after the failed exec the binary is %q", got)
	}
	if _, err := os.Stat(u.exe + ".old"); err == nil {
		t.Error("the backup is left")
	}
	// The agent marks the failure reported once its tunnel opens, which
	// can be after the server audited it.
	eventually(t, "the failure marked reported", func() bool {
		st, _ := loadUpgrade(u.dir)
		return st.Failed != nil && st.Failed.Reported
	})
	st, _ := loadUpgrade(u.dir)
	if f := st.Failed; f == nil || f.Target != "2.0.0" || !strings.Contains(f.Error, "exec failed") || st.Pending != nil {
		t.Errorf("state = %+v %+v", st.Pending, st.Failed)
	}
	// The tunnel that reported the failure finds the binary that failed,
	// and doesn't install it again until FailedRetry.
	eventually(t, "the binary skipped", func() bool {
		return strings.Contains(u.logs.String(), "not trying a binary that failed again yet")
	})
	if len(u.calls()) != 1 {
		t.Errorf("the failed binary was tried again: %d execs", len(u.calls()))
	}
}

// TestUpgradeTrialCommits starts the new binary as the exec would: it is
// on trial until its tunnel has stayed open, then keeps itself.
func TestUpgradeTrialCommits(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	_ = os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"},
		Failed: &failedUpgrade{Version: "1.0.0", Target: "1.5.0", Error: "old failure", At: e.clock.Now(), Reported: true}})
	run(t, u.Agent)
	e.tunnelSerial(t, "")
	st, _ := loadUpgrade(dir)
	if p := st.Pending; p == nil || !p.Started || p.Clean {
		t.Fatalf("on trial, state = %+v", st.Pending)
	}
	e.advanceUntil(t, "the trial's end", time.Second, func() bool { return strings.Contains(u.logs.String(), `"msg":"agent: upgraded"`) })
	if _, err := os.Stat(u.exe + ".old"); err == nil {
		t.Error("the backup is kept after the trial")
	}
	if st, _ := loadUpgrade(dir); st.Pending != nil || st.Failed == nil {
		t.Errorf("after the trial, state = %+v %+v", st.Pending, st.Failed)
	}
	if len(u.calls()) != 0 {
		t.Error("the trial execed")
	}
}

// TestUpgradeTrialCleanStop stops an agent on trial: it isn't taken for
// a crash when it starts again.
func TestUpgradeTrialCleanStop(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	stop := run(t, u.Agent)
	eventually(t, "the trial", func() bool { return strings.Contains(u.logs.String(), "on trial") })
	stop()
	if st, _ := loadUpgrade(dir); st.Pending == nil || !st.Pending.Clean {
		t.Fatalf("state = %+v", st.Pending)
	}
	u2 := e.newUpgrading(t, "2.0.0", dir)
	run(t, u2.Agent)
	eventually(t, "the trial", func() bool { return strings.Contains(u2.logs.String(), "on trial") })
	if len(u2.calls()) != 0 {
		t.Error("a clean stop was rolled back")
	}
}

// TestUpgradeRollsBackAfterCrash starts an agent whose trial started
// and didn't end cleanly: the new binary crashed, so the old one goes
// back and runs, and the next hello reports it.
func TestUpgradeRollsBackAfterCrash(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	_ = os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0", SHA256: "ab",
		Started: true}})
	run(t, u.Agent)
	eventually(t, "the rollback's exec", func() bool { return len(u.calls()) == 1 })
	if c := u.calls()[0]; c.data != bin("1.0.0") || c.state.Failed == nil || c.state.Failed.Version != "1.0.0" ||
		!strings.Contains(c.state.Failed.Error, "rolled back: the upgraded agent exited") {
		t.Errorf("exec = %+v %+v", c, c.state.Failed)
	}
	// The fake exec failed, so this agent goes on, and reports it.
	eventually(t, "the failure audited", func() bool { return strings.Contains(e.audited(t), "agent.upgrade_failed failure") })
}

// TestUpgradeDidntStart starts the old binary while an upgrade is
// pending and its binary is in place: the new one never ran.
func TestUpgradeDidntStart(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	u := e.newUpgrading(t, "1.0.0", dir)
	_ = os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600)
	sum, _ := hashFile(u.exe)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0", SHA256: hex.EncodeToString(sum)}})
	u.resumeUpgrade()
	st, _ := loadUpgrade(dir)
	if st.Pending != nil || st.Failed == nil || st.Failed.Error != "the upgraded agent didn't start" {
		t.Errorf("state = %+v %+v", st.Pending, st.Failed)
	}
	if _, err := os.Stat(u.exe + ".old"); err == nil {
		t.Error("the backup is kept")
	}
	if until := u.up.skip[skipKey("2.0.0", hex.EncodeToString(sum))]; !until.After(e.clock.Now()) {
		t.Error("the binary that didn't start may be tried again at once")
	}
}

// TestUpgradeNotInstalled starts the agent after it stopped between
// saving the upgrade and putting the new binary in place, with the
// download left beside it: nothing failed, and nothing is kept.
func TestUpgradeNotInstalled(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	u := e.newUpgrading(t, "1.0.0", dir)
	_ = os.Link(u.exe, u.exe+".old")
	stale := filepath.Join(filepath.Dir(u.exe), tempPrefix+"123")
	_ = os.WriteFile(stale, []byte(bin("2.0.0")), 0o600)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0", SHA256: "ab"}})
	u.resumeUpgrade()
	if st, _ := loadUpgrade(dir); st.Pending != nil || st.Failed != nil {
		t.Errorf("state = %+v %+v", st.Pending, st.Failed)
	}
	for _, f := range []string{u.exe + ".old", stale} {
		if _, err := os.Stat(f); err == nil {
			t.Errorf("%s is kept", f)
		}
	}
	if !upgradeDue(u.Agent, "2.0.0") || u.read(t) != bin("1.0.0") {
		t.Error("the upgrade that never ran isn't due")
	}
}

// upgradeDue reports whether a's upgrade to sv is due now.
func upgradeDue(a *Agent, sv string) bool {
	at, ok := a.upgradeAt(sv)
	return ok && !at.After(a.clock.Now())
}

// waitRetrying waits for cond, which the agent's goroutines make true.
// An attempt that fails, as a connection refused while the server still
// counts the agent's earlier ones on a loaded machine, has the agent try
// again after a wait on its clock: once the agent logs one, the clock
// moves by that wait at each poll, so the retry runs whenever its timer
// is armed.
func (u *upgrading) waitRetrying(t *testing.T, e *env, what string, cond func() bool) {
	t.Helper()
	var wait time.Duration
	eventually(t, what, func() bool {
		if cond() {
			return true
		}
		if waits := retryWaits(u.logs.String()); len(waits) > 0 {
			wait = waits[len(waits)-1]
		}
		if wait > 0 {
			e.clock.Advance(wait)
		}
		return false
	})
}

// retryWaits returns the waits of the agent's "trying again" log lines,
// oldest first.
func retryWaits(logs string) []time.Duration {
	var waits []time.Duration
	for line := range strings.Lines(logs) {
		var l struct{ Msg, Wait string }
		if json.Unmarshal([]byte(line), &l) != nil || !strings.HasSuffix(l.Msg, "; trying again") {
			continue
		}
		if d, err := time.ParseDuration(l.Wait); err == nil {
			waits = append(waits, d)
		}
	}
	return waits
}

// TestUpgradeRefusals serves binaries the agent must refuse, each
// failure recorded and reported, and the agent's own binary kept.
func TestUpgradeRefusals(t *testing.T) {
	t.Parallel()
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, tc := range map[string]struct {
		serve func(e *env)
		want  string
	}{
		"another signer": {func(e *env) { e.serveBinaries(t, "2.0.0", other, map[string]string{"amd64": bin("2.0.0")}) },
			"signature doesn't match"},
		"another version": {func(e *env) {
			e.serveBinaries(t, "3.0.0", nil, map[string]string{"amd64": bin("3.0.0")})
			e.mu.Lock()
			e.version = "2.0.0"
			e.mu.Unlock()
		}, `a binary of version "3.0.0"`},
		"changed after signing": {func(e *env) {
			st := e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
			b, _ := st.Get("amd64")
			_ = os.WriteFile(b.Path, []byte(bin("2.0.1")), 0o600)
		}, "doesn't match its signed hash"},
		"doesn't run": {func(e *env) { e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": "garbage"}) }, "doesn't run"},
		"names another version": {func(e *env) { e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.1")}) },
			`is version "2.0.1"`},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, server.AgentLimits{})
			e.newToken(t)
			tc.serve(e)
			u := e.newUpgrading(t, "1.0.0", t.TempDir())
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("agent logs:\n%s", u.logs.String())
				}
			})
			run(t, u.Agent)
			u.waitRetrying(t, e, "the failure", func() bool {
				st, _ := loadUpgrade(u.dir)
				return st.Failed != nil && st.Failed.Reported
			})
			st, _ := loadUpgrade(u.dir)
			if !strings.Contains(st.Failed.Error, tc.want) {
				t.Errorf("error = %q, want %q", st.Failed.Error, tc.want)
			}
			if got := u.read(t); got != bin("1.0.0") || len(u.calls()) != 0 {
				t.Errorf("binary = %q, %d execs", got, len(u.calls()))
			}
			ents, _ := os.ReadDir(filepath.Dir(u.exe))
			if len(ents) != 1 {
				t.Errorf("files beside the binary: %v", ents)
			}
		})
	}
}

// TestUpgradeSameBinary serves the agent's own binary under another
// version: there is nothing to install, and nothing is reported.
func TestUpgradeSameBinary(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("1.0.0")})
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	run(t, u.Agent)
	eventually(t, "the check", func() bool { return strings.Contains(u.logs.String(), "serves this agent's own binary") })
	if upgradeDue(u.Agent, "2.0.0") {
		t.Error("the same binary is due again")
	}
	if st, _ := loadUpgrade(u.dir); st.Failed != nil {
		t.Errorf("failure = %+v", st.Failed)
	}
}

// TestUpgradeUnwritable can't write beside its binary: the failure is
// reported.
func TestUpgradeUnwritable(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root writes anywhere")
	}
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	_ = os.Chmod(filepath.Dir(u.exe), 0o555)
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(u.exe), 0o755) })
	run(t, u.Agent)
	eventually(t, "the failure", func() bool {
		st, _ := loadUpgrade(u.dir)
		return st.Failed != nil && strings.Contains(st.Failed.Error, "writing the new binary")
	})
}

// TestTryUpgradeFailures fails the steps between the check and the
// exec: keeping the old binary, saving the state, and replacing it.
func TestTryUpgradeFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	stateFile := filepath.Join(t.TempDir(), "file")
	_ = os.WriteFile(stateFile, nil, 0o600)
	for name, tc := range map[string]struct {
		dir   string
		setup func(u *upgrading)
		want  string
	}{
		"backup in the way": {t.TempDir(), func(u *upgrading) {
			_ = os.MkdirAll(filepath.Join(u.exe+".old", "x"), 0o755)
		}, "keeping the running binary"},
		"state unsaved": {t.TempDir(), func(u *upgrading) { u.Agent.dir = filepath.Join(stateFile, "state") }, "saving the upgrade state"},
	} {
		u := e.newUpgrading(t, "1.0.0", tc.dir)
		tc.setup(u)
		id := u.joinFor(t, e)
		if _, err := u.tryUpgrade(t.Context(), id, "2.0.0", func() {}); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: tryUpgrade = %v", name, err)
		}
		if got := u.read(t); got != bin("1.0.0") {
			t.Errorf("%s: binary = %q", name, got)
		}
	}
}

// TestUpgradeBusyBinary has the new binary be "text file busy", as it is
// while a process started during the download still holds it open: the
// agent runs the same file again until it isn't, and gives up in the end.
func TestUpgradeBusyBinary(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	for name, tc := range map[string]struct {
		busy, runs int
		want       string
	}{
		"for a moment": {2, 3, "starting the new binary: exec failed"},
		"for good":     {busyTries, busyTries, "the new binary doesn't run: fork/exec"},
	} {
		u := e.newUpgrading(t, "1.0.0", t.TempDir())
		id := u.joinFor(t, e)
		clk := clock.NewFake(e.clock.Now())
		u.clock = clk
		var paths []string
		u.up.runVersion = func(ctx context.Context, path string) (string, error) {
			paths = append(paths, path)
			if len(paths) <= tc.busy {
				return "", &os.PathError{Op: "fork/exec", Path: path, Err: syscall.ETXTBSY}
			}
			return fakeVersion(ctx, path)
		}
		done := make(chan error, 1)
		go func() {
			_, err := u.tryUpgrade(t.Context(), id, "2.0.0", func() {})
			done <- err
		}()
		for range tc.runs - 1 {
			if err := clk.BlockUntil(t.Context(), 1); err != nil {
				t.Fatal(err)
			}
			clk.Advance(busyWait)
		}
		if err := <-done; err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("busy %s: tryUpgrade = %v, want %q", name, err, tc.want)
		}
		if len(paths) != tc.runs || len(slices.Compact(paths)) != 1 {
			t.Errorf("busy %s: ran %v, want the same file %d times", name, paths, tc.runs)
		}
	}
	// The agent stops while it waits.
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	ctx, cancel := context.WithCancel(t.Context())
	u.up.runVersion = func(context.Context, string) (string, error) {
		cancel()
		return "", syscall.ETXTBSY
	}
	if _, err := u.newVersion(ctx, u.exe); !errors.Is(err, syscall.ETXTBSY) {
		t.Errorf("newVersion as the agent stops = %v", err)
	}
}

// joinFor joins as vm1 with a new token and returns the identity.
func (u *upgrading) joinFor(t *testing.T, e *env) Identity {
	t.Helper()
	e.newToken(t)
	tok, _ := e.joinToken()
	id, err := u.join(t.Context(), tok)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func saveState(t *testing.T, dir string, st upgradeState) {
	t.Helper()
	if err := saveUpgrade(dir, st); err != nil {
		t.Fatal(err)
	}
}

func TestAgentFault(t *testing.T) {
	t.Parallel()
	for err, want := range map[error]bool{
		&tunnel.StatusError{Status: 400}:                                                     true,
		&tunnel.StatusError{Status: 426}:                                                     true,
		&tunnel.StatusError{Status: 401}:                                                     false,
		&tunnel.StatusError{Status: 408}:                                                     false,
		&tunnel.StatusError{Status: 429}:                                                     false,
		&tunnel.StatusError{Status: 503}:                                                     false,
		fmt.Errorf("x: %w", x509.UnknownAuthorityError{}):                                    false,
		&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}:            false,
		&net.OpError{Op: "dial", Err: errors.New("connection refused")}:                      false,
		context.DeadlineExceeded:                                                             false,
		fmt.Errorf("x: %w", x509.HostnameError{Certificate: &x509.Certificate{}, Host: "h"}): false,
	} {
		if got := agentFault(err); got != want {
			t.Errorf("agentFault(%v) = %v", err, got)
		}
	}
}

// TestTrialFault rolls back a binary on trial whose tunnel the server
// refuses for a reason that points at the agent, and not for a network
// failure.
func TestTrialFault(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	if u.trialFault(t.Context(), &tunnel.StatusError{Status: 400}) {
		t.Fatal("rolled back without a trial")
	}
	_ = os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	u.resumeUpgrade()
	if u.trialFault(t.Context(), context.DeadlineExceeded) {
		t.Fatal("a timeout rolled back")
	}
	if !u.trialFault(t.Context(), &tunnel.StatusError{Status: 400}) {
		t.Fatal("a 400 didn't roll back")
	}
	if c := u.calls(); len(c) != 1 || c[0].data != bin("1.0.0") {
		t.Errorf("execs = %+v", c)
	}
	// A rollback without its backup keeps the new binary.
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	u.resumeUpgrade()
	u.rollback(errors.New("test"))
	if !strings.Contains(u.logs.String(), "rolling back the upgrade failed") {
		t.Errorf("logs = %s", u.logs)
	}
}

// TestSessionKeepsTrialOnTLSFailure has the tunnel of an agent on trial
// fail its TLS handshake, as a network attacker can make it: the new
// binary isn't rolled back.
func TestSessionKeepsTrialOnTLSFailure(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	_ = os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	u.resumeUpgrade()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u.trust = newTrust(t.TempDir(), certPEM(t, k, e.clock.Now(), time.Hour), nil, u.log)
	if err := u.session(t.Context(), identityAt(t, e.clock.Now())); err == nil {
		t.Fatal("session succeeded")
	}
	if len(u.calls()) != 0 {
		t.Errorf("a TLS failure rolled back: %s", u.logs)
	}
}

func TestUpgradeStateFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if st, err := loadUpgrade(dir); err != nil || st.Pending != nil {
		t.Fatalf("missing = %+v %v", st, err)
	}
	_ = os.WriteFile(filepath.Join(dir, upgradeFile), []byte("{"), 0o600)
	if _, err := loadUpgrade(dir); err == nil {
		t.Error("bad JSON loaded")
	}
	// The agent starts without a state it can't read.
	e := newEnv(t, server.AgentLimits{})
	u := e.newUpgrading(t, "1.0.0", dir)
	u.resumeUpgrade()
	if !strings.Contains(u.logs.String(), "reading the upgrade state") {
		t.Errorf("logs = %s", u.logs)
	}
	_ = os.Remove(filepath.Join(dir, upgradeFile))
	_ = os.Mkdir(filepath.Join(dir, upgradeFile), 0o700)
	_ = os.WriteFile(filepath.Join(dir, upgradeFile, "x"), nil, 0o600)
	if _, err := loadUpgrade(dir); err == nil {
		t.Error("a directory loaded")
	}
	if err := saveUpgrade(dir, upgradeState{}); err == nil {
		t.Error("removing a directory succeeded")
	}
	// Saving fails: logged.
	u.up.last = &failedUpgrade{}
	u.saveUpgrade()
	if !strings.Contains(u.logs.String(), "saving the upgrade state") {
		t.Errorf("logs = %s", u.logs)
	}
	file := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(file, nil, 0o600)
	if err := saveUpgrade(filepath.Join(file, "d"), upgradeState{Failed: &failedUpgrade{}}); err == nil {
		t.Error("saved under a file")
	}
}

func TestFailClipsTheError(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	u.fail("1.0.0", "2.0.0", "", errors.New(strings.Repeat("é", 200)))
	if f := u.up.last; len(f.Error) > maxReported || !strings.HasSuffix(f.Error, "...") {
		t.Errorf("error = %d bytes %q", len(f.Error), f.Error)
	}
	h := u.hello()
	if h.UpgradeTarget != "2.0.0" || h.Arch != "amd64" || h.Version != "1.0.0" {
		t.Errorf("hello = %+v", h)
	}
	if !upgradeDue(u.Agent, "3.0.0") || upgradeDue(u.Agent, "2.0.0") || upgradeDue(u.Agent, "1.0.0") || upgradeDue(u.Agent, "") {
		t.Error("upgradeDue")
	}
	e.clock.Advance(FailedRetry)
	if !upgradeDue(u.Agent, "2.0.0") {
		t.Error("a failed version isn't due after FailedRetry")
	}
}

func TestUpgradesOff(t *testing.T) {
	t.Parallel()
	u := newUpgrader(Options{CAPEM: []byte("not PEM"), Executable: "/x"})
	if u.on() {
		t.Error("on without a CA key")
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := certPEM(t, k, time.Now(), time.Hour)
	if u := newUpgrader(Options{CAPEM: ca}); u.on() {
		t.Error("on without an executable")
	}
	u = newUpgrader(Options{CAPEM: ca, Executable: "/x"})
	if !u.on() || u.args == nil || u.exec == nil || u.runVersion == nil {
		t.Errorf("defaults = %+v", u)
	}
	// An agent without upgrades does nothing about them.
	a := &Agent{up: &upgrader{}}
	a.resumeUpgrade()
	if _, ok := a.upgradeAt("2"); ok {
		t.Error("due with upgrades off")
	}
}

func TestRunVersion(t *testing.T) {
	t.Parallel()
	out, err := runVersion(t.Context(), "/bin/echo")
	if err != nil || out != "version\n" {
		t.Errorf("runVersion = %q, %v", out, err)
	}
	if _, err := hashFile(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Error("hashed a missing file")
	}
	if _, err := hashFile(t.TempDir()); err == nil {
		t.Error("hashed a directory")
	}
	if clipServer(strings.Repeat("x", 100)) != strings.Repeat("x", 64)+"..." || clipServer("x") != "x" {
		t.Error("clipServer")
	}
}

// TestCloseOnExec marks an inherited descriptor close-on-exec, and
// leaves stdio alone.
func TestCloseOnExec(t *testing.T) {
	// Not parallel: it changes the process's descriptors.
	fd, err := syscall.Open(filepath.Join(t.TempDir(), "f"), syscall.O_CREAT|syscall.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Close(fd) }()
	if flags, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); flags&unix.FD_CLOEXEC != 0 && runtime.GOOS == "linux" {
		t.Fatal("the descriptor is already close-on-exec")
	}
	closeOnExec()
	if flags, _ := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); flags&unix.FD_CLOEXEC == 0 {
		t.Error("the descriptor isn't close-on-exec")
	}
	if flags, _ := unix.FcntlInt(2, unix.F_GETFD, 0); flags&unix.FD_CLOEXEC != 0 {
		t.Error("stderr is close-on-exec")
	}
	if err := execSelf(filepath.Join(t.TempDir(), "missing"), []string{"x"}, nil); err == nil {
		t.Error("exec of a missing binary succeeded")
	}
	b, _ := json.Marshal(upgradeState{})
	if string(b) != "{}" {
		t.Errorf("empty state = %s", b)
	}
}

// TestUpgradeTemporaryFailures has downloads fail for reasons that may
// pass: none is recorded or reported, and the agent tries again on its
// backoff in the same tunnel, until the binary installs.
func TestUpgradeTemporaryFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.mu.Lock()
	e.version = "2.0.0"
	e.mu.Unlock()
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	run(t, u.Agent)
	eventually(t, "the 404", func() bool { return strings.Count(u.logs.String(), "downloading the upgrade failed") == 1 })

	// A download that breaks off is temporary too.
	st := e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	whole := e.binary
	e.mu.Lock()
	e.binary = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		whole.ServeHTTP(&cutWriter{ResponseWriter: w, n: 4}, r)
	})
	e.mu.Unlock()
	e.advanceUntil(t, "the broken download", time.Second, func() bool {
		return strings.Count(u.logs.String(), "downloading the upgrade failed") == 2
	})
	if !strings.Contains(u.logs.String(), "unexpected EOF") {
		t.Errorf("logs = %s", u.logs)
	}
	e.mu.Lock()
	e.binary = whole
	e.mu.Unlock()
	e.advanceUntil(t, "the exec", time.Second, func() bool { return len(u.calls()) == 1 })
	if _, ok := st.Get("amd64"); !ok || u.calls()[0].data != bin("2.0.0") {
		t.Errorf("exec = %+v", u.calls())
	}
	if strings.Contains(e.audited(t), "/404") {
		t.Error("a temporary failure was audited")
	}
}

// cutWriter writes n bytes of the body, then breaks the connection off.
type cutWriter struct {
	http.ResponseWriter
	n int
}

func (w *cutWriter) Write(p []byte) (int, error) {
	if len(p) > w.n {
		_, _ = w.ResponseWriter.Write(p[:w.n])
		_ = http.NewResponseController(w.ResponseWriter).Flush()
		panic(http.ErrAbortHandler)
	}
	w.n -= len(p)
	return w.ResponseWriter.Write(p)
}

// TestUpgradeRetryAfter waits as long as a 429 asks before trying
// again.
func TestUpgradeRetryAfter(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.mu.Lock()
	e.binary = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "600")
		server.WriteError(w, http.StatusTooManyRequests, "too_many_downloads", "later")
	})
	e.mu.Unlock()
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	id := u.joinFor(t, e)
	if u.upgrade(t.Context(), id, "2.0.0", func() {}) {
		t.Fatal("a 429 was recorded")
	}
	if at, ok := u.upgradeAt("2.0.0"); !ok || at.Sub(e.clock.Now()) != 10*time.Minute {
		t.Errorf("next try at %v (now %v)", at, e.clock.Now())
	}
	if st, _ := loadUpgrade(u.dir); st.Failed != nil {
		t.Errorf("failure = %+v", st.Failed)
	}
}

// TestUpgradeAfterTrial has the server change version while the agent
// is on trial: once the trial ends, the agent upgrades to it.
func TestUpgradeAfterTrial(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.serveBinaries(t, "3.0.0", nil, map[string]string{"amd64": bin("3.0.0")})
	dir := t.TempDir()
	u := e.newUpgrading(t, "2.0.0", dir)
	_ = os.WriteFile(u.exe+".old", []byte(bin("1.0.0")), 0o600)
	saveState(t, dir, upgradeState{Pending: &pendingUpgrade{From: "1.0.0", To: "2.0.0"}})
	run(t, u.Agent)
	e.tunnelSerial(t, "")
	if len(u.calls()) != 0 {
		t.Fatal("upgraded during the trial")
	}
	e.advanceUntil(t, "the upgrade after the trial", time.Second, func() bool { return len(u.calls()) == 1 })
	if c := u.calls()[0]; c.data != bin("3.0.0") || c.state.Pending == nil || c.state.Pending.From != "2.0.0" {
		t.Errorf("exec = %+v", c)
	}
}

// TestUpgradeStopsBeforeExec stops the agent while it installs: the old
// binary goes back instead of the new one running.
func TestUpgradeStopsBeforeExec(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.serveBinaries(t, "2.0.0", nil, map[string]string{"amd64": bin("2.0.0")})
	u := e.newUpgrading(t, "1.0.0", t.TempDir())
	id := u.joinFor(t, e)
	ctx, cancel := context.WithCancel(t.Context())
	u.up.runVersion = func(ctx context.Context, path string) (string, error) {
		cancel()
		return fakeVersion(ctx, path)
	}
	if u.upgrade(ctx, id, "2.0.0", func() { t.Error("the tunnel closed") }) {
		t.Error("stopping was recorded")
	}
	if got := u.read(t); got != bin("1.0.0") || len(u.calls()) != 0 {
		t.Errorf("binary = %q, %d execs", got, len(u.calls()))
	}
	if st, _ := loadUpgrade(u.dir); st.Pending != nil || st.Failed != nil {
		t.Errorf("state = %+v %+v", st.Pending, st.Failed)
	}
}
