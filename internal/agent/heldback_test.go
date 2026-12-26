package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/server"
)

// apply follows a plan and puts its access in place before it returns, or
// says why it can't, as keepPlacing does.
func (d *directSessions) apply(p gen.AgentBootstrap, serverID string) error {
	d.take(p, serverID)
	return d.place()
}

// shellPasswd is the account's passwd file, with a login shell.
func shellPasswd(shell string) string {
	return "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:" + shell + "\n"
}

// loginKeys are the options and keys of a keys file that log somebody in,
// as sshd reads it.
func loginKeys(file string) []string {
	var out []string
	for line := range strings.Lines(file) {
		if opts, key, ok := strings.Cut(strings.TrimSpace(line), `,command="/usr/local/bin/tidepool session-record" `); ok && !strings.HasPrefix(line, "#") {
			out = append(out, opts+" "+key)
		}
	}
	return out
}

// TestDirectAccessWithoutTheShell: when the account's login shell can't
// be made Tidepool's, open connections and the keys the account had stay,
// what the plan takes away goes, nothing is added, and nobody logs in
// past the recorder.
func TestDirectAccessWithoutTheShell(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", shellPasswd("/bin/bash"))
	state := t.TempDir()
	sys := HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}
	agent := func(sys System) *directSessions {
		return newDirectSessions(sys, state, "", "", f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	}
	d := agent(sys)
	k1, _ := authorizedKey(t)
	k2, _ := authorizedKey(t)
	k3, _ := authorizedKey(t)
	const on, off = gen.AgentBootstrapRecordingOutput, gen.AgentBootstrapRecordingOff
	apply := func(ok bool, policy gen.AgentBootstrapRecording, port bool, keys ...string) {
		t.Helper()
		if err := d.apply(plan(fakeLogin, fakeUID, policy, port, false, keys...), "vm-1"); (err == nil) != ok {
			t.Errorf("apply = %v", err)
		}
		d.ending.Wait()
	}
	logsIn := func(want ...string) {
		t.Helper()
		if got := loginKeys(f.Read(AuthorizedKeysDir + "/" + fakeLogin)); !slices.Equal(got, want) {
			t.Errorf("the keys that log in are %q, want %q", got, want)
		}
	}
	var user int
	login := func(peer string) { user = f.logIn(f.accept(peer)) }
	open := func(want bool) {
		t.Helper()
		if _, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user))); (err == nil) != want {
			t.Errorf("the connection is there: %v, want %v", err == nil, want)
		}
	}
	const plain, forwards = "restrict,pty ", "restrict,pty,port-forwarding "

	apply(true, on, true, k1, k2)
	logsIn(forwards+k1, forwards+k2)
	login("0B007BCB:C350")

	// The owner ran chsh, and another program has the account files locked.
	f.Write("/etc/passwd", shellPasswd("/bin/bash"))
	f.Fail("usermod", errors.New("exit status 10"), "cannot lock /etc/passwd")
	apply(false, on, true, k1, k2, k3)
	logsIn()
	open(true)
	// Without a recording either, as a session the agent doesn't know of
	// couldn't be ended.
	apply(false, off, true, k1, k2, k3)
	logsIn()
	open(true)
	apply(false, on, true, k1, k2, k3)
	logsIn()
	open(true)

	// The next agent knows the keys held back, so one that goes ends the
	// connections, and so does a forwarding.
	d = agent(sys)
	apply(false, on, true, k1, k2)
	open(true)
	apply(false, on, true, k1, k3)
	open(false)
	logsIn()
	login("0B007BCB:C351")
	apply(false, on, false, k1, k3)
	open(false)
	login("0B007BCB:C352")

	// Once the shell is set the plan's keys log in, and nothing ends.
	f.Fail("usermod", nil, "")
	apply(true, on, true, k1, k3)
	logsIn(forwards+k1, forwards+k3)
	open(true)

	// A shell that is Tidepool's already records, whatever else fails: the
	// keys and options that were there go on.
	f.Write(shellsFile, "/bin/sh\n")
	d = agent(failWrite{HostSystem: sys, path: shellsFile})
	if got := f.Read("/etc/passwd"); got != shellPasswd(directsession.ShellPath) {
		t.Fatalf("passwd = %q", got)
	}
	apply(false, on, true, k1, k2, k3)
	logsIn(forwards+k1, forwards+k3)
	open(true)
	apply(false, on, false, k3)
	logsIn(plain + k3)
	open(false)

	// An account whose shell can't be told is taken for one without it.
	login("0B007BCB:C353")
	f.RemoveAll("/etc/passwd")
	apply(false, on, false, k3)
	logsIn()
	open(true)
	apply(true, on, false)
	open(false)
}

// TestDirectAccessTakenAwayFirst: what a plan takes away is gone before
// the login shell is set, which another program can hold up for minutes,
// and until it is set nobody logs in with another shell.
func TestDirectAccessTakenAwayFirst(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", shellPasswd("/bin/bash"))
	k1, _ := authorizedKey(t)
	k2, _ := authorizedKey(t)
	k3, _ := authorizedKey(t)
	var user int
	var during func()
	sys := HostSystem{Root: f.Root, Kill: f.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		if strings.HasSuffix(name, "usermod") && during != nil {
			during()
		}
		return f.Run(ctx, out, name, args...)
	}}
	d := newDirectSessions(sys, t.TempDir(), "", "", f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	file := func() string { return f.Read(AuthorizedKeysDir + "/" + fakeLogin) }
	apply := func(keys ...string) {
		t.Helper()
		if err := d.apply(plan(fakeLogin, fakeUID, gen.AgentBootstrapRecordingOutput, false, false, keys...), "vm-1"); err != nil {
			t.Errorf("apply = %v", err)
		}
		d.ending.Wait()
	}
	apply(k1, k2)
	user = f.logIn(f.accept("0B007BCB:C350"))
	f.Write("/etc/passwd", shellPasswd("/bin/bash"))
	ran := false
	during = func() {
		ran = true
		d.ending.Wait()
		if _, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user))); err == nil {
			t.Error("the connection is there while the shell is set")
		}
		if got := file(); strings.Contains(got, k2) || strings.Contains(got, k3) || !strings.Contains(got, k1) || len(loginKeys(got)) != 0 {
			t.Errorf("the keys while the shell is set are\n%s", got)
		}
	}
	apply(k1, k3)
	if !ran {
		t.Error("the shell wasn't set")
	}
	if got, want := loginKeys(file()), []string{"restrict,pty " + k1, "restrict,pty " + k3}; !slices.Equal(got, want) {
		t.Errorf("the keys that log in are %q, want %q", got, want)
	}
}

// TestDirectAccessTriesAgain: an agent whose plan's keys aren't all in
// place reads the plan again soon, not only at its next turn.
func TestDirectAccessTriesAgain(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", shellPasswd("/bin/bash"))
	f.Fail("usermod", errors.New("exit status 10"), "")
	k, _ := authorizedKey(t)
	b, err := json.Marshal(plan(fakeLogin, fakeUID, gen.AgentBootstrapRecordingOutput, false, false, k))
	if err != nil {
		t.Fatal(err)
	}
	e.newToken(t)
	e.setPlan(http.StatusOK, string(b))
	run(t, e.newAgentOn(t, t.TempDir(), HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}))
	tries := func() int { return strings.Count(e.agentLg.String(), "direct access isn't as the plan says yet") }
	// The clock goes slowly enough for the agent to keep up, and never as
	// far as its next turn.
	advanced, last := time.Duration(0), time.Now()
	step := func() {
		if advanced < planEvery/2 && time.Since(last) >= 50*time.Millisecond {
			advanced, last = advanced+time.Second, time.Now()
			e.clock.Advance(time.Second)
		}
	}
	t.Cleanup(func() {
		if t.Failed() {
			t.Logf("%s", e.agentLg.String())
		}
	})
	eventually(t, "a first try", func() bool { return tries() > 0 })
	eventually(t, "a second try", func() bool { step(); return tries() > 1 })
	f.Fail("usermod", nil, "")
	eventually(t, "the key", func() bool { step(); return len(loginKeys(f.Read(AuthorizedKeysDir+"/"+fakeLogin))) == 1 })
}

// placing runs keepPlacing, with the clock going on, until the test ends.
func placing(t *testing.T, d *directSessions) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { d.keepPlacing(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
}

// TestHeldKeysWithoutTheServer: keys that were held back log in again
// once the login shell can be set, with no other plan, and also when the
// agent restarted meanwhile. Nothing is added, and nothing ends.
func TestHeldKeysWithoutTheServer(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		restart bool
		// shell is the account's when the agent starts again, which one
		// killed between its two writes has set already.
		shell string
	}{
		"the same agent":             {shell: "/bin/bash"},
		"a restarted one":            {restart: true, shell: "/bin/bash"},
		"one killed after the shell": {restart: true, shell: directsession.ShellPath},
		"one that finds no account":  {restart: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newFakeSSHD(t)
			f.Write("/etc/passwd", shellPasswd("/bin/bash"))
			state := t.TempDir()
			agent := func() *directSessions {
				return newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, state, "", "", f.clk,
					slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{Min: time.Second, Max: time.Minute})
			}
			k1, _ := authorizedKey(t)
			k2, _ := authorizedKey(t)
			logIn := func() []string { return loginKeys(f.Read(AuthorizedKeysDir + "/" + fakeLogin)) }
			d := agent()
			if err := d.apply(plan(fakeLogin, fakeUID, gen.AgentBootstrapRecordingOutput, true, false, k1), "vm-1"); err != nil {
				t.Fatal(err)
			}
			user := f.logIn(f.accept("0B007BCB:C350"))
			f.Write("/etc/passwd", shellPasswd("/bin/bash"))
			f.Fail("usermod", errors.New("exit status 10"), "")
			// k2 is new, so only the control server can say it again after
			// a restart.
			d.follow(plan(fakeLogin, fakeUID, gen.AgentBootstrapRecordingOutput, true, false, k1, k2), "vm-1")
			if got := logIn(); len(got) != 0 {
				t.Fatalf("%q log in with another shell", got)
			}
			want := []string{"restrict,pty,port-forwarding " + k1, "restrict,pty,port-forwarding " + k2}
			if c.restart {
				d, want = agent(), want[:1]
				if c.shell == "" {
					f.RemoveAll("/etc/passwd")
				} else {
					f.Write("/etc/passwd", shellPasswd(c.shell))
				}
			}
			placing(t, d)
			tries := func() int { return strings.Count(f.logs.String(), "direct access isn't as the plan says yet") }
			if c.shell != directsession.ShellPath {
				eventually(t, "a second try", func() bool {
					if tries() == 1 {
						f.clk.Advance(time.Second)
					}
					return tries() > 1
				})
				if got := logIn(); len(got) != 0 {
					t.Errorf("%q log in with another shell", got)
				}
				f.Write("/etc/passwd", shellPasswd("/bin/bash"))
				f.Fail("usermod", nil, "")
			}
			eventually(t, "the keys", func() bool {
				if len(logIn()) == 0 {
					f.clk.Advance(time.Second)
					return false
				}
				return true
			})
			if got := logIn(); !slices.Equal(got, want) {
				t.Errorf("the keys that log in are %q, want %q", got, want)
			}
			if _, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user))); err != nil {
				t.Errorf("the connection ended: %v", err)
			}
		})
	}
}

// TestRemovalDuringTheShellStep: a plan that takes a key away ends its
// connections while an earlier one still waits for the account files, and
// that one's keys don't come back.
func TestRemovalDuringTheShellStep(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	f.Write("/etc/passwd", shellPasswd(directsession.ShellPath))
	waiting, free := make(chan struct{}), make(chan struct{})
	var once sync.Once
	sys := HostSystem{Root: f.Root, Kill: f.Kill, Command: func(ctx context.Context, out io.Writer, name string, args ...string) error {
		if strings.HasSuffix(name, "usermod") {
			once.Do(func() { close(waiting) })
			<-free
		}
		return f.Run(ctx, out, name, args...)
	}}
	d := newDirectSessions(sys, t.TempDir(), "", "", f.clk, slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{Min: time.Second, Max: time.Minute})
	k1, _ := authorizedKey(t)
	k2, _ := authorizedKey(t)
	k3, _ := authorizedKey(t)
	follow := func(keys ...string) {
		d.follow(plan(fakeLogin, fakeUID, gen.AgentBootstrapRecordingOutput, false, false, keys...), "vm-1")
	}
	file := func() string { return f.Read(AuthorizedKeysDir + "/" + fakeLogin) }
	// With the shell as it should be the keys are in place on return.
	follow(k1, k2)
	if got := loginKeys(file()); len(got) != 2 {
		t.Fatalf("the keys that log in are %q", got)
	}
	user := f.logIn(f.accept("0B007BCB:C350"))
	placing(t, d)
	var free1 sync.Once
	let := func() { free1.Do(func() { close(free) }) }
	t.Cleanup(let)

	f.Write("/etc/passwd", shellPasswd("/bin/bash"))
	follow(k1, k2, k3)
	<-waiting
	follow(k1)
	d.ending.Wait()
	if _, err := os.Stat(f.Path(fmt.Sprintf("/proc/%d", user))); err == nil {
		t.Error("the connection is there while the first plan waits")
	}
	if got := file(); strings.Contains(got, k2) || !strings.Contains(got, k1) || len(loginKeys(got)) != 0 {
		t.Errorf("the keys while the first plan waits are\n%s", got)
	}
	// An agent that hands over meanwhile doesn't say that sessions are
	// left: they have ended.
	released := make(chan func(), 1)
	go func() { released <- d.settle() }()
	var release func()
	eventually(t, "the hand-over", func() bool {
		select {
		case release = <-released:
			return true
		default:
			f.clk.Advance(time.Second)
			return false
		}
	})
	if got := f.logs.String(); strings.Contains(got, "taken away have ended") || !strings.Contains(got, "before the login shell") {
		t.Errorf("the hand-over logged\n%s", got)
	}
	let()
	release()
	eventually(t, "the key", func() bool { return slices.Equal(loginKeys(file()), []string{"restrict,pty " + k1}) })
	if got := file(); strings.Contains(got, k2) || strings.Contains(got, k3) {
		t.Errorf("a key of the first plan is back:\n%s", got)
	}
}

// TestHeldKeysOfNoServer: an agent with nothing held back, or that is no
// server's, has nothing to put in place until a plan comes, and a plan
// that came first stays.
func TestHeldKeysOfNoServer(t *testing.T) {
	t.Parallel()
	f := newFakeSSHD(t)
	d := newDirectSessions(HostSystem{Root: f.Root, Command: f.Run, Kill: f.Kill}, t.TempDir(), "", "", f.clk,
		slog.New(slog.NewTextHandler(f.logs, nil)), Backoff{})
	k, _ := authorizedKey(t)
	held := func(want bool) {
		t.Helper()
		if d.takeHeld(); (d.want != nil) != want {
			t.Errorf("wanted access = %+v", d.want)
		}
	}
	held(false)
	d.cfg = directConfig{ServerID: "vm-1", Login: fakeLogin, UID: fakeUID}
	held(false)
	f.Write(AuthorizedKeysDir+"/"+fakeLogin, "restrict,pty "+k+"\n")
	held(false)
	f.Write(AuthorizedKeysDir+"/"+fakeLogin, heldBack+"restrict,pty "+k+"\n")
	d.cfg.ServerID = ""
	held(false)
	d.cfg.ServerID = "vm-1"
	held(true)
	first := d.want
	held(true)
	if d.want != first {
		t.Error("what was wanted already was replaced")
	}
}
