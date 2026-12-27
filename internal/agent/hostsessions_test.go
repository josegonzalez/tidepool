package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/recording"
)

// hostSession is a direct session of a login on a registered host, as the
// line in DirectDir starts it.
type hostSession struct {
	in, out *os.File
	done    chan int
	errs    *os.File
}

func startHostSession(t *testing.T, e *directEnv, lease string) *hostSession {
	t.Helper()
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	t.Cleanup(func() { _ = inR.Close(); _ = inW.Close(); _ = outR.Close(); _ = errR.Close() })
	s := &hostSession{in: inW, out: outR, errs: errR, done: make(chan int, 1)}
	env := map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; while read x; do echo got $x; done", "SHELL": "/bin/sh"}
	ctx := t.Context()
	go func() {
		s.done <- directsession.Wrap(ctx, directsession.WrapOptions{Getenv: func(k string) string { return env[k] }, Lease: lease,
			Environ: []string{"PATH=/usr/bin:/bin"}, Stdin: inR, Stdout: outW, Stderr: errW, Socket: e.d.socket})
		_ = outW.Close()
		_ = errW.Close()
	}()
	return s
}

func (s *hostSession) end(t *testing.T) (int, string) {
	t.Helper()
	select {
	case code := <-s.done:
		b, _ := io.ReadAll(s.errs)
		return code, string(b)
	case <-time.After(30 * time.Second):
		t.Fatal("the session didn't end")
	}
	return 0, ""
}

// newHostSessions is a registered host's agent with the account me of the user
// who runs the test, recording.
func newHostSessions(t *testing.T) *directEnv {
	t.Helper()
	e := newDirectEnv(t)
	e.m.Write("/etc/passwd", fmt.Sprintf("other:x:%d:0::/:/bin/sh\nme:x:%d:0::/:/bin/sh\n", os.Getuid()+1, os.Getuid()))
	e.d.forLeases()
	ctx, cancel := context.WithCancel(context.Background())
	ran := make(chan struct{})
	go func() { e.d.run(ctx); close(ran) }()
	t.Cleanup(func() { cancel(); <-ran })
	deadline := time.Now().Add(30 * time.Second)
	for {
		e.d.mu.Lock()
		srv := e.d.srv
		e.d.mu.Unlock()
		if srv != nil {
			return e
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent takes no sessions")
		}
		runtime.Gosched()
	}
}

func TestHostSessions(t *testing.T) {
	t.Parallel()
	e := newHostSessions(t)
	s := steps{sys: e.d.sys, stateDir: e.state, clock: e.clk, rootUID: uint32(os.Getuid())} //nolint:gosec // G115: the test's own uid
	l := hostDirectLogins{sessions: e.d}
	l.set(true)
	mine := directLogin{Lease: leaseA, Login: "me", Recording: recording.PolicyOutput}
	other := directLogin{Lease: leaseB, Login: "other", Recording: recording.PolicyOutput}
	put := func(rev int64, list []directLogin, ended ...string) {
		t.Helper()
		if _, err := l.put(t.Context(), s, "h1", rev, list, ended); err != nil {
			t.Fatal(err)
		}
	}
	put(1, []directLogin{mine, other})
	// One of another account, and one nobody has.
	for lease, want := range map[string]string{leaseB: "isn't of the account", strings.Repeat("c", 26): "has ended"} {
		if code, msg := startHostSession(t, e, lease).end(t); code != 1 || !strings.Contains(msg, want) {
			t.Errorf("%s = %d, %q", lease, code, msg)
		}
	}
	sess := startHostSession(t, e, leaseA)
	expect := func(want string) {
		t.Helper()
		_ = sess.out.SetReadDeadline(time.Now().Add(30 * time.Second))
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(sess.out, buf); err != nil || string(buf) != want {
			t.Fatalf("read %q, %v", buf, err)
		}
	}
	expect("ready\n")
	// The lease expires, and the session goes on.
	put(2, []directLogin{other})
	_, _ = sess.in.WriteString("one\n")
	expect("got one\n")
	if code, msg := startHostSession(t, e, leaseA).end(t); code != 1 || !strings.Contains(msg, "has ended") {
		t.Errorf("a new one = %d, %q", code, msg)
	}
	// The user loses the access.
	put(3, nil, leaseA)
	if code, msg := sess.end(t); code != 1 || !strings.Contains(msg, directsession.MsgLeaseEnded) {
		t.Errorf("ended = %d, %q", code, msg)
	}
	var list []recording.SpoolEntry
	deadline := time.Now().Add(30 * time.Second)
	for len(list) != 1 || list[0].End == nil {
		if time.Now().After(deadline) {
			t.Fatalf("the spool has %+v", list)
		}
		runtime.Gosched()
		list, _ = e.d.spool.List()
	}
	if list[0].Lease != leaseA || list[0].Login != "me" || list[0].End.Reason != recording.EndAccessRevoked || !list[0].Recorded {
		t.Errorf("entry = %+v", list[0])
	}
	fc := &fakeControl{fail: map[string]error{"/agent/sessions": &APIError{Status: 403, Code: "not_a_server"}}}
	// A control server from before keeps none, and the agent keeps it.
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err == nil {
		t.Error("sent to a control server that takes none")
	}
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err != nil {
		t.Fatal(err)
	}
	if len(fc.starts) != 1 || fc.starts[0].Lease == nil || *fc.starts[0].Lease != leaseA || !strings.Contains(string(fc.cast), "got one") {
		t.Errorf("sent %+v, %q", fc.starts, fc.cast)
	}
}

// TestHostLeasesKept: an agent that starts knows the leases, and which ended,
// before the control server says any.
func TestHostLeasesKept(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	want := hostLeases{Host: "h1", Logins: []directLogin{{Lease: leaseA, Login: "ada", Recording: "output"}}, Ended: []string{leaseB}}
	if err := e.d.takeLeases(want); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(filepath.Join(e.state, hostDirectName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("kept %v, %v", info, err)
	}
	again := newDirectEnv(t)
	again.d.stateDir = e.state
	again.d.forLeases()
	if l, ok := again.d.leased(leaseA); !ok || l != want.Logins[0] || !again.d.leaseEnded(leaseB) || again.d.leaseEnded(leaseA) || again.d.leasePolicy(leaseA) != "output" {
		t.Errorf("read %+v", again.d.leases)
	}
	e.d.stateDir = filepath.Join(e.state, "nope")
	if err := e.d.takeLeases(want); err == nil {
		t.Error("kept where nothing can be")
	}
}

// noGetent is a system without getent, as Alpine is.
type noGetent struct{ System }

func (n noGetent) LookPath(name string) (string, error) {
	if name == "getent" {
		return "", errors.New("not found")
	}
	return n.System.LookPath(name)
}

// TestHostPasswd reads accounts with getent, and from the file of a host
// without it.
func TestHostPasswd(t *testing.T) {
	t.Parallel()
	for _, getent := range []bool{true, false} {
		e := newDirectEnv(t)
		if !getent {
			e.d.sys = noGetent{e.d.sys}
		}
		e.m.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000::/home/ada:/bin/bash\nbad:x:y:1000::/:/bin/sh\nshort:x:5\n")
		ctx := t.Context()
		for login, want := range map[string]int{"ada": 1000, "root": 0, "nobody": -1} {
			if uid, err := e.d.uidOf(ctx, login); uid != want || err != nil {
				t.Errorf("getent %v: %s is %d, %v", getent, login, uid, err)
			}
		}
		// An entry that isn't one. getent printing none is a failure.
		if uid, err := e.d.uidOf(ctx, "short"); uid != -1 || (err != nil) != getent {
			t.Errorf("getent %v: short is %d, %v", getent, uid, err)
		}
		if uid, err := e.d.uidOf(ctx, "bad"); uid != -1 || err == nil {
			t.Errorf("getent %v: bad is %d, %v", getent, uid, err)
		}
		if e.d.loginOf(ctx, 1000) != "ada" || e.d.loginOf(ctx, 5) != "" {
			t.Errorf("getent %v: 1000 is %q", getent, e.d.loginOf(ctx, 1000))
		}
	}
}

// TestHostPasswdFails: an account that can't be looked up isn't called another
// one's.
func TestHostPasswdFails(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	var log logtest.Buffer
	e.d.log = slog.New(slog.NewTextHandler(&log, nil))
	e.d.leases = hostLeases{Logins: []directLogin{{Lease: leaseA, Login: "ada"}}}
	e.m.Fail("getent", errors.New("exit status 1"), "ldap: no server")
	if _, why := e.d.leaseAccount(t.Context(), leaseA, 1000); !strings.Contains(why, "couldn't look up") {
		t.Errorf("refused as %q", why)
	}
	if e.d.knownUID(t.Context(), 1000) || e.d.loginOf(t.Context(), 1000) != "" {
		t.Error("known without a look-up")
	}
	if n := strings.Count(log.String(), "looking up the account"); n != 3 {
		t.Errorf("logged %d times: %s", n, log.String())
	}
	// As on a full disk.
	e.m.Fail("getent", nil, "")
	e.m.Handle("getent", func(context.Context, io.Writer, []string) error { return nil })
	if _, why := e.d.leaseAccount(t.Context(), leaseA, 1000); !strings.Contains(why, "couldn't look up") {
		t.Errorf("without output, refused as %q", why)
	}
	e.d.sys = noGetent{e.d.sys}
	e.m.RemoveAll("/etc/passwd")
	if _, err := e.d.uidOf(t.Context(), "ada"); err == nil {
		t.Error("no passwd file and no error")
	}
}

// TestKnownUID: connections of whoever has no login don't each start a
// process, and an account that was made again is found.
func TestKnownUID(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	ran := func() (n int) {
		for _, c := range e.m.Ran() {
			if strings.HasPrefix(c, "getent ") {
				n++
			}
		}
		return n
	}
	known := func(uid int, want bool, runs int) {
		t.Helper()
		if got := e.d.knownUID(t.Context(), uid); got != want || ran() != runs {
			t.Errorf("%d is known %v after %d runs, want %v after %d", uid, got, ran(), want, runs)
		}
	}
	e.m.Write("/etc/passwd", "ada:x:1000:1000::/:/bin/sh\nbob:x:1001:1001::/:/bin/sh\n")
	e.d.leases.Logins = []directLogin{{Lease: leaseA, Login: "ada"}}
	known(1000, true, 1)
	for range 5 {
		known(1000, true, 1)
		known(1001, false, 1)
	}
	// A login that is new is looked up at once.
	e.d.leases.Logins = append(e.d.leases.Logins, directLogin{Lease: leaseB, Login: "bob"})
	known(1001, true, 2)
	e.m.Write("/etc/passwd", "ada:x:1000:1000::/:/bin/sh\nbob:x:1005:1005::/:/bin/sh\n")
	known(1005, false, 2)
	e.clk.Advance(uidsEvery)
	known(1005, true, 4)
	known(1001, false, 4)
	// Its login is gone.
	e.d.leases.Logins = nil
	known(1000, false, 4)
}

// TestKnownUIDFails: a look-up that fails isn't made again by each connection.
func TestKnownUIDFails(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	var log logtest.Buffer
	e.d.log = slog.New(slog.NewTextHandler(&log, nil))
	e.d.leases.Logins = []directLogin{{Lease: leaseA, Login: "ada"}, {Lease: leaseB, Login: "bob"}}
	broken := true
	ran := 0
	e.m.Handle("getent", func(_ context.Context, out io.Writer, args []string) error {
		ran++
		// As on a full disk.
		if broken && args[len(args)-1] == "ada" {
			return nil
		}
		_, err := io.WriteString(out, map[string]string{"ada": "ada:x:1000:1000::/:/bin/sh\n", "bob": "bob:x:1001:1001::/:/bin/sh\n"}[args[len(args)-1]])
		return err
	})
	known := func(uid int, want bool, runs int) {
		t.Helper()
		if got := e.d.knownUID(t.Context(), uid); got != want || ran != runs {
			t.Errorf("%d is known %v after %d runs, want %v after %d", uid, got, ran, want, runs)
		}
	}
	for range 20 {
		known(5, false, 2)
		known(1001, true, 2)
	}
	e.clk.Advance(uidsEvery)
	known(5, false, 4)
	known(5, false, 4)
	if n := strings.Count(log.String(), "looking up the account"); n != 2 {
		t.Errorf("logged %d times: %s", n, log.String())
	}
	broken = false
	known(1000, false, 4)
	e.clk.Advance(uidsEvery)
	known(1000, true, 6)
}

// TestUnsent: a clean-up says which recordings the control server never got.
func TestUnsent(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.unsent(); err != nil {
		t.Errorf("without a spool: %v", err)
	}
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	if err := e.d.unsent(); err != nil {
		t.Errorf("an empty spool: %v", err)
	}
	spoolEntry(t, e.d, "one", "{}\n", &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit})
	if err := e.d.unsent(); err == nil || !strings.Contains(err.Error(), "didn't get 1 of them") || !strings.Contains(err.Error(), filepath.Join(e.state, spoolDirName)) {
		t.Errorf("with one: %v", err)
	}
	e.d.stateDir = filepath.Join(e.state, hostDirectName)
	if err := os.WriteFile(e.d.stateDir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.d.unsent(); err == nil {
		t.Error("a folder that can't be read, and no error")
	}
}
