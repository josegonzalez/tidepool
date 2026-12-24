package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// rootMountInfo lists only /.
const rootMountInfo = "22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"

// homeMountInfo adds ada's network home.
const homeMountInfo = rootMountInfo + "50 22 0:60 /10000 /home/ada rw,relatime shared:30 - nfs4 nfs:/homes rw\n"

func testNetworkHome(unreachable gen.AgentNetworkHomeUnreachable) *gen.AgentNetworkHome {
	return &gen.AgentNetworkHome{Home: "/home/ada", MountScript: "#!/bin/sh\nmount it\n", UnmountScript: "#!/bin/sh\numount it\n",
		Unreachable: unreachable}
}

// scriptRun is a run of a network home script, as the fake env saw it.
type scriptRun struct {
	env    map[string]string
	script string
	mode   os.FileMode
}

// fakeScripts makes env run the network home scripts on m: a mount
// script mounts the home in mountinfo, and creates TIDEPOOL_HOME_NEW when
// isNew; an unmount script unmounts it. Each prints what it did, and
// noMount makes the mount script mount nothing. It returns the runs.
func fakeScripts(t *testing.T, m *agenttest.Machine, isNew, noMount bool) func() []scriptRun {
	t.Helper()
	m.Exec("/usr/bin/env")
	m.Write(mountInfo, rootMountInfo)
	var mu sync.Mutex
	var runs []scriptRun
	m.Handle("env", func(_ context.Context, out io.Writer, args []string) error {
		r := scriptRun{env: map[string]string{}}
		for i, a := range args {
			k, v, ok := strings.Cut(a, "=")
			if !ok {
				if a != "/bin/sh" || i != len(args)-2 {
					t.Errorf("env ran %q", args[i:])
				}
				break
			}
			r.env[k] = v
		}
		path := args[len(args)-1]
		b, err := os.ReadFile(path) // #nosec G304 -- the test's own script.
		if err != nil {
			return err
		}
		info, _ := os.Stat(path)
		r.script, r.mode = string(b), info.Mode().Perm()
		mu.Lock()
		runs = append(runs, r)
		mu.Unlock()
		switch {
		case strings.Contains(r.script, "umount"):
			m.Write(mountInfo, rootMountInfo)
			_, _ = io.WriteString(out, "unmounted "+r.env["TIDEPOOL_HOME"]+"\n")
		case noMount:
		default:
			m.Write(mountInfo, homeMountInfo)
			if isNew {
				if err := os.WriteFile(r.env["TIDEPOOL_HOME_NEW"], nil, 0o600); err != nil {
					return err
				}
			}
			_, _ = io.WriteString(out, "mounted\n")
		}
		return nil
	})
	return func() []scriptRun {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(runs)
	}
}

func TestNetworkMountStep(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	runs := fakeScripts(t, m, true, false)
	out, isNew, err := s.networkMount(t.Context(), ada(false), testNetworkHome(gen.AgentNetworkHomeUnreachableFail), "vm1")
	if err != nil {
		t.Fatal(err)
	}
	if out != "mounted the network home at /home/ada; the home is new\nmounted\n" || !isNew {
		t.Errorf("out = %q, new %v", out, isNew)
	}
	got := runs()
	if len(got) != 1 {
		t.Fatalf("runs = %+v", got)
	}
	want := map[string]string{"TIDEPOOL_USER": "ada", "TIDEPOOL_UID": "10000", "TIDEPOOL_GID": "10000", "TIDEPOOL_HOME": "/home/ada",
		"TIDEPOOL_SERVER_ID": "vm1", "TIDEPOOL_HOME_NEW": s.stateDir + "/" + homeNewName}
	for k, v := range want {
		if got[0].env[k] != v {
			t.Errorf("%s = %q, want %q", k, got[0].env[k], v)
		}
	}
	if got[0].script != "#!/bin/sh\nmount it\n" || got[0].mode != 0o700 {
		t.Errorf("script = %q, mode %v", got[0].script, got[0].mode)
	}
	// The script and the new home's file are gone; the home's folder is
	// made.
	for _, name := range []string{mountScriptName, homeNewName} {
		if _, err := os.Stat(s.stateDir + "/" + name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if info, err := os.Stat(m.Path("/home/ada")); err != nil || !info.IsDir() {
		t.Errorf("home = %v", err)
	}
	// A home mounted already isn't mounted again.
	out, isNew, err = s.networkMount(t.Context(), ada(false), testNetworkHome(gen.AgentNetworkHomeUnreachableFail), "vm1")
	if err != nil || isNew || out != "the network home is already mounted at /home/ada" || len(runs()) != 1 {
		t.Errorf("again = %q, %v, %v", out, isNew, err)
	}
}

func TestNetworkMountStepExistingHome(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeScripts(t, m, false, false)
	out, isNew, err := s.networkMount(t.Context(), ada(false), testNetworkHome(gen.AgentNetworkHomeUnreachableFail), "vm1")
	if err != nil || isNew || out != "mounted the network home at /home/ada\nmounted\n" {
		t.Errorf("out = %q, %v, %v", out, isNew, err)
	}
}

func TestNetworkMountStepFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		account gen.AgentAccount
		nh      *gen.AgentNetworkHome
		setup   func(m *agenttest.Machine)
		want    string
	}{
		{name: "no network home", account: ada(false), want: "names no network home"},
		{name: "bad login", account: gen.AgentAccount{Login: "Ada!", Uid: 1, Gid: 1}, nh: testNetworkHome(""), want: "isn't one the agent makes"},
		{name: "no uid", account: gen.AgentAccount{Login: "ada"}, nh: testNetworkHome(""), want: "isn't one the agent makes"},
		{name: "relative", account: ada(false), nh: &gen.AgentNetworkHome{Home: "home/ada"}, want: "isn't a clean absolute path"},
		{name: "root", account: ada(false), nh: &gen.AgentNetworkHome{Home: "/"}, want: "isn't a clean absolute path"},
		{name: "unclean", account: ada(false), nh: &gen.AgentNetworkHome{Home: "/home/../ada"}, want: "isn't a clean absolute path"},
		{name: "no mountinfo", account: ada(false), nh: testNetworkHome(""), setup: func(m *agenttest.Machine) { m.RemoveAll(mountInfo) },
			want: "reading the mounts"},
		{name: "no env", account: ada(false), nh: testNetworkHome(""), setup: func(m *agenttest.Machine) { m.RemoveAll("/usr/bin/env") },
			want: "env isn't installed"},
		{name: "script fails", account: ada(false), nh: testNetworkHome(""), setup: func(m *agenttest.Machine) {
			m.Fail("env", errors.New("exit status 32"), "mount.nfs: Connection timed out\n")
		}, want: "the mount script failed: exit status 32"},
		{name: "nothing mounted", account: ada(false), nh: testNetworkHome(""), setup: func(m *agenttest.Machine) {
			m.Handle("env", func(context.Context, io.Writer, []string) error { return nil })
		}, want: "the mount script succeeded, but nothing is mounted at /home/ada"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			s, m := newSteps(t)
			fakeScripts(t, m, false, false)
			if tc.setup != nil {
				tc.setup(m)
			}
			_, _, err := s.networkMount(t.Context(), tc.account, tc.nh, "vm1")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestNetworkMountScriptOutputOnFailure(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeScripts(t, m, false, false)
	m.Fail("env", errors.New("exit status 32"), "mount.nfs: Connection timed out\n")
	_, _, err := s.networkMount(t.Context(), ada(false), testNetworkHome(""), "vm1")
	if msg, output := details(err); msg != "the mount script failed: exit status 32" || output != "mount.nfs: Connection timed out\n" {
		t.Errorf("details = %q, %q", msg, output)
	}
	// One that runs out of time says so.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	m.Fail("env", nil, "")
	if _, err := s.runScript(ctx, mountScriptName, "mount script", "x", nil); err == nil || !strings.Contains(err.Error(), "ran out of time") {
		t.Errorf("err = %v", err)
	}
	// A state folder that can't be made fails it.
	s.stateDir = m.Path("/etc/passwd/state")
	if _, err := s.runScript(t.Context(), mountScriptName, "mount script", "x", nil); err == nil {
		t.Error("ran without a state folder")
	}
}

func TestLocalHome(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Write(mountInfo, rootMountInfo)
	m.Exec("/usr/bin/chown")
	nh := testNetworkHome(gen.AgentNetworkHomeUnreachableLocal)
	out, isNew, err := s.localHome(t.Context(), ada(false), nh)
	if err != nil || !isNew || !strings.HasPrefix(out, "a temporary home on the server's own disk at /home/ada") {
		t.Errorf("local = %q, %v, %v", out, isNew, err)
	}
	if got := m.Ran(); !slices.Equal(got, []string{"chown -h 10000:10000 /home/ada"}) {
		t.Errorf("ran %q", got)
	}
	// It isn't new the next time.
	if _, isNew, err := s.localHome(t.Context(), ada(false), nh); err != nil || isNew {
		t.Errorf("again = %v, %v", isNew, err)
	}
	// A mounted home is left as it is.
	m.Write(mountInfo, homeMountInfo)
	if out, _, err := s.localHome(t.Context(), ada(false), nh); err != nil || out != "the network home is mounted at /home/ada" {
		t.Errorf("mounted = %q, %v", out, err)
	}
	m.Write(mountInfo, rootMountInfo)
	m.RemoveAll("/usr/bin/chown")
	if _, _, err := s.localHome(t.Context(), ada(false), nh); err == nil || !strings.Contains(err.Error(), "chown isn't installed") {
		t.Errorf("no chown = %v", err)
	}
	if _, _, err := s.localHome(t.Context(), ada(false), nil); err == nil {
		t.Error("made a home without a plan")
	}
	// A home's path that can't be read or made fails it.
	m.Exec("/usr/bin/chown")
	m.Write("/home/file", "x")
	bad := &gen.AgentNetworkHome{Home: "/home/file/ada"}
	if _, _, err := s.localHome(t.Context(), ada(false), bad); err == nil {
		t.Error("made a home under a file")
	}
	m.Fail("chown", errors.New("exit status 1"), "")
	m.RemoveAll("/home/ada")
	if _, _, err := s.localHome(t.Context(), ada(false), nh); err == nil || !strings.Contains(err.Error(), "chown failed") {
		t.Errorf("chown fails = %v", err)
	}
}

func TestNetworkUnmount(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	runs := fakeScripts(t, m, false, false)
	nh := testNetworkHome("")
	if out, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err != nil || out != "nothing is mounted at /home/ada" {
		t.Errorf("unmounted = %q, %v", out, err)
	}
	m.Write(mountInfo, homeMountInfo)
	out, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1")
	if err != nil || out != "unmounted /home/ada\n" {
		t.Errorf("unmount = %q, %v", out, err)
	}
	if r := runs(); len(r) != 1 || r[0].script != "#!/bin/sh\numount it\n" || r[0].env["TIDEPOOL_SERVER_ID"] != "vm1" {
		t.Errorf("runs = %+v", r)
	}
	// A quiet script says it ran.
	m.Write(mountInfo, homeMountInfo)
	m.Handle("env", func(context.Context, io.Writer, []string) error { return nil })
	if out, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err != nil || out != "ran the unmount script" {
		t.Errorf("quiet = %q, %v", out, err)
	}
	noScript := testNetworkHome("")
	noScript.UnmountScript = " \n"
	if out, err := s.networkUnmount(t.Context(), ada(false), noScript, "vm1"); err != nil || out != "the template has no unmount script" {
		t.Errorf("no script = %q, %v", out, err)
	}
	m.Fail("env", errors.New("exit status 32"), "umount: target is busy\n")
	if _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err == nil || !strings.Contains(err.Error(), "the unmount script failed") {
		t.Errorf("busy = %v", err)
	}
	if _, err := s.networkUnmount(t.Context(), ada(false), nil, "vm1"); err == nil {
		t.Error("unmounted without a plan")
	}
	m.RemoveAll(mountInfo)
	if _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err == nil {
		t.Error("unmounted without mountinfo")
	}
}

// networkPlan is a plan whose run mounts a network home.
func networkPlan(run string, unreachable gen.AgentNetworkHomeUnreachable) gen.AgentBootstrap {
	p := testPlan(run, gen.NetworkMount)
	p.Attempts = 2
	p.NetworkHome = testNetworkHome(unreachable)
	return p
}

// stepMessages are the run's step messages.
func (w *wire) stepMessages(t *testing.T) []gen.AgentStepMessage {
	t.Helper()
	var out []gen.AgentStepMessage
	for _, b := range w.of(tunnel.MessageStep) {
		var m gen.AgentStepMessage
		if err := json.Unmarshal([]byte(b), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestBooterMountsNetworkHome(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.homes = &homeState{}
	b.homes.set(gen.AgentBootstrap{}, "vm1")
	fakeScripts(t, b.m, true, false)
	b.plan(t.Context(), networkPlan("r1", gen.AgentNetworkHomeUnreachableFail))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	msgs := b.wire.stepMessages(t)
	last := msgs[len(msgs)-1]
	if last.Status != gen.BootstrapStatusSucceeded || last.Home == nil || *last.Home != gen.AgentStepMessageHomeNetwork {
		t.Errorf("last = %+v", last)
	}
	if b.homes.notice() != "" || b.homes.isNew == nil || !*b.homes.isNew {
		t.Errorf("state = %+v", b.homes)
	}
}

func TestBooterFallsBackToLocalHome(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	var noticed []string
	b.homeNotice = func(msg string) { noticed = append(noticed, msg) }
	b.m.Exec("/usr/bin/chown")
	fakeScripts(t, b.m, false, true)
	b.plan(t.Context(), networkPlan("r1", gen.AgentNetworkHomeUnreachableLocal))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	if got := b.wire.steps(); !slices.Equal(got, []string{"network_mount started", "network_mount retrying", "network_mount succeeded"}) {
		t.Errorf("steps = %q", got)
	}
	msgs := b.wire.stepMessages(t)
	last := msgs[len(msgs)-1]
	if last.Home == nil || *last.Home != gen.AgentStepMessageHomeLocal || last.Detail == nil ||
		!strings.Contains(*last.Detail, "a temporary home on the server's own disk") || !strings.Contains(*last.Detail, "nothing is mounted") {
		t.Errorf("last = %+v", last)
	}
	if b.home().notice() != localHomeNotice || !slices.Equal(noticed, []string{localHomeNotice}) {
		t.Errorf("notice = %q, noticed %q", b.home().notice(), noticed)
	}
	// A plan without a network home ends the warning.
	b.home().set(gen.AgentBootstrap{}, "")
	if got := b.home().notice(); got != "" {
		t.Errorf("notice = %q", got)
	}
}

func TestBooterNetworkHomeFails(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		unreachable gen.AgentNetworkHomeUnreachable
		want        string
	}{
		{"fail", gen.AgentNetworkHomeUnreachableFail, "the mount script succeeded, but nothing is mounted at /home/ada"},
		// Without chown the temporary home can't be made either.
		{"local", gen.AgentNetworkHomeUnreachableLocal, "; making a temporary home failed too: chown isn't installed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			fakeScripts(t, b.m, false, true)
			b.plan(t.Context(), networkPlan("r1", tc.unreachable))
			r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0])
			if r.Ok || r.Error == nil || !strings.Contains(*r.Error, "nothing is mounted") {
				t.Fatalf("result = %+v", r)
			}
			msgs := b.wire.stepMessages(t)
			last := msgs[len(msgs)-1]
			if last.Status != gen.BootstrapStatusFailed || last.Home != nil || !strings.Contains(*last.Detail, tc.want) {
				t.Errorf("last = %+v", last)
			}
			if b.home().notice() != "" {
				t.Error("a failed run left a warning")
			}
		})
	}
}

// TestAgentUnmountsNetworkHome: the agent answers the control server's
// unmount streams with its network home's unmount script.
func TestAgentUnmountsNetworkHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	fakeScripts(t, m, false, false)
	// Without a network home in its plan, it has nothing to unmount. The
	// plan is there from the start, so the agent reads it again on a
	// refresh.
	plain, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false)})
	e.setPlan(http.StatusOK, string(plain))
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	if _, err := tn.Unmount(t.Context()); !errors.Is(err, tunnel.ErrUnmountFailed) || !strings.Contains(err.Error(), "names no network home") {
		t.Errorf("no network home = %v", err)
	}
	p := gen.AgentBootstrap{Account: ada(false), NetworkHome: testNetworkHome(gen.AgentNetworkHomeUnreachableFail)}
	b, _ := json.Marshal(p)
	e.setPlan(http.StatusOK, string(b))
	// A refresh before the agent waits for one is dropped, so it is asked
	// until the plan is read.
	eventually(t, "the network home's plan", func() bool {
		a.replan()
		_, nh, _ := a.homes.get()
		return nh != nil
	})
	m.Write(mountInfo, homeMountInfo)
	if out, err := tn.Unmount(t.Context()); err != nil || out != "unmounted /home/ada\n" {
		t.Errorf("unmount = %q, %v", out, err)
	}
	// An unmounted home has nothing to do.
	if out, err := tn.Unmount(t.Context()); err != nil || out != "nothing is mounted at /home/ada" {
		t.Errorf("again = %q, %v", out, err)
	}
}
