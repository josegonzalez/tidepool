package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
		Unreachable: unreachable, Credentials: []string{"keytab"}, CredentialValues: map[string][]byte{"keytab": {5, 2, 0, 1}}}
}

// scriptRun is a run of a network home script, as the fake env saw it:
// its environment, script and mode, and the credentials' folder's mode
// and files with their modes.
type scriptRun struct {
	env      map[string]string
	script   string
	mode     os.FileMode
	credMode os.FileMode
	creds    map[string]string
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
		if dir := r.env["TIDEPOOL_HOME_CREDENTIALS"]; dir != "" {
			if info, err := os.Stat(dir); err == nil {
				r.credMode = info.Mode().Perm()
			}
			entries, _ := os.ReadDir(dir)
			r.creds = map[string]string{}
			for _, e := range entries {
				v, _ := os.ReadFile(dir + "/" + e.Name()) // #nosec G304 -- the test's own folder.
				info, _ := e.Info()
				r.creds[e.Name()] = info.Mode().Perm().String() + " " + string(v)
			}
		}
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
	if out.own != "mounted the network home at /home/ada; the home is new" || out.printed != "mounted\n" || !isNew {
		t.Errorf("out = %q, new %v", out, isNew)
	}
	got := runs()
	if len(got) != 1 {
		t.Fatalf("runs = %+v", got)
	}
	want := map[string]string{"TIDEPOOL_USER": "ada", "TIDEPOOL_UID": "10000", "TIDEPOOL_GID": "10000", "TIDEPOOL_HOME": "/home/ada",
		"TIDEPOOL_SERVER_ID": "vm1", "TIDEPOOL_HOME_NEW": s.stateDir + "/" + homeNewName,
		"TIDEPOOL_HOME_CREDENTIALS": s.stateDir + "/" + credentialsName}
	for k, v := range want {
		if got[0].env[k] != v {
			t.Errorf("%s = %q, want %q", k, got[0].env[k], v)
		}
	}
	if got[0].script != "#!/bin/sh\nmount it\n" || got[0].mode != 0o700 {
		t.Errorf("script = %q, mode %v", got[0].script, got[0].mode)
	}
	// The credentials are in a private folder, one private file each,
	// while the script runs.
	if got[0].credMode != 0o700 || len(got[0].creds) != 1 || got[0].creds["keytab"] != "-rw------- \x05\x02\x00\x01" {
		t.Errorf("credentials = %v %q", got[0].credMode, got[0].creds)
	}
	// The script, the credentials and the new home's file are gone; the
	// home's folder is made.
	for _, name := range []string{mountScriptName, homeNewName, credentialsName} {
		if _, err := os.Stat(s.stateDir + "/" + name); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if info, err := os.Stat(m.Path("/home/ada")); err != nil || !info.IsDir() {
		t.Errorf("home = %v", err)
	}
	// A home mounted already isn't mounted again.
	out, isNew, err = s.networkMount(t.Context(), ada(false), testNetworkHome(gen.AgentNetworkHomeUnreachableFail), "vm1")
	if err != nil || isNew || out.String() != "the network home is already mounted at /home/ada" || len(runs()) != 1 {
		t.Errorf("again = %q, %v, %v", out, isNew, err)
	}
}

func TestNetworkMountStepExistingHome(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeScripts(t, m, false, false)
	out, isNew, err := s.networkMount(t.Context(), ada(false), testNetworkHome(gen.AgentNetworkHomeUnreachableFail), "vm1")
	if err != nil || isNew || out.String() != "mounted the network home at /home/ada\nmounted\n" {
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
	out, isNew, mounted, err := s.localHome(t.Context(), ada(false), nh)
	if err != nil || !isNew || mounted || !strings.HasPrefix(out, "a temporary home on the server's own disk at /home/ada") {
		t.Errorf("local = %q, %v, %v, %v", out, isNew, mounted, err)
	}
	if got := m.Ran(); !slices.Equal(got, []string{"chown -h 10000:10000 /home/ada"}) {
		t.Errorf("ran %q", got)
	}
	// An empty folder, as the mount point a failed mount attempt made,
	// is new still; one with files isn't.
	if _, isNew, _, err := s.localHome(t.Context(), ada(false), nh); err != nil || !isNew {
		t.Errorf("empty = %v, %v", isNew, err)
	}
	m.Write("/home/ada/.profile", "x")
	if _, isNew, _, err := s.localHome(t.Context(), ada(false), nh); err != nil || isNew {
		t.Errorf("again = %v, %v", isNew, err)
	}
	// A mounted home is left as it is.
	m.Write(mountInfo, homeMountInfo)
	if out, _, mounted, err := s.localHome(t.Context(), ada(false), nh); err != nil || !mounted || out != "the network home is mounted at /home/ada" {
		t.Errorf("mounted = %q, %v, %v", out, mounted, err)
	}
	m.Write(mountInfo, rootMountInfo)
	m.RemoveAll("/usr/bin/chown")
	if _, _, _, err := s.localHome(t.Context(), ada(false), nh); err == nil || !strings.Contains(err.Error(), "chown isn't installed") {
		t.Errorf("no chown = %v", err)
	}
	if _, _, _, err := s.localHome(t.Context(), ada(false), nil); err == nil {
		t.Error("made a home without a plan")
	}
	// A home's path that can't be read or made fails it.
	m.Exec("/usr/bin/chown")
	m.Write("/home/file", "x")
	bad := &gen.AgentNetworkHome{Home: "/home/file/ada"}
	if _, _, _, err := s.localHome(t.Context(), ada(false), bad); err == nil {
		t.Error("made a home under a file")
	}
	m.Fail("chown", errors.New("exit status 1"), "")
	m.RemoveAll("/home/ada")
	if _, _, _, err := s.localHome(t.Context(), ada(false), nh); err == nil || !strings.Contains(err.Error(), "chown failed") {
		t.Errorf("chown fails = %v", err)
	}
}

func TestNetworkUnmount(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	runs := fakeScripts(t, m, false, false)
	nh := testNetworkHome("")
	if out, _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err != nil || out.String() != "nothing is mounted at /home/ada" {
		t.Errorf("unmounted = %q, %v", out, err)
	}
	m.Write(mountInfo, homeMountInfo)
	out, _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1")
	if err != nil || out.String() != "unmounted /home/ada\n" {
		t.Errorf("unmount = %q, %v", out, err)
	}
	if r := runs(); len(r) != 1 || r[0].script != "#!/bin/sh\numount it\n" || r[0].env["TIDEPOOL_SERVER_ID"] != "vm1" ||
		len(r[0].creds) != 1 {
		t.Errorf("runs = %+v", r)
	}
	if _, err := os.Stat(s.credentialsDir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("credentials left: %v", err)
	}
	// The unmount script runs without a credential the owner lacks.
	m.Write(mountInfo, homeMountInfo)
	lacking := testNetworkHome("")
	lacking.CredentialValues = nil
	if _, _, err := s.networkUnmount(t.Context(), ada(false), lacking, "vm1"); err != nil {
		t.Errorf("without credentials = %v", err)
	}
	// A quiet script says it ran.
	m.Write(mountInfo, homeMountInfo)
	m.Handle("env", func(context.Context, io.Writer, []string) error { return nil })
	if out, _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err != nil || out.String() != "ran the unmount script" {
		t.Errorf("quiet = %q, %v", out, err)
	}
	noScript := testNetworkHome("")
	noScript.UnmountScript = " \n"
	if out, _, err := s.networkUnmount(t.Context(), ada(false), noScript, "vm1"); err != nil || out.String() != "the template has no unmount script" {
		t.Errorf("no script = %q, %v", out, err)
	}
	m.Fail("env", errors.New("exit status 32"), "umount: target is busy\n")
	if _, _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err == nil || !strings.Contains(err.Error(), "the unmount script failed") {
		t.Errorf("busy = %v", err)
	}
	if _, _, err := s.networkUnmount(t.Context(), ada(false), nil, "vm1"); err == nil {
		t.Error("unmounted without a plan")
	}
	m.RemoveAll(mountInfo)
	if _, _, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err == nil {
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
	// The home_seed step after it seeds the new home.
	if isNew := b.homeNew.Load(); isNew == nil || !*isNew {
		t.Errorf("home new = %v", isNew)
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
	// A fresh temporary home is new, so the home_seed step seeds it.
	if isNew := b.homeNew.Load(); isNew == nil || !*isNew {
		t.Errorf("home new = %v", isNew)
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

// unmountReq is an unmount stream's request for the account and home.
func unmountReq(a gen.AgentAccount, nh *gen.AgentNetworkHome) tunnel.UnmountRequest {
	acct, _ := json.Marshal(a)
	home, _ := json.Marshal(nh)
	return tunnel.UnmountRequest{Account: acct, NetworkHome: home}
}

// TestAgentUnmountsNetworkHome: the agent answers the control server's
// unmount streams with the request's unmount script, whatever its plan
// says, as after it restarted while the server is terminating.
func TestAgentUnmountsNetworkHome(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	runs := fakeScripts(t, m, false, false)
	plain, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false)})
	e.setPlan(http.StatusOK, string(plain))
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	if _, err := tn.Unmount(t.Context(), unmountReq(ada(false), nil)); !errors.Is(err, tunnel.ErrUnmountFailed) ||
		!strings.Contains(err.Error(), "names no network home") {
		t.Errorf("no network home = %v", err)
	}
	garbled := tunnel.UnmountRequest{Account: json.RawMessage(`[]`), NetworkHome: json.RawMessage(`{}`)}
	if _, err := tn.Unmount(t.Context(), garbled); err == nil || !strings.Contains(err.Error(), "reading the unmount's request") {
		t.Errorf("garbled = %v", err)
	}
	m.Write(mountInfo, homeMountInfo)
	nh := testNetworkHome(gen.AgentNetworkHomeUnreachableFail)
	if out, err := tn.Unmount(t.Context(), unmountReq(ada(false), nh)); err != nil || out != "unmounted /home/ada\n" {
		t.Errorf("unmount = %q, %v", out, err)
	}
	if r := runs(); len(r) != 1 || r[0].creds["keytab"] == "" {
		t.Errorf("runs = %+v", r)
	}
	// An unmounted home has nothing to do.
	if out, err := tn.Unmount(t.Context(), unmountReq(ada(false), nh)); err != nil || out != "nothing is mounted at /home/ada" {
		t.Errorf("again = %q, %v", out, err)
	}
}

func TestNetworkMountCredentials(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	runs := fakeScripts(t, m, false, false)
	// A credential the template names that the owner hasn't set fails
	// the attempt for good, without running the script.
	nh := testNetworkHome("")
	nh.Credentials = []string{"keytab", "realm", "principal"}
	_, _, err := s.networkMount(t.Context(), ada(false), nh, "vm1")
	if err == nil || !isPermanent(err) || !strings.Contains(err.Error(), "home credentials realm, principal aren't set") || len(runs()) != 0 {
		t.Errorf("missing = %v, runs %d", err, len(runs()))
	}
	// A name that could be a path is refused, and nothing is left.
	nh = testNetworkHome("")
	nh.CredentialValues["../evil"] = []byte("x")
	if _, _, err := s.networkMount(t.Context(), ada(false), nh, "vm1"); err == nil || !strings.Contains(err.Error(), "isn't one templates use") {
		t.Errorf("bad name = %v", err)
	}
	if _, err := os.Stat(s.credentialsDir()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("credentials left: %v", err)
	}
	// A folder that can't be made, or a file that can't be written,
	// fails it.
	if err := os.WriteFile(s.credentialsDir()+"x", nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s2 := s
	s2.stateDir = s.credentialsDir() + "x"
	if _, err := s2.writeCredentials(testNetworkHome(""), true); err == nil {
		t.Error("wrote under a file")
	}
	if err := writePrivate(s.stateDir+"/no/such/file", nil); err == nil {
		t.Error("wrote into a missing folder")
	}
}

func TestBooterMissingCredentials(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		unreachable gen.AgentNetworkHomeUnreachable
		ok          bool
	}{
		{"fail", gen.AgentNetworkHomeUnreachableFail, false},
		{"local", gen.AgentNetworkHomeUnreachableLocal, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			b.m.Exec("/usr/bin/chown")
			fakeScripts(t, b.m, false, false)
			p := networkPlan("r1", tc.unreachable)
			p.NetworkHome.CredentialValues = nil
			b.plan(t.Context(), p)
			if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); r.Ok != tc.ok {
				t.Fatalf("result = %+v", r)
			}
			// No retries: another attempt can't mend it.
			steps := b.wire.steps()
			if slices.Contains(steps, "network_mount retrying") || len(steps) != 2 {
				t.Errorf("steps = %q", steps)
			}
			msgs := b.wire.stepMessages(t)
			if d := msgs[len(msgs)-1].Detail; d == nil || !strings.Contains(*d, "an admin sets them on the user's page") ||
				strings.Count(*d, "home credentials keytab") != 1 {
				t.Errorf("detail = %v", d)
			}
		})
	}
}

func TestBooterLocalFindsHomeMounted(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	fakeScripts(t, b.m, false, false)
	// The script fails, yet leaves the home mounted: the network home is
	// reported, not a temporary one.
	b.m.Handle("env", func(context.Context, io.Writer, []string) error {
		b.m.Write(mountInfo, homeMountInfo)
		return errors.New("exit status 1")
	})
	b.plan(t.Context(), networkPlan("r1", gen.AgentNetworkHomeUnreachableLocal))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	msgs := b.wire.stepMessages(t)
	last := msgs[len(msgs)-1]
	if last.Home == nil || *last.Home != gen.AgentStepMessageHomeNetwork || b.home().notice() != "" {
		t.Errorf("last = %+v", last)
	}
}

// TestBooterUnmountsWhatAFailedAttemptLeft: a mount script that fails,
// as one killed by its time limit, after mounting the home has its mount
// undone before the next attempt and before the fallback, so neither
// takes a mount the script never checked; a home mounted before the step
// is left alone.
func TestBooterUnmountsWhatAFailedAttemptLeft(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Exec("/usr/bin/umount")
	fakeScripts(t, b.m, false, false)
	b.m.Handle("env", func(context.Context, io.Writer, []string) error {
		b.m.Write(mountInfo, homeMountInfo)
		return errors.New("signal: killed")
	})
	b.m.Handle("umount", func(ctx context.Context, _ io.Writer, _ []string) error {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("the unmount has no limit")
		}
		b.m.Write(mountInfo, rootMountInfo)
		return nil
	})
	b.plan(t.Context(), networkPlan("r1", gen.AgentNetworkHomeUnreachableFail))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); r.Ok {
		t.Fatalf("result = %+v", r)
	}
	var umounts, scripts int
	for _, c := range b.m.Ran() {
		switch {
		case c == "umount /home/ada":
			umounts++
		case strings.HasPrefix(c, "env "):
			scripts++
		}
	}
	if scripts != 2 || umounts != 2 {
		t.Errorf("%d scripts, %d unmounts: %q", scripts, umounts, b.m.Ran())
	}
	if ok, _ := b.steps.mounted("/home/ada"); ok {
		t.Error("the home is left mounted")
	}
	// An unmount that fails is only logged.
	_ = b.unmountFailed(t.Context(), ada(false), "/home/ada", false)
	b.m.Write(mountInfo, homeMountInfo)
	b.m.Fail("umount", errors.New("busy"), "")
	_ = b.unmountFailed(t.Context(), ada(false), "/home/ada", false)
	// A home mounted before the step is left as it is.
	b.m.Fail("umount", nil, "")
	_ = b.unmountFailed(t.Context(), ada(false), "/home/ada", true)
	if ok, _ := b.steps.mounted("/home/ada"); !ok {
		t.Error("a home mounted before the step was unmounted")
	}
}

func TestBooterLocalHomeDetail(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Exec("/usr/bin/chown")
	fakeScripts(t, b.m, false, false)
	b.m.Fail("env", errors.New("exit status 32"), "mount.nfs: timed out\n")
	b.plan(t.Context(), networkPlan("r1", gen.AgentNetworkHomeUnreachableLocal))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	msgs := b.wire.stepMessages(t)
	if d := msgs[len(msgs)-1].Detail; d == nil || strings.Count(*d, "the mount script failed") != 1 ||
		!strings.Contains(*d, "mount.nfs: timed out") {
		t.Errorf("detail = %v", d)
	}
}

// homeMessages are the home messages sent.
func (w *wire) homeMessages(t *testing.T) []gen.AgentHomeMessage {
	t.Helper()
	var out []gen.AgentHomeMessage
	for _, b := range w.of(tunnel.MessageHome) {
		var m gen.AgentHomeMessage
		if err := json.Unmarshal([]byte(b), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

// runningPlan is a running server's plan: no run, with a network home.
func runningPlan(unreachable gen.AgentNetworkHomeUnreachable) gen.AgentBootstrap {
	return gen.AgentBootstrap{Account: ada(false), NetworkHome: testNetworkHome(unreachable)}
}

func TestRemountHome(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name        string
		unreachable gen.AgentNetworkHomeUnreachable
		setup       func(b *testBooter)
		want        gen.AgentHomeMessageHome
		detail      string
		notice      string
	}{
		{name: "mounted again", unreachable: gen.AgentNetworkHomeUnreachableFail, want: gen.AgentHomeMessageHomeNetwork,
			detail: "mounted the network home at /home/ada"},
		{name: "fails", unreachable: gen.AgentNetworkHomeUnreachableFail, setup: func(b *testBooter) {
			b.m.Fail("env", errors.New("exit status 32"), "no route\n")
		}, want: gen.AgentHomeMessageHomeUnmounted, detail: "the mount script failed: exit status 32\nno route", notice: unmountedHomeNotice},
		{name: "local", unreachable: gen.AgentNetworkHomeUnreachableLocal, setup: func(b *testBooter) {
			b.m.Exec("/usr/bin/chown")
			b.m.Fail("env", errors.New("exit status 32"), "")
		}, want: gen.AgentHomeMessageHomeLocal, detail: "a temporary home on the server's own disk", notice: localHomeNotice},
		{name: "local fails", unreachable: gen.AgentNetworkHomeUnreachableLocal, setup: func(b *testBooter) {
			b.m.Fail("env", errors.New("exit status 32"), "")
		}, want: gen.AgentHomeMessageHomeUnmounted, detail: "making a temporary home failed too: chown isn't installed", notice: unmountedHomeNotice},
		{name: "local finds it mounted", unreachable: gen.AgentNetworkHomeUnreachableLocal, setup: func(b *testBooter) {
			b.m.Handle("env", func(context.Context, io.Writer, []string) error {
				b.m.Write(mountInfo, homeMountInfo)
				return errors.New("exit status 1")
			})
		}, want: gen.AgentHomeMessageHomeNetwork, detail: "the network home is mounted at /home/ada"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			var noticed []string
			b.homeNotice = func(msg string) { noticed = append(noticed, msg) }
			fakeScripts(t, b.m, false, false)
			setBoot(b, "boot-2", 100)
			if tc.setup != nil {
				tc.setup(b)
			}
			b.remountHome(t.Context(), runningPlan(tc.unreachable))
			msgs := b.wire.homeMessages(t)
			if len(msgs) != 1 || msgs[0].Home != tc.want || msgs[0].Detail == nil || !strings.Contains(*msgs[0].Detail, tc.detail) {
				t.Fatalf("messages = %+v", msgs)
			}
			if got := b.home().notice(); got != tc.notice || (tc.notice != "" && !slices.Equal(noticed, []string{tc.notice})) {
				t.Errorf("notice = %q, noticed %q", got, noticed)
			}
			// A mount outside a run never seeds, even a new home.
			if isNew := b.homeNew.Load(); isNew != nil {
				t.Errorf("home new = %v", *isNew)
			}
		})
	}
}

func TestRemountHomeLeavesItAlone(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	runs := fakeScripts(t, b.m, false, false)
	// A run's plan mounts the home in its step; a plan without a network
	// home has none.
	p := runningPlan(gen.AgentNetworkHomeUnreachableFail)
	p.Bootstrap = true
	b.remountHome(t.Context(), p)
	b.remountHome(t.Context(), gen.AgentBootstrap{Account: ada(false)})
	// A mounted home is left as it is, and so is one whose mounts can't
	// be read.
	b.m.Write(mountInfo, homeMountInfo)
	b.remountHome(t.Context(), runningPlan(gen.AgentNetworkHomeUnreachableFail))
	b.m.RemoveAll(mountInfo)
	b.remountHome(t.Context(), runningPlan(gen.AgentNetworkHomeUnreachableFail))
	if len(runs()) != 0 || len(b.wire.homeMessages(t)) != 0 {
		t.Errorf("runs %d, messages %d", len(runs()), len(b.wire.homeMessages(t)))
	}
	// One that ends while mounting says nothing.
	b.m.Write(mountInfo, rootMountInfo)
	setBoot(b, "boot-2", 100)
	ctx, cancel := context.WithCancel(t.Context())
	b.m.Handle("env", func(context.Context, io.Writer, []string) error { cancel(); return errors.New("killed") })
	b.remountHome(ctx, runningPlan(gen.AgentNetworkHomeUnreachableFail))
	if len(b.wire.homeMessages(t)) != 0 {
		t.Error("a cancelled remount reported")
	}
}

// setBoot gives the machine a kernel boot id and PID 1's start time.
// TestRemountNewHomeSeedsNextRun: a network home a remount outside a run
// found new is kept as new, in the state folder, until a home_seed step
// runs on the network home, so the next run seeds it though its mount
// finds the home mounted. A temporary home's step leaves it waiting.
func TestRemountNewHomeSeedsNextRun(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.m.Exec("/usr/bin/chown")
	fakeScripts(t, b.m, true, false)
	setBoot(b, "boot-2", 100)
	b.remountHome(t.Context(), runningPlan(gen.AgentNetworkHomeUnreachableFail))
	if b.homeNew.Load() != nil || !b.steps.homePending() {
		t.Fatalf("after the remount: new %v, pending %v", b.homeNew.Load(), b.steps.homePending())
	}
	b.plan(t.Context(), networkPlan("r1", gen.AgentNetworkHomeUnreachableFail))
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Fatalf("result = %+v", r)
	}
	if isNew := b.homeNew.Load(); isNew == nil || !*isNew {
		t.Errorf("the run's home new = %v", isNew)
	}
	// A temporary home's step leaves it waiting; the network home's ends
	// the wait.
	b.home().mountedHome(string(gen.AgentNetworkHomeModeLocal), true)
	b.seedDone()
	if !b.steps.homePending() {
		t.Error("a temporary home's step ended the wait")
	}
	b.home().mountedHome(string(gen.AgentNetworkHomeModeNetwork), false)
	b.seedDone()
	if b.steps.homePending() {
		t.Error("the network home's step left it waiting")
	}
	// A temporary home a mount found new never waits.
	b.recordHome(string(gen.AgentNetworkHomeModeLocal), true)
	if b.steps.homePending() {
		t.Error("a temporary home waits")
	}
}

func setBoot(b *testBooter, id string, start int) {
	b.m.Write(bootIDFile, id+"\n")
	b.m.Write(pid1Stat, fmt.Sprintf("1 (my init) S 0 1 1 0 -1 4194560 1 2 3 4 5 6 7 8 20 0 1 0 %d 1000 10\n", start))
}

// TestRemountHomeOncePerBoot: the network home is mounted again only at
// the first tunnel open of a boot, never over a temporary home, and not
// when the boot can't be told.
func TestRemountHomeOncePerBoot(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	runs := fakeScripts(t, b.m, false, false)
	tries := func() int { return len(b.wire.homeMessages(t)) }
	plan := runningPlan(gen.AgentNetworkHomeUnreachableFail)
	// Without a boot id, nothing is mounted over what may be a live home.
	b.remountHome(t.Context(), plan)
	if len(runs()) != 0 {
		t.Errorf("mounted without a boot id: %d runs", len(runs()))
	}
	// The first tunnel open of a boot tries once; another in the same
	// boot, as after a network blip, doesn't, though the home isn't
	// mounted.
	setBoot(b, "boot-1", 100)
	b.m.Fail("env", errors.New("exit status 32"), "no route\n")
	b.remountHome(t.Context(), plan)
	b.remountHome(t.Context(), plan)
	if tries() != 1 {
		t.Errorf("%d tries", tries())
	}
	// A reboot tries again.
	setBoot(b, "boot-2", 100)
	b.remountHome(t.Context(), plan)
	if tries() != 2 {
		t.Errorf("after a reboot: %d tries", tries())
	}
	// A temporary home is never mounted over outside a start.
	setBoot(b, "boot-3", 100)
	b.recordHome(string(gen.AgentNetworkHomeModeLocal), false)
	b.remountHome(t.Context(), plan)
	if tries() != 2 {
		t.Errorf("mounted over a temporary home: %d tries", tries())
	}
	// A home found mounted counts for the boot.
	b.home().mountedHome(string(gen.AgentNetworkHomeModeNetwork), false)
	b.m.Write(mountInfo, homeMountInfo)
	b.remountHome(t.Context(), plan)
	b.m.Write(mountInfo, rootMountInfo)
	b.remountHome(t.Context(), plan)
	if tries() != 2 {
		t.Errorf("mounted again in the boot it was found mounted: %d tries", tries())
	}
	// A container restarted outside Tidepool keeps the kernel's boot id,
	// but its PID 1 is new.
	setBoot(b, "boot-3", 200)
	b.home().mountedHome(string(gen.AgentNetworkHomeModeNetwork), false)
	b.remountHome(t.Context(), plan)
	if tries() != 3 {
		t.Errorf("after a container restart: %d tries", tries())
	}
	// A PID 1 whose start can't be read counts as the same boot.
	b.m.Write(pid1Stat, "1 (init)\n")
	b.remountHome(t.Context(), plan)
	if tries() != 3 {
		t.Errorf("without PID 1's start: %d tries", tries())
	}
	// The network_mount step's home counts for its boot.
	setBoot(b, "boot-4", 100)
	b.homeMounted(false)
	b.remountHome(t.Context(), plan)
	if tries() != 3 {
		t.Errorf("mounted again after the step: %d tries", tries())
	}
}

func TestHomeStateFollowsThePlan(t *testing.T) {
	t.Parallel()
	h := &homeState{}
	plan := func(mode gen.AgentNetworkHomeMode) gen.AgentBootstrap {
		p := runningPlan(gen.AgentNetworkHomeUnreachableLocal)
		p.NetworkHome.Mode = &mode
		return p
	}
	// After a restart, the plan says what the server's home is.
	h.set(plan(gen.AgentNetworkHomeModeLocal), "vm1")
	if h.notice() != localHomeNotice {
		t.Errorf("local notice = %q", h.notice())
	}
	h.set(plan(gen.AgentNetworkHomeModeUnmounted), "")
	if h.notice() != unmountedHomeNotice {
		t.Errorf("unmounted notice = %q", h.notice())
	}
	// Once the agent mounted the home itself, a plan that lags is
	// ignored.
	h.mountedHome(string(gen.AgentNetworkHomeModeNetwork), false)
	h.set(plan(gen.AgentNetworkHomeModeLocal), "")
	if h.notice() != "" {
		t.Errorf("notice = %q", h.notice())
	}
}
