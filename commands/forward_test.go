package commands

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/exectest"
)

// fakeSSHReady names, for the test binary run as ssh, the FIFO it
// writes its process id to once it listens.
const fakeSSHReady = "TIDEPOOL_TEST_FAKE_SSH_READY"

// TestMain runs the tests, or, when the test binary is run under the
// name ssh by TestForwardInterrupt, a stand-in for ssh -N -L.
func TestMain(m *testing.M) {
	if ready := os.Getenv(fakeSSHReady); ready != "" && filepath.Base(os.Args[0]) == "ssh" {
		fakeForward(ready)
	}
	os.Exit(runTests(m))
}

// runTests runs the tests with a configuration folder of their own, so
// no command reads the tokens the developer saved with tidepool login.
func runTests(m *testing.M) int {
	dir, err := os.MkdirTemp("", "tidepool-commands-")
	if err != nil {
		return 1
	}
	defer func() { _ = os.RemoveAll(dir) }()
	for name, value := range map[string]string{"XDG_CONFIG_HOME": filepath.Join(dir, "config"), "XDG_CACHE_HOME": filepath.Join(dir, "cache"),
		"XDG_RUNTIME_DIR": ""} {
		if err := os.Setenv(name, value); err != nil {
			return 1
		}
	}
	return m.Run()
}

// fakeForward listens where ssh's -L argument says, as ssh -N -L does,
// writes its process id to the FIFO ready, and serves nothing until a
// signal ends it.
func fakeForward(ready string) {
	i := slices.Index(os.Args, "-L")
	if i < 0 || i+1 >= len(os.Args) {
		os.Exit(2)
	}
	forward := os.Args[i+1]
	ln, err := net.Listen("tcp", forward[:strings.LastIndex(forward, ":127.0.0.1:")])
	if err != nil {
		os.Exit(3)
	}
	if err := os.WriteFile(ready, []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		os.Exit(4)
	}
	for {
		if _, err := ln.Accept(); err != nil {
			os.Exit(5)
		}
	}
}

// Server ids, shaped as ids are.
const (
	forwardID      = "3vqq2x7d5s4bwyp6n2o6g7k5aa"
	forwardOtherID = "omaromaromaromaromaromaro2"
)

// forwardWorld is what forward reads from the API, changed by each case.
type forwardWorld struct {
	vms       []gen.VM
	me        gen.User
	forward   bool
	gw        gen.Gateway
	accessErr bool
	gwErr     bool
	meErr     bool
	listErr   bool
	// sharedErr fails the list of the servers shared with the caller.
	sharedErr bool
	// host is the id of the host the caller sees, and hostErr fails it.
	host    string
	hostErr bool
}

// forwardAPI serves w, with the caller's token in the environment.
// Servers are read by id, and listed by name and owner as the API does.
func forwardAPI(t *testing.T, w *forwardWorld) {
	t.Helper()
	mux := http.NewServeMux()
	write := func(rw http.ResponseWriter, fail bool, v any) {
		if fail {
			http.Error(rw, `{"error":{"code":"internal","message":"broken"}}`, http.StatusInternalServerError)
			return
		}
		rw.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(rw).Encode(v)
	}
	mux.HandleFunc("GET /api/hosts/{id}", func(rw http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != w.host {
			http.Error(rw, `{"error":{"code":"not_found","message":"no such host"}}`, http.StatusNotFound)
			return
		}
		write(rw, w.hostErr, gen.Host{Id: w.host})
	})
	mux.HandleFunc("GET /api/vms/{id}", func(rw http.ResponseWriter, r *http.Request) {
		for _, v := range w.vms {
			if v.Id == r.PathValue("id") {
				write(rw, false, v)
				return
			}
		}
		http.Error(rw, `{"error":{"code":"not_found","message":"no server"}}`, http.StatusNotFound)
	})
	mux.HandleFunc("GET /api/vms", func(rw http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		page := gen.VMPage{Items: []gen.VM{}}
		for _, v := range w.vms {
			if v.Name == q.Get("name") && (q.Get("owner") == "" || q.Get("owner") == v.OwnerId) &&
				(q.Get("shared") != "true" || v.Access != nil) {
				page.Items = append(page.Items, v)
			}
		}
		write(rw, w.listErr || (w.sharedErr && q.Get("shared") == "true"), page)
	})
	mux.HandleFunc("GET /api/me", func(rw http.ResponseWriter, _ *http.Request) { write(rw, w.meErr, w.me) })
	mux.HandleFunc("GET /api/me/access", func(rw http.ResponseWriter, _ *http.Request) {
		write(rw, w.accessErr, gen.Access{Permissions: gen.Permissions{PortForwarding: &w.forward}})
	})
	mux.HandleFunc("GET /api/gateway", func(rw http.ResponseWriter, _ *http.Request) { write(rw, w.gwErr, w.gw) })
	hs := httptest.NewServer(mux)
	t.Cleanup(hs.Close)
	file := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(file, []byte("token"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TIDEPOOL_SERVER", hs.URL)
	t.Setenv("TIDEPOOL_TOKEN_FILE", file)
}

// newForwardWorld is vera, a developer who may forward ports, and her
// running server brave-otter.
func newForwardWorld() *forwardWorld {
	return &forwardWorld{
		vms:     []gen.VM{{Id: forwardID, Name: "brave-otter", Owner: "vera", OwnerId: "u1", State: gen.VMStateRunning}},
		me:      gen.User{Id: "u1", Username: "vera", Role: gen.RoleDeveloper},
		forward: true, gw: gen.Gateway{Host: "tidepool.example.com", Port: 2222}}
}

// TestForward sets the environment, so it isn't parallel.
func TestForward(t *testing.T) {
	viaGroup := true
	w := newForwardWorld()
	forwardAPI(t, w)
	args := fakeSSH(t, 0)
	sshArgs := func() string {
		t.Helper()
		b, err := os.ReadFile(args)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(args)
		return string(b)
	}
	ran := func() bool { _, err := os.Stat(args); return err == nil }
	const rest = "-p\n2222\n--\n" + forwardID + "@tidepool.example.com\n"

	// The local port is the server's, on the loopback, and ssh gets
	// each value as one argument, the destination after "--".
	out := runCLI(t, "forward", "brave-otter", "5432")
	if out.code != 0 || !strings.Contains(out.stdout+out.stderr, "Forwarding 127.0.0.1:5432 to port 5432 of brave-otter") ||
		strings.Contains(out.stderr, "loopback") {
		t.Errorf("forward = %+v", out)
	}
	if got := sshArgs(); got != "-N\n-o\nExitOnForwardFailure=yes\n-L\n127.0.0.1:5432:127.0.0.1:5432\n"+rest {
		t.Errorf("ssh args %q", got)
	}
	// By id, another local port and an IPv6 address, which -L takes in
	// brackets.
	out = runCLI(t, "forward", forwardID, "5432", "--local-port", "15432", "--bind", "::1")
	if got := sshArgs(); out.code != 0 || strings.Contains(out.stderr, "loopback") || !strings.Contains(got, "-L\n[::1]:15432:127.0.0.1:5432\n"+rest) {
		t.Errorf("forward to ::1 = %+v, ssh args %q", out, got)
	}
	// An address that isn't the loopback's is warned of on stderr.
	out = runCLI(t, "forward", "brave-otter", "5432", "--bind", "0.0.0.0")
	if got := sshArgs(); out.code != 0 || !strings.Contains(out.stderr, "0.0.0.0:5432 isn't a loopback address") ||
		!strings.Contains(got, "-L\n0.0.0.0:5432:127.0.0.1:5432\n") {
		t.Errorf("forward on 0.0.0.0 = %+v, ssh args %q", out, got)
	}
	// An admin needs no permission set, and another user's server of
	// the same name, which an admin sees, isn't in the way.
	w.forward, w.accessErr, w.me.Role = false, true, gen.RoleAdmin
	w.vms = append(w.vms, gen.VM{Id: forwardOtherID, Name: "brave-otter", Owner: "omar", OwnerId: "u2", State: gen.VMStateRunning})
	ok(t, "forward", "brave-otter", "5432")
	if got := sshArgs(); !strings.HasSuffix(got, rest) {
		t.Errorf("an admin's ssh args %q", got)
	}

	// What never reaches ssh.
	for _, tc := range []struct {
		name   string
		change func(w *forwardWorld)
		args   []string
		want   string
	}{
		{"a port that isn't one", nil, []string{"brave-otter", "db"}, `"db" is not a port`},
		{"a local port out of range", nil, []string{"brave-otter", "5432", "--local-port", "70000"}, "70000 is not a port"},
		{"a bind that is a name", nil, []string{"brave-otter", "5432", "--bind", "localhost"}, "is not an IP address"},
		{"a bind shaped like an option", nil, []string{"brave-otter", "5432", "--bind=-oProxyCommand=id"}, "is not an IP address"},
		{"a bind with a zone", nil, []string{"brave-otter", "5432", "--bind", "fe80::1%en0"}, "is not an IP address"},
		{"no such server", nil, []string{"quiet-heron", "5432"}, `you have no server "quiet-heron"`},
		{"two of the caller's by one name", func(w *forwardWorld) { w.vms = append(w.vms, w.vms[0]) }, []string{"brave-otter", "5432"},
			"more than one of your servers"},
		{"servers unreadable", func(w *forwardWorld) { w.listErr = true }, []string{"brave-otter", "5432"}, "broken"},
		{"the caller unreadable", func(w *forwardWorld) { w.meErr = true }, []string{"brave-otter", "5432"}, "broken"},
		// By id, and with the owner's username taken by the caller: ids decide.
		{"another user's server", func(w *forwardWorld) { w.vms[0].OwnerId = "u2" }, []string{forwardID, "5432"}, "only to your own servers"},
		{"a stopped server", func(w *forwardWorld) { w.vms[0].State = gen.VMStateStopped }, []string{"brave-otter", "5432"},
			"tidepool start brave-otter"},
		{"no permission", func(w *forwardWorld) { w.forward = false }, []string{"brave-otter", "5432"}, "port_forwarding permission"},
		// The gateway takes only the stored role for an admin's.
		{"an admin through the proxy's group", func(w *forwardWorld) { w.forward, w.me.AdminViaGroup = false, &viaGroup },
			[]string{"brave-otter", "5432"}, "port_forwarding permission"},
		{"permissions unreadable", func(w *forwardWorld) { w.accessErr = true }, []string{"brave-otter", "5432"}, "broken"},
		{"the gateway unreadable", func(w *forwardWorld) { w.gwErr = true }, []string{"brave-otter", "5432"}, "broken"},
		{"a gateway host that isn't one", func(w *forwardWorld) { w.gw.Host = "-oProxyCommand=id" }, []string{"brave-otter", "5432"}, "can't be used"},
		{"an id shaped like an option", func(w *forwardWorld) { w.vms[0].Id = "-oProxyCommand=id" }, []string{"brave-otter", "5432"},
			"can't be used"},
		{"an id with an @", func(w *forwardWorld) { w.vms[0].Id = "a@evil.example" }, []string{"brave-otter", "5432"}, "can't be used"},
		{"an id ssh_config would expand", func(w *forwardWorld) { w.vms[0].Id = "$(id)" }, []string{"brave-otter", "5432"}, "can't be used"},
	} {
		*w = *newForwardWorld()
		if tc.change != nil {
			tc.change(w)
		}
		if out := fail(t, append([]string{"forward"}, tc.args...)...); !strings.Contains(out, tc.want) {
			t.Errorf("%s: %q", tc.name, out)
		}
		if ran() {
			t.Errorf("%s: ssh ran with %q", tc.name, sshArgs())
		}
	}

	// ssh's status is the command's, its own error status included, and
	// ssh must be there.
	*w = *newForwardWorld()
	fakeSSH(t, 3)
	if r := runCLI(t, "forward", "brave-otter", "5432"); r.code != 3 {
		t.Errorf("exit %d", r.code)
	}
	dir := t.TempDir()
	exectest.Write(t, filepath.Join(dir, "ssh"), "#!/bin/sh\nexit 255\n")
	t.Setenv("PATH", dir)
	if r := runCLI(t, "forward", "brave-otter", "5432"); r.code != 255 {
		t.Errorf("exit %d for ssh's 255", r.code)
	}
	t.Setenv("PATH", t.TempDir())
	if out := fail(t, "forward", "brave-otter", "5432"); !strings.Contains(out, "isn't on your PATH") {
		t.Errorf("no ssh: %q", out)
	}
}

// TestForwardInterrupt sends the process a real SIGTERM while forward
// runs an ssh that listens: ssh is ended and waited for, the local port
// is free again, and the command exits as an interrupted one does. It
// sets the environment and signals the process, so it isn't parallel.
func TestForwardInterrupt(t *testing.T) {
	forwardAPI(t, newForwardWorld())
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(self, filepath.Join(dir, "ssh")); err != nil {
		t.Fatal(err)
	}
	ready := filepath.Join(dir, "ready")
	if err := syscall.Mkfifo(ready, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv(fakeSSHReady, ready)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_, port, _ := net.SplitHostPort(addr)
	_ = ln.Close()

	done := make(chan cliResult, 1)
	go func() { done <- runCLI(t, "forward", "brave-otter", "5432", "--local-port", port) }()
	// Reading the FIFO waits until ssh listens and has written its id.
	pids := make(chan string, 1)
	go func() {
		b, _ := os.ReadFile(ready)
		pids <- string(b)
	}()
	var pid int
	select {
	case s := <-pids:
		if pid, err = strconv.Atoi(s); err != nil {
			t.Fatalf("ssh's process id %q", s)
		}
	case r := <-done:
		t.Fatalf("forward ended before ssh listened: %+v", r)
	}
	if c, err := net.Dial("tcp", addr); err != nil {
		t.Fatalf("ssh isn't listening: %v", err)
	} else {
		_ = c.Close()
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	// The command returns once it has waited for ssh's exit.
	if r := <-done; r.code != 130 {
		t.Errorf("forward = %+v after SIGTERM, want exit 130", r)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("ssh (process %d) is still there: %v", pid, err)
	}
	ln, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("the local port isn't free: %v", err)
	}
	_ = ln.Close()
}

func TestForwardArgs(t *testing.T) {
	t.Parallel()
	c := &ForwardCommand{}
	if f := c.AutocompleteFlags(); !hasKey(f, "--local-port") || !hasKey(f, "--bind") || !hasKey(f, "--server") {
		t.Errorf("flags %v", f)
	}
	// Whatever the id, it is in ssh's last argument, after "--".
	got := ForwardArgs(gen.Gateway{Host: "2001:db8::1", Port: 22}, "-v", "[::1]:1", 2)
	if i := slices.Index(got, "--"); i != len(got)-2 || got[i+1] != "-v@2001:db8::1" || !slices.Contains(got, "[::1]:1:127.0.0.1:2") {
		t.Errorf("args %q", got)
	}
}

// TestForwardShared forwards to servers shared with the caller
// (§7.17.1). It sets the environment, so it isn't parallel.
func TestForwardShared(t *testing.T) {
	w := newForwardWorld()
	forwardAPI(t, w)
	args := fakeSSH(t, 0)
	connect, see := []gen.ServerAction{gen.ServerActionConnect}, []gen.ServerAction{}
	yes := true
	// The caller's own port_forwarding gives nothing on a shared
	// server, and isn't asked for: the grants there give it.
	w.accessErr = true
	const sharedID, seenID = "omaromaromaromaromaromaro3", "olgaolgaolgaolgaolgaolgao4"
	w.vms = append(w.vms,
		gen.VM{Id: sharedID, Name: "calm-heron", Owner: "omar", OwnerId: "u2", State: gen.VMStateRunning, Access: &connect,
			AccessPortForwarding: &yes},
		gen.VM{Id: "omaromaromaromaromaromaro6", Name: "shy-newt", Owner: "omar", OwnerId: "u2", State: gen.VMStateRunning, Access: &connect},
		gen.VM{Id: seenID, Name: "quiet-crane", Owner: "olga", OwnerId: "u3", State: gen.VMStateRunning, Access: &see})
	sent := func() string {
		t.Helper()
		b, err := os.ReadFile(args)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(args)
		return string(b)
	}
	// By its name, as its owner's, and by id.
	for _, name := range []string{"calm-heron", "omar+calm-heron", sharedID} {
		ok(t, "forward", name, "5432")
		if got := sent(); !strings.HasSuffix(got, "--\n"+sharedID+"@tidepool.example.com\n") {
			t.Errorf("forward %s: ssh args %q", name, got)
		}
	}
	// Shared without connect, it isn't forwarded to.
	if out := fail(t, "forward", "quiet-crane", "5432"); !strings.Contains(out, "server quiet-crane is olga's") ||
		!strings.Contains(out, "shared with you to connect to") {
		t.Errorf("without connect = %q", out)
	}
	// Shared with connect and without port forwarding, neither.
	if out := fail(t, "forward", "shy-newt", "5432"); !strings.Contains(out, "server shy-newt of omar is shared with you without port forwarding") ||
		!strings.Contains(out, "Ask omar to share it with a permission set that has port_forwarding") {
		t.Errorf("without port forwarding = %q", out)
	}
	// Another owner's name, and a name nothing has.
	for _, name := range []string{"olga+calm-heron", "lost-lynx"} {
		if out := fail(t, "forward", name, "5432"); !strings.Contains(out, "none is shared with you") {
			t.Errorf("forward %s = %q", name, out)
		}
	}
	// Two shared servers of one name need their owner.
	w.vms = append(w.vms, gen.VM{Id: "olgaolgaolgaolgaolgaolgao5", Name: "calm-heron", Owner: "olga", OwnerId: "u3",
		State: gen.VMStateRunning, Access: &connect, AccessPortForwarding: &yes})
	if out := fail(t, "forward", "calm-heron", "5432"); !strings.Contains(out, "more than one server shared with you") ||
		!strings.Contains(out, "<owner>+<name>") {
		t.Errorf("an ambiguous name = %q", out)
	}
	ok(t, "forward", "omar+calm-heron", "5432")
	_ = sent()
	w.sharedErr = true
	if out := fail(t, "forward", "calm-heron", "5432"); !strings.Contains(out, "broken") {
		t.Errorf("a failed list = %q", out)
	}
}
