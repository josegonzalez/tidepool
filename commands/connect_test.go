package commands

import (
	"errors"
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

// sshCLI is the command's arguments after its name.
func sshCLI(args ...string) []string { return append([]string{"connect"}, args...) }

// fakeClient puts a program called name in dir that writes its
// arguments to a file, one per line, and exits with status, and
// returns the file.
func fakeClient(t *testing.T, dir, name string, status int) string {
	t.Helper()
	args := filepath.Join(dir, name+".args")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > '" + args + "'\nexit " + strconv.Itoa(status) + "\n"
	exectest.Write(t, filepath.Join(dir, name), script)
	return args
}

// TestConnect sets the environment, so it isn't parallel.
func TestConnect(t *testing.T) {
	w := newForwardWorld()
	forwardAPI(t, w)
	dir := t.TempDir()
	sshArgs, moshArgs := fakeClient(t, dir, "ssh", 0), fakeClient(t, dir, "mosh", 0)
	t.Setenv("PATH", dir)
	read := func(file string) string {
		t.Helper()
		b, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("%s didn't run: %v", filepath.Base(file), err)
		}
		_ = os.Remove(file)
		return string(b)
	}
	ran := func() bool {
		_, serr := os.Stat(sshArgs)
		_, merr := os.Stat(moshArgs)
		return serr == nil || merr == nil
	}
	const dest = "-p\n2222\n" + forwardID + "@tidepool.example.com\n"

	// A server of the caller's is named by its id, by name or by id.
	for _, name := range []string{"brave-otter", forwardID} {
		ok(t, sshCLI(name)...)
		if got := read(sshArgs); got != dest {
			t.Errorf("ssh %s: args %q", name, got)
		}
	}
	// What follows "--" goes to ssh after the destination, each word as
	// one argument, whatever the shell would make of it.
	extra := []string{"-A", "-o", "ServerAliveInterval=5", "sh", "-c", "echo 'a b'; $(id) `id` \"q\" > x", "--", "-p 1"}
	ok(t, sshCLI(append([]string{"brave-otter", "--"}, extra...)...)...)
	if got := read(sshArgs); got != dest+strings.Join(extra, "\n")+"\n" {
		t.Errorf("ssh with arguments: args %q", got)
	}
	// --host-shell asks the gateway for the server itself.
	ok(t, sshCLI("--host-shell", "brave-otter")...)
	if got := read(sshArgs); got != "-p\n2222\n"+forwardID+"~host@tidepool.example.com\n" {
		t.Errorf("ssh --host-shell: args %q", got)
	}
	// mosh starts over ssh at the gateway's port, the destination and
	// the command after "--".
	ok(t, sshCLI("--mosh", "brave-otter", "--", "tmux", "new", "-A", "-s", "a b")...)
	if got := read(moshArgs); got != "--ssh=ssh -p 2222\n--\n"+forwardID+"@tidepool.example.com\ntmux\nnew\n-A\n-s\na b\n" {
		t.Errorf("mosh args %q", got)
	}
	// <owner>+<name> of a server shared with the caller is named by its
	// id, as a registered host may have the name. Anything else of that
	// form goes to the gateway as it is, and so does a name that is none
	// of the caller's servers.
	w.vms = append(w.vms, gen.VM{Id: forwardOtherID, Name: "calm-heron", Owner: "olga", OwnerId: "u3", State: gen.VMStateStopped,
		Access: &[]gen.ServerAction{gen.ServerActionConnect}})
	ok(t, sshCLI("olga+calm-heron")...)
	if got := read(sshArgs); got != "-p\n2222\n"+forwardOtherID+"@tidepool.example.com\n" {
		t.Errorf("ssh to a shared server: args %q", got)
	}
	w.meErr = true
	for _, name := range []string{"omar+calm-heron", "jose@example.com+calm-heron", "a+b+calm-heron", "root+db-1", "omar+" + forwardOtherID,
		"deploy+db1.example.com", "deploy+db_1", "deploy+Web1", "_apt+db-1", "Web1", "db1.example.com", "db_1"} {
		ok(t, sshCLI(name)...)
		if got := read(sshArgs); got != "-p\n2222\n"+name+"@tidepool.example.com\n" {
			t.Errorf("ssh %s: args %q", name, got)
		}
	}
	*w = *newForwardWorld()
	w.host = forwardOtherID
	ok(t, sshCLI(forwardOtherID)...)
	if got := read(sshArgs); got != "-p\n2222\n"+forwardOtherID+"@tidepool.example.com\n" {
		t.Errorf("ssh to a host's id: args %q", got)
	}
	ok(t, sshCLI("quiet-heron")...)
	if got := read(sshArgs); got != "-p\n2222\nquiet-heron@tidepool.example.com\n" {
		t.Errorf("ssh to another name: args %q", got)
	}
	// Another user's server, by id, is the gateway's to allow or refuse.
	w.vms = append(w.vms, gen.VM{Id: forwardOtherID, Name: "brave-otter", Owner: "omar", OwnerId: "u2", State: gen.VMStateStopped})
	ok(t, sshCLI(forwardOtherID)...)
	if got := read(sshArgs); got != "-p\n2222\n"+forwardOtherID+"@tidepool.example.com\n" {
		t.Errorf("ssh to another user's id: args %q", got)
	}
	// ... and their server of the same name isn't in the way of the
	// caller's.
	ok(t, sshCLI("brave-otter")...)
	if got := read(sshArgs); got != dest {
		t.Errorf("ssh by a name two users have: args %q", got)
	}

	// What never reaches ssh or mosh.
	for _, tc := range []struct {
		name   string
		change func(w *forwardWorld)
		args   []string
		want   string
	}{
		{"an option", nil, []string{"--", "-oProxyCommand=id"}, "isn't a server's or host's name or id"},
		{"a name like an id in capitals", nil, []string{strings.ToUpper(forwardOtherID)}, "isn't a server's or host's name or id"},
		{"a name with a control character", nil, []string{"db\n1"}, "isn't a server's or host's name or id"},
		{"a login with a dot first", nil, []string{".apt+db-1"}, "isn't a server's or host's name or id"},
		{"a host after an option", nil, []string{"--", "-l+Web1"}, "isn't a server's or host's name or id"},
		{"a name ssh_config would expand", nil, []string{"$(id)"}, "isn't a server's or host's name or id"},
		{"a name with a space", nil, []string{"brave otter"}, "isn't a server's or host's name or id"},
		{"a name with an @", nil, []string{"brave-otter@evil.example"}, "isn't a server's or host's name or id"},
		{"an owner shaped like an option", nil, []string{"--", "-x+brave-otter"}, "isn't a server's or host's name or id"},
		{"an owner with a space", nil, []string{"o mar+brave-otter"}, "isn't a server's or host's name or id"},
		{"no owner", nil, []string{"+brave-otter"}, "isn't a server's or host's name or id"},
		{"the shared servers can't be read", func(w *forwardWorld) { w.sharedErr = true }, []string{"olga+calm-heron"}, "broken"},
		{"no name after the owner", nil, []string{"omar+"}, "isn't a server's or host's name or id"},
		{"a bad name after the owner", nil, []string{"omar+-Brave"}, "isn't a server's or host's name or id"},
		{"a live session", nil, []string{"join+" + forwardOtherID}, "tidepool sessions join " + forwardOtherID},
		{"no server by that id", nil, []string{forwardOtherID}, `you have no server or host "` + forwardOtherID + `"`},
		{"a host that can't be read", func(w *forwardWorld) { w.host, w.hostErr = forwardOtherID, true }, []string{forwardOtherID}, "broken"},
		{"two of the caller's by one name", func(w *forwardWorld) { w.vms = append(w.vms, w.vms[0]) }, []string{"brave-otter"},
			"more than one of your servers"},
		{"a terminated server", func(w *forwardWorld) { w.vms[0].State = gen.VMStateTerminated }, []string{forwardID},
			"server brave-otter is terminated"},
		{"a terminating server", func(w *forwardWorld) { w.vms[0].State = gen.VMStateTerminating }, []string{"brave-otter"},
			"server brave-otter is terminating"},
		{"servers unreadable", func(w *forwardWorld) { w.listErr = true }, []string{"brave-otter"}, "broken"},
		{"the caller unreadable", func(w *forwardWorld) { w.meErr = true }, []string{"brave-otter"}, "broken"},
		{"the gateway unreadable", func(w *forwardWorld) { w.gwErr = true }, []string{"brave-otter"}, "broken"},
		{"a gateway host that isn't one", func(w *forwardWorld) { w.gw.Host = "-oProxyCommand=id" }, []string{"brave-otter"}, "can't be used"},
		{"a gateway port that isn't one", func(w *forwardWorld) { w.gw.Port = 70000 }, []string{"brave-otter"}, "can't be used"},
		{"no gateway port", func(w *forwardWorld) { w.gw.Port = 0 }, []string{"--mosh", "brave-otter"}, "can't be used"},
		{"an id shaped like an option", func(w *forwardWorld) { w.vms[0].Id = "-oProxyCommand=id" }, []string{"brave-otter"},
			"can't be used"},
		{"an id ssh_config would expand", func(w *forwardWorld) { w.vms[0].Id = "%r$(id)" }, []string{"brave-otter"}, "can't be used"},
	} {
		*w = *newForwardWorld()
		if tc.change != nil {
			tc.change(w)
		}
		if out := fail(t, sshCLI(tc.args...)...); !strings.Contains(out, tc.want) {
			t.Errorf("%s: %q", tc.name, out)
		}
		if ran() {
			t.Errorf("%s: a client ran", tc.name)
		}
	}

	// The client's status is the command's, its own error status
	// included.
	*w = *newForwardWorld()
	fakeClient(t, dir, "ssh", 3)
	fakeClient(t, dir, "mosh", 5)
	if r := runCLI(t, sshCLI("brave-otter")...); r.code != 3 {
		t.Errorf("exit %d for ssh's 3", r.code)
	}
	if r := runCLI(t, sshCLI("--mosh", "brave-otter")...); r.code != 5 {
		t.Errorf("exit %d for mosh's 5", r.code)
	}
	fakeClient(t, dir, "ssh", 255)
	if r := runCLI(t, sshCLI("brave-otter")...); r.code != 255 {
		t.Errorf("exit %d for ssh's 255", r.code)
	}

	_, _ = read(sshArgs), read(moshArgs)

	// Each client must be there, and mosh needs ssh too.
	if err := os.Remove(filepath.Join(dir, "mosh")); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, sshCLI("--mosh", "brave-otter")...); !strings.Contains(out, "--mosh runs mosh, which isn't on your PATH") {
		t.Errorf("no mosh: %q", out)
	}
	fakeClient(t, dir, "mosh", 0)
	if err := os.Remove(filepath.Join(dir, "ssh")); err != nil {
		t.Fatal(err)
	}
	if out := fail(t, sshCLI("--mosh", "brave-otter")...); !strings.Contains(out, "mosh starts over ssh, which isn't on your PATH") {
		t.Errorf("mosh without ssh: %q", out)
	}
	if out := fail(t, sshCLI("brave-otter")...); !strings.Contains(out, "connect runs ssh, which isn't on your PATH") {
		t.Errorf("no ssh: %q", out)
	}
	if ran() {
		t.Error("a client ran without the other")
	}
}

// TestConnectInterrupt sends the process a real SIGTERM while an ssh runs:
// ssh is ended and waited for, and the command exits as an interrupted
// one does. It sets the environment and signals the process, so it
// isn't parallel.
func TestConnectInterrupt(t *testing.T) {
	forwardAPI(t, newForwardWorld())
	dir := t.TempDir()
	ready := filepath.Join(dir, "ready")
	if err := syscall.Mkfifo(ready, 0o600); err != nil {
		t.Fatal(err)
	}
	// Writing to the FIFO waits for the test to read it; then ssh waits
	// for a signal.
	script := "#!/bin/sh\necho $$ > '" + ready + "'\nexec sleep 600\n"
	exectest.Write(t, filepath.Join(dir, "ssh"), script)
	t.Setenv("PATH", dir+":/bin:/usr/bin")

	done := make(chan cliResult, 1)
	go func() { done <- runCLI(t, sshCLI("brave-otter")...) }()
	pids := make(chan string, 1)
	go func() {
		b, _ := os.ReadFile(ready)
		pids <- strings.TrimSpace(string(b))
	}()
	var pid int
	select {
	case s := <-pids:
		var err error
		if pid, err = strconv.Atoi(s); err != nil {
			t.Fatalf("ssh's process id %q", s)
		}
	case r := <-done:
		t.Fatalf("ssh ended before it ran: %+v", r)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.code != 130 {
		t.Errorf("ssh = %+v after SIGTERM, want exit 130", r)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("ssh (process %d) is still there: %v", pid, err)
	}
}

func TestConnectArgs(t *testing.T) {
	t.Parallel()
	c := &ConnectCommand{}
	if f := c.AutocompleteFlags(); !hasKey(f, "--mosh") || !hasKey(f, "--host-shell") || !hasKey(f, "--server") {
		t.Errorf("flags %v", f)
	}
	gw := gen.Gateway{Host: "2001:db8::1", Port: 22}
	if got := SSHArgs(gw, "u", []string{"ls"}); !slices.Equal(got, []string{"-p", "22", "u@2001:db8::1", "ls"}) {
		t.Errorf("ssh args %q", got)
	}
	if got := MoshArgs(gw, "u", nil); !slices.Equal(got, []string{"--ssh=ssh -p 22", "--", "u@2001:db8::1"}) {
		t.Errorf("mosh args %q", got)
	}
}
