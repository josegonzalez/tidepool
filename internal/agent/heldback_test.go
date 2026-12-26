package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/server"
)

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
	// Without a recording there is nothing to skip.
	apply(false, off, true, k1, k2, k3)
	logsIn(forwards+k1, forwards+k2)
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
	advanced := time.Duration(0)
	step := func() {
		if advanced < planEvery/2 {
			advanced += time.Second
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
