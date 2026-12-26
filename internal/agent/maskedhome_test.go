package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// maskedOwner knows the secret variable "known-value", and one secret file
// that holds "tok_abc", which onProbe can keep it from reading.
func maskedOwner(t *testing.T) (*ownerSteps, *ownerFake) {
	t.Helper()
	o, m, f := newOwner(t, &gen.AgentDotfiles{})
	o.stateDir = t.TempDir()
	o.secretEnv = func(int) []string { return []string{"TOKEN=known-value"} }
	if err := o.saveSecretFiles(secretFilesState{UID: ada(false).Uid, Paths: []string{"/home/ada/.npmrc"}}); err != nil {
		t.Fatal(err)
	}
	m.Write("/home/ada/.npmrc", "tok_abc")
	return o, f
}

// leftOutHas checks what the file of the output left out holds, "" for no
// file.
func leftOutHas(t *testing.T, stateDir, name, want string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(stateDir, leftOutName(name))) // #nosec G304 -- the test's own file.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	if string(b) != want {
		t.Errorf("the output left out = %q, want %q", b, want)
	}
}

// TestRemountHomeMasksSecrets: what the mount script prints is masked in the
// home message too, and left out while a secret file can't be read, also when
// only the mount that failed had it.
func TestRemountHomeMasksSecrets(t *testing.T) {
	t.Parallel()
	const printed = "known-value and tok_abc\n"
	unreadable := func(string) error { return exitStatus(1) }
	for name, tc := range map[string]struct {
		unreachable gen.AgentNetworkHomeUnreachable
		// mounts and fails are what the script does; probe is the reading of
		// the secret file, while the home is mounted or always.
		// With unmounts it unmounts the home itself.
		mounts, unmounts, fails, onlyMounted bool
		// known is whether the agent read the secret file before.
		known     bool
		probe     func(string) error
		says, not string
		left      string
	}{
		"mounted": {mounts: true, says: "mounted the network home at /home/ada\n*** and ***", not: "left out"},
		"mounted, unread": {mounts: true, probe: unreadable, left: "*** and tok_abc\n",
			says: "mounted the network home at /home/ada\nwhat it printed is left out: the server's owner can't read the secret file /home/ada/.npmrc"},
		"failed": {fails: true, known: true, says: "the mount script failed: exit status 32\n*** and ***", not: "left out"},
		"failed, unread": {fails: true, probe: unreadable, left: "*** and tok_abc\n",
			says: "the mount script failed: exit status 32\nwhat it printed is left out: "},
		"failed with the home mounted, unread": {mounts: true, fails: true, onlyMounted: true, probe: unreadable, left: "*** and tok_abc\n",
			says: "the mount script failed: exit status 32\nwhat it printed is left out: "},
		"failed after it unmounted the home": {mounts: true, unmounts: true, fails: true, onlyMounted: true, left: "*** and tok_abc\n",
			says: "the mount script failed: exit status 32\nwhat it printed is left out: the agent hasn't read the secret file /home/ada/.npmrc"},
		"a temporary home": {unreachable: gen.AgentNetworkHomeUnreachableLocal, fails: true, known: true,
			says: "couldn't be mounted\nthe mount script failed: exit status 32\n*** and ***", not: "left out"},
		"a temporary home, unread": {unreachable: gen.AgentNetworkHomeUnreachableLocal, fails: true, probe: unreadable, left: "*** and tok_abc\n",
			says: "couldn't be mounted\nthe mount script failed: exit status 32\nwhat it printed is left out: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			o, f := maskedOwner(t)
			b.steps.owner = o
			b.m.Exec("/usr/bin/chown")
			b.m.Exec("/usr/bin/env")
			b.m.Write(mountInfo, rootMountInfo)
			b.m.Exec("/usr/bin/umount")
			b.m.Handle("umount", func(context.Context, io.Writer, []string) error { b.m.Write(mountInfo, rootMountInfo); return nil })
			setBoot(b, "boot-2", 100)
			if tc.known {
				o.secretValues(ada(false))
			}
			f.onProbe = func(line string) error {
				if ok, _ := b.steps.mounted("/home/ada"); tc.onlyMounted && !ok {
					// The file is gone with its home.
					return exitStatus(goneStatus)
				}
				if tc.probe != nil {
					return tc.probe(line)
				}
				return nil
			}
			b.m.Handle("env", func(_ context.Context, out io.Writer, _ []string) error {
				if tc.mounts {
					b.m.Write(mountInfo, homeMountInfo)
				}
				_, _ = io.WriteString(out, printed)
				if tc.unmounts {
					b.m.Write(mountInfo, rootMountInfo)
				}
				if tc.fails {
					return errors.New("exit status 32")
				}
				return nil
			})
			b.remountHome(t.Context(), runningPlan(tc.unreachable))
			msgs := b.wire.homeMessages(t)
			if len(msgs) != 1 || msgs[0].Detail == nil {
				t.Fatalf("messages = %+v", msgs)
			}
			got := *msgs[0].Detail
			if !strings.Contains(got, tc.says) || strings.Contains(got, "known-value") || strings.Contains(got, "tok_abc") ||
				(tc.not != "" && strings.Contains(got, tc.not)) {
				t.Errorf("the message says %q, want %q", got, tc.says)
			}
			leftOutHas(t, b.steps.stateDir, remountName, tc.left)
		})
	}
}

// TestUnmountMasksSecrets: what the unmount script prints is masked in the
// stream's result, and left out when a secret file couldn't be read while the
// home was there.
func TestUnmountMasksSecrets(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	m := agenttest.New(t)
	fakeScripts(t, m, false, false)
	plain, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false)})
	e.setPlan(http.StatusOK, string(plain))
	a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	o, f := maskedOwner(t)
	a.boot.steps.owner = o
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	nh := testNetworkHome(gen.AgentNetworkHomeUnreachableFail)
	unmount := func(fails bool) (string, error) {
		t.Helper()
		m.Write(mountInfo, homeMountInfo)
		m.Handle("env", func(_ context.Context, out io.Writer, _ []string) error {
			_, _ = io.WriteString(out, "known-value and tok_abc\n")
			if fails {
				return errors.New("exit status 1")
			}
			m.Write(mountInfo, rootMountInfo)
			return nil
		})
		return tn.Unmount(t.Context(), unmountReq(ada(false), nh))
	}
	// The file is there, and can't be read, only while the home is.
	f.mu.Lock()
	f.onProbe = func(string) error {
		if ok, _ := a.boot.steps.mounted("/home/ada"); ok {
			return exitStatus(1)
		}
		return exitStatus(goneStatus)
	}
	f.mu.Unlock()
	const out = "what it printed is left out: the server's owner can't read the secret file /home/ada/.npmrc"
	if got, err := unmount(false); err != nil || !strings.HasPrefix(got, out) || strings.Contains(got, "tok_abc") {
		t.Errorf("unread = %q, %v", got, err)
	}
	leftOutHas(t, a.boot.steps.stateDir, unmountName, "*** and tok_abc\n")
	_, err := unmount(true)
	if got := err; got == nil || !errors.Is(got, tunnel.ErrUnmountFailed) || !strings.Contains(got.Error(), "the unmount script failed: exit status 1") || !strings.Contains(got.Error(), out) || strings.Contains(got.Error(), "tok_abc") {
		t.Errorf("failed, unread = %v", got)
	}
	f.mu.Lock()
	f.onProbe = nil
	f.mu.Unlock()
	_, err = unmount(true)
	if got := err; got == nil || !errors.Is(got, tunnel.ErrUnmountFailed) || !strings.Contains(got.Error(), "*** and ***") || strings.Contains(got.Error(), "tok_abc") {
		t.Errorf("failed = %v", got)
	}
	if got, err := unmount(false); err != nil || got != "*** and ***\n" {
		t.Errorf("unmounted = %q, %v", got, err)
	}
	leftOutHas(t, a.boot.steps.stateDir, unmountName, "")
}

// TestLoginShellOutputIsPrintedOutput: what a usermod that fails prints is
// masked in the account step's line, or left out, and is never in the
// bootstrap's error.
func TestLoginShellOutputIsPrintedOutput(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		probe func(string) error
		says  string
	}{
		"known":  {says: "*** and ***"},
		"unread": {probe: func(string) error { return exitStatus(1) }, says: "what it printed is left out: "},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			o, f := maskedOwner(t)
			f.onProbe = tc.probe
			b.steps.owner = o
			b.m.Exec("/usr/sbin/usermod")
			b.m.Write(passwdFile, "ada:x:10000:10000::/home/ada:/bin/sh\n")
			b.m.Write(groupFile, "ada:x:10000:\n")
			b.m.Fail("usermod", errors.New("exit status 1"), "known-value and tok_abc")
			p := testPlan("r1", gen.Account)
			p.Attempts = 1
			b.plan(t.Context(), p)
			r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0])
			if r.Ok || r.Error == nil || !strings.Contains(*r.Error, "usermod failed: exit status 1") || strings.Contains(*r.Error, " and ") {
				t.Errorf("result = %+v", r)
			}
			msgs := b.wire.stepMessages(t)
			if got := *msgs[len(msgs)-1].Detail; !strings.HasPrefix(got, "setting the account's login shell: usermod failed: exit status 1\n"+tc.says) || strings.Contains(got, "tok_abc") {
				t.Errorf("the step says %q", got)
			}
		})
	}
}

// TestNetworkHomeCredentialsAreMasked: what the scripts print of the owner's
// home credentials is masked in the bootstrap step's line, the home message
// after a reboot and the unmount's result, and in what is left out of them.
func TestNetworkHomeCredentialsAreMasked(t *testing.T) {
	t.Parallel()
	const printed = "+ login s3cret-cred\n"
	with := func(nh *gen.AgentNetworkHome) *gen.AgentNetworkHome {
		nh.CredentialValues = map[string][]byte{"keytab": []byte("s3cret-cred\n"), "binary": {0, 1, 2, 3, 4}}
		return nh
	}
	script := func(m *agenttest.Machine, after string) {
		m.Exec("/usr/bin/env")
		m.Handle("env", func(_ context.Context, out io.Writer, _ []string) error {
			m.Write(mountInfo, after)
			_, _ = io.WriteString(out, printed)
			return nil
		})
	}
	unread := func(f *ownerFake) func(bool) {
		return func(on bool) {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.onProbe = nil
			if on {
				f.onProbe = func(string) error { return exitStatus(1) }
			}
		}
	}
	check := func(t *testing.T, got, stateDir, name string, left bool) {
		t.Helper()
		want, file := "+ login ***", ""
		if left {
			want, file = "what it printed is left out: ", "+ login ***"
		}
		if !strings.Contains(got, want) || strings.Contains(got, "s3cret") {
			t.Errorf("it says %q, want %q", got, want)
		}
		leftOutHas(t, stateDir, name, file)
	}
	for name, left := range map[string]bool{"masked": false, "left out": true} {
		t.Run("network_mount "+name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			o, f := maskedOwner(t)
			unread(f)(left)
			b.steps.owner = o
			b.m.Write(mountInfo, rootMountInfo)
			script(b.m, homeMountInfo)
			p := networkPlan("r1", gen.AgentNetworkHomeUnreachableFail)
			with(p.NetworkHome)
			b.plan(t.Context(), p)
			if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
				t.Fatalf("result = %+v", r)
			}
			msgs := b.wire.stepMessages(t)
			check(t, *msgs[len(msgs)-1].Detail, b.steps.stateDir, string(gen.NetworkMount), left)
		})
		t.Run("after a reboot "+name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			o, f := maskedOwner(t)
			unread(f)(left)
			b.steps.owner = o
			b.m.Write(mountInfo, rootMountInfo)
			script(b.m, homeMountInfo)
			setBoot(b, "boot-2", 100)
			p := runningPlan(gen.AgentNetworkHomeUnreachableFail)
			with(p.NetworkHome)
			b.remountHome(t.Context(), p)
			msgs := b.wire.homeMessages(t)
			if len(msgs) != 1 {
				t.Fatalf("messages = %+v", msgs)
			}
			check(t, *msgs[0].Detail, b.steps.stateDir, remountName, left)
		})
	}
	t.Run("unmount", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t, server.AgentLimits{})
		e.newToken(t)
		m := agenttest.New(t)
		planned := testNetworkHome(gen.AgentNetworkHomeUnreachableFail)
		planned.CredentialValues = map[string][]byte{"keytab": []byte("from-the-plan")}
		plan, _ := json.Marshal(gen.AgentBootstrap{Account: ada(false), NetworkHome: planned})
		e.setPlan(http.StatusOK, string(plan))
		a := e.newAgentOn(t, t.TempDir(), HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
		o, f := maskedOwner(t)
		a.boot.steps.owner = o
		run(t, a)
		e.tunnelSerial(t, "")
		tn, _ := e.hub.Get(vm1)
		// The plan's are known before any script used them.
		eventually(t, "the plan's credential", func() bool {
			return slices.Contains(o.withCredentials(nil), "from-the-plan")
		})
		script(m, rootMountInfo)
		for _, left := range []bool{true, false} {
			unread(f)(left)
			m.Write(mountInfo, homeMountInfo)
			got, err := tn.Unmount(t.Context(), unmountReq(ada(false), with(testNetworkHome(gen.AgentNetworkHomeUnreachableFail))))
			if err != nil {
				t.Fatal(err)
			}
			check(t, got, a.boot.steps.stateDir, unmountName, left)
		}
	})
}

// TestUnmountReadsNoFilesInVain: the owner's files are read only when the
// unmount script runs, once, and not again after it.
func TestUnmountReadsNoFilesInVain(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	fakeScripts(t, m, false, false)
	o, f := maskedOwner(t)
	s.owner = o
	f.onProbe = func(string) error { return exitStatus(1) }
	noScript := testNetworkHome("")
	noScript.UnmountScript = ""
	for _, nh := range []*gen.AgentNetworkHome{testNetworkHome(""), noScript} {
		if _, unread, err := s.networkUnmount(t.Context(), ada(false), nh, "vm1"); err != nil || unread != nil || len(f.probed()) != 0 {
			t.Errorf("without a script to run: %v, %v, read %q", unread, err, f.probed())
		}
		m.Write(mountInfo, homeMountInfo)
	}
	_, unread, err := s.networkUnmount(t.Context(), ada(false), testNetworkHome(""), "vm1")
	if err != nil || unread == nil || len(f.probed()) != 1 {
		t.Errorf("unmount = %v, %v, read %q", unread, err, f.probed())
	}
	b := &booter{steps: s, log: slog.New(slog.DiscardHandler)}
	if m := b.knownMasker(ada(false), unread); m.unread == nil || len(f.probed()) != 1 {
		t.Errorf("masking after it: %v, read %q", m.unread, f.probed())
	}
}

// TestLeftOutFilesGoAfterADay: a file with output that was left out goes a
// day after it was written, also when what wrote it never runs again.
func TestLeftOutFilesGoAfterADay(t *testing.T) {
	t.Parallel()
	clk := clock.NewFake(time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	a := &Agent{dir: t.TempDir(), clock: clk}
	unfinished := filepath.Join(a.dir, leftOutName("old")+".new")
	for p, age := range map[string]time.Duration{leftOutName("old"): 24 * time.Hour, leftOutName("old") + ".new": 24 * time.Hour,
		leftOutName("new"): 24*time.Hour - time.Second} {
		p = filepath.Join(a.dir, p)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, clk.Now().Add(-age), clk.Now().Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	a.dropOldLeftOut()
	leftOutHas(t, a.dir, "old", "")
	leftOutHas(t, a.dir, "new", "x")
	if _, err := os.Stat(unfinished); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the file that wasn't finished = %v", err)
	}
}

// TestDirectLoginShellOutputIsKept: what a usermod that fails for direct
// access prints goes to a file only root reads, masked, and not to the
// agent's log.
func TestDirectLoginShellOutputIsKept(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.steps.owner, _ = maskedOwner(t)
	e := newDirectEnv(t)
	e.d.shellOutput = b.keepLoginShellOutput
	e.m.Exec("/usr/sbin/usermod")
	e.m.Fail("usermod", errors.New("exit status 1"), "known-value: locked")
	logs := &logtest.Buffer{}
	b.log = slog.New(slog.NewTextHandler(logs, nil))
	e.d.log = b.log
	k, _ := authorizedKey(t)
	p := plan("ada", 1000, "", false, false, k)
	if err := e.d.apply(p, "vm-1"); err == nil {
		t.Fatal("a login shell that can't be set is no error")
	}
	leftOutHas(t, b.steps.stateDir, loginShellName, "***: locked")
	if got := logs.String(); strings.Contains(got, "locked") || !strings.Contains(got, leftOutName(loginShellName)) {
		t.Errorf("logged %q", got)
	}
	// It goes once the shell can be set.
	e.m.Fail("usermod", nil, "")
	if err := e.d.apply(p, "vm-1"); err != nil {
		t.Fatal(err)
	}
	leftOutHas(t, b.steps.stateDir, loginShellName, "")
}

// TestCredentialValues: the parts of a home credential that a script may
// print by themselves are masked, and ordinary words in it aren't.
func TestCredentialValues(t *testing.T) {
	t.Parallel()
	keytab := append([]byte{5, 2, 0, 0xff}, bytes.Repeat([]byte("key"), 40)...)
	for name, tc := range map[string]struct {
		value  []byte
		text   string
		masked string
	}{
		"a settings file":  {[]byte("username=ada\npassword=hunter2-long\ndomain=CORP\n"), "ada hunter2-long CORP", "ada *** CORP"},
		"a whole line":     {[]byte("username=ada\npassword=hunter2-long\n"), "+ password=hunter2-long", "+ ***"},
		"a colon":          {[]byte("secret: \"abc=def:ghi\"\n"), "abc=def:ghi and \"abc=def:ghi\"", "*** and ***"},
		"a short value":    {[]byte("pin=1234567\n"), "the pin 1234567", "the pin 1234567"},
		"a URL":            {[]byte("redis://ada:p%40ss@redis:6379/1"), "p%40ss, p@ss, redis:6379", "***, ***, redis:6379"},
		"base64":           {[]byte("tiny-cred\n"), "dGlueS1jcmVkCg== and dGlueS1jcmVk", "***== and ***"},
		"a keytab, base64": {keytab, base64.StdEncoding.EncodeToString(keytab), "***=="},
		"a keytab, lines": {keytab, base64.StdEncoding.EncodeToString(keytab)[:76] + "\n" + base64.StdEncoding.EncodeToString(keytab)[76:152],
			"***\n***"},
		"nothing": {nil, "text", "text"},
	} {
		if got := maskSecrets(tc.text, credentialValues(tc.value)); got != tc.masked {
			t.Errorf("%s: %q, want %q", name, got, tc.masked)
		}
	}
}

// TestOldCredentialsStayMasked: a home credential that was changed or removed
// is masked for as long as the agent runs, up to a size.
func TestOldCredentialsStayMasked(t *testing.T) {
	t.Parallel()
	s, _ := newSteps(t)
	s.owner, _ = maskedOwner(t)
	nh := testNetworkHome("")
	for _, v := range []string{"first-credential", "second-credential", "first-credential"} {
		nh.CredentialValues = map[string][]byte{"keytab": []byte(v)}
		if _, err := s.writeCredentials(nh, true); err != nil {
			t.Fatal(err)
		}
	}
	s.owner.rememberCredentials(&gen.AgentNetworkHome{})
	values := s.owner.withCredentials(nil)
	if got := maskSecrets("first-credential second-credential", values); got != "*** ***" {
		t.Errorf("masked = %q", got)
	}
	if got := s.owner.secretValues(ada(false)); slices.Contains(got, "first-credential") {
		t.Errorf("among the account's secrets: %q", got)
	}
	s.owner.rememberCredentials(&gen.AgentNetworkHome{CredentialValues: map[string][]byte{"big": make([]byte, maxSeen-len("first-credential"))}})
	values = s.owner.withCredentials(nil)
	if !slices.Contains(values, "first-credential") || slices.Contains(values, "second-credential") {
		t.Error("the oldest didn't go first")
	}
}

// TestOwnersGuessesArentConfirmed: a home credential the owner guesses comes
// back as it was printed, in what their commands print and where the agent
// names what is theirs, while the owner's own secrets are masked there. A
// guess of its end after the mark of a cut is hidden, right or wrong.
func TestOwnersGuessesArentConfirmed(t *testing.T) {
	t.Parallel()
	for _, guess := range []string{"s3cret-cred", "password=s3cret-cred"} {
		for what, got := range saidOfGuess(t, guess) {
			if !strings.Contains(got, guess) || strings.Contains(got, "known-value") {
				t.Errorf("%s with the guess %q says %q", what, guess, got)
			}
		}
	}
	for _, guess := range []string{"d", "cred", "et-cred"} {
		wrong := strings.Repeat("?", len(guess))
		said := saidOfGuess(t, cutMark+wrong)
		for what, got := range saidOfGuess(t, cutMark+guess) {
			if got = strings.ReplaceAll(got, cutMark+guess, cutMark+wrong); got != said[what] {
				t.Errorf("%s with the guess %q says %q, and with a wrong one %q", what, guess, got, said[what])
			}
		}
	}
}

// saidOfGuess is what the agent says when the owner's commands print the
// guess, and in each step where a name of theirs is it.
func saidOfGuess(t *testing.T, guess string) map[string]string {
	t.Helper()
	o, _ := maskedOwner(t)
	o.fetch = func(_ context.Context, _ string, out any, _ int64) error {
		return json.Unmarshal([]byte(`{"script":"print it\\n"}`), out)
	}
	f := &ownerFake{m: agenttest.New(t)}
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, guess+" known-value")
		return errors.New("exit " + guess)
	}
	o.run = f.run
	b := newBooter(t)
	b.steps.owner = o
	o.rememberCredentials(&gen.AgentNetworkHome{CredentialValues: map[string][]byte{"password": []byte("s3cret-cred")}})
	said := map[string]string{}
	// A dotfiles run, by itself and as the bootstrap's step.
	a := &Agent{boot: b.booter, out: b.out, clock: clock.NewFake(time.Now()), homes: &homeState{}}
	end, _ := a.dotfilesRun(t.Context(), ada(false), 1)
	var m gen.AgentDotfilesMessage
	if err := json.Unmarshal(end, &m); err != nil || m.Detail == nil {
		t.Fatalf("the run's end = %s, %v", end, err)
	}
	said["the run"] = *m.Detail
	p := testPlan("r1", gen.StepDotfiles)
	p.Dotfiles = &gen.AgentDotfilesPlan{}
	b.plan(t.Context(), p)
	b.wire.waitFor(t, tunnel.MessageBootstrap, 1)
	msgs := b.wire.stepMessages(t)
	said["the step"] = *msgs[len(msgs)-1].Detail
	// Every step but those of the template's scripts.
	for _, step := range []gen.BootstrapStep{gen.Mounts, gen.Sshd, gen.Account, gen.SyncRestore, gen.Secrets, gen.HomeSeed, gen.StepDotfiles,
		gen.StepRepo, gen.StepDevcontainer} {
		m := b.stepMasker(step, ada(false), nil)
		said[string(step)] = m.said(string(step), stepSaid{own: guess + " known-value"})
		said[string(step)+", printed"] = m.said(string(step), stepSaid{printed: guess + " known-value"})
	}
	for _, step := range []gen.BootstrapStep{gen.SetupScript, gen.NetworkMount} {
		if got := b.stepMasker(step, ada(false), nil).own("+ s3cret-cred"); got != "+ ***" {
			t.Errorf("%s says %q", step, got)
		}
	}
	return said
}

// TestFilesThatHoldNothingHoldNothingBack: a secret file that was gone, or
// held nothing to mask, when the home was mounted leaves out no output once
// the home isn't, and one that wasn't looked at then does.
func TestFilesThatHoldNothingHoldNothingBack(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	o, m, _ := newOwner(t, &gen.AgentDotfiles{})
	o.stateDir = t.TempDir()
	if err := o.saveSecretFiles(secretFilesState{UID: ada(false).Uid, Paths: []string{"/home/ada/.gone", "/home/ada/.empty"}}); err != nil {
		t.Fatal(err)
	}
	m.Write("/home/ada/.empty", "")
	b.steps.owner = o
	failed := func() error {
		b.m.Write(mountInfo, rootMountInfo)
		return b.unmountFailed(t.Context(), ada(false), "/home/ada", false)
	}
	// Looked at only while the home wasn't there.
	m.Write(mountInfo, rootMountInfo)
	_, _ = o.maskValues(ada(false))
	if err := failed(); err == nil || !strings.Contains(err.Error(), "hasn't read the secret file /home/ada/.gone") {
		t.Errorf("before the home was mounted = %v", err)
	}
	m.Write(mountInfo, homeMountInfo)
	_, _ = o.maskValues(ada(false))
	if err := failed(); err != nil {
		t.Errorf("after they were looked at = %v", err)
	}

	// A mount that goes away while they are read makes them look gone.
	again, _, f := newOwner(t, &gen.AgentDotfiles{})
	again.stateDir, again.sys = o.stateDir, b.steps.sys
	b.steps.owner = again
	b.m.Write(mountInfo, homeMountInfo)
	f.onProbe = func(string) error {
		b.m.Write(mountInfo, rootMountInfo)
		return exitStatus(goneStatus)
	}
	if err := b.unmountFailed(t.Context(), ada(false), "/home/ada", false); err == nil || !strings.Contains(err.Error(), "hasn't read the secret file") {
		t.Errorf("when the mount went away = %v", err)
	}
}

// TestShortReadDoesntHoldUpTheNext: a read of the secret files that only its
// own shorter limit ended, as before an unmount, doesn't keep the next message
// from reading them, and one that a file held up does.
func TestShortReadDoesntHoldUpTheNext(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		limit time.Duration
		why   error
		reads bool
	}{
		"the shorter limit":          {readSecretTimeout, errors.New("signal: killed"), true},
		"all the time there is":      {readSecretsTimeout, errors.New("signal: killed"), false},
		"a read that can't be ended": {readSecretTimeout, &staysError{}, false},
	} {
		o, f := maskedOwner(t)
		o.now = clock.NewFake(time.Now()).Now
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		f.onProbe = func(string) error { cancel(); return tc.why }
		if _, unread := o.maskValuesWithin(ctx, tc.limit, ada(false)); unread == nil {
			t.Fatalf("%s: the file was read", name)
		}
		f.onProbe = nil
		values, unread := o.maskValues(ada(false))
		if got := unread == nil && slices.Contains(values, "tok_abc"); got != tc.reads {
			t.Errorf("after %s: read %v, %v", name, got, unread)
		}
	}
}

// TestLoginAsCredential: a credential that is the account's login stays in
// the path of its home, which everybody knows, and is masked elsewhere, so
// that a password that is the login isn't shown.
func TestLoginAsCredential(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	b.steps.owner, _ = maskedOwner(t)
	b.steps.owner.rememberCredentials(&gen.AgentNetworkHome{CredentialValues: map[string][]byte{"password": []byte("vera\n"), "other": []byte("hunter2")}})
	vera := ada(false)
	vera.Login = "vera"
	for in, want := range map[string]string{
		"mounted the network home at /home/vera": "mounted the network home at /home/vera",
		"/home/vera/x, /home/vera.":              "/home/vera/x, /home/vera.",
		"/home/vera2 and /homes/vera":            "/home/***2 and /homes/***",
		"password=vera at /home/vera":            "password=*** at /home/vera",
		"/home/hunter2":                          "/home/***",
		// The credential's file ends with a line break, which stays too.
		"/home/vera\nnext line":        "/home/vera\nnext line",
		"/home/vera\n/home/vera\nvera": "/home/vera\n/home/vera\n***",
		"/home/vera\nvera\nnext line":  "/home/vera\n***next line",
	} {
		for _, m := range []masker{b.masker(vera, nil).withCredentials(), b.knownMasker(vera, nil).withCredentials()} {
			if got := m.own(in); got != want {
				t.Errorf("%q = %q, want %q", in, got, want)
			}
		}
	}
	if got := b.knownMasker(ada(false), nil).withCredentials().own("/home/vera"); got != "/home/***" {
		t.Errorf("another account's home = %q", got)
	}
}
