package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
)

// saysGone is what a refusal says when the agent's lines are gone.
const saysGone = "the gateway isn't the only way in once sshd reads its settings, so it wasn't reloaded: " +
	"the agent's lines that close the host are gone from sshd's files, and go back once gateway_only applies and the gateway can log in"

// linesGo are the ways in which the agent's closing lines go from sshd's
// files.
var linesGo = map[string]func(e *planned){
	"the file deleted": deleted,
	"no Include":       func(e *planned) { e.edit(func() { e.m.Write(SSHDConfig, "Port 22\n") }) },
	"those lines only, unconfirmed": func(e *planned) {
		e.note()
		e.cut(SSHDDropIn, onlyDirectives)
	},
}

func deleted(e *planned) { e.edit(func() { e.m.RemoveAll(SSHDDropIn) }) }

// stepped calls step before each change of sshd's files.
type stepped struct {
	System
	step func()
}

func (w stepped) at(path string) {
	if path == SSHDConfig || path == SSHDDropIn {
		w.step()
	}
}

func (w stepped) WriteFileIf(path string, data []byte, mode fs.FileMode, ready func() error) error {
	w.at(path)
	return w.System.WriteFileIf(path, data, mode, ready)
}

func (w stepped) Remove(path string) error {
	w.at(path)
	return w.System.Remove(path)
}

// writes is how often a plan changes sshd's files.
func (e *planned) writes() (n int) {
	e.t.Helper()
	real := e.a.boot.steps.sys
	e.a.boot.steps.sys = stepped{real, func() { n++ }}
	e.plan()
	e.a.boot.steps.sys = real
	return n
}

// keepsShut fails the test when sshd is told to read settings that open the
// host.
func (e *planned) keepsShut() {
	reloadsBy(e.m, func() { e.byHand(); e.shut("a reload") })
}

// shut has sshd still closed, and the agent know it.
func (e *planned) shut(what string) {
	e.t.Helper()
	if len(e.m.Offers(sshdPort)) != 1 || !e.s.closedNoted() {
		e.t.Errorf("%s: sshd offers %q, note %v", what, e.m.Offers(sshdPort), e.s.closedNoted())
	}
}

func (e *planned) lines() bool {
	e.t.Helper()
	in, err := e.s.closesInFiles()
	if err != nil {
		e.t.Fatal(err)
	}
	return in
}

// takes has the host in force after plans with one of these numbers of
// reloads, and nothing written by the last.
func (e *planned) takes(what string, reloads ...[]int) {
	e.t.Helper()
	var got []int
	for i := range reloads[0] {
		n := e.reloads()
		if w := e.writes(); i == len(reloads[0])-1 && w != 0 {
			e.t.Errorf("%s: the last plan wrote %d times", what, w)
		}
		got = append(got, e.reloads()-n)
	}
	if !slices.ContainsFunc(reloads, func(r []int) bool { return slices.Equal(r, got) }) {
		e.t.Errorf("%s: %v reloads", what, got)
	}
	e.inForce(what)
}

// opened has a plan open the host, once or more told to reload.
func (e *planned) opened(what string) {
	e.t.Helper()
	e.m.Handle("systemctl", func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
	e.p.Enforcement = planDirect
	e.plan()
	e.plan()
	if e.told() != (told{}) || len(e.m.Offers(sshdPort)) < 2 || e.s.closedNoted() || e.s.unseen() || e.s.way() != "" {
		e.t.Errorf("%s opened: %+v, sshd offers %q, note %v", what, e.told(), e.m.Offers(sshdPort), e.s.closedNoted())
	}
}

// TestPlanLinesGone: a closed host whose closing lines are gone gets them
// back and is never opened by a reload, unless they would keep the gateway out: then
// only the CA's setting goes back, once.
func TestPlanLinesGone(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, testName)
	for name, gone := range linesGo {
		e := closed(t)
		e.keepsShut()
		gone(e)
		e.takes(name, []int{1, 0, 0}, []int{1, 1, 0})
		gone(e)
		e.top(shutsOut)
		if e.refuses(saysOut); e.lines() || !e.s.trustSet() || e.wrote != 0 {
			t.Errorf("%s, refused: lines %v, trust %v, written again %d times", name, e.lines(), e.s.trustSet(), e.wrote)
		}
	}
	// Nor does another of the agent's settings that is gone have it read that.
	e := closed(t)
	e.m.Knows = knowsList
	e.keepsShut()
	e.edit(func() { e.m.Write(SSHDDropIn, hostDirective) })
	e.top(shutsOut)
	e.refuses(saysOut)
	e.cut(SSHDConfig, shutsOut)
	if e.takes("the names and the exemption", []int{1, 2, 0}); !e.has(nameSetting) || !e.has(exemptOption) {
		t.Errorf("left %q", e.m.Read(SSHDDropIn))
	}
}

// TestPlanLinesGoneKept: while the plan doesn't have the host closed, the
// lines stay away and sshd isn't told. Opening or deregistering the host has
// it read that, whatever the files say.
func TestPlanLinesGoneKept(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	e := closed(t)
	e.keepsShut()
	deleted(e)
	e.p.Enforcement = gen.AgentHostPlanEnforcementKeep
	if e.refuses(saysGone + ". sshd has read"); e.lines() || !e.s.trustSet() || e.wrote != 0 {
		t.Errorf("kept: lines %v, trust %v, written again %d times", e.lines(), e.s.trustSet(), e.wrote)
	}
	e.p.Enforcement = planOnly
	e.mended("confirmed")
	deleted(e)
	e.top(shutsOut)
	e.opened("kept")

	e = closed(t)
	deleted(e)
	e.top(shutsOut)
	if _, shut := e.a.cleanUp(t.Context(), "web1", false, enroll.Cleanup{}, func(enroll.Cleanup) {}); shut || len(e.m.Offers(sshdPort)) < 2 || e.s.closedNoted() {
		t.Errorf("deregistered: shut %v, sshd offers %q, note %v", shut, e.m.Offers(sshdPort), e.s.closedNoted())
	}
}

// TestPlanRepairFails: a host that got its lines back stays closed whatever
// goes wrong after that, with the lines in place, and a later plan goes on.
func TestPlanRepairFails(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for name, tc := range map[string]struct {
		// after is what the reload does besides.
		after func(e *planned)
		says  string
		only  bool
	}{
		"no answer": {func(e *planned) {
			e.a.dialSSHD = func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("connection refused") }
		}, "sshd doesn't answer: connection refused", false},
		"another key": {func(e *planned) {
			_, k, _ := ed25519.GenerateKey(rand.Reader)
			key, _ := hostKeyPair(t, k)
			e.a.dialSSHD = e.dial(key)
		}, "the gateway can't log in: checking the host key sshd presents", true},
		"not read":  {nil, "sshd's settings trust the SSH CA, but the agent didn't see an sshd", false},
		"by hand":   {nil, openPortError{}.Error(), false},
		"cancelled": {nil, "", false},
	} {
		e := closed(t)
		ctx, stop := context.WithCancel(t.Context())
		deleted(e)
		switch name {
		case "by hand":
			e.m.Write(portStartFile, "0\n")
		case "cancelled":
			reloadsBy(e.m, stop)
		default:
			reloadsBy(e.m, func() {
				if tc.after != nil {
					e.byHand()
					tc.after(e)
				}
			})
		}
		if name == "cancelled" {
			e.a.applyHostPlan(ctx, e.id, e.p)
		} else if e.plan(); e.told().only != tc.only || !e.told().closed || !strings.HasPrefix(e.told().force, tc.says) {
			t.Errorf("%s: %+v", name, e.told())
		}
		stop()
		if e.shut(name); !e.lines() || e.s.pending() || e.s.way() != "" {
			t.Errorf("%s: lines %v, an edit %v, way %q", name, e.lines(), e.s.pending(), e.s.way())
		}
		if name != "cancelled" && e.writes() != 0 {
			t.Errorf("%s: written again", name)
		}
		e.shut(name + ", again")
		e.a.dialSSHD = e.dial(e.key)
		if e.keepsShut(); name == "by hand" {
			e.byHand()
		}
		e.plan()
		e.plan()
		e.inForce(name + ", mended")
	}
}

// TestPlanLinesGoneSays: the message names what keeps the lines from
// working, or from going back, within what the control server keeps.
func TestPlanLinesGoneSays(t *testing.T) {
	t.Parallel()
	e := closedHosts(t, "")(t)
	e.keepsShut()
	deleted(e)
	e.top(letsIn)
	if e.refuses(saysOpen + ", as from a setting before the agent's; remove that one"); !e.lines() || e.wrote != 0 {
		t.Errorf("a setting that wins: lines %v, written again %d times", e.lines(), e.wrote)
	}
	e.cut(SSHDConfig, letsIn)
	e.mended("without it")
	deleted(e)
	e.top("AuthorizedKeysFile /" + strings.Repeat("k", 900) + "\n")
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	key, _ := hostKeyPair(t, k)
	e.a.dialSSHD = e.dial(key)
	if e.refuses(saysGone+", which fails now: checking the host key", "isn't the one Tidepool pinned"); len(e.told().force) > 1024 || e.lines() || e.wrote != 0 {
		t.Errorf("%d bytes, lines %v, written again %d times", len(e.told().force), e.lines(), e.wrote)
	}
}

// TestSeeOpened: a host without the lines is an open one once its one sshd
// offers another way in, and no idle socket is asked.
func TestSeeOpened(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	offers, asked := error(&openError{"passwords"}), 0
	live := func(context.Context) error { asked++; return offers }
	for name, tc := range map[string]struct {
		set         func(e *planned)
		asks, stays bool
	}{
		"passwords":      {func(e *planned) { deleted(e) }, true, false},
		"keys only":      {func(e *planned) { deleted(e); offers = nil }, true, true},
		"another key":    {func(e *planned) { deleted(e); offers = &keyError{errors.New("another key")} }, true, true},
		"with the lines": {func(*planned) {}, false, true},
		"two sshds":      {func(e *planned) { deleted(e); e.m.SSHD(sshdPort) }, false, true},
		"an idle socket": {func(e *planned) { deleted(e); e.m.Exit(101); e.socketed(func() bool { return false }) }, false, true},
		"and an sshd":    {func(e *planned) { deleted(e); addresses(e.m, 101, 700, []string{anyV4}, anyV4) }, false, true},
	} {
		e := closed(t)
		offers, asked = &openError{"passwords"}, 0
		tc.set(e)
		if err := e.s.seeOpened(t.Context(), live); err != nil || (asked > 0) != tc.asks || e.s.closedNoted() != tc.stays {
			t.Errorf("%s: %v, asked %d times, note %v", name, err, asked, e.s.closedNoted())
		}
	}
	e := closed(t)
	e.m.RemoveAll(SSHDDropIn)
	e.m.Write(SSHDDropIn+"/x", "")
	if err := e.s.seeOpened(t.Context(), live); err == nil || !e.s.closedNoted() {
		t.Errorf("unreadable settings = %v, note %v", err, e.s.closedNoted())
	}
}

// TestPlanOpenedByAdmin: a host whose admin took the lines out and had sshd
// read that stays open, and is closed again when its plan says so.
func TestPlanOpenedByAdmin(t *testing.T) {
	t.Parallel()
	e := closedHosts(t, "")(t)
	deleted(e)
	e.byHand()
	e.p.Enforcement = gen.AgentHostPlanEnforcementKeep
	if e.plan(); e.told() != (told{}) || e.s.closedNoted() || e.lines() {
		t.Errorf("kept: %+v, note %v, lines %v", e.told(), e.s.closedNoted(), e.lines())
	}
	e.p.Enforcement = planOnly
	e.plan()
	if e.inForce("closed again"); !e.s.closedNoted() {
		t.Error("closed again without the note")
	}
}

// TestClosedNote: the note is there once the sshd that runs has read the
// lines, also those of an older agent, and never of an unfinished closing.
// Where systemd holds the socket, it is there once an earlier plan told sshd
// to read them, which the agent takes for read.
func TestClosedNote(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	e := closed(t)
	for range 2 {
		if err := e.s.dropClosed(); err != nil {
			t.Fatal(err)
		}
	}
	if n := e.plan(); n != 0 || !e.s.closedNoted() {
		t.Errorf("after an upgrade: %d reloads, note %v", n, e.s.closedNoted())
	}
	if err := e.s.dropClosed(); err != nil {
		t.Fatal(err)
	}
	e.top(letsIn)
	e.byHand()
	if e.plan(); e.s.closedNoted() {
		t.Error("noted with passwords")
	}
	e.cut(SSHDConfig, letsIn)
	// systemd holds the socket and says that it told sshd, which hasn't
	// started over. Nobody sees that where it offers only keys, so the next
	// plan writes the note all the same.
	e.opened("before a socket")
	holdSocket(e.m, 101)
	reloadsBy(e.m, func() {})
	e.a.dialSSHD = offeringSSHD(e.key, func() []string { return []string{"publickey"} })
	e.p.Enforcement = planOnly
	if e.plan(); !e.told().only || e.s.closedNoted() {
		t.Errorf("a held socket: %+v, note %v", e.told(), e.s.closedNoted())
	}
	if e.plan(); !e.s.closedNoted() {
		t.Error("a held socket: no note by the next plan")
	}
	// Nor in a plan that has it read the lines before it looks at them.
	if err := e.s.dropClosed(); err != nil {
		t.Fatal(err)
	}
	e.cut(SSHDDropIn, hostDirective)
	if n := e.plan(); n != 1 || !e.told().only || e.s.closedNoted() {
		t.Errorf("a held socket, the trust gone: %d reloads, %+v, note %v", n, e.told(), e.s.closedNoted())
	}
	// A closing that nobody had sshd read yet isn't finished, so without its
	// lines the host is an open one.
	e = closed(t)
	e.opened("before a closing")
	e.m.Write(portStartFile, "0\n")
	e.p.Enforcement = planOnly
	if e.plan(); e.s.way() != wayClosing || e.s.closedNoted() || !e.lines() {
		t.Errorf("unfinished: way %q, note %v, lines %v", e.s.way(), e.s.closedNoted(), e.lines())
	}
	if err := e.s.noteClosed(); err != nil || e.s.closedNoted() {
		t.Errorf("unfinished: %v, note %v", err, e.s.closedNoted())
	}
	deleted(e)
	e.top(shutsOut)
	if e.plan(); e.told().closed || e.s.closedNoted() || e.lines() {
		t.Errorf("unfinished, shut out: %+v, note %v, lines %v", e.told(), e.s.closedNoted(), e.lines())
	}
}

// TestPlanKilledClosingAgain: an agent that is killed at any command or
// change of sshd's files while it closes such a host again leaves one that
// the next agent still checks, and mends.
func TestPlanKilledClosingAgain(t *testing.T) {
	t.Parallel()
	killedAnywhere(t, func(e *planned) { deleted(e); e.keepsShut() }, func(e *planned, what string) {
		e.shut(what)
		e.keepsShut()
		e.top(shutsOut)
		if n := e.plan(); n != 0 || !strings.HasPrefix(e.told().force, saysOut) {
			t.Errorf("%s: %d reloads, %+v", what, n, e.told())
		}
		e.shut(what + ", refused")
		e.cut(SSHDConfig, shutsOut)
		e.mended(what)
	})
}

// TestPlanKilledOpening: an opening of such a host that was cut short is
// finished.
func TestPlanKilledOpening(t *testing.T) {
	t.Parallel()
	killedAnywhere(t, func(e *planned) { deleted(e); e.p.Enforcement = planDirect }, (*planned).opened)
}

// killedAnywhere kills the agent at every command and change of sshd's files
// of a plan, and has check look at each state that leaves.
func killedAnywhere(t *testing.T, set func(e *planned), check func(e *planned, what string)) {
	t.Helper()
	closed, was := closedHosts(t, ""), ""
	for at := 1; ; at++ {
		e := closed(t)
		set(e)
		if !e.killedAt(at) {
			if at < 10 {
				t.Errorf("only %d steps", at)
			}
			return
		}
		n, _ := e.s.anyNote()
		now := fmt.Sprint(e.s.settingsSum(), e.s.loaded(), len(e.m.Offers(sshdPort)), len(n.Told), len(n.Read), n.Lost)
		for _, f := range []string{closedName, sshdEditName, sshdUnseenName, wayName} {
			b, err := os.ReadFile(filepath.Join(e.s.stateDir, f))
			now += fmt.Sprintf(" %q %v", b, err == nil)
		}
		if now != was {
			check(e, fmt.Sprint("killed at ", at))
		}
		was = now
	}
}

// killedAt has the agent end right before the nth step of a plan and another
// start with what it left. It is false when the plan has fewer. What the one
// that ended had deferred runs on an empty machine and the old state folder.
func (e *planned) killedAt(n int) bool {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.t.Context())
	defer cancel()
	count, ended, left, dead := 0, make(chan bool, 1), make(chan struct{}), false
	was := e.a
	real := was.boot.steps.sys
	sys := &stepped{System: real}
	step := func() {
		if count++; count == n {
			ended <- true
			<-left
			dead = true
			sys.System = HostSystem{Root: e.t.TempDir(), Command: func(context.Context, io.Writer, string, ...string) error { return errors.New("killed") }}
		}
	}
	sys.step = step
	was.boot.steps.sys = sys
	command := func(context.Context, io.Writer, []string) error {
		if step(); dead {
			return errors.New("killed")
		}
		return agenttest.ErrDefault
	}
	for _, c := range []string{"sshd", "getent", "id", "systemctl"} {
		e.m.Handle(c, command)
	}
	done := make(chan struct{})
	go func() { defer close(done); was.applyHostPlan(ctx, e.id, e.p); ended <- false }()
	killed := <-ended
	if killed {
		dir := e.t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(e.s.stateDir)); err != nil {
			e.t.Fatal(err)
		}
		e.s.stateDir = dir
		sent := e.w
		sent.mu.Lock()
		e.w = newWire()
		e.w.sent = slices.Clone(sent.sent)
		sent.mu.Unlock()
		cancel()
	}
	close(left)
	<-done
	for _, c := range []string{"sshd", "getent", "id", "systemctl"} {
		e.m.Handle(c, func(context.Context, io.Writer, []string) error { return agenttest.ErrDefault })
	}
	was.boot.steps.sys = real
	if killed {
		e.a = e.newAgentOn(e.t, e.s.stateDir, real)
		e.a.enroll, e.a.clock, e.a.dialSSHD = was.enroll, hasty{clock.New()}, was.dialSSHD
		e.a.out.use(e.w)
	}
	return killed
}

// TestPlanOpensIdleSocket: a host whose sshd systemd starts for a login is
// open once the files are, with the lines there before or gone.
func TestPlanOpensIdleSocket(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for _, gone := range []bool{false, true} {
		for _, leaves := range []bool{false, true} {
			e := closed(t)
			e.m.Exit(101)
			e.socketed(func() bool { return false })
			if gone {
				deleted(e)
			}
			if leaves {
				if _, shut := e.a.cleanUp(t.Context(), "web1", false, enroll.Cleanup{}, func(enroll.Cleanup) {}); shut {
					t.Errorf("gone %v, deregistered: still shut", gone)
				}
			} else {
				e.p.Enforcement = planDirect
				e.plan()
				if n := e.writes(); n != 0 || e.told() != (told{}) {
					t.Errorf("gone %v: %d writes, %+v", gone, n, e.told())
				}
			}
			if e.lines() || e.s.closedNoted() || e.s.way() != "" {
				t.Errorf("gone %v, leaves %v: lines %v, note %v, way %q", gone, leaves, e.lines(), e.s.closedNoted(), e.s.way())
			}
		}
	}
}

// TestPlanOpeningFirst: an opening that sshd couldn't be told of ends before
// the plan that closes the host again puts the lines back.
func TestPlanOpeningFirst(t *testing.T) {
	t.Parallel()
	e := closedHosts(t, "")(t)
	e.m.Write(portStartFile, "0\n")
	e.p.Enforcement = planDirect
	if e.plan(); e.lines() || e.s.way() != wayOpening || !e.s.closedNoted() {
		t.Fatalf("not read: lines %v, way %q, note %v", e.lines(), e.s.way(), e.s.closedNoted())
	}
	e.p.Enforcement = planOnly
	for i := range 3 {
		n := e.reloads()
		if w := e.writes(); w != 0 || e.reloads() != n || e.lines() || e.s.way() != wayOpening || !e.told().closed || e.told().force == "" {
			t.Errorf("plan %d: %d writes, %d reloads, lines %v, way %q, %+v", i+1, w, e.reloads()-n, e.lines(), e.s.way(), e.told())
		}
	}
	e.byHand()
	if e.plan(); len(e.m.Offers(sshdPort)) < 2 || e.s.closedNoted() || e.s.way() == wayOpening {
		t.Errorf("read: sshd offers %q, note %v, way %q", e.m.Offers(sshdPort), e.s.closedNoted(), e.s.way())
	}
	// Then it is closed as for the first time.
	e.plan()
	e.byHand()
	e.plan()
	if e.inForce("closed again"); !e.s.closedNoted() {
		t.Error("closed again without the note")
	}
}
