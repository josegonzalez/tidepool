package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// What somebody else writes at the top of sshd_config: shutsOut keeps the
// gateway out, and letsIn opens another way in.
const (
	shutsOut  = "AllowUsers nobodyhere\n"
	letsIn    = "PasswordAuthentication yes\n"
	harmless  = "MaxAuthTries 5\n"
	matchLine = "Match User x\n  AllowUsers y\n"
	ownLine   = "PasswordAuthentication no\n"
)

// What the refusals say.
const (
	saysOut    = "the gateway can't log in once sshd reads its settings, so it wasn't reloaded: sshd has allowusers nobodyhere"
	saysOpen   = "the gateway isn't the only way in once sshd reads its settings, so it wasn't reloaded: sshd still has passwordauthentication yes"
	saysRead   = "sshd has read them already if it was started, or reloaded by hand, since they changed"
	saysUnsure = "the agent can't tell whether the gateway is still the only way in once sshd reads its settings, so it wasn't reloaded: "
)

func refusalOf(line string) string {
	if line == letsIn {
		return saysOpen
	}
	return saysOut
}

// planned is a host's agent whose plans are applied one by one, by
// applyHostPlan, as its control server would give them.
type planned struct {
	*env
	t *testing.T
	m *agenttest.Machine
	s steps
	a *Agent
	w *wire
	p gen.AgentHostPlan
	// noV4 is that sshd doesn't have 0.0.0.0:22, which the agent dials.
	noV4 atomic.Bool
	id   Identity
	key  ssh.Signer
	// wrote is refuses'.
	wrote int
}

// dial reaches the fake sshd, which has the host key.
func (e *planned) dial(key ssh.Signer) func(ctx context.Context, n, addr string) (net.Conn, error) {
	return func(ctx context.Context, n, addr string) (net.Conn, error) {
		if e.noV4.Load() || len(e.m.Offers(sshdPort)) == 0 {
			return nil, errors.New("connection refused")
		}
		return offeringSSHD(key, func() []string { return e.m.Offers(sshdPort) })(ctx, n, addr)
	}
}

// planClosed has a host closed, with an sshd that has read that.
func planClosed(t *testing.T, name string) *planned {
	t.Helper()
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	key, pub := hostKeyPair(t, k)
	e := &planned{env: newEnv(t, server.AgentLimits{}), t: t, m: agenttest.New(t), w: newWire()}
	e.names = func(b gen.AgentHostNames) (bool, error) { return b.Login != nil, nil }
	e.m.Write("/etc/passwd", e.m.Read("/etc/passwd")+nobody)
	e.m.Write(SSHDConfig, includeDropIns)
	e.m.Write(bootIDFile, "b1\n")
	e.setHostPlan(testCAKey)
	dir := t.TempDir()
	e.a = e.newHostAgent(t, dir, "web1", HostSystem{Root: e.m.Root, Command: e.m.Run, Kill: e.m.Kill})
	stop := run(t, e.a)
	eventually(t, "the identity", func() bool { var err error; e.id, err = loadIdentity(dir); return err == nil })
	stop()
	e.m.SSHD(sshdPort)
	e.a.clock = hasty{clock.New()}
	e.key, e.a.dialSSHD = key, e.dial(key)
	e.a.out.use(e.w)
	e.s = steps{sys: e.a.boot.steps.sys, stateDir: dir, clock: hasty{clock.New()}}
	e.p = gen.AgentHostPlan{SshCaKeys: []string{testCAKey}, CaBundle: string(e.pki.TLSCAPEM()), Enforcement: planOnly, HostKeys: []string{pub}, LoginMode: "both", OwnLogins: []string{}}
	if name != "" {
		e.p.CertificateName = &name
	}
	for range 2 {
		e.plan()
	}
	e.inForce("closing it")
	e.byHand()
	return e
}

// closedHosts are hosts as planClosed has them, for one case after another:
// the first is made, and the others are that one again, put back, with an
// agent that has just started. Only the last is there.
func closedHosts(t *testing.T, name string) func(t *testing.T) *planned {
	t.Helper()
	first := planClosed(t, name)
	back, names, used := first.m.Keep(first.s.stateDir), first.names, false
	// The control server has heard that the host is closed. Without that, an
	// agent that reports nothing would look like one that opened it.
	first.w.mu.Lock()
	heard := slices.Clone(first.w.sent)
	first.w.mu.Unlock()
	was := planned{env: first.env, m: first.m, s: first.s, a: first.a, p: first.p, id: first.id, key: first.key}
	return func(t *testing.T) *planned {
		t.Helper()
		if first.t = t; !used {
			used = true
			return first
		}
		back(was.m, was.s.stateDir)
		e := &planned{env: was.env, t: t, m: was.m, w: newWire(), p: was.p, id: was.id, key: was.key, s: was.s}
		e.w.sent = slices.Clone(heard)
		e.names = names
		e.a = e.newAgentOn(t, was.s.stateDir, was.s.sys)
		e.a.enroll, e.a.clock, e.a.dialSSHD = was.a.enroll, was.a.clock, e.dial(was.key)
		e.a.out.use(e.w)
		// The files that were put back count as read by the sshd that ran.
		toldNow(t, e.s)
		e.byHand()
		e.inForce("closed again")
		if !e.s.loaded() {
			t.Fatal("not as it was")
		}
		return e
	}
}

// told is what the agent last told of its sshd.
type told struct {
	trust, force string
	only, closed bool
}

func (e *planned) told() (out told) {
	e.t.Helper()
	if all := e.w.of(tunnel.MessageHostTrust); len(all) > 0 {
		var m gen.AgentHostTrustMessage
		if err := json.Unmarshal([]byte(all[len(all)-1]), &m); err != nil {
			e.t.Error(err)
		}
		out.trust = m.Error + m.MatchCa
	}
	if all := e.w.of(tunnel.MessageHostEnforcement); len(all) > 0 {
		var m gen.AgentHostEnforcementMessage
		if err := json.Unmarshal([]byte(all[len(all)-1]), &m); err != nil {
			e.t.Error(err)
		}
		out.force, out.only, out.closed = m.Error, m.GatewayOnly, m.Closed
	}
	return out
}

// plan applies a plan and is how often sshd was told to reload. As
// internal/hosts' AgentPolicy, it says keep while the trust failed.
func (e *planned) plan() int {
	e.t.Helper()
	p, n := e.p, e.reloads()
	if p.Enforcement == planOnly && e.told().trust != "" {
		p.Enforcement = gen.AgentHostPlanEnforcementKeep
	}
	b, err := json.Marshal(p)
	if err != nil {
		e.t.Fatal(err)
	}
	e.setPlan(http.StatusOK, string(b))
	e.a.applyHostPlan(e.t.Context(), e.id, p)
	return e.reloads() - n
}

func (e *planned) reloads() int { return reloadsOf(e.m) + len(hungUp(e.m)) }

func (e *planned) inForce(what string) {
	e.t.Helper()
	if got := e.told(); got != (told{only: true, closed: true}) || e.s.unseen() || e.s.way() != "" {
		e.t.Errorf("%s = %+v, note %v, way %q", what, got, e.s.unseen(), e.s.way())
	}
}

// refuses has two plans leave sshd alone and say why. wrote is how often the
// second changed its files.
func (e *planned) refuses(why ...string) {
	e.t.Helper()
	for i := range 2 {
		n := e.reloads()
		e.wrote = e.writes()
		n = e.reloads() - n
		got := e.told()
		if n != 0 || got.trust != "" || got.only || !got.closed || !strings.Contains(got.force, saysRead) || !strings.Contains(got.force, "Until this is fixed the gateway may not get in") {
			e.t.Errorf("plan %d = %d reloads, %+v", i+1, n, got)
		}
		if !strings.HasPrefix(got.force, why[0]) {
			e.t.Errorf("plan %d said %q first", i+1, got.force)
		}
		for _, w := range why {
			if !strings.Contains(got.force, w) {
				e.t.Errorf("plan %d said %q, not %q", i+1, got.force, w)
			}
		}
	}
}

// mended has the host in force by the second plan, with one reload.
func (e *planned) mended(what string) {
	e.t.Helper()
	if n := e.plan() + e.plan(); n != 1 {
		e.t.Errorf("%s: %d reloads", what, n)
	}
	e.inForce(what)
}

// note has the agent think that an earlier reload wasn't confirmed.
func (e *planned) note() {
	e.t.Helper()
	if err := writeFile(e.s.stateDir, sshdUnseenName, nil); err != nil {
		e.t.Fatal(err)
	}
}

func (e *planned) closing() {
	e.t.Helper()
	if err := e.s.setWay(wayClosing); err != nil {
		e.t.Fatal(err)
	}
}

// edit changes the settings, so that sshd hasn't read them.
func (e *planned) edit(f func()) {
	was := e.s.settingsStamp()
	for f(); e.s.settingsStamp() == was; {
		e.m.Write(SSHDConfig, e.m.Read(SSHDConfig)+"#\n")
	}
}
func (e *planned) top(l string) { e.edit(func() { e.m.Write(SSHDConfig, l+e.m.Read(SSHDConfig)) }) }
func (e *planned) cut(p, l string) {
	e.edit(func() { e.m.Write(p, strings.Replace(e.m.Read(p), l, "", 1)) })
}
func (e *planned) has(l string) bool { return strings.Contains(e.m.Read(SSHDDropIn), l) }

// byHand is the host's admin having every sshd reload.
func (e *planned) byHand() { e.m.Reread(); writePID(e.s, e.m, 101) }

// TestPlanKeepsClosed: sshd isn't told to read settings that keep the
// gateway out of a closed host or open another way in, whatever has the
// agent reload it, and it is once they are gone.
func TestPlanKeepsClosed(t *testing.T) {
	t.Parallel()
	closed := map[string]func(*testing.T) *planned{"": closedHosts(t, ""), testName: closedHosts(t, testName)}
	for name, tc := range map[string]struct {
		set   func(e *planned)
		check func(e *planned) bool
	}{
		"the note":                {set: (*planned).note},
		"closing":                 {set: func(e *planned) { e.note(); e.closing() }, check: func(e *planned) bool { return e.s.way() == wayClosing }},
		"no trust":                {set: func(e *planned) { e.cut(SSHDDropIn, hostDirective) }, check: func(e *planned) bool { return e.has(hostDirective) }},
		"no trust, the note":      {set: func(e *planned) { e.note(); e.cut(SSHDDropIn, hostDirective) }, check: func(e *planned) bool { return e.has(hostDirective) }},
		"no trust, closing":       {set: func(e *planned) { e.closing(); e.cut(SSHDDropIn, hostDirective) }, check: func(e *planned) bool { return e.has(hostDirective) && e.s.way() == wayClosing }},
		"a line gone":             {set: func(e *planned) { e.note(); e.cut(SSHDDropIn, ownLine) }},
		"a line gone, closing":    {set: func(e *planned) { e.note(); e.closing(); e.cut(SSHDDropIn, ownLine) }, check: func(e *planned) bool { return e.s.way() == wayClosing }},
		"an interrupted edit":     {set: func(e *planned) { e.interrupted() }, check: func(e *planned) bool { return !e.s.pending() }},
		"names for the host only": {set: (*planned).note, check: func(e *planned) bool { return e.has(nameSetting) }},
	} {
		for _, line := range []string{shutsOut, letsIn} {
			t.Run(name+", "+strings.Fields(line)[0], func(t *testing.T) {
				host := ""
				if strings.HasPrefix(name, "names") {
					host = testName
				}
				e := closed[host](t)
				if host != "" && !e.has(nameSetting) {
					t.Fatal("no names")
				}
				tc.set(e)
				e.top(line)
				e.refuses(refusalOf(line))
				if tc.check != nil && !tc.check(e) {
					t.Errorf("left %q, way %q", e.m.Read(SSHDDropIn), e.s.way())
				}
				e.cut(SSHDConfig, line)
				e.mended("once it is gone")
				if !e.has(hostDirective) || !e.has(ownLine) || host != "" && !e.has(nameSetting) {
					t.Errorf("the file holds %q", e.m.Read(SSHDDropIn))
				}
			})
		}
	}
}

// interrupted is an edit of the agent's that was cut short.
func (e *planned) interrupted() {
	e.t.Helper()
	now := e.m.Read(SSHDDropIn)
	e.edit(func() { e.m.Write(SSHDDropIn, now+"#x\n") })
	if err := e.s.beginEdit(sshdEdit{Path: SSHDDropIn, Existed: true, Old: []byte(now), New: []byte(now + "#x\n"), Mode: 0o644}); err != nil {
		e.t.Fatal(err)
	}
}

// TestPlanMendsClosed: the agent's own lines come back with one reload.
func TestPlanMendsClosed(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for _, gone := range [][]string{{hostDirective}, {ownLine}, {hostDirective, ownLine}} {
		e := closed(t)
		for _, l := range gone {
			e.cut(SSHDDropIn, l)
		}
		if n := e.plan(); n != 1 || !e.has(hostDirective) || !e.has(ownLine) {
			t.Errorf("without %q: %d reloads, %q", gone, n, e.m.Read(SSHDDropIn))
		}
		e.inForce("one plan")
	}
}

// TestPlanKeepsMark: an edit that fails leaves the mark of an unfinished
// closing, and ends an opening that a later plan took back. What failed is
// said beside the refusal.
func TestPlanKeepsMark(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for way, want := range map[string]string{wayClosing: wayClosing, wayOpening: ""} {
		e := closed(t)
		if err := e.s.setWay(way); err != nil {
			t.Fatal(err)
		}
		e.cut(SSHDDropIn, ownLine)
		e.top(letsIn)
		if e.refuses(saysOpen); e.s.way() != want {
			t.Errorf("%s: left %q", way, e.s.way())
		}
	}
	e := closed(t)
	e.cut(SSHDDropIn, ownLine)
	e.top(letsIn)
	e.setPlan(http.StatusInternalServerError, "")
	e.a.applyHostPlan(t.Context(), e.id, e.p)
	if got := e.told().force; !strings.HasPrefix(got, saysOpen) || !strings.Contains(got, "; asking whether gateway_only still applies") {
		t.Errorf("said %q", got)
	}
}

// TestPlanOpensUnchecked: nothing keeps a host closed that its plan opens.
func TestPlanOpensUnchecked(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for _, line := range []string{shutsOut, letsIn, "AllowGroups nogroup\n"} {
		e := closed(t)
		e.note()
		e.cut(SSHDDropIn, hostDirective)
		e.top(line)
		e.p.Enforcement = planDirect
		from := len(e.m.Ran())
		if n := e.plan(); n == 0 || e.told() != (told{}) || e.s.way() != "" || e.s.unseen() {
			t.Errorf("%q: %d reloads, %+v, %q", line, n, e.told(), e.s.way())
		}
		if ran := e.m.Ran()[from:]; slices.ContainsFunc(ran, func(c string) bool { return strings.HasPrefix(c, "getent") }) {
			t.Errorf("%q: looked accounts up: %q", line, ran)
		}
	}
	// An opening that sshd hasn't read is finished.
	e := closed(t)
	e.p.Enforcement = planDirect
	e.m.RemoveAll("/usr/bin/systemctl")
	e.m.SSHD(sshdPort)
	e.plan()
	if e.s.way() != wayOpening || !e.s.unseen() {
		t.Fatalf("opening = %q, note %v", e.s.way(), e.s.unseen())
	}
	e.top(shutsOut)
	e.m.Exit(102)
	if e.plan(); e.told() != (told{}) || e.s.way() != "" {
		t.Errorf("opened = %+v, %q", e.told(), e.s.way())
	}
	// Nor does an open host's sshd wait for anything.
	e.note()
	e.top(letsIn)
	if n := e.plan(); n != 1 || e.s.unseen() {
		t.Errorf("open: %d reloads", n)
	}
	// So is the opening of a host that both files close, by a plan that
	// doesn't open it.
	both := closed(t)
	if err := both.s.setWay(wayOpening); err != nil {
		t.Fatal(err)
	}
	both.top(shutsOut + closedBlock)
	if n := both.plan(); n == 0 || both.told() != (told{}) || both.s.way() != "" {
		t.Errorf("both files: %d reloads, %+v, %q", n, both.told(), both.s.way())
	}
}

// TestPlanLoginMode: what the profile's logins are counts for the first
// reload of a plan too.
func TestPlanLoginMode(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for mode, n := range map[gen.AgentHostPlanLoginMode]int{"both": 1, "created": 0} {
		e := closed(t)
		e.cut(SSHDDropIn, hostDirective)
		e.top("AllowUsers root\n")
		e.p.LoginMode = mode
		if got := e.plan(); got != n || strings.Contains(e.told().force, "login_mode created") != (n == 0) {
			t.Errorf("%s: %d reloads, %+v", mode, got, e.told())
		}
	}
}

// TestPlanLostAddress: a closed host's sshd gets an address back that
// another process took.
func TestPlanLostAddress(t *testing.T) {
	t.Parallel()
	e := planClosed(t, "")
	var free atomic.Bool
	sys := e.a.boot.steps.sys.(HostSystem)
	sys.Listen = func(addr string) error {
		if free.Load() || addr != "0.0.0.0:22" {
			return nil
		}
		return syscall.EADDRINUSE
	}
	e.a.boot.steps.sys, e.s.sys = sys, sys
	inode := 1000
	addresses(e.m, 101, 900, []string{anyV4, anyV6})
	reloadsBy(e.m, func() {
		e.m.Reread()
		writePID(e.s, e.m, 101)
		e.noV4.Store(!free.Load())
		if inode += 10; free.Load() {
			addresses(e.m, 101, inode, []string{anyV4, anyV6})
		} else {
			addresses(e.m, 101, inode, []string{anyV6}, anyV4)
		}
	})
	e.top("#x\n")
	const taken = "took 0.0.0.0:22"
	if e.plan(); e.told().trust != "" || !strings.Contains(e.told().force, taken) || e.told().only {
		t.Errorf("taken = %+v", e.told())
	}
	if e.plan(); !strings.Contains(e.told().trust, taken) || e.told().only {
		t.Errorf("still taken = %+v", e.told())
	}
	free.Store(true)
	if n := e.plan() + e.plan(); n != 1 {
		t.Errorf("free: %d reloads", n)
	}
	e.inForce("free")
}

// TestPlanLosesPort: an sshd without port 22 is its admin's to reload.
func TestPlanLosesPort(t *testing.T) {
	t.Parallel()
	e := planClosed(t, "")
	e.note()
	e.m.Listen(101, 222)
	writePID(e.s, e.m, 101)
	e.top("#p\n")
	reloadsBy(e.m, func() { e.m.Listen(101, sshdPort); writePID(e.s, e.m, 101) })
	e.refuses(saysUnsure+"the agent sees no sshd of the host's own that listens on port 22", "or start one if none runs", "do it by hand after the switch, once sshd -t takes them and they let you and the gateway in")
	e.p.Enforcement = planDirect
	e.plan()
	if e.plan(); e.told() != (told{}) || len(e.m.Offers(sshdPort)) < 2 {
		t.Errorf("direct_allowed = %+v, sshd offers %q", e.told(), e.m.Offers(sshdPort))
	}
}

// TestPlanTwoByHand: two sshds that the agent can't tell apart, reloaded
// by hand, end a closing.
func TestPlanTwoByHand(t *testing.T) {
	t.Parallel()
	e := planClosed(t, "")
	e.m.RemoveAll("/usr/bin/systemctl")
	e.m.SSHD(sshdPort)
	e.closing()
	e.note()
	e.top("#x\n")
	if e.plan(); e.s.way() != wayClosing || e.told().only {
		t.Errorf("unread = %+v, %q", e.told(), e.s.way())
	}
	e.byHand()
	e.plan()
	if got := e.told(); !got.only || !got.closed || got.force != "" || e.s.way() != "" || !strings.Contains(got.trust, "didn't see an sshd running that it could be sure of") {
		t.Errorf("read = %+v, %q", got, e.s.way())
	}
}

// TestPlanEditedMeanwhile: a line saved while the agent checks isn't read.
func TestPlanEditedMeanwhile(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	// Later answers are those of the reload itself.
	for at := 1; at <= 3; at++ {
		e := closed(t)
		e.note()
		e.top("#x\n")
		n := 0
		e.m.Handle("sshd", func(ctx context.Context, out io.Writer, args []string) error {
			if slices.Contains(args, "-T") {
				if n++; n == at {
					err := e.m.Run(ctx, out, "sshd", args...)
					e.top(shutsOut)
					return err
				}
			}
			return agenttest.ErrDefault
		})
		if got := e.plan(); got != 0 || !strings.Contains(e.m.Read(SSHDConfig), shutsOut) || !strings.Contains(e.told().force, "so it wasn't reloaded") {
			t.Errorf("after answer %d: %d reloads, %+v", at, got, e.told())
		}
	}
}

// socketed has systemd hold port 22, and sshd's service run or not.
func (e *planned) socketed(service func() bool) {
	addresses(e.m, 1, 700, []string{anyV4})
	e.m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
		if !service() && strings.HasSuffix(args[len(args)-1], ".service") {
			return errors.New("exit status 3")
		}
		if args[0] == "show" && strings.Contains(args[1], "Accept") {
			_, err := io.WriteString(out, "Accept=no\nTriggers=ssh.service\n")
			return err
		}
		return agenttest.ErrDefault
	})
}

// TestPlanSocketWaits: systemd starts sshd for a login, which is checked
// from then on.
func TestPlanSocketWaits(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for _, line := range []string{harmless, shutsOut} {
		e := closed(t)
		runs := false
		e.m.RemoveAll("/proc/101")
		e.m.Exit(101)
		e.socketed(func() bool { return runs })
		e.cut(SSHDDropIn, hostDirective)
		e.top(line)
		for range 2 {
			if n := e.plan(); n != 0 || e.told() != (told{force: errNoSSHD.Error(), closed: true}) || !e.has(hostDirective) {
				t.Errorf("%q waits: %d reloads, %+v", line, n, e.told())
			}
		}
		runs = true
		e.m.SSHD(sshdPort)
		if line == shutsOut {
			e.refuses(saysOut)
			e.cut(SSHDConfig, line)
		}
		e.plan()
		e.plan()
		e.inForce("a login")
	}
}

// TestPlanReadByHand: a setting that an admin had sshd read is open, and
// the agent, which can't see that, says that it may be.
func TestPlanReadByHand(t *testing.T) {
	t.Parallel()
	e := planClosed(t, "")
	e.top(letsIn)
	e.byHand()
	e.refuses(saysOpen, saysRead)
}

// TestPlanUnjudged: the agent doesn't reload a closed host's sshd that it
// can't see or judge, and its admin does.
func TestPlanUnjudged(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, testName)
	own := func(e *planned) {
		e.m.Link("mnt:[1]", "/proc/self/ns/mnt")
		e.m.Link("mnt:[2]", "/proc/101/ns/mnt")
	}
	line := func(l string) func(*planned) {
		return func(e *planned) { e.m.Write("/proc/101/cmdline", l) }
	}
	for name, tc := range map[string]struct {
		hide func(e *planned)
		why  string
		way  string
	}{
		"a mount namespace": {own, "or sshd runs in a mount namespace of its own", wayOpening},
		"and ssh.socket": {func(e *planned) {
			own(e)
			e.socketed(func() bool { return true })
			e.m.Link("socket:[700]", "/proc/101/fd/3")
		}, "or sshd runs in a mount namespace of its own", wayOpening},
		"odd options":  {line("/usr/sbin/sshd\x00-D\x00odd\x00"), "can't tell which options", ""},
		"another file": {line("/usr/sbin/sshd\x00-D\x00-f\x00/x\x00"), "other settings than those in", ""},
	} {
		for _, gone := range []string{"trust", "names"} {
			t.Run(name+", "+gone, func(t *testing.T) {
				e := closed(t)
				if gone == "trust" {
					e.cut(SSHDDropIn, hostDirective)
				} else {
					e.p.CertificateName = nil
				}
				e.top(shutsOut)
				tc.hide(e)
				e.refuses(saysUnsure, tc.why, "reload every sshd on port 22 by hand", "stays until the agent can tell")
				if !e.has(hostDirective) || gone == "names" && e.has(nameSetting) {
					t.Errorf("left %q", e.m.Read(SSHDDropIn))
				}
				e.byHand()
				tc.hide(e)
				e.refuses(saysUnsure)
				e.p.Enforcement = planDirect
				if n := e.plan(); n == 0 || e.has(ownLine) || e.s.way() != tc.way || e.told().closed != (tc.way != "") {
					t.Errorf("direct_allowed: %d reloads, %+v, %q", n, e.told(), e.s.way())
				}
			})
		}
	}
}

// TestPlanWithoutNames: a control server that knows no names for hosts
// gets the setting out.
func TestPlanWithoutNames(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, testName)
	e := closed(t)
	e.top("#x\n")
	e.p.CertificateName = nil
	if n := e.plan(); n != 1 || e.has(nameSetting) {
		t.Errorf("%d reloads, %q", n, e.m.Read(SSHDDropIn))
	}
	e.inForce("without names")

	e = closed(t)
	e.top(letsIn)
	e.p.CertificateName = nil
	if e.refuses(saysOpen); e.has(nameSetting) {
		t.Errorf("left %q", e.m.Read(SSHDDropIn))
	}
}

// listening has sshd -T say the addresses that ListenAddress lines name,
// as the fake one doesn't.
func (e *planned) listening() {
	asks := false
	e.m.Handle("sshd", func(ctx context.Context, out io.Writer, args []string) error {
		if asks || len(args) == 0 || args[0] != "-T" {
			return agenttest.ErrDefault
		}
		var b strings.Builder
		asks = true
		err := e.m.Run(ctx, &b, "sshd", args...)
		if asks = false; err != nil {
			return err
		}
		text, own := "", ""
		for l := range strings.Lines(e.m.Read(SSHDConfig)) {
			if a, ok := strings.CutPrefix(l, "ListenAddress "); ok {
				own += "listenaddress " + a
			}
		}
		for l := range strings.Lines(b.String()) {
			if own == "" || !strings.HasPrefix(l, "listenaddress ") {
				text += l
			}
		}
		_, err = io.WriteString(out, own+text)
		return err
	})
}

// bindsOther are addresses, as the errors list them, of which sshd binds one
// before the gateway's that overlaps it, and what is said of them.
var bindsOther = map[string]string{
	"0.0.0.0:22, 192.0.2.5:22":                "sshd's settings have it listen on 0.0.0.0:22, 192.0.2.5:22, and it may open 192.0.2.5:22 first and then not get 0.0.0.0:22" + comesInOn,
	"127.0.0.1:22 rdomain vrf1, 127.0.0.1:22": "sshd's settings have it listen on 127.0.0.1:22 rdomain vrf1, 127.0.0.1:22, and it may open 127.0.0.1:22 rdomain vrf1 first and then not get 127.0.0.1:22" + comesInOn,
}

const comesInOn = " for the gateway's connections, which come in on 127.0.0.1:22; put ListenAddress 127.0.0.1:22 before every other ListenAddress"

// TestGatewayUnheard: of addresses that overlap, sshd gets the one that it
// binds first.
func TestGatewayUnheard(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ at, first, lost string }{
		{"", "", ""},
		{"[::]:22, 0.0.0.0:22", "", ""}, {"0.0.0.0:22, [::]:22", "", ""}, {"127.0.0.1:22, [::]:22", "", ""},
		{"0.0.0.0:22, 192.0.2.5:22", "192.0.2.5:22", "0.0.0.0:22"}, {"192.0.2.5:22, 0.0.0.0:22", "", ""},
		{"0.0.0.0:22, 127.0.0.2:22", "127.0.0.2:22", "0.0.0.0:22"},
		{"0.0.0.0:22, 127.0.0.1:22", "", ""}, {"127.0.0.1:22, 0.0.0.0:22", "", ""}, {"127.0.0.1:22, 127.0.0.1:22", "", ""},
		{"127.0.0.1:22, 192.0.2.5:22", "", ""}, {"0.0.0.0:22, 192.0.2.5:22, 0.0.0.0:22", "", ""},
		{"0.0.0.0:22, [::ffff:127.0.0.1]:22", "", ""},
		// What the error says to do.
		{"127.0.0.1:22, 0.0.0.0:22, 192.0.2.5:22", "", ""}, {"127.0.0.1:22, 192.0.2.5:22, 0.0.0.0:22 rdomain eth0", "", ""},
		// Only port 22 counts.
		{"0.0.0.0:22, 0.0.0.0:2222, 192.0.2.5:2222", "", ""}, {"0.0.0.0:22, 0.0.0.0:2222, 192.0.2.5:22, 192.0.2.5:2222", "192.0.2.5:22", "0.0.0.0:22"},
		// One with rdomain is bound before those without that sshd -T prints after it.
		{"127.0.0.1:22 rdomain eth0, 127.0.0.1:22", "127.0.0.1:22 rdomain eth0", "127.0.0.1:22"}, {"127.0.0.1:22, 127.0.0.1:22 rdomain eth0", "", ""},
		{"0.0.0.0:22 rdomain eth0, 192.0.2.5:22, 127.0.0.1:22", "0.0.0.0:22 rdomain eth0", "127.0.0.1:22"},
		// sshd may get either of these two, and then not the one without.
		{"0.0.0.0:22 rdomain eth0, 192.0.2.5:22 rdomain eth0, 127.0.0.1:22", "0.0.0.0:22 rdomain eth0", "127.0.0.1:22"},
		{"192.0.2.5:22 rdomain eth0, 0.0.0.0:22", "192.0.2.5:22 rdomain eth0", "0.0.0.0:22"}, {"192.0.2.5:22 rdomain eth0, 127.0.0.1:22", "", ""},
		{"0.0.0.0:22, 192.0.2.5:22, 0.0.0.0:22 rdomain eth0", "192.0.2.5:22", "0.0.0.0:22"},
		{"[::]:22 rdomain eth0, 0.0.0.0:22", "", ""}, {"0.0.0.0:2222 rdomain eth0, 0.0.0.0:22", "", ""},
		{"127.0.0.1:22 rdomain, 127.0.0.1:22", "127.0.0.1:22 rdomain", "127.0.0.1:22"},
	} {
		want := ""
		if tc.first != "" {
			want = "sshd's settings have it listen on " + tc.at + ", and it may open " + tc.first + " first and then not get " + tc.lost + comesInOn
		}
		got := ""
		if err := gatewayUnheard(strings.ReplaceAll(tc.at, ", ", addrSep)); err != nil {
			got = err.Error()
		}
		if got != want {
			t.Errorf("%s: %q, not %q", tc.at, got, want)
		}
	}
}

// TestPlanListens: sshd isn't told to read addresses without the one that the
// gateway comes in on, unless systemd holds its socket.
func TestPlanListens(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	const leavesOut = ", which leaves out 127.0.0.1:22, where the gateway's connections come in"
	const mayLeaveOut = ", and none of these is 127.0.0.1:22 or 0.0.0.0:22 without rdomain; the agent can't tell whether the gateway's connections, which come in on 127.0.0.1:22, reach an address with rdomain"
	const once = " once sshd reads its settings, so it wasn't reloaded: "
	const whatToDo = ". sshd has read them already if it was started, or reloaded by hand, since they changed" +
		". Until this is fixed the gateway may not get in. Fix it on the host, through the gateway while that works. " +
		"With direct_allowed in its profile the agent has sshd read its settings as they are, if sshd can: that may open passwords, and lets in only whom they allow. " +
		"If the agent can't reload sshd safely, do it by hand after the switch, once sshd -t takes them and they let you and the gateway in"
	const unsure = "the agent can't tell whether the gateway can log in"
	says := func(at string) (what, why string) {
		if why := bindsOther[at]; why != "" {
			return unsure, why
		}
		if strings.Contains(at, "rdomain") {
			return unsure, "sshd's settings have it listen on " + at + mayLeaveOut
		}
		return "the gateway can't log in", "sshd's settings have it listen on " + at + leavesOut
	}
	e := closed(t)
	e.listening()
	for _, tc := range []struct {
		at  []string
		out bool
	}{
		{[]string{"192.0.2.5:22"}, true}, {[]string{"[::]:22"}, true}, {[]string{"[::ffff:127.0.0.1]:22"}, true}, {[]string{"127.0.0.2:22"}, true},
		{[]string{"0.0.0.0:2222", "192.0.2.5:22"}, true},
		// One with rdomain counts for nothing, also on a device that isn't a VRF.
		{[]string{"127.0.0.1:22 rdomain vrf1"}, true}, {[]string{"127.0.0.1:22 rdomain lo"}, true}, {[]string{"127.0.0.1:22 rdomain"}, true},
		// sshd checks 15 bytes of the name and prints all of it.
		{[]string{"127.0.0.1:22 rdomain br-0123456789ab, 127.0.0.1:22"}, true},
		{[]string{"192.0.2.5:22", "0.0.0.0:22 rdomain vrf1"}, true},
		{[]string{"0.0.0.0:22", "127.0.0.1:22 rdomain vrf1"}, false},
		// sshd binds the last one without rdomain first, and one with it in the order they are in.
		{[]string{"0.0.0.0:22", "192.0.2.5:22"}, true}, {[]string{"127.0.0.1:22 rdomain vrf1", "127.0.0.1:22"}, true},
		{[]string{"192.0.2.5:22", "0.0.0.0:22"}, false},
		{[]string{"127.0.0.1:22"}, false}, {[]string{"0.0.0.0:22"}, false}, {[]string{"192.0.2.5:22", "[::1]:22", "127.0.0.1:22"}, false},
	} {
		lines := "ListenAddress " + strings.Join(tc.at, "\nListenAddress ") + "\n"
		e.top(lines)
		if tc.out {
			what, why := says(strings.Join(tc.at, ", "))
			want := what + once + why + whatToDo
			if e.refuses(want); e.told().force != want {
				t.Errorf("said %q, not %q", e.told().force, want)
			}
			e.cut(SSHDConfig, lines)
		}
		e.mended(lines)
		if !tc.out {
			e.cut(SSHDConfig, lines)
			e.mended("without " + lines)
		}
	}
	// Opening the host and deregistering it don't ask for the address.
	const vrf = "ListenAddress 127.0.0.1:22 rdomain vrf1\n"
	for how, opens := range map[string]func(e *planned){
		"direct_allowed": func(e *planned) {
			e.p.Enforcement = planDirect
			if e.plan(); e.told() != (told{}) {
				t.Errorf("direct_allowed: %+v", e.told())
			}
		},
		"deregistering": func(e *planned) {
			if err := e.a.openLate(t.Context()); err != nil {
				t.Errorf("deregistering: %v", err)
			}
		},
	} {
		x := closed(t)
		x.listening()
		x.top(vrf)
		n := x.reloads()
		if opens(x); x.reloads() == n || x.has(ownLine) || len(x.m.Offers(sshdPort)) < 2 || x.s.way() != "" || x.s.unseen() {
			t.Errorf("%s: %d reloads, way %q, note %v, %q", how, x.reloads()-n, x.s.way(), x.s.unseen(), x.m.Read(SSHDDropIn))
		}
	}
	// A host whose sshd has read it already stays closed.
	for _, at := range []string{"127.0.0.1:22 rdomain vrf1", "0.0.0.0:22, 192.0.2.5:22"} {
		e = closed(t)
		e.listening()
		e.top("ListenAddress " + strings.ReplaceAll(at, ", ", "\nListenAddress ") + "\n")
		e.byHand()
		toldNow(t, e.s)
		what, why := says(at)
		if n := e.plan(); n != 0 || e.told() != (told{force: what + ": " + why, only: true, closed: true}) || !e.has(ownLine) {
			t.Errorf("%s, read already: %d reloads, %+v", at, n, e.told())
		}
	}
	// Nor does an unfinished closing have sshd read it, but once it has, the
	// host is opened, and so it is when an opening is taken back, although
	// the gateway gets in. TestFirstLook and TestFinishOpening have the ones
	// where it doesn't.
	const both = "0.0.0.0:22, 192.0.2.5:22"
	for _, tc := range []struct {
		way  string
		read bool
		n    int
		left string
		says [2]told
	}{
		{wayClosing, false, 0, wayClosing, [2]told{{force: unsure + once + bindsOther[both] + whatToDo, closed: true}, {force: unsure + once + bindsOther[both] + whatToDo, closed: true}}},
		{wayClosing, true, 1, "", [2]told{{force: unsure + ": " + bindsOther[both]}, {force: bindsOther[both]}}},
		{wayOpening, false, 1, "", [2]told{{}, {force: bindsOther[both]}}},
		{wayOpening, true, 1, "", [2]told{{}, {force: bindsOther[both]}}},
	} {
		e := closed(t)
		e.listening()
		e.top("ListenAddress " + strings.ReplaceAll(both, ", ", "\nListenAddress ") + "\n")
		if tc.read {
			e.byHand()
			toldNow(t, e.s)
		}
		if err := e.s.setWay(tc.way); err != nil {
			t.Fatal(err)
		}
		for i, n := range []int{tc.n, 0} {
			got := e.plan()
			if got != n || e.told() != tc.says[i] || e.s.way() != tc.left || e.has(ownLine) != tc.says[i].closed {
				t.Errorf("%s, read %v, plan %d: %d reloads, way %q, lines %v, %+v", tc.way, tc.read, i+1, got, e.s.way(), e.has(ownLine), e.told())
			}
		}
	}
	e = closed(t)
	e.listening()
	// systemd's socket stays as it is.
	e.socketed(func() bool { return true })
	e.m.Link("socket:[700]", "/proc/101/fd/3")
	e.top("ListenAddress 192.0.2.5:22\n")
	if n := e.plan(); n != 1 || strings.Contains(e.told().force, leavesOut) {
		t.Errorf("a socket of systemd's: %d reloads, %+v", n, e.told())
	}
	// The host isn't closed with it either.
	o := closed(t)
	o.listening()
	o.p.Enforcement = planDirect
	o.plan()
	for _, at := range []string{"192.0.2.5:22", "127.0.0.1:22 rdomain vrf1", "0.0.0.0:22, 192.0.2.5:22"} {
		line := "ListenAddress " + strings.ReplaceAll(at, ", ", "\nListenAddress ") + "\n"
		o.top(line)
		o.note()
		if o.p.Enforcement = planDirect; o.plan() != 1 || o.told() != (told{}) {
			t.Errorf("%q on an open host: %+v", line, o.told())
		}
		o.p.Enforcement = planOnly
		_, why := says(at)
		if n := o.plan(); n != 0 || o.has(ownLine) || o.told() != (told{force: why}) {
			t.Errorf("%q: closed all the same: %d reloads, %+v, %q", line, n, o.told(), o.m.Read(SSHDDropIn))
		}
		o.cut(SSHDConfig, line)
	}
}

// TestReloadEditedLate: a line that is saved after the check, right before
// sshd is told, isn't read either, by any unit or for the signal.
func TestReloadEditedLate(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for _, how := range []string{"a unit", "a second unit", "the signal"} {
		for _, unchecked := range []bool{false, true} {
			e := closed(t)
			e.top("#x\n")
			done := false
			edit := func() {
				if !done {
					done = true
					e.top(shutsOut)
				}
			}
			switch how {
			case "the signal":
				e.m.RemoveAll("/usr/bin/systemctl")
				sys := e.s.sys.(HostSystem)
				e.s.sys = editsLate{sys, edit}
			default:
				e.m.Handle("systemctl", func(_ context.Context, _ io.Writer, args []string) error {
					if args[len(args)-1] == map[string]string{"a unit": "ssh.service", "a second unit": "sshd.service"}[how] && args[0] == "is-active" {
						edit()
					}
					return agenttest.ErrDefault
				})
			}
			n := e.reloads()
			e.s.unchecked = unchecked
			_, err := e.s.reloadHost(t.Context())
			told := e.reloads() - n
			switch {
			case !done:
				t.Errorf("%s: nothing was edited", how)
			case unchecked:
				if refused(err) || told == 0 {
					t.Errorf("%s, unchecked = %v, %d reloads", how, err, told)
				}
			case !refused(err) || !strings.Contains(err.Error(), errChanged.Error()) || told != map[string]int{"a second unit": 1}[how] || !e.s.unseen():
				t.Errorf("%s = %v, %d reloads, note %v", how, err, told, e.s.unseen())
			}
		}
	}
}

// editsLate edits a file when sshd is about to be signaled.
type editsLate struct {
	HostSystem
	edit func()
}

func (s editsLate) SignalIf(pid int, sig syscall.Signal, ok func() bool) error {
	s.edit()
	return s.HostSystem.SignalIf(pid, sig, ok)
}

// TestPlanOthersNames: a closed host whose files have the names of another
// host, as one that was enrolled as a new one, takes its own with one plan,
// or once nothing else is wrong.
func TestPlanOthersNames(t *testing.T) {
	t.Parallel()
	e := planClosed(t, testName)
	others := func() {
		e.edit(func() { e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), ":h1:", ":h2:", 1)) })
	}
	own := func() bool { return e.has(namesLine) && !e.has(":h2:") }
	for name, set := range map[string]func(){
		"unread":              func() {},
		"the note":            e.note,
		"no trust":            func() { e.cut(SSHDDropIn, hostDirective) },
		"an interrupted edit": e.interrupted,
		"a new state folder": func() {
			e.byHand()
			for _, f := range []string{sshdToldName, sshdSeenName} {
				if err := os.Remove(filepath.Join(e.s.stateDir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					t.Fatal(err)
				}
			}
		},
	} {
		others()
		set()
		if n := e.plan(); n != 1 || !own() {
			t.Errorf("%s: %d reloads, left %q", name, n, e.m.Read(SSHDDropIn))
		}
		e.inForce(name)
	}
	others()
	e.top(letsIn)
	if e.refuses(saysOpen); !own() {
		t.Errorf("an opener: left %q", e.m.Read(SSHDDropIn))
	}
	e.cut(SSHDConfig, letsIn)
	e.mended("without the opener")
	// A host that can't have names loses the other's.
	others()
	e.m.RemoveAll(nameProgram)
	if n := e.plan(); n != 1 || e.has(nameSetting) {
		t.Errorf("no %s: %d reloads, left %q", nameProgram, n, e.m.Read(SSHDDropIn))
	}
	e.inForce("without names")
}

// TestPlanNamesShadowed: while a setting before it keeps another host's
// command out of use, a closed host waits until sshd has read its settings.
// The numbers are those of three plans before keepsClosed was there.
func TestPlanNamesShadowed(t *testing.T) {
	t.Parallel()
	hosts := closedHosts(t, testName)
	opener := func(e *planned) { e.top(letsIn) }
	noProgram := func(e *planned) { e.m.RemoveAll(nameProgram) }
	for name, tc := range map[string]struct {
		set             []func(e *planned)
		writes, reloads int
		openWrites      int
		openReloads     int
	}{
		"another's":                {nil, 0, 1, 0, 0},
		"unread":                   {[]func(*planned){opener}, 0, 0, 0, 0},
		"without a name":           {[]func(*planned){func(e *planned) { e.p.CertificateName = nil }}, 1, 1, 1, 1},
		"can't have names":         {[]func(*planned){noProgram}, 1, 2, 1, 1},
		"can't have names, unread": {[]func(*planned){noProgram, opener}, 0, 0, 1, 1},
		"users may bind the port":  {[]func(*planned){func(e *planned) { e.m.Write(portStartFile, "0\n") }}, 0, 0, 0, 0},
	} {
		for _, closed := range []bool{true, false} {
			e, wantWrites, wantReloads := hosts(t), tc.writes, tc.reloads
			if !closed {
				wantWrites, wantReloads = tc.openWrites, tc.openReloads
				e.p.Enforcement = gen.AgentHostPlanEnforcementDirectAllowed
				e.plan()
			}
			e.edit(func() { e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), ":h1:", ":h2:", 1)) })
			e.top(nameSetting + " none\n")
			for _, set := range tc.set {
				set(e)
			}
			writes := 0
			e.a.boot.steps.sys = racing{System: e.s.sys, edit: func() { writes++ }}
			if reloads := e.plan() + e.plan() + e.plan(); writes > wantWrites || reloads > wantReloads {
				t.Errorf("%s, closed %v: %d writes and %d reloads, not %d and %d", name, closed, writes, reloads, wantWrites, wantReloads)
			}
		}
	}
	// Without a program for them, the names go once, whatever wins over them.
	for _, closed := range []bool{true, false} {
		e, reloads := hosts(t), []int{0, 0}
		if !closed {
			e.p.Enforcement, reloads[0] = gen.AgentHostPlanEnforcementDirectAllowed, 1
			e.plan()
		}
		noProgram(e)
		startedWith("/bin/echo tidepool:host:h2:%u")(e)
		e.others()
		want, writes := strings.Replace(e.m.Read(SSHDDropIn), strings.Replace(namesLine, ":h1:", ":h2:", 1), "", 1), e.counted()
		for i, wrote := range []int{1, 0} {
			if n, w := e.plan(), writes(); n != reloads[i] || w != wrote || e.m.Read(SSHDDropIn) != want {
				t.Errorf("option, closed %v, plan %d: %d reloads, %d writes, left %q", closed, i, n, w, e.m.Read(SSHDDropIn))
			}
		}
	}
	// The host's own command waits as well.
	e := hosts(t)
	e.top(letsIn)
	e.m.RemoveAll(nameProgram)
	if n := e.plan(); n != 0 || !e.has(namesLine) {
		t.Errorf("its own: %d reloads, left %q", n, e.m.Read(SSHDDropIn))
	}
}

// TestRefusalFits: what to do is in what the control server keeps, however
// long the reason, and the end of the reason too.
func TestRefusalFits(t *testing.T) {
	t.Parallel()
	const kept, end = 1024, "do it by hand after the switch, once sshd -t takes them and they let you and the gateway in"
	why := errors.New("sshd has allowusers " + strings.Repeat("sömebody ", 200) + "which leaves no login")
	for _, err := range []error{refusal(why, nil), refusal(nil, &openError{why.Error()}), refusal(nil, why), refusal(nil, errNoSSHD)} {
		if got := err.Error(); len(got) > kept || !strings.HasSuffix(got, end) || !utf8.ValidString(got) || !strings.Contains(got, saysRead) ||
			!errors.Is(err, errNoSSHD) && !strings.Contains(got, " ... ") || !errors.Is(err, errNoSSHD) && !strings.Contains(got, "which leaves no login. sshd has read") {
			t.Errorf("%d bytes: %s", len(got), got)
		}
	}
	// Every list that may be why has its name in it.
	long := strings.Repeat(" somebody-else", 60)
	s, _ := trusting(t, "")
	barred, err := s.barred(t.Context(), map[string]string{"allowusers": "a" + long, "denyusers": "root@local.example" + long, "allowgroups": "b" + long, "denygroups": "*"})
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range loginLists {
		if got := refusal(errors.New("sshd has "+barred), nil).Error(); !strings.Contains(got, l+" ") || len(got) > kept || !strings.Contains(got, "write 127.0.0.1 instead") {
			t.Errorf("%s: %q", l, got)
		}
	}
	// The edit that is refused for the same reason doesn't say it again.
	e := planClosed(t, "")
	e.cut(SSHDDropIn, ownLine)
	e.top("AllowUsers" + strings.Repeat(" somebody-else", 60) + "\n")
	e.plan()
	if got := e.told().force; len(got) > kept || !strings.HasSuffix(got, end) || strings.Count(got, "sshd has allowusers") != 1 {
		t.Errorf("said %q", got)
	}
}

// leftTold is what an agent leaves that was killed right after it told sshd
// to reload, and with stuck something that the next one can't remove.
func leftTold(t *testing.T, s steps, stuck bool) {
	t.Helper()
	if err := s.noteTold(sshdToldNote{Settings: s.settingsStamp(), Sockets: s.listeningSockets(), Told: s.listeningSockets()}); err != nil {
		t.Fatal(err)
	}
	if stuck {
		for _, f := range []string{sshdUntoldName, sshdConfigured} {
			if err := os.MkdirAll(filepath.Join(s.stateDir, f, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestRestartKeepsClosed: an agent that starts on a closed host leaves its
// sshd to the plans, whatever the agent before it left, and never tells it
// to read settings unchecked as a server's is.
func TestRestartKeepsClosed(t *testing.T) {
	t.Parallel()
	for _, stuck := range []bool{false, true} {
		e := planClosed(t, "")
		e.top(letsIn)
		leftTold(t, e.s, stuck)
		b, err := json.Marshal(e.p)
		if err != nil {
			t.Fatal(err)
		}
		e.setPlan(http.StatusOK, string(b))
		a := e.newHostAgent(t, e.s.stateDir, "web1", e.a.boot.steps.sys)
		a.dialSSHD = e.a.dialSSHD
		// It is enrolled, and the new token isn't for it.
		a.enroll.FixedToken = true
		checks := func() (n int) {
			for _, c := range e.m.Ran() {
				if strings.HasPrefix(c, "sshd -T") {
					n++
				}
			}
			return n
		}
		n, was := e.reloads(), checks()
		// over waits for a plan and its end, so that the clock moves on, and
		// sshd's settings change, only between plans.
		over := func(what string) {
			t.Helper()
			eventually(t, what, func() bool { return checks() > was && a.hostSettings.TryLock() })
			defer a.hostSettings.Unlock()
			was = checks()
		}
		run(t, a)
		over("the first plan")
		for range 3 {
			e.clock.Advance(planEvery)
			over("another plan")
		}
		if e.reloads() != n || len(e.m.Offers(sshdPort)) != 1 {
			t.Errorf("stuck %v: %d reloads, sshd offers %q", stuck, e.reloads()-n, e.m.Offers(sshdPort))
		}
		e.cut(SSHDConfig, letsIn)
		for _, what := range []string{"the plan that reloads", "the plan after it"} {
			e.clock.Advance(planEvery)
			over(what)
			if got := e.reloads() - n; got != 1 || !e.s.loaded() || e.s.unseen() || e.s.unanswered() {
				t.Errorf("stuck %v, %s: %d reloads, read %v, not seen %v, unanswered %v", stuck, what, got, e.s.loaded(), e.s.unseen(), e.s.unanswered())
			}
		}
	}
}

// TestRestartTellsServer: a server's agent goes on telling sshd, once it can
// read whose agent it is.
func TestRestartTellsServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	m.Write("/proc/1/comm", "init\n")
	m.Write("/etc/init.d/sshd", "")
	m.RemoveAll("/usr/bin/systemctl")
	m.SSHD(sshdPort)
	dir := t.TempDir()
	a := e.newAgentOn(t, dir, HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill})
	leftTold(t, a.sshd.steps, false)
	unreadable := filepath.Join(dir, identityFile)
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatal(err)
	}
	untold := func() bool { _, err := os.Stat(filepath.Join(dir, sshdUntoldName)); return err == nil }
	run(t, a)
	eventually(t, "a try", func() bool { return strings.Contains(e.agentLg.String(), "reading the identity") })
	if untold() {
		t.Error("told an sshd that may be a host's")
	}
	if err := os.Remove(unreadable); err != nil {
		t.Fatal(err)
	}
	e.advanceUntil(t, "the note", sshdCheckEvery, untold)
	// The one that was told starts over.
	m.Reread()
	e.advanceUntil(t, "the end of it", planEvery, func() bool { return !untold() })
}

// TestPlanAlreadyOut: the agent doesn't recover a host whose sshd has read
// what keeps the gateway out by having it read what it may not: that is
// for an admin, who may open the host.
func TestPlanAlreadyOut(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for _, way := range []string{"", wayClosing} {
		for _, first := range []string{shutsOut, "trust"} {
			for _, then := range []string{letsIn, matchLine} {
				e := closed(t)
				if way != "" {
					e.closing()
				}
				if first == "trust" {
					e.cut(SSHDDropIn, hostDirective)
					e.byHand()
				} else {
					e.top(first)
					e.byHand()
					e.note()
					e.cut(SSHDConfig, first)
				}
				why := saysOpen
				if e.edit(func() { e.m.Write(SSHDConfig, e.m.Read(SSHDConfig)+then) }); then == matchLine {
					why = saysUnsure + "a Match block"
				} else {
					e.top(then)
				}
				if e.refuses(why); e.s.way() != way {
					t.Errorf("%q, %q, %q: way %q", way, first, then, e.s.way())
				}
				e.p.Enforcement = planDirect
				if n := e.plan(); n == 0 || e.told() != (told{}) || e.s.way() != "" {
					t.Errorf("%q, %q, %q: direct_allowed: %d reloads, %+v", way, first, then, n, e.told())
				}
			}
		}
	}
}

// TestReloadKeepsClosed: what the agent can't find out is no yes.
func TestReloadKeepsClosed(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	dir := func(m *agenttest.Machine, p string) { m.RemoveAll(p); m.Write(p+"/x", "") }
	for name, tc := range map[string]struct {
		set func(e *planned)
		why string
	}{
		"a Match block": {func(e *planned) { e.m.Write(SSHDConfig, e.m.Read(SSHDConfig)+matchLine) }, "a Match block"},
		"sshd -T fails": {func(e *planned) {
			e.m.Handle("sshd", func(_ context.Context, _ io.Writer, args []string) error {
				if slices.Contains(args, "-T") {
					return errors.New("no answer")
				}
				return agenttest.ErrDefault
			})
		}, "no answer"},
		"keys":     {func(e *planned) { dir(e.m, SSHCAFile) }, "is a directory"},
		"no keys":  {func(e *planned) { e.m.RemoveAll(SSHCAFile) }, "no such file"},
		"settings": {func(e *planned) { dir(e.m, SSHDDropIn) }, "is a directory"},
		"no sshd":  {func(e *planned) { e.m.Exit(101) }, "sees no sshd"},
		"an edit": {func(e *planned) {
			done := false
			e.m.Handle("sshd", func(ctx context.Context, out io.Writer, args []string) error {
				if done || !slices.Contains(args, "-T") {
					return agenttest.ErrDefault
				}
				done = true
				err := e.m.Run(ctx, out, "sshd", args...)
				e.top(shutsOut)
				return err
			})
		}, "they changed while the agent checked them"},
	} {
		e := closed(t)
		e.top("#x\n")
		tc.set(e)
		n := e.reloads()
		if _, err := e.s.reloadHost(t.Context()); !refused(err) || !errors.Is(err, errUnseen) || !strings.Contains(err.Error(), saysUnsure) || !strings.Contains(err.Error(), tc.why) || e.reloads() != n || !e.s.unseen() {
			t.Errorf("%s = %v, %d reloads, note %v", name, err, e.reloads()-n, e.s.unseen())
		}
	}
	e := closed(t)
	e.top("#x\n")
	ctx, stop := context.WithCancel(t.Context())
	stop()
	if _, err := e.s.reloadHost(ctx); !errors.Is(err, context.Canceled) || refused(err) || e.s.unseen() {
		t.Errorf("cut short = %v, note %v", err, e.s.unseen())
	}
}

// TestLeavingUnchecked: a host that is deregistered gets the agent's
// settings out of sshd's, also when what is left keeps it closed.
func TestLeavingUnchecked(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	for name, whole := range map[string]bool{"whole": true, "no last line": false} {
		for _, line := range []string{shutsOut, letsIn} {
			e := closed(t)
			if !whole {
				e.m.Write(SSHDConfig, sshdBlockBegin+"\n"+hostDirective+onlyDirectives+e.m.Read(SSHDConfig))
			}
			e.note()
			e.top(line)
			n := e.reloads()
			did, shut := e.a.cleanUp(t.Context(), "web1", false, enroll.Cleanup{}, func(enroll.Cleanup) {})
			if isThere(e.m, SSHDDropIn) || shut == whole || e.reloads() == n || whole && len(did.Left) != 0 {
				t.Errorf("%s, %q: shut %v, %d reloads, %+v", name, line, shut, e.reloads()-n, did)
			}
			if whole {
				continue
			}
			if e.s.unseen() || len(did.Left) != 2 || !strings.Contains(did.Left[1], "can't tell which are its own") || strings.Contains(fmt.Sprint(did.Left), errNotRead.Error()) {
				t.Errorf("%s, %q: note %v, left %q", name, line, e.s.unseen(), did.Left)
			}
		}
	}
}

// TestLeaveNamesChecked: an agent about to be replaced checks as its plans
// do.
func TestLeaveNamesChecked(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, testName)
	leave := func(e *planned) error {
		b, err := json.Marshal(e.p)
		if err != nil {
			t.Fatal(err)
		}
		e.setPlan(http.StatusOK, string(b))
		return e.a.leaveNames(t.Context(), e.id)
	}
	e := closed(t)
	e.edit(func() {
		e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), nameUserSetting, directLine+nameUserSetting, 1))
	})
	e.top(shutsOut)
	if err := leave(e); !refused(err) || e.has(directSetting) {
		t.Errorf("the direct logins' line = %v, %q", err, e.m.Read(SSHDDropIn))
	}
	if err := leave(e); err != nil {
		t.Errorf("again = %v", err)
	}
	// The host's own command stays, so there is nothing to refuse.
	e.cut(SSHDConfig, shutsOut)
	e.edit(func() {
		e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), nameUserSetting, directLine+nameUserSetting, 1))
	})
	if err := leave(e); err != nil || e.has(directSetting) || !e.has(namesLine) || !e.s.loaded() {
		t.Errorf("without that setting = %v, %q", err, e.m.Read(SSHDDropIn))
	}
	for mode, want := range map[gen.AgentHostPlanLoginMode]bool{"created": true, "both": false} {
		e := closed(t)
		e.top("AllowUsers root\n")
		e.p.CertificateName, e.p.LoginMode = nil, mode
		if err := leave(e); refused(err) != want || e.has(nameSetting) {
			t.Errorf("%s = %v, %q", mode, err, e.m.Read(SSHDDropIn))
		}
	}
}

// TestPlanPenaltiesRefused: beside a refusal, the warning of sshd's
// penalties doesn't have an admin reload sshd before the setting is fixed.
func TestPlanPenaltiesRefused(t *testing.T) {
	t.Parallel()
	e := planClosed(t, "")
	e.m.Knows = knowsList
	warns := func(what string, want ...string) {
		t.Helper()
		e.plan()
		all := e.w.of(tunnel.MessageHostTrust)
		var m gen.AgentHostTrustMessage
		if err := json.Unmarshal([]byte(all[len(all)-1]), &m); err != nil {
			t.Fatal(err)
		}
		for _, w := range append(want, "fix what gateway_only's error says, if it has one, "+byHandFirst+"reload sshd") {
			if !strings.Contains(m.Warning, w) {
				t.Errorf("%s: warned %q, not %q", what, m.Warning, w)
			}
		}
		if got := e.told(); !strings.Contains(got.force, saysOut) {
			t.Errorf("%s: %+v", what, got)
		}
	}
	e.top(shutsOut)
	warns("no list", "put this line at the top of")
	e.top(ownList + "10.0.0.0/8\n")
	warns("its own list", "add "+loopbackExempt+" to it")
	e.cut(SSHDConfig, ownList+"10.0.0.0/8\n")
	e.top(ownList + loopbackExempt + "\n")
	warns("unread", exemptUnread)
}
