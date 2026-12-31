package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// others has the files name another host, as from an earlier registration.
func (e *planned) others() {
	e.edit(func() { e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), ":h1:", ":h2:", 1)) })
}

// direct adds the line for direct logins to the names.
func (e *planned) direct() {
	user := nameUserSetting + " " + nameUser + "\n"
	e.edit(func() { e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), user, user+directLine, 1)) })
}

// counted has writes be how often the agent changed a file of sshd's since
// it was asked last.
func (e *planned) counted() (writes func() int) {
	n := 0
	e.a.boot.steps.sys = racing{System: e.s.sys, edit: func() { n++ }}
	return func() int { was := n; n = 0; return was }
}

// startedWith has the running sshd have an option for the names.
func startedWith(command string) func(e *planned) {
	return func(e *planned) {
		e.m.Write("/proc/101/cmdline", "/usr/sbin/sshd\x00-D\x00-oAuthorizedPrincipalsCommand="+command+"\x00")
	}
}

// later is a clock that goes ahead by some time.
type later struct {
	clock.Clock
	by *time.Duration
}

func (l later) Now() time.Time { return l.Clock.Now().Add(*l.by) }

// restarted has another agent go on with the host.
func (e *planned) restarted() {
	was := e.a
	e.a = e.newAgentOn(e.t, e.s.stateDir, was.boot.steps.sys)
	e.a.enroll, e.a.clock, e.a.dialSSHD = was.enroll, was.clock, was.dialSSHD
	e.a.out.use(e.w)
}

// takeOut is what errors ask for with another host's lines.
func takeOut(in string) string {
	return `take out "AuthorizedPrincipalsCommand /bin/echo tidepool:host:h2:%u" in ` + in +
		`, with "AuthorizedPrincipalsCommandUser nobody" unless another command needs it, or if certificate_names is host, put this host's there`
}

// TestPlanOthersNamesUnsafe: where the agent can't have sshd reload, another
// host's lines stay, and the errors say which to take out, until the admin
// did. The line for direct logins goes with the first plan.
func TestPlanOthersNamesUnsafe(t *testing.T) {
	t.Parallel()
	hosts := closedHosts(t, testName)
	h2 := strings.Replace(namesLine, ":h1:", ":h2:", 1)
	for name, tc := range map[string]struct {
		set    func(e *planned)
		block  bool
		direct *gen.AgentHostDirectPlan
	}{
		"a port of anybody's": {func(e *planned) { e.m.Write(portStartFile, "0\n") }, false, nil},
		"two sshds": {func(e *planned) { e.m.RemoveAll("/usr/bin/systemctl"); e.m.SSHD(sshdPort) }, true,
			&gen.AgentHostDirectPlan{Enabled: true, Revision: 1, Logins: []gen.AgentHostDirectLogin{}}},
	} {
		for _, closed := range []bool{true, false} {
			e, want, first := hosts(t), takeOut(SSHDDropIn), 1
			if !closed {
				first = 0
				e.p.Enforcement = gen.AgentHostPlanEnforcementDirectAllowed
				e.plan()
			}
			tc.set(e)
			e.others()
			if closed {
				e.p.Direct = tc.direct
				e.direct()
			}
			if tc.block {
				// An Include that was added later has sshd read both.
				want = takeOut(SSHDConfig + " and " + SSHDDropIn)
				e.edit(func() {
					e.m.Write(SSHDConfig, sshdBlockBegin+"\n"+hostDirective+h2+sshdBlockEnd+"\n"+e.m.Read(SSHDConfig))
				})
			}
			writes := e.counted()
			for i, wrote := range []int{first, 0, 0, 0} {
				if i == 2 {
					e.byHand() // This alone doesn't help.
				}
				n, got := e.plan(), e.told()
				if w := writes(); n != 0 || w != wrote || !e.has(h2) || e.has(directLine) || got.trust != "" || got.only {
					t.Errorf("%s, closed %v, plan %d: %d reloads, %d writes, left %q, %+v", name, closed, i, n, w, e.m.Read(SSHDDropIn), got)
				}
				if said := e.a.namesSaid; !strings.Contains(said, want+". After that, "+byHandFirst+"reload sshd by hand. Before that, a reload or restart keeps the gateway out") {
					t.Errorf("%s, closed %v, plan %d: said %q", name, closed, i, said)
				}
				if strings.Contains(got.force, want) != closed {
					t.Errorf("%s, closed %v, plan %d: %q", name, closed, i, got.force)
				}
			}
			e.cut(SSHDDropIn, h2)
			e.cut(SSHDConfig, h2)
			e.plan()
			if got := e.told(); strings.Contains(got.force+e.a.namesSaid, ":h2:") || closed && !strings.Contains(got.force, byHandFirst) {
				t.Errorf("%s, closed %v, taken out: %+v, said %q", name, closed, got, e.a.namesSaid)
			}
			e.byHand()
			if n := e.plan() + e.plan(); n != 0 || writes() != 0 || e.told().force != "" || e.told().only != closed || strings.Contains(e.a.namesSaid, "take out") {
				t.Errorf("%s, closed %v, read: %d reloads, %+v, said %q", name, closed, n, e.told(), e.a.namesSaid)
			}
		}
	}
	// On an open host, taking out the line for direct logins is a change that
	// sshd may not have read, which asks for a reload by hand, too.
	e := hosts(t)
	e.p.Enforcement = gen.AgentHostPlanEnforcementDirectAllowed
	e.plan()
	e.m.Write(portStartFile, "0\n")
	e.others()
	e.direct()
	problem := ""
	e.names = func(b gen.AgentHostNames) (bool, error) {
		if b.Problem != nil {
			problem = *b.Problem
		}
		return false, nil
	}
	e.plan()
	if e.plan(); !e.has(h2) || e.has(directLine) || !strings.HasPrefix(problem, "sshd doesn't follow the SSH CA's keys: sshd's settings let in only") || !strings.Contains(problem, takeOut(SSHDDropIn)) || !strings.Contains(problem, byHandFirst) {
		t.Errorf("unconfirmed: %q", problem)
	}
}

// TestOthersErrorFits: what to take out is in what the control server keeps,
// 1024 bytes, with ids as long as Tidepool's. With the lines of two other
// hosts, only the names' error has them all.
func TestOthersErrorFits(t *testing.T) {
	t.Parallel()
	s, m, _ := namingHost(t, included)
	id := func(c string) string { return "tidepool:host:" + strings.Repeat(c, 26) + ":" }
	lines := func(c string) string { return nameDirectives(nameCommand(id(c))) }
	conf := map[string]string{"authorizedprincipalscommand": nameCommand(id("a"))}
	m.Write(SSHDConfig, sshdBlockBegin+"\n"+lines("a")+directLine+sshdBlockEnd+"\n"+m.Read(SSHDConfig))
	for _, second := range []string{"a", "b"} {
		m.Write(SSHDDropIn, hostDirective+lines(second))
		err := s.othersError(conf, nil)
		if err == nil {
			t.Fatal("no error")
		}
		advice, kept := cantReload+s.othersAdvice(conf, nil), refusal(err, nil).Error()
		if len(advice) > 1024 || !strings.Contains(advice, id("a")) || !strings.Contains(advice, id(second)) || second == "a" && !strings.Contains(kept, err.Error()) {
			t.Errorf("%s: %d bytes: %s\n%s", second, len(advice), advice, kept)
		}
	}
	// So is what to do before a none is removed, with both hosts' lines.
	conf["authorizedprincipalscommand"] = "none"
	hidden := s.hiddenLines(conf, nil)
	if !strings.Contains(hidden, id("a")) || !strings.Contains(hidden, id("b")) {
		t.Errorf("behind none: %q", hidden)
	}
	for _, text := range []string{cantReload + s.othersAdvice(conf, nil), errUnread.Error() + "; " + hidden,
		"sshd doesn't follow the SSH CA's keys: " + hidden + "; " + errUnseen.Error()} {
		if !strings.Contains(text[:min(len(text), 1024)], hidden) {
			t.Errorf("behind none, cut: %s", text)
		}
	}
	conf["authorizedprincipalscommand"] = nameCommand(id("a"))
	// This host's lines stay, also in the other file.
	m.Write(SSHDDropIn, hostDirective+namesLine)
	if err := s.othersError(conf, nil); err == nil || strings.Contains(err.Error(), SSHDDropIn) || !strings.Contains(err.Error(), SSHDConfig) {
		t.Errorf("one file: %v", err)
	}
}

// TestPlanOthersNamesSpaced: sshd says a command with the spaces it has in
// the file. Another host's is replaced all the same, or named as it is there.
func TestPlanOthersNamesSpaced(t *testing.T) {
	t.Parallel()
	hosts := closedHosts(t, testName)
	for _, line := range []string{"AuthorizedPrincipalsCommand /bin/echo  tidepool:host:h2:%u", "authorizedprincipalscommand\t/bin/echo\ttidepool:host:h2:%u"} {
		for _, closed := range []bool{true, false} {
			for _, unsafe := range []bool{true, false} {
				e := hosts(t)
				if !closed {
					e.p.Enforcement = gen.AgentHostPlanEnforcementDirectAllowed
					e.plan()
				}
				if unsafe {
					e.m.Write(portStartFile, "0\n")
				}
				e.edit(func() {
					e.m.Write(SSHDDropIn, strings.Replace(e.m.Read(SSHDDropIn), nameSetting+" "+nameCommand(testName), line, 1))
				})
				e.plan()
				switch said := e.a.namesSaid; {
				case unsafe && (!e.has(line) || !strings.Contains(said, `take out "`+line+`" in `+SSHDDropIn) || strings.Contains(e.told().force, `take out "`+line+`" in `) != closed):
					t.Errorf("%q, closed %v: said %q, %+v", line, closed, said, e.told())
				case !unsafe && (!e.has(namesLine) || e.has(":h2:") || said != ""):
					t.Errorf("%q, closed %v: left %q, said %q", line, closed, e.m.Read(SSHDDropIn), said)
				}
			}
		}
	}
}

// TestPlanOthersBehindNone: where the agent can't have sshd reload, it says
// that another host's lines go before a none that hides them.
func TestPlanOthersBehindNone(t *testing.T) {
	t.Parallel()
	const none = nameSetting + " none\n"
	want := "; before you remove any AuthorizedPrincipalsCommand none, " + takeOut(SSHDDropIn) + ": they would keep the gateway out"
	hosts := closedHosts(t, testName)
	for _, closed := range []bool{true, false} {
		e := hosts(t)
		if !closed {
			e.p.Enforcement = gen.AgentHostPlanEnforcementDirectAllowed
			e.plan()
		}
		e.m.Write(portStartFile, "0\n")
		e.others()
		e.top(none)
		first := cantReload
		if closed {
			first = errUnread.Error()
		}
		if e.plan(); e.a.namesSaid != first+want {
			t.Errorf("closed %v, unread: said %q", closed, e.a.namesSaid)
		}
		e.byHand()
		if e.plan(); e.a.namesSaid != cantReload+want {
			t.Errorf("closed %v, read: said %q", closed, e.a.namesSaid)
		}
		if closed {
			continue
		}
		e.note()
		problem := ""
		e.names = func(b gen.AgentHostNames) (bool, error) {
			problem = *b.Problem
			return false, nil
		}
		if e.plan(); !strings.HasPrefix(problem, "sshd doesn't follow the SSH CA's keys"+strings.Replace(want, ";", ":", 1)+"; ") {
			t.Errorf("unconfirmed: %q", problem)
		}
	}
	// An option for none is what has to go then, after them.
	s, m, _ := namingHost(t, included)
	m.Write(SSHDDropIn, hostDirective+strings.Replace(namesLine, ":h1:", ":h2:", 1))
	if got := s.hiddenLines(map[string]string{"authorizedprincipalscommand": "none"}, []string{"-o", nameSetting + "=none"}); got != s.outranked(errNamesOption).Error() || !strings.Contains(got, ":h2:") {
		t.Errorf("an option: %q", got)
	}
}

// TestPlanNamesOutranked: while another setting or an option wins over the
// agent's, it doesn't write its lines and take them back at every plan.
func TestPlanNamesOutranked(t *testing.T) {
	t.Parallel()
	const none = nameSetting + " none\n"
	first := func(e *planned) { e.top(none) }
	noLine := func(e *planned) { e.cut(SSHDDropIn, namesLine) }
	option := startedWith("/bin/echo tidepool:host:h2:%u")
	before := ". Before that, " + takeOut(SSHDDropIn) + ": they would keep the gateway out"
	hosts := closedHosts(t, testName)
	for name, tc := range map[string]struct {
		set        []func(e *planned)
		writes     [3]int // of the closed host; an open one tries with the first plan
		reloads    [3]int // of the closed one; the first is for what was changed
		openWrites [3]int
		says       string
	}{
		"none before, another's":    {[]func(*planned){(*planned).others, first}, [3]int{}, [3]int{1}, [3]int{}, errNamesUnused.Error() + before},
		"none before, no line":      {[]func(*planned){noLine, first}, [3]int{0, 2}, [3]int{1, 1}, [3]int{2}, errNamesUnused.Error()},
		"an option, another's file": {[]func(*planned){option, (*planned).others}, [3]int{}, [3]int{}, [3]int{}, errNamesOption.Error() + before},
		"an option, no line":        {[]func(*planned){option, noLine}, [3]int{}, [3]int{}, [3]int{}, errNamesOption.Error()},
	} {
		for _, closed := range []bool{true, false} {
			e, wantWrites, wantReloads := hosts(t), tc.writes, tc.reloads
			if !closed {
				e.p.Enforcement, wantWrites, wantReloads = gen.AgentHostPlanEnforcementDirectAllowed, tc.openWrites, [3]int{}
				e.plan()
			}
			for _, set := range tc.set {
				set(e)
			}
			file, writes := e.m.Read(SSHDDropIn), e.counted()
			for i := range 3 {
				if n, w := e.plan(), writes(); n != wantReloads[i] || w != wantWrites[i] || e.m.Read(SSHDDropIn) != file {
					t.Errorf("%s, closed %v, plan %d: %d reloads, %d writes, left %q", name, closed, i, n, w, e.m.Read(SSHDDropIn))
				}
			}
			if e.a.namesSaid != tc.says {
				t.Errorf("%s, closed %v: said %q", name, closed, e.a.namesSaid)
			}
			if closed && strings.HasPrefix(tc.says, errNamesOption.Error()) && !strings.Contains(e.told().force, tc.says) {
				t.Errorf("%s: %q", name, e.told().force)
			}
		}
	}
	// The block of sshd_config moves to the top, before a none.
	e := hosts(t)
	e.edit(func() {
		b := sshdBlockBegin + "\n" + strings.Replace(e.m.Read(SSHDDropIn), ":h1:", ":h2:", 1) + sshdBlockEnd + "\n"
		e.m.RemoveAll(SSHDDropIn)
		e.m.Write(SSHDConfig, none+b)
	})
	e.plan()
	if e.plan(); !strings.Contains(e.m.Read(SSHDConfig), namesLine) || e.a.namesSaid != "" {
		t.Errorf("a block after none: left %q, said %q", e.m.Read(SSHDConfig), e.a.namesSaid)
	}
}

// TestPlanNamesAgain: a try that sshd didn't use the names with counts for an
// hour, unless something changes or the agent starts again.
func TestPlanNamesAgain(t *testing.T) {
	t.Parallel()
	const none = nameSetting + " none\n"
	e, by := closedHosts(t, testName)(t), time.Duration(0)
	e.p.Enforcement = gen.AgentHostPlanEnforcementDirectAllowed
	e.a.clock = later{e.a.clock, &by}
	e.plan()
	e.cut(SSHDDropIn, namesLine)
	e.top(none)
	writes := e.counted()
	// The skipped plans don't make the hour start over.
	for i, step := range []struct {
		do   func()
		want int
	}{
		{func() {}, 2},
		{func() { by += namesRetry / 2 }, 0},
		{func() { by += namesRetry / 2 }, 2},
		{func() {}, 0},
		{func() { e.top("#\n") }, 2},
		{func() {}, 0},
		{e.restarted, 2},
		{func() {}, 0},
	} {
		step.do()
		if e.plan(); writes() != step.want || e.has(namesLine) || e.a.namesSaid != errNamesUnused.Error() {
			t.Errorf("step %d: not %d writes, left %q, said %q", i, step.want, e.m.Read(SSHDDropIn), e.a.namesSaid)
		}
	}
	// An admin removes the none while the agent puts its file back.
	by += namesRetry
	n := 0
	e.a.boot.steps.sys = racing{System: e.s.sys, edit: func() {
		if n++; n == 2 {
			e.cut(SSHDConfig, none)
		}
	}}
	e.plan()
	if had := e.has(namesLine); had || n != 2 {
		t.Errorf("not put back: %d writes", n)
	}
	if e.plan(); !e.has(namesLine) || e.a.namesSaid != "" {
		t.Errorf("none gone: left %q, said %q", e.m.Read(SSHDDropIn), e.a.namesSaid)
	}
}

func TestNamesOption(t *testing.T) {
	t.Parallel()
	for line, want := range map[string]bool{
		"/usr/sbin/sshd\x00-oAuthorizedPrincipalsCommand=none\x00":                            true,
		"/usr/sbin/sshd\x00-o\x00AuthorizedPrincipalsCommand none\x00":                        true,
		"/usr/sbin/sshd\x00-Do=AuthorizedPrincipalsCommand=none\x00":                          true,
		"/usr/sbin/sshd\x00-o\x00 = authorizedprincipalscommand = none\x00":                   true,
		"/usr/sbin/sshd\x00-o\x00\t\"AuthorizedPrincipalsCommand\"\tnone\x00":                 true,
		"sshd: /usr/sbin/sshd -D -o =AuthorizedPrincipalsCommand none [listener] 0 of 10\x00": true,
		"sshd: /usr/sbin/sshd -o\\tAuthorizedPrincipalsCommand\\tnone [listener] 0 of 10\x00": true,
		"/usr/sbin/sshd\x00-o==AuthorizedPrincipalsCommand=none\x00":                          false,
		"/usr/sbin/sshd\x00-oAuthorizedPrincipalsCommandUser=nobody\x00":                      false,
		"/usr/sbin/sshd\x00-oBanner=AuthorizedPrincipalsCommand\x00":                          false,
	} {
		opts, ok := sshdOptions(line, "op46")
		if !ok || !asGiven(line, opts) || namesOption(opts) != want {
			t.Errorf("%q: %q, %v", line, opts, ok)
		}
	}
}
