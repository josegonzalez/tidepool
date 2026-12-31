package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/enroll"
)

// errorsOf is where a command that is given out prints its errors.
func errorsOf(out io.Writer) io.Writer {
	if a, ok := out.(apart); ok {
		return a.errs
	}
	return out
}

// answers has sshd -T warn of something, and name the addresses of its
// ListenAddress lines as -4 and -6 have it.
func (e *planned) answers(warning string) {
	e.m.Handle("sshd", families(e.m, warning))
}

func families(m *agenttest.Machine, warning string) func(context.Context, io.Writer, []string) error {
	asks := false
	return func(ctx context.Context, out io.Writer, args []string) error {
		if asks || len(args) == 0 || args[0] != "-T" {
			return agenttest.ErrDefault
		}
		_, _ = io.WriteString(errorsOf(out), warning)
		var b strings.Builder
		asks = true
		err := m.Run(ctx, &b, "sshd", args...)
		asks = false
		if err != nil {
			return err
		}
		var at []string
		for l := range strings.Lines(m.Read(SSHDConfig)) {
			if a, ok := strings.CutPrefix(l, "ListenAddress "); ok {
				at = append(at, strings.TrimSpace(a))
			}
		}
		named := len(at) > 0
		if !named {
			at = []string{"[::]:22", "0.0.0.0:22"}
		}
		text := ""
		four, six := slices.Contains(args, "-4"), slices.Contains(args, "-6")
		for _, a := range at {
			p, err := netip.ParseAddrPort(a)
			if four && err == nil {
				p = netip.AddrPortFrom(p.Addr().Unmap(), p.Port())
				a = p.String()
			}
			if err == nil && (four && !p.Addr().Is4() || six && p.Addr().Is4()) {
				if !named {
					continue
				}
				_, _ = io.WriteString(errorsOf(out), "bad addr or host: "+p.Addr().String()+" (Address family for hostname not supported)\r\n")
				return agenttest.ExitStatus(255)
			}
			text += "listenaddress " + a + "\n"
		}
		for l := range strings.Lines(b.String()) {
			// Only the first two, which the fake sshd always says.
			if l != "listenaddress [::]:22\n" && l != "listenaddress 0.0.0.0:22\n" {
				text += l
			}
		}
		_, err = io.WriteString(out, text)
		return err
	}
}

// startedAs has the sshd that runs show the command line.
func (e *planned) startedAs(line string) { e.m.Write("/proc/101/cmdline", line) }

const titleEnd = " [listener] 0 of 10-100 startups"

// TestPlanForged: neither what sshd says beside its settings nor a line
// break in an option counts as a setting.
func TestPlanForged(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	const elsewhere = "ListenAddress 192.0.2.5:22\n"
	const command = "AuthorizedPrincipalsCommand /bin/x\n"
	const cant = saysUnsure + "the agent can't tell which options the sshd on port 22 (pid 101) was started with"
	warns := func(line string) string {
		return "/d/a\n" + line + "\nb.conf line 1: Deprecated option RSAAuthentication\r\n"
	}
	for name, tc := range map[string]struct{ top, warning, line, why string }{
		"an address":          {elsewhere, warns("listenaddress 127.0.0.1:22"), "", "the gateway can't log in once sshd reads its settings, so it wasn't reloaded: sshd's settings have it listen on 192.0.2.5:22, which leaves out 127.0.0.1:22"},
		"a command":           {command, warns("authorizedprincipalscommand none"), "", "the gateway can't log in once sshd reads its settings, so it wasn't reloaded: sshd's AuthorizedPrincipalsFile or AuthorizedPrincipalsCommand decides"},
		"a password":          {letsIn, warns("passwordauthentication no"), "", saysOpen},
		"an option's address": {elsewhere, "", "/usr/sbin/sshd\x00-D\x00-o\x00ForceCommand=/x\nlistenaddress 127.0.0.1:22\x00", cant},
		"an option's command": {command, "", "/usr/sbin/sshd\x00-D\x00-oForceCommand=/x\nauthorizedprincipalscommand none\x00", cant},
		"a title's":           {elsewhere, "", `sshd: /usr/sbin/sshd -D -o ForceCommand=/x\nlistenaddress 127.0.0.1:22` + titleEnd, cant},
	} {
		t.Run(name, func(t *testing.T) {
			e := closed(t)
			e.answers(tc.warning)
			if tc.line != "" {
				e.startedAs(tc.line)
			}
			e.top(tc.top)
			e.refuses(tc.why)
		})
	}
	// An option in a title counts as sshd was given it.
	for option, why := range map[string]string{`DenyUsers=x\t*`: "the gateway can't log in once sshd reads its settings, so it wasn't reloaded: sshd has denyusers x\t*", `AllowUsers=corp\\ada`: "the gateway can't log in once sshd reads its settings, so it wasn't reloaded: sshd has allowusers corp\\ada"} {
		e := closed(t)
		e.answers("")
		e.startedAs("sshd: /usr/sbin/sshd -D -o " + option + titleEnd)
		e.top("#\n")
		e.refuses(why)
	}
	// A warning alone keeps nothing back.
	e := closed(t)
	e.answers("/etc/ssh/sshd_config line 1: Deprecated option UseLogin\r\n")
	e.top("UseLogin no\n")
	e.mended("a warning")
}

// TestPlanFamily: -4 and -6 count as sshd takes them.
func TestPlanFamily(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	const out = "the gateway can't log in once sshd reads its settings, so it wasn't reloaded: "
	const mapped = "ListenAddress 0.0.0.0:22\nListenAddress [::ffff:127.0.0.2]:22\n"
	const only6 = out + "sshd's settings have it listen on [::]:22, which leaves out 127.0.0.1:22"
	for name, tc := range map[string]struct{ line, top, why string }{
		"mapped":            {"sshd: /usr/sbin/sshd -D" + titleEnd, mapped, ""},
		"mapped, -4":        {"sshd: /usr/sbin/sshd -D -4" + titleEnd, mapped, "the agent can't tell whether the gateway can log in once sshd reads its settings, so it wasn't reloaded: sshd's settings have it listen on 0.0.0.0:22, 127.0.0.2:22, and it may open 127.0.0.2:22 first"},
		"-4":                {"sshd: /usr/sbin/sshd -D -4" + titleEnd, "#\n", ""},
		"-6":                {"sshd: /usr/sbin/sshd -D -6" + titleEnd, "#\n", only6},
		"-6, grouped":       {"/usr/sbin/sshd\x00-D6e\x00", "#\n", only6},
		"-4 and a password": {"sshd: /usr/sbin/sshd -D -4 -p 22" + titleEnd, letsIn, saysOpen + ", as from a setting before the agent's; remove that one"},
		"-o and a password": {"sshd: /usr/sbin/sshd -D -4 -o PidFile=none" + titleEnd, letsIn, saysOpen + ", as from a setting before the agent's, or from the options it was started with; remove that one"},
		"-6 and an address": {"/usr/sbin/sshd\x00-6D\x00", "ListenAddress 127.0.0.1:22\n", saysUnsure + "sshd can't show its settings, so the agent doesn't change them"},
	} {
		t.Run(name, func(t *testing.T) {
			e := closed(t)
			e.answers("")
			e.startedAs(tc.line)
			if e.top(tc.top); tc.why == "" {
				e.mended(name)
				return
			}
			e.refuses(tc.why)
		})
	}
}

// TestPlanOddOptions: options that the agent can't tell hold up neither the
// opening of a host nor its deregistration, and a closed one stays closed.
func TestPlanOddOptions(t *testing.T) {
	t.Parallel()
	closed := closedHosts(t, "")
	const cant = "the agent can't tell which options the sshd on port 22 (pid 101) was started with"
	for name, line := range map[string]string{
		"a line break": "/usr/sbin/sshd\x00-D\x00-o\x00ForceCommand=/x\nlistenaddress 127.0.0.1:22\x00",
		"-6":           "sshd: /usr/sbin/sshd -D -6" + titleEnd,
	} {
		odd := func(t *testing.T) *planned {
			e := closed(t)
			e.answers("")
			e.startedAs(line)
			return e
		}
		why := "sshd's settings have it listen on [::]:22, which leaves out 127.0.0.1:22, where the gateway's connections come in"
		if name != "-6" {
			why = cant
		}
		e := odd(t)
		if n := e.plan(); n != 0 || !e.has(ownLine) || !e.told().closed || !strings.Contains(e.told().force, why) {
			t.Errorf("%s, nothing unfinished: %d reloads, %+v", name, n, e.told())
		}
		e = odd(t)
		e.closing()
		if n := e.plan(); n != 1 || e.has(ownLine) || e.told().closed || !strings.Contains(e.told().force, why) || e.s.way() != "" {
			t.Errorf("%s, closing: %d reloads, %+v, %q", name, n, e.told(), e.s.way())
		}
		if n := e.plan(); n != 0 || e.has(ownLine) || e.told() != (told{force: why}) {
			t.Errorf("%s, open: %d reloads, %+v", name, n, e.told())
		}
		e = odd(t)
		e.p.Enforcement = planDirect
		if n := e.plan(); n == 0 || e.has(ownLine) || e.told() != (told{}) || e.s.way() != "" {
			t.Errorf("%s, direct_allowed: %d reloads, %+v, %q", name, n, e.told(), e.s.way())
		}
		e = odd(t)
		if err := e.s.setWay(wayOpening); err != nil {
			t.Fatal(err)
		}
		if n := e.plan(); n == 0 || e.has(ownLine) || e.told().closed || e.s.way() != "" {
			t.Errorf("%s, opening: %d reloads, %+v, %q", name, n, e.told(), e.s.way())
		}
		e = odd(t)
		n := e.reloads()
		if did, shut := e.a.cleanUp(t.Context(), "web1", false, enroll.Cleanup{}, func(enroll.Cleanup) {}); shut || len(did.Left) != 0 || e.reloads() == n || isThere(e.m, SSHDDropIn) {
			t.Errorf("%s, deregistering: shut %v, %+v", name, shut, did)
		}
	}
}

// TestShowSSHD: what sshd says beside its settings is only in the error,
// after them, cut to its end.
func TestShowSSHD(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	var failure error
	long := ""
	m.Handle("sshd", func(_ context.Context, out io.Writer, _ []string) error {
		_, _ = io.WriteString(errorsOf(out), long+"a warning\n")
		_, _ = io.WriteString(out, "port 22\n")
		return failure
	})
	if got, err := s.showSSHD(t.Context(), "sshd"); err != nil || got != "port 22\n" {
		t.Errorf("= %q, %v", got, err)
	}
	failure = agenttest.ExitStatus(255)
	for _, tc := range []struct{ long, want string }{
		{"", "port 22\na warning\n"},
		{strings.Repeat("x", maxStepOutput), strings.Repeat("x", maxStepOutput-10) + "a warning\n"},
	} {
		long = tc.long
		_, err := s.showSSHD(t.Context(), "sshd")
		oe, ok := errors.AsType[*outputError](err)
		if !ok || err.Error() != "sshd can't show its settings, so the agent doesn't change them: exit status 255" || oe.output != tc.want {
			t.Errorf("a failure = %v, %+v", err, oe)
		}
	}
}

// inTitle is text as sshd has it in its title (strnvis in vis.c of
// openbsd-compat, with VIS_CSTYLE, VIS_NL, VIS_TAB and VIS_OCTAL).
func inTitle(text string) string {
	out := ""
	for i := range len(text) {
		c := text[i]
		switch at := strings.IndexByte("\n\r\b\a\v\t\f", c); {
		case c == '\\':
			out += `\\`
		case c >= ' ' && c <= '~':
			out += string(rune(c))
		case at >= 0:
			out += `\` + "nrbavtf"[at:at+1]
		default:
			out += fmt.Sprintf(`\%03o`, c)
		}
	}
	return out
}

// TestAsGiven: an option in a title is told as sshd was given it.
func TestAsGiven(t *testing.T) {
	t.Parallel()
	const title, raw = "sshd: /usr/sbin/sshd", "/usr/sbin/sshd\x00-D\x00"
	for _, tc := range []struct {
		line, opt, want string
		ok              bool
	}{
		{title, `DenyUsers=a\troot`, "DenyUsers=a\troot", true}, {title, `AllowUsers=jos\303\251`, "AllowUsers=jos\u00e9", true},
		{title, `AllowUsers=corp\\ada`, `AllowUsers=corp\ada`, true}, {title, `Banner="/x y"`, `Banner="/x y"`, true},
		{title, `ForceCommand=echo \\"a\\"`, `ForceCommand=echo \"a\"`, true}, {title, `ForceCommand=printf a\\n`, `ForceCommand=printf a\n`, true},
		{title, `DenyUsers=root\n`, "", false}, {title, `Banner=/x\\\ny`, "", false},
		{title, `Banner=/x\`, "", false}, {title, `Banner=/x\30`, "", false}, {title, `Banner=/x\777`, "", false}, {title, `Banner=/x\q`, "", false},
		{raw, `ForceCommand=printf a\n\303`, `ForceCommand=printf a\n\303`, true}, {raw, "DenyUsers=a\troot", "DenyUsers=a\troot", true},
		{raw, "ForceCommand=/x\nport 22", "", false},
	} {
		opts := []string{"-4", "-o", tc.opt}
		if ok := asGiven(tc.line, opts); ok != tc.ok || ok && !slices.Equal(opts, []string{"-4", "-o", tc.want}) {
			t.Errorf("%q in %q = %q, %v", tc.opt, tc.line, opts, ok)
		}
	}
	// Every byte that an argument can hold, before one that is a digit too.
	for c := 1; c < 256; c++ {
		for _, after := range []string{"", "7"} {
			want := "X=" + string([]byte{byte(c)}) + after
			opts := []string{inTitle(want)}
			if ok := asGiven(title, opts); ok != (c != '\n') || ok && opts[0] != want {
				t.Errorf("%q = %q, %v", want, opts[0], ok)
			}
		}
	}
}

// TestRunApart: standard error goes elsewhere for an apart, also of a
// command that fails, and leaves no file.
func TestRunApart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	var out, errs, both strings.Builder
	sys := HostSystem{OutputDir: dir}
	err := sys.Run(t.Context(), apart{&out, &errs}, "/bin/sh", "-c", "echo a; echo b >&2; echo c; exit 3")
	if err == nil || err.Error() != "exit status 3" || out.String() != "a\nc\n" || errs.String() != "b\n" {
		t.Errorf("apart = %q, %q, %v", out.String(), errs.String(), err)
	}
	if err := sys.Run(t.Context(), &both, "/bin/sh", "-c", "echo a; echo b >&2; echo c"); err != nil || both.String() != "a\nb\nc\n" {
		t.Errorf("together = %q, %v", both.String(), err)
	}
	// More of standard output is kept than of anything else.
	for _, tc := range []struct {
		script    string
		out, errs int
	}{
		{"head -c 70000 /dev/zero; head -c 70000 /dev/zero >&2", 70000, outputKeep}, {"head -c 1100000 /dev/zero", apartKeep, 0},
	} {
		out.Reset()
		errs.Reset()
		if err := sys.Run(t.Context(), apart{&out, &errs}, "/bin/sh", "-c", tc.script); err != nil || out.Len() != tc.out || errs.Len() != tc.errs {
			t.Errorf("%s = %d and %d bytes, %v", tc.script, out.Len(), errs.Len(), err)
		}
	}
	if left, err := os.ReadDir(dir); err != nil || len(left) != 0 {
		t.Errorf("left %v, %v", left, err)
	}
}

// TestPlanManySettings: settings that may be cut short count as none, which
// doesn't hold up an opening.
func TestPlanManySettings(t *testing.T) {
	t.Parallel()
	const many = "sshd prints 1 MiB of settings or more, so the agent doesn't change them"
	s, m := newSteps(t)
	size := apartKeep - 1
	m.Handle("sshd", func(_ context.Context, out io.Writer, _ []string) error {
		const text = "trustedusercakeys /x\n"
		_, err := io.WriteString(out, text+strings.Repeat("x", size-len(text)))
		return err
	})
	if got, err := s.sshdTrusts(t.Context(), "sshd"); got != "/x" || err != nil {
		t.Errorf("below the limit = %q, %v", got, err)
	}
	size++
	if got, err := s.sshdTrusts(t.Context(), "sshd"); got != "" || err == nil || err.Error() != many {
		t.Errorf("at the limit = %q, %v", got, err)
	}
	if got, err := s.sshdSettings(t.Context(), "sshd", nil); got != nil || err == nil || err.Error() != many {
		t.Errorf("the settings at the limit = %q, %v", got, err)
	}

	closed := closedHosts(t, "")
	long := func(t *testing.T) *planned {
		e := closed(t)
		// The ports of the sshd that runs are known all the same.
		e.m.Handle("systemctl", func(_ context.Context, out io.Writer, args []string) error {
			if !slices.Contains(args, "--property=MainPID") {
				return agenttest.ErrDefault
			}
			_, err := io.WriteString(out, "MainPID=101\n")
			return err
		})
		asks := false
		e.m.Handle("sshd", func(ctx context.Context, out io.Writer, args []string) error {
			if asks || len(args) == 0 || args[0] != "-T" {
				return agenttest.ErrDefault
			}
			asks = true
			err := e.m.Run(ctx, out, "sshd", args...)
			asks = false
			_, _ = io.WriteString(out, strings.Repeat("x", apartKeep))
			return err
		})
		return e
	}
	for _, tc := range []struct {
		how     string
		set     func(e *planned)
		reloads int
		says    told
	}{
		{"read", func(*planned) {}, 0, told{force: many, closed: true}},
		{"changed", func(e *planned) { e.top("#\n") }, 0, told{force: saysUnsure + many, closed: true}},
		{"closing", (*planned).closing, 1, told{force: many}},
		{"opening", func(e *planned) { _ = e.s.setWay(wayOpening) }, 1, told{}},
		{"direct_allowed", func(e *planned) { e.p.Enforcement = planDirect }, 1, told{}},
	} {
		e := long(t)
		tc.set(e)
		n, got := e.plan(), e.told()
		if n != tc.reloads || got.trust != many || !strings.HasPrefix(got.force, tc.says.force) || tc.says.force == "" && got.force != "" ||
			got.only || got.closed != tc.says.closed || e.has(ownLine) != got.closed || e.s.way() != "" {
			t.Errorf("%s: %d reloads, way %q, %+v", tc.how, n, e.s.way(), got)
		}
	}
	e := long(t)
	if did, shut := e.a.cleanUp(t.Context(), "web1", false, enroll.Cleanup{}, func(enroll.Cleanup) {}); shut || len(did.Left) != 0 || isThere(e.m, SSHDDropIn) {
		t.Errorf("deregistering: shut %v, %+v", shut, did)
	}
}
