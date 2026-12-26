package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// ownerFake is the owner's commands, faked: it keeps what ran, and runs
// the test's handler for each. What the agent asks about the owner's
// files, and its moves and removals, it answers from the machine, as
// the owner's sh would, and keeps apart as probes. A clone that
// succeeds leaves a clone, with where it came from.
type ownerFake struct {
	mu     sync.Mutex
	m      *agenttest.Machine
	ran    []string
	probes []string
	cmds   []OwnerCommand
	// on answers a command, by its line; nil succeeds.
	on func(ctx context.Context, line string, c OwnerCommand, out io.Writer) error
	// onProbe answers a probe instead of the machine when it returns
	// an error.
	onProbe func(line string) error
	// config is what devcontainer read-configuration prints; it fails
	// when empty.
	config string
}

func (f *ownerFake) run(ctx context.Context, _ gen.AgentAccount, c OwnerCommand, out io.Writer) error {
	line := strings.Join(append([]string{c.Name}, c.Args...), " ")
	if c.Stdin != "" {
		// A script sh reads from its input, whole, before it runs it:
		// it is never among the arguments.
		if c.Name != "/bin/sh" || !slices.Equal(c.Args, []string{"-c", readScript}) {
			return errors.New("a command with an input that isn't a script: " + line)
		}
		line = "sh script: " + c.Stdin
	}
	f.mu.Lock()
	on, onProbe := f.on, f.onProbe
	probe := (c.Name == "/bin/sh" && len(c.Args) >= 4 && c.Args[0] == "-c" && c.Args[2] == "sh") ||
		(len(c.Args) == 3 && c.Args[0] == "config")
	if probe {
		f.probes = append(f.probes, line)
	} else {
		f.ran = append(f.ran, line)
		f.cmds = append(f.cmds, c)
	}
	f.mu.Unlock()
	if probe {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if onProbe != nil {
			if err := onProbe(line); err != nil {
				return err
			}
		}
		return f.probe(c, out)
	}
	if on != nil {
		if err := on(ctx, line, c, out); err != nil {
			return err
		}
	}
	if len(c.Args) > 2 && c.Args[0] == "clone" {
		f.m.Write(c.Args[len(c.Args)-1]+"/.git/origin", c.Args[len(c.Args)-2]+"\n")
	}
	return nil
}

// probe answers what the agent asks sh, and git, about the owner's
// files.
func (f *ownerFake) probe(c OwnerCommand, out io.Writer) error {
	if c.Args[0] == "config" {
		b, err := os.ReadFile(f.m.Path(c.Dir + "/.git/origin"))
		if err != nil {
			return errors.New("exit status 1")
		}
		_, _ = out.Write(b)
		return nil
	}
	paths := c.Args[3:]
	info, err := os.Lstat(f.m.Path(paths[0]))
	switch c.Args[1] {
	case `test -e "$1"`:
	case `test -f "$1"`:
		if err == nil && !info.Mode().IsRegular() {
			err = errors.New("not a file")
		}
	case `test -x "$1"`:
		if err == nil && info.Mode().Perm()&0o111 == 0 {
			err = errors.New("not executable")
		}
	case `rm -rf -- "$1"`:
		f.m.RemoveAll(paths[0])
		return nil
	case `test ! -e "$2" && mv -- "$1" "$2"`:
		if has(f.m, paths[1]) {
			return errors.New("exit status 1")
		}
		return os.Rename(f.m.Path(paths[0]), f.m.Path(paths[1]))
	case printFile:
		if err != nil {
			return exitStatus(goneStatus)
		}
		b, rerr := os.ReadFile(f.m.Path(paths[0]))
		if rerr != nil || len(b) > 65536 {
			return exitStatus(goneStatus)
		}
		_, _ = out.Write(b)
		return nil
	case `"$1" read-configuration --workspace-folder "$2" --container-id "$3" --include-merged-configuration 2>/dev/null`:
		if f.config == "" {
			return errors.New("exit status 1")
		}
		_, _ = io.WriteString(out, f.config)
		return nil
	default:
		return errors.New("unexpected probe " + c.Args[1])
	}
	if err != nil {
		return errors.New("exit status 1")
	}
	return nil
}

// exitStatus is a command that exited with that status.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

func (f *ownerFake) lines() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.ran)
}

func (f *ownerFake) probed() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.probes)
}

func (f *ownerFake) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ran, f.cmds, f.probes = nil, nil, nil
}

// has reports whether the machine has the path.
func has(m *agenttest.Machine, p string) bool {
	_, err := os.Lstat(m.Path(p))
	return err == nil
}

// newOwner are owner steps on a machine with git, reading set as the
// owner's dotfiles settings.
func newOwner(t *testing.T, set *gen.AgentDotfiles) (*ownerSteps, *agenttest.Machine, *ownerFake) {
	t.Helper()
	s, m := newSteps(t)
	m.Exec("/usr/bin/git")
	f := &ownerFake{m: m}
	o := &ownerSteps{sys: s.sys, run: f.run, secretEnv: func(int) []string { return nil },
		fetch: func(_ context.Context, path string, out any, _ int64) error {
			if path != "/agent/dotfiles" {
				return errors.New("unexpected path " + path)
			}
			b, _ := json.Marshal(set)
			return json.Unmarshal(b, out)
		}}
	return o, m, f
}

func TestOwnerAccount(t *testing.T) {
	t.Parallel()
	var none *ownerSteps
	if _, err := none.account(ada(false)); err == nil {
		t.Error("no owner steps had an account")
	}
	if _, err := (&ownerSteps{}).account(ada(false)); err == nil {
		t.Error("owner steps without a runner had an account")
	}
	o, m, _ := newOwner(t, &gen.AgentDotfiles{})
	if home, err := o.account(ada(false)); err != nil || home != "/home/ada" {
		t.Errorf("account = %q, %v", home, err)
	}
	for _, a := range []gen.AgentAccount{{}, {Login: "../x", Uid: 1, Gid: 1}, {Login: "ada", Uid: 0, Gid: 1}, {Login: "ada", Uid: 1}} {
		if _, err := o.account(a); err == nil {
			t.Errorf("account %+v was taken", a)
		}
		if _, err := o.runDotfiles(t.Context(), a, nil); err == nil {
			t.Errorf("dotfiles ran as %+v", a)
		}
		if _, err := o.repo(t.Context(), a, &gen.AgentRepoPlan{Dir: "/x"}); err == nil {
			t.Errorf("a clone ran as %+v", a)
		}
		if _, _, err := o.devcontainer(t.Context(), a, &gen.AgentRepoPlan{Dir: "/x"}); err == nil {
			t.Errorf("a devcontainer ran as %+v", a)
		}
	}
	// The account's other groups come from /etc/group.
	if got := o.groups("ada"); len(got) != 0 {
		t.Errorf("groups without a file = %v", got)
	}
	m.Write(groupFile, "root:x:0:\ndocker:x:998:bob,ada\nada:x:10000:\nbad\nodd:x:nan:ada\nsudo:x:27:ada\nadas:x:5:adaline\n")
	if got := o.groups("ada"); !slices.Equal(got, []uint32{998, 27}) {
		t.Errorf("groups = %v", got)
	}
}

func TestOwnerEnv(t *testing.T) {
	t.Parallel()
	o, _, _ := newOwner(t, &gen.AgentDotfiles{})
	o.secretEnv = func(uid int) []string {
		if uid != 10000 {
			return nil
		}
		return []string{"NPM_TOKEN=s3", "PATH=/evil", "GIT_SSH_COMMAND=evil", "GIT_CONFIG_COUNT=1", "HOME=/root"}
	}
	env := o.env(ada(false), "/home/ada")
	for _, want := range []string{"HOME=/home/ada", "USER=ada", "LOGNAME=ada", "PATH=" + ownerPath, "GIT_TERMINAL_PROMPT=0",
		"GIT_SSH_COMMAND=" + gitSSH, "NPM_TOKEN=s3"} {
		if !slices.Contains(env, want) {
			t.Errorf("env lacks %q: %v", want, env)
		}
	}
	for _, kv := range env {
		if strings.Contains(kv, "evil") || kv == "HOME=/root" || strings.HasPrefix(kv, "GIT_CONFIG") {
			t.Errorf("env has %q", kv)
		}
	}
	// Without a reader of its own it reads the account's file, which
	// isn't there.
	o.secretEnv = nil
	if env := o.env(ada(false), "/home/ada"); len(env) != 8 {
		t.Errorf("env = %v", env)
	}
	if got := o.secretValues(ada(false)); len(got) != 0 {
		t.Errorf("values without a file = %q", got)
	}
}

// TestMaskSecrets: the values of the owner's secret variables are
// masked in what leaves the agent, each of 4 bytes or more, as it is
// and without the space around it, values that overlap as one, and the
// end of one that a cut split as well.
func TestMaskSecrets(t *testing.T) {
	t.Parallel()
	o, _, _ := newOwner(t, &gen.AgentDotfiles{})
	o.secretEnv = func(int) []string {
		return []string{"TOKEN=hunter2", "LONG=hunter2-and-more", "PIN=123", "EMPTY=", "bare", "AGAIN=hunter2", "EQ=a=b=c", "PAD= padded \n"}
	}
	values := o.secretValues(ada(false))
	if !slices.Equal(values, []string{"hunter2-and-more", " padded \n", "hunter2", "padded", "a=b=c"}) {
		t.Fatalf("values = %q", values)
	}
	var none *ownerSteps
	if got := none.secretValues(ada(false)); got != nil {
		t.Errorf("no owner steps had values %q", got)
	}
	for in, want := range map[string]string{
		"":                                 "",
		"nothing secret, pin 123":          "nothing secret, pin 123",
		"token hunter2!":                   "token ***!",
		"hunter2-and-more then hunter2":    "*** then ***",
		"x a=b=c y a=b=c":                  "x *** y ***",
		"2-and-more was cut by the tail":   "*** was cut by the tail",
		"ter2 is too short to tell":        "ter2 is too short to tell",
		"and-more is a longer cut hunter2": "*** is a longer cut ***",
		"er2 is too short to tell":         "er2 is too short to tell",
		// After the mark of a cut the first seven bytes may be the end of a
		// value, and a longer end is masked whole.
		"...\ner2 after the mark":     "...\n***er the mark",
		"...\n2-and-more, a longer":   "...\n***, a longer",
		"...\nmore, then hunter2":     "...\n***hen ***",
		"...\nnothing of a value":     "...\n*** of a value",
		"...\nabc":                    "...\n***",
		"...\n":                       "...\n",
		"...\nabcdef\u00e9\u00e9":     "...\n***\u00e9",
		"a padded \nvalue and padded": "a***value and ***",
		// Values that touch or overlap are one.
		"hunter2hunter2":         "***",
		"hunter2a=b=c":           "***",
		"hunter2-and-morea=b=c!": "***!",
		"hunter2-and-more":       "***",
	} {
		if got := maskSecrets(in, values); got != want {
			t.Errorf("maskSecrets(%q) = %q, want %q", in, got, want)
		}
	}
	// Overlapping values: neither's rest is left.
	if got := maskSecrets("see abcdefghi here", []string{"abcdef", "defghi"}); got != "see *** here" {
		t.Errorf("overlapping values = %q", got)
	}
	if got := maskSecrets("abcabcabc", []string{"abcabc"}); got != "***" {
		t.Errorf("a value that overlaps itself = %q", got)
	}
	// Text known to be cut at its start.
	if got := maskText("2 and a hunter2", values, true, ""); got != "*** ***" {
		t.Errorf("cut text = %q", got)
	}
	// A short guess of a value's end says nothing, right or wrong.
	const secret = "p\u00e4ss-w0rd-\u00fcber-1234"
	for _, value := range []string{secret, "abcd"} {
		known := worthMasking([]string{value})
		for n := 1; n <= min(hiddenAtCut, len(value)-1); n++ {
			right, wrong := value[len(value)-n:], strings.Repeat("?", n)
			for _, rest := range []string{"", " and more", "\n" + value + "\n"} {
				if r, w := maskSecrets(cutMark+right+rest, known), maskSecrets(cutMark+wrong+rest, known); r != w {
					t.Errorf("%q after the mark = %q, and a wrong guess %q", right, r, w)
				}
			}
		}
		// Nothing of a value that a cut split is left, wherever it was.
		for i := 1; i < len(value); i++ {
			out := newTail(len(value) - i + len(" and more"))
			_, _ = io.WriteString(out, "before it "+value+" and more")
			for _, got := range []string{strings.TrimPrefix(maskSecrets(out.String(), known), cutMark), maskOutput(out, known)} {
				if rest, ok := strings.CutPrefix(got, masked); !ok || !strings.HasSuffix(" and more", rest) {
					t.Errorf("cut %d bytes into %q = %q", i, value, got)
				}
			}
		}
	}
	if got := maskSecrets("hunter2", nil); got != "hunter2" {
		t.Errorf("no values masked %q", got)
	}
}

func TestRunDotfiles(t *testing.T) {
	t.Parallel()
	set := &gen.AgentDotfiles{}
	o, m, f := newOwner(t, set)
	m.Write(groupFile, "docker:x:998:ada\n")
	a := ada(false)
	const dir, tmp = "/home/ada/.dotfiles", "/home/ada/.tidepool-clone-.dotfiles"
	// Nothing set: nothing runs.
	res, err := o.runDotfiles(t.Context(), a, nil)
	if err != nil || !res.ok() || res.detail() != "there was nothing to run" || res.text() != res.detail() || len(f.lines()) != 0 {
		t.Fatalf("nothing = %+v, %v", res, err)
	}
	// A clone, its install command and the setup script, in order, as
	// the owner. The clone is made beside ~/.dotfiles and moved there,
	// and the scripts are read by sh from its input, whole, so they are
	// in no command's arguments.
	*set = gen.AgentDotfiles{Repo: "git@example.com:ada/dotfiles.git", Command: "make install", Script: "read line\necho hi\n"}
	f.on = func(_ context.Context, _ string, c OwnerCommand, out io.Writer) error {
		if c.Stdin == set.Script {
			_, _ = io.WriteString(out, "hi\n")
		}
		if strings.Contains(strings.Join(c.Args, " "), "echo hi") || strings.Contains(strings.Join(c.Args, " "), "make install") {
			t.Errorf("a script is among the arguments of %q", c.Args)
		}
		return nil
	}
	var noted []string
	res, err = o.runDotfiles(t.Context(), a, func(what string) { noted = append(noted, what) })
	want := []string{"/usr/bin/git clone -- git@example.com:ada/dotfiles.git " + tmp, "sh script: make install", "sh script: read line\necho hi\n"}
	if err != nil || !res.ok() || !slices.Equal(f.lines(), want) || res.output != "hi" ||
		res.detail() != "cloning the dotfiles into ~/.dotfiles; the install command; the setup script" ||
		res.text() != res.detail()+"\nhi" {
		t.Fatalf("run = %+v, %v, ran %q", res, err, f.lines())
	}
	if !slices.Equal(noted, []string{"cloning the dotfiles into ~/.dotfiles", "the install command", "the setup script"}) {
		t.Errorf("noted %q", noted)
	}
	if !has(m, dir+"/.git/origin") || has(m, tmp) {
		t.Error("the clone wasn't moved into place")
	}
	if c := f.cmds[0]; c.Dir != "/home/ada" || !slices.Equal(c.Groups, []uint32{998}) || !slices.Contains(c.Env, "HOME=/home/ada") {
		t.Errorf("clone = %+v", c)
	}
	if c := f.cmds[1]; c.Dir != dir {
		t.Errorf("install = %+v", c)
	}
	if c := f.cmds[2]; c.Dir != "/home/ada" {
		t.Errorf("script = %+v", c)
	}
	// What is in the home is asked as the owner.
	if got := f.probed(); !slices.Contains(got, `/bin/sh -c test -e "$1" sh `+dir+`/.git`) {
		t.Errorf("probes = %q", got)
	}
	// A second run updates the clone; without a command the first
	// install script there is runs, with its interpreter when it can be
	// executed.
	f.reset()
	set.Command, set.Script = "", ""
	m.Write(dir+"/bootstrap.sh", "true\n")
	m.Exec(dir + "/setup.sh")
	res, err = o.runDotfiles(t.Context(), a, nil)
	if err != nil || !res.ok() || !slices.Equal(f.lines(), []string{"/usr/bin/git pull --ff-only", "/bin/sh ./bootstrap.sh"}) ||
		res.detail() != "updating ~/.dotfiles; bootstrap.sh" {
		t.Fatalf("second run = %+v, %v, ran %q", res, err, f.lines())
	}
	f.reset()
	m.Exec(dir + "/install.sh")
	if _, err = o.runDotfiles(t.Context(), a, nil); err != nil || f.lines()[1] != dir+"/install.sh" {
		t.Fatalf("executable = %v, ran %q", err, f.lines())
	}
	// A repository without one only clones; a folder named as a script
	// isn't one.
	f.reset()
	for _, name := range []string{"install.sh", "bootstrap.sh", "setup.sh"} {
		m.RemoveAll(dir + "/" + name)
	}
	m.Write(dir+"/install.sh/keep", "")
	if res, err = o.runDotfiles(t.Context(), a, nil); err != nil || !res.ok() || len(f.lines()) != 1 {
		t.Fatalf("no script = %+v, %v, ran %q", res, err, f.lines())
	}

	// The owner's failures are the result's, never an error: a failed
	// update skips the install, and the setup script still runs.
	f.reset()
	set.Command, set.Script = "make", "true\n"
	f.on = func(_ context.Context, line string, _ OwnerCommand, out io.Writer) error {
		if strings.Contains(line, "pull") {
			_, _ = io.WriteString(out, "fatal: no network\n")
			return errors.New("exit status 128")
		}
		return nil
	}
	res, err = o.runDotfiles(t.Context(), a, nil)
	if err != nil || res.ok() || !slices.Equal(f.lines(), []string{"/usr/bin/git pull --ff-only", "sh script: true\n"}) ||
		res.detail() != "updating ~/.dotfiles failed: exit status 128; the setup script" || res.output != "fatal: no network" {
		t.Fatalf("failed pull = %+v, %v, ran %q", res, err, f.lines())
	}

	// The same repository by another of its URLs is the same clone.
	f.reset()
	f.on = nil
	set.Repo, set.Command, set.Script = "https://example.com/ada/dotfiles", "", ""
	if res, _ = o.runDotfiles(t.Context(), a, nil); !res.ok() || !slices.Equal(f.lines(), []string{"/usr/bin/git pull --ff-only"}) {
		t.Fatalf("the same repository by another URL = %+v, ran %q", res, f.lines())
	}

	// The owner set another repository since: the clone of the old one
	// is moved aside, never removed, and theirs cloned in its place.
	f.reset()
	o.now = func() time.Time { return time.Date(2026, 12, 25, 3, 4, 5, 0, time.UTC) }
	const old = dir + ".old-20261225T030405Z"
	set.Repo = "https://example.com/ada/other.git"
	m.Write(dir+"/mine", "the owner's own work\n")
	res, err = o.runDotfiles(t.Context(), a, nil)
	if err != nil || !res.ok() || !slices.Equal(f.lines(), []string{"/usr/bin/git clone -- https://example.com/ada/other.git " + tmp}) ||
		res.detail() != "~/.dotfiles was a clone of another repository and is kept as ~/.dotfiles.old-20261225T030405Z; "+
			"cloning the dotfiles into ~/.dotfiles from the repository set now" {
		t.Fatalf("another repository = %+v, %v, ran %q", res, err, f.lines())
	}
	if got := m.Read(dir + "/.git/origin"); got != set.Repo+"\n" || has(m, dir+"/mine") || has(m, tmp) ||
		m.Read(old+"/mine") != "the owner's own work\n" || m.Read(old+"/.git/origin") != "git@example.com:ada/dotfiles.git\n" {
		t.Errorf("the old clone wasn't kept: origin %q", got)
	}
	for _, line := range f.probed() {
		if strings.Contains(line, "rm -rf") && !strings.HasSuffix(line, " "+tmp) {
			t.Errorf("removed something of the owner's: %q", line)
		}
	}
	// A clone that can't be moved aside, as when the name is taken,
	// stays where it is, and nothing is cloned.
	set.Repo = "https://example.com/ada/third.git"
	f.reset()
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || len(f.lines()) != 0 ||
		res.detail() != "~/.dotfiles is a clone of another repository and couldn't be moved aside, so the dotfiles weren't cloned: exit status 1" ||
		m.Read(dir+"/.git/origin") != "https://example.com/ada/other.git\n" {
		t.Fatalf("a clone that can't be moved aside = %+v", res)
	}
	// A clone that fails after the old one was moved aside leaves the
	// old one aside, which the result says, and nothing half made.
	o.now = func() time.Time { return time.Date(2026, 12, 25, 3, 4, 6, 0, time.UTC) }
	f.on = func(_ context.Context, _ string, c OwnerCommand, _ io.Writer) error {
		m.Write(c.Args[len(c.Args)-1]+"/half", "")
		return errors.New("exit status 128")
	}
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || !strings.Contains(res.detail(), "failed: exit status 128") ||
		!strings.Contains(res.detail(), "is kept as ~/.dotfiles.old-20261225T030406Z") || has(m, tmp) || has(m, dir) ||
		m.Read(dir+".old-20261225T030406Z/.git/origin") != "https://example.com/ada/other.git\n" {
		t.Fatalf("failed clone after a move aside = %+v", res)
	}
	// A clone whose origin git can't say is moved aside too, with the
	// real time for its name without a clock of the agent's.
	f.reset()
	f.on = nil
	o.now = nil
	m.Write(dir+"/.git/HEAD", "ref\n")
	if res, _ = o.runDotfiles(t.Context(), a, nil); !res.ok() || m.Read(dir+"/.git/origin") != set.Repo+"\n" ||
		!strings.HasPrefix(res.detail(), "~/.dotfiles was a clone whose origin couldn't be read and is kept as ~/.dotfiles.old-2") {
		t.Fatalf("no origin = %+v", res)
	}

	// A ~/.dotfiles that isn't a clone is left alone.
	f.reset()
	set.Script = "true\n"
	m.RemoveAll(dir + "/.git")
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || !strings.Contains(res.detail(), "isn't a clone") ||
		!slices.Equal(f.lines(), []string{"sh script: true\n"}) {
		t.Fatalf("not a clone = %+v, ran %q", res, f.lines())
	}
	// A failed clone leaves nothing behind, so the next run clones
	// again rather than take half a clone for a whole one. What an
	// earlier one left half made goes first.
	m.RemoveAll(dir)
	m.Write(tmp+"/left", "by a clone that was killed\n")
	f.reset()
	set.Script = ""
	f.on = func(_ context.Context, _ string, c OwnerCommand, _ io.Writer) error {
		if has(m, tmp) {
			t.Error("the clone ran over what an earlier one left")
		}
		m.Write(c.Args[len(c.Args)-1]+"/half", "")
		return errors.New("exit status 128")
	}
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || len(f.lines()) != 1 ||
		!strings.Contains(res.detail(), "cloning the dotfiles into ~/.dotfiles failed") || has(m, dir) || has(m, tmp) {
		t.Fatalf("failed clone = %+v, ran %q", res, f.lines())
	}
	f.on = nil
	if res, _ = o.runDotfiles(t.Context(), a, nil); !res.ok() || !has(m, dir+"/.git/origin") {
		t.Fatalf("clone after a failed one = %+v", res)
	}
	// A clone that can't be moved into place isn't one.
	m.RemoveAll(dir)
	f.reset()
	f.onProbe = func(line string) error {
		if strings.Contains(line, "mv -- ") {
			return errors.New("exit status 1")
		}
		return nil
	}
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || has(m, dir) || has(m, tmp) ||
		res.detail() != "cloning the dotfiles into ~/.dotfiles failed: the clone couldn't be moved into place: exit status 1" {
		t.Fatalf("failed move = %+v", res)
	}
	f.onProbe = nil
	// A repository the agent won't clone, and a server without git.
	f.reset()
	set.Repo = "https://ada:pw@example.com/x.git"
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || len(f.lines()) != 0 || !strings.HasPrefix(res.detail(), "the dotfiles repository ") {
		t.Fatalf("bad repo = %+v, ran %q", res, f.lines())
	}
	set.Repo = "https://example.com/x.git"
	m.RemoveAll("/usr/bin/git")
	if res, _ = o.runDotfiles(t.Context(), a, nil); res.ok() || len(f.lines()) != 0 || !strings.Contains(res.detail(), "git isn't installed") {
		t.Fatalf("no git = %+v, ran %q", res, f.lines())
	}
	// Settings that can't be read are the owner's failure too, so a
	// server never fails over them: nothing runs, and the result says
	// why, and that the home still waits. A run that was stopped is an
	// error.
	if res.unread {
		t.Error("a run that read its settings says it didn't")
	}
	o.fetch = func(context.Context, string, any, int64) error { return errors.New("down\nfor good") }
	if res, err = o.runDotfiles(t.Context(), a, nil); err != nil || res.ok() || !res.unread ||
		res.detail() != "the dotfiles settings couldn't be read, so the dotfiles didn't run: down for good" || len(f.lines()) != 0 {
		t.Errorf("no settings = %+v, %v", res, err)
	}
	stopped, stop := context.WithCancel(t.Context())
	stop()
	if _, err = o.runDotfiles(stopped, a, nil); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped = %v", err)
	}
}

// TestRunDotfilesMasksSecrets: what the owner's commands print, and
// what they failed with, leave with the owner's secret values masked.
func TestRunDotfilesMasksSecrets(t *testing.T) {
	t.Parallel()
	set := &gen.AgentDotfiles{Script: "echo $NPM_TOKEN\n"}
	o, _, f := newOwner(t, set)
	o.secretEnv = func(int) []string { return []string{"NPM_TOKEN=npm_s3cr3t", "PIN=123"} }
	f.on = func(_ context.Context, _ string, c OwnerCommand, out io.Writer) error {
		if !slices.Contains(c.Env, "NPM_TOKEN=npm_s3cr3t") {
			t.Errorf("env = %q", c.Env)
		}
		_, _ = io.WriteString(out, "token npm_s3cr3t, pin 123\n")
		return errors.New("exit npm_s3cr3t")
	}
	res, err := o.runDotfiles(t.Context(), ada(false), nil)
	if err != nil || res.output != "token ***, pin 123" || res.detail() != "the setup script failed: exit ***" ||
		strings.Contains(res.text(), "s3cr3t") {
		t.Errorf("run = %+v, %v", res, err)
	}

	// A value that the cut of a long output splits is masked before
	// the cut, so its end doesn't follow the mark of what was cut.
	const secret = "npm_s3cr3t"
	for split := 1; split < len(secret); split++ {
		f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
			// The last maxStepOutput bytes begin inside the value.
			_, _ = io.WriteString(out, strings.Repeat("x", 100)+secret+strings.Repeat("y", maxStepOutput-(len(secret)-split)))
			return nil
		}
		res, err := o.runDotfiles(t.Context(), ada(false), nil)
		if err != nil || !strings.HasPrefix(res.output, cutMark) || len(res.output) > maxStepOutput+len(cutMark) {
			t.Fatalf("split %d: output of %d bytes, %v", split, len(res.output), err)
		}
		for n := 1; n <= len(secret); n++ {
			if strings.Contains(res.output, secret[len(secret)-n:]+"y") {
				t.Fatalf("split %d: the output keeps the value's last %d bytes: %q", split, n, res.output[:40])
			}
		}
	}
	// One longer than the runner keeps is cut by the runner itself: the
	// end of a value its output begins with is masked, however short.
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, "r3t"+strings.Repeat("z", outputKeep))
		return nil
	}
	if res, _ := o.runDotfiles(t.Context(), ada(false), nil); strings.Contains(res.output, "r3t") {
		t.Errorf("the output keeps the end of a value the runner cut: %q", res.output[:40])
	}
	// A value that ends in a line break is masked whole, and so is it
	// without the break, as a command that prints it trimmed leaves it.
	// Values that overlap are masked as one.
	o.secretEnv = func(int) []string { return []string{"KEY=line-one\nline-two\n", "A=abcdef", "B=defghi"} }
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, "key: line-one\nline-two\nthen abcdefghi and line-one\nline-two")
		return errors.New("exit status 1: line-one\nline-two\n")
	}
	res, err = o.runDotfiles(t.Context(), ada(false), nil)
	if err != nil || res.output != "key: ***then *** and ***" || res.detail() != "the setup script failed: exit status 1: ***" {
		t.Errorf("run = %+v, %v", res, err)
	}
}

// TestSecretFilesAreMasked: what the owner's secret files hold is masked
// as their secret variables' values are, when it is text of 64 KiB at
// most. The secrets step says what it wrote, and an agent that started
// since reads the files again, as the owner.
func TestSecretFilesAreMasked(t *testing.T) {
	t.Parallel()
	set := &gen.AgentDotfiles{Script: "cat ~/.npmrc\n"}
	o, m, f := newOwner(t, set)
	o.stateDir = t.TempDir()
	a := ada(false)
	key := "-----BEGIN KEY-----\nabc123\n-----END KEY-----\n"
	big := strings.Repeat("k", maxMaskedFile+1)
	o.setSecretFiles(a, map[string][]byte{".ssh/id_ed25519": []byte(key), ".npmrc": []byte("//registry/:_authToken=tok_abc\n"),
		"bin": {0, 1, 2, 3, 4}, "tiny": []byte("ab"), "big": []byte(big), "bad": {0xff, 0xfe, 0xfd, 0xfc}})
	values := o.secretValues(a)
	if !slices.Equal(values, []string{key, strings.TrimSpace(key), "//registry/:_authToken=tok_abc\n", "//registry/:_authToken=tok_abc"}) {
		t.Fatalf("values = %q", values)
	}
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, "//registry/:_authToken=tok_abc\nand the key:\n"+key)
		return nil
	}
	res, err := o.runDotfiles(t.Context(), a, nil)
	if err != nil || res.output != "***and the key:\n***" {
		t.Errorf("run = %+v, %v", res, err)
	}
	// The state folder keeps where the files are, never what they hold.
	state, err := os.ReadFile(o.stateDir + "/" + secretFilesName)
	if err != nil || strings.Contains(string(state), "tok_abc") || !strings.Contains(string(state), `"/home/ada/.npmrc"`) {
		t.Fatalf("state = %s, %v", state, err)
	}
	// An agent that started again reads them as the owner: those that
	// are there, and text.
	again := &ownerSteps{sys: o.sys, run: f.run, secretEnv: o.secretEnv, stateDir: o.stateDir}
	m.Write("/home/ada/.npmrc", "//registry/:_authToken=tok_new\n")
	m.Write("/home/ada/big", big)
	m.Write("/home/ada/bin", "\x00\x01\x02\x03\x04")
	f.reset()
	if got := again.secretValues(a); !slices.Equal(got, []string{"//registry/:_authToken=tok_new\n", "//registry/:_authToken=tok_new"}) {
		t.Errorf("values read again = %q", got)
	}
	// Those that are gone, or hold no text worth masking, are looked at
	// again: their home may not have been mounted yet, or they come back.
	probes := len(f.probed())
	if again.secretValues(a); len(f.probed()) != probes+5 || probes != 6 {
		t.Errorf("the files were read %d times, then %d", probes, len(f.probed())-probes)
	}
	m.Write("/home/ada/tiny", "not-tiny")
	if got := again.secretValues(a); !slices.Contains(got, "not-tiny") {
		t.Errorf("values with a file that came back = %q", got)
	}
	// A home seed's secret files are kept beside them, and read again
	// by an agent that started since, though its secrets step wrote its
	// own files anew.
	o.setSeedSecretFiles(a, map[string][]byte{".seeded": []byte("seed-s3cr3t\n")})
	if got := o.secretValues(a); !slices.Contains(got, "seed-s3cr3t") || !slices.Contains(got, key) {
		t.Errorf("values with a seed's file = %q", got)
	}
	m.Write("/home/ada/.seeded", "seed-s3cr3t\n")
	later := &ownerSteps{sys: o.sys, run: f.run, secretEnv: o.secretEnv, stateDir: o.stateDir}
	later.setSecretFiles(a, map[string][]byte{".npmrc": []byte("tok_third")})
	if got := later.secretValues(a); !slices.Equal(got, []string{"seed-s3cr3t\n", "seed-s3cr3t", "tok_third"}) {
		t.Errorf("values after a start = %q", got)
	}
	o.setSeedSecretFiles(a, nil)
	// Another account's aren't read, and a server without secret files
	// keeps none.
	other := &ownerSteps{sys: o.sys, run: f.run, secretEnv: o.secretEnv, stateDir: o.stateDir}
	bob := a
	bob.Uid = a.Uid + 1
	if got := other.secretValues(bob); len(got) != 0 {
		t.Errorf("another account's values = %q", got)
	}
	o.setSecretFiles(a, nil)
	if _, err := os.Stat(o.stateDir + "/" + secretFilesName); !os.IsNotExist(err) {
		t.Errorf("the state after the files went = %v", err)
	}
	if got := o.secretValues(a); len(got) != 0 {
		t.Errorf("values after the files went = %q", got)
	}
	var none *ownerSteps
	none.setSecretFiles(a, nil)
	(&ownerSteps{}).setSecretFiles(a, map[string][]byte{"x": []byte("abcd")})
}
