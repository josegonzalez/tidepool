package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// expiring is a context that is out of time once expired is set, so a
// test needs no timer.
type expiring struct {
	context.Context
	expired *atomic.Bool
}

func (c expiring) Err() error {
	if c.expired.Load() {
		return context.DeadlineExceeded
	}
	return nil
}

// TestRunDotfilesTime: a run out of time says so in its result, and one
// that is stopped is an error.
func TestRunDotfilesTime(t *testing.T) {
	t.Parallel()
	set := &gen.AgentDotfiles{Repo: "https://example.com/x.git", Command: "make", Script: "true\n"}
	o, _, f := newOwner(t, set)
	ctx := expiring{Context: t.Context(), expired: &atomic.Bool{}}
	// The time runs out while the clone runs: nothing after it runs.
	// What the clone that was killed left goes, though the time ran out.
	f.on = func(_ context.Context, _ string, c OwnerCommand, _ io.Writer) error {
		f.m.Write(c.Args[len(c.Args)-1]+"/half", "")
		ctx.expired.Store(true)
		return errors.New("signal: killed")
	}
	res, err := o.runDotfiles(ctx, ada(false), nil)
	if err != nil || res.ok() || len(f.lines()) != 1 || has(f.m, "/home/ada/.tidepool-clone-.dotfiles") ||
		res.detail() != "cloning the dotfiles into ~/.dotfiles ran out of time; the setup script didn't run: the time ran out" {
		t.Fatalf("out of time = %+v, %v, ran %q", res, err, f.lines())
	}
	stopped, stop := context.WithCancel(t.Context())
	f.on = func(context.Context, string, OwnerCommand, io.Writer) error {
		stop()
		return errors.New("signal: killed")
	}
	if _, err := o.runDotfiles(stopped, ada(false), nil); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped = %v", err)
	}
}

func TestRepoStep(t *testing.T) {
	t.Parallel()
	o, m, f := newOwner(t, &gen.AgentDotfiles{})
	a := ada(false)
	branch := "feat/x"
	const tmp = "/workspace/.tidepool-clone-api"
	plan := &gen.AgentRepoPlan{Url: "https://example.com/acme/api.git", Dir: "/workspace/api", Branch: &branch}
	// The clone is made beside its folder, and moved there once whole.
	out, err := o.repo(t.Context(), a, plan)
	if err != nil || out != "cloning the repository into /workspace/api" ||
		!slices.Equal(f.lines(), []string{"/usr/bin/git clone --branch feat/x -- https://example.com/acme/api.git " + tmp}) {
		t.Fatalf("clone = %q, %v, ran %q", out, err, f.lines())
	}
	if c := f.cmds[0]; c.Dir != "/home/ada" {
		t.Errorf("clone = %+v", c)
	}
	if !has(m, "/workspace/api/.git/origin") || has(m, tmp) {
		t.Error("the clone wasn't moved into place")
	}
	// A folder that is there is left as it is, which the owner is asked.
	f.reset()
	m.Write("/workspace/api/README", "mine\n")
	if out, err := o.repo(t.Context(), a, plan); err != nil || !strings.Contains(out, "already there") || len(f.lines()) != 0 ||
		!slices.Contains(f.probed(), `/bin/sh -c test -e "$1" sh /workspace/api`) {
		t.Errorf("existing = %q, %v, probed %q", out, err, f.probed())
	}
	m.RemoveAll("/workspace/api")
	// Without a branch the remote's default is cloned; a failure is
	// the step's line, not its error.
	f.reset()
	empty := ""
	plan.Branch = &empty
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, "fatal: repository not found\n")
		return errors.New("exit status 128")
	}
	out, err = o.repo(t.Context(), a, plan)
	if err != nil || out != "cloning the repository into /workspace/api failed: exit status 128\nfatal: repository not found" ||
		f.lines()[0] != "/usr/bin/git clone -- https://example.com/acme/api.git "+tmp {
		t.Fatalf("failed clone = %q, %v, ran %q", out, err, f.lines())
	}
	plan.Branch = nil
	// A clone killed at its limit leaves no folder that reads as done:
	// the next run clones again.
	ctx := expiring{Context: t.Context(), expired: &atomic.Bool{}}
	f.on = func(_ context.Context, _ string, c OwnerCommand, _ io.Writer) error {
		m.Write(c.Args[len(c.Args)-1]+"/.git/HEAD", "half a clone\n")
		ctx.expired.Store(true)
		return errors.New("signal: killed")
	}
	if out, err = o.repo(ctx, a, plan); err != nil || out != "cloning the repository into /workspace/api ran out of time" ||
		has(m, "/workspace/api") || has(m, tmp) {
		t.Fatalf("killed clone = %q, %v", out, err)
	}
	f.on = nil
	if out, err = o.repo(t.Context(), a, plan); err != nil || out != "cloning the repository into /workspace/api" ||
		!has(m, "/workspace/api/.git/origin") {
		t.Fatalf("clone after a killed one = %q, %v", out, err)
	}
	m.RemoveAll("/workspace/api")
	f.reset()
	// What the agent won't clone.
	bad := "-x"
	for want, p := range map[string]*gen.AgentRepoPlan{
		"the repository ": {Url: "file:///srv/x", Dir: "/workspace/x"},
		"the branch ":     {Url: plan.Url, Dir: plan.Dir, Branch: &bad},
	} {
		if out, err := o.repo(t.Context(), a, p); err != nil || !strings.HasPrefix(out, want) || !strings.Contains(out, "cloned") {
			t.Errorf("%s= %q, %v", want, out, err)
		}
	}
	for _, p := range []*gen.AgentRepoPlan{nil, {Url: plan.Url, Dir: "relative"}} {
		if _, err := o.repo(t.Context(), a, p); err == nil {
			t.Errorf("plan %+v was cloned", p)
		}
		if _, err := o.devcontainer(t.Context(), a, p); err == nil {
			t.Errorf("plan %+v got a devcontainer", p)
		}
	}
	m.RemoveAll("/usr/bin/git")
	if out, err := o.repo(t.Context(), a, plan); err != nil || !strings.Contains(out, "git isn't installed on this server") {
		t.Errorf("no git = %q, %v", out, err)
	}
	if len(f.lines()) != 0 {
		t.Errorf("ran %q", f.lines())
	}
	// A stopped run is an error.
	m.Exec("/usr/bin/git")
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := o.repo(stopped, a, plan); !errors.Is(err, context.Canceled) {
		t.Errorf("stopped = %v", err)
	}
}

func TestDevcontainerStep(t *testing.T) {
	t.Parallel()
	o, m, f := newOwner(t, &gen.AgentDotfiles{})
	a := ada(false)
	plan := &gen.AgentRepoPlan{Url: "https://example.com/acme/api.git", Dir: "/workspace/api"}
	step := func() string {
		t.Helper()
		out, err := o.devcontainer(t.Context(), a, plan)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := step(); !strings.Contains(out, "no devcontainer.json") {
		t.Errorf("none = %q", out)
	}
	m.Write("/workspace/api/.devcontainer/devcontainer.json", "{}")
	if out := step(); !strings.Contains(out, "the devcontainer CLI isn't installed on this server") {
		t.Errorf("no CLI = %q", out)
	}
	m.Exec("/usr/local/bin/devcontainer")
	if out := step(); !strings.Contains(out, "Docker isn't installed on this server") {
		t.Errorf("no docker = %q", out)
	}
	if len(f.lines()) != 0 {
		t.Errorf("ran %q", f.lines())
	}
	m.Exec("/usr/bin/docker")
	m.Write(groupFile, "docker:x:998:ada\n")
	if out := step(); out != "building and starting the devcontainer" ||
		!slices.Equal(f.lines(), []string{"/usr/local/bin/devcontainer up --workspace-folder /workspace/api"}) ||
		f.cmds[0].Dir != "/workspace/api" || !slices.Equal(f.cmds[0].Groups, []uint32{998}) {
		t.Errorf("up = %q, ran %q, %+v", out, f.lines(), f.cmds)
	}
	// The other place a devcontainer.json may be, and a build that
	// fails.
	m.RemoveAll("/workspace/api/.devcontainer")
	m.Write("/workspace/api/.devcontainer.json", "{}")
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, "the build failed\n")
		return errors.New("exit status 1")
	}
	if out := step(); out != "building and starting the devcontainer failed: exit status 1\nthe build failed" {
		t.Errorf("failed = %q", out)
	}
}

// TestBooterRunsTheOwnerSteps: a run's dotfiles, repo and devcontainer
// steps run the owner's commands, and none of their failures fails the
// run.
func TestBooterRunsTheOwnerSteps(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	set := &gen.AgentDotfiles{Script: "true\n"}
	o, _, f := newOwner(t, set)
	o.sys, f.m = b.steps.sys, b.m
	b.m.Exec("/usr/bin/git")
	b.steps.owner = o
	f.on = func(_ context.Context, line string, _ OwnerCommand, out io.Writer) error {
		if strings.Contains(line, "clone") {
			return errors.New("exit status 128")
		}
		_, _ = io.WriteString(out, "the token is npm_s3cr3t\n")
		return nil
	}
	o.secretEnv = func(int) []string { return []string{"NPM_TOKEN=npm_s3cr3t"} }
	p := testPlan("r1", gen.StepDotfiles, gen.StepRepo, gen.StepDevcontainer)
	p.Dotfiles = &gen.AgentDotfilesPlan{}
	p.Repo = &gen.AgentRepoPlan{Url: "https://example.com/acme/api.git", Dir: "/home/ada/api"}
	b.plan(t.Context(), p)
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
		t.Errorf("result = %+v", r)
	}
	want := []string{"dotfiles started", "dotfiles succeeded", "repo started", "repo succeeded", "devcontainer started",
		"devcontainer succeeded"}
	if got := b.wire.steps(); !slices.Equal(got, want) {
		t.Errorf("steps = %q", got)
	}
	if got := f.lines(); !slices.Equal(got, []string{"sh script: true\n",
		"/usr/bin/git clone -- https://example.com/acme/api.git /home/ada/.tidepool-clone-api"}) {
		t.Errorf("ran %q", got)
	}
	// A step's line leaves with the owner's secret values masked.
	if d := b.wire.stepMessages(t)[1].Detail; d == nil || *d != "the setup script\nthe token is ***" {
		t.Errorf("the dotfiles step's detail = %v", d)
	}
	// In sync and network modes, only a home found new gets them.
	f.reset()
	yes := true
	p.Dotfiles.OnlyIfNew = &yes
	if msg, err := b.dotfiles(t.Context(), p); err != nil || !strings.Contains(msg, "isn't new") {
		t.Errorf("no restore = %q, %v", msg, err)
	}
	b.noteHomeNew(false)
	if msg, _ := b.dotfiles(t.Context(), p); !strings.Contains(msg, "isn't new") || len(f.lines()) != 0 {
		t.Errorf("restored = %q, ran %q", msg, f.lines())
	}
	b.noteHomeNew(true)
	if msg, err := b.dotfiles(t.Context(), p); err != nil || msg != "the setup script\nthe token is ***" || len(f.lines()) != 1 {
		t.Errorf("new = %q, %v", msg, err)
	}
	if b.steps.homePending() {
		t.Error("the home waits after its dotfiles ran")
	}
	// Settings that can't be read never fail the server: the step says
	// why nothing ran, and the home still waits for them, which the
	// step's report says.
	read := o.fetch
	o.fetch = func(context.Context, string, any, int64) error { return errors.New("down") }
	b.steps.setHomePending(true)
	if msg, err := b.dotfiles(t.Context(), p); err != nil || !strings.Contains(msg, "couldn't be read, so the dotfiles didn't run: down") ||
		!b.steps.homePending() {
		t.Errorf("a failed read = %q, %v, waiting %v", msg, err, b.steps.homePending())
	}
	sent := len(b.wire.stepMessages(t))
	pu := testPlan("ru", gen.StepDotfiles)
	b.plan(t.Context(), pu)
	b.wire.waitFor(t, tunnel.MessageBootstrap, 2)
	if got := b.wire.stepMessages(t)[sent:]; len(got) != 2 || got[0].DotfilesPending != nil || got[1].DotfilesPending == nil ||
		!*got[1].DotfilesPending || got[1].Status != gen.BootstrapStatusSucceeded {
		t.Errorf("the step whose settings couldn't be read sent %+v", got)
	}
	// The next run reads them, and says nothing of the sort.
	o.fetch = read
	b.plan(t.Context(), testPlan("rv", gen.StepDotfiles))
	b.wire.waitFor(t, tunnel.MessageBootstrap, 3)
	if got := b.wire.stepMessages(t); got[len(got)-1].DotfilesPending != nil || b.steps.homePending() {
		t.Errorf("the step that read its settings sent %+v", got[len(got)-1])
	}
	// A run's own error leaves with the owner's secret values masked.
	pe := testPlan("re", gen.StepRepo)
	pe.Repo = &gen.AgentRepoPlan{Url: "https://example.com/acme/api.git", Dir: "npm_s3cr3t"}
	b.plan(t.Context(), pe)
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 4)[3]); r.Ok || r.Error == nil || strings.Contains(*r.Error, "s3cr3t") {
		t.Errorf("a failed run's result = %+v", r)
	}
	// The agent's own failure fails the step, which is tried once
	// whatever the plan's attempts: a script may not be safe to run
	// twice.
	p2 := testPlan("r2", gen.StepDotfiles)
	p2.Account.Uid = 0
	b.plan(t.Context(), p2)
	if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 5)[4]); r.Ok || r.Step == nil || *r.Step != gen.StepDotfiles {
		t.Errorf("result = %+v", r)
	}
	if got := b.wire.steps(); !slices.Equal(got[len(got)-2:], []string{"dotfiles started", "dotfiles failed"}) {
		t.Errorf("steps = %q", got[len(want):])
	}
	// Without owner steps the step fails rather than panic.
	b.steps.owner = nil
	if _, err := b.dotfiles(t.Context(), testPlan("r3", gen.StepDotfiles)); err == nil {
		t.Error("dotfiles ran without owner steps")
	}
}

// TestNewHomeWaitsForDotfiles: a network or sync home found new stays
// new, in the state folder, until the last of its steps ran: the
// dotfiles step when the plan has one, and the home_seed step
// otherwise. A run that ends between the two leaves the home new, so
// the next run runs both again, though its mount or restore no longer
// finds the home new.
func TestNewHomeWaitsForDotfiles(t *testing.T) {
	t.Parallel()
	b := newBooter(t)
	o, _, f := newOwner(t, &gen.AgentDotfiles{Script: "true\n"})
	o.sys, f.m = b.steps.sys, b.m
	b.steps.owner = o
	seed := &seedArchive{}
	seed.Files = append(seed.Files, homeFile(".profile", "0644", "x"))
	b.steps.seeder = testSeeder(t, seed, t.TempDir())
	yes := true
	p := testPlan("r1", gen.HomeSeed, gen.StepDotfiles)
	p.HomeSeed, p.Dotfiles = &gen.AgentHomeSeedPlan{OnlyIfNew: &yes}, &gen.AgentDotfilesPlan{OnlyIfNew: &yes}
	seedOnly := testPlan("r1", gen.HomeSeed)
	seedOnly.HomeSeed = p.HomeSeed

	// A network home: the mount found it new.
	b.recordHome(string(gen.AgentNetworkHomeModeNetwork), true)
	b.noteHomeNew(true)
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.HasPrefix(msg, "wrote 1 files") || !b.steps.homePending() {
		t.Fatalf("home_seed before dotfiles = %q, %v, pending %v", msg, err, b.steps.homePending())
	}
	// The run ends there. The next run's mount finds the home mounted,
	// and new still.
	b.homeNew.Store(nil)
	if b.noteHomeNew(b.steps.homePending()); !*b.homeNew.Load() {
		t.Fatal("the home isn't new for the next run")
	}
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.HasPrefix(msg, "wrote 1 files") || !b.steps.homePending() {
		t.Fatalf("home_seed again = %q, %v", msg, err)
	}
	if msg, err := b.dotfiles(t.Context(), p); err != nil || msg != "the setup script" || b.steps.homePending() {
		t.Fatalf("dotfiles = %q, %v, pending %v", msg, err, b.steps.homePending())
	}
	if b.noteHomeNew(b.steps.homePending()); *b.homeNew.Load() {
		t.Error("the home is new after its dotfiles ran")
	}
	// Without a dotfiles step, home_seed is the last.
	b.recordHome(string(gen.AgentNetworkHomeModeNetwork), true)
	b.noteHomeNew(true)
	if _, err := b.homeSeed(t.Context(), seedOnly); err != nil || b.steps.homePending() {
		t.Errorf("home_seed alone left the home waiting: %v", err)
	}
	// A seed that can't be written leaves the home to the dotfiles too.
	b.recordHome(string(gen.AgentNetworkHomeModeNetwork), true)
	bad := &seedArchive{}
	bad.addArchive("a1", "big.zip", []byte("not an archive"))
	good := b.steps.seeder
	b.steps.seeder = testSeeder(t, bad, t.TempDir())
	if msg, err := b.homeSeed(t.Context(), p); err != nil || !strings.Contains(msg, "left without it") || !b.steps.homePending() {
		t.Errorf("a bad seed before dotfiles = %q, %v", msg, err)
	}
	if _, err := b.homeSeed(t.Context(), seedOnly); err != nil || b.steps.homePending() {
		t.Errorf("a bad seed alone left the home waiting: %v", err)
	}
	b.steps.seeder = good

	// A sync home: the restore found no manifest. The home_seed step
	// writes the seed, and a push after it gives the home a manifest, so
	// only the kept word says the home is new for the next run.
	b.home().mountedHome("", false)
	b.homeNew.Store(nil)
	b.noteSyncNew(true, true)
	if !*b.homeNew.Load() || !b.steps.homePending() {
		t.Fatal("a restore that found the home new wasn't kept")
	}
	if _, err := b.homeSeed(t.Context(), p); err != nil || !b.steps.homePending() {
		t.Fatalf("home_seed before dotfiles: %v", err)
	}
	b.homeNew.Store(nil)
	b.noteSyncNew(false, true)
	if !*b.homeNew.Load() {
		t.Fatal("the sync home isn't new for the next run")
	}
	f.reset()
	if _, err := b.homeSeed(t.Context(), p); err != nil {
		t.Fatal(err)
	}
	if msg, err := b.dotfiles(t.Context(), p); err != nil || msg != "the setup script" || len(f.lines()) != 1 || b.steps.homePending() {
		t.Fatalf("dotfiles = %q, %v", msg, err)
	}
	b.noteSyncNew(false, true)
	if *b.homeNew.Load() {
		t.Error("the sync home is new after its dotfiles ran")
	}
	// A reader's home is never new, and keeps no word.
	b.noteSyncNew(true, false)
	if *b.homeNew.Load() || b.steps.homePending() {
		t.Error("a reader's home is new")
	}
}

// TestNewHomeSaysItWaits: the mount that finds a network home new says
// that the home waits for its owner's dotfiles, in a run that has them
// to run, so that the control server keeps it for the home's next
// server. A temporary local home isn't the network home.
func TestNewHomeSaysItWaits(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		dotfiles bool
		local    bool
		want     bool
	}{{"with dotfiles", true, false, true}, {"without dotfiles", false, false, false}, {"a temporary home", true, true, false}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			b := newBooter(t)
			b.homes = &homeState{}
			b.homes.set(gen.AgentBootstrap{}, "vm1")
			o, _, f := newOwner(t, &gen.AgentDotfiles{Script: "true\n"})
			o.sys, f.m = b.steps.sys, b.m
			b.steps.owner = o
			unreachable := gen.AgentNetworkHomeUnreachableFail
			if tc.local {
				unreachable = gen.AgentNetworkHomeUnreachableLocal
				b.m.Exec("/usr/bin/chown")
			}
			fakeScripts(t, b.m, true, tc.local)
			p := networkPlan("r1", unreachable)
			if tc.dotfiles {
				p.Steps = append(p.Steps, gen.StepDotfiles)
				p.Dotfiles = &gen.AgentDotfilesPlan{}
			}
			b.plan(t.Context(), p)
			if r := result(t, b.wire.waitFor(t, tunnel.MessageBootstrap, 1)[0]); !r.Ok {
				t.Fatalf("result = %+v", r)
			}
			said := false
			for _, m := range b.wire.stepMessages(t) {
				if m.DotfilesPending == nil {
					continue
				}
				if m.Step != gen.NetworkMount || m.Status != gen.BootstrapStatusSucceeded || !*m.DotfilesPending {
					t.Errorf("a step said the home waits: %+v", m)
				}
				said = true
			}
			if said != tc.want {
				t.Errorf("the mount said the home waits: %v, want %v", said, tc.want)
			}
		})
	}
}

// TestExecOwner: the owner's commands run for real as the test's own
// user, the only one an agent that isn't root can run as.
func TestExecOwner(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root would change to the account's uid")
	}
	me := gen.AgentAccount{Login: "me", Uid: os.Geteuid(), Gid: os.Getegid()}
	dir := filepath.Join(t.TempDir(), "state")
	work := t.TempDir()
	run := execOwner(dir)
	var out bytes.Buffer
	// A command reads nothing: its input is empty, so one that reads it
	// goes on at once.
	err := run(t.Context(), me, OwnerCommand{Dir: work, Name: "/bin/sh", Env: []string{"WHO=owner"},
		Args: []string{"-c", "cat; read line; echo \"$WHO in $(pwd -P)\"; echo err >&2\n"}}, &out)
	real, _ := filepath.EvalSymlinks(work)
	if err != nil || out.String() != "owner in "+real+"\nerr\n" {
		t.Errorf("run = %q, %v", out.String(), err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("output files left: %v", left)
	}
	// A script is sh's input, read whole before any of it runs, so it
	// is in no process's arguments, and what it runs reads nothing.
	out.Reset()
	script := "echo \"args: $*\"\nread line; echo \"read: [$line]\"\nexit 4\necho never\n"
	err = run(t.Context(), me, OwnerCommand{Dir: work, Name: "/bin/sh", Args: []string{"-c", readScript}, Stdin: script}, &out)
	if err == nil || !strings.Contains(err.Error(), "exit status 4") || out.String() != "args: \nread: []\n" {
		t.Errorf("a script on the input = %q, %v", out.String(), err)
	}
	out.Reset()
	if err := run(t.Context(), me, OwnerCommand{Name: "/bin/sh", Args: []string{"-c", "echo no; exit 3"}}, &out); err == nil ||
		out.String() != "no\n" {
		t.Errorf("failure = %q, %v", out.String(), err)
	}
	// Another account's commands need root.
	other := gen.AgentAccount{Login: "ada", Uid: me.Uid + 1, Gid: me.Gid}
	if err := run(t.Context(), other, OwnerCommand{Name: "/bin/true"}, io.Discard); err == nil || !strings.Contains(err.Error(), "can't run commands as uid") {
		t.Errorf("another uid = %v", err)
	}
	// A state directory that can't be made, or written.
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := execOwner(filepath.Join(file, "state"))(t.Context(), me, OwnerCommand{Name: "/bin/true"}, io.Discard); err == nil {
		t.Error("a state directory under a file worked")
	}
	locked := t.TempDir()
	if err := os.Chmod(locked, 0o500); err != nil { // #nosec G302 -- a test's folder.
		t.Fatal(err)
	}
	if err := execOwner(locked)(t.Context(), me, OwnerCommand{Name: "/bin/true"}, io.Discard); err == nil {
		t.Error("a read-only state directory worked")
	}
}

// fifo makes a named pipe in a folder of the test's.
func fifo(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fifo")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestExecOwnerKillsAtTheLimit: a command still running when its time
// is up is killed with everything it started, and what it printed until
// then is kept.
func TestExecOwnerKillsAtTheLimit(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root would change to the account's uid")
	}
	me := gen.AgentAccount{Login: "me", Uid: os.Geteuid(), Gid: os.Getegid()}
	pipe := fifo(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out bytes.Buffer
	done := make(chan error, 1)
	// The script's child holds the pipe open for as long as it lives.
	go func() {
		done <- execOwner(t.TempDir())(ctx, me, OwnerCommand{Name: "/bin/sh", Env: []string{"PIPE=" + pipe, "PATH=" + ownerPath},
			Args: []string{"-c", "echo started; sleep 600 >\"$PIPE\" & wait"}}, &out)
	}()
	// Opening the pipe waits for the child to open it, so the command is
	// running by then; the limit comes now.
	r, err := os.Open(pipe) // #nosec G304 -- the test's own pipe.
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	cancel()
	if err := <-done; err == nil {
		t.Error("a killed command succeeded")
	}
	if out.String() != "started\n" {
		t.Errorf("output = %q", out.String())
	}
	// The pipe ends once nothing holds it: the child died with the
	// command, well before its 10 minutes.
	if _, err := io.ReadAll(r); err != nil {
		t.Errorf("reading the pipe: %v", err)
	}
}

// TestExecOwnerLeavesADaemon: a daemon a script starts and leaves
// running doesn't hold the command up, though it keeps the command's
// output open.
func TestExecOwnerLeavesADaemon(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root would change to the account's uid")
	}
	me := gen.AgentAccount{Login: "me", Uid: os.Geteuid(), Gid: os.Getegid()}
	dir := t.TempDir()
	var out bytes.Buffer
	err := execOwner(dir)(t.Context(), me, OwnerCommand{Name: "/bin/sh", Env: []string{"PATH=" + ownerPath},
		Args: []string{"-c", "sleep 600 & echo $!"}}, &out)
	pid, perr := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || perr != nil {
		t.Fatalf("run = %q, %v", out.String(), err)
	}
	// The daemon is still there, and is the test's to stop.
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Errorf("the daemon was gone: %v", err)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Errorf("output files left: %v", left)
	}
}

// dotfilesMessages are the dotfiles messages the agents sent, as status
// and detail.
func (e *env) dotfilesMessages(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, body := range e.sent(tunnel.MessageDotfiles) {
		var m gen.AgentDotfilesMessage
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		d := ""
		if m.Detail != nil {
			d = *m.Detail
		}
		out = append(out, string(m.Status)+": "+d)
	}
	return out
}

// TestAgentRunsDotfiles: the agent answers a dotfiles stream at once,
// and runs its last plan's account's dotfiles on its own: the run
// reports each command and then its end in dotfiles messages, with the
// owner's secret values masked. One runs at a time.
func TestAgentRunsDotfiles(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	f := &ownerFake{}
	a.boot.steps.owner.run = f.run
	a.boot.steps.owner.secretEnv = func(int) []string { return []string{"NPM_TOKEN=npm_s3cr3t"} }
	var runs atomic.Int64
	nextRun := func() int64 { return runs.Add(1) }
	// Before the agent runs, there is nothing to run them on.
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: 1}); ans.Error != "the server has no owner's account yet" {
		t.Errorf("no account = %+v", ans)
	}
	acct := ada(false)
	a.account.Store(&acct)
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: 1}); ans.Error != "the agent is stopping" {
		t.Errorf("not running = %+v", ans)
	}
	a.account.Store(nil)
	stop := run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	// Before a plan names the account, there is no one to run as.
	if _, err := tn.Dotfiles(t.Context(), nextRun()); err == nil || !strings.Contains(err.Error(), "no owner's account") {
		t.Errorf("no account = %v", err)
	}
	bad := gen.AgentAccount{Login: "ada"}
	a.account.Store(&bad)
	if _, err := tn.Dotfiles(t.Context(), nextRun()); err == nil || !strings.Contains(err.Error(), "no login, uid and gid") {
		t.Errorf("a bad account = %v", err)
	}
	a.account.Store(&acct)
	e.mu.Lock()
	e.dotfiles = &gen.AgentDotfiles{Script: "echo hi\n"}
	e.mu.Unlock()
	// The script runs until the test lets it end: the answer doesn't
	// wait for it, and a second run is refused meanwhile.
	started, release := make(chan struct{}), make(chan error)
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		started <- struct{}{}
		_, _ = io.WriteString(out, "hi, npm_s3cr3t\n")
		return <-release
	}
	ans, err := tn.Dotfiles(t.Context(), nextRun())
	if err != nil || !ans.Started || ans.Busy {
		t.Fatalf("start = %+v, %v", ans, err)
	}
	<-started
	if ans, err = tn.Dotfiles(t.Context(), nextRun()); err != nil || ans.Started || !ans.Busy {
		t.Fatalf("a second run = %+v, %v", ans, err)
	}
	// Asked whether a run is under way, it says so, and starts none.
	if ans, err = tn.Dotfiles(t.Context(), 0); err != nil || ans.Started || !ans.Busy {
		t.Fatalf("asked during a run = %+v, %v", ans, err)
	}
	// An upgrade waits for the run, as for a bootstrap's.
	if a.boot.claim() {
		t.Fatal("an upgrade claimed the agent during a dotfiles run")
	}
	claimed := make(chan bool, 1)
	go func() { claimed <- a.boot.claimWhenIdle(t.Context()) }()
	release <- nil
	if !<-claimed {
		t.Fatal("no claim after the run")
	}
	// While it upgrades, the agent starts none.
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: 99}); ans.Error != "the agent is upgrading; try again in a moment" {
		t.Errorf("a run during an upgrade = %+v", ans)
	}
	a.boot.release()
	eventually(t, "the run's end", func() bool { return len(e.sent(tunnel.MessageDotfiles)) == 2 })
	if ans, err = tn.Dotfiles(t.Context(), 0); err != nil || ans.Started || ans.Busy {
		t.Fatalf("asked after the run = %+v, %v", ans, err)
	}
	// Each message names the run it is of: the id the stream gave.
	for _, body := range e.sent(tunnel.MessageDotfiles) {
		var m gen.AgentDotfilesMessage
		if err := json.Unmarshal([]byte(body), &m); err != nil || m.Run != 3 {
			t.Errorf("message %s: run %d, %v", body, m.Run, err)
		}
	}
	if got := e.dotfilesMessages(t); !slices.Equal(got, []string{"started: the setup script", "succeeded: the setup script\nhi, ***"}) {
		t.Errorf("messages = %q", got)
	}
	if !slices.Equal(f.lines(), []string{"sh script: echo hi\n"}) {
		t.Errorf("ran %q", f.lines())
	}
	// A run in which something failed ends failed, and so does one
	// whose settings can't be read.
	eventually(t, "the next run", func() bool {
		ans, err := tn.Dotfiles(t.Context(), nextRun())
		return err == nil && ans.Started
	})
	<-started
	release <- errors.New("exit status 2")
	eventually(t, "the failed run's end", func() bool { return len(e.sent(tunnel.MessageDotfiles)) == 4 })
	if got := e.dotfilesMessages(t)[3]; got != "failed: the setup script failed: exit status 2\nhi, ***" {
		t.Errorf("failed run = %q", got)
	}
	e.mu.Lock()
	e.dotfiles = nil
	e.mu.Unlock()
	eventually(t, "the run without settings", func() bool {
		ans, err := tn.Dotfiles(t.Context(), nextRun())
		return err == nil && ans.Started
	})
	eventually(t, "its end", func() bool { return len(e.sent(tunnel.MessageDotfiles)) == 5 })
	if got := e.dotfilesMessages(t)[4]; !strings.HasPrefix(got, "failed: the dotfiles settings couldn't be read, so the dotfiles didn't run: ") {
		t.Errorf("no settings = %q", got)
	}
	// The end of a run that ends while no tunnel is open is kept, and
	// the next tunnel takes it, once.
	e.mu.Lock()
	e.dotfiles = &gen.AgentDotfiles{Script: "echo hi\n"}
	e.mu.Unlock()
	eventually(t, "the run that outlives its tunnel", func() bool {
		ans, err := tn.Dotfiles(t.Context(), nextRun())
		return err == nil && ans.Started
	})
	<-started
	a.out.use(nil)
	release <- nil
	var end string
	eventually(t, "the end no tunnel took", func() bool {
		a.dotMu.Lock()
		defer a.dotMu.Unlock()
		end = string(a.dotEnd)
		return end != ""
	})
	if !strings.Contains(end, `"status":"succeeded"`) {
		t.Errorf("the end kept = %q", end)
	}
	// A run whose end no tunnel took isn't over for the control server:
	// asked, the agent says it has one, and sends the end, so the next
	// answer is that it has none.
	asked := tunnel.Header{Type: tunnel.TypeDotfiles, Probe: true}
	a.dotMu.Lock()
	if ans := a.startDotfiles(t.Context(), asked); !ans.Busy {
		t.Errorf("asked as an end is being sent = %+v", ans)
	}
	a.dotMu.Unlock()
	if ans := a.startDotfiles(t.Context(), asked); !ans.Busy {
		t.Errorf("asked with an end no tunnel took = %+v", ans)
	}
	held := newWire()
	a.out.use(held)
	if ans := a.startDotfiles(t.Context(), asked); !ans.Busy {
		t.Errorf("asked as the end goes out = %+v", ans)
	}
	if got := held.of(tunnel.MessageDotfiles); len(got) != 1 || got[0] != end {
		t.Errorf("asking sent %q", got)
	}
	if ans := a.startDotfiles(t.Context(), asked); ans.Ended == 0 || ans != (tunnel.DotfilesAnswer{Ended: ans.Ended, Status: "succeeded"}) ||
		!strings.Contains(end, fmt.Sprintf(`"run":%d`, ans.Ended)) {
		t.Errorf("asked after the end went out = %+v", ans)
	}
	a.dotMu.Lock()
	a.dotEnd = []byte(end)
	a.dotMu.Unlock()
	w := newWire()
	a.out.use(w)
	a.sendDotfilesEnd()
	a.sendDotfilesEnd()
	if got := w.of(tunnel.MessageDotfiles); len(got) != 1 || got[0] != end {
		t.Errorf("sent on the next tunnel = %q", got)
	}
	// A run isn't its stream's or its tunnel's, and ends with the agent,
	// which waits for it.
	f.on = func(ctx context.Context, _ string, _ OwnerCommand, _ io.Writer) error {
		started <- struct{}{}
		<-ctx.Done()
		return ctx.Err()
	}
	eventually(t, "the last run", func() bool {
		ans, err := tn.Dotfiles(t.Context(), nextRun())
		return err == nil && ans.Started
	})
	<-started
	stop()
	// Its end went out, or is kept for a tunnel when the agent's
	// stopping had closed this one first.
	got := w.of(tunnel.MessageDotfiles)
	a.dotMu.Lock()
	last := string(a.dotEnd)
	a.dotMu.Unlock()
	if len(got) == 3 {
		last = got[2]
	}
	if len(got) < 2 || !strings.Contains(last, "the dotfiles didn't run: context canceled") {
		t.Errorf("the stopped run sent %q and kept %q", got, last)
	}
}
