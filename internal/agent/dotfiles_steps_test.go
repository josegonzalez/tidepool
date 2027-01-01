package agent

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/clock"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/devcontainer"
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
		if _, _, err := o.devcontainer(t.Context(), a, p); err == nil {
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
	step := func() (string, *devcontainer.Record) {
		t.Helper()
		out, rec, err := o.devcontainer(t.Context(), a, plan)
		if err != nil {
			t.Fatal(err)
		}
		return out, rec
	}
	if out, rec := step(); !strings.Contains(out, "no devcontainer.json") || rec != nil {
		t.Errorf("none = %q, %+v", out, rec)
	}
	m.Write("/workspace/api/.devcontainer/devcontainer.json", "{}")
	if out, rec := step(); !strings.Contains(out, "the devcontainer CLI isn't installed on this server") ||
		rec == nil || rec.Error != "the devcontainer CLI isn't installed" || rec.UID != a.Uid || rec.LocalFolder != "/workspace/api" {
		t.Errorf("no CLI = %q, %+v", out, rec)
	}
	m.Exec("/usr/local/bin/devcontainer")
	if out, rec := step(); !strings.Contains(out, "Docker isn't installed on this server") || rec.Error != "Docker isn't installed" {
		t.Errorf("no docker = %q, %+v", out, rec)
	}
	if len(f.lines()) != 0 {
		t.Errorf("ran %q", f.lines())
	}
	m.Exec("/usr/bin/docker")
	m.Write(groupFile, "docker:x:998:ada\n")
	// An up that doesn't say which container it started.
	if out, rec := step(); !strings.HasPrefix(out, "building and starting the devcontainer; sessions start on the server itself") ||
		rec.Error == "" ||
		!slices.Equal(f.lines(), []string{"/usr/local/bin/devcontainer up --docker-path /usr/bin/docker --workspace-folder /workspace/api"}) ||
		f.cmds[0].Dir != "/workspace/api" || !slices.Equal(f.cmds[0].Groups, []uint32{998}) {
		t.Errorf("up = %q, %+v, ran %q, %+v", out, rec, f.lines(), f.cmds)
	}
	id := strings.Repeat("ab", 32)
	upLine := `{"outcome":"success","containerId":"` + id + `","remoteUser":"vscode","remoteWorkspaceFolder":"/workspaces/api"}`
	f.on = func(_ context.Context, line string, _ OwnerCommand, out io.Writer) error {
		switch {
		case strings.Contains(line, " up "):
			_, _ = io.WriteString(out, "[1 ms] Start: Run: docker build\n"+upLine+"\n")
		case strings.Contains(line, "inspect"):
			_, _ = io.WriteString(out, `["PATH=/usr/local/bin:/usr/bin","HOME=/home/vscode"]`+"\n")
		}
		return nil
	}
	// The remoteEnv can't be read: sessions enter without it.
	f.reset()
	out, rec := step()
	if !strings.Contains(out, "without its remoteEnv") || rec.Error != "" || rec.Container != id || rec.RemoteUser != "vscode" ||
		rec.Workspace != "/workspaces/api" || rec.LocalFolder != "/workspace/api" || len(rec.Env) != 0 {
		t.Errorf("no remoteEnv = %q, %+v", out, rec)
	}
	// So is it while a secret file can't be read, which leaves out what up
	// printed.
	stateDir := o.stateDir
	o.stateDir, o.files = t.TempDir(), nil
	if err := o.saveSecretFiles(secretFilesState{UID: a.Uid, Paths: []string{"/home/ada/.npmrc"}}); err != nil {
		t.Fatal(err)
	}
	f.onProbe = func(line string) error {
		if strings.HasSuffix(line, "/.npmrc") {
			return exitStatus(1)
		}
		return nil
	}
	if out, unread := step(); unread.Container != id || unread.Error != "" || !strings.Contains(out, "what it printed is left out") ||
		strings.Contains(out, "docker build") {
		t.Errorf("with an unread secret file = %q, %+v", out, unread)
	}
	o.stateDir, o.files, f.onProbe = stateDir, nil, nil
	// The remote user is checked, and docker talks to Tidepool's daemon.
	check := "/usr/bin/docker --config " + devcontainer.DockerConfigDir + " --host " + devcontainer.DockerSocket +
		" exec -u vscode -- " + id + " true"
	if !slices.Contains(f.lines(), check) {
		t.Errorf("ran %q", f.lines())
	}
	// Its remoteEnv, resolved against the container's variables.
	f.config = "[2 ms] log line\n" + `{"configuration":{},"mergedConfiguration":{"remoteEnv":{` +
		`"PATH":"${containerEnv:PATH}:/opt/bin","EDITOR":"vim","LATER":"${localWorkspaceFolder}"}}}`
	out, rec = step()
	if !strings.Contains(out, "without the remoteEnv variables LATER") ||
		!slices.Equal(rec.Env, []string{"EDITOR=vim", "PATH=/usr/local/bin:/usr/bin:/opt/bin"}) {
		t.Errorf("remoteEnv = %q, %+v", out, rec)
	}
	f.config = `{"mergedConfiguration":{"remoteEnv":{"EDITOR":"vim"}}}`
	if out, rec := step(); !strings.Contains(out, "sessions start in the devcontainer") || strings.Contains(out, "without") ||
		!slices.Equal(rec.Env, []string{"EDITOR=vim"}) {
		t.Errorf("all resolved = %q, %+v", out, rec)
	}
	f.config = `{"mergedConfiguration":{}}`
	if out, rec := step(); !strings.Contains(out, "sessions start in the devcontainer") || len(rec.Env) != 0 {
		t.Errorf("no remoteEnv set = %q, %+v", out, rec)
	}
	// A remote user that isn't in the container.
	on := f.on
	f.on = func(ctx context.Context, line string, c OwnerCommand, out io.Writer) error {
		if strings.HasSuffix(line, " true") {
			return errors.New("unable to find user vscode")
		}
		return on(ctx, line, c, out)
	}
	if out, rec := step(); !strings.Contains(out, "sessions start on the server itself: its remote user vscode can't run") ||
		!strings.Contains(rec.Error, "remote user vscode") {
		t.Errorf("no remote user = %q, %+v", out, rec)
	}
	f.on = on
	// An up whose result names no container sessions can run in.
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, `{"outcome":"success","containerId":"`+id+`","remoteUser":"a b","remoteWorkspaceFolder":"/w"}`+"\n")
		return nil
	}
	if out, rec := step(); !strings.Contains(out, "sessions start on the server itself") || !strings.Contains(rec.Error, "remote user") {
		t.Errorf("bad user = %q, %+v", out, rec)
	}
	// The other place a devcontainer.json may be, and a build that
	// fails.
	m.RemoveAll("/workspace/api/.devcontainer")
	m.Write("/workspace/api/.devcontainer.json", "{}")
	f.on = func(_ context.Context, _ string, _ OwnerCommand, out io.Writer) error {
		_, _ = io.WriteString(out, "the build failed\n")
		return errors.New("exit status 1")
	}
	if out, rec := step(); out != "building and starting the devcontainer failed: exit status 1\nthe build failed" ||
		rec.Error != "its build failed" {
		t.Errorf("failed = %q, %+v", out, rec)
	}
}

// TestDevcontainerRecordKept: the step writes the owner's record where
// the login shell reads it, root's, and removes it when the repository
// has no devcontainer.
func TestDevcontainerRecordKept(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	s.rootUID = uint32(os.Geteuid()) // #nosec G115 -- a uid fits.
	o, _, f := newOwner(t, &gen.AgentDotfiles{})
	o.sys, f.m = s.sys, m
	s.owner = o
	m.Exec("/usr/bin/chown")
	a := ada(false)
	plan := &gen.AgentRepoPlan{Url: "https://example.com/acme/api.git", Dir: "/workspace/api"}
	m.Write("/workspace/api/.devcontainer.json", "{}")
	file := devcontainer.File(devcontainer.Dir, a.Uid)
	if _, err := s.devcontainer(t.Context(), a, plan); err != nil {
		t.Fatal(err)
	}
	var rec devcontainer.Record
	if err := json.Unmarshal([]byte(m.Read(file)), &rec); err != nil || rec.Error != "the devcontainer CLI isn't installed" {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	// The record is root's and its group's alone: the remote
	// environment may hold secrets.
	mode := func() os.FileMode {
		info, err := os.Stat(m.Path(file))
		if err != nil {
			t.Fatal(err)
		}
		return info.Mode().Perm()
	}
	if got := mode(); got != 0o440 || !slices.Contains(m.Ran(), "chown 0:"+strconv.Itoa(a.Gid)+" "+file+".new") {
		t.Errorf("mode %o, ran %q", got, m.Ran())
	}
	for _, d := range []string{devcontainer.Dir, devcontainer.DockerConfigDir} {
		if info, err := os.Stat(m.Path(d)); err != nil || info.Mode().Perm() != 0o755 {
			t.Errorf("folder %s = %v, %v", d, info, err)
		}
	}
	// Its mode is set again when the record didn't change.
	_ = os.Chmod(m.Path(file), 0o644)
	if _, err := s.devcontainer(t.Context(), a, plan); err != nil || mode() != 0o440 {
		t.Errorf("unchanged: %o, %v", mode(), err)
	}
	// chown missing or failing fails the step.
	m.Fail("chown", errors.New("exit status 1"), "not permitted")
	if _, err := s.devcontainer(t.Context(), a, plan); err == nil || !strings.Contains(err.Error(), "chown failed") {
		t.Errorf("a failed chown: %v", err)
	}
	m.Fail("chown", nil, "")
	m.RemoveAll("/usr/bin/chown")
	if _, err := s.devcontainer(t.Context(), a, plan); err == nil || !strings.Contains(err.Error(), "chown isn't installed") {
		t.Errorf("no chown: %v", err)
	}
	m.Exec("/usr/bin/chown")
	// A run without a devcontainer step removes every record.
	s.clearDevcontainers()
	if has(m, file) {
		t.Error("the record outlived a plan without the step")
	}
	s.clearDevcontainers()
	if _, err := s.devcontainer(t.Context(), a, plan); err != nil {
		t.Fatal(err)
	}
	m.RemoveAll("/workspace/api/.devcontainer.json")
	if _, err := s.devcontainer(t.Context(), a, plan); err != nil || has(m, file) {
		t.Errorf("no devcontainer left its record: %v", err)
	}
	// Removing a record that isn't there is no failure.
	if err := s.keepDevcontainer(t.Context(), a, nil); err != nil {
		t.Error(err)
	}
	// A record that isn't valid isn't written.
	if err := s.keepDevcontainer(t.Context(), a, &devcontainer.Record{UID: a.Uid, Container: "x"}); err == nil || has(m, file) {
		t.Errorf("an invalid record = %v", err)
	}
	// The owner's step failing is the step's failure.
	if _, err := s.devcontainer(t.Context(), a, nil); err == nil {
		t.Error("no plan succeeded")
	}
	// A folder that can't be made fails the step.
	m.RemoveAll(devcontainer.Dir)
	m.Write(devcontainer.Dir, "a file")
	m.Write("/workspace/api/.devcontainer.json", "{}")
	if _, err := s.devcontainer(t.Context(), a, plan); err == nil {
		t.Error("a record was kept in a file")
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
	if ans := a.startDotfiles(t.Context(), tunnel.Header{Run: 99}); ans.Error != upgradingError {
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
	// The end is kept a moment before the run is over, and the agent is
	// busy until then.
	a.boot.waitIdle(t.Context())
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

// followEnv is an agent's steps with ada's devcontainer record, and the
// Docker and devcontainer CLI followDevcontainer asks.
type followEnv struct {
	t     *testing.T
	s     steps
	m     *agenttest.Machine
	f     *ownerFake
	a     gen.AgentAccount
	file  string
	last  followed
	now   time.Time
	gone  bool
	ps    string
	state string
	// during runs as the new container's remote user is checked, whose
	// failure is noUser's.
	during func()
	noUser error
	// user is what the container runs as.
	user string
	// labels are the images' labels, as JSON, by container, and noImage
	// is set when a container's image can't be read.
	labels  map[string]string
	noImage bool
}

var goneID, rebuiltID = strings.Repeat("ab", 32), strings.Repeat("cd", 32)

func newFollowEnv(t *testing.T) *followEnv {
	t.Helper()
	o, m, f := newOwner(t, &gen.AgentDotfiles{})
	e := &followEnv{t: t, m: m, f: f, a: ada(false), now: time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC), state: "true false false 42"}
	e.s = steps{records: &devcontainerRecords{}, sys: o.sys, owner: o, rootUID: uint32(os.Geteuid())} // #nosec G115 -- a uid fits.
	e.file = devcontainer.File(devcontainer.Dir, e.a.Uid)
	m.Exec("/usr/bin/chown")
	m.Exec("/usr/bin/docker")
	m.Exec("/usr/local/bin/devcontainer")
	m.Handle("docker", func(_ context.Context, out io.Writer, args []string) error {
		switch id := args[len(args)-1]; {
		case slices.Contains(args, "{{.Image}}"):
			if e.noImage {
				return errors.New("exit status 1")
			}
			_, _ = io.WriteString(out, "sha256:"+id+"\n")
		case slices.Contains(args, "image"):
			_, _ = io.WriteString(out, cmp.Or(e.labels[strings.TrimPrefix(id, "sha256:")], "null")+"\n")
		case slices.Contains(args, "inspect"):
			if id == goneID && e.gone {
				_, _ = io.WriteString(errorsOf(out), "Error: No such container: "+goneID+"\n")
				return errors.New("exit status 1")
			}
			_, _ = io.WriteString(out, id+" "+e.state+"\n")
		case slices.Contains(args, "ps"):
			if e.ps == "fail" {
				return errors.New("exit status 1")
			}
			_, _ = io.WriteString(out, e.ps)
		}
		return nil
	})
	f.on = func(_ context.Context, line string, _ OwnerCommand, out io.Writer) error {
		switch {
		case strings.HasSuffix(line, " true"):
			if e.during != nil {
				e.during()
			}
			return e.noUser
		case strings.Contains(line, "{{.Config.User}}"):
			_, _ = io.WriteString(out, e.user+"\n")
		case strings.Contains(line, "{{json .Config.Env}}"):
			_, _ = io.WriteString(out, `["PATH=/bin"]`+"\n")
		}
		return nil
	}
	return e
}

func (e *followEnv) write(rec devcontainer.Record) {
	e.t.Helper()
	b, err := devcontainer.Marshal(rec)
	if err != nil {
		e.t.Fatal(err)
	}
	_ = os.Chmod(e.m.Path(e.file), 0o644)
	e.m.Write(e.file, string(b))
}

// follow follows once and returns the record then, empty without one.
func (e *followEnv) follow() (devcontainer.Record, error) {
	e.t.Helper()
	err := e.s.followDevcontainer(e.t.Context(), e.a, &e.last, e.now)
	var got devcontainer.Record
	_ = json.Unmarshal([]byte(e.m.Read(e.file)), &got)
	return got, err
}

// still follows once and wants the record of the old container kept.
func (e *followEnv) still(what string) {
	e.t.Helper()
	if got, _ := e.follow(); got.Container != goneID {
		e.t.Errorf("%s: %+v", what, got)
	}
}

func oldRecord(uid int) devcontainer.Record {
	return devcontainer.Record{UID: uid, Container: goneID, RemoteUser: "vscode", Workspace: "/workspaces/api",
		LocalFolder: "/workspace/api", Env: []string{"EDITOR=vim"}}
}

// newConfig is what the devcontainer CLI prints of a container rebuilt
// with other settings.
const newConfig = `{"configuration":{},"workspace":{"workspaceFolder":"/srv/api"},"mergedConfiguration":{"remoteUser":"node",` +
	`"remoteEnv":{"EDITOR":"nano","PATH":"${containerEnv:PATH}:/x"}}}`

// TestFollowDevcontainer: a container rebuilt under another id is found
// by its folder's label once the old one is gone, and the record takes
// its settings as they are now.
func TestFollowDevcontainer(t *testing.T) {
	t.Parallel()
	e := newFollowEnv(t)
	e.f.config = newConfig
	// No record.
	if got, err := e.follow(); err != nil || got.Container != "" {
		t.Errorf("none = %+v, %v", got, err)
	}
	old := oldRecord(e.a.Uid)
	e.write(old)
	// No docker.
	e.m.RemoveAll("/usr/bin/docker")
	if e.still("no docker"); len(e.m.Ran()) != 0 {
		t.Errorf("ran %q", e.m.Ran())
	}
	e.m.Exec("/usr/bin/docker")
	e.still("the container is there")
	// It's gone: none, or several, running in its folder leaves it.
	e.gone = true
	for _, out := range []string{"", goneID + "\n" + rebuiltID + "\n", "fail"} {
		e.ps = out
		e.still("ps " + out)
	}
	e.ps = rebuiltID + "\n"
	// The step builds one: it is the step's to record, whose container
	// runs before its setup commands have.
	done := e.s.buildDevcontainer()
	e.still("while the step builds")
	done()
	got, err := e.follow()
	want := devcontainer.Record{UID: e.a.Uid, Container: rebuiltID, RemoteUser: "node", Workspace: "/srv/api",
		LocalFolder: "/workspace/api", Env: []string{"EDITOR=nano", "PATH=/bin:/x"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("rebuilt = %+v, %v", got, err)
	}
	ps := "docker --config " + devcontainer.DockerConfigDir + " --host " + devcontainer.DockerSocket +
		" ps --quiet --no-trunc --filter label=devcontainer.local_folder=/workspace/api --filter status=running"
	if !slices.Contains(e.m.Ran(), ps) {
		t.Errorf("ran %q", e.m.Ran())
	}
	if info, err := os.Stat(e.m.Path(e.file)); err != nil || info.Mode().Perm() != 0o440 {
		t.Errorf("mode = %v, %v", info, err)
	}
	// Without a remoteUser it is the container's user, or root.
	e.f.config = `{"workspace":{"workspaceFolder":"/w"},"mergedConfiguration":{}}`
	for user, want := range map[string]string{"games:games": "games", "": "root"} {
		e.user = user
		e.write(old)
		if got, err := e.follow(); err != nil || got.RemoteUser != want || got.Workspace != "/w" || len(got.Env) != 0 {
			t.Errorf("user %q = %+v, %v", user, got, err)
		}
	}
	// Records it doesn't follow: one without a folder, another
	// account's.
	for _, r := range []devcontainer.Record{{UID: e.a.Uid, Error: "its build failed"},
		{UID: e.a.Uid, Container: goneID, RemoteUser: "vscode", Workspace: "/w"}, oldRecord(e.a.Uid + 1)} {
		e.write(r)
		if got, err := e.follow(); err != nil || got.Container != r.Container {
			t.Errorf("%+v = %+v, %v", r, got, err)
		}
	}
	// An owner no command can run as.
	e.write(old)
	e.s.owner = nil
	if _, err := e.follow(); err == nil {
		t.Error("followed without the owner's commands")
	}
}

// TestFollowIgnoresAnImagesLabel: a container whose image claims the
// repository's folder isn't the owner's devcontainer, whatever they run
// it for, and doesn't hide theirs. An image that carries a devcontainer's
// metadata, or another folder, is one the CLI's containers may be from.
func TestFollowIgnoresAnImagesLabel(t *testing.T) {
	t.Parallel()
	e := newFollowEnv(t)
	e.f.config, e.gone = newConfig, true
	other := strings.Repeat("ef", 32)
	e.labels = map[string]string{other: `{"devcontainer.local_folder":"/workspace/api","devcontainer.config_file":"/workspace/api/.devcontainer/devcontainer.json"}`,
		rebuiltID: `{"devcontainer.metadata":"[{\"remoteUser\":\"node\"}]","devcontainer.local_folder":"/home/dev/elsewhere"}`}
	e.write(oldRecord(e.a.Uid))
	e.ps = other + "\n"
	e.still("an image's label")
	if lines := e.f.lines(); len(lines) != 0 {
		t.Errorf("ran %q", lines)
	}
	// An image that can't be read says nothing.
	e.noImage = true
	if got, err := e.follow(); err == nil || got.Container != goneID {
		t.Errorf("no image = %+v, %v", got, err)
	}
	e.noImage = false
	e.labels[other+"x"] = "nonsense"
	e.ps = other + "x\n"
	if got, err := e.follow(); err == nil || got.Container != goneID {
		t.Errorf("unreadable labels = %+v, %v", got, err)
	}
	e.ps = other + "\n" + rebuiltID + "\n"
	if got, err := e.follow(); err != nil || got.Container != rebuiltID {
		t.Errorf("beside the owner's = %+v, %v", got, err)
	}
}

// TestFollowDevcontainerKeepsTheSteps: a record the step wrote, or
// removed, while the agent read the old one and asked Docker stays, with
// its user, workspace and remoteEnv, and so does one the step is about
// to write.
func TestFollowDevcontainerKeepsTheSteps(t *testing.T) {
	t.Parallel()
	e := newFollowEnv(t)
	e.f.config, e.gone, e.ps = newConfig, true, rebuiltID+"\n"
	e.write(oldRecord(e.a.Uid))
	e.during = e.s.clearDevcontainers
	if got, err := e.follow(); err != nil || got.Container != "" {
		t.Errorf("a removed record came back: %+v, %v", got, err)
	}
	stepped := devcontainer.Record{UID: e.a.Uid, Container: strings.Repeat("ef", 32), RemoteUser: "step", Workspace: "/workspaces/step",
		LocalFolder: "/workspace/api", Env: []string{"EDITOR=step"}}
	e.write(oldRecord(e.a.Uid))
	e.during = func() {
		if err := e.s.keepDevcontainer(t.Context(), e.a, &stepped); err != nil {
			t.Error(err)
		}
	}
	if got, err := e.follow(); err != nil || !reflect.DeepEqual(got, stepped) {
		t.Errorf("the step's record was written over: %+v, %v", got, err)
	}
	e.write(oldRecord(e.a.Uid))
	e.during = func() { e.s.buildDevcontainer() }
	e.still("a step that began meanwhile")
}

// TestFollowUnusableDevcontainer: one sessions can't use is recorded
// with why, which is said once, and is looked at again later; one the
// owner starts after a build that failed is entered.
func TestFollowUnusableDevcontainer(t *testing.T) {
	t.Parallel()
	e := newFollowEnv(t)
	e.f.config, e.gone, e.ps = newConfig, true, rebuiltID+"\n"
	e.noUser = errors.New("exit status 126")
	e.write(oldRecord(e.a.Uid))
	// It stopped meanwhile: that says nothing of its user.
	e.state = "false false false 0"
	e.still("one that stopped")
	e.state = "true false false 42"
	got, err := e.follow()
	if err == nil || !strings.Contains(err.Error(), "remote user node can't run") || got.Container != "" ||
		got.Error != "its remote user node can't run a command in it" || got.LocalFolder != "/workspace/api" {
		t.Errorf("no user = %+v, %v", got, err)
	}
	ran := len(e.f.lines())
	if _, err := e.follow(); err != nil || len(e.f.lines()) != ran {
		t.Errorf("asked again at once: %v", err)
	}
	// Later, the same trouble isn't said again.
	e.now = e.now.Add(followRetry)
	if _, err := e.follow(); err != nil || len(e.f.lines()) == ran {
		t.Errorf("later = %v", err)
	}
	// Another container is looked at at once.
	e.noUser = nil
	e.ps = strings.Repeat("ef", 32) + "\n"
	if got, err := e.follow(); err != nil || got.RemoteUser != "node" || got.Error != "" {
		t.Errorf("fixed = %+v, %v", got, err)
	}
	// Its configuration, or the CLI that reads it, may be missing.
	e.f.config = ""
	e.write(devcontainer.Record{UID: e.a.Uid, LocalFolder: "/workspace/api", Error: "its build failed"})
	if got, err := e.follow(); err == nil || got.Error != "its configuration couldn't be read" {
		t.Errorf("no configuration = %+v, %v", got, err)
	}
	e.last = followed{}
	e.m.RemoveAll("/usr/local/bin/devcontainer")
	if got, err := e.follow(); err == nil || got.Error != "the devcontainer CLI isn't installed" {
		t.Errorf("no CLI = %+v, %v", got, err)
	}
	// The agent stopping says nothing of the container.
	e.last = followed{}
	e.write(oldRecord(e.a.Uid))
	ctx, cancel := context.WithCancel(t.Context())
	e.m.Exec("/usr/local/bin/devcontainer")
	e.f.config, e.noUser, e.during = newConfig, errors.New("killed"), cancel
	if err := e.s.followDevcontainer(ctx, e.a, &e.last, e.now); !errors.Is(err, context.Canceled) || !strings.Contains(e.m.Read(e.file), goneID) {
		t.Errorf("stopping = %v, record %s", err, e.m.Read(e.file))
	}
	// A record that can't be written.
	e.noUser, e.during = nil, nil
	e.m.RemoveAll("/usr/bin/chown")
	if _, err := e.follow(); err == nil || !strings.Contains(err.Error(), "chown") {
		t.Errorf("no chown = %v", err)
	}
}

// TestWatchDevcontainer: the agent follows the account's devcontainer
// on its clock, until it stops.
func TestWatchDevcontainer(t *testing.T) {
	t.Parallel()
	s, m := newSteps(t)
	m.Exec("/usr/bin/docker")
	c := clock.NewFake(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC))
	a := &Agent{clock: c, log: slog.New(slog.DiscardHandler), boot: &booter{steps: s}}
	acct := ada(false)
	rec := devcontainer.Record{UID: acct.Uid, Container: strings.Repeat("ab", 32), RemoteUser: "vscode", Workspace: "/w", LocalFolder: "/w"}
	b, _ := devcontainer.Marshal(rec)
	m.Write(devcontainer.File(devcontainer.Dir, acct.Uid), string(b))
	m.Fail("docker", errors.New("exit status 1"), "No such container")
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { a.watchDevcontainer(ctx); close(done) }()
	eventually(t, "the agent to watch", func() bool { return c.Waiters() == 1 })
	// Without an account it asks nothing.
	c.Advance(devcontainerEvery)
	a.account.Store(&acct)
	eventually(t, "a question to Docker", func() bool { c.Advance(devcontainerEvery); return len(m.Ran()) > 0 })
	cancel()
	<-done
}
