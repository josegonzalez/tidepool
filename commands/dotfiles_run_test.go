package commands

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestDotfilesRunCLI runs dotfiles run, and a create with a repository,
// against the servers API. It sets the environment and swaps stdout, so
// it isn't parallel.
func TestDotfilesRunCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	if out := ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait", "--repo", "git@example.com:acme/api.git",
		"--branch", "main", "--json"); !strings.Contains(out, `"repo": "git@example.com:acme/api.git"`) ||
		!strings.Contains(out, `"branch": "main"`) {
		t.Errorf("create = %q", out)
	}
	if out := fail(t, "create", "sly-fox", "--template", "go-dev", "--no-wait", "--repo", "https://bob:pw@example.com/x.git"); !strings.Contains(out, "repo") {
		t.Errorf("a repo with a password = %q", out)
	}
	if out := fail(t, "create", "sly-fox", "--template", "go-dev", "--no-wait", "--branch", "main"); !strings.Contains(out, "branch") {
		t.Errorf("a branch without a repo = %q", out)
	}
	// A token can't ask for a repository on a template that builds
	// devcontainers.
	s.CreateTemplate("contained", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "devcontainers": true}`)
	if out := fail(t, "create", "sly-fox", "--template", "contained", "--no-wait", "--repo", "https://example.com/x.git"); !strings.Contains(out, "browser session") {
		t.Errorf("a repo on a devcontainer template = %q", out)
	}
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'calm-heron'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(id); err != nil {
		t.Fatal(err)
	}
	// The agent takes the run and reports it, as its messages would.
	reports := []vms.DotfilesReport{{Status: vms.StatusStarted, Detail: "the setup script"},
		{Status: vms.StatusSucceeded, Detail: "the setup script\nhello from the script"}}
	s.DotfilesRun = func(ctx context.Context, id string, run int64) (vms.AgentAnswer, error) {
		for _, r := range reports {
			r.Run = run
			if err := s.Service.ReportDotfiles(ctx, id, r); err != nil {
				return vms.AgentAnswer{State: vms.DotfilesIdle}, err
			}
		}
		return vms.AgentAnswer{State: vms.DotfilesStarted}, nil
	}
	// The run's lines are printed as they come, and not the lines
	// before it.
	r := runCLI(t, "dotfiles", "run", "calm-heron")
	out := r.stdout + r.stderr
	if r.code != 0 {
		t.Fatalf("run = %d: %s", r.code, out)
	}
	for _, want := range []string{"  dotfiles started: the setup script\n", "  dotfiles succeeded: the setup script\n          | hello from the script\n",
		"Ran your dotfiles on calm-heron: the setup script\n"} {
		if strings.Count(out, want) != 1 {
			t.Errorf("run lacks %q: %q", want, out)
		}
	}
	if strings.Contains(out, "asked to run") || strings.Contains(out, "running\n") || strings.Contains(out, "hello from the script\nhello") {
		t.Errorf("run printed lines that aren't the run's: %q", out)
	}
	if out := ok(t, "dotfiles", "run", "calm-heron", "--json"); !strings.Contains(out, `"status": "succeeded"`) ||
		!strings.Contains(out, `"step": "dotfiles"`) || strings.Contains(out, "Ran your dotfiles") {
		t.Errorf("--json = %q", out)
	}
	// A run in which something failed prints what it has and fails.
	reports = []vms.DotfilesReport{{Status: vms.StatusFailed, Detail: "install.sh failed: exit status 1\nboom"}}
	if out := fail(t, "dotfiles", "run", "calm-heron"); !strings.Contains(out, "boom") ||
		!strings.Contains(out, "the dotfiles didn't all run on calm-heron: install.sh failed: exit status 1") {
		t.Errorf("failed run = %q", out)
	}
	// Without the wait, the command returns once the run is started.
	if out := ok(t, "dotfiles", "run", "calm-heron", "--no-wait"); !strings.Contains(out, "Started your dotfiles on calm-heron") ||
		strings.Contains(out, "boom") {
		t.Errorf("--no-wait = %q", out)
	}
	if out := ok(t, "dotfiles", "run", "calm-heron", "--no-wait", "--json"); !strings.Contains(out, `"event_id": `) {
		t.Errorf("--no-wait --json = %q", out)
	}
	// The agent's failure, and a server that isn't there.
	s.DotfilesRun = func(context.Context, string, int64) (vms.AgentAnswer, error) {
		return vms.AgentAnswer{State: vms.DotfilesIdle}, errors.New("the server has no owner's account yet")
	}
	if out := fail(t, "dotfiles", "run", "calm-heron"); !strings.Contains(out, "no owner's account") {
		t.Errorf("failure = %q", out)
	}
	if out := fail(t, "dotfiles", "run", "nobody"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("nobody = %q", out)
	}
}

// dotfilesFollower follows a run on the server v for a test, on clk,
// saying on opened each time a stream answers.
func dotfilesFollower(t *testing.T, s *serversAPI, clk *clock.Fake, v gen.VM, opened chan openedStream) *follower {
	t.Helper()
	meta := command.NewMeta(t.Context(), "tidepool", "dev")
	meta.Ui = cli.NewMockUi()
	client := &http.Client{Transport: &streamOpened{base: http.DefaultTransport, opened: opened}}
	return &follower{c: &apiCommand{Meta: *meta, server: s.url, token: "bob", httpClient: client}, clk: clk, v: v, id: v.Id,
		wait: time.Minute, late: "the dotfiles run", until: func(gen.VMEvent) (bool, error) { return false, nil }}
}

// TestDotfilesRunWait: following a run ends when the run's time is up,
// and when the server stops running. The clock is fake.
func TestDotfilesRunWait(t *testing.T) {
	t.Parallel()
	s := newServersAPI(t)
	s.drain.Store(false)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "calm-heron"})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	running := gen.VM{Id: v.ID, Name: v.Name, State: "running"}
	clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	opened := make(chan openedStream, 4)

	// A run that never ends: the wait runs out.
	f := dotfilesFollower(t, s, clk, running, opened)
	done := make(chan error, 1)
	go func() {
		_, err := f.run()
		done <- err
	}()
	<-opened
	if err := clk.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if err := <-done; err == nil || !strings.Contains(err.Error(), "the dotfiles run on calm-heron didn't end within 1m0s") {
		t.Errorf("a run that never ends = %v", err)
	}

	// The server stops while the run is followed.
	f = dotfilesFollower(t, s, clk, running, opened)
	go func() {
		_, err := f.run()
		done <- err
	}()
	<-opened
	if _, _, err := s.Service.Stop(s.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "so the dotfiles run ended with it") {
		t.Errorf("a server that stops = %v", err)
	}
	// One that isn't running to begin with ends the wait at once.
	f = dotfilesFollower(t, s, clk, gen.VM{Id: v.ID, Name: v.Name, State: "stopped"}, opened)
	if _, err := f.run(); err == nil || !strings.Contains(err.Error(), "server calm-heron is stopped") {
		t.Errorf("a stopped server = %v", err)
	}
}

// TestCreateWaitsForOwnerSteps: without --wait-timeout, create's wait
// grows by the limit of each of the owner's own steps the server
// starts, once; with it, the wait is what was asked.
func TestCreateWaitsForOwnerSteps(t *testing.T) {
	t.Parallel()
	s := newServersAPI(t)
	s.drain.Store(false)
	if _, err := s.Dotfiles.Set(s.Ctx, vmstest.Bob, dotfiles.Settings{Script: "true\n"}); err != nil {
		t.Fatal(err)
	}
	clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	for name, auto := range map[string]bool{"auto": true, "asked": false} {
		v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}},
			vms.CreateRequest{Name: name, Repo: "https://example.com/acme/api.git"})
		if err != nil {
			t.Fatal(err)
		}
		_ = s.Drain()
		p, err := s.Service.Plan(t.Context(), v.ID, s.AgentSerial(v.ID))
		if err != nil {
			t.Fatal(err)
		}
		opened := make(chan openedStream, 4)
		f := dotfilesFollower(t, s, clk, gen.VM{Id: v.ID, Name: v.Name, State: "bootstrapping"}, opened)
		f.until, f.wait, f.auto = nil, defaultWait, auto
		done := make(chan error, 1)
		go func() {
			_, err := f.run()
			done <- err
		}()
		<-opened
		// The steps start, the dotfiles twice as a line read again
		// would, and the run ends.
		for _, step := range []string{vms.StepAccount, vms.StepDotfiles, vms.StepDotfiles, vms.StepRepo} {
			if err := s.Service.ReportStep(t.Context(), v.ID, vms.StepReport{Run: p.Run, Step: step, Status: vms.StatusStarted}); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Service.Bootstrapped(t.Context(), v.ID, vms.Result{Run: p.Run, OK: true}); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := defaultWait
		if auto {
			want += 25 * time.Minute
		}
		if f.wait != want || !f.ends.Equal(clk.Now().Add(want)) {
			t.Errorf("%s: the wait = %s until %s, want %s", name, f.wait, f.ends, want)
		}
	}
	// create's own wait is the default when no timeout is asked, and
	// grows the same way.
	meta := command.NewMeta(t.Context(), "tidepool", "dev")
	meta.Ui = cli.NewMockUi()
	c := &CreateCommand{apiCommand: apiCommand{Meta: *meta, server: s.url, token: "bob"}, clock: clk}
	if v, err := c.follow(gen.VM{Id: "x", Name: "n", State: "running"}); err != nil || v.State != "running" {
		t.Errorf("follow of a running server = %+v, %v", v, err)
	}
	if f := c.FlagSet().Lookup("wait-timeout"); f == nil || f.DefValue != "0s" {
		t.Errorf("--wait-timeout's default = %+v", f)
	}
}

func TestDotfilesRunText(t *testing.T) {
	t.Parallel()
	c := &DotfilesRunCommand{apiCommand: apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	if c.Synopsis() == "" || !strings.Contains(c.Help(), "dotfiles run") || len(c.Examples()) != 2 || len(c.Arguments()) != 1 {
		t.Error("the command's text is incomplete")
	}
	flags := c.AutocompleteFlags()
	for _, name := range []string{"--no-wait", "--wait-timeout", "--server"} {
		if _, ok := flags[name]; !ok {
			t.Errorf("flags lack %s: %v", name, flags)
		}
	}
	// Without a tunnel there is no agent to ask.
	if _, err := agentDotfilesRunner(tunnel.NewTunnelHub(tunnel.RegistryOptions{}))(t.Context(), "vm1", 7); !errors.Is(err, tunnel.ErrNoTunnel) ||
		errors.Is(err, vms.ErrDotfilesUnanswered) {
		t.Errorf("no tunnel = %v", err)
	}
	// The agent's answers, and one that was lost.
	for ans, want := range map[tunnel.DotfilesAnswer]vms.DotfilesState{{Started: true}: vms.DotfilesStarted, {Busy: true}: vms.DotfilesTaken,
		{}: vms.DotfilesIdle} {
		if got, err := dotfilesState(ans, nil); err != nil || got.State != want {
			t.Errorf("dotfilesState(%+v) = %v, %v", ans, got, err)
		}
	}
	if got, err := dotfilesState(tunnel.DotfilesAnswer{Ended: 7, Status: "succeeded"}, nil); err != nil ||
		got != (vms.AgentAnswer{State: vms.DotfilesIdle, Ended: 7, Status: "succeeded"}) {
		t.Errorf("the last run that ended = %+v, %v", got, err)
	}
	lost := fmt.Errorf("%w: the stream closed", tunnel.ErrDotfilesUnanswered)
	if _, err := dotfilesState(tunnel.DotfilesAnswer{}, lost); !errors.Is(err, vms.ErrDotfilesUnanswered) || !errors.Is(err, tunnel.ErrDotfilesUnanswered) {
		t.Errorf("a lost answer = %v", err)
	}
}
