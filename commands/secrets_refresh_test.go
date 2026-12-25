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

	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestSecretsRefreshCLI runs secrets refresh against the servers API.
// It sets the environment and swaps stdout, so it isn't parallel.
func TestSecretsRefreshCLI(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	ok(t, "create", "calm-heron", "--template", "go-dev", "--no-wait")
	var id string
	if err := s.Store.DB().QueryRow(`SELECT id FROM vms WHERE name = 'calm-heron'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(id); err != nil {
		t.Fatal(err)
	}
	// The agent takes the refresh and reports its end, as its message
	// would.
	end := vms.SecretsReport{Status: vms.StatusSucceeded, Detail: "fetched 1 secrets: 1 environment variables, 0 files written\ntoken (store vault)"}
	s.SecretsRefresh = func(ctx context.Context, id string, run int64) (vms.AgentAnswer, error) {
		r := end
		r.Run = run
		if err := s.Service.ReportSecrets(ctx, id, r); err != nil {
			return vms.AgentAnswer{State: vms.DotfilesIdle}, err
		}
		return vms.AgentAnswer{State: vms.DotfilesStarted}, nil
	}
	r := runCLI(t, "secrets", "refresh", "calm-heron")
	out := r.stdout + r.stderr
	if r.code != 0 {
		t.Fatalf("refresh = %d: %s", r.code, out)
	}
	for _, want := range []string{"  secrets succeeded: fetched 1 secrets", "Refreshed the secrets of calm-heron: fetched 1 secrets: 1 environment variables, 0 files written.",
		"running ones keep theirs"} {
		if strings.Count(out, want) != 1 {
			t.Errorf("refresh lacks %q: %q", want, out)
		}
	}
	if out := ok(t, "secrets", "refresh", "calm-heron", "--json"); !strings.Contains(out, `"status": "succeeded"`) ||
		!strings.Contains(out, `"step": "secrets"`) || strings.Contains(out, "Refreshed") {
		t.Errorf("--json = %q", out)
	}
	// A refresh that failed prints what it has and fails.
	end = vms.SecretsReport{Status: vms.StatusFailed, Detail: "the secrets weren't refreshed: the secret token (store vault): HTTP 403"}
	if out := fail(t, "secrets", "refresh", "calm-heron"); !strings.Contains(out, "the secrets weren't refreshed on calm-heron: the secrets weren't refreshed: the secret token") {
		t.Errorf("failed refresh = %q", out)
	}
	if out := ok(t, "secrets", "refresh", "calm-heron", "--no-wait"); !strings.Contains(out, "Started refreshing the secrets of calm-heron") {
		t.Errorf("--no-wait = %q", out)
	}
	if out := ok(t, "secrets", "refresh", "calm-heron", "--no-wait", "--json"); !strings.Contains(out, `"event_id": `) {
		t.Errorf("--no-wait --json = %q", out)
	}
	// The cap per minute, the agent's failure, and a server that isn't
	// there.
	fail(t, "secrets", "refresh", "calm-heron")
	if out := fail(t, "secrets", "refresh", "calm-heron"); !strings.Contains(out, "too many secrets refreshes") {
		t.Errorf("past the cap = %q", out)
	}
	s.Clock.Advance(2 * vms.SecretsRefreshTimeout)
	s.SecretsRefresh = func(context.Context, string, int64) (vms.AgentAnswer, error) {
		return vms.AgentAnswer{State: vms.DotfilesIdle}, errors.New("its version can't refresh secrets; upgrade it")
	}
	if out := fail(t, "secrets", "refresh", "calm-heron"); !strings.Contains(out, "upgrade it") {
		t.Errorf("failure = %q", out)
	}
	if out := fail(t, "secrets", "refresh", "nobody"); !strings.Contains(out, `no server "nobody"`) {
		t.Errorf("nobody = %q", out)
	}
}

func TestSecretsRefreshText(t *testing.T) {
	t.Parallel()
	c := &SecretsRefreshCommand{apiCommand: apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev")}}
	if c.Synopsis() == "" || !strings.Contains(c.Help(), "secrets refresh") || len(c.Examples()) != 2 || len(c.Arguments()) != 1 {
		t.Error("the command's text is incomplete")
	}
	flags := c.AutocompleteFlags()
	for _, name := range []string{"--no-wait", "--wait-timeout", "--server"} {
		if _, ok := flags[name]; !ok {
			t.Errorf("flags lack %s: %v", name, flags)
		}
	}
	if _, err := agentSecretsRefresher(tunnel.NewTunnelHub(tunnel.RegistryOptions{}))(t.Context(), "vm1", 7); !errors.Is(err, tunnel.ErrNoTunnel) {
		t.Errorf("no tunnel = %v", err)
	}
	if got, err := secretsState(tunnel.DotfilesAnswer{Started: true}, nil); err != nil || got.State != vms.DotfilesStarted {
		t.Errorf("started = %v, %v", got, err)
	}
	lost := fmt.Errorf("%w: the stream closed", tunnel.ErrSecretsUnanswered)
	if _, err := secretsState(tunnel.DotfilesAnswer{}, lost); !errors.Is(err, vms.ErrSecretsUnanswered) {
		t.Errorf("a lost answer = %v", err)
	}
	if _, err := secretsState(tunnel.DotfilesAnswer{}, fmt.Errorf("%w: no", tunnel.ErrRefused)); err == nil || !strings.Contains(err.Error(), "upgrade it") {
		t.Errorf("an older agent = %v", err)
	}
}

// TestSecretsRefreshWait: following a refresh ends when --wait-timeout
// runs out, and, with the reason, when the server stops meanwhile. The
// command follows
// one the server's agent never reports the end of; its clock is fake.
// It sets the environment, so it isn't parallel.
func TestSecretsRefreshWait(t *testing.T) {
	s := newServersAPI(t)
	s.useToken(t, "bob")
	s.drain.Store(false)
	v, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "calm-heron"})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Drain()
	if err := s.Bootstrap(v.ID); err != nil {
		t.Fatal(err)
	}
	s.SecretsRefresh = func(_ context.Context, _ string, run int64) (vms.AgentAnswer, error) {
		if run == 0 {
			return vms.AgentAnswer{State: vms.DotfilesIdle}, nil
		}
		return vms.AgentAnswer{State: vms.DotfilesStarted}, nil
	}
	clk := clock.NewFake(time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC))
	opened := make(chan openedStream, 4)
	type ended struct {
		code int
		out  string
	}
	done := make(chan ended, 1)
	refresh := func() {
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		ui := cli.NewMockUi()
		meta.Ui = ui
		c := &SecretsRefreshCommand{apiCommand: apiCommand{Meta: *meta,
			httpClient: &http.Client{Transport: &streamOpened{base: http.DefaultTransport, opened: opened}}}, clock: clk}
		code := c.Run([]string{"calm-heron", "--wait-timeout", "1m"})
		done <- ended{code, ui.OutputWriter.String() + ui.ErrorWriter.String()}
	}
	// follow starts the command and waits for its stream.
	follow := func() {
		t.Helper()
		go refresh()
		select {
		case <-opened:
		case got := <-done:
			t.Fatalf("the refresh wasn't followed: %d %q", got.code, got.out)
		}
	}
	follow()
	if err := clk.BlockUntil(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Minute)
	if got := <-done; got.code == 0 || !strings.Contains(got.out, "the secrets refresh on calm-heron didn't end within 1m0s") {
		t.Errorf("a refresh that never ends = %d %q", got.code, got.out)
	}
	follow()
	if _, _, err := s.Service.Stop(s.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	if got := <-done; got.code == 0 || !strings.Contains(got.out, "the secrets weren't refreshed: the server is stopping") {
		t.Errorf("a server that stops = %d %q", got.code, got.out)
	}
}
