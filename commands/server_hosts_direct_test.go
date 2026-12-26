package commands

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

func TestHostDirectOptions(t *testing.T) {
	t.Parallel()
	var userErr, ensureErr error
	o := hostDirectOptions(&pki.PKI{}, &tunnel.Hub{}, func(_ context.Context, id string) (auth.User, error) { return auth.User{ID: id}, userErr },
		func(_ context.Context, u auth.User, got gateway.Target) (bool, error) {
			if want := (gateway.Target{Agent: pki.Identity{Kind: pki.KindHost, ID: "h1"}, Name: "web1", Login: "ada"}); u.ID != "u1" || got != want {
				t.Errorf("an account for %s at %+v", u.ID, got)
			}
			return false, ensureErr
		})
	if _, err := o.Agent(t.Context(), "h1", tunnel.DirectSet{}); !errors.Is(err, tunnel.ErrNoTunnel) {
		t.Errorf("without a tunnel = %v", err)
	}
	if o.Online("h1") {
		t.Error("online without a tunnel")
	}
	account := func() error { return o.Account(t.Context(), "u1", hosts.Host{ID: "h1", Name: "web1"}, "ada") }
	if err := account(); err != nil {
		t.Errorf("made = %v", err)
	}
	ensureErr = &gateway.Refusal{Code: gateway.CodeHopFailed, Message: "taken"}
	if e, ok := errors.AsType[*hosts.DirectAccountError](account()); !ok || e.Message != "taken" {
		t.Errorf("refused = %v", e)
	}
	ensureErr = errors.New("boom")
	if err := account(); !errors.Is(err, ensureErr) {
		t.Errorf("failed = %v", err)
	}
	userErr = errors.New("no user")
	if err := account(); !errors.Is(err, userErr) {
		t.Errorf("without the user = %v", err)
	}
}

type fakeLeases struct {
	s      hosts.DirectSession
	err    error
	opened string
}

func (f *fakeLeases) DirectSession(context.Context, string, string) (hosts.DirectSession, error) {
	return f.s, f.err
}

func (f *fakeLeases) DirectOpened(_ context.Context, host, lease string) error {
	f.opened = host + " " + lease
	return f.err
}

func TestDirectOwners(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	keep := config.RetentionTimes{}
	f := &fakeLeases{s: hosts.DirectSession{HostName: "web1", UserID: "u1", Username: "ada", Login: "deploy", Since: at, Recording: "output", Retention: keep}}
	d := directOwners{h: f}
	want := recording.DirectOwner{HostName: "web1", UserID: "u1", Username: "ada", Login: "deploy", Since: at, Policy: "output", Retention: recording.RetentionOf(keep)}
	if o, err := d.DirectOwner(t.Context(), "h1", "l1"); err != nil || o != want {
		t.Errorf("owner = %+v, %v", o, err)
	}
	if err := d.DirectOpened(t.Context(), "h1", "l1"); err != nil || f.opened != "h1 l1" {
		t.Errorf("opened %q, %v", f.opened, err)
	}
	f.err = hosts.ErrNotFound
	if _, err := d.DirectOwner(t.Context(), "h1", "l1"); !errors.Is(err, recording.ErrDirectInvalid) {
		t.Errorf("no lease = %v", err)
	}
	f.err = errors.New("boom")
	if _, err := d.DirectOwner(t.Context(), "h1", "l1"); !errors.Is(err, f.err) {
		t.Errorf("failed = %v", err)
	}
}
