package commands

import (
	"context"
	"errors"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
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
