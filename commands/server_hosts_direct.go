package commands

import (
	"context"
	"errors"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// hostDirectOptions are what direct logins to registered hosts need (PRD
// §7.35.4): certificates from the SSH CA, the hosts' agents, and ensure, which
// has an agent make a user's own account before they log in to it.
func hostDirectOptions(keys *pki.PKI, tunnels *tunnel.Hub, user func(ctx context.Context, id string) (auth.User, error),
	ensure func(ctx context.Context, u auth.User, t gateway.Target) (bool, error)) hosts.DirectOptions {
	return hosts.DirectOptions{Sign: keys.SignUserCert,
		Agent: func(ctx context.Context, hostID string, d tunnel.DirectSet) ([]string, error) {
			return tunnel.DirectAgent(ctx, tunnels, pki.Identity{Kind: pki.KindHost, ID: hostID}, d)
		},
		Online: func(hostID string) bool {
			_, ok := tunnels.Get(pki.Identity{Kind: pki.KindHost, ID: hostID})
			return ok
		},
		Account: func(ctx context.Context, userID string, h hosts.Host, login string) error {
			u, err := user(ctx, userID)
			if err != nil {
				return err
			}
			_, err = ensure(ctx, u, gateway.Target{Agent: pki.Identity{Kind: pki.KindHost, ID: h.ID}, Name: h.Name, Login: login})
			if r, ok := errors.AsType[*gateway.Refusal](err); ok {
				return &hosts.DirectAccountError{Message: r.Message}
			}
			return err
		}}
}

// checkHostDirect has the direct logins to registered hosts looked at again
// when what a user may do, or their keys, change.
func checkHostDirect(a *auth.Service, h *hosts.Service) {
	h.OnAccess(func(string) { h.CheckDirect() })
	a.OnAccessChanged(func([]string) { h.CheckDirect() })
	a.OnUserDisabled(func(string) { h.CheckDirect() })
	a.OnKeyDeleted(func(string, string) { h.CheckDirect() })
	a.OnProxyUnlinked(func(string) { h.CheckDirect() })
}
