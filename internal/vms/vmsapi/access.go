package vmsapi

import (
	"context"
	"errors"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The access rules of servers (§13.2), shared by the API and the web
// UI's server pages so both check them one way.

// ErrCreateLimited means an API token limited to servers asked to create
// one.
var ErrCreateLimited = errors.New("vmsapi: a token limited to servers can't create one")

// Sees reports whether the principal may see and act on the server: its
// owner, or an admin acting as one (auth.Principal.ActsAsAdmin), through
// a token that isn't limited to other servers.
func Sees(p *auth.Principal, v vms.VM) bool {
	return p.AllowsServer(v.ID) && (p.ActsAsAdmin() || v.OwnerID == p.User.ID)
}

// Visible returns the server with the id when the principal sees it, and
// vms.ErrNotFound when it doesn't, as for a server that doesn't exist.
func Visible(ctx context.Context, svc *vms.Service, p *auth.Principal, id string) (vms.VM, error) {
	v, err := svc.Get(ctx, id)
	if err != nil {
		return vms.VM{}, err
	}
	if !Sees(p, v) {
		return vms.VM{}, vms.ErrNotFound
	}
	return v, nil
}

// Narrow limits f to the servers the principal sees: its own unless it
// acts as an admin, and only those a limited token names.
func Narrow(p *auth.Principal, f *vms.Filter) {
	if !p.ActsAsAdmin() {
		f.OwnerID = p.User.ID
	}
	if p.Method == auth.MethodToken && len(p.Servers) > 0 {
		f.IDs = p.Servers
	}
}

// CanCreate reports whether the principal may create a server at all:
// any signed-in user but an API token limited to servers.
func CanCreate(p *auth.Principal) bool {
	return p != nil && (p.Method != auth.MethodToken || len(p.Servers) == 0)
}

// PermsFunc returns a user's effective permissions.
type PermsFunc func(ctx context.Context, userID string) (permissions.Permissions, error)

// CreatorFor returns who a create by the principal is for, with the
// templates they may use: any for an admin, and their permission sets'
// for a developer. A token limited to servers answers ErrCreateLimited.
func CreatorFor(ctx context.Context, p *auth.Principal, perms PermsFunc) (vms.Creator, error) {
	if !CanCreate(p) {
		return vms.Creator{}, ErrCreateLimited
	}
	c := vms.Creator{UserID: p.User.ID, Username: p.User.Username, Perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	if !p.IsAdmin() {
		var err error
		if c.Perms, err = perms(ctx, p.User.ID); err != nil {
			return vms.Creator{}, err
		}
	}
	return c, nil
}
