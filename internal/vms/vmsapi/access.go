package vmsapi

import (
	"context"
	"errors"
	"maps"
	"slices"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The access rules of servers (§13.2), shared by the API and the web
// UI's server pages so both check them one way.

// ErrCreateLimited means an API token limited to servers asked to create
// one.
var ErrCreateLimited = errors.New("vmsapi: a token limited to servers can't create one")

// Sees reports whether the principal may see and act on the server as
// its owner does: its owner, or an admin acting as one
// (auth.Principal.ActsAsAdmin), through a token that isn't limited to
// other servers. A user the server is shared with reaches it through
// ReachOf.
func Sees(p *auth.Principal, v vms.VM) bool {
	return p.AllowsServer(v.ID) && (p.ActsAsAdmin() || v.OwnerID == p.User.ID)
}

// Visible returns the server with the id when the principal sees it as
// its owner does (Sees), and vms.ErrNotFound when it doesn't, as for a
// server that doesn't exist: what only owners and admins do goes
// through it.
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

// ErrNotAllowed means the server is shared with the caller, without the
// server action they asked for.
var ErrNotAllowed = errors.New("vmsapi: the server is shared with you without that permission")

// Reach is how a principal reaches a server.
type Reach struct {
	// Owner is set for the server's owner and an admin acting as one.
	Owner bool
	// Access is what the grants on the server give the principal, when
	// it is shared with them (§7.17.1): an admin it is shared with has
	// both.
	Access auth.ServerAccess
}

// Sees reports whether the principal sees the server at all.
func (r Reach) Sees() bool { return r.Owner || r.Access.Shared }

// Can reports whether the principal may take the server action
// (internal/permissions' ServerActions): the owner any, and a user the
// server is shared with those their grants hold.
func (r Reach) Can(action string) bool { return r.Owner || r.Access.Can(action) }

// Actions are the server actions a user the server is shared with may
// take, nil for its owner.
func (r Reach) Actions() []string {
	if r.Owner {
		return nil
	}
	return r.Access.Actions()
}

// ReachOf returns how the principal reaches the server.
func ReachOf(ctx context.Context, p *auth.Principal, v vms.VM) (Reach, error) {
	r := Reach{Owner: Sees(p, v)}
	if p == nil || v.OwnerID == p.User.ID || v.State == vms.StateTerminated {
		return r, nil
	}
	a, err := p.ServerAccess(ctx, v.ID)
	if a.Shared {
		r.Access = a
	}
	return r, err
}

// Allowed returns the server with the id when the principal may take the
// server action on it, or with an empty action when they see it at all:
// its owner, an admin acting as one, or a user it is shared with whose
// grants hold the action. A server the principal doesn't see answers
// vms.ErrNotFound, and one shared with them without the action
// ErrNotAllowed.
func Allowed(ctx context.Context, svc *vms.Service, p *auth.Principal, id, action string) (vms.VM, Reach, error) {
	v, err := svc.Get(ctx, id)
	if err != nil {
		return vms.VM{}, Reach{}, err
	}
	r, err := ReachOf(ctx, p, v)
	switch {
	case err != nil:
		return vms.VM{}, Reach{}, err
	case !r.Sees():
		return vms.VM{}, Reach{}, vms.ErrNotFound
	case action != "" && !r.Can(action):
		return vms.VM{}, r, ErrNotAllowed
	}
	return v, r, nil
}

// CanConnect reports whether the principal may open a session on the
// server: its owner, or a user it is shared with whose grants hold
// connect (§7.17.1). An admin reaches another user's server as anyone
// else does, with a grant.
func CanConnect(ctx context.Context, p *auth.Principal, v vms.VM) (bool, error) {
	if p == nil || !p.AllowsServer(v.ID) {
		return false, nil
	}
	if v.OwnerID == p.User.ID {
		return true, nil
	}
	a, err := p.ServerAccess(ctx, v.ID)
	return a.Can(permissions.ServerConnect), err
}

// Narrow limits f to the servers the principal sees as their owner
// does: its own unless it acts as an admin, and only those a limited
// token names.
func Narrow(p *auth.Principal, f *vms.Filter) {
	if !p.ActsAsAdmin() {
		f.OwnerID = p.User.ID
	}
	if p.Method == auth.MethodToken && len(p.Servers) > 0 {
		f.IDs = p.Servers
	}
}

// NarrowShared limits f as Narrow does, and lists the servers shared
// with the principal too. It returns what the principal may do on
// each.
func NarrowShared(ctx context.Context, p *auth.Principal, f *vms.Filter) (map[string]auth.ServerAccess, error) {
	Narrow(p, f)
	shared, err := p.SharedServers(ctx)
	if err != nil {
		return nil, err
	}
	// An admin, who lists every server, needs none added.
	if f.OwnerID != "" {
		f.SharedIDs = slices.Sorted(maps.Keys(shared))
	}
	return shared, nil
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
