package vmsapi_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmsapi"
)

func TestAccessRules(t *testing.T) {
	t.Parallel()
	admin := &auth.Principal{User: auth.User{ID: "u1"}, Role: auth.RoleAdmin, Method: auth.MethodSession}
	adminRead := &auth.Principal{User: auth.User{ID: "u1"}, Role: auth.RoleAdmin, Method: auth.MethodToken, Scope: auth.ScopeRead}
	dev := &auth.Principal{User: auth.User{ID: "u2"}, Role: auth.RoleDeveloper, Method: auth.MethodSession}
	limited := &auth.Principal{User: auth.User{ID: "u2"}, Role: auth.RoleDeveloper, Method: auth.MethodToken,
		Scope: auth.ScopeVMControl, Servers: []string{"a"}}
	mine, theirs := vms.VM{ID: "a", OwnerID: "u2"}, vms.VM{ID: "b", OwnerID: "u3"}

	for _, c := range []struct {
		p           *auth.Principal
		mine, other bool
	}{{admin, true, true}, {adminRead, false, false}, {dev, true, false}, {limited, true, false}} {
		if vmsapi.Sees(c.p, mine) != c.mine || vmsapi.Sees(c.p, theirs) != c.other {
			t.Errorf("%+v sees %v %v", c.p, vmsapi.Sees(c.p, mine), vmsapi.Sees(c.p, theirs))
		}
	}

	var f vms.Filter
	vmsapi.Narrow(admin, &f)
	if f.OwnerID != "" || f.IDs != nil {
		t.Errorf("admin filter %+v", f)
	}
	f = vms.Filter{}
	vmsapi.Narrow(limited, &f)
	if f.OwnerID != "u2" || !slices.Equal(f.IDs, []string{"a"}) {
		t.Errorf("limited filter %+v", f)
	}

	if vmsapi.CanCreate(nil) || vmsapi.CanCreate(limited) || !vmsapi.CanCreate(dev) {
		t.Error("CanCreate")
	}
	ctx := context.Background()
	broken := errors.New("broken")
	perms := func(context.Context, string) (permissions.Permissions, error) {
		return permissions.Permissions{Templates: []string{"go-dev"}}, nil
	}
	if c, err := vmsapi.CreatorFor(ctx, admin, nil); err != nil || !c.Perms.CanUseTemplate("anything") {
		t.Errorf("admin creator %+v %v", c, err)
	}
	if c, err := vmsapi.CreatorFor(ctx, dev, perms); err != nil || c.UserID != "u2" || !slices.Equal(c.Perms.Templates, []string{"go-dev"}) {
		t.Errorf("developer creator %+v %v", c, err)
	}
	if _, err := vmsapi.CreatorFor(ctx, limited, perms); !errors.Is(err, vmsapi.ErrCreateLimited) {
		t.Errorf("limited creator: %v", err)
	}
	if _, err := vmsapi.CreatorFor(ctx, dev, func(context.Context, string) (permissions.Permissions, error) {
		return permissions.Permissions{}, broken
	}); !errors.Is(err, broken) {
		t.Errorf("broken permissions: %v", err)
	}
}
