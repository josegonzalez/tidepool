package auth

import (
	"context"
	"crypto/tls"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

func TestInviteURL(t *testing.T) {
	t.Parallel()
	cfg := config.Default()
	r := httptest.NewRequest(http.MethodPost, "http://tidepool.test/admin/invites", nil)
	if got := InviteURL(cfg, r, "tpi_a+b"); got != "http://tidepool.test/invite?token=tpi_a%2Bb" {
		t.Errorf("on the request's host = %q", got)
	}
	r.TLS = &tls.ConnectionState{}
	if got := InviteURL(cfg, r, "tpi_x"); got != "https://tidepool.test/invite?token=tpi_x" {
		t.Errorf("over TLS = %q", got)
	}
	cfg.Server.PublicURL = "https://tidepool.example.com/"
	if got := InviteURL(cfg, r, "tpi_x"); got != "https://tidepool.example.com/invite?token=tpi_x" {
		t.Errorf("on public_url = %q", got)
	}
}

// inviteAs makes an invite for role as the admin by.
func (e *env) inviteAs(by User, role string, ttl time.Duration) (string, Invite) {
	e.t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/", nil)
	r = r.WithContext(WithPrincipal(r.Context(), &Principal{User: by, Role: by.Role}))
	token, inv, err := e.svc.CreateInvite(r, role, ttl)
	if err != nil {
		e.t.Fatal(err)
	}
	return token, inv
}

func TestListInvites(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	ada := e.addUser("ada", RoleAdmin, false)
	bea := e.addUser("bea", RoleAdmin, false)
	if got, err := e.svc.ListInvites(ctx); err != nil || len(got) != 0 {
		t.Fatalf("no invites = %v, %v", got, err)
	}
	_, short := e.inviteAs(ada, RoleDeveloper, time.Hour)
	e.clock.Advance(time.Minute)
	_, dev := e.inviteAs(ada, RoleDeveloper, 0)
	e.clock.Advance(time.Minute)
	_, adm := e.inviteAs(bea, RoleAdmin, 0)
	e.clock.Advance(time.Minute)
	_, revoked := e.inviteAs(ada, RoleDeveloper, 0)
	if err := e.svc.RevokeInvite(ctx, revoked.ID); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	token, _ := e.inviteAs(ada, RoleDeveloper, 0)
	if c := e.browser().do(http.MethodPost, "/api/invites/accept",
		jsonBody(map[string]string{"token": token, "username": "cy", "password": testPassword})).Code; c != http.StatusCreated {
		t.Fatalf("accept: %d", c)
	}

	got, err := e.svc.ListInvites(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{adm.ID, dev.ID, short.ID}
	if len(got) != len(want) {
		t.Fatalf("pending = %+v, want %v", got, want)
	}
	for i, id := range want {
		if got[i].ID != id || !got[i].Usable {
			t.Errorf("invite %d = %+v, want %s usable", i, got[i], id)
		}
	}
	if got[0].CreatedByName != "bea" || got[0].Role != RoleAdmin || got[0].ExpiresAt.Location() != time.UTC {
		t.Errorf("admin invite = %+v", got[0])
	}

	// Demoting the inviter makes the admin invite unusable, and the
	// hour-long invite expires.
	if _, err := e.svc.UpdateUser(ctx, &Principal{User: ada, Role: RoleAdmin}, bea.ID, UserChange{Role: ptr(RoleDeveloper)}); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Hour)
	got, err = e.svc.ListInvites(ctx)
	if err != nil || len(got) != 2 {
		t.Fatalf("after expiry = %+v, %v", got, err)
	}
	if got[0].ID != adm.ID || got[0].Usable || got[1].ID != dev.ID || !got[1].Usable {
		t.Errorf("after demotion = %+v", got)
	}

	// Disabling the inviter makes every invite of theirs unusable.
	cal := e.addUser("cal", RoleAdmin, false)
	if _, err := e.svc.SetDisabled(ctx, &Principal{User: cal, Role: RoleAdmin}, ada.ID, true); err != nil {
		t.Fatal(err)
	}
	if got, _ = e.svc.ListInvites(ctx); got[1].Usable {
		t.Errorf("after disabling = %+v", got)
	}

	_ = e.st.Close()
	if _, err := e.svc.ListInvites(ctx); err == nil {
		t.Error("listing on a closed store worked")
	}
}

func TestListAssignments(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	zed := e.addUser("Zed", RoleDeveloper, false)
	amy := e.addUser("amy", RoleDeveloper, false)
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("devs")})
	if err != nil {
		t.Fatal(err)
	}
	if u, err := e.svc.UserByName(ctx, "ZED"); err != nil || u.ID != zed.ID {
		t.Errorf("UserByName = %+v, %v", u, err)
	}
	if _, err := e.svc.UserByName(ctx, "nobody"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UserByName(nobody) = %v", err)
	}
	if got, err := e.svc.ListAssignments(ctx, ps.ID); err != nil || len(got) != 0 {
		t.Fatalf("unassigned = %v, %v", got, err)
	}
	ops, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("ops")})
	if err != nil {
		t.Fatal(err)
	}
	api, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("API")})
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []struct{ kind, id string }{{SubjectUser, zed.ID}, {SubjectGroup, ops.ID}, {SubjectUser, amy.ID}, {SubjectGroup, api.ID}} {
		if err := e.svc.SetAssigned(ctx, a.kind, a.id, ps.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	got, err := e.svc.ListAssignments(ctx, ps.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := []Assignment{{SubjectUser, amy.ID, "amy"}, {SubjectUser, zed.ID, "Zed"}, {SubjectGroup, api.ID, "API"}, {SubjectGroup, ops.ID, "ops"}}
	if len(got) != len(want) {
		t.Fatalf("assignments = %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("assignment %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	_ = e.st.Close()
	if _, err := e.svc.ListAssignments(ctx, ps.ID); err == nil {
		t.Error("listing on a closed store worked")
	}
}
