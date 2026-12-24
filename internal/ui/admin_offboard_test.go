package ui

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/offboard"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers/providertest"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// offboardSite is a signed-in site over a servers env, with offboarding.
func offboardSite(t *testing.T) (*site, *vmstest.Env) {
	t.Helper()
	env := vmstest.New(t, &providertest.Fake{Name: "fake", Volumes: true})
	s := newSiteOn(t, env.Store, env.Clock, nil, func(o *Options) {
		o.VMs, o.Feed = env.Service, env.Feed
		o.Permissions = func(context.Context, string) (permissions.Permissions, error) {
			return permissions.Permissions{Templates: []string{permissions.Any}}, nil
		}
		o.Offboard = offboard.New(offboard.Options{Store: env.Store, Recorder: env.Recorder, Feed: env.Feed, Servers: env.Service,
			Users: o.Auth, Clock: env.Clock})
	})
	// The env's users came first, so the bootstrap admin wasn't made.
	if _, err := s.svc.CreateUser(env.Ctx, auth.NewUser{Username: "admin", Role: auth.RoleAdmin, Password: adminPassword}); err != nil {
		t.Fatal(err)
	}
	return s, env
}

func TestUserPageOffboarding(t *testing.T) {
	t.Parallel()
	s, env := offboardSite(t)
	admin := signedInAdmin(t, s)
	page := "/admin/users/" + vmstest.Bob
	// Bob's server, terminated, leaves its volumes.
	v, job, err := env.Service.Create(env.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "alpha"})
	if err != nil {
		t.Fatal(err)
	}
	env.RunOK(job)
	if _, job, err = env.Service.Terminate(env.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	env.RunOK(job)
	// An enabled user has no offboarding card.
	if w := admin.send(http.MethodGet, page, nil); strings.Contains(w.Body.String(), "data-offboarding") {
		t.Error("an enabled user has an offboarding card")
	}
	expectRedirect(t, admin.send(http.MethodPost, page+"/disable", url.Values{}), page+"?saved=disabled")
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data-offboarding", "Data deleted",
		"Holds now", "0 server(s), 2 volume(s), 0 snapshot(s)", "Move the date", "Hold the data", "Transfer volumes")

	// The date.
	expectRedirect(t, admin.send(http.MethodPost, page+"/offboarding", url.Values{"delete_after": {"2027-03-01"}}), page+"?saved=offboard_date")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=offboard_date", nil), http.StatusOK, "The deletion date is moved", `value="2027-03-01"`)
	expectPage(t, admin.send(http.MethodPost, page+"/offboarding", url.Values{"delete_after": {"soon"}}), http.StatusBadRequest, "Choose a date.")

	// The hold.
	expectPage(t, admin.send(http.MethodPost, page+"/hold", url.Values{"reason": {""}}), http.StatusBadRequest, "reason")
	expectRedirect(t, admin.send(http.MethodPost, page+"/hold", url.Values{"reason": {"legal hold"}}), page+"?saved=held")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=held", nil), http.StatusOK, "The user&#39;s data is held", "legal hold",
		"by admin", "not while held", "Release the hold")
	expectRedirect(t, admin.send(http.MethodPost, page+"/release", url.Values{}), page+"?saved=released")
	expectPage(t, admin.send(http.MethodPost, page+"/release", url.Values{}), http.StatusConflict, "no offboarding hold")

	// The transfer.
	expectPage(t, admin.send(http.MethodPost, page+"/transfer", url.Values{"to": {""}}), http.StatusBadRequest, "Enter the username")
	expectPage(t, admin.send(http.MethodPost, page+"/transfer", url.Values{"to": {"nobody"}}), http.StatusNotFound, `value="nobody"`)
	expectPage(t, admin.send(http.MethodPost, page+"/transfer", url.Values{"to": {"bob"}}), http.StatusConflict, "Can&#39;t transfer")
	expectRedirect(t, admin.send(http.MethodPost, page+"/transfer", url.Values{"to": {"ada"}, "override_quota": {"on"}}), page+"?saved=transferred")
	expectPage(t, admin.send(http.MethodGet, page+"?saved=transferred", nil), http.StatusOK, "The volumes are transferred",
		"0 server(s), 0 volume(s)")
	if vols, _ := env.Service.Volumes(env.Ctx, vmstest.Ada); len(vols) != 2 {
		t.Errorf("ada's volumes = %d", len(vols))
	}

	// Deleted, with what was kept listed.
	if _, err := env.Store.DB().Exec(`UPDATE users SET volumes_delete_after = ?, offboard_warned = 86400, offboard_warned_at = ? WHERE id = ?`,
		env.Clock.Now().Add(-time.Hour), env.Clock.Now().Add(-48*time.Hour), vmstest.Bob); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.svc.CompleteOffboarding(env.Ctx, vmstest.Bob, []string{"snapshot s1: the seed of go-dev"}, nil); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data deleted", "the seed of go-dev", "nothing is left but the account")
	expectPage(t, admin.send(http.MethodPost, page+"/hold", url.Values{"reason": {"late"}}), http.StatusConflict, "already deleted")
	expectRedirect(t, admin.send(http.MethodPost, page+"/enable", url.Values{}), page+"?saved=enabled")
	// A sync home whose deletion started says so, enabled or not.
	if _, err := env.Store.DB().Exec(`INSERT INTO sync_homes (user_id, updated_at, deleting_at) VALUES (?, ?, ?)`,
		vmstest.Bob, env.Clock.Now(), env.Clock.Now()); err != nil {
		t.Fatal(err)
	}
	expectPage(t, admin.send(http.MethodGet, page, nil), http.StatusOK, "data-home-deleting", "its deletion finishes")
	expectPage(t, admin.send(http.MethodPost, page+"/offboarding", url.Values{"delete_after": {"2027-03-01"}}), http.StatusConflict, "isn&#39;t disabled")
	// Form errors.
	expectPage(t, admin.send(http.MethodPost, page+"/transfer", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	expectPage(t, admin.send(http.MethodPost, page+"/hold", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	expectPage(t, admin.send(http.MethodPost, page+"/release", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
	expectPage(t, admin.send(http.MethodPost, page+"/offboarding", nil), http.StatusUnsupportedMediaType, "application/x-www-form-urlencoded")
}

func TestTransferWithoutServers(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	admin := signedInAdmin(t, s)
	vera := s.addDeveloper("vera")
	w := admin.send(http.MethodPost, "/admin/users/"+vera.ID+"/transfer", url.Values{"to": {"admin"}})
	if w.Code != http.StatusNotFound {
		t.Errorf("transfer without servers = %d", w.Code)
	}
}

func TestNeedsAttentionOffboarding(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.u.offboard = offboard.New(offboard.Options{Store: s.Store, Clock: s.Clock})
	now := s.Clock.Now().UTC()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Store.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE users SET disabled_at = ?, volumes_delete_after = ? WHERE id = ?`, now, now.Add(3*24*time.Hour), vmstest.Bob)
	exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at, disabled_at, volumes_delete_after,
		offboard_hold_reason, offboard_hold_at) VALUES ('u3', 'cy', 'developer', 'builtin', 0, 10002, 10002, ?, ?, ?, 'legal hold', ?)`,
		now, now, now, now)
	expectPage(t, s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"), http.StatusOK, "data-offboarding-users",
		`data-offboarding-user="`+vmstest.Bob+`"`, `data-offboard-held="u3"`, "legal hold", "(1 soon, 1 held)")
	// A failing read fails the page.
	exec(`ALTER TABLE users RENAME TO away`)
	if w := s.send(http.MethodGet, "/admin/needs-attention", nil, "X-Test-User", "ada"); w.Code != http.StatusInternalServerError {
		t.Errorf("failing = %d", w.Code)
	}
}
