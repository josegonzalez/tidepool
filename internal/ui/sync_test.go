package ui

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/objstore/objstoretest"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// syncServer makes a sync home server of bob's, bootstrapping.
func (s *vmSite) syncServer(name string) vms.VM {
	s.t.Helper()
	c := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	v, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: name, Template: "synced"})
	if err != nil {
		s.t.Fatal(err)
	}
	s.RunAll()
	return v
}

func TestServerPageSync(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	s.ObjectStorage(objstoretest.New(t, s.Clock.Now).Config(), "")
	s.CreateTemplate("synced", `{"provider": "fake", "image": "img", "regions": ["local"], "home": {"mode": "sync", "size": "10M"}}`)
	first := s.syncServer("first")
	if _, err := s.Service.SyncLeaseOf(s.Ctx, first.ID, "", true); err != nil {
		t.Fatal(err)
	}
	w := s.send(http.MethodGet, "/vms/"+first.ID, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="sync-heading">Sync home</h2>`, "held by this server", "not yet", "none from this server",
		"0 in object storage", "holds the write lease")
	if err := s.Service.ReportSync(s.Ctx, first.ID, vms.SyncReport{Kind: homesync.OpRestore, OK: true}); err != nil {
		t.Fatal(err)
	}
	if err := s.Service.ReportSync(s.Ctx, first.ID, vms.SyncReport{Kind: homesync.OpPush, OK: true}); err != nil {
		t.Fatal(err)
	}
	w = s.send(http.MethodGet, "/vms/"+first.ID, nil)
	expectPage(t, w, http.StatusOK, "the home's last was by first", `data-sync-pushed><time`)
	// A second server restores read-only, and links to the holder.
	second := s.syncServer("second")
	if _, err := s.Service.SyncLeaseOf(s.Ctx, second.ID, "", true); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+second.ID, nil), http.StatusOK, "restored the home read-only",
		`held by <a href="/vms/`+first.ID+`">first</a>`)
	// A holder that stopped with changes it couldn't push.
	if _, err := s.Store.DB().Exec(`UPDATE sync_homes SET unpushed = 1`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Store.DB().Exec(`UPDATE vms SET state = 'stopped', sync_attention = 'the terminate stopped', sync_error = 'boom'
		WHERE id = ?`, first.ID); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/vms/"+first.ID, nil), http.StatusOK, "data-sync-attention>the terminate stopped",
		"This server stopped with changes", `data-sync-error>boom`)
	expectPage(t, s.send(http.MethodGet, "/vms/"+second.ID, nil), http.StatusOK, `<a href="/vms/`+first.ID+`">first</a> stopped with changes`)
	// Terminating it is refused, saying why.
	page := "/vms/" + first.ID
	expectRedirect(t, s.send(http.MethodPost, page+"/terminate", url.Values{}), page+"?refused=sync_unpushed")
	w = s.send(http.MethodGet, page+"?refused=sync_unpushed", nil)
	expectPage(t, w, http.StatusOK, "The server couldn&#39;t be terminated: the server holds changes to your sync home")
	if !strings.Contains(w.Body.String(), "force the terminate") {
		t.Error("the refusal doesn't say an admin can force it")
	}
	// Nor does it start while the home is restored.
	if _, err := s.Store.DB().Exec(`UPDATE sync_homes SET restoring_snapshot_id = 'n'`); err != nil {
		t.Fatal(err)
	}
	expectRedirect(t, s.send(http.MethodPost, page+"/start", url.Values{}), page+"?refused=home_busy")
	expectPage(t, s.send(http.MethodGet, page+"?refused=home_busy", nil), http.StatusOK,
		"The server couldn&#39;t be started: its owner&#39;s sync home is being restored, moved or deleted.")
	// A server whose home isn't a sync home has no card.
	plain, _, err := s.Service.Create(s.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{Name: "plain", Template: s.Template.ID})
	if err != nil {
		t.Fatal(err)
	}
	s.running(plain)
	lacks(t, s.send(http.MethodGet, "/vms/"+plain.ID, nil), "sync-heading")
}

func TestProfileHomeExcludes(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, "/account", nil), http.StatusOK, `id="home_excludes"`)
	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"home_excludes": {"node_modules/\n/etc/passwd\n"}}),
		http.StatusBadRequest, "The home excludes", "/etc/passwd\n</textarea>")
	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"home_excludes": {" node_modules/ \r\n\n~/.cache/\n"}}),
		http.StatusOK, "Your profile is saved.", ">node_modules/\n~/.cache/</textarea>")
}

func TestProfileLoginShell(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	v := signedInAdmin(t, s)
	expectPage(t, v.send(http.MethodGet, "/account", nil), http.StatusOK, `id="login_shell"`,
		`<option value="" selected>Default (bash, or sh)</option>`, `<option value="fish">fish</option>`)
	expectPage(t, v.send(http.MethodPost, "/account", url.Values{"login_shell": {"zsh"}}), http.StatusOK, "Your profile is saved.",
		`<option value="zsh" selected>zsh</option>`)
	w := v.send(http.MethodPost, "/account", url.Values{"login_shell": {"/bin/sh"}})
	// A refused save shows the stored shell, without a hint.
	expectPage(t, w, http.StatusBadRequest, "The login shell must be empty or one of bash, zsh, fish", `<option value="zsh" selected>zsh</option>`)
	lacks(t, w, "data-retired-shell")
	// The hint is only for the user's stored shell.
	view := &accountView{LoginShells: []string{"bash"}}
	if view.setLoginShell("zsh", "bash"); view.LoginShell != "" || view.RetiredShell != "" {
		t.Errorf("another shell = %+v", view)
	}
	if view.setLoginShell("zsh", "zsh"); view.LoginShell != "" || view.RetiredShell != "zsh" {
		t.Errorf("the stored shell = %+v", view)
	}
	if view.setLoginShell("bash", "zsh"); view.LoginShell != "bash" || view.RetiredShell != "" {
		t.Errorf("an offered shell = %+v", view)
	}
	// A shell the configuration stopped offering shows as the default,
	// with a hint, and saving other fields works.
	s.cfg.Users.LoginShells = []string{"bash", "fish"}
	w = v.send(http.MethodGet, "/account", nil)
	expectPage(t, w, http.StatusOK, `<option value="" selected>`, "data-retired-shell", "is no longer offered")
	lacks(t, w, `value="zsh"`)
	w = v.send(http.MethodPost, "/account", url.Values{"display_name": {"Admin"}})
	expectPage(t, w, http.StatusOK, "Your profile is saved.", `<option value="" selected>`)
	lacks(t, w, "data-retired-shell")
}
