package ui

import (
	"errors"
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestTerminalPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID + "/terminal"

	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, "<title>brave-otter terminal · Tidepool</title>", `data-socket="/api/vms/`+v.ID+`/terminal"`,
		`href="/vms/`+v.ID+`">brave-otter</a>`, `data-key="esc"`, `data-key="hide"`, `data-key="right"`, "vendor/xterm", "terminal/terminal")
	if got := w.Header().Get("Content-Security-Policy"); got != TerminalContentSecurityPolicy {
		t.Errorf("CSP %q", got)
	}

	// An admin sees the server and gets no terminal on it.
	w = s.send(http.MethodGet, page, nil, "X-Test-User", "ada")
	expectPage(t, w, http.StatusForbidden, "You can open a terminal only on your own servers and on those shared with you to connect to.")
	lacks(t, w, "data-socket", "vendor/xterm")

	// Another developer's server, or none, is missing.
	other := s.create("ada", "calm-heron")
	expectPage(t, s.send(http.MethodGet, "/vms/"+other.ID+"/terminal", nil), http.StatusNotFound, "No such server")
	expectPage(t, s.send(http.MethodGet, "/vms/nope/terminal", nil), http.StatusNotFound, "No such server")
}

func TestServerPageOffersTheTerminal(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID
	button := `<a id="vm-terminal" class="btn btn-primary" href="/vms/` + v.ID + `/terminal">Open web terminal</a>`
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusOK, button)
	// Not to an admin who doesn't own it.
	lacks(t, s.send(http.MethodGet, page, nil, "X-Test-User", "ada"), button)
	// Nor once it is terminating.
	s.running(v)
	if _, _, err := s.Service.Terminate(s.Ctx, v.ID); err != nil {
		t.Fatal(err)
	}
	lacks(t, s.send(http.MethodGet, page, nil), button)
}

func TestTerminalHref(t *testing.T) {
	t.Parallel()
	u := &UI{terminal: true}
	p := &auth.Principal{User: auth.User{ID: "u1"}}
	for state, want := range map[vms.State]bool{vms.StateRunning: true, vms.StateStopped: true, vms.StatePending: true,
		vms.StateFailed: true, vms.StateTerminating: false, vms.StateTerminated: false} {
		if href, err := u.terminalHref(t.Context(), p, vms.VM{ID: "v1", OwnerID: "u1", State: state}); err != nil || (href != "") != want {
			got := href
			t.Errorf("%s: %v", state, got)
		}
	}
	if href, _ := u.terminalHref(t.Context(), nil, vms.VM{ID: "v1", OwnerID: "u1"}); href != "" {
		t.Error("no principal offers a terminal")
	}
	if href, _ := (&UI{}).terminalHref(t.Context(), p, vms.VM{ID: "v1", OwnerID: "u1", State: vms.StateRunning}); href != "" {
		t.Error("a UI without the terminal offers one")
	}
}

// TestServerPageOffersTheHostShell: a server made with a repository on
// a template with devcontainers offers its owner a shell on the server
// itself when they may open one (§7.20.3), and the page asks the
// WebSocket for it.
func TestServerPageOffersTheHostShell(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	plain := s.create("bob", "brave-otter")
	s.CreateTemplate("contained", `{"provider": "fake", "image": "img", "size": "small", "regions": ["local"], "devcontainers": true}`)
	c := vms.Creator{UserID: vmstest.Bob, Username: "bob", Perms: permissions.Permissions{Templates: []string{permissions.Any}}}
	v, _, err := s.Service.Create(s.Ctx, c, vms.CreateRequest{Name: "boxed", Template: "contained", Repo: "https://example.com/acme/web", Session: true})
	if err != nil {
		t.Fatal(err)
	}
	button := `<a id="vm-host-shell" class="btn" href="/vms/` + v.ID + `/terminal?host=true"`
	// Without host_shell it isn't offered.
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), "vm-host-shell")
	s.setPerms(permissions.Permissions{Templates: []string{permissions.Any}, HostShell: true}, nil)
	expectPage(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), http.StatusOK, button)
	// Nor on a server without a devcontainer, nor when the permissions
	// can't be read.
	lacks(t, s.send(http.MethodGet, "/vms/"+plain.ID, nil), "vm-host-shell")
	s.setPerms(permissions.Permissions{HostShell: true}, errors.New("no"))
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID, nil), "vm-host-shell")
	// The page asks the WebSocket for the host.
	w := s.send(http.MethodGet, "/vms/"+v.ID+"/terminal?host=true", nil)
	expectPage(t, w, http.StatusOK, "<title>boxed host shell · Tidepool</title>", `data-host="true"`, `<span class="muted">host shell</span>`)
	lacks(t, s.send(http.MethodGet, "/vms/"+v.ID+"/terminal", nil), "data-host")
	// An admin who owns one needs no set.
	u := &UI{terminal: true, templates: s.Templates}
	admin := &auth.Principal{User: auth.User{ID: vmstest.Bob, Role: auth.RoleAdmin}}
	if got := u.hostShellHref(s.Ctx, admin, v, "/vms/x/terminal"); got != "/vms/x/terminal?host=true" {
		t.Errorf("admin = %q", got)
	}
	// A developer on a UI without permissions gets none.
	dev := &auth.Principal{User: auth.User{ID: vmstest.Bob}}
	if got := u.hostShellHref(s.Ctx, dev, v, "/vms/x/terminal"); got != "" {
		t.Errorf("no permissions = %q", got)
	}
}
