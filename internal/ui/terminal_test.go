package ui

import (
	"net/http"
	"testing"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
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
