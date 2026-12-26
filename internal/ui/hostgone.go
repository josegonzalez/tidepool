package ui

import (
	"errors"
	"net/http"
	"net/url"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/hosts"
)

// The page that deregisters a host, and what a deregistered host's page
// says of its clean-up (PRD §7.35.11, §14.7).

// deregisterView is the page that deregisters a host.
type deregisterView struct {
	Name, Href, Error string
	Admin, Agentless  bool
	RemoveHomes       bool
	// Closed asks whether to go on although the gateway is the only way in,
	// and Shared although the machine is also registered as the hosts it
	// names. ClosedSeen and SharedSeen are what the form then confirms, with
	// what was confirmed before.
	Closed, ClosedSeen bool
	Shared, SharedSeen string
	// SSHD are the lines to take out of an agentless host's sshd.
	SSHD []string
}

// hostCleanup is what a deregistered host's agent undid on it.
type hostCleanup struct {
	Pending, RemoveHomes bool
	At                   string
	// Accounts are those the agent made that are still there.
	Accounts, Removed, Left []string
}

// trustLines are the lines of an agentless host's sshd that are for Tidepool.
func trustLines(h hosts.Host) []string {
	return append([]string{"TrustedUserCAKeys"}, hosts.PrincipalsLines(h.ID)...)
}

// loadCleanup fills in what is left to do on a deregistered host.
func (u *UI) loadCleanup(r *http.Request, h hosts.Host, d *hostPageView) error {
	if d.Agentless {
		d.SSHD = trustLines(h)
	}
	if h.Cleanup.State == "" {
		return nil
	}
	accounts, err := u.hosts.AccountsLeft(r.Context(), h)
	if err != nil {
		return err
	}
	c := &hostCleanup{Pending: h.Cleanup.State == hosts.CleanupPending, RemoveHomes: h.Cleanup.RemoveHomes, Accounts: accounts}
	for _, s := range h.Cleanup.Removed {
		c.Removed = append(c.Removed, plainLine(s))
	}
	for _, s := range h.Cleanup.Left {
		c.Left = append(c.Left, plainLine(s))
	}
	if !h.Cleanup.At.IsZero() {
		c.At = ago(h.Cleanup.At, u.clock.Now())
	}
	d.Cleanup = c
	return nil
}

// showDeregister renders the page, with why deregistering failed when
// formErr is set.
func (u *UI) showDeregister(w http.ResponseWriter, r *http.Request, c hosts.Caller, formErr error) error {
	h, err := u.hosts.Host(r.Context(), c, chi.URLParam(r, "id"))
	if err != nil {
		return err
	}
	if h.State != hosts.StateActive {
		u.showHost(w, r, c, h.ID, "", hosts.ErrDeregistered)
		return nil
	}
	if !canEditHost(c, h) {
		return hosts.ErrForbidden
	}
	d := &deregisterView{Name: h.Name, Href: hostsPage + "/" + url.PathEscape(h.ID), Admin: c.Admin, Agentless: h.Mode == hosts.ModeAgentless}
	if d.Agentless {
		d.SSHD = trustLines(h)
	}
	status := http.StatusOK
	if formErr != nil {
		f := r.PostForm
		d.RemoveHomes, d.ClosedSeen, d.SharedSeen = f.Get("remove_homes") != "", f.Get("closed") != "", f.Get("other_hosts")
		shared, isShared := errors.AsType[*hosts.SharedError](formErr)
		switch {
		case errors.Is(formErr, hosts.ErrEnforced) && !errors.Is(formErr, hosts.ErrForceConnected):
			status, d.Closed, d.ClosedSeen = http.StatusConflict, true, true
		case isShared:
			status, d.Shared, d.SharedSeen = http.StatusConflict, shared.Error(), shared.Code(u.formKey())
		default:
			status, d.Error = u.hostProblem(r, formErr)
		}
	}
	u.renderStatus(w, r, status, "host-deregister", pageData{Title: "Deregister " + h.Name, Nav: nav("Hosts"), Page: d})
	return nil
}

func (u *UI) deregisterPage(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error { return u.showDeregister(w, r, c, nil) })
}

// deregisterHost deregisters the host. A host that is closed, and one whose
// machine is registered twice, are each asked about first.
func (u *UI) deregisterHost(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			return u.showDeregister(w, r, c, fp)
		}
		f := r.PostForm
		d, err := u.hosts.Deregister(r.Context(), c, chi.URLParam(r, "id"), hosts.DeregisterOptions{Closed: f.Get("closed") != "",
			OtherHostsSeen: f.Get("other_hosts"), CodeKey: u.formKey(), RemoveHomes: f.Get("remove_homes") != ""})
		if errors.Is(err, hosts.ErrNotFound) {
			return err
		}
		if err != nil {
			return u.showDeregister(w, r, c, err)
		}
		to := hostsPage
		if c.Admin {
			// Only admins see a deregistered host.
			to += "/" + url.PathEscape(d.ID)
		}
		seeOther(w, to+"?done=deregistered")
		return nil
	})
}
