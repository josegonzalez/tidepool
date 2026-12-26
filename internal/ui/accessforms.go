package ui

import (
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// The forms that ask for access and that break the glass (PRD §14.8). Both
// are for one host or for those with labels, and are sent with the hosts
// the page showed: a request for labels shows them before it can be sent,
// and breaking the glass always shows them and asks again.

// otherLogin is the choice of an account that isn't listed, whose name is
// in a field of its own.
const otherLogin = "other"

// askView is either form.
type askView struct {
	Glass bool
	Error string
	// Hosts are those the user may ask for something on, ByLabels says
	// that the form is for those with Labels.
	Hosts    []option
	ByLabels bool
	Labels   string
	// Logins are what they may ask for on the host picked, or on any, and
	// Any lets them name another account, Other.
	Logins []option
	Any    bool
	Other  string
	// CanSudo shows the choice of sudo for their own account.
	CanSudo, Sudo bool
	Duration      string
	Reason        string
	// Most is the longest time the host's profile allows, and Needs who
	// has to approve, for one host.
	Most, Needs string
	// Covered are the hosts it is for, once the page shows them, for the
	// login and labels in ShownFor.
	Covered  []coveredHost
	ShownFor string
	// What is the login as people read it, for the question.
	What, CoveredNames string
	// LeftOut names the hosts with the labels that it isn't for.
	LeftOut string
	// Host and Login are what was picked, for the question's form.
	Host, Login string
	FormID      string
	// CanGlass links the form that breaks the glass from the other.
	CanGlass bool
	// AnHour is how often the glass may be broken in an hour.
	AnHour int
}

type coveredHost struct {
	ID, Name, Labels string
	Needs            int
	// Has says they have the login there without a grant.
	Has bool
}

// askable are the hosts the user may ask for something on, or break the
// glass on, with what.
type askable struct {
	hosts  []hosts.Host
	logins []hosts.CallerLogins
	glass  bool
}

func (u *UI) askable(r *http.Request, c hosts.Caller, glass bool) (askable, error) {
	var out askable
	all, err := u.hosts.Hosts(r.Context(), c)
	if err != nil {
		return out, err
	}
	ls, err := u.hosts.CallerLogins(r.Context(), c, all)
	if err != nil {
		return out, err
	}
	for i, l := range ls {
		if !canAsk(l) {
			continue
		}
		if out.glass = out.glass || l.BreakGlass; glass && !l.BreakGlass {
			continue
		}
		out.hosts, out.logins = append(out.hosts, all[i]), append(out.logins, l)
	}
	return out, nil
}

// askForm fills in the form from what was sent, or from a link's query.
func (u *UI) askForm(r *http.Request, c hosts.Caller, glass bool, f url.Values) (*askView, error) {
	can, err := u.askable(r, c, glass)
	if err != nil {
		return nil, err
	}
	d := &askView{Glass: glass, ByLabels: f.Get("target") == "labels", Labels: f.Get("labels"), Other: strings.TrimSpace(f.Get("other_login")),
		Sudo: f.Get("sudo") != "", Duration: f.Get("duration"), Reason: f.Get("reason"), Host: f.Get("host"), Login: f.Get("login"), CanGlass: can.glass, FormID: f.Get("form_id"), AnHour: hosts.MaxBreakGlassAnHour}
	if d.FormID == "" {
		d.FormID = rand.Text()
	}
	at := slices.IndexFunc(can.hosts, func(h hosts.Host) bool { return h.ID == f.Get("host") })
	if at < 0 && f.Get("host") == "" && len(can.hosts) > 0 {
		at = 0
	}
	for i, h := range can.hosts {
		d.Hosts = append(d.Hosts, option{Value: h.ID, Label: h.Name, Selected: i == at})
	}
	if at < 0 && f.Get("host") != "" {
		// Not one they can ask for: the first isn't picked in its place.
		d.Hosts = append([]option{{Label: "Pick a host", Selected: true, Disabled: true}}, d.Hosts...)
	}
	logins := can.logins
	if !d.ByLabels && at >= 0 {
		logins = can.logins[at : at+1]
		if err := u.askHost(r, can.hosts[at], d); err != nil {
			return nil, err
		}
	}
	d.offer(logins, f.Get("login"))
	return d, nil
}

// askHost says what the host's profile allows and asks for.
func (u *UI) askHost(r *http.Request, h hosts.Host, d *askView) error {
	s, err := u.hosts.Settings(r.Context(), h.ID)
	if err != nil {
		return err
	}
	d.Most = config.FormatDuration(s.JITMaxDuration.Std())
	n := max(s.ApprovalsRequired, 1)
	d.Needs = "Needs " + itoa(n) + " " + plural(n, "approval") + ", from " + approverText(s.Approvers) + "."
	return nil
}

func approverText(approvers []string) string {
	switch admins, others := slices.Contains(approvers, "admins"), slices.Contains(approvers, "label_approvers"); {
	case admins && others:
		return "admins or whoever may approve for the host's labels"
	case others:
		return "whoever may approve for the host's labels"
	}
	return "admins"
}

// offer lists the logins that can be asked for, with the one picked.
func (d *askView) offer(all []hosts.CallerLogins, picked string) {
	self := false
	var names []string
	for _, l := range all {
		d.Any = d.Any || l.AnyRequest
		for _, a := range l.Requests {
			if a.Login == permissions.Self {
				self, d.CanSudo = true, d.CanSudo || a.Sudo
			} else if !slices.Contains(names, a.Login) {
				names = append(names, a.Login)
			}
		}
	}
	slices.Sort(names)
	for _, n := range names {
		d.Logins = append(d.Logins, option{Value: n, Label: n})
	}
	if self {
		d.Logins = append(d.Logins, option{Value: permissions.Self, Label: "your own account"})
	}
	if d.Any {
		d.Logins = append(d.Logins, option{Value: otherLogin, Label: "another account"})
	}
	if pick(d.Logins, picked); picked == "" && len(d.Logins) == 1 {
		d.Logins[0].Selected = true
	}
}

// newRequest reads what the form asks for. The hosts are those it was sent
// with, which the page showed.
func newRequest(f url.Values) (hosts.NewRequest, error) {
	n := hosts.NewRequest{Login: f.Get("login"), Reason: f.Get("reason"), HostIDs: append([]string{}, f["host_id"]...)}
	switch n.Login {
	case "":
		return n, &hosts.InvalidError{Problems: []string{"login: pick the account to use"}}
	case otherLogin:
		n.Login = strings.TrimSpace(f.Get("other_login"))
	case permissions.Self:
		n.Sudo = f.Get("sudo") != ""
	}
	if f.Get("target") == "labels" {
		labels, err := parseLabelText(f.Get("labels"))
		if err != nil {
			return n, err
		}
		if len(labels) == 0 {
			return n, &hosts.InvalidError{Problems: []string{"labels: name at least one, such as env=prod"}}
		}
		n.Labels = labels
	} else if n.Host = f.Get("host"); n.Host == "" {
		return n, &hosts.InvalidError{Problems: []string{"host: pick one"}}
	}
	d, err := config.ParseDuration(f.Get("duration"))
	if err != nil {
		return n, &hosts.InvalidError{Problems: []string{"duration: must be a time such as 30m or 2h"}}
	}
	n.Duration = d
	return n, nil
}

// shownFor names what the hosts the page shows are for, so that they are
// shown again when the form was changed since.
func shownFor(n hosts.NewRequest) string {
	return strings.Join([]string{n.Host, strings.Join(strings.Fields(labelText(n.Labels)), " "), n.Login, itoa(bool2int(n.Sudo))}, "|")
}

func (u *UI) renderAsk(w http.ResponseWriter, r *http.Request, status int, d *askView) {
	name, title := "access-ask", "Request access"
	if d.Glass {
		title = "Break glass"
	}
	if d.Glass && len(d.Covered) > 0 {
		name = "access-glass"
	}
	u.renderStatus(w, r, status, name, pageData{Title: title, Nav: nav("Access"), Page: d})
}

func (u *UI) askPage(glass bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u.withAccess(w, r, func(c hosts.Caller) error {
			q := r.URL.Query()
			f := url.Values{}
			for _, k := range []string{"host", "login", "labels", "target"} {
				f.Set(k, q.Get(k))
			}
			d, err := u.askForm(r, c, glass, f)
			if err != nil {
				return err
			}
			u.renderAsk(w, r, http.StatusOK, d)
			return nil
		})
	}
}

// ask handles both forms: a change of the host lists that host's logins, a
// request for labels first shows the hosts it is for, and so does breaking
// the glass for any.
func (u *UI) ask(glass bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u.withAccess(w, r, func(c hosts.Caller) error {
			fp := parseForm(w, r, maxFormBody)
			if fp != nil {
				// What it had can't be read.
				r.PostForm = url.Values{}
			}
			f := r.PostForm
			d, err := u.askForm(r, c, glass, f)
			if err != nil {
				return err
			}
			if f.Get("refresh") != "" {
				u.renderAsk(w, r, http.StatusOK, d)
				return nil
			}
			var to string
			if err = fp.orNil(); err == nil {
				to, err = u.sendAsk(r, c, d)
			}
			switch {
			case err != nil:
				var status int
				status, d.Error = u.hostProblem(r, err)
				if ie, ok := errors.AsType[*hosts.InvalidError](err); ok {
					d.Error = "That can't be sent. " + strings.Join(ie.Problems, "; ") + "."
				}
				d.Covered = nil
				u.renderAsk(w, r, status, d)
			case to == "":
				u.renderAsk(w, r, http.StatusOK, d)
			default:
				seeOther(w, to)
			}
			return nil
		})
	}
}

// orNil is the problem as an error, nil for none.
func (fp *formProblem) orNil() error {
	if fp == nil {
		return nil
	}
	return fp
}

// sendAsk asks for the access or breaks the glass, and returns where to go
// then, or "" when the page has to show the hosts first.
func (u *UI) sendAsk(r *http.Request, c hosts.Caller, d *askView) (string, error) {
	f := r.PostForm
	n, err := newRequest(f)
	if err != nil {
		return "", err
	}
	if n.Host != "" && !d.Glass {
		// The page showed the host it was picked from.
		n.HostIDs = []string{n.Host}
	}
	// Without scripts, hosts shown for labels stay on the button when one
	// host is picked instead.
	shown := f.Get("shown_for")
	if d.ShownFor = shownFor(n); (n.Host == "" || d.Glass || shown != "") && (shown != d.ShownFor || len(n.HostIDs) == 0) {
		return "", u.cover(r, c, d, n)
	}
	key := c.UserID + "\x00" + f.Get("form_id")
	if f.Get("form_id") == "" {
		return "", errFormStale
	}
	if !u.sent.claim(key, u.clock.Now()) {
		return "", errAskedAlready
	}
	var to string
	if d.Glass {
		var use hosts.Use
		use, err = u.hosts.BreakGlass(r.Context(), c, n, auth.FromContext(r.Context()).TokenID)
		q := url.Values{"tab": {tabMine}, "done": {"glass"}, "id": {use.ID}}
		for _, id := range n.HostIDs {
			// The question named it, and it dropped out since.
			if !slices.ContainsFunc(use.Hosts, func(h hosts.ReviewHost) bool { return h.ID == id }) {
				q.Add("without", id)
			}
		}
		to = accessPage + "?" + q.Encode()
	} else {
		var q hosts.Request
		q, err = u.hosts.RequestAccess(r.Context(), c, n)
		to = accessRequestsPage + "/" + url.PathEscape(q.ID) + "?done=sent"
	}
	if err != nil {
		u.sent.release(key)
	}
	return to, err
}

// errAskedAlready is a form sent twice, as by clicking its button again.
var errAskedAlready = errors.New("ui: the access form was already sent")

// cover fills in the hosts that n is for now.
func (u *UI) cover(r *http.Request, c hosts.Caller, d *askView, n hosts.NewRequest) error {
	n.HostIDs = nil
	d.What = loginWords(n.Login, n.Sudo, true)
	var names []string
	if d.Glass {
		hs, err := u.hosts.CheckBreakGlass(r.Context(), c, n)
		if err != nil {
			return err
		}
		for _, h := range hs {
			d.Covered = append(d.Covered, coveredHost{ID: h.ID, Name: h.Name, Has: h.Has})
			names = append(names, h.Name)
		}
	} else {
		hs, err := u.hosts.CheckRequest(r.Context(), c, n)
		if err != nil {
			return err
		}
		for _, h := range hs {
			d.Covered = append(d.Covered, coveredHost{ID: h.Host.ID, Name: h.Host.Name, Needs: h.Needs})
			names = append(names, h.Host.Name)
		}
	}
	d.CoveredNames = namesText(names, 0)
	if n.Host == "" {
		all, err := u.hosts.Hosts(r.Context(), c)
		if err != nil {
			return err
		}
		var out []string
		for _, h := range all {
			if h.State == hosts.StateActive && permissions.Labels(n.Labels).Matches(h.LabelMap()) && !slices.ContainsFunc(d.Covered, func(o coveredHost) bool { return o.ID == h.ID }) {
				out = append(out, h.Name)
			}
		}
		if len(out) > 0 {
			d.LeftOut = namesText(out, 0)
		}
	}
	d.Duration = config.FormatDuration(n.Duration.Truncate(time.Second))
	d.Reason = plainLine(n.Reason)
	return nil
}
