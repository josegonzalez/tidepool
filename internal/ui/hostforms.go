package ui

import (
	"crypto/rand"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

// The forms of the hosts pages (PRD §14.7): a join token to enroll a host
// with, registering an agentless host, and a host's labels and settings.

const (
	enrollPage   = hostsPage + "/enroll"
	registerPage = hostsPage + "/register"
)

// hostForm is what the enroll, register and edit forms share.
type hostForm struct {
	Error    string
	Admin    bool
	Profiles []option
	// Labels are written key=value, separated by spaces or lines.
	Labels string
	Name   string
}

// parseLabelText reads labels written key=value and separated by spaces,
// commas or lines.
func parseLabelText(text string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range strings.FieldsFunc(text, func(r rune) bool { return r == ',' || strings.ContainsRune(" \t\r\n", r) }) {
		k, v, ok := strings.Cut(f, "=")
		if !ok || k == "" {
			return nil, &hosts.InvalidError{Problems: []string{"labels: must be written key=value, such as env=prod, and " + strconv.Quote(f) + " isn't"}}
		}
		if have, twice := out[k]; twice && have != v {
			return nil, &hosts.InvalidError{Problems: []string{"labels: " + strconv.Quote(k) + " is given twice"}}
		}
		out[k] = v
	}
	return out, nil
}

// labelText writes labels as parseLabelText reads them, a line for each.
func labelText(labels map[string]string) string {
	var b strings.Builder
	for _, k := range slices.Sorted(maps.Keys(labels)) {
		b.WriteString(k + "=" + labels[k] + "\n")
	}
	return b.String()
}

// profileOptions are the profiles to pick from, with the one with the id
// picked.
func profileOptions(ps []hosts.Profile, picked string) []option {
	var out []option
	for _, p := range ps {
		out = append(out, option{Value: p.ID, Label: p.Name, Selected: p.ID == picked})
	}
	return out
}

// pick picks the option with the value, as the form had it.
func pick(os []option, value string) {
	for i := range os {
		os[i].Selected = os[i].Value == value
	}
}

// --- enrolling ------------------------------------------------------------

// enrollView is the page that makes a join token.
type enrollView struct {
	hostForm
	// FormID is the form's one-time id, as the token form's.
	FormID string
	// Confirm has the token confirm in advance that the gateway becomes
	// the only way in.
	Confirm bool
	// Allowed says which profiles with which labels a user who isn't an
	// admin may enroll.
	Allowed []enrollAllowed
	Token   *joinTokenView
}

type enrollAllowed struct{ Profiles, Labels string }

// joinTokenView is a join token just made.
type joinTokenView struct {
	Value, Profile, CA, Command string
	Expires                     timeText
	Confirm                     bool
}

// enrollForm is the empty enroll form, or ErrForbidden for a caller who may
// enroll nothing.
func (u *UI) enrollForm(r *http.Request, c hosts.Caller) (*enrollView, error) {
	if !canEnroll(c) {
		return nil, hosts.ErrForbidden
	}
	ps, err := u.hosts.EnrollableProfiles(r.Context(), c)
	if err != nil {
		return nil, err
	}
	d := &enrollView{hostForm: hostForm{Admin: c.Admin, Profiles: profileOptions(ps, "")}, FormID: rand.Text()}
	names := map[string]string{permissions.Any: "Any profile"}
	for _, p := range ps {
		names[p.ID] = p.Name
	}
	for _, e := range c.Perms.EnrollHosts {
		var a enrollAllowed
		for _, id := range e.Profiles {
			if n := names[id]; n != "" {
				a.Profiles = strings.TrimPrefix(a.Profiles+", "+n, ", ")
			}
		}
		var labels []string
		for _, k := range slices.Sorted(maps.Keys(e.Labels)) {
			v := e.Labels[k]
			if v == permissions.Any {
				v = "<any value>"
			}
			labels = append(labels, k+"="+v)
		}
		if a.Labels = strings.Join(labels, " "); a.Profiles != "" {
			d.Allowed = append(d.Allowed, a)
		}
	}
	return d, nil
}

func (u *UI) enrollPage(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error {
		d, err := u.enrollForm(r, c)
		if err != nil {
			return err
		}
		u.renderEnroll(w, r, http.StatusOK, d)
		return nil
	})
}

// withHostForm runs fn with the caller, answering an error fn returns with
// a page of its own.
func (u *UI) withHostForm(w http.ResponseWriter, r *http.Request, fn func(c hosts.Caller) error) {
	c, err := u.hostCaller(r)
	if err == nil {
		err = fn(c)
	}
	if err != nil {
		u.hostFailed(w, r, err)
	}
}

func (u *UI) renderEnroll(w http.ResponseWriter, r *http.Request, status int, d *enrollView) {
	u.renderStatus(w, r, status, "host-enroll", pageData{Title: "Enroll a host", Nav: nav("Hosts"), Page: d})
}

// enrollHost makes a join token and shows it, which can't be redirected
// to; the form's id keeps a reload from making another.
func (u *UI) enrollHost(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error {
		d, err := u.enrollForm(r, c)
		if err != nil {
			return err
		}
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			d.Error = fp.msg
			u.renderEnroll(w, r, fp.status, d)
			return nil
		}
		f := r.PostForm
		t, err := u.makeJoinToken(r, c, f)
		if err != nil {
			var status int
			status, d.Error = u.hostProblem(r, err)
			d.Labels, d.Name, d.Confirm = f.Get("labels"), f.Get("name"), f.Get("confirm") != ""
			pick(d.Profiles, f.Get("profile"))
			u.renderEnroll(w, r, status, d)
			return nil
		}
		d.Token = &joinTokenView{Value: t.Value, Profile: t.ProfileName, CA: strings.TrimSpace(string(u.caPEM())), Expires: timeOf(t.ExpiresAt),
			Confirm: t.ConfirmEnforcement, Command: "tidepool agent enroll --agent-url " + u.agentURL() + " --ca-file tidepool-ca.pem"}
		u.renderEnroll(w, r, http.StatusOK, d)
		return nil
	})
}

func (u *UI) makeJoinToken(r *http.Request, c hosts.Caller, f url.Values) (hosts.JoinToken, error) {
	labels, err := parseLabelText(f.Get("labels"))
	if err != nil {
		return hosts.JoinToken{}, err
	}
	if f.Get("form_id") == "" {
		return hosts.JoinToken{}, errFormStale
	}
	key := c.UserID + "\x00" + f.Get("form_id")
	if !u.sent.claim(key, u.clock.Now()) {
		return hosts.JoinToken{}, errFormSent
	}
	t, err := u.hosts.CreateJoinToken(r.Context(), c, hosts.NewJoinToken{Profile: f.Get("profile"), Labels: labels,
		Name: strings.TrimSpace(f.Get("name")), Confirm: f.Get("confirm") != ""})
	if err != nil {
		u.sent.release(key)
	}
	return t, err
}

// --- registering ----------------------------------------------------------

// registerView is the page that registers an agentless host.
type registerView struct {
	hostForm
	Address, Port, HostKey string
	// Sharing confirms the other machines that have the pasted key, once
	// the page has named them in With.
	Sharing, With string
}

func (u *UI) registerForm(r *http.Request, c hosts.Caller) (*registerView, error) {
	if !c.Admin {
		return nil, hosts.ErrForbidden
	}
	ps, err := u.hosts.Profiles(r.Context())
	return &registerView{hostForm: hostForm{Admin: true, Profiles: profileOptions(ps, "")}, Port: "22"}, err
}

func (u *UI) renderRegister(w http.ResponseWriter, r *http.Request, status int, d *registerView) {
	u.renderStatus(w, r, status, "host-register", pageData{Title: "Register a host", Nav: nav("Hosts"), Page: d})
}

func (u *UI) registerPage(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error {
		d, err := u.registerForm(r, c)
		if err != nil {
			return err
		}
		u.renderRegister(w, r, http.StatusOK, d)
		return nil
	})
}

func (u *UI) registerHost(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error {
		d, err := u.registerForm(r, c)
		if err != nil {
			return err
		}
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			d.Error = fp.msg
			u.renderRegister(w, r, fp.status, d)
			return nil
		}
		f := r.PostForm
		d.Name, d.Address, d.Port = strings.TrimSpace(f.Get("name")), strings.TrimSpace(f.Get("address")), strings.TrimSpace(f.Get("port"))
		d.Labels, d.HostKey = f.Get("labels"), strings.TrimSpace(f.Get("host_key"))
		pick(d.Profiles, f.Get("profile"))
		h, err := u.register(r, c, d, f.Get("profile"), f.Get("sharing"))
		if err != nil {
			var status int
			if se, ok := errors.AsType[*hostkeys.SharedError](err); ok && se.Sharing != "" {
				names, n := se.Names()
				d.Sharing, d.With = se.Sharing, strings.Join(names, ", ")
				if n > len(names) {
					d.With += " and others"
				}
				status, d.Error = http.StatusConflict, "Another machine has or had this SSH host key. Nothing was registered."
			} else {
				status, d.Error = u.hostProblem(r, err)
			}
			u.renderRegister(w, r, status, d)
			return nil
		}
		seeOther(w, hostsPage+"/"+url.PathEscape(h.ID)+"?done=registered")
		return nil
	})
}

// portOf reads a port from a form, 0 for one that isn't a number, which no
// host may have.
func portOf(name, s string) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > 65535 {
		return 0, &hosts.InvalidError{Problems: []string{name + ": must be 1-65535"}}
	}
	return n, nil
}

func (u *UI) register(r *http.Request, c hosts.Caller, d *registerView, profile, sharing string) (hosts.Registered, error) {
	labels, err := parseLabelText(d.Labels)
	if err != nil {
		return hosts.Registered{}, err
	}
	port, err := portOf("port", d.Port)
	if err != nil {
		return hosts.Registered{}, err
	}
	return u.hosts.Register(r.Context(), c, hosts.NewHost{Name: d.Name, Address: d.Address, Port: port, Profile: profile, Labels: labels,
		HostKey: d.HostKey, HostKeySharing: sharing})
}

// --- editing --------------------------------------------------------------

// hostEditView is the page that edits a host.
type hostEditView struct {
	hostForm
	Href string
	// Reported are the labels the host or discovery reports, which can't be
	// changed, and WasLabels the others as the page showed them.
	Reported  []hostLabel
	WasLabels string
	// The settings, for admins, with what the page showed, so that saving
	// changes only what was changed on it.
	Agentless            bool
	Address, Port        string
	WasProfile, WasNames string
	WasAddress, WasPort  string
	// Direct is where users reach a host with an agent past the gateway.
	DirectAddress, DirectPort       string
	WasDirectAddress, WasDirectPort string
	CertNames                       []option
}

// showHostEdit renders the edit page, with why a form on it failed when
// formErr is set and what was filled in.
func (u *UI) showHostEdit(w http.ResponseWriter, r *http.Request, c hosts.Caller, formErr error) error {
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
	set := map[string]string{}
	d := &hostEditView{hostForm: hostForm{Admin: c.Admin, Name: h.Name}, Href: hostsPage + "/" + url.PathEscape(h.ID)}
	for _, l := range viewLabels(h) {
		if l.Reported {
			d.Reported = append(d.Reported, l)
			continue
		}
		k, v, _ := strings.Cut(l.Text, "=")
		set[k] = v
	}
	d.Labels = labelText(set)
	d.WasLabels = d.Labels
	if c.Admin {
		ps, err := u.hosts.Profiles(r.Context())
		if err != nil {
			return err
		}
		d.Profiles, d.WasProfile = profileOptions(ps, h.ProfileID), h.ProfileID
		d.WasNames = h.CertNames
		d.CertNames = []option{{Value: hosts.CertNamesHost, Label: "This host only", Selected: h.CertNames == hosts.CertNamesHost},
			{Value: hosts.CertNamesLogin, Label: "The login, on any host", Selected: h.CertNames == hosts.CertNamesLogin}}
		if d.Agentless = h.Mode == hosts.ModeAgentless; d.Agentless {
			d.Address, d.Port = h.Address, strconv.Itoa(h.Port)
			d.WasAddress, d.WasPort = d.Address, d.Port
		} else {
			d.DirectAddress, d.DirectPort = h.DirectAddress, strconv.Itoa(h.DirectPort)
			d.WasDirectAddress, d.WasDirectPort = d.DirectAddress, d.DirectPort
		}
	}
	status := http.StatusOK
	if formErr != nil {
		status, d.Error = u.hostProblem(r, formErr)
		f := r.PostForm
		if f.Has("labels") {
			d.Labels, d.WasLabels = f.Get("labels"), f.Get("was_labels")
		}
		if f.Has("profile") {
			// What the first page showed, not what is there now: only what was
			// changed on the form is saved.
			d.WasProfile, d.WasNames, d.WasAddress, d.WasPort = f.Get("was_profile"), f.Get("was_certificate_names"), f.Get("was_address"), f.Get("was_port")
			d.WasDirectAddress, d.WasDirectPort = f.Get("was_direct_address"), f.Get("was_direct_port")
			d.Address, d.Port = f.Get("address"), f.Get("port")
			d.DirectAddress, d.DirectPort = f.Get("direct_address"), f.Get("direct_port")
			if errors.Is(formErr, errDirectCleared) {
				// Saving again sets the address again, as the message says.
				d.WasDirectAddress, d.WasDirectPort = h.DirectAddress, strconv.Itoa(h.DirectPort)
			}
			pick(d.Profiles, f.Get("profile"))
			pick(d.CertNames, f.Get("certificate_names"))
		}
	}
	u.renderStatus(w, r, status, "host-edit", pageData{Title: "Edit " + h.Name, Nav: nav("Hosts"), Page: d})
	return nil
}

func (u *UI) editHostPage(w http.ResponseWriter, r *http.Request) {
	u.withHostForm(w, r, func(c hosts.Caller) error { return u.showHostEdit(w, r, c, nil) })
}

// labelChange is what changed from the labels in was to those in now.
func labelChange(was, now string) (hosts.LabelChange, error) {
	before, err := parseLabelText(was)
	if err != nil {
		return hosts.LabelChange{}, err
	}
	after, err := parseLabelText(now)
	if err != nil {
		return hosts.LabelChange{}, err
	}
	ch := hosts.LabelChange{Set: map[string]string{}}
	for k, v := range after {
		if old, had := before[k]; !had || old != v {
			ch.Set[k] = v
		}
	}
	for _, k := range slices.Sorted(maps.Keys(before)) {
		if _, has := after[k]; !has {
			ch.Remove = append(ch.Remove, k)
		}
	}
	return ch, nil
}

// saveHostEdit runs a form of the edit page, then goes to the host's page,
// or shows the form again with its error.
func (u *UI) saveHostEdit(w http.ResponseWriter, r *http.Request, done string, save func(c hosts.Caller, id string, f url.Values) error) {
	u.withHostForm(w, r, func(c hosts.Caller) error {
		id := chi.URLParam(r, "id")
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			return u.showHostEdit(w, r, c, fp)
		}
		if err := save(c, id, r.PostForm); err != nil {
			if errors.Is(err, hosts.ErrNotFound) {
				return err
			}
			return u.showHostEdit(w, r, c, err)
		}
		seeOther(w, hostsPage+"/"+url.PathEscape(id)+"?done="+done)
		return nil
	})
}

func (u *UI) saveHostLabels(w http.ResponseWriter, r *http.Request) {
	u.saveHostEdit(w, r, "labels", func(c hosts.Caller, id string, f url.Values) error {
		ch, err := labelChange(f.Get("was_labels"), f.Get("labels"))
		if err == nil {
			_, err = u.hosts.SetLabels(r.Context(), c, id, ch)
		}
		return err
	})
}

// errDirectCleared is a new port for a direct address that another admin
// took away since the page was made.
var errDirectCleared = errors.New("ui: the host's direct address was taken away")

func (u *UI) saveHostSettings(w http.ResponseWriter, r *http.Request) {
	u.saveHostEdit(w, r, "settings", func(c hosts.Caller, id string, f url.Values) error {
		var ch hosts.HostChange
		changed := func(name string) *string {
			v := strings.TrimSpace(f.Get(name))
			if !f.Has(name) || v == f.Get("was_"+name) {
				return nil
			}
			return &v
		}
		ch.Profile, ch.Address, ch.CertNames = changed("profile"), changed("address"), changed("certificate_names")
		ch.DirectAddress = changed("direct_address")
		noAddress := strings.TrimSpace(f.Get("direct_address")) == ""
		for name, to := range map[string]**int{"port": &ch.Port, "direct_port": &ch.DirectPort} {
			if name == "direct_port" && noAddress && (ch.DirectAddress != nil || strings.TrimSpace(f.Get(name)) == "") {
				// The port goes with the address.
				continue
			}
			if p := changed(name); p != nil {
				n, err := portOf(name, *p)
				if err != nil {
					return err
				}
				*to = &n
			}
		}
		if ch.DirectPort != nil && ch.DirectAddress == nil && !noAddress {
			h, err := u.hosts.Host(r.Context(), c, id)
			if err != nil {
				return err
			}
			if h.State == hosts.StateActive && h.DirectAddress == "" {
				return errDirectCleared
			}
		}
		_, err := u.hosts.Update(r.Context(), c, id, ch)
		return err
	})
}
