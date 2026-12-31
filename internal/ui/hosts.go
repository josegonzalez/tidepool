package ui

import (
	"cmp"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/hosts/hostsapi"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The registered hosts' pages (PRD §14.7, ui-layout.md): the list, one
// table with a search and a health filter, a page per host, and the forms
// to enroll, register and edit hosts (hostforms.go). They read and act
// through hosts.Service as the API does (hostsapi.Caller), so what a page
// leaves out the service refuses as well.

// hostsShown is how many hosts the list shows before "Show more".
const hostsShown = 20

// labelsShown is how many labels a host's row shows.
const labelsShown = 3

// hostLabel is a label as the pages show it, with the list filtered by it.
type hostLabel struct {
	Text, Href string
	// Reported is one the host itself or discovery reported.
	Reported bool
}

// hostHealth is a host's health in words, the state whose dot it has, and
// since when, "" for a healthy host.
type hostHealth struct{ Word, State, Since string }

// hostLogin is a login the viewer has on a host.
type hostLogin struct {
	Login string
	// Own is the viewer's own account, and Sudo says it has sudo.
	Own, Sudo bool
	// Left is how long the grant for it lasts, "" for a standing one.
	Left string
	// Command is the ssh command for it on the host's page, "" when the
	// gateway's address isn't known, and Href the web terminal, "" without
	// one.
	Command, Href string
}

// hostView is a host as the list and its page show it.
type hostView struct {
	ID, Name, Href string
	Profile        string
	// ProfileHref is the profile's editor, for admins.
	ProfileHref string
	Agentless   bool
	Health      hostHealth
	Labels      []hostLabel
	// KeyWaits says an admin has to decide on its SSH host key first, so
	// nobody connects.
	KeyWaits bool
	// Unconfirmed says that the gateway becomes the only way in once an
	// admin confirms it.
	Unconfirmed bool
	Logins      []hostLogin
	// Any says the viewer may use any account of the host.
	Any bool
	// AskHref is the form to ask for a login they don't have, and GlassHref
	// the one to break the glass for it, "" when they can't.
	AskHref, GlassHref string
	// TerminalHref is the web terminal, "" when they have no login.
	TerminalHref string
}

// Shown are the labels a row of the list shows, and Folded those behind
// their number.
func (v hostView) Shown() []hostLabel  { return v.Labels[:min(len(v.Labels), labelsShown)] }
func (v hostView) Folded() []hostLabel { return v.Labels[min(len(v.Labels), labelsShown):] }

// attention reports whether something is wrong with the host that the
// viewer should know of.
func (v hostView) attention() bool {
	return v.KeyWaits || v.Unconfirmed || v.Health.Word == healthWords[hosts.HealthUnreachable]
}

var healthWords = map[string]string{
	hosts.HealthUnknown: "unknown", hosts.HealthOK: "ok", hosts.HealthUnreachable: "unreachable",
	hosts.HealthKeyChanged: "key changed", hosts.HealthKeyPending: "key pending",
}

// healthDots are the server states whose dots the health has.
var healthDots = map[string]string{
	hosts.HealthUnknown: "stopped", hosts.HealthOK: "running", hosts.HealthUnreachable: "paused",
	hosts.HealthKeyChanged: "failed", hosts.HealthKeyPending: "paused",
}

func viewHealth(h hosts.Host, now time.Time) hostHealth {
	v := hostHealth{Word: healthWords[h.Health], State: healthDots[h.Health]}
	if h.Health != hosts.HealthOK && h.Health != hosts.HealthUnknown && !h.HealthChangedAt.IsZero() {
		v.Since = sinceText(h.HealthChangedAt, now)
	}
	return v
}

// sinceText says how long something has been so.
func sinceText(t, now time.Time) string {
	text := ago(t, now)
	if d, ok := strings.CutSuffix(text, " ago"); ok {
		return "for " + d
	}
	if text == "just now" {
		return "since just now"
	}
	return "since " + text
}

// plainLine is text that something other than Tidepool wrote, such as a
// host's agent, on one line and without what can't be seen or changes how
// what follows is read.
func plainLine(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.In(r, unicode.Cf):
			return -1
		case unicode.IsControl(r), strings.ContainsRune("\u2800\u115f\u1160\u3164\uffa0", r):
			// The latter are letters and symbols that look like spaces.
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// plainLines is plainLine for text that may have several lines.
func plainLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = plainLine(l)
	}
	// At most one empty line in a row.
	return strings.TrimSpace(strings.Join(slices.CompactFunc(lines, func(a, b string) bool { return a == "" && b == "" }), "\n"))
}

// viewLabels are the host's labels, those people set first.
func viewLabels(h hosts.Host) []hostLabel {
	var set, reported []hostLabel
	for _, l := range h.Labels {
		text := l.Key + "=" + l.Value
		v := hostLabel{Text: text, Href: hostsPage + "?" + url.Values{"label": {text}}.Encode(), Reported: l.Reported()}
		if v.Reported {
			reported = append(reported, v)
		} else {
			set = append(set, v)
		}
	}
	return append(set, reported...)
}

// hostPages reports whether the hosts pages have what they need.
func (u *UI) hostPages() bool {
	return u.hosts != nil && u.hostKeys != nil && u.perms != nil && u.gateway != nil && u.agentURL != nil && u.caPEM != nil
}

// hostCaller is who the request asks for hosts as, as in the API.
func (u *UI) hostCaller(r *http.Request) (hosts.Caller, error) {
	return hostsapi.Caller(r.Context(), auth.FromContext(r.Context()), u.perms)
}

// seesHost reports whether the caller has a page for the host, which is an
// admin's alone once it is deregistered.
func (u *UI) seesHost(r *http.Request, id string) bool {
	if !u.hostPages() {
		return false
	}
	c, err := u.hostCaller(r)
	if err == nil {
		_, err = u.hosts.Host(r.Context(), c, id)
	}
	return err == nil
}

// viewHosts are the hosts as the pages show them to the caller.
func (u *UI) viewHosts(r *http.Request, c hosts.Caller, hs []hosts.Host) ([]hostView, []hosts.Enforcement, []hosts.CallerLogins, error) {
	es, err := u.hosts.Enforcements(r.Context(), hs)
	if err != nil {
		return nil, nil, nil, err
	}
	ls, err := u.hosts.CallerLogins(r.Context(), c, hs)
	if err != nil {
		return nil, nil, nil, err
	}
	now := u.clock.Now()
	out := make([]hostView, len(hs))
	for i, h := range hs {
		v := hostView{ID: h.ID, Name: h.Name, Href: hostsPage + "/" + url.PathEscape(h.ID), Profile: h.ProfileName,
			Agentless: h.Mode == hosts.ModeAgentless, Health: viewHealth(h, now), Labels: viewLabels(h),
			KeyWaits:    h.KeyState == hostkeys.StatePending || h.KeyState == hostkeys.StateChanged,
			Unconfirmed: c.Admin && es[i].Problem == hosts.ProblemUnconfirmed,
			Any:         ls[i].Any}
		if canAsk(ls[i]) {
			q := "?" + url.Values{"host": {h.ID}}.Encode()
			if v.AskHref = accessRequestPage + q; ls[i].BreakGlass {
				v.GlassHref = breakGlassPage + q
			}
		}
		if c.Admin {
			v.ProfileHref = profileHref(h.ProfileID)
		}
		if u.terminal && !v.KeyWaits && (v.Any || len(ls[i].Logins) > 0) {
			v.TerminalHref = v.Href + "/terminal"
		}
		for _, l := range ls[i].Logins {
			login := hostLogin{Login: l.Login, Own: l.Own, Sudo: l.Sudo}
			if !l.EndsAt.IsZero() {
				login.Left = span(max(l.EndsAt.Sub(now), 0))
			}
			if v.TerminalHref != "" {
				login.Href = v.TerminalHref + "?" + url.Values{"login": {l.Login}}.Encode()
			}
			v.Logins = append(v.Logins, login)
		}
		out[i] = v
	}
	return out, es, ls, nil
}

// anyLogin stands for the account to fill in, in the ssh command of someone
// who may use any. No login has capitals, so the command as it is reaches
// nothing.
const anyLogin = "LOGIN"

// sshCommands fills in the ssh command for each of the caller's logins on
// the host, through the gateway. Logins, hosts' names and the gateway's
// host have only characters a shell leaves alone. The host is named by its
// id where its name could reach something else (§7.11.2): a user other than
// an admin picked it, or <login>+<name> is a server of the caller's.
func (u *UI) sshCommands(r *http.Request, h hosts.Host, d *hostPageView) error {
	gw, port, ok := u.gateway(r.Host)
	if !ok {
		return nil
	}
	taken, err := u.takenAddresses(r, h.Name)
	if err != nil {
		return err
	}
	command := func(login string, taken bool) string {
		ref := h.Name
		if !h.NamedByAdmin || taken {
			ref = h.ID
		}
		if port != 22 {
			return "ssh -p " + strconv.Itoa(port) + " " + login + "+" + ref + "@" + gw
		}
		return "ssh " + login + "+" + ref + "@" + gw
	}
	for i, l := range d.Logins {
		d.Logins[i].Command = command(l.Login, slices.Contains(taken, l.Login))
	}
	if d.Any {
		d.AnyCommand = command(anyLogin, len(taken) > 0)
	}
	return nil
}

// takenAddresses are the names that reach a server when they come before
// "+" and the name, as the gateway reads an address: the caller's username
// and login, for a server of theirs. One shared with them doesn't take the
// name of a host they see.
func (u *UI) takenAddresses(r *http.Request, name string) ([]string, error) {
	if u.vms == nil {
		return nil, nil
	}
	user := auth.FromContext(r.Context()).User
	list, err := u.vms.List(r.Context(), vms.Filter{OwnerID: user.ID, Name: name})
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return []string{user.Username, vms.Login(user.Username, user.UID)}, nil
}

// hostsView is the hosts list.
type hostsView struct {
	// Notice confirms what was done before this page.
	Notice string
	Hosts  []hostView
	// Count is how many hosts match, and None says the viewer sees none
	// at all.
	Count int
	None  bool
	// Query is the search, Labels the labels the list is filtered by, each
	// with the list without it, and Healths the health filter's choices.
	Query   string
	Labels  []hostLabel
	Healths []option
	// MoreHref shows the More hosts left out.
	MoreHref string
	More     int
	// KeysWait and Unconfirmed count the hosts that wait for an admin, for
	// admins, and AttentionHref lists them.
	KeysWait, Unconfirmed int
	AttentionHref         string
	CanEnroll, Admin      bool
	// Failed says the hosts can't be read, with the request's id.
	Failed, RequestID string
}

// Of the health filter's choices, this one lists the hosts with something
// to look at.
const healthAttention = "attention"

var healthFilters = []option{{Label: "Any health"}, {Value: healthAttention, Label: "Needs attention"},
	{Value: hosts.HealthOK, Label: "ok"}, {Value: hosts.HealthUnreachable, Label: "unreachable"},
	{Value: hosts.HealthKeyChanged, Label: "key changed"}, {Value: hosts.HealthKeyPending, Label: "key pending"},
	{Value: hosts.HealthUnknown, Label: "unknown"}}

// hostFilter is what the list's query asks for.
type hostFilter struct {
	query, health string
	labels        []string
	all           bool
}

func readHostFilter(q url.Values) hostFilter {
	f := hostFilter{query: strings.TrimSpace(q.Get("q")), all: q.Get("all") != ""}
	if slices.ContainsFunc(healthFilters, func(o option) bool { return o.Value == q.Get("health") }) {
		f.health = q.Get("health")
	}
	for _, l := range q["label"] {
		if l != "" && !slices.Contains(f.labels, l) {
			f.labels = append(f.labels, l)
		}
	}
	return f
}

// with is the filter with the label too.
func (f hostFilter) with(label string) hostFilter {
	f.all = false
	if !slices.Contains(f.labels, label) {
		f.labels = append(slices.Clone(f.labels), label)
	}
	return f
}

func (f hostFilter) href() string {
	q := url.Values{}
	if f.query != "" {
		q.Set("q", f.query)
	}
	if f.health != "" {
		q.Set("health", f.health)
	}
	for _, l := range f.labels {
		q.Add("label", l)
	}
	if f.all {
		q.Set("all", "1")
	}
	if len(q) == 0 {
		return hostsPage
	}
	return hostsPage + "?" + q.Encode()
}

// matches reports whether the host has every label asked for and the
// health, and each word of the search in its name or a label.
func (f hostFilter) matches(v hostView) bool {
	has := func(text string) bool {
		return slices.ContainsFunc(v.Labels, func(l hostLabel) bool { return l.Text == text })
	}
	if slices.ContainsFunc(f.labels, func(l string) bool { return !has(l) }) {
		return false
	}
	if f.health == healthAttention && !v.attention() || f.health != "" && f.health != healthAttention && healthWords[f.health] != v.Health.Word {
		return false
	}
	for word := range strings.FieldsSeq(strings.ToLower(f.query)) {
		if !strings.Contains(strings.ToLower(v.Name), word) &&
			!slices.ContainsFunc(v.Labels, func(l hostLabel) bool { return strings.Contains(strings.ToLower(l.Text), word) }) {
			return false
		}
	}
	return true
}

func (u *UI) hostsList(w http.ResponseWriter, r *http.Request) {
	d, err := u.listHosts(r)
	status := http.StatusOK
	if err != nil {
		u.logger.Error("ui: the hosts list failed", slog.String("error", err.Error()), slog.String("request_id", server.RequestID(r.Context())))
		status = http.StatusInternalServerError
		d = &hostsView{Failed: r.URL.RequestURI(), RequestID: server.RequestID(r.Context())}
	}
	u.renderStatus(w, r, status, "hosts", pageData{Title: "Hosts", Nav: nav("Hosts"), Page: d})
}

func (u *UI) listHosts(r *http.Request) (*hostsView, error) {
	c, err := u.hostCaller(r)
	if err != nil {
		return nil, err
	}
	hs, err := u.hosts.Hosts(r.Context(), c)
	if err != nil {
		return nil, err
	}
	vs, _, _, err := u.viewHosts(r, c, hs)
	if err != nil {
		return nil, err
	}
	f := readHostFilter(r.URL.Query())
	d := &hostsView{Notice: map[string]string{"deregistered": hostNotices["deregistered"]}[r.URL.Query().Get("done")], None: len(vs) == 0, Query: f.query, CanEnroll: canEnroll(c), Admin: c.Admin,
		AttentionHref: hostFilter{health: healthAttention}.href()}
	for _, o := range healthFilters {
		o.Selected = o.Value == f.health
		d.Healths = append(d.Healths, o)
	}
	for _, l := range f.labels {
		without := f
		without.labels = slices.DeleteFunc(slices.Clone(f.labels), func(x string) bool { return x == l })
		d.Labels = append(d.Labels, hostLabel{Text: l, Href: without.href()})
	}
	for _, v := range vs {
		if c.Admin && v.KeyWaits {
			d.KeysWait++
		}
		if v.Unconfirmed {
			d.Unconfirmed++
		}
		if f.matches(v) {
			for i, l := range v.Labels {
				v.Labels[i].Href = f.with(l.Text).href()
			}
			d.Hosts = append(d.Hosts, v)
		}
	}
	d.Count = len(d.Hosts)
	if n := d.Count - hostsShown; n > 0 && !f.all {
		f.all = true
		d.Hosts, d.More, d.MoreHref = d.Hosts[:hostsShown], n, f.href()
	}
	return d, nil
}

// canEnroll reports whether the caller may enroll some host.
func canEnroll(c hosts.Caller) bool { return c.Admin || len(c.Perms.EnrollHosts) > 0 }

// canEditHost reports whether the caller may change some label of the
// host; the service checks each one they change.
func canEditHost(c hosts.Caller, h hosts.Host) bool {
	return h.State == hosts.StateActive && (c.Admin || c.Perms.EnrollCovers(h.ProfileID, h.LabelMap()))
}

// hostWarning is something wrong with a host, with what its agent said of
// it, "" when it said nothing.
type hostWarning struct{ Text, Said string }

// hostConfirm is the card that confirms that the gateway may become the
// only way in to a host.
type hostConfirm struct {
	Path string
	// Again says that it was confirmed already, and only the host keys its
	// agent reported wait to be accepted. Closed says the host is closed
	// already.
	Again, Closed bool
	// Keys are those the confirmation accepts, nil when the agent reported
	// none that aren't accepted.
	Keys *needsDecision
}

// hostPageView is a host's page.
type hostPageView struct {
	hostView
	Notice, Error string
	Admin         bool
	// Gone is when the host was deregistered, "" for a live one.
	Gone     string
	EditHref string
	// DeregisterHref is the page that deregisters the host, and Cleanup what
	// its agent undid after, nil when there is nothing to say.
	DeregisterHref string
	Cleanup        *hostCleanup
	Warnings       []hostWarning
	// Key is what waits for a decision on the host's keys, and Confirm the
	// gateway-only confirmation, for admins.
	Key     *needsKey
	Confirm *hostConfirm
	// Refused says why the viewer has no login, Asks are the logins they
	// may ask for.
	Refused string
	Asks    []string
	// AnyCommand is the ssh command with a login to fill in.
	AnyCommand   string
	ShowSessions bool
	Sessions     []sessionView
	Mode         string
	Address      string
	WaysIn       string
	// Direct says whether users can log in past the gateway with
	// certificates from Tidepool, "" where that isn't meant to be.
	Direct       string
	Recording    string
	Certificates string
	// SSHD are the lines an agentless host's sshd needs.
	SSHD []string
	Seen string
}

// hostNotices are the notices of the actions that redirect to a host's
// page.
var hostNotices = map[string]string{
	"registered":   "The host is registered.",
	"labels":       "The labels are saved.",
	"settings":     "The settings are saved.",
	"confirmed":    "It is confirmed. The host's agent closes its other ways in once nothing else is in the way.",
	"accepted":     "The host key is pinned. The gateway connects to the host when it presents that key.",
	"deregistered": "The host is deregistered, and its name can be used again.",
	"dismissed":    "The host key is dismissed. The gateway keeps refusing the host while it presents that key.",
}

func (u *UI) hostPage(w http.ResponseWriter, r *http.Request) {
	c, err := u.hostCaller(r)
	if err != nil {
		u.hostFailed(w, r, err)
		return
	}
	u.showHost(w, r, c, chi.URLParam(r, "id"), hostNotices[r.URL.Query().Get("done")], nil)
}

// showHost renders the host's page, with why a form on it failed when
// formErr is set.
func (u *UI) showHost(w http.ResponseWriter, r *http.Request, c hosts.Caller, id, notice string, formErr error) {
	d, err := u.loadHost(r, c, id)
	if err != nil {
		u.hostFailed(w, r, err)
		return
	}
	d.Notice = notice
	status := http.StatusOK
	if formErr != nil {
		status, d.Error = u.hostProblem(r, formErr)
		d.Notice = ""
	}
	u.renderStatus(w, r, status, "host", pageData{Title: d.Name, Nav: nav("Hosts"), Page: d})
}

func (u *UI) loadHost(r *http.Request, c hosts.Caller, id string) (*hostPageView, error) {
	ctx := r.Context()
	h, err := u.hosts.Host(ctx, c, id)
	if err != nil {
		return nil, err
	}
	vs, es, ls, err := u.viewHosts(r, c, []hosts.Host{h})
	if err != nil {
		return nil, err
	}
	e := es[0]
	d := &hostPageView{hostView: vs[0], Admin: c.Admin, Mode: h.Mode, ShowSessions: u.sessions != nil}
	if d.Sessions, err = u.recentSessions(r, pki.KindHost, h.ID); err != nil {
		return nil, err
	}
	if h.State != hosts.StateActive {
		d.Gone, d.TerminalHref = dateOf(h.DeregisteredAt).Text, ""
		return d, u.loadCleanup(r, h, d)
	}
	if canEditHost(c, h) {
		d.EditHref, d.DeregisterHref = d.Href+"/edit", d.Href+"/deregister"
	}
	d.Direct = directText(h, e.Direct)
	if d.WaysIn = waysIn(h, e); e.Problem != hosts.ProblemProfile {
		s, err := u.hosts.Settings(ctx, h.ID)
		if err != nil {
			return nil, err
		}
		d.Recording = cmp.Or(policyNames[s.Recording], "not recorded")
	}
	d.Certificates = "good for this host only"
	if !h.NamedOnly() {
		d.Certificates = "also good for other hosts"
	}
	if err := u.sshCommands(r, h, d); err != nil {
		return nil, err
	}
	if err := u.hostAccess(ctx, c, h, ls[0], d); err != nil {
		return nil, err
	}
	if !h.AgentLastSeenAt.IsZero() {
		d.Seen = ago(h.AgentLastSeenAt, u.clock.Now())
	}
	if d.Warnings = hostWarnings(h, e, d.hostView, c.Admin); !c.Admin {
		return d, nil
	}
	if d.Agentless {
		d.Address = net.JoinHostPort(h.Address, strconv.Itoa(h.Port))
		d.SSHD = hosts.PrincipalsLines(h.ID)
	}
	keys, err := u.hostKeys.OfHost(ctx, h.ID)
	if err != nil {
		return nil, err
	}
	d.Key, d.Confirm = hostKeyCards(h, e, keys, d.Href)
	return d, nil
}

// hostAccess fills in what the caller may ask for on the host, and why they
// have no login there.
func (u *UI) hostAccess(ctx context.Context, c hosts.Caller, h hosts.Host, l hosts.CallerLogins, d *hostPageView) error {
	for _, a := range l.Requests {
		switch {
		case a.Login != permissions.Self:
			d.Asks = append(d.Asks, a.Login)
		case a.Sudo:
			d.Asks = append(d.Asks, "your own account with sudo")
		default:
			d.Asks = append(d.Asks, "your own account")
		}
	}
	if l.AnyRequest {
		d.Asks = append(d.Asks, "any account of the host")
	}
	if d.Any || len(d.Logins) > 0 {
		return nil
	}
	a, err := u.hosts.Access(ctx, c.UserID, h.ID)
	if errors.Is(err, hosts.ErrNotFound) {
		// Seen as an admin through a token whose user isn't one.
		d.Refused = "You have no login on this host."
		return nil
	}
	if d.Refused = hostRefused(a); a.Denied == "" && len(d.Asks) > 0 {
		d.Refused = "You have no login on this host right now."
	}
	return err
}

// hostKeyCards are the cards an admin decides about the host's keys in: the
// keys that wait, and the gateway-only confirmation, which accepts those
// its agent reported.
func hostKeyCards(h hosts.Host, e hosts.Enforcement, w hostkeys.Waiting, href string) (*needsKey, *hostConfirm) {
	var key *needsKey
	var reported *needsDecision
	all := needsKeyRow(w)
	for i, d := range w.Decisions {
		if d.Key.Source == hostkeys.SourceAgent {
			reported = &all.Decisions[i]
		}
	}
	w.Decisions = slices.DeleteFunc(slices.Clone(w.Decisions), func(d hostkeys.Decision) bool { return !d.Waits() })
	if len(w.Decisions) > 0 {
		row := needsKeyRow(w)
		row.Path = href + "/host-keys"
		key = &row
	}
	if h.Mode != hosts.ModeAgent || e.Policy != hosts.EnforceGatewayOnly || !h.ConfirmedAt.IsZero() && (e.KeysAccepted || reported == nil) {
		return key, nil
	}
	c := &hostConfirm{Path: href + "/confirm-gateway-only", Closed: h.GatewayOnly, Keys: reported}
	if c.Again = !h.ConfirmedAt.IsZero(); c.Again {
		// This only accepts the keys: were it a confirmation, a host that
		// was enrolled again meanwhile would close without the question.
		c.Path = href + "/host-keys/" + url.PathEscape(reported.ID) + "/accept"
	}
	return key, c
}

// hostWarnings are what is wrong with the host. What its agent and the
// gateway say of it is for admins only, as in the API.
func hostWarnings(h hosts.Host, e hosts.Enforcement, v hostView, admin bool) []hostWarning {
	var out []hostWarning
	add := func(text, said string) {
		if !admin {
			said = ""
		}
		out = append(out, hostWarning{text, plainLine(said)})
	}
	if h.Health == hosts.HealthUnreachable {
		text := "Tidepool can't reach this host"
		if v.Health.Since != "" {
			text = "Tidepool hasn't been able to reach this host " + v.Health.Since
		}
		add(text+". You can still try to connect.", h.HealthError)
	}
	if v.KeyWaits && !admin {
		add("Nobody can connect: its SSH host key waits for an admin.", "")
	}
	if e.Problem == hosts.ProblemProfile {
		add("Its profile has problems, so nobody can connect until an admin fixes it.", "")
	}
	if !admin {
		return out
	}
	if h.Trust == hosts.TrustFailed {
		add("Its sshd doesn't follow Tidepool's SSH CA, so it refuses the gateway's logins.", h.TrustError)
	}
	if h.TrustMatchCA != "" {
		add("A Match block of its sshd trusts another CA, so logins of that block don't work.", h.TrustMatchCA)
	}
	if h.SSHDWarning != "" {
		add("Something may keep the gateway out.", h.SSHDWarning)
	}
	if h.NamesError != "" {
		add("Its sshd takes certificates for other hosts too, so root on another host may get in.", h.NamesError)
	}
	if e.Direct.Reason == hosts.DirectFailed {
		add("Its sshd doesn't take direct logins with Tidepool's certificates.", e.Direct.Error)
	}
	if e.Problem == hosts.ProblemFailed || e.Error != "" {
		add("Its agent couldn't set how users log in, or found something that undoes it.", e.Error)
	}
	return out
}

// waysInWaits say what the gateway waits for before it is the only way in.
var waysInWaits = map[string]string{
	hosts.ProblemUnconfirmed: "waits for an admin to confirm it",
	hosts.ProblemHostKey:     "waits for its SSH host key",
	hosts.ProblemTrust:       "its sshd doesn't follow the SSH CA",
	hosts.ProblemMatch:       "a Match block of its sshd trusts another CA",
	hosts.ProblemWaiting:     "its agent hasn't changed it yet",
	hosts.ProblemFailed:      "its agent couldn't change it",
}

// waysIn says in a few words how users log in to the host (§7.35.4).
func waysIn(h hosts.Host, e hosts.Enforcement) string {
	why := waysInWaits[e.Problem]
	var out string
	switch {
	case h.Mode == hosts.ModeAgentless:
		return "set by its operator"
	case e.InForce && e.Problem == "", e.InForce && e.Problem == hosts.ProblemProfile:
		out = "gateway only"
	case e.InForce:
		out = "gateway only; " + why
	case e.Policy == hosts.EnforceDirectAllowed && e.Problem == "":
		out = "its own keys and passwords too, which Tidepool doesn't record"
	case e.Problem == hosts.ProblemProfile:
		out = "still open"
	default:
		out = "still open; " + why
	}
	if e.ReportedAt.IsZero() {
		return out
	}
	if e.Stale {
		out += " (as its agent last said)"
	}
	return out
}

// noDirect says why users can't log in to a host directly yet (§7.35.4).
var noDirect = map[string]string{
	hosts.DirectProfile:   "its profile allows logins only through the gateway",
	hosts.DirectOff:       "this Tidepool issues no certificates for them",
	hosts.DirectNoAddress: "no admin has set an address for them",
	hosts.DirectNoHostKey: "it has no pinned SSH host key",
	hosts.DirectWaiting:   "its agent hasn't said that its sshd takes them; it may not be connected, or be too old",
	hosts.DirectFailed:    "its agent couldn't have its sshd take them",
}

// directText says whether users can log in to the host directly with
// certificates from Tidepool, or "" for one that isn't meant to take them
// and has no address for them.
func directText(h hosts.Host, d hosts.Direct) string {
	at := net.JoinHostPort(h.DirectAddress, strconv.Itoa(h.DirectPort))
	switch {
	case d.Reason == "":
		return "at " + at + ", with the entry tidepool ssh-config writes. " +
			"The host itself records them, and whoever logs in with a shell can avoid that."
	case h.DirectAddress != "":
		return "none at " + at + ": " + noDirect[d.Reason]
	case d.Reason == hosts.DirectNoAddress:
		return "none: " + noDirect[d.Reason]
	}
	return ""
}

// hostAction runs an action from a form on the host's page, then goes back
// to it with the notice, or shows it with the error. The routes of admins'
// actions are theirs alone (auth.DefaultRules), and this checks it again.
func (u *UI) hostAction(done string, act func(r *http.Request, c hosts.Caller, h hosts.Host) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := u.hostCaller(r)
		if err == nil && !c.Admin {
			err = hosts.ErrForbidden
		}
		if err != nil {
			u.hostFailed(w, r, err)
			return
		}
		id := chi.URLParam(r, "id")
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			u.showHost(w, r, c, id, "", fp)
			return
		}
		h, err := u.hosts.Host(r.Context(), c, id)
		if err == nil && h.State != hosts.StateActive {
			err = hosts.ErrDeregistered
		}
		if err == nil {
			err = act(r, c, h)
		}
		if err != nil {
			u.showHost(w, r, c, id, "", err)
			return
		}
		seeOther(w, hostsPage+"/"+url.PathEscape(h.ID)+"?done="+done)
	}
}

// shownKeys is what the form says the admin saw of the host's keys.
func shownKeys(r *http.Request) hostkeys.Confirm {
	return hostkeys.Confirm{Fingerprints: r.PostForm["fingerprint"], Sharing: r.PostForm.Get("sharing")}
}

func (u *UI) mountHosts(r chi.Router) {
	r.Get(hostsPage, u.hostsList)
	r.Get(enrollPage, u.enrollPage)
	r.Post(enrollPage, u.enrollHost)
	r.Get(registerPage, u.registerPage)
	r.Post(registerPage, u.registerHost)
	r.Get(hostsPage+"/{id}", u.hostPage)
	r.Get(hostsPage+"/{id}/edit", u.editHostPage)
	r.Get(hostsPage+"/{id}/deregister", u.deregisterPage)
	r.Post(hostsPage+"/{id}/deregister", u.deregisterHost)
	r.Post(hostsPage+"/{id}/labels", u.saveHostLabels)
	r.Post(hostsPage+"/{id}/settings", u.saveHostSettings)
	r.Post(hostsPage+"/{id}/confirm-gateway-only", u.hostAction("confirmed", func(r *http.Request, c hosts.Caller, h hosts.Host) error {
		_, err := u.hosts.ConfirmEnforcement(r.Context(), c, h.ID, shownKeys(r))
		return err
	}))
	r.Post(hostsPage+"/{id}/host-keys/{key}/accept", u.hostAction("accepted", func(r *http.Request, _ hosts.Caller, h hosts.Host) error {
		_, err := u.hostKeys.Accept(r.Context(), pki.KindHost, h.ID, chi.URLParam(r, "key"), shownKeys(r))
		return err
	}))
	r.Post(hostsPage+"/{id}/host-keys/{key}/dismiss", u.hostAction("dismissed", func(r *http.Request, _ hosts.Caller, h hosts.Host) error {
		_, err := u.hostKeys.DismissShown(r.Context(), pki.KindHost, h.ID, chi.URLParam(r, "key"), r.PostForm["fingerprint"])
		return err
	}))
}

// hostProblem is the status and message for a hosts form's error, logging
// one the page can't explain.
func (u *UI) hostProblem(r *http.Request, err error) (int, string) {
	status, msg := hostError(err)
	if status == 0 {
		u.logger.Error("ui: a hosts form failed", slog.String("path", r.URL.Path), slog.String("error", err.Error()),
			slog.String("request_id", server.RequestID(r.Context())))
		return http.StatusInternalServerError, "Something went wrong. Try again; the request ID names the problem in the server log."
	}
	return status, msg
}

// hostError explains an error of the hosts forms, or answers 0.
func hostError(err error) (int, string) {
	if ie, ok := errors.AsType[*hosts.InvalidError](err); ok {
		return http.StatusBadRequest, "That can't be saved. " + strings.Join(ie.Problems, "; ") + "."
	}
	if fp, ok := errors.AsType[*formProblem](err); ok {
		return fp.status, fp.msg
	}
	if status, msg := accessError(err); status != 0 {
		return status, msg
	}
	switch {
	case errors.Is(err, hosts.ErrForbidden), errors.Is(err, hosts.ErrConfirmAdmin):
		return http.StatusForbidden, "You may not do that. An admin sets which hosts, profiles and labels you may enroll and edit."
	case errors.Is(err, hosts.ErrForceConnected):
		return http.StatusForbidden, "The gateway is the only way in to this host, and its agent is connected, or was within the last 90 seconds, so only an admin can deregister it now."
	case errors.Is(err, hosts.ErrRemoveHomes):
		return http.StatusForbidden, "Only admins can have the homes of a host's accounts removed."
	case errors.Is(err, hosts.ErrDeregistered):
		return http.StatusConflict, "The host is deregistered."
	case errors.Is(err, errDirectCleared):
		return http.StatusConflict, "Nothing was saved: another admin took the direct address away since this page was loaded. Save again to set it to the one below, or empty it."
	case errors.Is(err, hosts.ErrNameTaken):
		return http.StatusConflict, "Another host has that name."
	case errors.Is(err, hosts.ErrNamesApplied):
		return http.StatusConflict, "Its agent has its sshd take only certificates that name the host already, so there is nothing to change."
	case errors.Is(err, enroll.ErrTooManyTokens):
		return http.StatusConflict, "You have 100 host join tokens that can still be used, the most allowed. Wait for one to expire."
	case errors.Is(err, errFormSent):
		return http.StatusConflict, "This form was already sent, and its token was made then. A token is shown only once: if you didn't copy it, make another. The first expires by itself."
	case errors.Is(err, errFormStale):
		return http.StatusBadRequest, "This form is out of date. Fill it in again."
	}
	return needsError(err)
}

// hostFailed answers a hosts page that couldn't be served: 404 for a host
// the caller can't see, 403 for a page they may not use, and 500 otherwise.
func (u *UI) hostFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, hosts.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "host-missing", pageData{Title: "No such host", Nav: nav("Hosts")})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if errors.Is(err, hosts.ErrForbidden) {
		http.Error(w, "You may not do that.", http.StatusForbidden)
		return
	}
	u.logger.Error("ui: a hosts page failed", slog.String("error", err.Error()), slog.String("request_id", server.RequestID(r.Context())))
	http.Error(w, "The page could not be rendered.", http.StatusInternalServerError)
}
