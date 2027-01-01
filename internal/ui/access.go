package ui

import (
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/visible"
)

// The access pages (PRD §14.8, ui-layout.md): the user's requests and
// grants, the requests they decide on, the grants of others they may end
// and, for admins, the reviews of break-glass, each on a tab; a page for
// each request and review; and the forms that ask for access and break the
// glass (accessforms.go). What others wrote, as a reason, is quoted.

const (
	accessPage         = "/access"
	accessRequestPage  = accessPage + "/request"
	breakGlassPage     = accessPage + "/break-glass"
	accessRequestsPage = accessPage + "/requests"
	accessReviewsPage  = accessPage + "/reviews"
)

// The tabs of the access page.
const (
	tabMine    = "mine"
	tabDecide  = "decide"
	tabRunning = "running"
	tabReviews = "reviews"
)

// decideHostsShown is how many hosts a request may be for to be decided on
// in the list: one for more is decided on its page.
const decideHostsShown = 10

// accessTab is a tab with how many things wait there.
type accessTab struct {
	Label, Href string
	Active      bool
	Count       int
	// Waiting says the count is of things to do.
	Waiting bool
}

// accessView is the access page.
type accessView struct {
	Notice, Error    string
	Tabs             []accessTab
	Tab              string
	CanAsk, CanGlass bool
	Mine             []accessRow
	Decide           []requestView
	Running          []grantRow
	Reviews          []reviewRow
	// MineCut says that older ones of the user's own aren't shown, and
	// DecideMore how many requests to decide on aren't.
	MineCut    bool
	DecideMore int
	// Completed says the reviews shown are those completed, and ReviewsMore
	// how many aren't shown.
	Completed   bool
	ReviewsMore int
}

// accessRow is one of the user's own requests, or uses of break-glass.
type accessRow struct {
	// What is the login and hosts, Href the request's page and State and
	// Dot the state in a word and a server state's dot.
	What, Href, State, Dot string
	Glass                  bool
	Note                   string
	// Reply is why it was denied.
	Reply string
	At    timeText
	Left  string
	// Action is where the form of the row's button goes, Button its label
	// and Confirm what it asks.
	Action, Button, Confirm string
	at                      time.Time
	open                    bool
}

// grantRow is a grant of someone else that runs.
type grantRow struct {
	ID, User, What, Left string
	Glass                bool
	Href                 string
}

// loginWords is a login as people read it.
func loginWords(login string, sudo, own bool) string {
	switch {
	case login != permissions.Self:
		return login
	case own && sudo:
		return "your own account with sudo"
	case own:
		return "your own account"
	case sudo:
		return "their own account with sudo"
	}
	return "their own account"
}

// namesText names the hosts, as "a, b and 3 more".
func namesText(names []string, hidden int) string {
	const most = 3
	if n := len(names) - most; n > 0 {
		names, hidden = names[:most], hidden+n
	}
	if hidden > 0 {
		names = append(slices.Clip(names), fmt.Sprintf("%d more", hidden))
	}
	switch len(names) {
	case 0:
		return "no host"
	case 1:
		if hidden > 0 {
			return fmt.Sprintf("%d %s you can't see", hidden, plural(hidden, "host"))
		}
		return names[0]
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

func plural(n int, one string) string {
	if n == 1 {
		return one
	}
	return one + "s"
}

// leftText is how long until end.
func leftText(end, now time.Time) string { return span(max(end.Sub(now), 0)) }

// byName sorts a request's hosts, which come by id, by name.
func byName(hs []hosts.RequestHost) {
	slices.SortFunc(hs, func(a, b hosts.RequestHost) int { return strings.Compare(a.Host.Name, b.Host.Name) })
}

func requestHostNames(hs []hosts.RequestHost) []string {
	byName(hs)
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.Host.Name
	}
	return out
}

func reviewHostNames(hs []hosts.ReviewHost) []string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.Name
	}
	return out
}

// requestView is an access request as the pages show it.
type requestView struct {
	ID, Href, User string
	Own            bool
	Login, For     string
	Asked, Expires string
	State, Dot     string
	Pending        bool
	Reason         string
	// Labels are those the hosts were chosen by, "" for a single host.
	Labels string
	Hosts  []requestHostView
	Hidden int
	// Count is how many hosts it is for, with those hidden.
	Count     int
	Decisions []decisionView
	// CanDecide shows the buttons, and OnPage says that there are too many
	// hosts to decide in the list. On are the hosts an approval is for, and
	// OnNames names them. Approved says that they approved it before.
	CanDecide, OnPage bool
	On                []string
	OnNames           string
	Approved          bool
	// Error is why deciding on it failed.
	Error, Notice string
}

type requestHostView struct {
	Name, Href, Labels, Profile string
	Has, Needs                  int
	// Lapsed is why it isn't covered, and NotYours says others decide on it.
	Lapsed   string
	NotYours bool
}

type decisionView struct {
	User, Did, Ago, Reason string
}

var requestDots = map[string]string{hosts.RequestPending: "pending", hosts.RequestApproved: "running", hosts.RequestDenied: "failed",
	hosts.RequestCancelled: "stopped", hosts.RequestExpired: "stopped"}

func viewRequest(q hosts.Request, c hosts.Caller, now time.Time) requestView {
	own := q.UserID == c.UserID
	byName(q.Hosts)
	v := requestView{ID: q.ID, Href: accessRequestsPage + "/" + url.PathEscape(q.ID), User: cmp.Or(q.Username, "a deleted user"), Own: own,
		Login: loginWords(q.Login, q.Sudo, own), For: config.FormatDuration(q.Duration), Asked: ago(q.CreatedAt, now), State: q.State, Dot: requestDots[q.State],
		Pending: q.State == hosts.RequestPending, Reason: q.Reason, Hidden: q.Hidden, Count: len(q.Hosts) + q.Hidden}
	if v.Pending {
		v.Expires = leftText(q.ExpiresAt, now)
	}
	if q.Selector != nil {
		v.Labels = strings.Join(strings.Fields(labelText(q.Selector)), " ")
	}
	var on []string
	for _, h := range q.Hosts {
		row := requestHostView{Name: h.Host.Name, Labels: strings.Join(strings.Fields(labelText(h.Host.LabelMap())), " "),
			Profile: h.Host.ProfileName, Has: h.Has, Needs: h.Needs, NotYours: q.CanDecide && !h.CanDecide}
		if h.Host.State == hosts.StateActive {
			row.Href = hostsPage + "/" + url.PathEscape(h.Host.ID)
		}
		if v.Pending {
			row.Lapsed = h.Lapsed
		}
		if h.CanDecide && h.Lapsed == "" {
			v.On, on = append(v.On, h.Host.ID), append(on, h.Host.Name)
		}
		v.Hosts = append(v.Hosts, row)
	}
	v.CanDecide, v.OnNames, v.Approved = q.CanDecide, namesText(on, 0), q.ApprovedBy(c.UserID)
	for _, d := range q.Decisions {
		row := decisionView{User: cmp.Or(d.Username, "a deleted user"), Did: "approved it", Ago: ago(d.At, now), Reason: d.Reason}
		switch {
		case d.Decision == hosts.DecisionDeny:
			row.Did = "denied it"
		case v.Pending && !d.Counts:
			row.Did = "approved it, which no longer counts"
		}
		v.Decisions = append(v.Decisions, row)
	}
	return v
}

// myRequest is the user's own request as a row. running are the grants that
// count now, by id.
func myRequest(q hosts.Request, running map[string]hosts.GrantView, now time.Time) accessRow {
	row := accessRow{What: loginWords(q.Login, q.Sudo, true) + " on " + namesText(requestHostNames(q.Hosts), q.Hidden),
		Href: accessRequestsPage + "/" + url.PathEscape(q.ID), State: q.State, Dot: requestDots[q.State], At: timeOf(q.CreatedAt), at: q.CreatedAt}
	switch q.State {
	case hosts.RequestPending:
		row.open = true
		row.Note = "expires in " + leftText(q.ExpiresAt, now)
		if len(q.Hosts) == 1 && q.Hidden == 0 {
			row.Note = fmt.Sprintf("%d of %d %s, ", q.Hosts[0].Has, q.Hosts[0].Needs, plural(q.Hosts[0].Needs, "approval")) + row.Note
		}
		row.Action, row.Button = row.Href+"/cancel", "Cancel"
	case hosts.RequestApproved:
		row.State, row.Dot, row.Note = "ended", "stopped", "approved by "+approvers(q)
		if g, ok := running[q.GrantID]; ok {
			row.State, row.Dot = "active", "running"
			row.run(g, now)
		}
	case hosts.RequestDenied:
		for _, d := range q.Decisions {
			if d.Decision == hosts.DecisionDeny {
				row.Note, row.Reply = "by "+cmp.Or(d.Username, "a deleted user"), d.Reason
			}
		}
	}
	return row
}

func approvers(q hosts.Request) string {
	var out []string
	for _, d := range q.Decisions {
		if d.Decision == hosts.DecisionApprove {
			out = append(out, cmp.Or(d.Username, "a deleted user"))
		}
	}
	return namesText(out, 0)
}

// run has the row show the grant that runs, with the button that ends it.
func (row *accessRow) run(g hosts.GrantView, now time.Time) {
	row.open, row.Left = true, leftText(grantEnd(g), now)
	row.Action, row.Button = accessPage+"/grants/"+url.PathEscape(g.ID)+"/end", "End it"
	row.Confirm = "End " + row.What + "? Its connections close."
}

// grantEnd is when the grant ends on the last of its hosts.
func grantEnd(g hosts.GrantView) time.Time {
	var end time.Time
	for _, h := range g.Hosts {
		if h.EndsAt.After(end) {
			end = h.EndsAt
		}
	}
	return end
}

// myUse is one of the user's own uses of break-glass as a row.
func myUse(u hosts.Use, running map[string]hosts.GrantView, now time.Time) accessRow {
	row := accessRow{What: loginWords(u.Login, u.Sudo, true) + " on " + namesText(reviewHostNames(u.Hosts), u.Hidden), Glass: true, State: "ended", Dot: "stopped",
		At: timeOf(u.StartsAt), at: u.StartsAt, Note: "an admin has to review it"}
	switch u.Outcome {
	case hosts.OutcomeJustified:
		row.Note = "found justified"
	case hosts.OutcomeNotJustified:
		row.Note = "found not justified"
	}
	if g, ok := running[u.ID]; ok {
		row.State, row.Dot, row.Note = "active", "running", "an admin reviews it once it is over"
		row.run(g, now)
	}
	return row
}

// myGrant is a grant of the user's own as a row, for one whose request or
// use is too old to be in the lists.
func myGrant(g hosts.GrantView, now time.Time) accessRow {
	v := viewGrant(g, now)
	names := make([]string, len(g.Hosts))
	for i, h := range g.Hosts {
		names[i] = h.Name
	}
	row := accessRow{What: loginWords(g.Login, g.Sudo, true) + " on " + namesText(names, 0), Href: v.Href, Glass: v.Glass, State: "active", Dot: "running",
		At: timeOf(g.StartsAt), at: g.StartsAt}
	row.run(g, now)
	return row
}

func canAsk(l hosts.CallerLogins) bool { return l.AnyRequest || len(l.Requests) > 0 }

// canAskFor says whether the user may ask for access to a host, and break
// the glass on one.
func (u *UI) canAskFor(r *http.Request, c hosts.Caller) (ask, glass bool, err error) {
	hs, err := u.hosts.Hosts(r.Context(), c)
	if err != nil {
		return false, false, err
	}
	ls, err := u.hosts.CallerLogins(r.Context(), c, hs)
	for _, l := range ls {
		if canAsk(l) {
			ask, glass = true, glass || l.BreakGlass
		}
	}
	return ask, glass, err
}

var accessNotices = map[string]string{
	"sent":      "The request is sent. Tidepool doesn't tell approvers yet, so send one the address of the request's page.",
	"glass":     "You broke the glass. You have the access now, and an admin has to review it once it is over.",
	"cancelled": "The request is cancelled.",
	"ended":     "The access is ended, and its connections close.",
	"denied":    "The request is denied.",
	"approved":  "The request is approved.",
	"approval":  "Your approval is recorded. The request needs more approvals.",
	"reviewed":  "The review is completed.",
}

// accessNotice is what the page says was done, when that is so: the address
// is anyone's to write. The grant or request is the one with the id.
func (u *UI) accessNotice(r *http.Request, c hosts.Caller) (string, error) {
	if auth.FromContext(r.Context()).ServerLimited() {
		return "", nil
	}
	q := r.URL.Query()
	done, id := q.Get("done"), q.Get("id")
	switch done {
	case "cancelled":
		a, err := u.hosts.AccessRequest(r.Context(), c, id)
		if err != nil || a.State != hosts.RequestCancelled || a.UserID != c.UserID {
			return "", ignoreMissing(err)
		}
	case "ended":
		if ended, err := u.hosts.EndedBy(r.Context(), c, id); err != nil || !ended {
			return "", err
		}
	case "glass":
		out, err := u.glassNotice(r, c, id, q["without"])
		return out, err
	default:
		return "", nil
	}
	return accessNotices[done], nil
}

func ignoreMissing(err error) error {
	if errors.Is(err, hosts.ErrNotFound) {
		return nil
	}
	return err
}

// glassNotice says that the user broke the glass, while that access runs,
// and names the hosts with the ids without, which the question named and
// which it isn't for.
func (u *UI) glassNotice(r *http.Request, c hosts.Caller, id string, without []string) (string, error) {
	grants, err := u.hosts.Grants(r.Context(), c)
	at := slices.IndexFunc(grants, func(g hosts.GrantView) bool {
		return g.ID == id && g.UserID == c.UserID && g.Source == hosts.SourceBreakglass
	})
	if err != nil || at < 0 {
		return "", err
	}
	all, err := u.hosts.Hosts(r.Context(), c)
	if err != nil {
		return "", err
	}
	var names []string
	for _, h := range all {
		if slices.Contains(without, h.ID) && !slices.ContainsFunc(grants[at].Hosts, func(g hosts.GrantHost) bool { return g.ID == h.ID }) {
			names = append(names, h.Name)
		}
	}
	if len(names) == 0 {
		return accessNotices["glass"], nil
	}
	return accessNotices["glass"] + " It isn't for " + namesText(names, 0) + ", where you can't have it any more.", nil
}

func (u *UI) accessList(w http.ResponseWriter, r *http.Request) { u.showAccess(w, r, nil) }

// showAccess renders the access page, with why an action on it failed when
// actErr is set.
func (u *UI) showAccess(w http.ResponseWriter, r *http.Request, actErr error) {
	u.withAccess(w, r, func(c hosts.Caller) error {
		d, err := u.loadAccess(r, c)
		if err != nil {
			return err
		}
		status := http.StatusOK
		if actErr != nil {
			status, d.Error = u.hostProblem(r, actErr)
		} else if d.Notice, err = u.accessNotice(r, c); err != nil {
			return err
		}
		u.renderStatus(w, r, status, "access", pageData{Title: "Access", Nav: nav("Access"), Page: d})
		return nil
	})
}

func (u *UI) loadAccess(r *http.Request, c hosts.Caller) (*accessView, error) {
	ctx, now := r.Context(), u.clock.Now()
	d := &accessView{}
	if auth.FromContext(ctx).ServerLimited() {
		// As in the API, a token limited to servers sees none of it.
		d.Tab, d.Tabs = tabMine, []accessTab{{Label: "My access", Href: accessPage, Active: true}}
		return d, nil
	}
	mine, err := u.hosts.OwnRequests(ctx, c)
	if err != nil {
		return nil, err
	}
	decide, err := u.hosts.ToDecide(ctx, c)
	if err != nil {
		return nil, err
	}
	grants, err := u.hosts.Grants(ctx, c)
	if err != nil {
		return nil, err
	}
	uses, err := u.hosts.BreakGlassUses(ctx, c)
	if err != nil {
		return nil, err
	}
	if d.CanAsk, d.CanGlass, err = u.canAskFor(r, c); err != nil {
		return nil, err
	}
	running, listed := map[string]hosts.GrantView{}, map[string]bool{}
	for _, g := range grants {
		running[g.ID] = g
		if g.UserID != c.UserID {
			d.Running = append(d.Running, viewGrant(g, now))
		}
	}
	for _, q := range mine {
		d.Mine, listed[q.GrantID] = append(d.Mine, myRequest(q, running, now)), true
	}
	for _, use := range uses {
		d.Mine, listed[use.ID] = append(d.Mine, myUse(use, running, now)), true
	}
	for _, g := range grants {
		if g.UserID == c.UserID && !listed[g.ID] {
			d.Mine = append(d.Mine, myGrant(g, now))
		}
	}
	d.MineCut = len(mine) == hosts.MaxRequests || len(uses) == hosts.MaxUses
	for _, q := range decide.List {
		v := viewRequest(q, c, now)
		v.OnPage = len(v.Hosts) > decideHostsShown
		d.Decide = append(d.Decide, v)
	}
	d.DecideMore = decide.Total - len(decide.List)
	// What waits or runs comes first, then the newest; and those not yet
	// approved before those that wait for others.
	slices.SortStableFunc(d.Mine, func(a, b accessRow) int {
		if a.open != b.open {
			if a.open {
				return -1
			}
			return 1
		}
		return b.at.Compare(a.at)
	})
	slices.SortStableFunc(d.Decide, func(a, b requestView) int { return bool2int(a.Approved) - bool2int(b.Approved) })
	open := 0
	if c.Admin {
		if open, err = u.loadReviews(r, d, now); err != nil {
			return nil, err
		}
	}
	// A form says which tab it was on.
	d.tabs(cmp.Or(r.URL.Query().Get("tab"), r.PostForm.Get("tab")), c.Admin, decide.Waiting, open)
	return d, nil
}

func bool2int(b bool) int {
	if b {
		return 1
	}
	return 0
}

// loadReviews reads the open reviews, or with ?completed=1 the completed
// ones, and returns how many are open.
func (u *UI) loadReviews(r *http.Request, d *accessView, now time.Time) (int, error) {
	list, open, err := u.hosts.Reviews(r.Context(), true)
	if err != nil {
		return 0, err
	}
	total := open
	if d.Completed = r.URL.Query().Get("completed") != ""; d.Completed {
		if list, total, err = u.hosts.Reviews(r.Context(), false); err != nil {
			return 0, err
		}
	}
	d.Reviews, d.ReviewsMore = reviewRows(list, now), total-len(list)
	return open, nil
}

func (d *accessView) tabs(tab string, admin bool, toDecide, reviews int) {
	d.Tabs = []accessTab{{Label: "My access", Href: tabMine}, {Label: "To decide", Href: tabDecide, Count: toDecide, Waiting: true}}
	if admin || len(d.Running) > 0 {
		d.Tabs = append(d.Tabs, accessTab{Label: "Running for others", Href: tabRunning, Count: len(d.Running)})
	}
	if admin {
		d.Tabs = append(d.Tabs, accessTab{Label: "Break-glass reviews", Href: tabReviews, Count: reviews, Waiting: true})
	}
	d.Tab = tabMine
	if admin && toDecide > 0 {
		d.Tab = tabDecide
	}
	for _, t := range d.Tabs {
		if t.Href == tab {
			d.Tab = tab
		}
	}
	for i := range d.Tabs {
		t := &d.Tabs[i]
		t.Active, t.Href = t.Href == d.Tab, accessPage+"?tab="+t.Href
	}
}

func viewGrant(g hosts.GrantView, now time.Time) grantRow {
	names := make([]string, len(g.Hosts))
	for i, h := range g.Hosts {
		names[i] = h.Name
	}
	row := grantRow{ID: g.ID, User: cmp.Or(g.Username, "a deleted user"), What: loginWords(g.Login, g.Sudo, false) + " on " + namesText(names, 0),
		Left: leftText(grantEnd(g), now), Glass: g.Source == hosts.SourceBreakglass}
	if g.RequestID != "" {
		row.Href = accessRequestsPage + "/" + url.PathEscape(g.RequestID)
	}
	return row
}

// --- a request ------------------------------------------------------------

func (u *UI) requestPage(w http.ResponseWriter, r *http.Request) { u.showRequest(w, r, nil) }

func (u *UI) showRequest(w http.ResponseWriter, r *http.Request, actErr error) {
	u.withAccess(w, r, func(c hosts.Caller) error {
		if auth.FromContext(r.Context()).ServerLimited() {
			return hosts.ErrNotFound
		}
		q, err := u.hosts.AccessRequest(r.Context(), c, chi.URLParam(r, "id"))
		if err != nil {
			return err
		}
		d := viewRequest(q, c, u.clock.Now())
		status := http.StatusOK
		if actErr != nil {
			status, d.Error = u.hostProblem(r, actErr)
		} else if done := r.URL.Query().Get("done"); done == "sent" && d.Own && d.Pending || done == "denied" && q.State == hosts.RequestDenied ||
			done == "approved" && q.State == hosts.RequestApproved || done == "approval" && d.Pending && d.Approved {
			d.Notice = accessNotices[done]
		}
		u.renderStatus(w, r, status, "access-request", pageData{Title: "Access request", Nav: nav("Access"), Page: &d})
		return nil
	})
}

// requestAction runs an action from a form on a request, and goes where it
// says, or shows the request with its error.
func (u *UI) requestAction(act func(r *http.Request, c hosts.Caller, id string) (string, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := u.hostCaller(r)
		if err != nil {
			u.accessFailed(w, r, err)
			return
		}
		id := chi.URLParam(r, "id")
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			u.showRequest(w, r, fp)
			return
		}
		to, err := act(r, c, id)
		if err != nil {
			u.showRequest(w, r, err)
			return
		}
		seeOther(w, to)
	}
}

// approveRequest approves for the hosts the page showed, and names on the
// button: one that turned up since isn't approved unseen.
func (u *UI) approveRequest(r *http.Request, c hosts.Caller, id string) (string, error) {
	q, err := u.hosts.Decide(r.Context(), c, id, hosts.DecisionApprove, "", append([]string{}, r.PostForm["host_id"]...))
	if err != nil {
		return "", err
	}
	done := "approval"
	if q.State == hosts.RequestApproved {
		done = "approved"
	}
	return accessRequestsPage + "/" + url.PathEscape(q.ID) + "?done=" + done, nil
}

func (u *UI) denyRequest(r *http.Request, c hosts.Caller, id string) (string, error) {
	q, err := u.hosts.Decide(r.Context(), c, id, hosts.DecisionDeny, r.PostForm.Get("reason"), nil)
	if err != nil {
		return "", err
	}
	return accessRequestsPage + "/" + url.PathEscape(q.ID) + "?done=denied", nil
}

func (u *UI) cancelRequest(r *http.Request, c hosts.Caller, id string) (string, error) {
	_, err := u.hosts.CancelRequest(r.Context(), c, id)
	return accessPage + "?tab=mine&done=cancelled&id=" + url.QueryEscape(id), err
}

// endGrant ends a grant, for its user, an admin, and whoever may approve
// for all of its hosts (hosts.Service.RevokeGrant).
func (u *UI) endGrant(w http.ResponseWriter, r *http.Request) {
	c, err := u.hostCaller(r)
	if err == nil {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			u.showAccess(w, r, fp)
			return
		}
		var g hosts.Grant
		if g, err = u.hosts.RevokeGrant(r.Context(), c, chi.URLParam(r, "id")); err == nil {
			tab := tabRunning
			if g.UserID == c.UserID {
				tab = tabMine
			}
			seeOther(w, accessPage+"?tab="+tab+"&done=ended&id="+url.QueryEscape(g.ID))
			return
		}
	}
	if errors.Is(err, hosts.ErrGrantOver) {
		u.showAccess(w, r, err)
		return
	}
	u.accessFailed(w, r, err)
}

// --- reviews --------------------------------------------------------------

// reviewRow is a break-glass review in a list.
type reviewRow struct {
	Href, User, What, State, Dot string
	Running                      bool
	From                         timeText
	Reason                       string
}

func reviewRows(list []hosts.Review, now time.Time) []reviewRow {
	out := make([]reviewRow, len(list))
	for i, v := range list {
		out[i] = reviewRow{Href: accessReviewsPage + "/" + url.PathEscape(v.ID), User: cmp.Or(v.Username, "a deleted user"),
			What: loginWords(v.Login, v.Sudo, false) + " on " + namesText(reviewHostNames(v.Hosts), 0), From: timeOf(v.StartsAt), Reason: v.Reason}
		out[i].State, out[i].Dot = reviewState(v, now)
	}
	return out
}

func reviewState(v hosts.Review, now time.Time) (word, dot string) {
	switch {
	case v.Outcome == hosts.OutcomeJustified:
		return "justified", "running"
	case v.Outcome == hosts.OutcomeNotJustified:
		return "not justified", "failed"
	case v.EndedAt.IsZero():
		return "runs for another " + leftText(v.ExpiresAt, now), "pending"
	}
	return "to review", "paused"
}

// reviewView is the page of a break-glass review.
type reviewView struct {
	ID, Href, User, Login, State, Dot string
	Hosts                             []requestHostView
	Labels, Token, Reason             string
	From, Until                       timeText
	Early                             bool
	// Running says it can't be reviewed yet, and Open how many of its
	// sessions still run.
	Running  bool
	Open     int
	Count    int
	Sessions []reviewSessionView
	// NotShown says how many sessions of each kind come after these, ""
	// for none, NextHref shows them and FirstHref is the review with the
	// first ones, on a later page.
	NotShown, NextHref, FirstHref string
	Lost                          []adminLostView
	// MayReview says that the admin may complete it, and Own that they
	// broke the glass themselves.
	MayReview, Own  bool
	Notes           string
	Reviewer        string
	Completed       timeText
	OwnReview, Done bool
	Error, Notice   string
	// Unsaved are notes the admin typed for a review that another completed
	// meanwhile, and Partly says that the page doesn't have all sessions.
	Unsaved string
	Partly  bool
}

type adminLostView struct {
	User, How, By string
	At            timeText
}

type reviewSessionView struct {
	ID, Href, Host, Login, Kind, Command, Cut, Moved, Vars string
	Started                                                dateText
	Took                                                   string
	Recorded                                               bool
}

// reviewSessionRows are sessions of a review as the page shows them.
func reviewSessionRows(list []hosts.ReviewSession, names map[string]string, now time.Time) []reviewSessionView {
	out := make([]reviewSessionView, len(list))
	for i, s := range list {
		v := reviewSessionView{ID: s.ID, Href: sessionsPage + "/" + url.PathEscape(s.ID), Host: names[s.HostID], Login: s.Login, Kind: cmp.Or(kindNames[s.Kind], s.Kind),
			Command: s.Command, Started: secondsOf(s.StartedAt), Recorded: s.RecordingID != "", Took: "still runs"}
		if !s.EndedAt.IsZero() {
			v.Took = recording.Short(s.EndedAt.Sub(s.StartedAt))
		}
		if says := recording.ForwardSays(s.Command, s.ForwardAnswer, s.ForwardPort); says != "" && s.EndedAt.IsZero() {
			v.Took += ", " + says
		} else if says != "" {
			// Its end is the request's, which the forward can outlive.
			v.Took = says
		}
		if s.Transfer != "" && !v.Recorded {
			v.Kind = "file transfer (" + s.Transfer + ")"
		}
		if s.Transfer != "" && !s.EndedAt.IsZero() {
			v.Moved = size(s.BytesIn) + " to the host, " + size(s.BytesOut) + " from it"
		}
		if s.EnvVars > 0 && !v.Recorded {
			v.Vars = fmt.Sprintf("came with %d environment %s, which aren't recorded", s.EnvVars, plural(s.EnvVars, "variable"))
		}
		if s.CommandBytes > 0 {
			v.Cut = fmt.Sprintf("cut, %d bytes in all", s.CommandBytes)
			if v.Recorded {
				v.Cut += "; the recording has it whole"
			}
		}
		out[i] = v
	}
	return out
}

// notShownText says how many sessions of each kind aren't shown, "" for
// none.
func notShownText(n hosts.SessionCounts) string {
	var out []string
	for _, k := range []struct {
		n         int
		one, many string
	}{{n.Sessions, "shell or command", "shells and commands"}, {n.Transfers, "file transfer", "file transfers"}, {n.Forwards, "forward", "forwards"}} {
		switch {
		case k.n == 1:
			out = append(out, "1 "+k.one)
		case k.n > 1:
			out = append(out, fmt.Sprintf("%d %s", k.n, k.many))
		}
	}
	return strings.Join(out, ", ")
}

// reviewSessionsPage is how many sessions a page after the first has.
const reviewSessionsPage = 100

func (u *UI) reviewPage(w http.ResponseWriter, r *http.Request) { u.showReview(w, r, nil) }

func (u *UI) showReview(w http.ResponseWriter, r *http.Request, actErr error) {
	u.withAccess(w, r, func(c hosts.Caller) error {
		if !c.Admin {
			return hosts.ErrForbidden
		}
		d, err := u.loadReview(r, c)
		if err != nil {
			return err
		}
		status := http.StatusOK
		switch typed := r.PostForm.Get("notes"); {
		case actErr != nil && d.Done:
			status, d.Error = u.hostProblem(r, actErr)
			d.Unsaved = visible.Lines(typed)
		case actErr != nil:
			status, d.Error = u.hostProblem(r, actErr)
			d.Notes = typed
		case d.Done && r.URL.Query().Get("done") == "reviewed":
			d.Notice = accessNotices["reviewed"]
		}
		u.renderStatus(w, r, status, "access-review", pageData{Title: "Break-glass review", Nav: nav("Access"), Page: d})
		return nil
	})
}

func (u *UI) loadReview(r *http.Request, c hosts.Caller) (*reviewView, error) {
	ctx, now := r.Context(), u.clock.Now()
	v, err := u.hosts.Review(ctx, chi.URLParam(r, "id"))
	if err != nil {
		return nil, err
	}
	d := &reviewView{ID: v.ID, Href: accessReviewsPage + "/" + url.PathEscape(v.ID), User: cmp.Or(v.Username, "a deleted user"),
		Login: loginWords(v.Login, v.Sudo, false), Token: v.TokenName, Reason: v.Reason, From: timeOf(v.StartsAt),
		Until: timeOf(v.ExpiresAt), Running: v.EndedAt.IsZero(), Open: v.OpenSessions, Count: v.SessionCount, Own: v.UserID == c.UserID,
		Done: v.Outcome != "", Notes: visible.Lines(v.Notes), Reviewer: cmp.Or(v.ReviewerName, "a deleted user"), Completed: timeOf(v.CompletedAt),
		OwnReview: v.ReviewerID == v.UserID}
	d.State, d.Dot = reviewState(v, now)
	if !d.Running && v.EndedAt.Before(v.ExpiresAt) {
		d.Until, d.Early = timeOf(v.EndedAt), true
	}
	if v.Selector != nil {
		d.Labels = strings.Join(strings.Fields(labelText(v.Selector)), " ")
	}
	names := map[string]string{}
	for _, h := range v.Hosts {
		names[h.ID] = h.Name
		d.Hosts = append(d.Hosts, requestHostView{Name: h.Name, Href: hostsPage + "/" + url.PathEscape(h.ID)})
	}
	for _, a := range v.AdminsLost {
		d.Lost = append(d.Lost, adminLostView{User: a.Username, How: a.How, By: a.ByName, At: timeOf(a.At)})
	}
	sessions, next := v.Sessions, v.NextSessions
	if cursor := r.URL.Query().Get("after"); cursor != "" {
		if sessions, next, err = u.hosts.ReviewSessions(ctx, v.ID, cursor, reviewSessionsPage); err != nil {
			return nil, err
		}
		d.FirstHref = d.Href
	} else {
		d.NotShown = notShownText(v.NotShown)
	}
	d.Sessions = reviewSessionRows(sessions, names, now)
	if next != "" {
		d.NextHref = d.Href + "?" + url.Values{"after": {next}}.Encode()
	}
	d.Partly = d.NotShown != "" || d.NextHref != "" || d.FirstHref != ""
	d.MayReview, err = u.hosts.MayReview(ctx, c, v.UserID)
	return d, err
}

func (u *UI) completeReview(w http.ResponseWriter, r *http.Request) {
	c, err := u.hostCaller(r)
	if err == nil && !c.Admin {
		err = hosts.ErrForbidden
	}
	if err != nil {
		u.accessFailed(w, r, err)
		return
	}
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showReview(w, r, fp)
		return
	}
	id := chi.URLParam(r, "id")
	if _, err := u.hosts.CompleteReview(r.Context(), c, id, r.PostForm.Get("outcome"), r.PostForm.Get("notes")); err != nil {
		u.showReview(w, r, err)
		return
	}
	seeOther(w, accessReviewsPage+"/"+url.PathEscape(id)+"?done=reviewed")
}

// withAccess runs fn with the caller, answering an error fn returns with a
// page of its own.
func (u *UI) withAccess(w http.ResponseWriter, r *http.Request, fn func(c hosts.Caller) error) {
	c, err := u.hostCaller(r)
	if err == nil {
		err = fn(c)
	}
	if err != nil {
		u.accessFailed(w, r, err)
	}
}

// accessFailed answers an access page that couldn't be served, as
// hostFailed does, with a page of its own for what isn't there.
func (u *UI) accessFailed(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, hosts.ErrNotFound) {
		u.renderStatus(w, r, http.StatusNotFound, "access-missing", pageData{Title: "Nothing here", Nav: nav("Access")})
		return
	}
	if ie, ok := errors.AsType[*hosts.InvalidError](err); ok {
		u.logger.Info("ui: an access page was asked for wrongly", slog.String("error", ie.Error()), slog.String("request_id", server.RequestID(r.Context())))
		u.renderStatus(w, r, http.StatusBadRequest, "access-missing", pageData{Title: "Nothing here", Nav: nav("Access")})
		return
	}
	u.hostFailed(w, r, err)
}

// accessError explains an error of asking for access, deciding on it,
// break-glass and its reviews, or answers 0.
func accessError(err error) (int, string) {
	if e, ok := errors.AsType[*hosts.TooOftenError](err); ok {
		return http.StatusTooManyRequests, fmt.Sprintf("You %s %d times in the last hour, the most allowed. You can again in %s.", e.What, e.Most, span(e.Wait))
	}
	for _, e := range []struct {
		is     error
		status int
		msg    string
	}{
		{hosts.ErrCantRequest, http.StatusForbidden, "You can't ask for that login there: no permission set of yours names it for a host you can see, or the host's profile doesn't allow it. Nobody was asked."},
		{hosts.ErrOwnRequest, http.StatusForbidden, "Nobody decides on their own request."},
		{hosts.ErrTooManyRequests, http.StatusConflict, "You have 10 requests waiting, the most allowed. Cancel one or wait for a decision."},
		{hosts.ErrSameRequest, http.StatusConflict, "You have the same request waiting already."},
		{hosts.ErrRequestOver, http.StatusConflict, "The request was decided, cancelled or expired meanwhile."},
		{hosts.ErrRequestChanged, http.StatusConflict, "The request's hosts changed since the page was loaded, so nothing was approved. Look at it again."},
		{hosts.ErrRequestLapsed, http.StatusConflict, "Nothing was approved: the login can't be had on any of the hosts any more."},
		{hosts.ErrCantBreakGlass, http.StatusForbidden, "You can't break the glass for that login there: the host's profile has to allow it, and the login must be one you could ask for. Nobody was alerted."},
		{hosts.ErrHaveAccess, http.StatusConflict, "You have that access already, without breaking the glass. Connect as usual. Nobody was alerted."},
		{hosts.ErrReviewDone, http.StatusConflict, "The review was completed already."},
		{hosts.ErrGrantRuns, http.StatusConflict, "The access still runs. End it first, or review it once it is over."},
		{hosts.ErrOwnReview, http.StatusForbidden, "It was you who broke the glass, so another admin has to review it."},
		{errAskedAlready, http.StatusConflict, "This form was already sent. Your requests and access are on the Access page."},
		{hosts.ErrGrantOver, http.StatusConflict, "The access has already ended."},
	} {
		if errors.Is(err, e.is) {
			return e.status, e.msg
		}
	}
	return 0, ""
}

func (u *UI) mountAccess(r chi.Router) {
	r.Get(accessPage, u.accessList)
	r.Get(accessRequestPage, u.askPage(false))
	r.Post(accessRequestPage, u.ask(false))
	r.Get(breakGlassPage, u.askPage(true))
	r.Post(breakGlassPage, u.ask(true))
	r.Get(accessRequestsPage+"/{id}", u.requestPage)
	r.Post(accessRequestsPage+"/{id}/approve", u.requestAction(u.approveRequest))
	r.Post(accessRequestsPage+"/{id}/deny", u.requestAction(u.denyRequest))
	r.Post(accessRequestsPage+"/{id}/cancel", u.requestAction(u.cancelRequest))
	r.Post(accessPage+"/grants/{id}/end", u.endGrant)
	r.Get(accessReviewsPage+"/{id}", u.reviewPage)
	r.Post(accessReviewsPage+"/{id}", u.completeReview)
}
