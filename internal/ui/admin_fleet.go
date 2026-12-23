package ui

import (
	"errors"
	"fmt"
	"math"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The fleet page (PRD §7.21, §14.6): every server that isn't terminated
// with its estimated run rate, every user's quota use, each template's
// cost this month, and the quota settings for users and groups, which
// admins change with the form below them.
const adminFleetPage = "/admin/fleet"

// maxFleet is the most servers the fleet table lists.
const maxFleet = 500

// fleetView is the fleet page.
type fleetView struct {
	adminFrame
	Period    string
	WarnAt    string
	Servers   []fleetServer
	More      bool
	Users     []fleetUser
	Templates []fleetTemplate
	Defaults  []fleetSetting
	Overrides []fleetSetting
	// Quotas are the quotas the form offers.
	Quotas []fleetQuota
	// The form's values, kept when it is refused.
	Kind, Subject, Quota, Limit, Action string
	// Pools is what unclaimed warm pool servers cost this month against
	// the pool budget (§7.5).
	Pools fleetPools
}

// fleetPools is the warm pools' cost this month against the budget.
type fleetPools struct {
	// Show is set when a pool is on or has servers, or there is a budget.
	Show bool
	// Spent is "-" when unknown, and Budget "off" without one.
	Spent, Budget string
	Exhausted     bool
	Count         int
}

// fleetServer is a row of the fleet table.
type fleetServer struct {
	ID, Name, Owner, Template, State string
	// Rate is the estimated run rate a month, "-" when the provider
	// reported none.
	Rate string
	// Agent is when the agent was last seen, "-" for never.
	Agent string
	// AgentMissing and WaitingForProvider are the server's flags.
	AgentMissing, WaitingForProvider bool
}

// fleetUser is a row of the quotas table.
type fleetUser struct {
	Username                     string
	Servers, Storage, Hours, Est string
}

// fleetTemplate is a template's hours and cost this month.
type fleetTemplate struct{ Name, Hours, Est string }

// fleetSetting is a default or a setting for a user or group.
type fleetSetting struct {
	Kind, SubjectID, Subject, Quota, Label, Limit, Action string
}

// fleetQuota is a quota the form offers.
type fleetQuota struct{ Name, Label string }

// rateText writes a server's run rate a month.
func rateText(c vms.Cost) string {
	if !c.Known {
		return "-"
	}
	return quotas.Dollars(c.MonthlyCents())
}

// useText writes a quota's use of its limit, such as "2 / 3".
func useText(st quotas.Status, n quotas.Name) string {
	q := st.Quota(n)
	used := st.Usage.Of(n)
	var u string
	switch n {
	case quotas.Storage:
		u = config.FormatSize(int64(used))
	case quotas.VMHours:
		u = strconv.FormatFloat(math.Round(used*10)/10, 'f', -1, 64)
	case quotas.Cost:
		if !st.Usage.CostKnown {
			u = "-"
		} else {
			u = quotas.Dollars(st.Usage.CostCents)
		}
	default:
		u = strconv.FormatFloat(used, 'f', -1, 64)
	}
	if q.IsUnlimited() {
		return u
	}
	limit := q.LimitText()
	if n == quotas.Cost {
		limit = quotas.Dollars(q.Limit * 100)
	}
	return u + " / " + limit
}

func (u *UI) loadFleet(r *http.Request) (*fleetView, error) {
	ctx := r.Context()
	ov, err := u.quotas.Overview(ctx)
	if err != nil {
		return nil, err
	}
	list, err := u.vms.List(ctx, vms.Filter{Limit: maxFleet + 1})
	if err != nil {
		return nil, err
	}
	v := &fleetView{adminFrame: u.newFrame(adminFleetPage, "Fleet"), Period: ov.Period,
		WarnAt: strconv.FormatFloat(ov.WarnAt, 'f', -1, 64) + "%", Kind: quotas.SubjectUser, Quota: string(quotas.ConcurrentVMs)}
	for i, s := range list {
		if i == maxFleet {
			v.More = true
			break
		}
		row := fleetServer{ID: s.ID, Name: s.Name, Owner: s.OwnerName, Template: s.TemplateName, State: string(s.State),
			Rate: rateText(s.Cost), Agent: "-", AgentMissing: s.AgentMissing, WaitingForProvider: s.WaitingForProvider}
		if !s.AgentLastSeenAt.IsZero() {
			row.Agent = timeOf(s.AgentLastSeenAt).Text
		}
		v.Servers = append(v.Servers, row)
	}
	for _, st := range ov.Users {
		v.Users = append(v.Users, fleetUser{Username: st.Username, Servers: useText(st, quotas.ConcurrentVMs),
			Storage: useText(st, quotas.Storage), Hours: useText(st, quotas.VMHours), Est: useText(st, quotas.Cost)})
	}
	for _, t := range ov.Templates {
		est := "-"
		if t.CostKnown {
			est = quotas.Dollars(t.CostCents)
		}
		v.Templates = append(v.Templates, fleetTemplate{Name: t.TemplateName,
			Hours: strconv.FormatFloat(math.Round(t.Hours*10)/10, 'f', -1, 64), Est: est})
	}
	for _, q := range ov.Defaults {
		v.Defaults = append(v.Defaults, fleetSetting{Kind: "default", Quota: string(q.Name), Label: q.Name.Label(),
			Limit: q.LimitText(), Action: dash(q.Action)})
	}
	for _, o := range ov.Overrides {
		v.Overrides = append(v.Overrides, fleetSetting{Kind: o.SubjectKind, SubjectID: o.SubjectID, Subject: o.SubjectName,
			Quota: string(o.Quota), Label: o.Quota.Label(), Limit: quotas.FormatLimit(o.Quota, o.Limit), Action: dash(o.Action)})
	}
	for _, n := range quotas.All {
		v.Quotas = append(v.Quotas, fleetQuota{Name: string(n), Label: n.Label()})
	}
	pools, err := u.vms.Pools(ctx)
	if err != nil {
		return nil, err
	}
	v.Pools = fleetPools{Show: len(pools.Pools) > 0 || pools.HasBudget, Spent: "-", Budget: "off", Exhausted: pools.Exhausted,
		Count: len(pools.Pools)}
	if pools.SpendKnown {
		v.Pools.Spent = quotas.Dollars(pools.SpendCents)
	}
	if pools.HasBudget {
		v.Pools.Budget = quotas.Dollars(pools.BudgetCents)
	}
	return v, nil
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// fleetNotices are the notices of the forms that redirect to the page.
var fleetNotices = map[string]string{
	"set":     "The quota is set. It applies to the next create or start.",
	"cleared": "The setting is removed; the defaults, or the user's groups' settings, apply again.",
}

func (u *UI) showFleet(w http.ResponseWriter, r *http.Request, notice string, err error, keep func(*fleetView)) {
	v, lerr := u.loadFleet(r)
	if lerr != nil {
		u.failed(w, r, "admin-fleet", "Fleet", adminFleetPage, lerr)
		return
	}
	v.Notice = notice
	if keep != nil {
		keep(v)
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-fleet", "Fleet", v, err)
}

func (u *UI) fleetPage(w http.ResponseWriter, r *http.Request) {
	u.showFleet(w, r, fleetNotices[r.URL.Query().Get("done")], nil, nil)
}

// errNoSubject is a quota form that names no user or group.
var errNoSubject = errors.New("ui: no such user or group")

func (u *UI) setFleetQuota(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showFleet(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	kind, subject, quota := f.Get("kind"), strings.TrimSpace(f.Get("subject")), f.Get("quota")
	limit, action := strings.TrimSpace(f.Get("limit")), f.Get("action")
	keep := func(v *fleetView) {
		v.Kind, v.Subject, v.Quota, v.Limit, v.Action = kind, subject, quota, limit, action
	}
	id, _, err := u.quotas.ResolveSubject(r.Context(), kind, subject)
	if errors.Is(err, quotas.ErrNotFound) {
		err = errNoSubject
	}
	if err == nil {
		_, err = u.quotas.Set(r.Context(), kind, id, quotas.Name(quota), limit, action)
	}
	if err != nil {
		u.showFleet(w, r, "", err, keep)
		return
	}
	seeOther(w, adminFleetPage+"?done=set")
}

func (u *UI) clearFleetQuota(w http.ResponseWriter, r *http.Request) {
	if fp := parseForm(w, r, maxFormBody); fp != nil {
		u.showFleet(w, r, "", fp, nil)
		return
	}
	f := r.PostForm
	if err := u.quotas.Unset(r.Context(), f.Get("kind"), f.Get("subject_id"), quotas.Name(f.Get("quota"))); err != nil {
		u.showFleet(w, r, "", err, nil)
		return
	}
	seeOther(w, adminFleetPage+"?done=cleared")
}

func (u *UI) mountFleet(r chi.Router) {
	r.Get(adminFleetPage, u.fleetPage)
	r.Post(adminFleetPage+"/quotas", u.setFleetQuota)
	r.Post(adminFleetPage+"/quotas/delete", u.clearFleetQuota)
}

// quotaError explains an error of the fleet page's quota forms, or
// answers 0.
func quotaError(err error) (int, string) {
	if ie, ok := errors.AsType[*quotas.InvalidError](err); ok {
		return http.StatusBadRequest, "The " + strings.ReplaceAll(ie.Field, "_", " ") + " is not valid: " + ie.Problem + "."
	}
	switch {
	case errors.Is(err, errNoSubject):
		return http.StatusBadRequest, "No user or group has that name."
	case errors.Is(err, quotas.ErrNotFound):
		return http.StatusNotFound, "That setting is gone: another admin removed it. Reload the page."
	}
	return 0, ""
}

// --- quotas on the servers pages -------------------------------------------

// warnedParam marks, in a page's query, a create or start that had
// quota warnings, so the page shows them.
const warnedParam = "warned"

// refusedQuota is the refused action of a start a quota refused.
const refusedQuota = "quota"

// quotaNotes returns the quota warnings the user's next create or start
// gets now, leaving out the server exclude, for a page a create or start
// with warnings went to.
func (u *UI) quotaNotes(r *http.Request, userID, exclude string) []string {
	if u.quotas == nil {
		return nil
	}
	warns, err := u.quotas.Explain(r.Context(), userID, exclude)
	if err != nil {
		return nil
	}
	return warns
}

// quotaRefusal says why a quota refused the start of subject (the
// server, or its name), as the quota stands now.
func (u *UI) quotaRefusal(r *http.Request, subject, userID, exclude string) string {
	msg := subject + " couldn't be started: one of your quotas refused it."
	if u.quotas == nil {
		return msg
	}
	if _, err := u.quotas.Explain(r.Context(), userID, exclude); err != nil {
		if qe, ok := errors.AsType[*quotas.ExceededError](err); ok {
			msg = subject + " couldn't be started: " + qe.Message() + "."
		}
	}
	return msg
}

// quotaLine is the home page's line beside the heading: the user's
// concurrent servers of their limit, and their month's hours and cost
// when capped or known.
func (u *UI) quotaLine(r *http.Request, userID string, count int) string {
	servers := fmt.Sprintf("%d server", count)
	if count != 1 {
		servers += "s"
	}
	if count == 0 {
		servers = "No servers yet"
	}
	if u.quotas == nil {
		return servers
	}
	st, err := u.quotas.Status(r.Context(), userID)
	if err != nil {
		return servers
	}
	parts := []string{}
	if q := st.Quota(quotas.ConcurrentVMs); !q.IsUnlimited() {
		parts = append(parts, fmt.Sprintf("%d of %s servers in use", st.Usage.ConcurrentVMs, q.LimitText()))
	} else {
		parts = append(parts, servers)
	}
	if q := st.Quota(quotas.VMHours); !q.IsUnlimited() {
		parts = append(parts, useText(st, quotas.VMHours)+" hours this month")
	}
	if st.Usage.CostKnown || !st.Quota(quotas.Cost).IsUnlimited() {
		parts = append(parts, useText(st, quotas.Cost)+" this month")
	}
	return strings.Join(parts, " · ")
}
