package ui

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/quotas"
)

// The warm pools page (PRD §7.5, §14.6): each template's pool with its
// target, its ready and booting servers, the oldest one's age and its
// cost this month, the pool budget, and the pool servers.
const adminPoolsPage = "/admin/pools"

// poolsView is the warm pools page.
type poolsView struct {
	adminFrame
	Pools   []poolRow
	Servers []poolServer
	// Budget is the budget a month, "off" without one, and Spent what
	// unclaimed pool servers cost this month, "-" when unknown.
	Budget, Spent string
	Exhausted     bool
	// Share is the spend's share of the budget, from 0 to 100, for the
	// meter; HasBudget says whether to show it.
	Share     int
	HasBudget bool
}

// poolRow is a row of the pools table.
type poolRow struct {
	TemplateID, Template, Mode, Region, TimeZone string
	Target, Peak, Ready, Booting, Failures       int
	Oldest, MaxAge, Cost, LastError, Problem     string
	Failing, Off, Short                          bool
}

// poolServer is a row of the pool servers table.
type poolServer struct {
	ID, Name, Template, State, Age, Agent string
	Version                               int
}

// ageText writes how long ago t was, in whole days, hours or minutes.
func ageText(now, t time.Time) string {
	d := now.Sub(t)
	switch {
	case d >= 24*time.Hour:
		return strconv.Itoa(int(d.Hours()/24)) + "d"
	case d >= time.Hour:
		return strconv.Itoa(int(d.Hours())) + "h"
	}
	return strconv.Itoa(int(max(d, 0).Minutes())) + "m"
}

func (u *UI) loadPools(r *http.Request) (*poolsView, error) {
	ov, err := u.vms.Pools(r.Context())
	if err != nil {
		return nil, err
	}
	v := &poolsView{adminFrame: u.newFrame(adminPoolsPage, "Warm pools"), Budget: "off", Spent: "-", Exhausted: ov.Exhausted,
		HasBudget: ov.HasBudget}
	if ov.SpendKnown {
		v.Spent = quotas.Dollars(ov.SpendCents)
	}
	if ov.HasBudget {
		v.Budget = quotas.Dollars(ov.BudgetCents)
		v.Share = 100
		if ov.BudgetCents > 0 {
			v.Share = min(int(ov.SpendCents*100/ov.BudgetCents), 100)
		}
	}
	now := u.clock.Now()
	for _, p := range ov.Pools {
		row := poolRow{TemplateID: p.TemplateID, Template: p.TemplateName, Mode: p.Mode, Region: dash(p.Region),
			TimeZone: p.TimeZone, Target: p.Target, Peak: p.Peak, Ready: p.Ready, Booting: p.Booting, Failures: p.Failures,
			Oldest: "-", MaxAge: config.FormatDuration(p.MaxAge), Cost: "-", LastError: p.LastError, Problem: p.Problem, Failing: p.Failing,
			Off: p.Mode == "off", Short: p.Ready < p.Target}
		if !p.Oldest.IsZero() {
			row.Oldest = ageText(now, p.Oldest)
		}
		if ov.SpendKnown {
			row.Cost = quotas.Dollars(p.SpendCents)
		}
		v.Pools = append(v.Pools, row)
		for _, s := range p.Servers {
			ps := poolServer{ID: s.ID, Name: s.Name, Template: p.TemplateName, State: string(s.State), Age: ageText(now, s.CreatedAt),
				Agent: "-", Version: s.TemplateVersion}
			if !s.AgentLastSeenAt.IsZero() {
				ps.Agent = timeOf(s.AgentLastSeenAt).Text
			}
			v.Servers = append(v.Servers, ps)
		}
	}
	return v, nil
}

// mountPools adds the warm pools page's route.
func (u *UI) mountPools(r chi.Router) { r.Get(adminPoolsPage, u.poolsPage) }

func (u *UI) poolsPage(w http.ResponseWriter, r *http.Request) {
	v, err := u.loadPools(r)
	if err != nil {
		u.failed(w, r, "admin-pools", "Warm pools", adminPoolsPage, err)
		return
	}
	u.renderAdmin(w, r, http.StatusOK, "admin-pools", "Warm pools", v, nil)
}
