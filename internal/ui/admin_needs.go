package ui

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/reconcile"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The needs attention page (PRD §7.1.4, §7.34.3, §14.6): the drift
// reconciliation found, each provider's last check, and the actions
// that resolve an item. Orphan resources are adopted (a server for the
// instance, under an owner, template and region the admin picks) or
// destroyed; orphan rows are removed or re-linked to an orphan resource
// of their provider; state mismatches only show, and clear once the
// server and its instance agree.
const adminNeedsPage = "/admin/needs-attention"

// needsView is the needs attention page.
type needsView struct {
	adminFrame
	Items []needsRow
	// Total counts every item; Items holds the first reconcile.ListLimit.
	Total  int
	Checks []needsCheck
	// Relinks are the orphan instances of each provider an orphan row can
	// be re-linked to, by provider id, for one datalist each.
	Relinks []needsRelinks
}

// needsRelinks are a provider's orphan instances.
type needsRelinks struct {
	ProviderID string
	Instances  []string
}

// needsRow is an item of the list.
type needsRow struct {
	ID, Kind, Provider string
	// Instance is the instance's id, or "" when its create never
	// reported one; State the state the provider lists it in.
	Instance, State string
	// VMID is the server its label names or the item's server, and
	// VMName and VMState that server's, when it exists.
	VMID, VMName, VMState string
	Labels                string
	FirstSeen             timeText
	// Destroying says a destroy is under way, DestroyFailed that the
	// last one failed, with DestroyError.
	Destroying, DestroyFailed bool
	DestroyError              string
	// Templates are those that can adopt it. ProviderID names the
	// datalist of the orphan instances an orphan row can be re-linked
	// to, and CanRelink says there are any.
	Templates  []string
	ProviderID string
	CanRelink  bool
}

// timeText is a time as the page shows it, in UTC to the minute.
type timeText struct{ Text, ISO string }

func timeOf(t time.Time) timeText {
	t = t.UTC()
	return timeText{Text: t.Format("Jan 2 15:04 UTC"), ISO: t.Format(time.RFC3339)}
}

// needsCheck is a provider's last check.
type needsCheck struct {
	Provider    string
	Checked     timeText
	Error       string
	Unsupported bool
}

// labelsText lists labels as key=value, in key order, Tidepool's own
// first.
func labelsText(labels map[string]string) string {
	var own, other []string
	for k, v := range labels {
		if strings.HasPrefix(k, "tidepool.") {
			own = append(own, k+"="+v)
		} else {
			other = append(other, k+"="+v)
		}
	}
	slices.Sort(own)
	slices.Sort(other)
	return strings.Join(append(own, other...), " ")
}

func (u *UI) loadNeeds(r *http.Request) (*needsView, error) {
	ctx := r.Context()
	items, checks, err := u.reconcile.List(ctx)
	if err != nil {
		return nil, err
	}
	tpls, err := u.templates.List(ctx)
	if err != nil {
		return nil, err
	}
	// The templates of each provider, by its id.
	byProvider := map[string][]string{}
	for _, t := range tpls {
		if !t.Usable() {
			continue
		}
		if id, err := u.providers.ID(ctx, t.Settings.Provider); err == nil {
			byProvider[id] = append(byProvider[id], t.Name)
		}
	}
	orphans := map[string][]string{}
	for _, it := range items {
		if it.Kind == reconcile.OrphanResource && it.InstanceID != "" && !it.Destroying() {
			orphans[it.ProviderID] = append(orphans[it.ProviderID], it.InstanceID)
		}
	}
	total, err := u.reconcile.Count(ctx)
	if err != nil {
		return nil, err
	}
	v := &needsView{adminFrame: u.newFrame(adminNeedsPage, "Needs attention"), Total: total}
	for _, id := range slices.Sorted(maps.Keys(orphans)) {
		v.Relinks = append(v.Relinks, needsRelinks{ProviderID: id, Instances: orphans[id]})
	}
	for _, it := range items {
		row := needsRow{ID: it.ID, Kind: string(it.Kind), Provider: it.ProviderName, ProviderID: it.ProviderID, Instance: it.InstanceID,
			State: it.InstanceState, VMID: it.VMID, Labels: labelsText(it.Labels), FirstSeen: timeOf(it.FirstSeen),
			Destroying: it.Destroying()}
		if row.Provider == "" {
			row.Provider = it.ProviderID
		}
		if it.VM != nil {
			row.VMName, row.VMState = it.VM.Name, string(it.VM.State)
		}
		if it.Destroy != nil && it.Destroy.State == "failed" {
			row.DestroyFailed, row.DestroyError = true, it.Destroy.Error
		}
		switch it.Kind {
		case reconcile.OrphanResource:
			row.Templates = byProvider[it.ProviderID]
		case reconcile.OrphanRow:
			row.CanRelink = len(orphans[it.ProviderID]) > 0
		}
		v.Items = append(v.Items, row)
	}
	for _, c := range checks {
		v.Checks = append(v.Checks, needsCheck{Provider: c.ProviderName, Checked: timeOf(c.CheckedAt), Error: c.Error,
			Unsupported: c.Unsupported})
	}
	return v, nil
}

// needsNotices are the notices of the actions that redirect to the page.
var needsNotices = map[string]string{
	"checked":  "A check is queued. Reload the page in a moment to see what it found.",
	"adopted":  "The instance is adopted.",
	"destroy":  "The instance is being destroyed. It leaves the list once the provider no longer has it.",
	"removed":  "The server is removed.",
	"relinked": "The server is re-linked.",
}

func (u *UI) showNeeds(w http.ResponseWriter, r *http.Request, notice string, err error) {
	v, lerr := u.loadNeeds(r)
	if lerr != nil {
		u.failed(w, r, "admin-needs-attention", "Needs attention", adminNeedsPage, lerr)
		return
	}
	v.Notice = notice
	u.renderAdmin(w, r, http.StatusOK, "admin-needs-attention", "Needs attention", v, err)
}

func (u *UI) needsPage(w http.ResponseWriter, r *http.Request) {
	u.showNeeds(w, r, needsNotices[r.URL.Query().Get("done")], nil)
}

// needsAction runs an action from a form, then redirects to the page
// with its notice, or renders the page with its error.
func (u *UI) needsAction(done string, act func(r *http.Request) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if fp := parseForm(w, r, maxFormBody); fp != nil {
			u.showNeeds(w, r, "", fp)
			return
		}
		if err := act(r); err != nil {
			u.showNeeds(w, r, "", err)
			return
		}
		seeOther(w, adminNeedsPage+"?done="+done)
	}
}

func (u *UI) mountNeeds(r chi.Router) {
	r.Get(adminNeedsPage, u.needsPage)
	r.Post(adminNeedsPage+"/check", u.needsAction("checked", func(r *http.Request) error {
		_, err := u.reconcile.CheckNow(r.Context())
		return err
	}))
	r.Post(adminNeedsPage+"/{id}/adopt", u.needsAction("adopted", func(r *http.Request) error {
		f := r.PostForm
		_, err := u.reconcile.Adopt(r.Context(), chi.URLParam(r, "id"), reconcile.AdoptInput{
			Owner: strings.TrimSpace(f.Get("owner")), Template: f.Get("template"), Name: strings.TrimSpace(f.Get("name")),
			Region: strings.TrimSpace(f.Get("region"))})
		return err
	}))
	r.Post(adminNeedsPage+"/{id}/destroy", u.needsAction("destroy", func(r *http.Request) error {
		_, err := u.reconcile.Destroy(r.Context(), chi.URLParam(r, "id"))
		return err
	}))
	r.Post(adminNeedsPage+"/{id}/remove", u.needsAction("removed", func(r *http.Request) error {
		_, err := u.reconcile.Remove(r.Context(), chi.URLParam(r, "id"))
		return err
	}))
	r.Post(adminNeedsPage+"/{id}/relink", u.needsAction("relinked", func(r *http.Request) error {
		instance := r.PostForm.Get("instance_id")
		if instance == "" {
			return errNoChoice
		}
		_, err := u.reconcile.Relink(r.Context(), chi.URLParam(r, "id"), instance)
		return err
	}))
}

// needsError explains an error of the needs attention page, or answers
// 0.
func needsError(err error) (int, string) {
	if ie, ok := errors.AsType[*vms.InvalidError](err); ok {
		return http.StatusBadRequest, "The " + strings.ReplaceAll(ie.Field, "_", " ") + " is not valid: " + ie.Problem + "."
	}
	switch {
	case errors.Is(err, reconcile.ErrNotFound), errors.Is(err, vms.ErrNotFound):
		return http.StatusNotFound, "That item is no longer on the list: a check or another admin resolved it. Reload the page."
	case errors.Is(err, reconcile.ErrKind):
		return http.StatusConflict, "That action doesn't resolve this kind of item."
	case errors.Is(err, reconcile.ErrBusy):
		return http.StatusConflict, "The instance is being destroyed."
	case errors.Is(err, reconcile.ErrNoInstance):
		return http.StatusConflict, "The instance has no id to destroy it by. It leaves the list once the provider lists it with one."
	case errors.Is(err, reconcile.ErrRecorded):
		return http.StatusConflict, "A server records the instance now."
	case errors.Is(err, vms.ErrLabelled):
		return http.StatusConflict, "The instance is labelled for another server that isn't terminated, so it is that server's."
	case errors.Is(err, vms.ErrState):
		return http.StatusConflict, "The server or instance changed since the check. Check again, then decide."
	case errors.Is(err, vms.ErrNameTaken):
		return http.StatusConflict, "The owner already has a server with that name."
	}
	return 0, ""
}
