package ui

import (
	"errors"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/pki"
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
	// ShowKeys says the host key checks are on, so the host keys card
	// shows; Keys are the servers and hosts whose SSH host keys wait for a
	// decision, hostkeys.ListLimit of KeysTotal at most.
	ShowKeys  bool
	Keys      []needsKey
	KeysTotal int
	// Reviews are the open reviews of break-glass (§7.35.7), of
	// ReviewsTotal.
	Reviews      []reviewRow
	ReviewsTotal int
	// Stuck are the cleanup jobs that keep failing (§7.34.3), and
	// Degraded the providers whose jobs wait for them to recover
	// (§7.3.4).
	Stuck    []needsStuck
	Degraded []string
	// PoolBudgetExhausted is set when the pool budget is spent while a
	// pool is on, and FailingPools are the pools that can't fill (§7.5).
	PoolBudgetExhausted bool
	FailingPools        []needsPool
	// Held are the stopped servers whose unpushed sync home changes held
	// off a system terminate (§7.9.5).
	Held []needsHeld
	// Secrets are the running servers whose scheduled secrets refreshes
	// keep failing (§7.19.2).
	Secrets []needsSecrets
	// Offboarding are the disabled users whose data is deleted within 7
	// days, and OffboardHeld those an offboarding hold keeps (§7.26.2).
	Offboarding  []needsOffboard
	OffboardHeld []needsOffboard
	// Disk is set while the free space on the recordings' disk is below
	// its reserve; ArchiveUnconfigured while the archive backend is s3
	// without object storage; ArchiveFailures are the recordings whose
	// archive keeps failing, the first of ArchiveFailuresTotal (§7.16).
	Disk                 *needsDisk
	ArchiveUnconfigured  bool
	ArchiveFailures      []needsArchive
	ArchiveFailuresTotal int
	// Stranded are the archived recordings whose archive backend isn't
	// the one configured, the first of StrandedTotal (§7.16).
	Stranded      []needsArchive
	StrandedTotal int
}

// needsDisk is the recordings' disk below its reserve.
type needsDisk struct {
	Free, Reserve string
	Critical      bool
	Checked       timeText
}

// needsArchive is a recording whose archive keeps failing.
type needsArchive struct {
	SessionID, Target, Error string
	Since                    timeText
}

// needsOffboard is a disabled user whose data is deleted soon, or held.
type needsOffboard struct {
	UserID, Username, Reason string
	At                       dateText
}

// needsHeld is a stopped server holding unpushed sync home changes whose
// system terminate was skipped.
type needsHeld struct {
	VMID, VMName, Owner, Reason string
	Since                       timeText
}

// needsSecrets is a server whose secrets refreshes fail.
type needsSecrets struct {
	VMID, VMName, Owner, Error string
	Failures                   int
	Since                      timeText
}

// needsPool is a warm pool that can't fill.
type needsPool struct {
	TemplateID, Template, LastError, Problem string
	Failures                                 int
	FailedAt                                 timeText
}

// needsStuck is a cleanup job that failed StuckAfter attempts in a row,
// or for good.
type needsStuck struct {
	ID, Kind, State, Error, HeldBy string
	Attempts                       int
	VMID, VMName                   string
	Instance, Provider             string
	Since                          timeText
	NextRun                        timeText
	HasNextRun                     bool
	// Removing is set for a removed server's terminate, which only a forced
	// one has destroy an instance that is there after all.
	Removing bool
}

// needsKey is a server or registered host whose SSH host keys wait for an
// admin to accept or dismiss them (§7.11.7).
type needsKey struct {
	// Path is where the machine's keys are decided about, and MachineID and
	// Machine the server's or host's id and name. Owner is the server's
	// owner, or who registered or enrolled the host.
	Path, MachineID, Machine, Owner string
	// Host says the machine is a registered host, and Agentless one
	// without an agent.
	Host, Agentless bool
	// CanDeregister says the page can deregister the host.
	CanDeregister bool
	// Held says the host's agent reported keys that aren't pinned, because
	// another machine has one of them, or because an admin dismissed one
	// before (Dismissed). Pending says nothing is pinned.
	Held, Dismissed, Pending bool
	Pinned                   []string
	Decisions                []needsDecision
	Seen                     timeText
	// AgentVersion is the version the server's agent last said hello
	// with, and AgentCurrent says it is the control server's; an agent
	// of another version, or one that never connected, hasn't reported
	// its keys, and the page says to wait for it.
	AgentVersion string
	AgentCurrent bool
}

// needsDecision is a set of keys that is accepted or dismissed at once.
type needsDecision struct {
	ID string
	// Reported says the host's agent reported the keys, rather than the
	// machine presenting one.
	Reported bool
	Keys     []needsDecisionKey
	// Sharing confirms the other machines that have one of the keys, "" for
	// none, and With names them, as "a, b and others".
	Sharing, With string
}

// needsDecisionKey is a key of a decision with the other machines that have
// it, More of them besides those in Known.
type needsDecisionKey struct {
	Algorithm, Fingerprint string
	Known                  []needsKnown
	More                   int
}

// needsKnown is another machine a key is known for.
type needsKnown struct{ Name, Kind, By, State string }

func needsKnownRow(o hostkeys.Known) needsKnown {
	known := needsKnown{Name: o.Name, Kind: "host", By: "enrolled by " + o.By, State: "waits there too"}
	if o.Kind == pki.KindVM {
		known.Kind, known.By = "server", "owned by "+o.By
	}
	switch o.State {
	case hostkeys.StatePinned:
		known.State = "pinned there"
	case hostkeys.StateRetired:
		known.State = "replaced or dismissed there"
	}
	if o.Deregistered {
		known.Kind = "deregistered host"
	}
	return known
}

// needsKeyRow is a machine with waiting keys as the page shows it.
func needsKeyRow(w hostkeys.Waiting) needsKey {
	row := needsKey{Path: adminNeedsPage + "/host-keys/" + w.TargetID, MachineID: w.TargetID, Machine: w.Name, Owner: w.Owner,
		Pending: len(w.Pinned) == 0, Pinned: w.Pinned, Dismissed: w.Dismissed, AgentVersion: w.AgentVersion, AgentCurrent: w.AgentCurrent}
	if w.TargetKind == pki.KindHost {
		row.Path = adminNeedsPage + "/hosts/" + w.TargetID + "/host-keys"
		row.Host, row.Agentless = true, w.Agentless
	}
	var seen time.Time
	for _, d := range w.Decisions {
		out := needsDecision{ID: d.Key.ID, Reported: d.Key.Source == hostkeys.SourceAgent, Sharing: d.Sharing}
		row.Held = row.Held || out.Reported
		var names []string
		more := 0
		for _, k := range d.Keys {
			if k.SeenAt.After(seen) {
				seen = k.SeenAt
			}
			at := d.At(k.Fingerprint)
			key := needsDecisionKey{Algorithm: k.Algorithm, Fingerprint: k.Fingerprint, More: d.Totals[k.Fingerprint] - len(at)}
			for _, o := range at {
				key.Known = append(key.Known, needsKnownRow(o))
				if !slices.Contains(names, o.Name) {
					names = append(names, o.Name)
				}
			}
			more = max(more, key.More)
			out.Keys = append(out.Keys, key)
		}
		out.With = strings.Join(names, ", ")
		if more > 0 {
			out.With += " and others"
		}
		row.Decisions = append(row.Decisions, out)
	}
	row.Seen = timeOf(seen)
	return row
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
	if u.hostKeys != nil {
		waiting, n, err := u.hostKeys.Attention(ctx)
		if err != nil {
			return nil, err
		}
		v.ShowKeys, v.KeysTotal = true, n
		for _, k := range waiting {
			row := needsKeyRow(k)
			row.CanDeregister = row.Host && u.hosts != nil
			v.Keys = append(v.Keys, row)
		}
	}
	if u.hosts != nil {
		open, n, err := u.hosts.Reviews(ctx, true)
		if err != nil {
			return nil, err
		}
		v.Reviews, v.ReviewsTotal = reviewRows(open, u.clock.Now()), n
	}
	stuck, err := u.reconcile.StuckJobs(ctx)
	if err != nil {
		return nil, err
	}
	for _, sj := range stuck {
		j := sj.Job
		row := needsStuck{ID: j.ID, Kind: j.Kind, State: string(j.State), Error: j.Error, HeldBy: j.HeldBy, Attempts: j.Attempts,
			VMID: j.VMID, Instance: sj.InstanceID, Provider: sj.ProviderName, Since: timeOf(j.CreatedAt)}
		if !j.StuckAt.IsZero() {
			row.Since = timeOf(j.StuckAt)
		}
		if j.State == "pending" {
			row.NextRun, row.HasNextRun = timeOf(j.RunAt), true
		}
		if sj.VM != nil {
			row.VMName, row.Removing = sj.VM.Name, sj.VM.Removing()
		}
		v.Stuck = append(v.Stuck, row)
	}
	v.Degraded = u.reconcile.DegradedProviders()
	exhausted, failing, err := u.reconcile.PoolProblems(ctx)
	if err != nil {
		return nil, err
	}
	v.PoolBudgetExhausted = exhausted
	for _, p := range failing {
		v.FailingPools = append(v.FailingPools, needsPool{TemplateID: p.TemplateID, Template: p.TemplateName, LastError: p.LastError, Problem: p.Problem,
			Failures: p.Failures, FailedAt: timeOf(p.FailedAt)})
	}
	held, err := u.reconcile.HeldServers(ctx)
	if err != nil {
		return nil, err
	}
	for _, h := range held {
		v.Held = append(v.Held, needsHeld{VMID: h.VM.ID, VMName: h.VM.Name, Owner: h.VM.OwnerName, Reason: h.Reason,
			Since: timeOf(h.Since)})
	}
	stale, err := u.reconcile.FailingSecrets(ctx)
	if err != nil {
		return nil, err
	}
	for _, s := range stale {
		v.Secrets = append(v.Secrets, needsSecrets{VMID: s.ID, VMName: s.Name, Owner: s.OwnerName, Error: s.Secrets.Error,
			Failures: s.Secrets.Failures, Since: timeOf(s.Secrets.Since)})
	}
	if u.offboard != nil {
		soon, held, err := u.offboard.Attention(ctx)
		if err != nil {
			return nil, err
		}
		for _, o := range soon {
			v.Offboarding = append(v.Offboarding, needsOffboard{UserID: o.UserID, Username: o.Username, At: dateOf(o.DeleteAfter)})
		}
		for _, o := range held {
			v.OffboardHeld = append(v.OffboardHeld, needsOffboard{UserID: o.UserID, Username: o.Username, Reason: o.HoldReason,
				At: dateOf(o.HoldAt)})
		}
	}
	if u.sessions != nil {
		if d := u.sessions.Disk(); d.Low {
			v.Disk = &needsDisk{Free: size(d.Free), Reserve: size(d.Reserve), Critical: d.Critical, Checked: timeOf(d.At)}
		}
		v.ArchiveUnconfigured = u.sessions.ArchiveUnconfigured()
		failures, total, err := u.sessions.ArchiveFailures(ctx)
		if err != nil {
			return nil, err
		}
		v.ArchiveFailuresTotal = total
		for _, f := range failures {
			v.ArchiveFailures = append(v.ArchiveFailures, needsArchive{SessionID: f.SessionID, Target: f.TargetName,
				Error: f.Error, Since: timeOf(f.At)})
		}
		stranded, total, err := u.sessions.Stranded(ctx)
		if err != nil {
			return nil, err
		}
		v.StrandedTotal = total
		for _, f := range stranded {
			v.Stranded = append(v.Stranded, needsArchive{SessionID: f.SessionID, Target: f.TargetName, Error: f.Error,
				Since: timeOf(f.At)})
		}
	}
	for _, c := range checks {
		v.Checks = append(v.Checks, needsCheck{Provider: c.ProviderName, Checked: timeOf(c.CheckedAt), Error: c.Error,
			Unsupported: c.Unsupported})
	}
	return v, nil
}

// needsNotices are the notices of the actions that redirect to the page.
var needsNotices = map[string]string{
	"checked":   "A check is queued. Reload the page in a moment to see what it found.",
	"adopted":   "The instance is adopted.",
	"destroy":   "The instance is being destroyed. It leaves the list once the provider no longer has it.",
	"removed":   "The server is removed. If it has volumes, it is terminating until its instance is confirmed gone.",
	"relinked":  "The server is re-linked.",
	"accepted":  "The host key is pinned. The gateway connects to the machine when it presents that key.",
	"dismissed": "The host key is dismissed. The gateway keeps refusing the machine while it presents that key.",
	"gone":      "The host is deregistered, and its name can be used again. Its agent takes Tidepool's SSH CA out of its sshd; on a host without an agent, do it yourself. Until then a host that shows its key could be let in there, so its keys still wait for you when another host has them.",
	"retried":   "The job runs again now. Reload the page in a moment to see whether it succeeded.",
	"started":   "The server is starting. It pushes its sync home's changes once its agent is back.",
	"forced":    "The server is being terminated and its instance destroyed. Changes to its sync home that weren't pushed are lost.",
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
	if u.hostKeys != nil {
		r.Post(adminNeedsPage+"/host-keys/{vm}/{key}/accept", u.needsAction("accepted", func(r *http.Request) error {
			_, err := u.hostKeys.Accept(r.Context(), pki.KindVM, chi.URLParam(r, "vm"), chi.URLParam(r, "key"), hostkeys.Confirm{})
			return err
		}))
		r.Post(adminNeedsPage+"/host-keys/{vm}/{key}/dismiss", u.needsAction("dismissed", func(r *http.Request) error {
			_, err := u.hostKeys.DismissShown(r.Context(), pki.KindVM, chi.URLParam(r, "vm"), chi.URLParam(r, "key"), r.PostForm["fingerprint"])
			return err
		}))
		r.Post(adminNeedsPage+"/hosts/{host}/host-keys/{key}/accept", u.needsAction("accepted", func(r *http.Request) error {
			_, err := u.hostKeys.Accept(r.Context(), pki.KindHost, chi.URLParam(r, "host"), chi.URLParam(r, "key"),
				hostkeys.Confirm{Fingerprints: r.PostForm["fingerprint"], Sharing: r.PostForm.Get("sharing")})
			return err
		}))
		r.Post(adminNeedsPage+"/hosts/{host}/host-keys/{key}/dismiss", u.needsAction("dismissed", func(r *http.Request) error {
			_, err := u.hostKeys.DismissShown(r.Context(), pki.KindHost, chi.URLParam(r, "host"), chi.URLParam(r, "key"), r.PostForm["fingerprint"])
			return err
		}))
	}
	if u.hosts != nil {
		r.Post(adminNeedsPage+"/hosts/{host}/deregister", u.needsAction("gone", func(r *http.Request) error {
			// The page is for admins only (auth.RequireAdmin).
			_, err := u.hosts.Deregister(r.Context(), hosts.Caller{Admin: true}, chi.URLParam(r, "host"), hosts.DeregisterOptions{})
			return err
		}))
	}
	r.Post(adminNeedsPage+"/jobs/{id}/retry", u.needsAction("retried", func(r *http.Request) error {
		return u.reconcile.RetryStuck(r.Context(), chi.URLParam(r, "id"))
	}))
	if u.vms != nil {
		r.Post(adminNeedsPage+"/servers/{id}/start", u.needsAction("started", func(r *http.Request) error {
			_, _, err := u.vms.Start(r.Context(), chi.URLParam(r, "id"))
			return err
		}))
		r.Post(adminNeedsPage+"/servers/{id}/terminate", u.needsAction("forced", func(r *http.Request) error {
			_, _, err := u.vms.ForceTerminate(r.Context(), chi.URLParam(r, "id"))
			return err
		}))
	}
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
	if se, ok := errors.AsType[*hostkeys.SharedError](err); ok {
		names, n := se.Names()
		if len(names) == 0 {
			return http.StatusConflict, "The other machines that had these keys changed since the page was loaded. Nothing was accepted. Look at the keys again, then decide."
		}
		if n > len(names) {
			names = append(names, "and others")
		}
		return http.StatusConflict, "The other machines with these keys aren't those the page showed. They are now " + strings.Join(names, ", ") +
			". Nothing was accepted. Look at the keys again, then decide."
	}
	if se, ok := errors.AsType[*hosts.SharedError](err); ok {
		return http.StatusConflict, "Nothing was changed: " + se.Error() + ". To do it all the same, deregister it on its own page."
	}
	switch {
	case errors.Is(err, reconcile.ErrNotFound), errors.Is(err, vms.ErrNotFound), errors.Is(err, hostkeys.ErrNotFound),
		errors.Is(err, hosts.ErrNotFound), errors.Is(err, hosts.ErrDeregistered):
		return http.StatusNotFound, "That item is no longer on the list: a check or another admin resolved it. Reload the page."
	case errors.Is(err, hosts.ErrEnforced):
		return http.StatusConflict, "The gateway is the only way in to this host, or is about to be, so nobody could log in once it is deregistered. " +
			"Give it a profile with direct_allowed first, or, when the machine is gone, deregister it on its own page."
	case errors.Is(err, hostkeys.ErrKeysChanged):
		return http.StatusConflict, "The host's keys changed since the page was loaded. Nothing was accepted. Look at the keys again, then decide."
	case errors.Is(err, hostkeys.ErrState):
		return http.StatusConflict, "That host key is no longer waiting: another admin decided on it, or the machine's agent reported its keys. Reload the page."
	case errors.Is(err, reconcile.ErrNotStuck):
		return http.StatusConflict, "That job is running, or no longer stuck. Reload the page."
	case errors.Is(err, reconcile.ErrKind):
		return http.StatusConflict, "That action doesn't resolve this kind of item."
	case errors.Is(err, reconcile.ErrBusy):
		return http.StatusConflict, "The instance is being destroyed."
	case errors.Is(err, reconcile.ErrNoInstance):
		return http.StatusConflict, "The instance has no id to destroy it by. It leaves the list once the provider lists it with one."
	case errors.Is(err, reconcile.ErrProviderGone):
		return http.StatusConflict, "The instance's provider was deleted, so Tidepool can't destroy it. Look for it at the provider."
	case errors.Is(err, reconcile.ErrRecorded):
		return http.StatusConflict, "A server records the instance now."
	case errors.Is(err, vms.ErrLabelled):
		return http.StatusConflict, "The instance is labelled for another server that isn't terminated, so it is that server's."
	case errors.Is(err, vms.ErrJobRunning):
		return http.StatusConflict, "A job is running for the server. Try again once it is done."
	case errors.Is(err, vms.ErrVolumeState):
		return http.StatusConflict, "The sync home of the server's owner is being restored, moved or deleted. Start the server again once that is done."
	case errors.Is(err, vms.ErrState):
		return http.StatusConflict, "The server or instance changed since the check. Check again, then decide."
	case errors.Is(err, vms.ErrNameTaken):
		return http.StatusConflict, "The owner already has a server with that name."
	}
	return 0, ""
}
