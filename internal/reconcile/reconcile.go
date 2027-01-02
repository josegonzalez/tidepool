// Package reconcile is Tidepool's reconciliation (PRD §7.1.4, §7.34.3):
// a durable job that lists each provider's instances with the
// installation's label, compares them with the servers, and keeps what
// differs in the needs attention list, where admins resolve it.
//
// A check finds three kinds of drift:
//
//   - an orphan resource: a live instance with the installation's label
//     that no server records, because the server its tidepool.vm label
//     names doesn't exist, is terminated, or records another instance;
//   - an orphan row: a server that records an instance its provider no
//     longer lists;
//   - a state mismatch: a running server whose instance is stopped, or a
//     stopped one whose instance runs.
//
// Servers being made or destroyed (pending, provisioning, terminating)
// are left out, and so is a server that changed after the provider was
// listed, so a check never reports drift a lifecycle job is causing.
// Nothing is changed or destroyed on a check's own account. An admin
// adopts an orphan resource (a new server for it) or destroys it (a
// job), removes an orphan row (terminated, with no provider call) or
// re-links it to an orphan resource of its provider; a state mismatch
// clears once the two agree.
//
// The check runs at startup and every reconcile.interval (Run), and when
// an admin asks (CheckNow). Each check replaces a provider's items,
// keeping when each was first seen; a provider whose list fails keeps
// its items, and one that doesn't support list has none.
package reconcile

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Job kinds.
const (
	KindCheck   = "reconcile.check"
	KindDestroy = vms.KindInstanceDestroy
)

// AttemptTimeout bounds an attempt of either job: a check lists every
// provider, and a destroy runs destroy and status, each within a
// provider's timeout.
const AttemptTimeout = 25 * time.Minute

// tick is how often Run looks at reconcile.interval, so a reload that
// changes it takes effect within a minute.
const tick = time.Minute

// Kind is a kind of drift.
type Kind string

// The kinds.
const (
	OrphanResource Kind = "orphan_resource"
	OrphanRow      Kind = "orphan_row"
	StateMismatch  Kind = "state_mismatch"
)

var (
	// ErrNotFound means there is no such item.
	ErrNotFound = errors.New("reconcile: no such item")
	// ErrKind means the action doesn't resolve the item's kind.
	ErrKind = errors.New("reconcile: the action doesn't fit the item")
	// ErrBusy means a destroy of the item is already under way.
	ErrBusy = errors.New("reconcile: the item is being destroyed")
	// ErrNoInstance means the orphan resource has no instance id to
	// destroy it by: a create that never reported one. It leaves the
	// list once the provider lists it with an id, or not at all.
	ErrNoInstance = errors.New("reconcile: the instance has no id")
	// ErrProviderGone means the instance's provider was deleted, so nothing
	// can destroy the instance.
	ErrProviderGone = errors.New("reconcile: the instance's provider was deleted")
	// ErrRecorded means a server records the instance now, as it was
	// adopted or re-linked meanwhile.
	ErrRecorded = errors.New("reconcile: a server records the instance")
)

// ListLimit is the most items List returns; Count gives them all.
const ListLimit = 500

// Item is one piece of drift in the needs attention list.
type Item struct {
	ID           string
	Kind         Kind
	ProviderID   string
	ProviderName string
	// InstanceID is the provider's id of the instance, "" for a list
	// entry whose create never reported one; for an orphan row, the
	// instance the server records.
	InstanceID string
	// InstanceState is the state the provider lists the instance in, ""
	// for an orphan row.
	InstanceState string
	Labels        map[string]string
	// VMID is the server the instance's tidepool.vm label names, or the
	// orphan row's or mismatched server; VM is that server when it
	// exists.
	VMID string
	VM   *vms.VM
	// Destroy is the last destroy job of an orphan resource, if any.
	Destroy   *jobs.Job
	FirstSeen time.Time
	LastSeen  time.Time
}

// Destroying reports whether the item's destroy job is still to finish.
func (it Item) Destroying() bool { return it.Destroy != nil && !it.Destroy.State.Final() }

// CheckResult is a provider's last check.
type CheckResult struct {
	ProviderID   string
	ProviderName string
	CheckedAt    time.Time
	// Error is why the provider couldn't be listed, "" when it was.
	Error string
	// Unsupported says the provider has no list mode, so nothing is
	// checked for it.
	Unsupported bool
}

// Options configures a Service.
type Options struct {
	Store     *store.Store
	Recorder  *audit.Recorder
	Queue     *jobs.Queue
	Providers *providers.Service
	VMs       *vms.Service
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	Clock  clock.Clock
	Logger *slog.Logger
}

// Service reconciles providers with the servers.
type Service struct {
	st    *store.Store
	rec   *audit.Recorder
	queue *jobs.Queue
	provs *providers.Service
	vms   *vms.Service
	cfg   func() *config.Config
	clock clock.Clock
	log   *slog.Logger
}

// New returns a Service and registers its jobs' handlers on the queue.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, queue: o.Queue, provs: o.Providers, vms: o.VMs, cfg: o.Config,
		clock: o.Clock, log: o.Logger}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	s.queue.Register(KindCheck, s.runCheck, jobs.AttemptTimeout(AttemptTimeout), jobs.Concurrency(1))
	s.queue.Register(KindDestroy, s.runDestroy, jobs.AttemptTimeout(AttemptTimeout))
	return s
}

// checkKey dedupes check jobs: one at a time is pending or running.
const checkKey = "reconcile"

// enqueueCheck enqueues a check unless one is pending or running.
func (s *Service) enqueueCheck(ctx context.Context) (jobs.Job, error) {
	job, _, err := s.queue.Enqueue(ctx, KindCheck, struct{}{}, jobs.DedupeKey(checkKey), jobs.MaxAttempts(1))
	return job, err
}

// Run enqueues a check at once and then every reconcile.interval, until
// ctx ends. An interval of off checks only at startup and when asked.
func (s *Service) Run(ctx context.Context) {
	last := s.clock.Now()
	s.enqueueLogged(ctx)
	t := s.clock.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			last = s.due(ctx, last)
		}
	}
}

// due enqueues a check when reconcile.interval has passed since last,
// the last one Run enqueued, and returns when that was.
func (s *Service) due(ctx context.Context, last time.Time) time.Time {
	d := s.cfg().Reconcile.Interval.Std()
	if now := s.clock.Now(); d > 0 && now.Sub(last) >= d {
		s.enqueueLogged(ctx)
		return now
	}
	return last
}

func (s *Service) enqueueLogged(ctx context.Context) {
	if _, err := s.enqueueCheck(ctx); err != nil && ctx.Err() == nil {
		s.log.Error("reconcile: enqueueing a check", "error", err.Error())
	}
}

// CheckNow enqueues a check, or returns the one pending or running.
// Audited as reconcile.check.
func (s *Service) CheckNow(ctx context.Context) (jobs.Job, error) {
	var job jobs.Job
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		var err error
		if job, _, err = s.queue.EnqueueTx(ctx, tx, KindCheck, struct{}{}, jobs.DedupeKey(checkKey), jobs.MaxAttempts(1)); err != nil {
			return err
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "reconcile.check", Target: audit.Target{Type: "job", ID: job.ID}})
	})
	return job, err
}

func (s *Service) runCheck(ctx context.Context, _ jobs.Job) error { return s.Check(ctx) }

// row is what a check reads of a server.
type row struct {
	id, provider, instance, region string
	state                          vms.State
	updated                        time.Time
}

// found is an item a check found, before it is stored.
type found struct {
	kind                        Kind
	instance, state, vm, labels string
}

func (f found) key() string { return string(f.kind) + "\x00" + f.instance + "\x00" + f.vm }

// Check lists each provider's instances and replaces its items with the
// drift it finds. A provider that fails keeps its items, and the failure
// is recorded for the page; Check fails only when the database does.
func (s *Service) Check(ctx context.Context) error {
	list, err := s.provs.List(ctx)
	if err != nil {
		return err
	}
	var ids []string
	for _, in := range list {
		if in.HiddenByConfig {
			continue
		}
		ids = append(ids, in.ID)
		if err := s.checkProvider(ctx, in); err != nil {
			return err
		}
	}
	// A deleted provider's items and check go with it.
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		kept, _ := json.Marshal(append([]string{}, ids...))
		if _, err := tx.ExecContext(ctx, `DELETE FROM needs_attention WHERE provider_id NOT IN (SELECT value FROM json_each(?))`,
			string(kept)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM reconcile_checks WHERE provider_id NOT IN (SELECT value FROM json_each(?))`,
			string(kept))
		return err
	})
}

func (s *Service) checkProvider(ctx context.Context, in providers.Info) error {
	started := s.clock.Now().UTC()
	resp, err := s.provs.Call(ctx, in.Name, "", providers.Request{Mode: providers.ModeList,
		Labels: map[string]string{vms.LabelInstallation: s.vms.Installation()}})
	if errors.Is(err, providers.ErrUnsupported) {
		return s.store(ctx, in.ID, started, "", true, nil)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.log.Warn("reconcile: listing a provider failed", "provider", in.Name, "error", err.Error())
		return s.recordCheck(ctx, in.ID, started, err.Error())
	}
	var res providers.ListResult
	// The Service checked the result's shape.
	_ = resp.Decode(&res)
	rows, err := s.rows(ctx)
	if err != nil {
		return err
	}
	var items []found
	for _, f := range compare(s.vms.Installation(), in.ID, started, res.Instances, rows) {
		if f.kind == OrphanRow {
			var ok bool
			if f, ok = s.confirm(ctx, in.Name, f, rows[f.vm]); !ok {
				continue
			}
		}
		items = append(items, f)
	}
	return s.store(ctx, in.ID, started, "", false, items)
}

// confirm asks the provider for the status of an orphan row's instance
// by its id, as list leaves out an instance whose installation label
// was stripped: the row is an orphan only when status says the instance
// is gone. An instance in the state the row disagrees with is a state
// mismatch; one that agrees, or whose status fails, isn't listed.
func (s *Service) confirm(ctx context.Context, name string, f found, r row) (found, bool) {
	resp, err := s.provs.Call(ctx, name, "vm:"+r.id, providers.Request{Mode: providers.ModeStatus, InstanceID: r.instance,
		Region: r.region})
	if err != nil {
		s.log.Warn("reconcile: confirming a server's instance is gone failed", "provider", name, "vm", r.id,
			"instance", r.instance, "error", err.Error())
		return f, false
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	switch {
	case st.State == providers.StateGone:
		return f, true
	case mismatch(r.state, st.State):
		return found{kind: StateMismatch, instance: r.instance, state: st.State, vm: r.id, labels: "{}"}, true
	}
	return f, false
}

// rows reads every server by id, for comparing with providers' lists.
func (s *Service) rows(ctx context.Context) (map[string]row, error) {
	list, err := s.vms.List(ctx, vms.Filter{Terminated: true, Pool: vms.PoolInclude})
	if err != nil {
		return nil, err
	}
	out := make(map[string]row, len(list))
	for _, v := range list {
		out[v.ID] = row{id: v.ID, provider: v.ProviderID, instance: v.InstanceID, region: v.Region, state: v.State, updated: v.UpdatedAt}
	}
	return out, nil
}

// inFlight are the states whose lifecycle job may make or destroy an
// instance at any moment.
var inFlight = []vms.State{vms.StatePending, vms.StateProvisioning, vms.StateTerminating}

// compare finds the drift between a provider's instances and the
// servers. A server that changed after started, when the list was asked
// for, is left out.
func compare(installation, providerID string, started time.Time, instances []providers.Instance, rows map[string]row) []found {
	byInstance := map[string]row{}
	for _, r := range rows {
		if r.provider == providerID && r.instance != "" && r.state != vms.StateTerminated {
			byInstance[r.instance] = r
		}
	}
	var out []found
	live := map[string]bool{}
	settled := func(r row) bool { return r.updated.Before(started) }
	for _, inst := range instances {
		if inst.State == providers.StateGone {
			continue
		}
		// An instance the provider lists is no server's orphan row, even
		// when its labels were stripped or changed.
		if inst.InstanceID != "" {
			live[inst.InstanceID] = true
		}
		if inst.Labels[vms.LabelInstallation] != installation {
			continue
		}
		// The installation label is there, so the labels aren't nil.
		labels, _ := json.Marshal(inst.Labels)
		vmID := inst.Labels[vms.LabelVM]
		if r, ok := byInstance[inst.InstanceID]; ok && inst.InstanceID != "" {
			if settled(r) && mismatch(r.state, inst.State) {
				out = append(out, found{kind: StateMismatch, instance: inst.InstanceID, state: inst.State, vm: r.id,
					labels: string(labels)})
			}
			continue
		}
		if r, ok := rows[vmID]; ok {
			if !settled(r) {
				continue
			}
			if r.state != vms.StateTerminated && r.provider == providerID &&
				(slices.Contains(inFlight, r.state) || r.instance == "") {
				// The server's own lifecycle owns the instance: a create
				// records it, and a terminate destroys every instance
				// with its labels.
				continue
			}
		}
		out = append(out, found{kind: OrphanResource, instance: inst.InstanceID, state: inst.State, vm: vmID,
			labels: string(labels)})
	}
	for _, r := range rows {
		if r.provider != providerID || r.instance == "" || !vms.OrphanState(r.state) || !settled(r) || live[r.instance] {
			continue
		}
		out = append(out, found{kind: OrphanRow, instance: r.instance, vm: r.id, labels: "{}"})
	}
	return out
}

// mismatch reports whether a server's state and its instance's disagree.
func mismatch(st vms.State, inst string) bool {
	return (st == vms.StateRunning && inst == providers.StateStopped) ||
		(st == vms.StateStopped && inst == providers.StateRunning)
}

// recordCheck records a check that couldn't list the provider, keeping
// its items.
func (s *Service) recordCheck(ctx context.Context, providerID string, at time.Time, errMsg string) error {
	_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `INSERT INTO reconcile_checks (provider_id, checked_at, error, unsupported)
		VALUES (?, ?, ?, 0) ON CONFLICT (provider_id) DO UPDATE SET checked_at = excluded.checked_at, error = excluded.error,
		unsupported = 0`, providerID, at, errMsg)
	return err
}

// store replaces the provider's items with items, keeping the id, first
// sighting and destroy job of each one seen before.
func (s *Service) store(ctx context.Context, providerID string, at time.Time, errMsg string, unsupported bool, items []found) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO reconcile_checks (provider_id, checked_at, error, unsupported)
			VALUES (?, ?, ?, ?) ON CONFLICT (provider_id) DO UPDATE SET checked_at = excluded.checked_at, error = excluded.error,
			unsupported = excluded.unsupported`, providerID, at, errMsg, unsupported); err != nil {
			return err
		}
		type prior struct {
			id    string
			first time.Time
			job   sql.NullString
		}
		old := map[string]prior{}
		rows, err := tx.QueryContext(ctx, `SELECT id, kind, instance_id, vm_id, first_seen_at, job_id FROM needs_attention
			WHERE provider_id = ?`, providerID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var p prior
			var f found
			// The columns are the table's, so Scan can't fail.
			_ = rows.Scan(&p.id, &f.kind, &f.instance, &f.vm, &p.first, &p.job)
			old[f.key()] = p
		}
		if err := rows.Close(); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM needs_attention WHERE provider_id = ?`, providerID); err != nil {
			return err
		}
		for _, f := range items {
			p, ok := old[f.key()]
			if !ok {
				p = prior{id: newID(), first: at}
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO needs_attention (id, kind, provider_id, instance_id, vm_id,
				instance_state, labels, job_id, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT (kind, provider_id, instance_id, vm_id) DO NOTHING`,
				p.id, f.kind, providerID, f.instance, f.vm, f.state, f.labels, p.job, p.first, at); err != nil {
				return err
			}
		}
		return nil
	})
}

func newID() string { return strings.ToLower(rand.Text()) }

// providerNames returns every provider's name by id.
func (s *Service) providerNames(ctx context.Context) (map[string]string, error) {
	list, err := s.provs.List(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, in := range list {
		if !in.HiddenByConfig {
			out[in.ID] = in.Name
		}
	}
	return out, nil
}

const itemColumns = `id, kind, provider_id, instance_id, vm_id, instance_state, labels, coalesce(job_id, ''), first_seen_at, last_seen_at`

type scanner interface{ Scan(dest ...any) error }

func scanItem(r scanner) (Item, string, error) {
	it := Item{Labels: map[string]string{}}
	var labels, job string
	if err := r.Scan(&it.ID, &it.Kind, &it.ProviderID, &it.InstanceID, &it.VMID, &it.InstanceState, &labels, &job,
		&it.FirstSeen, &it.LastSeen); err != nil {
		return Item{}, "", err
	}
	// Checks store a JSON object.
	_ = json.Unmarshal([]byte(labels), &it.Labels)
	return it, job, nil
}

// fill adds each item's provider name, server and destroy job.
func (s *Service) fill(ctx context.Context, items []Item, jobIDs []string) error {
	names, err := s.providerNames(ctx)
	if err != nil {
		return err
	}
	ids := []string{}
	for _, it := range items {
		if it.VMID != "" && !slices.Contains(ids, it.VMID) {
			ids = append(ids, it.VMID)
		}
	}
	servers, err := s.vms.List(ctx, vms.Filter{IDs: ids, Terminated: true, Pool: vms.PoolInclude})
	if err != nil {
		return err
	}
	byID := map[string]vms.VM{}
	for _, v := range servers {
		byID[v.ID] = v
	}
	for i := range items {
		items[i].ProviderName = names[items[i].ProviderID]
		if v, ok := byID[items[i].VMID]; ok {
			items[i].VM = &v
		}
		if jobIDs[i] == "" {
			continue
		}
		if j, err := s.queue.Get(ctx, jobIDs[i]); err == nil {
			items[i].Destroy = &j
		} else if !errors.Is(err, jobs.ErrNotFound) {
			return err
		}
	}
	return nil
}

// kindOrder lists orphan resources, then orphan rows, then mismatches.
const kindOrder = `CASE kind WHEN 'orphan_resource' THEN 0 WHEN 'orphan_row' THEN 1 ELSE 2 END`

// List returns the needs attention items, by kind and then oldest
// first, and each provider's last check, by name.
func (s *Service) List(ctx context.Context) ([]Item, []CheckResult, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+itemColumns+` FROM needs_attention
		ORDER BY `+kindOrder+`, first_seen_at, provider_id, instance_id, vm_id LIMIT ?`, ListLimit)
	if err != nil {
		return nil, nil, fmt.Errorf("reconcile: listing: %w", err)
	}
	var items []Item
	var jobIDs []string
	for rows.Next() {
		// The columns are the table's, so scanItem can't fail.
		it, job, _ := scanItem(rows)
		items, jobIDs = append(items, it), append(jobIDs, job)
	}
	if err := rows.Close(); err != nil {
		return nil, nil, err
	}
	if err := s.fill(ctx, items, jobIDs); err != nil {
		return nil, nil, err
	}
	checks, err := s.checks(ctx)
	return items, checks, err
}

// Count returns how many items there are, which List may show only the
// first ListLimit of.
func (s *Service) Count(ctx context.Context) (int, error) {
	var n int
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT count(*) FROM needs_attention`).Scan(&n)
	return n, err
}

func (s *Service) checks(ctx context.Context) ([]CheckResult, error) {
	names, err := s.providerNames(ctx)
	if err != nil {
		return nil, err
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT provider_id, checked_at, error, unsupported FROM reconcile_checks`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []CheckResult
	for rows.Next() {
		var c CheckResult
		// The columns are the table's, so Scan can't fail.
		_ = rows.Scan(&c.ProviderID, &c.CheckedAt, &c.Error, &c.Unsupported)
		var ok bool
		if c.ProviderName, ok = names[c.ProviderID]; ok {
			out = append(out, c)
		}
	}
	slices.SortFunc(out, func(a, b CheckResult) int { return strings.Compare(a.ProviderName, b.ProviderName) })
	return out, rows.Err()
}

// Get returns the item with the id.
func (s *Service) Get(ctx context.Context, id string) (Item, error) {
	it, job, err := scanItem(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+itemColumns+` FROM needs_attention WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Item{}, ErrNotFound
	}
	if err != nil {
		return Item{}, err
	}
	items := []Item{it}
	if err := s.fill(ctx, items, []string{job}); err != nil {
		return Item{}, err
	}
	return items[0], nil
}

// get returns the item with the id when it is of kind.
func (s *Service) get(ctx context.Context, id string, kind Kind) (Item, error) {
	it, err := s.Get(ctx, id)
	if err != nil {
		return Item{}, err
	}
	if it.Kind != kind {
		return Item{}, ErrKind
	}
	return it, nil
}

// remove deletes items by id; one already gone is fine, as a check may
// have replaced it.
func (s *Service) remove(ctx context.Context, ids ...string) {
	for _, id := range ids {
		if _, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `DELETE FROM needs_attention WHERE id = ?`, id); err != nil {
			s.log.Error("reconcile: removing a resolved item", "item", id, "error", err.Error())
		}
	}
}

// AdoptInput is who and what an adopted instance's server is for.
type AdoptInput struct {
	Owner, Template, Name, Region string
}

// Adopt makes a server for an orphan resource (vms.Service.Adopt) and
// takes the item off the list.
func (s *Service) Adopt(ctx context.Context, id string, in AdoptInput) (vms.VM, error) {
	it, err := s.get(ctx, id, OrphanResource)
	if err != nil {
		return vms.VM{}, err
	}
	if it.Destroying() {
		return vms.VM{}, ErrBusy
	}
	v, err := s.vms.Adopt(ctx, vms.AdoptRequest{ProviderID: it.ProviderID, InstanceID: it.InstanceID,
		Running: it.InstanceState != providers.StateStopped, LabelVM: it.Labels[vms.LabelVM], Owner: in.Owner,
		Template: in.Template, Name: in.Name, Region: in.Region, Guard: noDestroy(it.ID)})
	if err != nil {
		return vms.VM{}, err
	}
	s.remove(ctx, it.ID)
	return v, nil
}

// Remove marks an orphan row's server terminated
// (vms.Service.RemoveOrphan) and takes the item off the list.
func (s *Service) Remove(ctx context.Context, id string) (vms.VM, error) {
	it, err := s.get(ctx, id, OrphanRow)
	if err != nil {
		return vms.VM{}, err
	}
	v, err := s.vms.RemoveOrphan(ctx, it.VMID, it.InstanceID)
	if err != nil {
		return vms.VM{}, err
	}
	s.remove(ctx, it.ID)
	return v, nil
}

// Relink points an orphan row's server at an orphan resource of its
// provider, named by its instance id (vms.Service.Relink), and takes
// both items off the list.
func (s *Service) Relink(ctx context.Context, id, instanceID string) (vms.VM, error) {
	it, err := s.get(ctx, id, OrphanRow)
	if err != nil {
		return vms.VM{}, err
	}
	var otherID string
	err = s.st.ReadDB().QueryRowContext(ctx, `SELECT id FROM needs_attention WHERE kind = ? AND provider_id = ? AND instance_id = ?
		AND instance_id != '' ORDER BY first_seen_at LIMIT 1`, OrphanResource, it.ProviderID, instanceID).Scan(&otherID)
	if errors.Is(err, sql.ErrNoRows) {
		return vms.VM{}, &vms.InvalidError{Field: "instance_id", Problem: "isn't an orphan instance of the server's provider"}
	}
	if err != nil {
		return vms.VM{}, err
	}
	other, err := s.Get(ctx, otherID)
	if err != nil {
		return vms.VM{}, err
	}
	// A destroy under way would take the instance from the server; one
	// queued after this is refused once the server records it.
	if other.Destroying() {
		return vms.VM{}, ErrBusy
	}
	v, err := s.vms.Relink(ctx, it.VMID, vms.RelinkRequest{InstanceID: instanceID, LabelVM: other.Labels[vms.LabelVM],
		Guard: noDestroy(other.ID)})
	if err != nil {
		return vms.VM{}, err
	}
	s.remove(ctx, it.ID, other.ID)
	return v, nil
}

// noDestroy refuses, in the transaction that would record the item's
// instance for a server, when a destroy of it was asked for and hasn't
// finished. Destroy checks the other way in its own transaction, and
// write transactions run one at a time, so one of the two always sees
// the other.
func noDestroy(itemID string) func(context.Context, *sql.Tx) error {
	return func(ctx context.Context, tx *sql.Tx) error {
		var state sql.NullString
		err := tx.QueryRowContext(ctx, `SELECT j.state FROM needs_attention n LEFT JOIN jobs j ON j.id = n.job_id
			WHERE n.id = ?`, itemID).Scan(&state)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state.Valid && !jobs.State(state.String).Final() {
			return ErrBusy
		}
		return nil
	}
}

// destroyPayload is a destroy job's payload: what to destroy, so the job
// still runs when a check replaced its item.
type destroyPayload struct {
	ItemID     string `json:"item_id"`
	ProviderID string `json:"provider_id"`
	InstanceID string `json:"instance_id"`
	VMID       string `json:"vm_id"`
}

// Destroy enqueues the job that destroys an orphan resource and records
// it on the item. Audited as needs_attention.destroy.
func (s *Service) Destroy(ctx context.Context, id string) (jobs.Job, error) {
	it, err := s.get(ctx, id, OrphanResource)
	if err != nil {
		return jobs.Job{}, err
	}
	if it.Destroying() {
		return jobs.Job{}, ErrBusy
	}
	if it.InstanceID == "" {
		return jobs.Job{}, ErrNoInstance
	}
	var job jobs.Job
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		if recorded, err := s.recorded(ctx, tx, it.ProviderID, it.InstanceID); err != nil || recorded {
			return cmp.Or(err, ErrRecorded)
		}
		if gone, err := vms.ProviderGoneTx(ctx, tx, it.ProviderID); err != nil || gone {
			return cmp.Or(err, ErrProviderGone)
		}
		var err error
		job, _, err = s.queue.EnqueueTx(ctx, tx, KindDestroy, destroyPayload{ItemID: it.ID, ProviderID: it.ProviderID,
			InstanceID: it.InstanceID, VMID: it.VMID}, jobs.DedupeKey(it.ProviderID+"/"+it.InstanceID+"/"+it.VMID), jobs.RetryForever())
		if err != nil {
			return err
		}
		res, err := tx.ExecContext(ctx, `UPDATE needs_attention SET job_id = ? WHERE id = ?`, job.ID, it.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return s.rec.RecordTx(ctx, tx, audit.Entry{Action: "needs_attention.destroy",
			Target:  audit.Target{Type: "instance", ID: it.InstanceID, Name: it.ProviderName},
			Details: map[string]any{"provider": it.ProviderName, "vm_id": it.VMID, "labels": it.Labels, "job_id": job.ID}})
	})
	if err != nil {
		return jobs.Job{}, err
	}
	return job, nil
}

// recorded reports whether a server that isn't terminated records the
// provider's instance.
func (s *Service) recorded(ctx context.Context, q interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, providerID, instanceID string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE provider_id = ? AND instance_id = ? AND state != 'terminated'`,
		providerID, instanceID).Scan(&n)
	return n > 0, err
}

// errRecorded is a destroy refused because a server records the
// instance now: the job gives up for good, as done.
var errRecorded = errors.New("a server records the instance now, so it isn't destroyed")

// errStillThere is a destroy whose instance the provider still lists.
var errStillThere = jobs.Safe(errors.New("the provider still reports the instance after destroying it"))

// runDestroy destroys an orphan resource and checks it is gone. The
// call names the server's resource, whose state a provider such as
// OpenTofu destroys by, unless a live server has that id: then the
// instance is an extra one, destroyed by its id alone.
func (s *Service) runDestroy(ctx context.Context, job jobs.Job) error {
	var p destroyPayload
	if err := job.Decode(&p); err != nil {
		return jobs.Permanent(err)
	}
	ctx = audit.WithActor(ctx, audit.System)
	in, err := s.provs.Get(ctx, p.ProviderID)
	if err != nil {
		return jobs.Permanent(jobs.Safe(errors.New("the instance's provider no longer exists")))
	}
	if s.provs.Health(in.Name) == providers.HealthDegraded {
		// It waits for the provider to recover (§7.34.4).
		return jobs.Hold(in.Name)
	}
	res, region := "", ""
	if p.VMID != "" {
		v, err := s.vms.Get(ctx, p.VMID)
		switch {
		case errors.Is(err, vms.ErrNotFound):
			res = "vm:" + p.VMID
		case err != nil:
			return err
		default:
			// The label can name any server, so its region is taken only
			// from one of the instance's own provider.
			if v.ProviderID == p.ProviderID {
				region = v.Region
			}
			if v.State == vms.StateTerminated {
				res = "vm:" + p.VMID
			}
		}
	}
	base := providers.Request{InstanceID: p.InstanceID, Region: region}
	req := base
	req.Mode = providers.ModeDestroy
	// The instance may have been adopted or re-linked since the destroy
	// was asked for; it is a server's then, and stays. This is checked
	// with the resource held, which adopting and re-linking also hold.
	_, err = s.provs.CallChecked(ctx, in.Name, res, req, func(ctx context.Context) error {
		if recorded, err := s.recorded(ctx, s.st.ReadDB(), p.ProviderID, p.InstanceID); err != nil || recorded {
			return cmp.Or(err, errRecorded)
		}
		return nil
	})
	if errors.Is(err, errRecorded) {
		// Nothing is left to do: the job ends without it counting as a
		// cleanup that keeps failing (§7.34.2).
		s.log.Info("reconcile: a server records the instance now, so it isn't destroyed", "provider", in.Name,
			"instance", p.InstanceID)
		s.remove(ctx, p.ItemID)
		return nil
	}
	if err != nil {
		return providerErr(err)
	}
	req = base
	req.Mode = providers.ModeStatus
	resp, err := s.provs.Call(ctx, in.Name, res, req)
	if err != nil {
		return providerErr(err)
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	if st.State != providers.StateGone {
		return errStillThere
	}
	if res != "" {
		if err := s.provs.DeleteState(ctx, in.Name, res); err != nil {
			return err
		}
	}
	s.log.Info("reconcile: destroyed an orphan instance", "provider", in.Name, "instance", p.InstanceID, "vm", p.VMID)
	s.remove(ctx, p.ItemID)
	return nil
}

// providerErr marks a provider's failure safe to show, and an
// unsupported mode permanent.
func providerErr(err error) error {
	if de, ok := errors.AsType[*providers.DegradedError](err); ok {
		return jobs.Hold(de.Provider)
	}
	if errors.Is(err, providers.ErrUnsupported) {
		return jobs.Permanent(jobs.Safe(err))
	}
	if _, ok := errors.AsType[*providers.Error](err); ok {
		return jobs.Safe(err)
	}
	return err
}
