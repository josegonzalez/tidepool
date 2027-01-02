package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// CreateRequest is what a create asks for (§7.1.2); every field is
// optional.
type CreateRequest struct {
	// Name is generated when empty.
	Name string
	// Template is a template's id or name. When empty, the one template
	// the caller may use is taken, until users' default templates
	// (§7.1.5) arrive.
	Template string
	// Region is the template's first region when empty.
	Region string
	// Pause, when set, pauses the new server's timers for that long
	// (§7.8), as Pause does.
	Pause time.Duration
	// Admin lets the pause pass the template's limits, as an override.
	Admin bool
	// Queue accepts the create when the template's provider is degraded:
	// it waits for the provider to recover (§7.34.4). Without it such a
	// create answers ErrProviderDegraded.
	Queue bool
	// DataSize is the size of a new data volume, at least the template's
	// data.size, which 0 takes (§7.9.4). A data volume that exists keeps
	// its size.
	DataSize int64
	// DataSnapshot is the id of the creator's own snapshot of a data
	// volume, in the create's provider and region, that a new data volume
	// is restored from (cloning, §7.29).
	DataSnapshot string
	// Repo is a repository the agent clones for the owner, and Branch
	// the branch or tag of it to check out (§7.20).
	Repo   string
	Branch string
	// Session says the create came from a person at a browser, not
	// with an API token: only then may it name a Repo on a template
	// with devcontainers on (ErrRepoNeedsSession). A caller that
	// doesn't say is taken for a token.
	Session bool
}

// JobHook runs in the transaction of a job server's create once the
// server is recorded, with the settings of its template, and may fail
// it.
type JobHook func(tx *sql.Tx, record activity.RecordFunc, v VM, set config.TemplateSettings) error

// Owner of a create: the user the server is for.
type Creator struct {
	UserID   string
	Username string
	// Perms are the templates the user may use: Any for admins.
	Perms permissions.Permissions
}

// jobPayload is every server job's payload.
type jobPayload struct {
	VMID string `json:"vm_id"`
}

func target(v VM) audit.Target { return audit.Target{Type: "vm", ID: v.ID, Name: v.Name} }

// Create records a pending server for the creator and enqueues the job
// that provisions it, returning both. Audited as vm.create.
func (s *Service) Create(ctx context.Context, c Creator, req CreateRequest) (VM, jobs.Job, error) {
	return s.createFor(ctx, c, req, false, nil)
}

// CreateJob is Create for the server of a non-interactive job (§7.31):
// the owner's job quotas are checked in place of their server ones, it
// claims from its template's warm pool only when the template's jobs do,
// and it gets no volumes and a home of its own unless the template's
// jobs attach them. hook records the job with its server.
func (s *Service) CreateJob(ctx context.Context, c Creator, req CreateRequest, hook JobHook) (VM, jobs.Job, error) {
	return s.createFor(ctx, c, req, true, hook)
}

func (s *Service) createFor(ctx context.Context, c Creator, req CreateRequest, forJob bool, hook JobHook) (VM, jobs.Job, error) {
	tpl, err := s.pickTemplate(ctx, c.Perms, req.Template)
	if err != nil {
		return VM{}, jobs.Job{}, err
	}
	region := req.Region
	switch {
	case region == "" && len(tpl.Settings.Regions) > 0:
		region = tpl.Settings.Regions[0]
	case region != "" && !slices.Contains(tpl.Settings.Regions, region):
		return VM{}, jobs.Job{}, &InvalidError{Field: "region", Problem: "the template doesn't allow the region"}
	}
	if req.Name != "" && !ValidName(req.Name) {
		return VM{}, jobs.Job{}, &InvalidError{Field: "name",
			Problem: "must be at most 32 lowercase letters, digits and hyphens, starting with a letter or digit, not ending with a hyphen and not shaped like a server id"}
	}
	if req.DataSize != 0 && (req.DataSize < int64(tpl.Settings.Data.Size) || req.DataSize > MaxVolumeSize) {
		return VM{}, jobs.Job{}, &InvalidError{Field: "data_size", Problem: fmt.Sprintf("must be from the template's %s to %s",
			config.FormatSize(int64(tpl.Settings.Data.Size)), config.FormatSize(MaxVolumeSize))}
	}
	if err := checkRepo(req); err != nil {
		return VM{}, jobs.Job{}, err
	}
	if req.Repo != "" && !req.Session && tpl.Settings.Devcontainers {
		return VM{}, jobs.Job{}, ErrRepoNeedsSession
	}
	if problem := s.installProblem(tpl); problem != "" {
		return VM{}, jobs.Job{}, &InvalidError{Field: "template", Problem: problem}
	}
	bare := forJob && !tpl.Settings.Jobs.AttachVolumes
	if bare {
		tpl.Settings = bareSettings(tpl.Settings)
	}
	if tpl.Settings.Home.Mode == "sync" {
		if _, err := s.objClient(); err != nil {
			return VM{}, jobs.Job{}, &InvalidError{Field: "template",
				Problem: "the template's home is a sync home, and the control server has no object storage configured (storage.object_storage)"}
		}
	}
	providerID, err := s.provs.ID(ctx, tpl.Settings.Provider)
	if err != nil {
		return VM{}, jobs.Job{}, &InvalidError{Field: "template", Problem: "the template's provider doesn't exist"}
	}
	degraded := s.provs.Health(tpl.Settings.Provider) == providers.HealthDegraded
	// Settings always hold an arch: the defaults' amd64 or the template's.
	arch := tpl.Settings.Arch
	now := s.clock.Now().UTC()
	v := VM{ID: newID(), OwnerID: c.UserID, OwnerName: c.Username, TemplateID: tpl.ID, TemplateName: tpl.Name,
		TemplateVersion: tpl.Version, ProviderID: providerID, Region: region, Arch: arch, State: StatePending,
		CreatedAt: now, UpdatedAt: now}
	var job jobs.Job
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		// A disabled user makes no servers (§7.26.2).
		if err := ownerEnabledTx(ctx, tx, c.UserID); err != nil {
			return err
		}
		v.Name = req.Name
		for tries := 0; v.Name == ""; tries++ {
			name := generateName(tries)
			if taken, err := nameTaken(ctx, tx, c.UserID, name); err != nil {
				return err
			} else if !taken {
				v.Name = name
			}
		}
		if taken, err := nameTaken(ctx, tx, c.UserID, v.Name); err != nil {
			return err
		} else if taken {
			return ErrNameTaken
		}
		if tpl.Settings.Home.Mode == "sync" {
			if err := homeRestoringTx(ctx, tx, c.UserID); err != nil {
				return err
			}
		}
		plan := volumePlan{none: true}
		if !bare {
			var err error
			if plan, err = s.planVolumesTx(ctx, tx, c.UserID, tpl.Settings.Provider, providerID, region, v.Name, tpl.Settings,
				req.DataSize, req.DataSnapshot); err != nil {
				return err
			}
		}
		if s.quotas != nil {
			check := s.quotas.CheckAddTx
			if forJob {
				check = s.quotas.CheckJobTx
			}
			var err error
			if v.Warnings, err = check(ctx, tx, record, c.UserID, "", plan.newBytes); err != nil {
				return err
			}
		}
		// done marks the server a job's and runs the job's own part of
		// the transaction.
		done := func() error {
			if forJob {
				if _, err := tx.ExecContext(ctx, `UPDATE vms SET is_job = 1, bare_home = ? WHERE id = ?`, bare, v.ID); err != nil {
					return err
				}
				v.Job, v.Bare = true, bare
			}
			if hook != nil {
				return hook(tx, record, v, tpl.Settings)
			}
			return nil
		}
		// A create that matches the template's warm pool claims a ready
		// server from it (§7.5), even while the provider is degraded,
		// unless its volumes need attaching and the provider can't, or
		// its home is a fresh one, which only a new instance gets.
		noAttach, err := s.cantAttach(ctx, tx, tpl.Settings.Provider)
		if err != nil {
			return err
		}
		ok := false
		var claimed VM
		if (!forJob || tpl.Settings.Jobs.UsePool) && (plan.none || (!noAttach && plan.homeMode != HomeFresh)) {
			if claimed, ok, err = s.claimTx(ctx, tx, c, tpl, region, v.Name); err != nil {
				return err
			}
		}
		if ok {
			claimed.Warnings = v.Warnings
			v = claimed
			if err := s.applyVolumesTx(ctx, tx, v, plan); err != nil {
				return err
			}
			if !plan.none {
				// Its agent waits for the claim job to attach them.
				if _, err := tx.ExecContext(ctx, `UPDATE vms SET claim_pending = 1 WHERE id = ?`, v.ID); err != nil {
					return err
				}
			}
			if err := setRepoTx(ctx, tx, &v, req); err != nil {
				return err
			}
			if err := s.claimedTx(ctx, tx, record, c, tpl, &v, req, &job); err != nil {
				return err
			}
			return done()
		}
		if !req.Queue && degraded {
			return ErrProviderDegraded
		}
		if err := providerThereTx(ctx, tx, v.ProviderID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id,
			region, arch, state, created_at, updated_at)
			VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.ID, v.OwnerID, v.Name, v.TemplateID, v.TemplateVersion, v.ProviderID, v.Region, v.Arch, v.State, now, now); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "state", string(StatePending)); err != nil {
			return err
		}
		if err := setRepoTx(ctx, tx, &v, req); err != nil {
			return err
		}
		if err := s.applyVolumesTx(ctx, tx, v, plan); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.create", Target: target(v), Details: withRepo(map[string]any{
			"owner": c.Username, "template": tpl.Name, "template_version": tpl.Version, "region": region}, req)}); err != nil {
			return err
		}
		if err := record(s.entry(ctx, v, "vm.create", fmt.Sprintf("created  %s v%d", tpl.Name, tpl.Version))); err != nil {
			return err
		}
		if req.Pause > 0 {
			paused, _, err := s.pauseTx(ctx, tx, record, v, tpl.Settings.Pause, PauseRequest{Duration: req.Pause, By: c.UserID, Admin: req.Admin})
			if ie, ok := errors.AsType[*InvalidError](err); ok {
				ie.Field = "pause"
			}
			if err != nil {
				return err
			}
			v.Pauses = paused.Pauses
		}
		if job, _, err = s.queue.EnqueueTx(ctx, tx, KindCreate, jobPayload{VMID: v.ID},
			append([]jobs.EnqueueOption{jobs.ForVM(v.ID)}, retryOptions(tpl.Settings)...)...); err != nil {
			return err
		}
		return done()
	})
	if err != nil {
		return VM{}, jobs.Job{}, err
	}
	return v, job, nil
}

// KeepJobTx makes a job's server an ordinary one of its owner's (§7.31),
// as a job that failed and was asked to keep its server does, in the
// transaction that ends the job: from now it counts toward their
// concurrent servers and server hours, under its template's idle and
// lifetime rules. The owner's server quotas are checked as for one more
// server (§7.21): when a `block` or `stop` quota refuses it, nothing
// changes and refused says why, for the caller to terminate the server
// as a job that keeps nothing does. A server that is being terminated,
// or was, can't be kept: that is ErrNotFound, whatever the quotas say.
func (s *Service) KeepJobTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, id string) (refused string, err error) {
	var owner sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT owner_id FROM vms WHERE id = ? AND is_job = 1
		AND state NOT IN ('terminating', 'terminated')`, id).Scan(&owner); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", ErrNotFound
		}
		return "", err
	}
	if s.quotas != nil && owner.String != "" {
		// A job's server isn't one of the owner's servers yet, so this is
		// the check of one more.
		if _, err := s.quotas.CheckTx(ctx, tx, record, owner.String, ""); err != nil {
			if qe, ok := errors.AsType[*quotas.ExceededError](err); ok {
				return qe.Message(), nil
			}
			return "", err
		}
	}
	return "", s.ordinaryTx(ctx, tx, id, "kept after its job failed; it is an ordinary server from here")
}

// ordinaryTx makes a job's server an ordinary one of its owner's, saying
// why in its events.
func (s *Service) ordinaryTx(ctx context.Context, tx *sql.Tx, id, why string) error {
	now := s.clock.Now().UTC()
	// Its hours so far were a job's.
	if err := s.closePeriodTx(ctx, tx, id, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET is_job = 0, accrued_at = CASE WHEN accrued_at IS NULL THEN NULL ELSE ? END
		WHERE id = ?`, now, id); err != nil {
		return err
	}
	return s.eventTx(ctx, tx, id, "job", why)
}

// jobOverTx reports whether v is a job's server whose job has ended. One
// that comes back, as its home couldn't be pushed or its owner starts it,
// is an ordinary server from then on, or it would count toward neither
// the servers nor the jobs of its owner (§7.31).
func jobOverTx(ctx context.Context, tx *sql.Tx, v VM) (bool, error) {
	if !v.Job {
		return false, nil
	}
	var live int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM run_jobs WHERE vm_id = ? AND state IN ('starting', 'running', 'collecting')`,
		v.ID).Scan(&live)
	return err == nil && live == 0, err
}

// claimedTx finishes a create that claimed the pool server v: it audits
// the create as vm.create from the pool, records the feed's entry, sets
// the pause asked for, enqueues the claim job, which tells the agent to
// read its plan, and a refill, which replaces the server.
func (s *Service) claimedTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, c Creator, tpl templates.Template,
	v *VM, req CreateRequest, job *jobs.Job) error {
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.create", Target: target(*v), Details: withRepo(map[string]any{
		"owner": c.Username, "template": tpl.Name, "template_version": tpl.Version, "region": v.Region,
		"from_pool": true}, req)}); err != nil {
		return err
	}
	if err := record(s.entry(ctx, *v, "vm.create", fmt.Sprintf("created from the warm pool  %s v%d", tpl.Name, tpl.Version))); err != nil {
		return err
	}
	if req.Pause > 0 {
		paused, _, err := s.pauseTx(ctx, tx, record, *v, tpl.Settings.Pause, PauseRequest{Duration: req.Pause, By: c.UserID, Admin: req.Admin})
		if ie, ok := errors.AsType[*InvalidError](err); ok {
			ie.Field = "pause"
		}
		if err != nil {
			return err
		}
		v.Pauses = paused.Pauses
	}
	var err error
	if *job, _, err = s.queue.EnqueueTx(ctx, tx, KindClaim, jobPayload{VMID: v.ID}, jobs.ForVM(v.ID)); err != nil {
		return err
	}
	return s.enqueueRefillTx(ctx, tx)
}

// pickTemplate returns the template ref names, or the only one the
// caller may use when ref is empty.
func (s *Service) pickTemplate(ctx context.Context, perms permissions.Permissions, ref string) (templates.Template, error) {
	if ref != "" {
		t, err := s.tpls.CheckUsable(ctx, perms, ref)
		if errors.Is(err, templates.ErrNotFound) {
			return templates.Template{}, &InvalidError{Field: "template", Problem: "no template you may use has that name"}
		}
		if ie, ok := errors.AsType[*templates.InvalidError](err); ok {
			return templates.Template{}, &InvalidError{Field: "template", Problem: "the template can't be used: " + strings.Join(ie.Problems, "; ")}
		}
		return t, err
	}
	usable, err := s.tpls.Usable(ctx, perms)
	if err != nil {
		return templates.Template{}, err
	}
	if len(usable) != 1 {
		return templates.Template{}, ErrNoTemplate
	}
	return usable[0], nil
}

func nameTaken(ctx context.Context, tx *sql.Tx, owner, name string) (bool, error) {
	var n int
	err := tx.QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE owner_id = ? AND name = ? AND terminated_at IS NULL`,
		owner, name).Scan(&n)
	return n > 0, err
}

// entry is the activity feed's lifecycle entry for the server, by the
// actor in ctx.
func (s *Service) entry(ctx context.Context, v VM, action, summary string) activity.Entry {
	a := audit.ActorFrom(ctx)
	e := activity.Entry{Kind: activity.KindLifecycle, Action: action, OwnerID: v.OwnerID, TargetType: "vm",
		TargetID: v.ID, TargetName: v.Name, Summary: summary}
	if a.Kind != audit.KindSystem {
		e.ActorID, e.ActorName = a.ID, a.Name
	}
	return e
}

// eventTx adds a line to the server's progress log.
func (s *Service) eventTx(ctx context.Context, tx *sql.Tx, id, kind, detail string) error {
	return s.lineTx(ctx, tx, id, Event{Kind: kind, Detail: detail})
}

// lineTx adds e, stamped now, to the server's progress log, and
// publishes it on the hub once tx commits (StreamProgress). tx must be
// one the store's Tx runs, as feed.Tx's is.
func (s *Service) lineTx(ctx context.Context, tx *sql.Tx, id string, e Event) error {
	_, err := s.addLineTx(ctx, tx, id, e)
	return err
}

// addLineTx is lineTx, and returns the line as it was written.
func (s *Service) addLineTx(ctx context.Context, tx *sql.Tx, id string, e Event) (Event, error) {
	e.At = s.clock.Now().UTC()
	res, err := tx.ExecContext(ctx, `INSERT INTO vm_events (vm_id, at, kind, detail, step, status) VALUES (?, ?, ?, ?, ?, ?)`,
		id, e.At, e.Kind, e.Detail, nullStr(e.Step), nullStr(e.Status))
	if err != nil {
		return Event{}, err
	}
	// SQLite always has the row's id.
	e.ID, _ = res.LastInsertId()
	s.publishTx(tx, StreamProgress, Line{VMID: id, Event: e})
	return e, nil
}

// publishTx publishes data on the hub once tx commits.
func (s *Service) publishTx(tx *sql.Tx, typ string, data any) {
	hub := s.feed.Hub()
	s.st.AfterCommit(tx, func() { hub.Publish(typ, data) })
}

// transition moves the server from one of the states in from to to, in
// one transaction with its progress log, the activity feed and, when
// action is set, the audit log, and calls then, when set, in the same
// transaction. A server in another state answers ErrState.
func (s *Service) transition(ctx context.Context, id string, from []State, to State, action string,
	then func(tx *sql.Tx, v VM) error) (VM, error) {
	return s.transitionChecked(ctx, id, from, to, action, nil, then)
}

// transitionChecked is transition that first calls before, when set,
// with the server as it was, in the same transaction.
func (s *Service) transitionChecked(ctx context.Context, id string, from []State, to State, action string,
	before, then func(tx *sql.Tx, v VM) error) (VM, error) {
	var v VM
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		if !slices.Contains(from, v.State) {
			return ErrState
		}
		if before != nil {
			if err := before(tx, v); err != nil {
				return err
			}
		}
		if v, err = s.setStateTx(ctx, tx, v, to, ""); err != nil {
			return err
		}
		if action != "" {
			if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: target(v)}); err != nil {
				return err
			}
		}
		if err := record(s.entry(ctx, v, "vm."+string(to), string(to)+"  "+v.TemplateName+fmt.Sprintf(" v%d", v.TemplateVersion))); err != nil {
			return err
		}
		if then != nil {
			return then(tx, v)
		}
		return nil
	})
	return v, err
}

// endedRunsTx writes the end of the dotfiles run and the secrets refresh
// the server has under way to its progress log, before the change to
// state to that ends them: the agent's own report of it comes after, and
// is dropped as of a run the server no longer has. One whose end never
// came is over by now, so nothing is written of it.
func (s *Service) endedRunsTx(ctx context.Context, tx *sql.Tx, id string, to State) error {
	now := s.clock.Now().UTC()
	var dotfiles, secrets sql.NullTime
	var scheduled bool
	if err := tx.QueryRowContext(ctx, `SELECT dotfiles_run_at, secrets_refresh_at, secrets_refresh_scheduled FROM vms WHERE id = ?`, id).
		Scan(&dotfiles, &secrets, &scheduled); err != nil {
		return err
	}
	why := "the server is " + string(to)
	if to == StateFailed {
		why = "the server failed"
	}
	if dotfiles.Valid && now.Sub(dotfiles.Time) < dotfilesRunStale {
		if err := s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepDotfiles, Status: StatusFailed,
			Detail: "the dotfiles run was ended: " + why}); err != nil {
			return err
		}
	}
	// Nothing was written of a scheduled refresh.
	if !secrets.Valid || scheduled || secretsStale(secrets.Time, now) {
		return nil
	}
	return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepSecrets, Status: StatusFailed,
		Detail: "the secrets weren't refreshed: " + why})
}

// setStateTx writes the server's new state, and its error for failed.
func (s *Service) setStateTx(ctx context.Context, tx *sql.Tx, v VM, to State, errMsg string) (VM, error) {
	now := s.clock.Now().UTC()
	if err := s.accrueTx(ctx, tx, v.ID, to, now); err != nil {
		return VM{}, err
	}
	// A change of state ends an agent missing flag: it is a running
	// server's.
	// It also ends a run of the owner's dotfiles (§7.20.1) and a refresh
	// of the server's secrets (§7.19.2): one asked for before a stop or a
	// start isn't under way after it.
	q := `UPDATE vms SET state = ?, updated_at = ?, error = ?, state_since = ?, agent_missing_at = NULL, dotfiles_run_at = NULL,
		secrets_refresh_at = NULL, secrets_refresh_due_at = NULL, secrets_refresh_tried_at = NULL, secrets_failures = 0, secrets_failing_since = NULL, secrets_error = ''`
	args := []any{string(to), now, nullStr(errMsg), now}
	switch to {
	case StateRunning:
		// The max lifetime begins the first time the server runs (§7.7.2).
		q += `, running_since = ?, lifetime_started_at = coalesce(lifetime_started_at, ?)`
		args = append(args, now, now)
		v.RunningSince = now
		if v.LifetimeStartedAt.IsZero() {
			v.LifetimeStartedAt = now
		}
	case StateStopped, StateTerminated, StateFailed:
		q += `, running_since = NULL`
		v.RunningSince = time.Time{}
	}
	if to != StateProvisioning && to != StateBootstrapping {
		// The bootstrap run ends with the states it runs in, so a start
		// makes a new one and a stale report counts for nothing.
		q += `, bootstrap_run = NULL, bootstrap_steps = NULL, bootstrap_token = NULL`
	}
	if to == StateProvisioning || to == StateBootstrapping {
		// The start's secrets step says which it skips.
		q += `, secrets_skipped = ''`
	}
	if to == StateTerminated {
		q += `, terminated_at = ?`
		args = append(args, now)
		v.TerminatedAt = now
	}
	if err := s.endedRunsTx(ctx, tx, v.ID, to); err != nil {
		return VM{}, err
	}
	if _, err := tx.ExecContext(ctx, q+` WHERE id = ?`, append(args, v.ID)...); err != nil {
		return VM{}, err
	}
	detail := string(to)
	if errMsg != "" {
		detail += ": " + errMsg
	}
	if err := s.eventTx(ctx, tx, v.ID, "state", detail); err != nil {
		return VM{}, err
	}
	if v.Pool == PoolUnclaimed {
		if err := s.poolStatusTx(ctx, tx, v, to, errMsg); err != nil {
			return VM{}, err
		}
	}
	if to == StateFailed {
		// A failed server's instance is destroyed (§7.34.2).
		if err := s.cleanupJobTx(ctx, tx, v.ID); err != nil {
			return VM{}, err
		}
	}
	v.State, v.UpdatedAt, v.Error, v.AgentMissing = to, now, errMsg, false
	s.publishTx(tx, StreamState, v)
	return v, nil
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// enqueue returns then for transition: it enqueues the job of kind.
func (s *Service) enqueue(ctx context.Context, kind string, job *jobs.Job, opts ...jobs.EnqueueOption) func(*sql.Tx, VM) error {
	return func(tx *sql.Tx, v VM) error {
		var err error
		base := append([]jobs.EnqueueOption{jobs.ForVM(v.ID), jobs.DedupePendingForVM()}, s.retriesFor(ctx, v)...)
		*job, _, err = s.queue.EnqueueTx(ctx, tx, kind, jobPayload{VMID: v.ID}, append(base, opts...)...)
		return err
	}
}

// Start starts a stopped server (§7.4.5): it is bootstrapping until its
// agent connects again. The owner's quotas are checked first (§7.21):
// one that refuses answers a *quotas.ExceededError, and the server's
// Warnings hold the quota warnings. The server of a job that ended is an
// ordinary one from then on. Audited as vm.start.
func (s *Service) Start(ctx context.Context, id string) (VM, jobs.Job, error) {
	var job jobs.Job
	var warnings []string
	over := false
	enqueue := s.enqueue(ctx, KindStart, &job)
	v, err := s.transition(ctx, id, []State{StateStopped}, StateBootstrapping, "vm.start", func(tx *sql.Tx, v VM) error {
		if err := ownerEnabledTx(ctx, tx, v.OwnerID); err != nil {
			return err
		}
		if set, err := s.settings(ctx, versions{}, v); err == nil && set.Home.Mode == "sync" && v.OwnerID != "" {
			if err := homeRestoringTx(ctx, tx, v.OwnerID); err != nil {
				return err
			}
		}
		if s.quotas != nil {
			var err error
			if warnings, err = s.quotas.CheckTx(ctx, tx, s.recorder(ctx, tx), v.OwnerID, v.ID); err != nil {
				return err
			}
		}
		var err error
		if over, err = jobOverTx(ctx, tx, v); err != nil {
			return err
		}
		if over {
			if err := s.ordinaryTx(ctx, tx, v.ID, "started after its job ended; it is an ordinary server from here"); err != nil {
				return err
			}
		}
		return enqueue(tx, v)
	})
	v.Warnings = warnings
	v.Job = v.Job && !over
	return v, job, err
}

// recorder returns an activity.RecordFunc that records entries in tx and
// publishes them once it commits, as feed.Tx's does.
func (s *Service) recorder(ctx context.Context, tx *sql.Tx) activity.RecordFunc {
	return func(e activity.Entry) error {
		e, err := s.feed.RecordTx(ctx, tx, e)
		if err == nil {
			s.st.AfterCommit(tx, func() { s.feed.Publish(e) })
		}
		return err
	}
}

// Stop stops a running or bootstrapping server, keeping its disk.
// Audited as vm.stop.
func (s *Service) Stop(ctx context.Context, id string) (VM, jobs.Job, error) {
	var job jobs.Job
	v, err := s.transition(ctx, id, []State{StateRunning, StateBootstrapping}, StateStopping, "vm.stop", s.enqueue(ctx, KindStop, &job))
	return v, job, err
}

// Terminate terminates a server in any state but terminating and
// terminated: it cancels the server's other jobs, revokes its join
// tokens and certificates, and enqueues the job that destroys the
// instance, which retries until it succeeds (§7.34.2). Audited as
// vm.terminate.
//
// A sync home's lease holder pushes its home first (§7.9.5), so its
// agent keeps its certificate until the terminate job pushed; a stopped
// holder with changes it couldn't push refuses with a
// *SyncUnpushedError.
func (s *Service) Terminate(ctx context.Context, id string) (VM, jobs.Job, error) {
	return s.terminate(ctx, id, false)
}

// ForceTerminate is Terminate that doesn't push a sync home: the
// server's write lease is dropped, audited as home.lease_force, and
// changes it didn't push are lost. One that is terminating already, and
// has yet to push, goes on without the push, and one that an admin removed
// (RemoveOrphan) has its instance destroyed after all. For admins.
func (s *Service) ForceTerminate(ctx context.Context, id string) (VM, jobs.Job, error) {
	return s.terminate(ctx, id, true)
}

func (s *Service) terminate(ctx context.Context, id string, force bool) (VM, jobs.Job, error) {
	from := []State{StatePending, StateProvisioning, StateBootstrapping, StateRunning, StateStopping, StateStopped, StateFailed}
	var job jobs.Job
	if force {
		from = append(from, StateTerminating)
	}
	removing := false
	before := func(tx *sql.Tx, prev VM) error {
		removing = prev.Removing()
		if prev.State == StateTerminating && !prev.Removing() {
			if due, err := finalPushDueTx(ctx, tx, prev.ID); err != nil {
				return err
			} else if !due {
				return ErrState
			}
		}
		return s.syncTerminateTx(ctx, tx, prev, force, false)
	}
	enqueue := s.enqueue(ctx, KindTerminate, &job, jobs.RetryForever())
	v, err := s.transitionChecked(ctx, id, from, StateTerminating, "vm.terminate", before, func(tx *sql.Tx, v VM) error {
		if removing {
			// The removal's job goes on as the terminate's, also one that
			// runs: two would cancel each other.
			active, err := s.queue.ActiveForVM(ctx, v.ID)
			if err != nil {
				return err
			}
			for _, j := range active {
				if j.Kind == KindTerminate && !j.State.Final() {
					job = j
					return nil
				}
			}
		}
		return enqueue(tx, v)
	})
	if err != nil {
		return VM{}, jobs.Job{}, err
	}
	s.terminated(ctx, v, job)
	if force {
		// The job may wait to try the push again.
		if _, err := s.queue.Wake(ctx, job.ID); err != nil {
			s.log.Error("vms: waking a forced terminate's job", "vm", v.ID, "error", err.Error())
		}
	}
	return v, job, nil
}

// terminated follows a server's move to terminating: it cancels the
// server's other pending jobs and revokes its join tokens and
// certificates, unless its sync home's final push needs its agent: the
// terminate job revokes them after the push. A network home's agent
// keeps its certificate until the terminate job has asked it to unmount
// the home, and at most UnmountTimeout, when a timer revokes it whatever
// happened (§7.9.6); meanwhile it gets no plan and can't renew it.
func (s *Service) terminated(ctx context.Context, v VM, job jobs.Job) {
	s.homeOpen.Delete(v.ID)
	s.goneOnce.Delete(v.ID)
	if err := s.cancelPending(ctx, v.ID, job.ID); err != nil {
		s.log.Error("vms: cancelling a terminated server's jobs", "vm", v.ID, "error", err.Error())
	}
	if must, err := s.needsFinalPush(ctx, v); err == nil && must {
		return
	}
	if s.holdsAgentForUnmount(ctx, v) {
		s.clock.AfterFunc(UnmountTimeout, func() {
			if _, _, err := s.enroll.RevokeServer(context.WithoutCancel(ctx), v.ID); err != nil {
				s.log.Error("vms: revoking a terminated server's agent", "vm", v.ID, "error", err.Error())
			}
		})
		return
	}
	if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
		// The terminate job revokes them again before it finishes.
		s.log.Error("vms: revoking a terminated server's agent", "vm", v.ID, "error", err.Error())
	}
}

// cancelPending cancels the server's pending jobs but keep. A running
// job is left to finish: a create cut short could leave an instance no
// one records.
func (s *Service) cancelPending(ctx context.Context, id, keep string) error {
	active, err := s.queue.ActiveForVM(ctx, id)
	if err != nil {
		return err
	}
	for _, j := range active {
		if j.ID == keep || j.State != jobs.StatePending {
			continue
		}
		if err := s.queue.Cancel(ctx, j.ID); err != nil && !errors.Is(err, jobs.ErrFinished) {
			return err
		}
	}
	return nil
}

// StopFor stops a running or bootstrapping server for the system, for
// reason, as its idle or lifetime timer (§7.7.2) or a quota says.
// Audited as vm.stop with the system as actor and the reason. A server
// whose terminate is trying to push its sync home goes on with that, and
// stops instead of running again should the push keep failing; there is no
// job for it.
func (s *Service) StopFor(ctx context.Context, id, reason string) (VM, jobs.Job, error) {
	v, job, _, err := s.actFor(ctx, id, StateStopping, sysAction{reason: reason})
	if errors.Is(err, ErrState) {
		if ok, serr := s.stopInstead(ctx, id, reason); ok || serr != nil {
			return v, jobs.Job{}, serr
		}
	}
	return v, job, err
}

// stopInstead has the server's terminate under way stop it, as a system
// terminate does, when its home can't be pushed. Audited as vm.stop by
// the system with the reason and what it depends on. It reports false for a
// terminate that has nothing to push, or does so already.
func (s *Service) stopInstead(ctx context.Context, id, reason string) (bool, error) {
	ok := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		ok = false
		res, err := tx.ExecContext(ctx, `UPDATE vms SET sync_system = 1 WHERE id = ? AND state = ? AND sync_system = 0
			AND accrued_at IS NOT NULL`, id, StateTerminating)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		ok = true
		v, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.rec.RecordTx(audit.WithActor(ctx, audit.System), tx, audit.Entry{Action: "vm.stop", Target: target(v),
			Details: map[string]any{"reason": reason, "if": "sync_unpushed"}}); err != nil {
			return err
		}
		return s.eventTx(ctx, tx, id, "sync", "the server stops ("+reason+") if its terminate can't push the home")
	})
	return ok && err == nil, err
}

// TerminateFor terminates a server for the system, for reason, as
// Terminate does. Audited as vm.terminate with the system as actor and
// the reason.
func (s *Service) TerminateFor(ctx context.Context, id, reason string) (VM, jobs.Job, error) {
	v, job, _, err := s.actFor(ctx, id, StateTerminating, sysAction{reason: reason})
	return v, job, err
}

// TerminateJob is TerminateFor for the server of a job that ended: one
// that is an ordinary server by now is left alone.
func (s *Service) TerminateJob(ctx context.Context, id, reason string) (VM, jobs.Job, error) {
	v, job, _, err := s.actFor(ctx, id, StateTerminating, sysAction{reason: reason, due: func(v VM) bool { return v.Job }})
	return v, job, err
}

// sysAction is a stop or terminate the system makes for a reason.
type sysAction struct {
	reason string
	// details are added to the audit entry's, and summary, when set, is
	// the activity feed's line.
	details map[string]any
	summary string
	// due, when set, is asked in the transaction whether the action is
	// still due for the server as it is then; when it isn't, or the
	// server's state doesn't allow the action, nothing happens.
	due func(v VM) bool
	// dueTx, when set, is asked the same in the transaction, and may
	// fail it.
	dueTx func(tx *sql.Tx, v VM) (bool, error)
	// then, when set, runs in the transaction once the state moved.
	then func(tx *sql.Tx, v VM) error
	// force, for a terminate, drops a sync home's write lease without a
	// push, as ForceTerminate does.
	force bool
}

// actFor moves the server to to, stopping or terminating, for the
// system, and enqueues the job that carries it out. It reports whether
// it did, which is false only when a.due said no.
func (s *Service) actFor(ctx context.Context, id string, to State, a sysAction) (VM, jobs.Job, bool, error) {
	ctx = audit.WithActor(ctx, audit.System)
	from := []State{StateRunning, StateBootstrapping}
	kind, action := KindStop, "vm.stop"
	var opts []jobs.EnqueueOption
	if to == StateTerminating {
		from = []State{StatePending, StateProvisioning, StateBootstrapping, StateRunning, StateStopping, StateStopped, StateFailed}
		kind, action = KindTerminate, "vm.terminate"
		opts = append(opts, jobs.RetryForever())
	}
	var (
		v   VM
		job jobs.Job
		ran bool
	)
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		ran = false
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		allowed := slices.Contains(from, v.State)
		if a.due != nil && (!allowed || !a.due(v)) {
			return nil
		}
		if a.dueTx != nil {
			if !allowed {
				return nil
			}
			ok, err := a.dueTx(tx, v)
			if err != nil || !ok {
				return err
			}
		}
		if !allowed {
			return ErrState
		}
		if to == StateTerminating {
			// A stopped holder with unpushed changes is skipped, not
			// acted on: nothing is lost, and the user is warned once.
			if err := s.syncTerminateTx(ctx, tx, v, a.force, true); errors.Is(err, errSyncSkipped) {
				return s.syncSkippedTx(ctx, tx, v, a.reason)
			} else if err != nil {
				return err
			}
		}
		if v, err = s.setStateTx(ctx, tx, v, to, ""); err != nil {
			return err
		}
		if a.then != nil {
			if err := a.then(tx, v); err != nil {
				return err
			}
		}
		details := map[string]any{"reason": a.reason}
		for k, val := range a.details {
			details[k] = val
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: action, Target: target(v), Details: details}); err != nil {
			return err
		}
		summary := a.summary
		if summary == "" {
			summary = string(to) + "  " + a.reason
		}
		if err := record(s.entry(ctx, v, "vm."+string(to), summary)); err != nil {
			return err
		}
		jopts := append(append([]jobs.EnqueueOption{jobs.ForVM(id), jobs.DedupePendingForVM()}, s.retriesFor(ctx, v)...), opts...)
		if job, _, err = s.queue.EnqueueTx(ctx, tx, kind, jobPayload{VMID: id}, jopts...); err != nil {
			return err
		}
		ran = true
		return nil
	})
	if err != nil {
		return VM{}, jobs.Job{}, false, err
	}
	if ran && to == StateTerminating {
		s.terminated(ctx, v, job)
	}
	return v, job, ran, nil
}
