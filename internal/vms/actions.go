package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/permissions"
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
}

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
	if u, err := url.Parse(s.cfg().Server.PublicURL); tpl.Settings.AgentInstall == InstallCloudInit && (err != nil || u.Scheme != "https") {
		return VM{}, jobs.Job{}, &InvalidError{Field: "template",
			Problem: "the template downloads the agent with cloud_init, which needs an https server.public_url"}
	}
	providerID, err := s.provs.ID(ctx, tpl.Settings.Provider)
	if err != nil {
		return VM{}, jobs.Job{}, &InvalidError{Field: "template", Problem: "the template's provider doesn't exist"}
	}
	// Settings always hold an arch: the defaults' amd64 or the template's.
	arch := tpl.Settings.Arch
	now := s.clock.Now().UTC()
	v := VM{ID: newID(), OwnerID: c.UserID, OwnerName: c.Username, TemplateID: tpl.ID, TemplateName: tpl.Name,
		TemplateVersion: tpl.Version, ProviderID: providerID, Region: region, Arch: arch, State: StatePending,
		CreatedAt: now, UpdatedAt: now}
	var job jobs.Job
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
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
		if _, err := tx.ExecContext(ctx, `INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id,
			region, arch, state, created_at, updated_at)
			VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			v.ID, v.OwnerID, v.Name, v.TemplateID, v.TemplateVersion, v.ProviderID, v.Region, v.Arch, v.State, now, now); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, v.ID, "state", string(StatePending)); err != nil {
			return err
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "vm.create", Target: target(v), Details: map[string]any{
			"owner": c.Username, "template": tpl.Name, "template_version": tpl.Version, "region": region}}); err != nil {
			return err
		}
		if err := record(s.entry(ctx, v, "vm.create", fmt.Sprintf("created  %s v%d", tpl.Name, tpl.Version))); err != nil {
			return err
		}
		var err error
		job, _, err = s.queue.EnqueueTx(ctx, tx, KindCreate, jobPayload{VMID: v.ID}, jobs.ForVM(v.ID))
		return err
	})
	if err != nil {
		return VM{}, jobs.Job{}, err
	}
	return v, job, nil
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
	_, err := tx.ExecContext(ctx, `INSERT INTO vm_events (vm_id, at, kind, detail) VALUES (?, ?, ?, ?)`,
		id, s.clock.Now().UTC(), kind, detail)
	return err
}

// transition moves the server from one of the states in from to to, in
// one transaction with its progress log, the activity feed and, when
// action is set, the audit log, and calls then, when set, in the same
// transaction. A server in another state answers ErrState.
func (s *Service) transition(ctx context.Context, id string, from []State, to State, action string,
	then func(tx *sql.Tx, v VM) error) (VM, error) {
	var v VM
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		var err error
		if v, err = get(ctx, tx, id); err != nil {
			return err
		}
		if !slices.Contains(from, v.State) {
			return ErrState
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

// setStateTx writes the server's new state, and its error for failed.
func (s *Service) setStateTx(ctx context.Context, tx *sql.Tx, v VM, to State, errMsg string) (VM, error) {
	now := s.clock.Now().UTC()
	q := `UPDATE vms SET state = ?, updated_at = ?, error = ?`
	args := []any{string(to), now, nullStr(errMsg)}
	switch to {
	case StateRunning:
		q += `, running_since = ?`
		args = append(args, now)
		v.RunningSince = now
	case StateStopped, StateTerminated, StateFailed:
		q += `, running_since = NULL`
		v.RunningSince = time.Time{}
	}
	if to == StateTerminated {
		q += `, terminated_at = ?`
		args = append(args, now)
		v.TerminatedAt = now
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
	v.State, v.UpdatedAt, v.Error = to, now, errMsg
	return v, nil
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }

// enqueue returns then for transition: it enqueues the job of kind.
func (s *Service) enqueue(ctx context.Context, kind string, job *jobs.Job, opts ...jobs.EnqueueOption) func(*sql.Tx, VM) error {
	return func(tx *sql.Tx, v VM) error {
		var err error
		*job, _, err = s.queue.EnqueueTx(ctx, tx, kind, jobPayload{VMID: v.ID},
			append([]jobs.EnqueueOption{jobs.ForVM(v.ID), jobs.DedupePendingForVM()}, opts...)...)
		return err
	}
}

// Start starts a stopped server (§7.4.5): it is bootstrapping until its
// agent connects again. Audited as vm.start.
func (s *Service) Start(ctx context.Context, id string) (VM, jobs.Job, error) {
	var job jobs.Job
	v, err := s.transition(ctx, id, []State{StateStopped}, StateBootstrapping, "vm.start", s.enqueue(ctx, KindStart, &job))
	return v, job, err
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
func (s *Service) Terminate(ctx context.Context, id string) (VM, jobs.Job, error) {
	from := []State{StatePending, StateProvisioning, StateBootstrapping, StateRunning, StateStopping, StateStopped, StateFailed}
	var job jobs.Job
	v, err := s.transition(ctx, id, from, StateTerminating, "vm.terminate", s.enqueue(ctx, KindTerminate, &job, jobs.RetryForever()))
	if err != nil {
		return VM{}, jobs.Job{}, err
	}
	if err := s.cancelPending(ctx, v.ID, job.ID); err != nil {
		s.log.Error("vms: cancelling a terminated server's jobs", "vm", v.ID, "error", err.Error())
	}
	if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
		// The terminate job revokes them again before it finishes.
		s.log.Error("vms: revoking a terminated server's agent", "vm", v.ID, "error", err.Error())
	}
	return v, job, nil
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

// eventAgent is the progress log's line for an agent that connected
// while its server's create ran, which then marks the server running.
const eventAgent = "agent"

// AgentConnected marks a bootstrapping server running once its agent's
// tunnel is open (§7.6.2). While the server is provisioning it notes the
// connection, so the create marks it running when it returns. A server
// in another state is left as it is, without a write: a read finds that
// out first, and the write transaction reads the state again, so a create
// that returns in between is seen.
func (s *Service) AgentConnected(ctx context.Context, id string) error {
	v, err := s.Get(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if v.State != StateBootstrapping && v.State != StateProvisioning {
		return nil
	}
	if s.agentRead != nil {
		s.agentRead()
	}
	ctx = audit.WithActor(ctx, audit.System)
	return s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		switch cur.State {
		case StateBootstrapping:
			if cur, err = s.setStateTx(ctx, tx, cur, StateRunning, ""); err != nil {
				return err
			}
			return record(s.entry(ctx, cur, "vm.running", "running  "+cur.TemplateName+fmt.Sprintf(" v%d", cur.TemplateVersion)))
		case StateProvisioning:
			return s.eventTx(ctx, tx, id, eventAgent, "the agent connected while the create ran")
		}
		return nil
	})
}
