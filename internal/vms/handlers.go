package vms

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/providers"
)

// AttemptTimeout bounds each attempt of a server job: past two of the
// longest provider timeout a provider can set by default (10 minutes),
// as terminate's destroy and status, with room for the database.
const AttemptTimeout = 25 * time.Minute

// maxStderr is how much of a failed call's stderr the progress log
// keeps.
const maxStderr = 4 << 10

// InstallationLabel and the other labels go on every provider resource
// (§7.1.4).
const (
	LabelInstallation    = "tidepool.installation"
	LabelVM              = "tidepool.vm"
	LabelTemplate        = "tidepool.template"
	LabelTemplateVersion = "tidepool.template_version"
	// LabelAttempt, on instances only, is the id of the join token of the
	// create attempt that made the instance.
	LabelAttempt = "tidepool.attempt"
)

func (s *Service) register() {
	for kind, h := range s.handlers() {
		s.queue.Register(kind, s.handler(h), jobs.AttemptTimeout(AttemptTimeout))
	}
}

// handlers are the server jobs' handlers, by kind.
func (s *Service) handlers() map[string]func(context.Context, VM, jobs.Job) error {
	return map[string]func(context.Context, VM, jobs.Job) error{
		KindCreate: s.runCreate, KindStart: s.runStart, KindStop: s.runStop, KindTerminate: s.runTerminate,
		KindCleanup: s.runCleanup, KindOfflineCheck: s.runOfflineCheck,
	}
}

// RunJob runs one attempt of a server job in the caller's goroutine, as
// the queue would, without recording its outcome on the job: for tests
// that drive the lifecycle step by step.
func (s *Service) RunJob(ctx context.Context, job jobs.Job) error {
	switch job.Kind {
	case KindPoolRefill:
		return s.runRefill(ctx, job)
	case KindClaim:
		return s.runClaim(ctx, job)
	case KindSnapshotCreate:
		return s.runSnapshotCreate(ctx, job)
	case KindSnapshotDelete:
		return s.runSnapshotDelete(ctx, job)
	case KindVolumeRestore:
		return s.sweptOnCancel(s.runVolumeRestore, s.sweepVolumeRestores)(ctx, job)
	case KindVolumeDelete:
		return s.runVolumeDelete(ctx, job)
	case KindHomeRestore:
		return s.sweptOnCancel(s.runHomeRestore, s.sweepHomeRestores)(ctx, job)
	case KindHomeTransfer:
		return s.runHomeTransfer(ctx, job)
	}
	h := s.handlers()[job.Kind]
	if h == nil {
		return fmt.Errorf("vms: %s isn't a server job", job.Kind)
	}
	return s.handler(h)(ctx, job)
}

// handler reads the job's server and runs h as the system, unless the
// server's provider is degraded: the job then waits for it (§7.34.4).
func (s *Service) handler(h func(context.Context, VM, jobs.Job) error) jobs.Handler {
	return func(ctx context.Context, job jobs.Job) error {
		var p jobPayload
		if err := job.Decode(&p); err != nil {
			return jobs.Permanent(err)
		}
		v, err := s.Get(ctx, p.VMID)
		if errors.Is(err, ErrNotFound) {
			return jobs.Permanent(jobs.Safe(errors.New("the server no longer exists")))
		}
		if err != nil {
			return err
		}
		ctx, err = s.hold(ctx, v, job)
		if err == nil {
			err = h(audit.WithActor(ctx, audit.System), v, job)
		}
		if !errors.Is(err, errDetachGoneOnce) {
			// Two answers in a row are two attempts in a row.
			s.forgetGone(v)
		}
		if name, held := jobs.IsHold(err); held && job.HeldBy == "" {
			s.held(ctx, v, job, name)
		}
		return err
	}
}

// providerName is the name the server's provider is called by.
func (s *Service) providerName(ctx context.Context, v VM) (string, error) {
	return s.providerNameOf(ctx, v.ProviderID)
}

func resource(v VM) string { return "vm:" + v.ID }

// call runs one provider call for the server. A failure is written to
// the progress log, with the end of the provider's stderr; secret, when
// set, is kept out of it.
func (s *Service) call(ctx context.Context, v VM, req providers.Request, secret string) (providers.Response, error) {
	return s.callOn(ctx, v, resource(v), req, secret, nil)
}

// callOn is call for the resource res, "" for list, with check run right
// before the provider is called, if any (providers.Service.CallChecked).
func (s *Service) callOn(ctx context.Context, v VM, res string, req providers.Request, secret string,
	check func(context.Context) error) (providers.Response, error) {
	name, err := s.providerName(ctx, v)
	if err != nil {
		return providers.Response{}, err
	}
	req.Secret = secret
	resp, err := s.provs.CallChecked(ctx, name, res, req, check)
	if err == nil || errors.Is(err, errVolumeLeft) || errors.Is(err, errDetaching) {
		return resp, err
	}
	if errors.Is(err, providers.ErrDegraded) {
		// The provider degraded while the job ran: it waits from here.
		return providers.Response{}, fmt.Errorf("%w: %w", jobs.Hold(name), err)
	}
	if errors.Is(err, providers.ErrUnsupported) && (req.Mode == providers.ModeModes || strings.HasPrefix(string(req.Mode), "volume-")) {
		// A provider without a volume mode, or without modes, is no
		// failure: the caller goes on without it and says so (§7.9.3).
		return providers.Response{}, jobs.Permanent(jobs.Safe(err))
	}
	detail := err.Error()
	if perr, ok := errors.AsType[*providers.Error](err); ok && perr.Stderr != "" {
		stderr := perr.Stderr
		if len(stderr) > maxStderr {
			stderr = stderr[len(stderr)-maxStderr:]
		}
		detail += "\n" + stderr
	}
	s.event(ctx, v.ID, "error", redact(detail, secret))
	if secret != "" {
		// The job stores a Safe error's text, which mustn't hold it.
		err = &secretError{err: err, secret: secret}
	}
	if errors.Is(err, providers.ErrUnsupported) {
		return providers.Response{}, jobs.Permanent(jobs.Safe(err))
	}
	if providers.IsProbe(ctx) && !counted(ctx) && s.provs.Health(name) == providers.HealthDegraded {
		// A create released as the provider's probe whose call failed
		// waits again without spending an attempt, until it has had
		// retries.attempts probe tries (§7.34.4). The error says too what
		// the call did (madeNothing).
		return providers.Response{}, fmt.Errorf("%w: %w", jobs.Hold(name), err)
	}
	if _, ok := errors.AsType[*providers.Error](err); ok {
		return providers.Response{}, jobs.Safe(err)
	}
	return providers.Response{}, err
}

// redact keeps secret, when set, out of text.
func redact(text, secret string) string {
	if secret == "" {
		return text
	}
	return strings.ReplaceAll(text, secret, "***")
}

// event adds a line to the progress log outside a transaction, logging
// a failure to.
func (s *Service) event(ctx context.Context, id, kind, detail string) {
	ctx = context.WithoutCancel(ctx)
	err := s.st.Tx(ctx, func(tx *sql.Tx) error { return s.eventTx(ctx, tx, id, kind, detail) })
	if err != nil {
		s.log.Error("vms: writing the progress log", "vm", id, "error", err.Error())
	}
}

// lastAttempt reports whether a failure of this attempt fails the job:
// its attempts are used up, or err is permanent. A cancelled attempt,
// as at shutdown, isn't the last; one that timed out counts.
func lastAttempt(ctx context.Context, job jobs.Job, err error) bool {
	if ctx.Err() != nil && !jobs.IsTimeout(context.Cause(ctx)) {
		return false
	}
	return jobs.IsPermanent(err) || (job.MaxAttempts > 0 && job.Attempts >= job.MaxAttempts)
}

// restoreAttempts is how many attempts a restore, or a snapshot, makes
// before it gives up. They retry forever in the queue, so one the queue
// would fail without running its handler (its worker stopped on its last
// attempt) runs again and ends itself; the handler counts its own attempts.
const restoreAttempts = 3

// restoreGiveUp is lastAttempt for a restore's or a snapshot's job: true
// once err is permanent or the job has made restoreAttempts attempts.
func restoreGiveUp(ctx context.Context, job jobs.Job, err error) bool {
	if ctx.Err() != nil && !jobs.IsTimeout(context.Cause(ctx)) {
		return false
	}
	return jobs.IsPermanent(err) || job.Attempts >= restoreAttempts
}

// errTemplateGone is a create whose template version is gone.
var errTemplateGone = errors.New("the server's template version no longer exists")

// fail marks the server failed when the job won't run again and the
// server is still in the state the job was for, then returns err. The
// secret of a secretError is kept out of the server's error.
func (s *Service) fail(ctx context.Context, v VM, job jobs.Job, in State, err error) error {
	if _, held := jobs.IsHold(err); held || !lastAttempt(ctx, job, err) {
		return err
	}
	msg := "the provider call failed"
	if jobs.IsTimeout(context.Cause(ctx)) {
		msg = "the attempt timed out"
	} else if perr, ok := errors.AsType[*providers.Error](err); ok {
		msg = perr.Error()
		if se, ok := errors.AsType[*secretError](err); ok {
			msg = redact(msg, se.secret)
		}
	} else {
		for _, known := range []error{errTemplateGone, errStartToken, errStartCert, errOldAgent} {
			if errors.Is(err, known) {
				msg = known.Error()
			}
		}
	}
	if _, ferr := s.setIf(context.WithoutCancel(ctx), v, in, StateFailed, msg); ferr != nil {
		s.log.Error("vms: marking a server failed", "vm", v.ID, "error", ferr.Error())
	}
	return err
}

// setIf moves the server to to when it is in the state in, with the
// activity feed's entry, and reports whether it did.
func (s *Service) setIf(ctx context.Context, v VM, in, to State, errMsg string) (bool, error) {
	moved := false
	err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		moved = false
		cur, err := get(ctx, tx, v.ID)
		if err != nil || cur.State != in {
			return err
		}
		if cur, err = s.setStateTx(ctx, tx, cur, to, errMsg); err != nil {
			return err
		}
		summary := string(to)
		if errMsg != "" {
			summary += ": " + errMsg
		}
		moved = true
		return record(s.entry(ctx, cur, "vm."+string(to), summary))
	})
	return moved && err == nil, err
}

func (s *Service) labels(v VM) map[string]string {
	return map[string]string{LabelInstallation: s.installation, LabelVM: v.ID, LabelTemplate: v.TemplateID,
		LabelTemplateVersion: fmt.Sprint(v.TemplateVersion)}
}

// runCreate provisions the server: it makes a join token, calls the
// provider's create with the user-data, and records the instance. A
// retry first looks for an instance an earlier attempt made, and adopts
// it with the join token it was given.
func (s *Service) runCreate(ctx context.Context, v VM, job jobs.Job) error {
	retry := false
	switch v.State {
	case StatePending:
		moved, err := s.setIf(ctx, v, StatePending, StateProvisioning, "")
		if err != nil {
			return err
		}
		if !moved {
			// Terminated, or otherwise moved on, since the job read it.
			return nil
		}
	case StateProvisioning:
		retry = true
	default:
		// Terminated, or otherwise moved on, before the job ran.
		return nil
	}
	ver, err := s.tpls.Version(ctx, v.TemplateID, v.TemplateVersion)
	if err != nil {
		return s.fail(ctx, v, job, StateProvisioning, jobs.Permanent(jobs.Safe(errTemplateGone)))
	}
	var res providers.CreateResult
	var found bool
	tokenID := ""
	if retry {
		if res, tokenID, found, err = s.adopt(ctx, v); errors.Is(err, errGoneOnce) {
			return err
		} else if err != nil {
			return s.fail(ctx, v, job, StateProvisioning, err)
		}
	}
	if !found {
		if res, tokenID, err = s.create(ctx, v, ver.Settings); err != nil {
			return s.fail(ctx, v, job, StateProvisioning, err)
		}
	}
	return s.provisioned(ctx, v, res, tokenID, found)
}

// create makes the server's instance with a new join token, which
// replaces an earlier attempt's, and returns the token's id. The
// server's bootstrap is forgotten first, and that it restored its sync
// home, so the new instance bootstraps from the start. An earlier
// instance's agent goes on, since a later attempt may still adopt that
// instance if this one's call fails, until the new instance's agent joins
// (instanceJoinedTx) or the new instance is recorded (provisioned): its
// certificates are revoked then.
func (s *Service) create(ctx context.Context, v VM, set config.TemplateSettings) (providers.CreateResult, string, error) {
	if _, err := s.enroll.RevokeTokensFor(ctx, pki.KindVM, v.ID); err != nil {
		return providers.CreateResult{}, "", err
	}
	if err := s.st.Tx(ctx, func(tx *sql.Tx) error { return s.forgetBootstrapTx(ctx, tx, v.ID) }); err != nil {
		return providers.CreateResult{}, "", err
	}
	// The provider makes the server's new volumes first; the create
	// request names every volume it mounts (§7.9).
	if _, err := s.createVolumes(ctx, v, set); err != nil {
		return providers.CreateResult{}, "", err
	}
	vols, err := s.volumeSpecs(ctx, v, set)
	if err != nil {
		return providers.CreateResult{}, "", err
	}
	token, tok, err := s.enroll.CreateToken(ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: v.ID})
	if err != nil {
		return providers.CreateResult{}, "", err
	}
	labels := s.labels(v)
	labels[LabelAttempt] = tok.ID
	req := providers.Request{Mode: providers.ModeCreate, VM: &providers.VM{ID: v.ID, Name: v.Name, Owner: v.OwnerName},
		Template: &providers.Template{ID: v.TemplateID, Version: v.TemplateVersion, Image: set.Image, Size: set.Size,
			Arch: v.Arch, ProviderOptions: set.ProviderOptions},
		Region: v.Region, Labels: labels, UserData: s.userData(v, set, token), Volumes: vols}
	resp, err := s.call(ctx, v, req, token)
	if err != nil {
		return providers.CreateResult{}, "", &secretError{err: err, secret: token}
	}
	var res providers.CreateResult
	// The Service checked the result's shape.
	_ = resp.Decode(&res)
	s.setRate(ctx, v.ID, resp)
	s.setVolumeRates(ctx, v.ID, resp)
	return res, tok.ID, nil
}

// forgetBootstrapTx forgets the server's bootstrap, and that it restored
// its sync home: they are an earlier instance's.
func (s *Service) forgetBootstrapTx(ctx context.Context, tx *sql.Tx, id string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE vms SET bootstrapped_at = NULL, home_seeded_at = NULL, bootstrap_run = NULL, bootstrap_steps = NULL,
		bootstrap_token = NULL, bootstrap_lines = 0 WHERE id = ?`, id); err != nil {
		return err
	}
	return s.forgetRestoreTx(ctx, tx, id)
}

// instanceJoinedTx forgets, as the agent of a server that is provisioning
// joins, what an earlier attempt's instance did since the create forgot it:
// each attempt's join token is used once, so the agent is a new
// instance's, and the earlier one's certificates were revoked just now.
// The new instance bootstraps from the start whether the create then
// records it or a later attempt finds it. A server that joins again after
// a start keeps what it has.
func (s *Service) instanceJoinedTx(ctx context.Context, tx *sql.Tx, id string) error {
	var provisioning bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM vms WHERE id = ? AND state = ?)`, id, StateProvisioning).
		Scan(&provisioning); err != nil || !provisioning {
		return err
	}
	return s.forgetBootstrapTx(ctx, tx, id)
}

// userData is the server's user-data (§7.4.2) with the join token.
func (s *Service) userData(v VM, set config.TemplateSettings, token string) string {
	c := s.cfg()
	return UserData(UserDataInput{AgentURL: c.Server.AgentEndpoint().String(), CAPEM: s.enroll.CAPEM(),
		JoinToken: token, Install: set.AgentInstall, PublicURL: c.Server.PublicURL, Arch: v.Arch})
}

// secretError is an error whose text may hold secret, which the server's
// error leaves out.
type secretError struct {
	err    error
	secret string
}

func (e *secretError) Error() string { return redact(e.err.Error(), e.secret) }
func (e *secretError) Unwrap() error { return e.err }

// errSeveral is a create retry that finds more than one instance for the
// server: which to keep is for terminate, which destroys them all.
var errSeveral = jobs.Safe(errors.New("the provider lists several instances for the server; terminate it to destroy them"))

// errOldAgent is a create retry that finds an instance whose agent can't
// be the server's any more: a later attempt revoked its join token before
// it joined, or the token or its certificate ran out. No retry changes
// that.
var errOldAgent = jobs.Permanent(jobs.Safe(errors.New("an earlier attempt's instance was found, but its agent can no longer join: " +
	"its join token and certificate were revoked or ran out")))

// errGoneOnce has a create retry look again in a while, without counting the
// attempt.
var errGoneOnce = jobs.Defer("the provider lists an instance for the server, but says it is gone; looking again")

// adopt returns the instance an earlier attempt made for the server, with
// the addresses status reports: the one the server records, else the one
// list finds by its labels (§7.1.4). A provider without list has none to
// find, and several fail the attempt. One that is gone is none, but one list
// shows as live has to be gone twice in a row (errGoneOnce). It returns the id of the join token
// of the attempt that made the instance too, "" when the instance doesn't
// say or names none of the server's.
func (s *Service) adopt(ctx context.Context, v VM) (providers.CreateResult, string, bool, error) {
	id, attempt, tokenID := v.InstanceID, "", ""
	if id == "" {
		found, labels, err := s.findInstances(ctx, v)
		if err != nil {
			return providers.CreateResult{}, "", false, err
		}
		// A create that failed before it had an instance may be listed
		// without an id: the next one finishes it.
		var ids, attempts []string
		for i, id := range found {
			if id != "" {
				ids, attempts = append(ids, id), append(attempts, labels[i])
			}
		}
		if len(ids) == 0 {
			s.goneOnce.Delete(v.ID)
			return providers.CreateResult{}, "", false, nil
		}
		if len(ids) > 1 {
			s.event(ctx, v.ID, "error", "the provider lists instances "+strings.Join(ids, ", ")+" for the server")
			return providers.CreateResult{}, "", false, errSeveral
		}
		id, attempt = ids[0], attempts[0]
	}
	resp, err := s.call(ctx, v, providers.Request{Mode: providers.ModeStatus, InstanceID: id, Region: v.Region}, "")
	if err != nil {
		return providers.CreateResult{}, "", false, err
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	if st.State == providers.StateGone {
		// list has just shown one it found as live: one of the two may
		// lag, and a second instance is worse than a wait.
		if v.InstanceID == "" {
			if before, _ := s.goneOnce.Swap(v.ID, id); before != id {
				return providers.CreateResult{}, "", false, errGoneOnce
			}
		}
		s.goneOnce.Delete(v.ID)
		return providers.CreateResult{}, "", false, nil
	}
	s.goneOnce.Delete(v.ID)
	made, works, err := s.enroll.ServerToken(ctx, v.ID, attempt)
	switch {
	case err != nil:
		return providers.CreateResult{}, "", false, err
	case made && !works:
		return providers.CreateResult{}, "", false, errOldAgent
	case made:
		tokenID = attempt
	}
	return providers.CreateResult{InstanceID: id, Addresses: st.Addresses}, tokenID, true, nil
}

// findInstances returns the ids of the server's live instances that list
// finds by its labels, each with the attempt it says made it; none with a
// provider without list. What a create left that failed before it had an
// instance has an empty id: a destroy without one ends it.
func (s *Service) findInstances(ctx context.Context, v VM) (ids, attempts []string, err error) {
	labels := map[string]string{LabelInstallation: s.installation, LabelVM: v.ID}
	resp, err := s.callOn(ctx, v, "", providers.Request{Mode: providers.ModeList, Region: v.Region, Labels: labels}, "", nil)
	if errors.Is(err, providers.ErrUnsupported) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	var list providers.ListResult
	_ = resp.Decode(&list)
	for _, in := range list.Instances {
		if in.State != providers.StateGone && in.Labels[LabelVM] == v.ID && in.Labels[LabelInstallation] == s.installation &&
			!slices.Contains(ids, in.InstanceID) {
			ids, attempts = append(ids, in.InstanceID), append(attempts, in.Labels[LabelAttempt])
		}
	}
	return ids, attempts, nil
}

// provisioned records the server's instance and moves it on from
// provisioning: to running when its agent bootstrapped it while the
// create ran, else to bootstrapping. tokenID is the join token of the
// attempt that made the instance, "" when it isn't known, and adopted is
// set when that was an earlier one.
func (s *Service) provisioned(ctx context.Context, v VM, res providers.CreateResult, tokenID string, adopted bool) error {
	addrs, _ := json.Marshal(res.Addresses)
	wctx := context.WithoutCancel(ctx)
	notify := func() {}
	err := s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		// The instance is recorded whatever the state, so a terminate
		// that came meanwhile destroys it.
		if _, err := tx.ExecContext(wctx, `UPDATE vms SET instance_id = ?, addresses = ?, updated_at = ? WHERE id = ?`,
			res.InstanceID, string(addrs), s.clock.Now().UTC(), v.ID); err != nil {
			return err
		}
		// The instance replaces any another attempt made: that one's agent
		// is no longer the server's, and a bootstrap it ran while the create
		// did, after the create forgot the earlier one, isn't this
		// instance's.
		if tokenID != "" {
			reset, err := tx.ExecContext(wctx, `UPDATE vms SET bootstrap_run = NULL, bootstrap_steps = NULL, bootstrap_token = NULL,
				bootstrap_lines = 0, bootstrapped_at = NULL, home_seeded_at = NULL WHERE id = ? AND (bootstrap_token IS NULL OR bootstrap_token != ?)`,
				v.ID, tokenID)
			if err != nil {
				return err
			}
			if n, _ := reset.RowsAffected(); n > 0 {
				// Nor is a restore of the sync home it finished.
				if err := s.forgetRestoreTx(wctx, tx, v.ID); err != nil {
					return err
				}
			}
			if notify, err = s.enroll.RevokeReplacedTx(wctx, tx, v.ID, tokenID); err != nil {
				return err
			}
		}
		detail := "instance " + res.InstanceID + " created"
		if adopted {
			detail = "instance " + res.InstanceID + " found, made by an earlier attempt"
		}
		if err := s.eventTx(wctx, tx, v.ID, "provision", detail); err != nil {
			return err
		}
		cur, err := get(wctx, tx, v.ID)
		if err != nil || cur.State != StateProvisioning {
			return err
		}
		var bootstrapped bool
		if err := tx.QueryRowContext(wctx, `SELECT bootstrapped_at IS NOT NULL FROM vms WHERE id = ?`, v.ID).
			Scan(&bootstrapped); err != nil {
			return err
		}
		to := StateBootstrapping
		if bootstrapped {
			to = StateRunning
		}
		if cur, err = s.setStateTx(wctx, tx, cur, to, ""); err != nil {
			return err
		}
		return record(s.entry(wctx, cur, "vm."+string(to), string(to)))
	})
	if err != nil {
		return err
	}
	notify()
	return nil
}

// runStart powers the stopped server on, with user-data holding a fresh
// join token (§7.4.5): an agent whose certificate expired while the
// server was stopped joins again with it. The server's earlier unused
// tokens are revoked first, so only the newest one works; an agent whose
// certificate is still valid keeps it, and the token goes unused until
// the server is running again (Bootstrapped revokes it then).
func (s *Service) runStart(ctx context.Context, v VM, job jobs.Job) error {
	if v.State != StateBootstrapping {
		return nil
	}
	ver, err := s.tpls.Version(ctx, v.TemplateID, v.TemplateVersion)
	if err != nil {
		return s.fail(ctx, v, job, StateBootstrapping, jobs.Permanent(jobs.Safe(errTemplateGone)))
	}
	// A claimed server stopped before its claim job ran gets its volumes
	// attached to the stopped instance first (§7.5).
	if ok, err := s.finishClaim(audit.WithActor(ctx, audit.System), v); errors.Is(err, errClaimBusy) {
		return err
	} else if err != nil {
		return s.fail(ctx, v, job, StateBootstrapping, err)
	} else if !ok {
		return nil
	}
	if _, err := s.enroll.RevokeTokensFor(ctx, pki.KindVM, v.ID); err != nil {
		return s.fail(ctx, v, job, StateBootstrapping, fmt.Errorf("%w: %w", errStartToken, err))
	}
	token, _, err := s.enroll.CreateToken(ctx, enroll.NewToken{Kind: pki.KindVM, TargetID: v.ID})
	if err != nil {
		return s.fail(ctx, v, job, StateBootstrapping, fmt.Errorf("%w: %w", errStartToken, err))
	}
	req := providers.Request{Mode: providers.ModeStart, InstanceID: v.InstanceID, Region: v.Region,
		UserData: s.userData(v, ver.Settings, token)}
	resp, err := s.call(ctx, v, req, token)
	if err != nil {
		return s.fail(ctx, v, job, StateBootstrapping, &secretError{err: err, secret: token})
	}
	s.event(ctx, v.ID, "start", "instance started")
	s.setRate(ctx, v.ID, resp)
	var res providers.StartResult
	// The Service checked the result's shape.
	_ = resp.Decode(&res)
	wctx := context.WithoutCancel(ctx)
	if !res.UserDataDelivered {
		if err := s.failUnjoinable(wctx, v); err != nil {
			return s.fail(wctx, v, job, StateBootstrapping, fmt.Errorf("%w: %w", errStartCert, err))
		}
	}
	return s.stopAgain(wctx, v.ID)
}

// Errors of a start's own steps, which a last attempt's failure names in
// the server's error.
var (
	errStartToken = errors.New("the start couldn't make the server's join token")
	errStartCert  = errors.New("the start couldn't check the agent's certificate")
)

// errCantRejoin is the error of a started server whose agent can't
// connect: it has no valid certificate (one that expired while the server
// was stopped, was revoked, or was never issued), and the provider didn't
// deliver the start's join token.
const errCantRejoin = "the agent has no valid certificate and its provider can't deliver a new join token on start; " +
	"terminate the server and create it again"

// failUnjoinable fails a started server whose provider didn't deliver
// the start's user-data when its agent holds no certificate valid for the
// next enroll.TokenTTL either, since nothing lets the agent connect
// (§7.4.5); the margin covers one that would expire as the agent boots.
func (s *Service) failUnjoinable(ctx context.Context, v VM) error {
	ok, err := s.enroll.HasValidCert(ctx, pki.Identity{Kind: pki.KindVM, ID: v.ID}, enroll.TokenTTL)
	if err != nil || ok {
		return err
	}
	_, err = s.setIf(ctx, v, StateBootstrapping, StateFailed, errCantRejoin)
	return err
}

// stopAgain stops the server again when a stop came while it started: a
// stop whose call ran before the start's would leave it running.
func (s *Service) stopAgain(ctx context.Context, id string) error {
	_, err := s.transition(ctx, id, []State{StateStopping, StateStopped}, StateStopping, "", func(tx *sql.Tx, v VM) error {
		if err := s.eventTx(ctx, tx, id, "start", "stopped while it started; stopping it again"); err != nil {
			return err
		}
		var job jobs.Job
		return s.enqueue(ctx, KindStop, &job)(tx, v)
	})
	if errors.Is(err, ErrState) {
		return nil
	}
	return err
}

// runStop powers the server off. A sync home's lease holder pushes its
// home first (§7.9.5), tried with the job's retries; after the last, the
// stop goes on and the server keeps the lease until a later push
// succeeds.
func (s *Service) runStop(ctx context.Context, v VM, job jobs.Job) error {
	if v.State != StateStopping {
		return nil
	}
	must, err := s.needsFinalPush(ctx, v)
	if err != nil {
		return s.fail(ctx, v, job, StateStopping, err)
	}
	// A network home is unmounted first (§7.9.6); it never holds the stop.
	s.unmountHome(ctx, v, UnmountTimeout)
	var pushErr error
	if must {
		if pushErr = s.finalPush(ctx, v); pushErr != nil {
			s.event(ctx, v.ID, "sync", "the home's final push failed: "+Printable(pushErr.Error(), 512))
			if !lastAttempt(ctx, job, pushErr) {
				return jobs.Safe(fmt.Errorf("the home's final push failed: %w", pushErr))
			}
			if err := s.holdUnpushed(ctx, v, pushErr); err != nil {
				return s.fail(ctx, v, job, StateStopping, err)
			}
		}
	}
	_, err = s.call(ctx, v, providers.Request{Mode: providers.ModeStop, InstanceID: v.InstanceID, Region: v.Region}, "")
	if err != nil {
		return s.fail(ctx, v, job, StateStopping, err)
	}
	moved, err := s.setIf(context.WithoutCancel(ctx), v, StateStopping, StateStopped, "")
	if must || moved {
		s.afterStop(ctx, v, pushErr)
	}
	return err
}

// destroy destroys one of the server's instances and checks it is gone.
func (s *Service) destroy(ctx context.Context, v VM, id string) error {
	base := providers.Request{InstanceID: id, Region: v.Region}
	req := base
	req.Mode = providers.ModeDestroy
	if _, err := s.call(ctx, v, req, ""); err != nil {
		return err
	}
	req = base
	req.Mode = providers.ModeStatus
	resp, err := s.call(ctx, v, req, "")
	if err != nil {
		return err
	}
	var st providers.StatusResult
	_ = resp.Decode(&st)
	if st.State != providers.StateGone {
		s.event(ctx, v.ID, "terminate", "the provider still reports "+instanceName(id)+" as "+st.State)
		return errStillThere
	}
	s.event(ctx, v.ID, "terminate", instanceName(id)+" destroyed")
	return nil
}

// instanceName names an instance in the progress log, or what a create
// that failed before it had one left.
func instanceName(id string) string {
	if id == "" {
		return "what an unfinished create left"
	}
	return "instance " + id
}

// errStillThere is a terminate whose instance the provider still
// reports, tried again later.
var errStillThere = jobs.Safe(errors.New("the provider still reports the instance; checking again later"))

// holdState holds the server's provider state, so that no call for it saves
// it again, for a job that destroyed its instance. The job deletes it with
// drop in the transaction that records the end: should that fail, or a
// terminate be forced, the next attempt needs it. drop deletes what the
// provider that was called has. A database provider that a declared one of
// the same name hides wasn't, and its state may be all that leads to the
// instance.
func (s *Service) holdState(ctx context.Context, v VM) (drop func(context.Context, *sql.Tx) error, unlock func(), err error) {
	name, err := s.providerName(ctx, v)
	if err != nil {
		return nil, nil, err
	}
	id, err := s.provs.ID(ctx, name)
	if err != nil {
		return nil, nil, err
	}
	unlock, err = s.provs.LockState(ctx, name, resource(v))
	return func(ctx context.Context, tx *sql.Tx) error { return s.provs.DeleteStateTx(ctx, tx, id, resource(v)) }, unlock, err
}

// runTerminate destroys the instance and checks it is gone (§7.4.5),
// waiting for the server's other jobs to finish first. It retries until
// it succeeds.
func (s *Service) runTerminate(ctx context.Context, v VM, job jobs.Job) error {
	if v.State != StateTerminating {
		return nil
	}
	// A network home is unmounted first, by the job's first attempt and
	// within UnmountTimeout of the terminate (§7.9.6): its agent kept its
	// certificate for it. A removed server's agent didn't.
	if job.Attempts <= 1 && !v.Removing() {
		s.unmountHome(ctx, v, UnmountTimeout-s.clock.Since(job.CreatedAt))
	}
	// A sync home's holder pushes first, with its agent's certificate.
	must, err := s.needsFinalPush(ctx, v)
	if err != nil {
		return err
	}
	// Terminate revoked them too, but for a sync home's holder or a
	// network home's agent; this covers those and a failure there.
	if !must {
		if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
			return err
		}
	}
	if err := s.cancelPending(ctx, v.ID, job.ID); err != nil {
		return err
	}
	// A running create isn't cancelled, so it records the instance it
	// makes; the row is read again once nothing else runs for it.
	if active, err := s.queue.ActiveForVM(ctx, v.ID); err != nil {
		return err
	} else if len(active) > 1 {
		return jobs.Defer("waiting for the server's other jobs to finish")
	}
	v, err = s.Get(ctx, v.ID)
	if err != nil {
		return err
	}
	if must, err = s.needsFinalPush(ctx, v); err != nil {
		return err
	} else if must {
		if done, err := s.terminatePush(ctx, v, jobs.Defer); !done || err != nil {
			return err
		}
		// The push done, the agent's certificate goes too.
		if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
			return err
		}
	}
	// Nothing is left to push: what the provider takes from here isn't the
	// owner's to pay.
	if err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		return s.accrueTx(ctx, tx, v.ID, StateTerminated, s.clock.Now().UTC())
	}); err != nil {
		return err
	}
	// Every live instance list finds is destroyed besides the recorded
	// one: a create that failed may have made one all the same. A removed
	// server's is only looked for.
	reason := "terminate"
	if v.Removing() {
		reason = "remove"
		err = s.removedGone(ctx, v)
	} else {
		_, err = s.destroyAll(ctx, v, true)
	}
	if err != nil {
		if s.forced(ctx, v) {
			// The next attempt mustn't wait for the removal's backoff.
			return errForced
		}
		return err
	}
	drop, unlock, err := s.holdState(ctx, v)
	if err != nil {
		return err
	}
	defer unlock()
	if _, _, err := s.enroll.RevokeServer(ctx, v.ID); err != nil {
		return err
	}
	wctx := context.WithoutCancel(ctx)
	return s.feed.Tx(wctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		cur, err := get(wctx, tx, v.ID)
		if err != nil || cur.State != StateTerminating {
			return err
		}
		if v.Removing() && !cur.Removing() {
			return errForced
		}
		if err := drop(wctx, tx); err != nil {
			return err
		}
		if err := s.releaseVolumesTx(wctx, tx, cur, reason); err != nil {
			return err
		}
		if err := s.releaseLeaseTx(wctx, tx, cur, "home.lease_release", reason); err != nil {
			return err
		}
		if cur, err = s.setStateTx(wctx, tx, cur, StateTerminated, cur.Error); err != nil {
			return err
		}
		return record(s.entry(wctx, cur, "vm."+string(StateTerminated), string(StateTerminated)))
	})
}
