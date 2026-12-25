package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/dotfiles"
)

// Dotfiles, the repository a server is created with, and its
// devcontainer (§7.20). The three are the owner's own: the agent runs
// them as the owner, after the server's secrets and home files are in
// place, once each, and a failure of theirs never fails the server. It
// is shown in the progress log, and the run goes on.
const (
	// StepDotfiles runs the owner's dotfiles and setup script in a new
	// home (§7.20.1).
	StepDotfiles = "dotfiles"
	// StepRepo clones the repository the server was created with.
	StepRepo = "repo"
	// StepDevcontainer builds and starts the repository's devcontainer
	// (§7.20.3), on a template that supports them.
	StepDevcontainer = "devcontainer"
)

// The agent's limits on the owner's steps, which it tries once.
const (
	dotfilesStepTimeout     = 10 * time.Minute
	repoStepTimeout         = 15 * time.Minute
	devcontainerStepTimeout = 30 * time.Minute
)

// OwnerStepTime is the agent's limit on one of the owner's own steps,
// 0 for another step. The agent tries each once, so there is no retry
// or backoff to count on top.
func OwnerStepTime(step string) time.Duration {
	switch step {
	case StepDotfiles:
		return dotfilesStepTimeout
	case StepRepo:
		return repoStepTimeout
	case StepDevcontainer:
		return devcontainerStepTimeout
	}
	return 0
}

// ownerStepsTime is how long the owner's steps among a run's steps may
// take, which the bootstrap deadline counts on top of the template's.
func ownerStepsTime(steps []string) time.Duration {
	var d time.Duration
	for _, step := range steps {
		d += OwnerStepTime(step)
	}
	return d
}

// DotfilesSource is where users' dotfiles settings come from
// (internal/dotfiles).
type DotfilesSource interface {
	// Get returns a user's settings, the zero value for none.
	Get(ctx context.Context, userID string) (dotfiles.Settings, error)
}

// DotfilesPlan is how the dotfiles step runs.
type DotfilesPlan struct {
	// OnlyIfNew runs them only when the run found the home new, as
	// HomeSeedPlan.OnlyIfNew.
	OnlyIfNew bool
}

// RepoPlan is the repository the repo step clones.
type RepoPlan struct {
	URL    string
	Branch string
	// Dir is the folder it is cloned into: in the data volume, or the
	// owner's home without one, named as the repository.
	Dir string
}

// dotfilesPlan says whether the server's run runs its owner's dotfiles:
// when they have any and the home is new for them, or still waits for
// them from a run of another server on it (home_dotfiles_pending), in
// which case the step runs whatever this server finds. A home that
// waits is the server's own kind of home: a sync home for a server with
// one, and the template's network home for a server with that. kind is
// the run's: "sync", "network" or "" for any other home. A job's server
// never runs them (§7.31): a job is the command it was given, on the
// template as it is.
func (s *Service) dotfilesPlan(ctx context.Context, id, ownerID string, h newHome, job bool, kind string) (*DotfilesPlan, error) {
	if s.dotfiles == nil || job {
		return nil, nil
	}
	var waits bool
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM home_dotfiles_pending p WHERE p.user_id = v.owner_id
		AND p.home = CASE ? WHEN 'sync' THEN 'sync' WHEN 'network' THEN 'network:' || v.template_id END)
		FROM vms v WHERE v.id = ? AND v.sync_role != ?`, kind, id, SyncReader).Scan(&waits)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if !h.isNew && !waits {
		return nil, nil
	}
	d, err := s.dotfiles.Get(ctx, ownerID)
	if err != nil || d.Empty() {
		return nil, err
	}
	return &DotfilesPlan{OnlyIfNew: h.ask && !waits}, nil
}

// pendingHome is the key of the home in home_dotfiles_pending a run
// with the steps is on: the owner's sync home or their network home on
// the template, "" for a home that is a server's or a volume's, whose
// own rows say whether it is new.
func pendingHome(steps []string, templateID string) string {
	switch {
	case slices.Contains(steps, StepSyncRestore):
		return "sync"
	case slices.Contains(steps, StepNetworkMount):
		return "network:" + templateID
	}
	return ""
}

// dotfilesPendingTx takes what a step's success says of the owner's
// dotfiles. A sync restore or network mount that found the home new, in
// a run that has dotfiles to run, leaves the home waiting for them, on
// the home itself: the next server on it runs them if this run doesn't.
// The dotfiles step ends the wait, unless it couldn't read the owner's
// settings, which leaves the home new for the server's next run too. A
// sync reader's home and a temporary local home aren't the home.
func (s *Service) dotfilesPendingTx(ctx context.Context, tx *sql.Tx, id string, steps []string, r StepReport) error {
	if r.Step != StepDotfiles && (!r.DotfilesPending || !slices.Contains(steps, StepDotfiles)) {
		return nil
	}
	var owner, tpl, mode, role string
	if err := tx.QueryRowContext(ctx, `SELECT coalesce(owner_id, ''), template_id, home_mode, sync_role FROM vms WHERE id = ?`, id).
		Scan(&owner, &tpl, &mode, &role); err != nil {
		return err
	}
	if r.Step == StepDotfiles {
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET dotfiles_pending = ? WHERE id = ?`, r.DotfilesPending, id); err != nil {
			return err
		}
	}
	home := pendingHome(steps, tpl)
	if home == "" || owner == "" || role == SyncReader || mode == HomeLocal {
		return nil
	}
	if r.DotfilesPending {
		_, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO home_dotfiles_pending (user_id, home, since) VALUES (?, ?, ?)`,
			owner, home, s.clock.Now().UTC())
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM home_dotfiles_pending WHERE user_id = ? AND home = ?`, owner, home)
	return err
}

// repoPlan is where the server's repository is cloned: the data
// volume's mount path (§7.9.4), or the home of login without a data
// volume. Nil for a server without a repository, or one whose URL has
// no name to clone into, which a create refuses.
func repoPlan(repo, branch, login string, vols []PlanVolume) *RepoPlan {
	name := dotfiles.RepoName(repo)
	if repo == "" || name == "" {
		return nil
	}
	dir := "/home/" + login
	for _, v := range vols {
		if v.Kind == VolumeData {
			dir = v.MountPath
		}
	}
	return &RepoPlan{URL: repo, Branch: branch, Dir: dir + "/" + name}
}

// ErrRepoNeedsSession means a create with an API token named a
// repository on a template with devcontainers on: the repository's
// devcontainer configuration runs code as the owner, so a person at a
// browser asks for it.
var ErrRepoNeedsSession = errors.New("vms: a repository on a template with devcontainers needs a browser session")

// checkRepo validates a create's repository and branch.
func checkRepo(req CreateRequest) error {
	if req.Repo == "" {
		if req.Branch != "" {
			return &InvalidError{Field: "branch", Problem: "needs a repo: it is the branch of the repository to check out"}
		}
		return nil
	}
	if p := dotfiles.RepoProblem(req.Repo); p != "" {
		return &InvalidError{Field: "repo", Problem: p}
	}
	if req.Branch != "" {
		if p := dotfiles.BranchProblem(req.Branch); p != "" {
			return &InvalidError{Field: "branch", Problem: p}
		}
	}
	return nil
}

// setRepoTx records the repository a create gave on its server.
func setRepoTx(ctx context.Context, tx *sql.Tx, v *VM, req CreateRequest) error {
	v.Repo, v.Branch = req.Repo, req.Branch
	if req.Repo == "" {
		return nil
	}
	_, err := tx.ExecContext(ctx, `UPDATE vms SET repo = ?, repo_branch = ? WHERE id = ?`, req.Repo, req.Branch, v.ID)
	return err
}

// withRepo adds a create's repository and branch to its audit details.
func withRepo(details map[string]any, req CreateRequest) map[string]any {
	if req.Repo != "" {
		details["repo"] = req.Repo
	}
	if req.Branch != "" {
		details["branch"] = req.Branch
	}
	return details
}

// Dotfiles returns the dotfiles settings of the server's owner, for its
// agent (§7.20.1). A server that's terminated, has no owner or doesn't
// exist answers ErrUnknown.
func (s *Service) Dotfiles(ctx context.Context, id string) (dotfiles.Settings, error) {
	var ownerID string
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT coalesce(owner_id, '') FROM vms WHERE id = ? AND state NOT IN (?, ?)`,
		id, StateTerminating, StateTerminated).Scan(&ownerID)
	if errors.Is(err, sql.ErrNoRows) || (err == nil && ownerID == "") {
		return dotfiles.Settings{}, ErrUnknown
	}
	if err != nil {
		return dotfiles.Settings{}, fmt.Errorf("vms: reading %s: %w", id, err)
	}
	if s.dotfiles == nil {
		return dotfiles.Settings{}, nil
	}
	return s.dotfiles.Get(ctx, ownerID)
}

// DotfilesState is what a server's agent answers a DotfilesRunner.
type DotfilesState int

const (
	// DotfilesIdle is the agent's answer to a question: it has no run
	// under way.
	DotfilesIdle DotfilesState = iota
	// DotfilesStarted means the agent started the run.
	DotfilesStarted
	// DotfilesTaken means the agent has a run under way, and started
	// none.
	DotfilesTaken
)

// DotfilesRunner asks a server's agent to start the run of its owner's
// dotfiles with the id (§7.20.1), or, for the id 0, only whether it has
// one under way: a call through the server's tunnel, which answers at
// once. An error that is ErrDotfilesUnanswered means the agent was
// asked and its answer was lost, so the run may have started.
type DotfilesRunner func(ctx context.Context, vmID string, run int64) (AgentAnswer, error)

// AgentAnswer is a server's agent's answer about a run of the owner's
// dotfiles or a refresh of the server's secrets. An agent with none
// under way names the last one it sent the report of, Ended, and how it
// ended, Status, as that report may still be on its way: 0 when it has
// had none since it started.
type AgentAnswer struct {
	State  DotfilesState
	Ended  int64
	Status string
}

// lostEnd is how the run ended that the agent says it doesn't have, and
// what the progress log says of it: as the agent says, when it is the
// last that ended, or else failed, for the reason why.
func (a AgentAnswer) lostEnd(run int64, why string) (status, detail string) {
	if a.Ended != run || (a.Status != StatusSucceeded && a.Status != StatusFailed) {
		return StatusFailed, why
	}
	return a.Status, "it " + a.Status + ", as the server's agent says; its report didn't arrive"
}

// agentReason is why an agent took no run, made safe to show and to
// store: the agent wrote it.
func agentReason(err error) string {
	return strings.ReplaceAll(Printable(err.Error(), MaxDetail), "\n", " ")
}

// ErrDotfilesUnanswered is a DotfilesRunner's error when the agent took
// the request and its answer didn't come.
var ErrDotfilesUnanswered = errors.New("vms: the agent's answer to the dotfiles run was lost")

// ErrNoDotfilesRun means dotfiles can't be run on a server now: it
// isn't running, or its agent isn't connected.
var ErrNoDotfilesRun = errors.New("vms: the server's agent can't run dotfiles now")

// ErrDotfilesRunning means the server has a dotfiles run under way.
var ErrDotfilesRunning = errors.New("vms: a dotfiles run is under way on the server")

// ErrDotfilesBusy means the user asked for MaxDotfilesRuns runs in the
// last minute.
var ErrDotfilesBusy = errors.New("vms: too many dotfiles runs were asked for")

const (
	// MaxDotfilesRuns is how many dotfiles runs a user may ask for in a
	// minute, over all their servers.
	MaxDotfilesRuns = 6
	// MaxDotfilesLines is how many progress lines one run writes before
	// its end; the rest are dropped.
	MaxDotfilesLines = 16
	// dotfilesRunStale is how long after it was asked a run that never
	// reported its end is taken for over: the agent's limit and a
	// margin.
	dotfilesRunStale = dotfilesStepTimeout + 2*time.Minute
)

// runLimiter holds when each user asked for a run in the last minute:
// of their dotfiles, or a refresh of their secrets.
type runLimiter struct {
	// limit is how many runs a user may ask for in a minute,
	// MaxDotfilesRuns when zero.
	limit int
	mu    sync.Mutex
	asked map[string][]time.Time
}

// take counts a run the user asks for at now, reporting false when they
// asked for the limit in the minute before.
func (l *runLimiter) take(userID string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.asked == nil {
		l.asked = map[string][]time.Time{}
	}
	for u, times := range l.asked {
		kept := slices.DeleteFunc(times, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
		if len(kept) == 0 {
			delete(l.asked, u)
		} else {
			l.asked[u] = kept
		}
	}
	limit := l.limit
	if limit == 0 {
		limit = MaxDotfilesRuns
	}
	if len(l.asked[userID]) >= limit {
		return false
	}
	l.asked[userID] = append(l.asked[userID], now)
	return true
}

// DotfilesRun is a run of an owner's dotfiles that was started.
type DotfilesRun struct {
	// EventID is the progress line that records the request: the run's
	// lines are the dotfiles step lines after it.
	EventID int64
}

// RunDotfiles starts a run of the running server's owner's dotfiles
// (§7.20.1) and returns at once: the agent runs them on its own, and
// its reports become dotfiles step lines in the server's progress log
// (ReportDotfiles). The request is audited (dotfiles.run) and written
// to the log before the agent is asked. A server that isn't running, or
// whose agent can't be reached, answers ErrNoDotfilesRun; one with a
// run under way, ErrDotfilesRunning; and an owner who asked for too
// many, ErrDotfilesBusy. The run's id is its first line's, which the
// agent's reports of it carry. A run the log has under way that the
// agent says it doesn't have, as after the agent started again, is
// ended first. When the agent's answer is lost the run stays under way,
// so that its reports are taken if it started, until it is stale.
func (s *Service) RunDotfiles(ctx context.Context, id string) (DotfilesRun, error) {
	v, err := s.Get(ctx, id)
	if err != nil {
		return DotfilesRun{}, err
	}
	if v.State != StateRunning || s.dotRun == nil {
		return DotfilesRun{}, ErrNoDotfilesRun
	}
	now := s.clock.Now().UTC()
	if !s.dotRuns.take(v.OwnerID, now) {
		return DotfilesRun{}, ErrDotfilesBusy
	}
	if err := s.endLostDotfiles(ctx, id, now); err != nil {
		return DotfilesRun{}, err
	}
	var run DotfilesRun
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		run = DotfilesRun{}
		var at sql.NullTime
		var state State
		if err := tx.QueryRowContext(ctx, `SELECT state, dotfiles_run_at FROM vms WHERE id = ?`, id).Scan(&state, &at); err != nil {
			return err
		}
		if state != StateRunning {
			return ErrNoDotfilesRun
		}
		if at.Valid && now.Sub(at.Time) < dotfilesRunStale {
			return ErrDotfilesRunning
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "dotfiles.run", Target: target(v),
			Details: map[string]any{"status": "requested"}}); err != nil {
			return err
		}
		e, err := s.addLineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepDotfiles, Status: StatusStarted,
			Detail: "the owner asked to run their dotfiles again"})
		if err != nil {
			return err
		}
		run.EventID = e.ID
		_, err = tx.ExecContext(ctx, `UPDATE vms SET dotfiles_run_at = ?, dotfiles_run_id = ?, dotfiles_run_lines = 0 WHERE id = ?`, now, e.ID, id)
		return err
	})
	if err != nil {
		return DotfilesRun{}, err
	}
	ans, err := s.dotRun(ctx, id, run.EventID)
	switch {
	case err == nil && ans.State == DotfilesStarted:
		return run, nil
	case errors.Is(err, ErrDotfilesUnanswered):
		// It may run: its reports say, or the stale window ends it.
		s.log.Warn("vms: the agent's answer to a dotfiles run was lost", "vm", id, "error", agentReason(err))
		return run, nil
	}
	// The agent took no run: the log says so, and the server is free
	// for another.
	why, out := "the server's agent has a dotfiles run under way", ErrDotfilesRunning
	if err != nil {
		reason := agentReason(err)
		s.log.Warn("vms: starting a dotfiles run failed", "vm", id, "error", reason)
		why, out = "the server's agent couldn't be asked: "+reason, fmt.Errorf("%w: %s", ErrNoDotfilesRun, reason)
	}
	if err := s.endDotfiles(context.WithoutCancel(ctx), id, run.EventID, StatusFailed, why); err != nil {
		return DotfilesRun{}, err
	}
	return DotfilesRun{}, out
}

// endLostDotfiles ends the run the server has under way when its agent
// says it has none, as an agent that started again does: the run ended
// without its report. An agent that can't be asked, or that has one,
// leaves it.
func (s *Service) endLostDotfiles(ctx context.Context, id string, now time.Time) error {
	var at sql.NullTime
	var run int64
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT dotfiles_run_at, dotfiles_run_id FROM vms WHERE id = ?`, id).Scan(&at, &run)
	if err != nil || !at.Valid || now.Sub(at.Time) >= dotfilesRunStale {
		return err
	}
	ans, err := s.dotRun(ctx, id, 0)
	if err != nil || ans.State != DotfilesIdle {
		return nil
	}
	status, detail := ans.lostEnd(run, "the run ended without a report, as when the server's agent started again")
	return s.endDotfiles(ctx, id, run, status, detail)
}

// endDotfiles ends the run with the id, which the agent never took or
// no longer has, with a line of the status.
func (s *Service) endDotfiles(ctx context.Context, id string, run int64, status, why string) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE vms SET dotfiles_run_at = NULL WHERE id = ? AND dotfiles_run_at IS NOT NULL AND dotfiles_run_id = ?`, id, run)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepDotfiles, Status: status, Detail: Printable(why, MaxDetail)})
	})
}

// DotfilesReport is the agent's report on a run of the owner's dotfiles
// the control server asked for: a command about to run (started), or
// the run's end (succeeded or failed) with what ran or failed and the
// end of the output.
type DotfilesReport struct {
	// Run is the run's id, DotfilesRun.EventID.
	Run    int64
	Status string
	Detail string
}

// ReportDotfiles adds the report to the server's progress log as a
// dotfiles step line, its detail made printable and cut to its last
// MaxDetail bytes, and ends the run on succeeded or failed. A report
// for a server without a run under way, or of another run than the one
// it has, is dropped, and so is a started line past the run's
// MaxDotfilesLines. Another status is ErrBadReport.
func (s *Service) ReportDotfiles(ctx context.Context, id string, r DotfilesReport) error {
	if r.Status != StatusStarted && r.Status != StatusSucceeded && r.Status != StatusFailed {
		return ErrBadReport
	}
	detail := Printable(r.Detail, MaxDetail)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		var at sql.NullTime
		var lines int
		var run int64
		err := tx.QueryRowContext(ctx, `SELECT dotfiles_run_at, dotfiles_run_lines, dotfiles_run_id FROM vms WHERE id = ?`, id).
			Scan(&at, &lines, &run)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && (!at.Valid || run != r.Run)) {
			return nil
		}
		if err != nil {
			return err
		}
		if r.Status == StatusStarted {
			if lines >= MaxDotfilesLines {
				return nil
			}
			if _, err := tx.ExecContext(ctx, `UPDATE vms SET dotfiles_run_lines = dotfiles_run_lines + 1 WHERE id = ?`, id); err != nil {
				return err
			}
		} else if _, err := tx.ExecContext(ctx, `UPDATE vms SET dotfiles_run_at = NULL WHERE id = ?`, id); err != nil {
			return err
		}
		return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepDotfiles, Status: r.Status, Detail: detail})
	})
}
