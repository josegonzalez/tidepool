package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/loginshell"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/secrets"
)

// Bootstrap steps (§7.4.1), in the order the agent runs them: the home
// and data volumes the provider mounted are given to the owner (only
// when the server has volumes, on every run so a start remounts them),
// sshd trusts Tidepool's SSH CA, the template's setup script runs as
// root before the user exists (§7.20.2), a network home is mounted
// (§7.9.6, StepNetworkMount in networkhome.go, only for a network home),
// the owner's account is made, and a sync home is restored into it
// (§7.9.5, StepSyncRestore in sync.go), only for a sync home server, the
// server's secrets are fetched (§7.19, StepSecrets in secrets.go), a
// new home is seeded (§7.9.2.1, homeseed.go), the owner's dotfiles run
// in a new home, the repository the server was created with is cloned,
// and its devcontainer is built (§7.20, repo.go).
const (
	StepMounts      = "mounts"
	StepSSHD        = "sshd"
	StepSetupScript = "setup_script"
	StepAccount     = "account"
)

// Steps lists the steps in order.
var Steps = []string{StepMounts, StepSSHD, StepSetupScript, StepNetworkMount, StepAccount, StepSyncRestore, StepSecrets, StepHomeSeed,
	StepDotfiles, StepRepo, StepDevcontainer}

// A step's statuses in the progress log.
const (
	StatusStarted   = "started"
	StatusSucceeded = "succeeded"
	StatusRetrying  = "retrying"
	StatusFailed    = "failed"
)

// Statuses lists the statuses.
var Statuses = []string{StatusStarted, StatusSucceeded, StatusRetrying, StatusFailed}

// Limits on what the agent reports.
const (
	// MaxDetail is the most of a step's detail, such as the end of a
	// script's output, the progress log keeps: the end of it.
	MaxDetail = 4 << 10
	// MaxRunLines is how many lines one bootstrap run may add to the
	// progress log; the rest are dropped.
	MaxRunLines = 100
	// maxError is the most of a failed step's error the server's error
	// keeps.
	maxError = 256
	// HeartbeatInterval is how often the agent sends a heartbeat
	// (§7.6.3).
	HeartbeatInterval = 30 * time.Second
	// minHeartbeat is the least time between two heartbeats of a server
	// that are recorded; one sooner is dropped.
	minHeartbeat = 10 * time.Second
)

// Event kinds of the progress log the bootstrap writes.
const (
	// EventStep is a step's line, with Step and Status set.
	EventStep = "step"
	// eventBootstrap is a line about the bootstrap as a whole.
	eventBootstrap = "bootstrap"
)

// ErrBadReport means the agent's report breaks the rules: an unknown step
// or status. The tunnel treats it as a protocol violation.
var ErrBadReport = errors.New("vms: the agent's report isn't valid")

// Plan is what a server's agent runs (§7.4.1, §7.6.3).
type Plan struct {
	// Bootstrap is whether the agent bootstraps the server now: it is
	// provisioning or bootstrapping. Run names the bootstrap, which the
	// agent's reports must name.
	Bootstrap bool
	Run       string
	// Steps are the steps to run, in order.
	Steps []string
	// Account is the owner's account.
	Account Account
	// CAKey is the SSH CA's public key, in authorized_keys form.
	CAKey string
	// SetupScript is the template's setup script, run once per server.
	SetupScript string
	// Attempts and Backoff are the template's retries (§7.34.1).
	Attempts int
	Backoff  time.Duration
	// Heartbeat is what the agent's heartbeats report.
	Heartbeat HeartbeatPlan
	// OfflineGrace and OfflineAction are what the agent does when it
	// can't reach the control server (§7.6.6): after the grace, stop
	// powers the server off, and none keeps it running.
	OfflineGrace  time.Duration
	OfflineAction string
	// Recording is the recording policy of the template version the
	// server was made from, which the agent records direct sessions
	// under (§7.12).
	Recording string
	// DirectKeys are the owner's SSH public keys, which log in directly
	// when the template allows direct access (§7.12); none when it
	// doesn't, or the owner is disabled.
	DirectKeys []string
	// OwnerID is the server's owner, whose keys DirectKeys are.
	OwnerID string
	// Volumes are what the mounts step sets up.
	Volumes []PlanVolume
	// Sync is a sync home server's sync settings (§7.9.5), nil for any
	// other.
	Sync *SyncPlan
	// NetworkHome is how the network_mount step mounts a network home
	// (§7.9.6), nil for any other home.
	NetworkHome *NetworkHomePlan
	// HomeSeed is set when the run seeds the owner's home.
	HomeSeed *HomeSeedPlan
	// Secrets is what the secrets step fetches (§7.19), nil when the
	// server has no secret refs. It holds no value.
	Secrets *SecretsPlan
	// Dotfiles is set when the run runs the owner's dotfiles (§7.20.1).
	Dotfiles *DotfilesPlan
	// Repo is the repository the server was created with (§7.20), nil
	// for none, and Devcontainer whether its devcontainer is built.
	Repo         *RepoPlan
	Devcontainer bool
}

// Account is a user's account on a server.
type Account struct {
	Login string
	UID   int
	GID   int
	// Principal is the SSH certificate principal that logs in as Login.
	Principal string
	// Sudo gives the account passwordless sudo.
	Sudo bool
	// Shell is the owner's chosen login shell (§7.9.2), a catalog name
	// users.login_shells still offers, or "" for the image's default.
	Shell string
}

// HeartbeatPlan is what the agent's heartbeats report: the template's
// activity signals (§7.7.1).
type HeartbeatPlan struct {
	Interval   time.Duration
	Signals    []string
	CPUPercent int
	Window     time.Duration
	Processes  []string
}

// Plan returns the plan for the server's agent: its steps, the setup
// script's only when the template has one and the server never
// bootstrapped before. A server that is
// provisioning or bootstrapping gets a bootstrap run, made the first time
// its agent asks and kept until the server leaves those states, so an
// agent that reconnects carries on with the same run. A server that is
// terminating or terminated, or doesn't exist, answers ErrUnknown, and an
// agent another replaced that would begin a run enroll.ErrCertInvalid.
func (s *Service) Plan(ctx context.Context, id, serial string) (Plan, error) {
	var (
		p            Plan
		state        State
		username     string
		uid, gid     int
		tplID        string
		tplVersion   int
		run          sql.NullString
		runSteps     string
		bootstrapped bool
		ownerID      string
		disabled     bool
		pool         string
		hasOwner     bool
		claimPending bool
		homeMode     string
		loginShell   string
		name         string
		bare, isJob  bool
		repo, branch string
	)
	// An unclaimed pool server has no owner (§7.5): its run sets up the
	// server without an account, which a claim's run makes.
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT v.state, coalesce(u.username, ''), coalesce(u.uid, 0), coalesce(u.gid, 0),
		v.template_id, v.template_version, v.bootstrap_run, coalesce(v.bootstrap_steps, ''), v.bootstrapped_at IS NOT NULL,
		v.owner_id, coalesce(u.disabled_at IS NOT NULL, 0), coalesce(v.pool_state, ''), u.id IS NOT NULL, v.claim_pending != 0, v.home_mode, coalesce(u.login_shell, ''), v.name, v.bare_home,
		v.repo, v.repo_branch, v.is_job FROM vms v
		LEFT JOIN users u ON u.id = v.owner_id WHERE v.id = ?`, id).
		Scan(&state, &username, &uid, &gid, &tplID, &tplVersion, &run, &runSteps, &bootstrapped, &ownerID, &disabled, &pool, &hasOwner,
			&claimPending, &homeMode, &loginShell, &name, &bare, &repo, &branch, &isJob)
	if errors.Is(err, sql.ErrNoRows) {
		return Plan{}, ErrUnknown
	}
	if err != nil {
		return Plan{}, fmt.Errorf("vms: reading %s: %w", id, err)
	}
	unclaimed := pool == PoolUnclaimed
	if state == StateTerminating || state == StateTerminated || (!hasOwner && !unclaimed) {
		return Plan{}, ErrUnknown
	}
	ver, err := s.tpls.Version(ctx, tplID, tplVersion)
	if err != nil {
		return Plan{}, fmt.Errorf("vms: reading the template of %s: %w", id, err)
	}
	set := ver.Settings
	if bare {
		set = bareSettings(set)
	}
	login := Login(username, uid)
	// sudo follows the template's current version, unlike the rest, so
	// turning it off takes it away on each server's next start (§7.9.2).
	// A template that can't be read is an error, never sudo by default.
	cur, err := s.tpls.Get(ctx, tplID)
	if err != nil {
		return Plan{}, fmt.Errorf("vms: reading the template of %s: %w", id, err)
	}
	sudo := cur.Settings.Sudo
	if !unclaimed {
		p.Account = Account{Login: login, UID: uid, GID: gid, Principal: Principal(id, login), Sudo: sudo}
		// A shell the configuration no longer offers falls back to the
		// image's default (§7.9.2).
		if loginshell.Offered(loginShell, s.cfg().Users.LoginShells) {
			p.Account.Shell = loginShell
		}
		if p.Volumes, err = s.planVolumes(ctx, id, login, set); err != nil {
			return Plan{}, fmt.Errorf("vms: reading the volumes of %s: %w", id, err)
		}
		if p.Sync, err = s.syncPlan(ctx, ownerID, login, set); err != nil {
			return Plan{}, fmt.Errorf("vms: reading the sync home of %s: %w", id, err)
		}
		// The owner's home credentials go only to a server they own:
		// never to an unclaimed pool server (§7.9.6.1).
		p.NetworkHome = networkHomePlan(set, login)
		if err := s.fillNetworkHome(ctx, p.NetworkHome, ownerID, homeMode); err != nil {
			return Plan{}, fmt.Errorf("vms: reading the network home of %s: %w", id, err)
		}
		home, err := s.homeNew(ctx, id, set)
		if err != nil {
			return Plan{}, fmt.Errorf("vms: reading whether the home of %s is new: %w", id, err)
		}
		p.HomeSeed = homeSeedPlan(home, set)
		kind := ""
		switch {
		case p.Sync != nil:
			kind = "sync"
		case p.NetworkHome != nil:
			kind = "network"
		}
		if p.Dotfiles, err = s.dotfilesPlan(ctx, id, ownerID, home, isJob, kind); err != nil {
			return Plan{}, fmt.Errorf("vms: reading the dotfiles of %s's owner: %w", id, err)
		}
		p.Repo = repoPlan(repo, branch, login, p.Volumes)
		p.Devcontainer = p.Repo != nil && set.Devcontainers
		// Secrets, like home credentials, are the owner's: an unclaimed
		// pool server has none (§7.5).
		ss, err := s.serverSecrets(ctx, ownerID, set, secrets.Vars{Username: username, ServerName: name, ServerID: id, TemplateName: cur.Name})
		if err != nil {
			return Plan{}, fmt.Errorf("vms: reading the secret refs of %s: %w", id, err)
		}
		p.Secrets = ss.plan()
	}
	if s.sshCAKey != nil {
		p.CAKey = s.sshCAKey()
	}
	p.SetupScript = set.SetupScript
	p.Recording = set.Recording
	p.OwnerID = ownerID
	if set.Network.DirectAccess && !disabled && !unclaimed {
		if p.DirectKeys, err = s.directKeys(ctx, ownerID); err != nil {
			return Plan{}, fmt.Errorf("vms: reading the keys of %s's owner: %w", id, err)
		}
	}
	// A version stored before attempts were capped may hold more.
	p.Attempts = min(max(set.Retries.Attempts, 1), config.MaxRetryAttempts)
	p.Backoff = time.Duration(set.Retries.InitialBackoff)
	p.OfflineGrace, p.OfflineAction = set.Agent.OfflineGrace.Std(), set.Agent.OfflineAction
	p.Heartbeat = HeartbeatPlan{Interval: HeartbeatInterval, Signals: slices.Clone(set.ActivitySignals),
		CPUPercent: set.AgentLoad.CPUPercent, Window: time.Duration(set.AgentLoad.Window),
		Processes: slices.Clone(set.AgentLoad.Processes)}
	// The setup script runs once per server: a server that bootstrapped
	// before, as one started again, runs the other steps only.
	for _, step := range Steps {
		switch {
		case step == StepSetupScript && (p.SetupScript == "" || bootstrapped):
		case step == StepMounts && len(p.Volumes) == 0:
		case step == StepSyncRestore && p.Sync == nil:
		case step == StepNetworkMount && p.NetworkHome == nil:
		case step == StepHomeSeed && p.HomeSeed == nil:
		case step == StepSecrets && p.Secrets == nil:
		case step == StepDotfiles && p.Dotfiles == nil:
		case step == StepRepo && p.Repo == nil:
		case step == StepDevcontainer && !p.Devcontainer:
		case step == StepAccount && unclaimed:
			// A pool server waits for its user: a claim makes the account.
		default:
			p.Steps = append(p.Steps, step)
		}
	}
	// A claim whose job hasn't attached the volumes yet starts no run:
	// its steps would miss them (§7.5).
	if (state != StateProvisioning && state != StateBootstrapping) || claimPending {
		p.Steps = nil
		return p, nil
	}
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		// An earlier instance's agent starts no run once the new one's
		// joined, nor gets that one's.
		if err := s.enroll.ReplacedTx(ctx, tx, serial); err != nil {
			return err
		}
		// Another request may have made the run, or the server moved on,
		// since the read.
		if err := tx.QueryRowContext(ctx, `SELECT state, bootstrap_run, coalesce(bootstrap_steps, '') FROM vms WHERE id = ?`,
			id).Scan(&state, &run, &runSteps); err != nil {
			return err
		}
		if state != StateProvisioning && state != StateBootstrapping {
			return nil
		}
		if run.Valid {
			// A run keeps the steps it was made with.
			p.Steps = splitSteps(runSteps)
		} else {
			// The run belongs to the instance whose join token the agent's
			// certificate comes from.
			token, err := s.enroll.JoinTokenOfTx(ctx, tx, serial)
			if err != nil {
				return err
			}
			run = sql.NullString{String: newID(), Valid: true}
			if _, err := tx.ExecContext(ctx, `UPDATE vms SET bootstrap_run = ?, bootstrap_steps = ?, bootstrap_token = ?,
				bootstrap_lines = 0, home_lines = 0, dotfiles_pending = 0 WHERE id = ?`, run.String, strings.Join(p.Steps, ","), nullStr(token), id); err != nil {
				return err
			}
			if err := s.eventTx(ctx, tx, id, eventBootstrap, "the agent connected and is bootstrapping the server"); err != nil {
				return err
			}
		}
		p.Bootstrap, p.Run = true, run.String
		return nil
	})
	if err != nil {
		return Plan{}, fmt.Errorf("vms: starting the bootstrap of %s: %w", id, err)
	}
	if !p.Bootstrap {
		p.Steps = nil
	}
	return p, nil
}

// directKeys are a user's SSH public keys, oldest first.
func (s *Service) directKeys(ctx context.Context, userID string) ([]string, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT public_key FROM ssh_keys WHERE user_id = ? ORDER BY created_at, rowid`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// splitSteps is a run's steps as bootstrap_steps holds them.
func splitSteps(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// StepReport is the agent's report of a step.
type StepReport struct {
	Run    string
	Step   string
	Status string
	Detail string
	// Home is the home a network_mount step's success got: HomeNetwork,
	// or HomeLocal for a temporary home (§7.9.6); "" otherwise.
	Home string
	// DotfilesPending says the owner's home still waits for their
	// dotfiles (§7.20.1): a sync_restore or network_mount step's success
	// that found the home new, or a dotfiles step's that couldn't read
	// the owner's settings.
	DotfilesPending bool
}

// ReportStep adds a step's line to the progress log of the server's
// bootstrap run, its detail made printable and cut to its last
// MaxDetail bytes. A report for another run, or for a server that
// isn't provisioning or bootstrapping, is dropped, and so is every line
// past a run's MaxRunLines. An unknown status, or a step that isn't
// one of the run's, is ErrBadReport, and so is a home on any report but
// a network_mount step's success, or pending dotfiles on any but a
// sync_restore, network_mount or dotfiles step's. The home a
// network_mount step got is recorded even past the run's lines
// (networkHomeTx), and so are a home's pending dotfiles.
func (s *Service) ReportStep(ctx context.Context, id string, r StepReport) error {
	if !slices.Contains(Steps, r.Step) || !slices.Contains(Statuses, r.Status) {
		return ErrBadReport
	}
	if r.Home != "" && (r.Step != StepNetworkMount || r.Status != StatusSucceeded || (r.Home != HomeNetwork && r.Home != HomeLocal)) {
		return ErrBadReport
	}
	if r.DotfilesPending && (r.Status != StatusSucceeded || (r.Step != StepSyncRestore && r.Step != StepNetworkMount && r.Step != StepDotfiles)) {
		return ErrBadReport
	}
	detail := Printable(r.Detail, MaxDetail)
	local := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		local = false
		ru, ok, err := s.runOf(ctx, tx, id, r.Run)
		if err != nil || !ok {
			return err
		}
		if !slices.Contains(ru.steps, r.Step) {
			return ErrBadReport
		}
		if r.Home != "" {
			if local, err = s.networkHomeTx(ctx, tx, id, r.Home); err != nil {
				return err
			}
		}
		if r.Step == StepSecrets && r.Status == StatusSucceeded {
			skipped, _ := skippedSecrets(r.Detail)
			if err := s.secretsFetchedTx(ctx, tx, id, skipped, true); err != nil {
				return err
			}
		}
		if r.Status == StatusSucceeded {
			if err := s.dotfilesPendingTx(ctx, tx, id, ru.steps, r); err != nil {
				return err
			}
		}
		// The home is seeded once the last of its steps succeeds, whatever
		// the rest of the run does, so a later run doesn't seed it or run
		// the owner's dotfiles again: home_seed, or dotfiles after it.
		// Dotfiles whose settings couldn't be read leave it new.
		if r.Status == StatusSucceeded && (r.Step == StepDotfiles || (r.Step == StepHomeSeed && !slices.Contains(ru.steps, StepDotfiles))) {
			if err := s.homeSeededTx(ctx, tx, id); err != nil {
				return err
			}
		}
		lines := ru.lines
		if lines > MaxRunLines {
			return nil
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET bootstrap_lines = bootstrap_lines + 1 WHERE id = ?`, id); err != nil {
			return err
		}
		if lines == MaxRunLines {
			return s.eventTx(ctx, tx, id, eventBootstrap, "the bootstrap wrote too many lines; the rest are dropped")
		}
		return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Detail: detail, Step: r.Step, Status: r.Status})
	})
	if err == nil && local {
		s.homeNotice(ctx, id, LocalHomeMessage)
	}
	return err
}

// bootstrapRun is the server's current bootstrap run: how many lines it
// has written and its steps.
type bootstrapRun struct {
	lines int
	steps []string
}

// runOf returns the server's bootstrap run, and whether run is the
// server's current one while it is provisioning or bootstrapping.
func (s *Service) runOf(ctx context.Context, tx *sql.Tx, id, run string) (bootstrapRun, bool, error) {
	var state State
	var cur sql.NullString
	var ru bootstrapRun
	var steps string
	err := tx.QueryRowContext(ctx, `SELECT state, bootstrap_run, bootstrap_lines, coalesce(bootstrap_steps, '') FROM vms
		WHERE id = ?`, id).Scan(&state, &cur, &ru.lines, &steps)
	if errors.Is(err, sql.ErrNoRows) {
		return ru, false, nil
	}
	if err != nil {
		return ru, false, err
	}
	ru.steps = splitSteps(steps)
	ok := run != "" && cur.Valid && cur.String == run && (state == StateProvisioning || state == StateBootstrapping)
	return ru, ok, nil
}

// Result is the agent's report that its bootstrap run ended.
type Result struct {
	Run string
	OK  bool
	// Step and Error name the step that failed after its last attempt.
	Step  string
	Error string
}

// Bootstrapped records the end of the server's bootstrap run (§7.4.1).
// A run that succeeded marks a bootstrapping server running; while the
// server is still provisioning it is noted, and the create marks it
// running when it returns. A run that failed marks the server failed,
// naming the step and the start of its error; a step that isn't one of
// the run's is ErrBadReport. A result for another run, or for a server in another
// state, is left as it is without a write: a read finds that out first,
// and the write transaction reads the state again, so a create that
// returns in between is seen.
func (s *Service) Bootstrapped(ctx context.Context, id string, r Result) error {
	if !r.OK && !slices.Contains(Steps, r.Step) {
		return ErrBadReport
	}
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
	running := false
	err = s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		running = false
		ru, ok, err := s.runOf(ctx, tx, id, r.Run)
		if err != nil || !ok {
			return err
		}
		if !r.OK && !slices.Contains(ru.steps, r.Step) {
			return ErrBadReport
		}
		cur, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if !r.OK {
			msg := "the bootstrap step " + r.Step + " failed"
			if r.Step == StepSecrets {
				// People the server is shared with see this, and not the
				// names of its secrets and stores (Event.For).
				msg += "; its line in the progress log says why"
			} else if e := printableStart(r.Error, maxError); e != "" {
				msg += ": " + strings.ReplaceAll(e, "\n", " ")
			}
			if cur, err = s.setStateTx(ctx, tx, cur, StateFailed, msg); err != nil {
				return err
			}
			return record(s.entry(ctx, cur, "vm.failed", "failed: "+msg))
		}
		// A home a run finished with isn't new any more, seeded or not.
		if err := s.homeSeededTx(ctx, tx, id); err != nil {
			return err
		}
		if cur.State == StateProvisioning {
			// The create marks the server running when it returns; only
			// the first success is noted.
			res, err := tx.ExecContext(ctx, `UPDATE vms SET bootstrapped_at = ? WHERE id = ? AND bootstrapped_at IS NULL`,
				s.clock.Now().UTC(), id)
			if err != nil {
				return err
			}
			if n, _ := res.RowsAffected(); n == 0 {
				return nil
			}
			return s.eventTx(ctx, tx, id, eventBootstrap, "the bootstrap succeeded while the create ran")
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET bootstrapped_at = ? WHERE id = ?`, s.clock.Now().UTC(), id); err != nil {
			return err
		}
		if err := s.eventTx(ctx, tx, id, eventBootstrap, "the bootstrap succeeded"); err != nil {
			return err
		}
		if cur, err = s.setStateTx(ctx, tx, cur, StateRunning, ""); err != nil {
			return err
		}
		running = true
		return record(s.entry(ctx, cur, "vm.running", "running  "+cur.TemplateName+fmt.Sprintf(" v%d", cur.TemplateVersion)))
	})
	if err != nil || !running {
		return err
	}
	// A start's join token that the agent didn't need, since its
	// certificate was still valid, stops working once the server runs.
	if _, err := s.enroll.RevokeTokensFor(ctx, pki.KindVM, id); err != nil {
		s.log.Error("vms: revoking a running server's unused join tokens", "vm", id, "error", err.Error())
	}
	return nil
}

// Heartbeat is the agent's heartbeat (§7.6.3): its activity signals.
type Heartbeat struct {
	// Sessions is how many sessions are open on the server.
	Sessions int
	// InputAt is when a session last had input or output; zero when
	// none.
	InputAt time.Time
	// CPUPercent is the CPU's use over the template's window.
	CPUPercent float64
	// Processes are the template's processes that are running.
	Processes []string
}

// heartbeats remembers when each server's last heartbeat was recorded.
type heartbeats struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// due reports whether a heartbeat of the server at now is recorded:
// minHeartbeat after the last one.
func (h *heartbeats) due(id string, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.last == nil {
		h.last = map[string]time.Time{}
	}
	if last, ok := h.last[id]; ok && now.Sub(last) < minHeartbeat {
		return false
	}
	// The map holds a server once; a hundred thousand of them are a few
	// megabytes, and a server stops sending when it is terminated.
	if len(h.last) > 100_000 {
		clear(h.last)
	}
	h.last[id] = now
	return true
}

// Heartbeat records the agent's heartbeat: the server's agent was seen
// now and, when one of the template's enabled activity signals says so,
// was active (§7.7.1). A heartbeat sooner than minHeartbeat after the
// last recorded one is dropped. The idle timer reads both (timers.go).
func (s *Service) Heartbeat(ctx context.Context, id string, hb Heartbeat) error {
	now := s.clock.Now().UTC()
	if !s.beats.due(id, now) {
		return nil
	}
	var state State
	var tplID string
	var tplVersion int
	var missing bool
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT state, template_id, template_version, agent_missing_at IS NOT NULL
		FROM vms WHERE id = ?`, id).Scan(&state, &tplID, &tplVersion, &missing)
	if errors.Is(err, sql.ErrNoRows) || state == StateTerminated {
		return nil
	}
	if err != nil {
		return fmt.Errorf("vms: reading %s: %w", id, err)
	}
	var active time.Time
	if ver, err := s.tpls.Version(ctx, tplID, tplVersion); err == nil {
		active = activeBy(ver.Settings.ActivitySignals, ver.Settings.AgentLoad.CPUPercent, ver.Settings.AgentLoad.Processes,
			ver.Settings.IdleTimeout.Std(), hb, now)
	}
	q := `UPDATE vms SET agent_last_seen_at = ?`
	args := []any{now}
	if !active.IsZero() {
		// Activity never moves back: the gateway's may be later.
		q += `, last_activity_at = CASE WHEN last_activity_at IS NULL OR last_activity_at < ? THEN ? ELSE last_activity_at END`
		args = append(args, active, active)
	}
	_, err = s.st.DB().ExecContext(ctx, q+` WHERE id = ?`, append(args, id)...)
	if err != nil {
		return fmt.Errorf("vms: recording the heartbeat of %s: %w", id, err)
	}
	if missing {
		if err := s.st.Tx(ctx, func(tx *sql.Tx) error { return s.agentSeenTx(ctx, tx, id) }); err != nil {
			return fmt.Errorf("vms: clearing the agent missing flag of %s: %w", id, err)
		}
	}
	return nil
}

// activeBy returns when the heartbeat last showed activity by one of the
// enabled signals, or zero when it shows none: now for an open session,
// the CPU above its threshold or a listed process running, and the
// input's own time for input within the idle timeout, so the idle timer
// counts from the input rather than from the heartbeat that reported it.
// Previews are the control server's to see (§7.18).
func activeBy(signals []string, cpuPercent int, processes []string, idle time.Duration, hb Heartbeat, now time.Time) time.Time {
	var at time.Time
	for _, sig := range signals {
		switch sig {
		case "sessions":
			if hb.Sessions > 0 {
				return now
			}
		case "input":
			if !hb.InputAt.IsZero() && now.Sub(hb.InputAt) < idle {
				at = latest(at, minTime(hb.InputAt, now))
			}
		case "agent_load":
			if hb.CPUPercent > float64(cpuPercent) {
				return now
			}
			for _, p := range hb.Processes {
				if slices.Contains(processes, p) {
					return now
				}
			}
		}
	}
	return at
}

// minTime is the earlier of a and b.
func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// AgentConnected records that the server's agent opened its tunnel,
// naming its version: the server is seen now. A server that is
// terminated, or doesn't exist, is left.
func (s *Service) AgentConnected(ctx context.Context, id, version string) error {
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET agent_last_seen_at = ?, agent_version = ?
			WHERE id = ? AND state != 'terminated'`, s.clock.Now().UTC(), nullStr(agentVersion(version)), id); err != nil {
			return err
		}
		return s.agentSeenTx(ctx, tx, id)
	})
	if err != nil {
		return fmt.Errorf("vms: recording the agent of %s: %w", id, err)
	}
	return nil
}

// HomeTunnelOpened lets the agent's tunnel, any comparable value naming
// it, report the server's home once (§7.9.6), in place of any tunnel
// before it.
func (s *Service) HomeTunnelOpened(id string, tunnel any) { s.homeOpen.Store(id, tunnel) }

// HomeTunnelClosed drops what HomeTunnelOpened allowed the tunnel, when
// it is still the server's latest.
func (s *Service) HomeTunnelClosed(id string, tunnel any) { s.homeOpen.CompareAndDelete(id, tunnel) }

// versionRE is a version an agent may name.
var versionRE = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)

// agentVersion is the version a hello named when it is shaped like one,
// else "": it is shown in lines of its own, which it mustn't forge.
func agentVersion(v string) string {
	if versionRE.MatchString(v) {
		return v
	}
	return ""
}

// printableStart is Printable keeping text's start: an error's first
// words say what failed.
func printableStart(text string, limit int) string {
	text = Printable(text, len(text))
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// Printable makes text an agent sent safe to show and store: valid
// UTF-8 without control characters but newlines and tabs, cut to its
// last limit bytes, so a script's output can't move a terminal's cursor
// or fill the log.
func Printable(text string, limit int) string {
	text = strings.ToValidUTF8(text, "�")
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || (!unicode.IsControl(r) && !unicode.Is(unicode.Cf, r)) {
			return r
		}
		return -1
	}, strings.ReplaceAll(text, "\r\n", "\n"))
	if len(text) <= limit {
		return text
	}
	cut := len(text) - limit
	for cut < len(text) && !utf8.RuneStart(text[cut]) {
		cut++
	}
	return text[cut:]
}
