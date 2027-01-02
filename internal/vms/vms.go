// Package vms is Tidepool's servers (PRD §7.1, §7.4): their rows, their
// lifecycle and the jobs that drive their providers.
//
// A create, start, stop or terminate changes the server's state at once,
// in the transaction that records it, and enqueues a job that makes the
// provider call through providers.Service, which keeps the server's
// state blob and serializes calls on it. Each handler checks that the
// server is still in the state its request left it in, so a job that a
// later request overtook does nothing; a terminate cancels the server's
// other jobs. The states follow §7.1.1:
//
//	pending -> provisioning -> bootstrapping -> running
//	running | bootstrapping -> stopping -> stopped
//	stopped -> bootstrapping (start) -> running
//	any but terminating, terminated -> terminating -> terminated
//	provisioning, bootstrapping, stopping -> failed
//
// A server becomes running when its agent's bootstrap succeeds
// (Bootstrapped): the agent asks for its Plan once its tunnel is open,
// runs its steps, reporting each to the progress log (ReportStep), and
// reports the result; a step that fails after its last attempt fails the
// server. The agent's heartbeats record when it was last seen and active
// (Heartbeat). Each create makes the server a join token (enroll.CreateToken) and
// hands it to the instance in its user-data, with the TLS CA and the
// agent URL (UserData); each start makes a fresh one and hands it over in
// the start request, for an agent whose certificate expired while the
// server was stopped (§7.4.5). A terminate revokes the server's tokens and
// certificates (enroll.RevokeServer), and the enroll service refuses to
// join a server that is terminating or terminated.
//
// The idle and lifetime timers (§7.7, RunTimers) stop or terminate
// servers through the same jobs, with the system as actor (StopFor,
// TerminateFor); the gateway tells the service of its sessions to a
// server (SessionOpened, SessionClosed, SessionInput) for the idle timer.
package vms

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/homefiles"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/providers"
	"github.com/josegonzalez/tidepool/internal/quotas"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/templates"
)

// State is where a server is in its life (§7.1.1).
type State string

// The states.
const (
	StatePending       State = "pending"
	StateProvisioning  State = "provisioning"
	StateBootstrapping State = "bootstrapping"
	StateRunning       State = "running"
	StateStopping      State = "stopping"
	StateStopped       State = "stopped"
	StateTerminating   State = "terminating"
	StateTerminated    State = "terminated"
	StateFailed        State = "failed"
)

// States lists every state in the PRD's order.
var States = []State{StatePending, StateProvisioning, StateBootstrapping, StateRunning, StateStopping, StateStopped,
	StateTerminating, StateTerminated, StateFailed}

// Valid reports whether s is one of States.
func (s State) Valid() bool {
	for _, v := range States {
		if v == s {
			return true
		}
	}
	return false
}

// Job kinds.
const (
	KindCreate    = "vm.create"
	KindStart     = "vm.start"
	KindStop      = "vm.stop"
	KindTerminate = "vm.terminate"
	// KindCleanup destroys a failed server's instance (§7.34.2).
	KindCleanup = "vm.cleanup"
	// KindOfflineCheck asks the provider whether the instance of a server
	// whose agent has been offline past its grace is stopped (§7.6.6).
	KindOfflineCheck = "vm.offline_check"
)

// MaxName is the longest server name (§7.1.2).
const MaxName = 32

var (
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// idRE is a server id's shape: newID's 26 base32 characters.
	idRE = regexp.MustCompile(`^[a-z2-7]{26}$`)
)

// ValidName reports whether name is a valid server name: lowercase
// letters, digits and hyphens, starting with a letter or digit and not
// ending with a hyphen, at most MaxName characters, so it fits in a DNS
// label. A name shaped like a server id is refused, so a name never
// reads as another server's id.
func ValidName(name string) bool {
	return nameRE.MatchString(name) && !strings.HasSuffix(name, "-") && !idRE.MatchString(name)
}

// ValidID reports whether id is shaped like a server id: 26 of a-z and
// 2-7.
func ValidID(id string) bool { return idRE.MatchString(id) }

var (
	// ErrNotFound means there is no such server, or the caller can't see
	// it.
	ErrNotFound = errors.New("vms: no such server")
	// ErrNameTaken means the owner has a server, not terminated, with
	// the name.
	ErrNameTaken = errors.New("vms: the name is taken")
	// ErrState means the server's state doesn't allow the action.
	ErrState = errors.New("vms: the server's state doesn't allow this")
	// ErrLabelled means an instance can't be adopted or re-linked as its
	// tidepool.vm label names a server that isn't terminated.
	ErrLabelled = errors.New("vms: the instance is labelled for another server")
	// ErrNoTemplate means the create named no template and the user has
	// no default.
	ErrNoTemplate = errors.New("vms: no template")
)

// InvalidError is a create request that breaks a rule, naming the field.
type InvalidError struct {
	Field   string
	Problem string
}

func (e *InvalidError) Error() string { return "vms: " + e.Field + ": " + e.Problem }

// VM is a server.
type VM struct {
	// Seq orders servers by when they were made, for List's pages.
	Seq             int64
	ID              string
	OwnerID         string
	OwnerName       string
	Name            string
	TemplateID      string
	TemplateName    string
	TemplateVersion int
	ProviderID      string
	Region          string
	Arch            string
	State           State
	InstanceID      string
	Addresses       providers.Addresses
	// Error is the last failure, safe to show.
	Error        string
	RunningSince time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
	TerminatedAt time.Time
	// AgentLastSeenAt is when the server's agent last opened its tunnel
	// or sent a heartbeat, LastActivityAt when a heartbeat last showed
	// activity (§7.7.1), and AgentVersion the version its last hello
	// named.
	AgentLastSeenAt time.Time
	LastActivityAt  time.Time
	AgentVersion    string
	// LifetimeStartedAt is when the server's max lifetime began (§7.7.2):
	// the first time it reached running, until its lifetime action
	// stopped it.
	LifetimeStartedAt time.Time
	// Cost is the provider's last estimate for the server's instance
	// (§7.21.2).
	Cost Cost
	// Warnings are the quota warnings (§7.21.1) of the create or start
	// that returned the server; nothing stores them.
	Warnings []string
	// LifetimeExtension is how far users extended the current lifetime
	// (§7.7.2).
	LifetimeExtension time.Duration
	// Pauses are the server's pauses (§7.8), oldest first, including
	// those that ended.
	Pauses []Pause
	// AgentMissing is set on a running server whose agent stopped
	// sending heartbeats (§7.6.5).
	AgentMissing bool
	// Secrets is how the refreshes of the server's secrets go (§7.19.2).
	Secrets SecretsHealth
	// WaitingForProvider is set while one of the server's jobs waits for
	// its provider, which is degraded (§7.34.4).
	WaitingForProvider bool
	// Pool is the server's warm pool state (§7.5): PoolUnclaimed for a
	// pool server no one has claimed, which has no owner, PoolClaimed for
	// one a create claimed, and "" for a server made for its owner.
	Pool string
	// Job is set on a server made for a non-interactive job (§7.31), which
	// counts toward its owner's job quotas rather than their server ones,
	// and Bare on one whose home is its own disk's whatever its
	// template's home mode, as its template attaches no volumes to jobs.
	Job  bool
	Bare bool
	// Repo is the repository the server was created with, which its
	// agent clones for the owner (§7.20), and Branch the branch or tag it
	// checks out; "" for none and for the repository's default.
	Repo   string
	Branch string
}

// For is the line as someone sees it who is, or isn't, the server's owner or
// an admin: which secrets and stores a server uses is theirs alone, so anyone
// else gets the status of a step that can name them without its detail.
func (e Event) For(owner bool) Event {
	if !owner && namesSecrets(e.Step) {
		e.Detail = ""
	}
	return e
}

// Warm pool states of a server (§7.5).
const (
	PoolUnclaimed = "unclaimed"
	PoolClaimed   = "claimed"
)

// Event is one line of a server's progress log and lifecycle. A
// bootstrap step's line (EventStep) names the step and its status.
type Event struct {
	ID     int64
	At     time.Time
	Kind   string
	Detail string
	Step   string
	Status string
}

// The types of the events the service publishes on the activity feed's
// hub once their transaction commits, for a server's stream (§13.11).
// They are the stream's SSE event names.
const (
	// StreamProgress is a line added to a server's progress log; its
	// data is a Line.
	StreamProgress = "progress"
	// StreamState is a server whose state changed; its data is the VM.
	StreamState = "state"
)

// Line is a line of a server's progress log, as StreamProgress
// publishes it.
type Line struct {
	VMID  string
	Event Event
}

// StreamVM returns the id of the server a hub event of the service is
// about, and whether it is one: a StreamProgress, StreamState or
// StreamWarning event.
func StreamVM(ev events.Event) (string, bool) {
	switch d := ev.Data.(type) {
	case Line:
		return d.VMID, ev.Type == StreamProgress
	case VM:
		return d.ID, ev.Type == StreamState
	case WarningEvent:
		return d.VMID, ev.Type == StreamWarning
	}
	return "", false
}

// Options configures a Service.
type Options struct {
	Store     *store.Store
	Recorder  *audit.Recorder
	Feed      *activity.Feed
	Queue     *jobs.Queue
	Providers *providers.Service
	Templates *templates.Service
	Enroll    *enroll.Service
	// Quotas checks creates and starts against the owner's quotas
	// (§7.21). Nil checks none.
	Quotas *quotas.Service
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	// SSHCAKey returns the active SSH CA public key in authorized_keys
	// form, which servers' sshd trusts (§7.11.3); a rotation changes it
	// (§8.7.4). Nil leaves plans without one.
	SSHCAKey func() string
	// Refresh, when set, tells the server's agent to read its plan
	// again, through its tunnel, as a claimed pool server's must (§7.5).
	Refresh func(ctx context.Context, vmID string) error
	// SyncPush, when set, asks the server's agent to push its sync home
	// now, through its tunnel, and returns once the push ended (§7.9.5):
	// a stop or terminate's final push. Without it a holder's final push
	// fails.
	SyncPush func(ctx context.Context, vmID string) error
	// ObjectStorageHTTP makes the control server's own object storage
	// requests; http.DefaultClient when nil.
	ObjectStorageHTTP *http.Client
	// Unmount, when set, asks the server's agent to unmount its network
	// home before a stop or terminate (§7.9.6), through its tunnel.
	Unmount Unmounter
	// HomeCredentials reads an owner's home credentials for a network
	// home's plan and unmount request (§7.9.6.1); without it a plan has
	// none.
	HomeCredentials HomeCredentials
	// Homes holds users' home files and archives, which seed their new
	// homes (§7.9.2.1). Nil seeds homes with the template's files alone.
	Homes *homefiles.Service
	// Secrets holds the secret stores and users' secret refs (§7.19).
	// Nil gives servers no secrets.
	Secrets SecretSource
	// HomeApply asks a server's agent to apply its owner's home seed,
	// through its tunnel (§7.9.2.1). Nil answers ErrNoHomeApply.
	HomeApply HomeApplier
	// Dotfiles holds users' dotfiles settings (§7.20.1). Nil runs none.
	Dotfiles DotfilesSource
	// DotfilesRun asks a server's agent to run its owner's dotfiles
	// again, through its tunnel. Nil answers ErrNoDotfilesRun.
	DotfilesRun DotfilesRunner
	// SecretsRefresh asks a server's agent to fetch its secrets again,
	// through its tunnel (§7.19.2). Nil answers ErrNoSecretsRefresh.
	SecretsRefresh SecretsRefresher
	Clock          clock.Clock
	Logger         *slog.Logger
}

// Service manages servers.
type Service struct {
	st     *store.Store
	rec    *audit.Recorder
	feed   *activity.Feed
	queue  *jobs.Queue
	provs  *providers.Service
	tpls   *templates.Service
	enroll *enroll.Service
	quotas *quotas.Service
	cfg    func() *config.Config
	clock  clock.Clock
	log    *slog.Logger
	// installation is the installation's id (§7.1.4).
	installation string
	sshCAKey     func() string
	refresh      func(ctx context.Context, vmID string) error
	syncPush     func(ctx context.Context, vmID string) error
	objHTTP      *http.Client
	// measuring holds a mutex per user whose sync home is being
	// measured, so one runs at a time.
	measuring sync.Map
	// syncSwept is when SweepSync last ended, in Unix nanoseconds, zero
	// before the first, and syncSweeping whether one is running.
	syncSwept    atomic.Int64
	syncSweeping atomic.Bool
	// snapPools holds a one-slot channel per user whose home snapshots
	// are being taken, restored or collected (syncsnap.go), so one runs at
	// a time.
	snapPools sync.Map
	// snapActs are the times of each user's sync home snapshots and
	// restores in the last hour, for their rate limit (syncsnap.go).
	snapMu   sync.Mutex
	snapActs map[string][]time.Time
	// syncObjects, when set, replaces MaxSyncObjects, for tests.
	syncObjects int
	unmount     Unmounter
	homeCreds   HomeCredentials
	// homeNoticed are told of a server's temporary local home
	// (networkhome.go).
	homeNoticed homeHooks
	// homeOpen holds the servers whose agent's tunnel opened since their
	// last home message (networkhome.go).
	homeOpen sync.Map
	// goneOnce holds the instance that list showed for a server whose
	// create is retried and that status said is gone, once (adopt).
	goneOnce sync.Map
	// goneDetach holds when an attempt to detach an instance's volumes
	// first found it gone, by goneKey (goneTwice).
	goneDetach sync.Map
	// detaching holds the mark of the owner's detach that is under way for
	// a volume, by the volume's id. It is set before the volume's state says
	// detaching, and removed after it no longer does.
	detaching sync.Map
	homes     *homefiles.Service
	secrets   SecretSource
	homeApply HomeApplier
	applies   applyLimiter
	dotfiles  DotfilesSource
	dotRun    DotfilesRunner
	dotRuns   runLimiter
	secRun    SecretsRefresher
	// secretsRandom is rand.Float64 when nil (secretsDelay).
	secretsRandom func() float64
	secRuns       runLimiter
	beats         heartbeats
	// live is what the gateway saw of each server's sessions, for the
	// idle timer (timers.go).
	live liveSessions
	// warned are told of each warning sent (warnings.go).
	warned warnHooks
	// pending are the pending warnings last published (warnings.go).
	pending pendingWarnings
	// agentRead, when set by a test, runs in Bootstrapped between its
	// read and its write transaction.
	agentRead func()
	// probes are the creates released as degraded providers' probes.
	probes probes
	// offlineChecked is when each server's offline check last ran.
	offlineChecked offlineChecks
	// started is when the service started: an agent isn't counted
	// missing for the time the server was down, as heartbeats only reach
	// a running server.
	started time.Time
}

// New returns a Service and registers its job handlers on the queue. It
// reads the installation's id, making it on first start.
func New(ctx context.Context, o Options) (*Service, error) {
	s := &Service{st: o.Store, rec: o.Recorder, feed: o.Feed, queue: o.Queue, provs: o.Providers, tpls: o.Templates,
		enroll: o.Enroll, quotas: o.Quotas, cfg: o.Config, sshCAKey: o.SSHCAKey, refresh: o.Refresh, syncPush: o.SyncPush,
		objHTTP: o.ObjectStorageHTTP, unmount: o.Unmount, homeCreds: o.HomeCredentials,
		homes: o.Homes, secrets: o.Secrets, homeApply: o.HomeApply, dotfiles: o.Dotfiles, dotRun: o.DotfilesRun,
		secRun: o.SecretsRefresh, secRuns: runLimiter{limit: MaxSecretsRefreshes}, clock: o.Clock, log: o.Logger}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	s.started = s.clock.Now().UTC()
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id FROM installation`).Scan(&s.installation)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		s.installation = newID()
		_, err = tx.ExecContext(ctx, `INSERT INTO installation (id, created_at) VALUES (?, ?)`, s.installation, s.clock.Now().UTC())
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("vms: reading the installation's id: %w", err)
	}
	if s.enroll != nil {
		s.enroll.OnServerJoin(s.instanceJoinedTx)
	}
	s.register()
	s.registerPools()
	s.registerSnapshots()
	s.sweepLogged(ctx)
	if err := s.RecoverVolumes(ctx); err != nil {
		s.log.Error("vms: recovering interrupted volume changes", "error", err.Error())
	}
	if err := s.recoverClaims(ctx); err != nil {
		s.log.Error("vms: recovering interrupted claims", "error", err.Error())
	}
	s.queue.OnExpire(s.sweepLogged)
	return s, nil
}

// stuckJobs are the server states a job carries out, and that job's kind.
var stuckJobs = map[State]string{StateProvisioning: KindCreate, StateStopping: KindStop, StateBootstrapping: KindStart}

// Sweep marks failed the servers stuck in a state their last job was
// carrying out (provisioning, stopping, or bootstrapping after a start)
// when that job failed and none is left to run: as when the worker
// stopped during the job's last attempt, so its handler never marked the
// server failed. It also ends sync home and volume restores whose job is
// gone (sweepHomeRestores, sweepVolumeRestores). It returns how many it
// marked and ended. The full cleanup comes with M7.6.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT v.id, v.state, j.kind, coalesce(j.error, '') FROM vms v
		JOIN jobs j ON j.id = (SELECT id FROM jobs WHERE vm_id = v.id ORDER BY created_at DESC, rowid DESC LIMIT 1)
		WHERE v.state IN ('provisioning', 'stopping', 'bootstrapping') AND j.state = 'failed'
		AND NOT EXISTS (SELECT 1 FROM jobs a WHERE a.vm_id = v.id AND a.state IN ('pending', 'running'))`)
	if err != nil {
		return 0, fmt.Errorf("vms: finding stuck servers: %w", err)
	}
	type stuck struct {
		v          VM
		kind, jerr string
	}
	var found []stuck
	for rows.Next() {
		var st stuck
		// The columns are TEXT NOT NULL or coalesced, so Scan can't fail.
		_ = rows.Scan(&st.v.ID, &st.v.State, &st.kind, &st.jerr)
		found = append(found, st)
	}
	if err := rows.Close(); err != nil {
		return 0, fmt.Errorf("vms: finding stuck servers: %w", err)
	}
	n := 0
	for _, st := range found {
		if stuckJobs[st.v.State] != st.kind {
			continue
		}
		msg := "its " + st.kind + " job failed"
		if st.jerr != "" {
			msg += ": " + st.jerr
		}
		moved, err := s.setIf(audit.WithActor(ctx, audit.System), st.v, st.v.State, StateFailed, msg)
		if err != nil {
			return n, err
		}
		if moved {
			n++
		}
	}
	// Restores retry forever, so this is a safety net for one the queue
	// failed anyway: it would hold its home or volume for good.
	homes, err := s.sweepHomeRestores(ctx)
	n += homes
	if err != nil {
		return n, err
	}
	vols, err := s.sweepVolumeRestores(ctx)
	return n + vols, err
}

// sweepLogged runs Sweep, logging what it did.
func (s *Service) sweepLogged(ctx context.Context) {
	n, err := s.Sweep(ctx)
	if err != nil {
		s.log.Error("vms: failing stuck servers", "error", err.Error())
	}
	if n > 0 {
		s.log.Warn("vms: failed servers whose last job failed without marking them", "servers", n)
	}
}

// Installation returns the installation's id, which labels every
// provider resource.
func (s *Service) Installation() string { return s.installation }

func newID() string { return strings.ToLower(rand.Text()) }

// columns are what scanVM reads, in order.
const columns = `v.seq, v.id, v.owner_id, coalesce(u.username, ''), v.name, v.template_id, coalesce(t.name, v.template_id),
	v.template_version, v.provider_id, v.region, v.arch, v.state, coalesce(v.instance_id, ''), coalesce(v.addresses, ''),
	coalesce(v.error, ''), v.running_since, v.created_at, v.updated_at, v.terminated_at, v.agent_last_seen_at,
	v.last_activity_at, coalesce(v.agent_version, ''), v.lifetime_started_at, v.cost_hourly_cents,
	v.lifetime_extension_seconds,
	v.agent_missing_at IS NOT NULL AND v.state = 'running',
	EXISTS (SELECT 1 FROM jobs j WHERE j.vm_id = v.id AND j.state = 'pending' AND j.held_by IS NOT NULL),
	coalesce(v.pool_state, ''), v.is_job, v.bare_home, v.repo, v.repo_branch,
	v.secrets_refreshed_at, v.secrets_failures, v.secrets_failing_since, v.secrets_error`

const from = ` FROM vms v LEFT JOIN users u ON u.id = v.owner_id LEFT JOIN templates t ON t.id = v.template_id`

type scanner interface{ Scan(dest ...any) error }

func scanVM(r scanner) (VM, error) {
	var v VM
	var addrs string
	var running, terminated, seen, active, lifetime, refreshed, failing sql.NullTime
	var rate sql.NullFloat64
	var extension int64
	if err := r.Scan(&v.Seq, &v.ID, &v.OwnerID, &v.OwnerName, &v.Name, &v.TemplateID, &v.TemplateName, &v.TemplateVersion,
		&v.ProviderID, &v.Region, &v.Arch, &v.State, &v.InstanceID, &addrs, &v.Error, &running, &v.CreatedAt,
		&v.UpdatedAt, &terminated, &seen, &active, &v.AgentVersion, &lifetime, &rate, &extension, &v.AgentMissing,
		&v.WaitingForProvider, &v.Pool, &v.Job, &v.Bare, &v.Repo, &v.Branch, &refreshed, &v.Secrets.Failures, &failing, &v.Secrets.Error); err != nil {
		return VM{}, err
	}
	v.Cost = Cost{HourlyCents: rate.Float64, Known: rate.Valid}
	v.LifetimeExtension = time.Duration(extension) * time.Second
	if addrs != "" {
		_ = json.Unmarshal([]byte(addrs), &v.Addresses)
	}
	v.RunningSince, v.TerminatedAt = running.Time, terminated.Time
	v.AgentLastSeenAt, v.LastActivityAt = seen.Time, active.Time
	v.LifetimeStartedAt = lifetime.Time
	v.Secrets.At, v.Secrets.Since = refreshed.Time, failing.Time
	return v, nil
}

type rowQuerier interface {
	querier
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func get(ctx context.Context, q rowQuerier, id string) (VM, error) {
	v, err := scanVM(q.QueryRowContext(ctx, `SELECT `+columns+from+` WHERE v.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return VM{}, ErrNotFound
	}
	if err != nil {
		return VM{}, fmt.Errorf("vms: reading %s: %w", id, err)
	}
	one := []VM{v}
	if err := withPauses(ctx, q, one); err != nil {
		return VM{}, err
	}
	return one[0], nil
}

// Get returns the server with the id.
func (s *Service) Get(ctx context.Context, id string) (VM, error) { return get(ctx, s.st.ReadDB(), id) }

// Filter narrows List.
type Filter struct {
	// OwnerID, when set, is the only owner listed.
	OwnerID string
	// SharedIDs are servers listed beside OwnerID's, whoever owns them:
	// those shared with that user (§7.17.1).
	SharedIDs []string
	// Owner, when set, is the only owner listed, by id or username.
	Owner string
	// State, when set, is the only state listed.
	State State
	// TemplateID, when set, is the only template listed.
	TemplateID string
	// Name, when set, is the only name listed.
	Name string
	// IDs, when not nil, are the only servers listed.
	IDs []string
	// Terminated lists terminated servers too; they are left out
	// unless State asks for them.
	Terminated bool
	// Before, when set, lists only servers made before the one with
	// this Seq, for the next page.
	Before int64
	// Limit, when set, is the most servers listed.
	Limit int
	// Pool says whether unclaimed warm pool servers (§7.5) are listed:
	// PoolExclude, the default, leaves them out, as they have no owner
	// and aren't anyone's yet; PoolInclude lists them with the rest and
	// PoolOnly lists only them.
	Pool PoolFilter
}

// PoolFilter says whether List lists unclaimed pool servers.
type PoolFilter int

// The pool filters.
const (
	PoolExclude PoolFilter = iota
	PoolInclude
	PoolOnly
)

// List returns the servers the filter matches, newest first (by Seq).
func (s *Service) List(ctx context.Context, f Filter) ([]VM, error) {
	var where []string
	var args []any
	switch {
	case f.OwnerID != "" && len(f.SharedIDs) > 0:
		where = append(where, "(v.owner_id = ? OR v.id IN (?"+strings.Repeat(", ?", len(f.SharedIDs)-1)+"))")
		args = append(args, f.OwnerID)
		for _, id := range f.SharedIDs {
			args = append(args, id)
		}
	case f.OwnerID != "":
		where, args = append(where, "v.owner_id = ?"), append(args, f.OwnerID)
	}
	if f.Owner != "" {
		where, args = append(where, "(v.owner_id = ? OR u.username = ?)"), append(args, f.Owner, f.Owner)
	}
	if f.Before > 0 {
		where, args = append(where, "v.seq < ?"), append(args, f.Before)
	}
	if f.Name != "" {
		where, args = append(where, "v.name = ?"), append(args, f.Name)
	}
	if f.State != "" {
		where, args = append(where, "v.state = ?"), append(args, string(f.State))
	} else if !f.Terminated {
		where = append(where, "v.state != 'terminated'")
	}
	if f.TemplateID != "" {
		where, args = append(where, "v.template_id = ?"), append(args, f.TemplateID)
	}
	switch f.Pool {
	case PoolExclude:
		where = append(where, "coalesce(v.pool_state, '') != 'unclaimed'")
	case PoolOnly:
		where = append(where, "v.pool_state = 'unclaimed'")
	}
	if f.IDs != nil {
		if len(f.IDs) == 0 {
			return nil, nil
		}
		where = append(where, "v.id IN (?"+strings.Repeat(", ?", len(f.IDs)-1)+")")
		for _, id := range f.IDs {
			args = append(args, id)
		}
	}
	q := `SELECT ` + columns + from
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY v.seq DESC"
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("vms: listing: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []VM
	for rows.Next() {
		v, err := scanVM(rows)
		if err != nil {
			return nil, fmt.Errorf("vms: listing: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("vms: listing: %w", err)
	}
	// The rows must close before the pauses are read: the read pool may
	// have one connection.
	_ = rows.Close()
	if err := withPauses(ctx, s.st.ReadDB(), out); err != nil {
		return nil, err
	}
	return out, nil
}

// Hub returns the hub the service publishes its servers' progress and
// state on (StreamProgress, StreamState): the activity feed's.
func (s *Service) Hub() *events.Hub { return s.feed.Hub() }

// Events returns the server's events, oldest first.
func (s *Service) Events(ctx context.Context, id string) ([]Event, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id, at, kind, coalesce(detail, ''), coalesce(step, ''),
		coalesce(status, '') FROM vm_events
		WHERE vm_id = ? ORDER BY id`, id)
	if err != nil {
		return nil, fmt.Errorf("vms: reading the events of %s: %w", id, err)
	}
	defer func() { _ = rows.Close() }()
	var out []Event
	for rows.Next() {
		var e Event
		// The columns are the table's, so Scan can't fail.
		_ = rows.Scan(&e.ID, &e.At, &e.Kind, &e.Detail, &e.Step, &e.Status)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Owner is a server's owner and template, for the OIDC issuer (§7.19.3).
type Owner struct {
	Username string
	Template string
}

// ErrUnknown means a server may not get an identity token: it doesn't
// exist, is terminating or terminated, or its owner is disabled.
var ErrUnknown = errors.New("vms: no such live server")

// Lookup returns a live server's owner's username and template's name,
// or ErrUnknown.
func (s *Service) Lookup(ctx context.Context, id string) (Owner, error) {
	var o Owner
	var state string
	var disabled sql.NullTime
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT u.username, coalesce(t.name, v.template_id), v.state, u.disabled_at
		FROM vms v JOIN users u ON u.id = v.owner_id LEFT JOIN templates t ON t.id = v.template_id WHERE v.id = ?`, id).
		Scan(&o.Username, &o.Template, &state, &disabled)
	if errors.Is(err, sql.ErrNoRows) {
		return Owner{}, ErrUnknown
	}
	if err != nil {
		return Owner{}, fmt.Errorf("vms: reading %s: %w", id, err)
	}
	if State(state) == StateTerminating || State(state) == StateTerminated || disabled.Valid {
		return Owner{}, ErrUnknown
	}
	return o, nil
}
