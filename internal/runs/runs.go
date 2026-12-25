// Package runs is Tidepool's non-interactive jobs (PRD §7.31): a job
// makes a server, runs one command on it as the user who started it,
// keeps its output and its artifacts, and terminates the server. The
// package is named runs because internal/jobs is the control server's
// own durable queue; users, the API and the CLI call these jobs.
//
// Start records the job with its server, a job server (vms.VM.Job), in
// the create's transaction, where the user's job quotas are checked. A
// runner, one goroutine per job that isn't final, then takes the job
// through its states:
//
//	starting -> running -> collecting -> passed | failed | timed_out
//	any but a final one -> canceled | errored
//
// The command belongs to the job runner on the server (internal/jobrun),
// which the runner here starts and follows through the gateway
// (gateway.Server.OpenJob): a session of the user's, with a certificate,
// audited, counted as an open session and recorded under the template's
// policy. The server's runner outlives that session, so a control server
// that restarted, or lost its session, attaches again from the output it
// already has (Recover), and a job errors only when its server or its
// server's agent is gone. A session the gateway refuses, as while the
// server's agent connects again after a restart, is opened again. The
// command is sent to be started once (run_jobs.attached): a server that
// lost it, as after a reboot, ends the job errored, and never runs it
// again. The output is also kept here, in
// <data_dir>/jobs/<id>/output.log, whatever the recording policy. A
// job's artifacts are read as the user, through a second session, or
// another one when that fails, into a tar.gz that goes to the archive backend when there is one.
package runs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/recording/archive"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// State is where a job is in its life.
type State string

// The states.
const (
	StateStarting   State = "starting"
	StateRunning    State = "running"
	StateCollecting State = "collecting"
	StatePassed     State = "passed"
	StateFailed     State = "failed"
	StateTimedOut   State = "timed_out"
	StateCanceled   State = "canceled"
	StateErrored    State = "errored"
)

// States lists every state, the final ones last.
var States = []State{StateStarting, StateRunning, StateCollecting, StatePassed, StateFailed, StateTimedOut, StateCanceled,
	StateErrored}

// Final reports whether a job in the state has ended.
func (s State) Final() bool {
	return s == StatePassed || s == StateFailed || s == StateTimedOut || s == StateCanceled || s == StateErrored
}

// Valid reports whether s is one of States.
func (s State) Valid() bool {
	for _, v := range States {
		if v == s {
			return true
		}
	}
	return false
}

// States of a job's artifacts.
const (
	ArtifactsNone      = "none"
	ArtifactsCollected = "collected"
	ArtifactsTooLarge  = "too_large"
	ArtifactsFailed    = "failed"
	ArtifactsExpired   = "expired"
)

// Limits.
const (
	// MaxCommand and MaxArtifactPath bound a job's command and artifact
	// path, in bytes.
	MaxCommand      = 4 << 10
	MaxArtifactPath = 1 << 10
	// MaxFiles is how many of a job's artifact files are listed,
	// MaxFilePath how much of each one's path is kept, and MaxFilePaths
	// how much the listed paths take together, in bytes.
	MaxFiles     = 1000
	MaxFilePath  = 4 << 10
	MaxFilePaths = 256 << 10
	// CollectTimeout bounds the read of a job's artifacts, every try and
	// the waits between them together: the server stays up meanwhile.
	CollectTimeout = 5 * time.Minute
	// StopTimeout bounds the ask to the server to stop a canceled job's
	// command before its server is terminated anyway.
	StopTimeout = 30 * time.Second
	// BackstopGrace is how long past its longest runtime a job's command
	// may go on, should the server's runner not end it, before the job
	// is timed out here.
	BackstopGrace = time.Minute
	// ReconnectWait is the longest an agent waits between attempts to
	// connect (agent.DefaultBackoff): a control server that starts may
	// have to wait that long for one.
	ReconnectWait = time.Minute
	// LastLook is how long a control server that started has to fetch
	// the result of a command whose time was up meanwhile, before it
	// times the job out: the command may have ended in time. Every agent
	// that is up is back by then, with time left to open a session.
	LastLook = ReconnectWait + 30*time.Second
	// PollInterval is how often a runner looks at its job's server while
	// it waits for it.
	PollInterval = 2 * time.Second
	// MaxAttachFailures is how many times in a row a runner may fail to
	// follow its job on its running server before the job errors, waiting
	// AttachBackoff longer after each, at most MaxAttachBackoff: a little
	// over 3 minutes in all. A session that brought output, or stayed up
	// for AttachSettled, starts the count again, and a server whose agent
	// isn't connected doesn't count: the job waits for it until the
	// server is flagged as missing its agent, which ends the job. The
	// sessions that read its artifacts are tried again within the same
	// bounds, and within CollectTimeout.
	MaxAttachFailures = 10
	AttachBackoff     = 5 * time.Second
	MaxAttachBackoff  = 30 * time.Second
	AttachSettled     = time.Minute
	// DiskCheckEvery is how much of a job's artifacts is written between
	// looks at the disk's reserve.
	DiskCheckEvery = 16 << 20
	// SweepInterval is how often expired output and artifacts are
	// deleted and servers of ended jobs checked.
	SweepInterval = time.Hour
	// Dir is the folder of the jobs' output and artifacts under the data
	// directory.
	Dir = "jobs"
	// Executable is the Tidepool binary on a server, which runs a job's
	// command (`tidepool job-run`).
	Executable = "/usr/local/bin/tidepool"

	outputName    = "output.log"
	artifactsName = "artifacts.tar.gz"
	maxStderr     = 64 << 10
)

var (
	// ErrNotFound means there is no such job, or the caller can't see it.
	ErrNotFound = errors.New("runs: no such job")
	// ErrFinished means the job has ended already.
	ErrFinished = errors.New("runs: the job has ended")
	// ErrNoArtifacts means the job has no artifacts to download.
	ErrNoArtifacts = errors.New("runs: the job has no artifacts")
)

// InvalidError is a start request that breaks a rule, naming the field.
type InvalidError struct {
	Field   string
	Problem string
}

func (e *InvalidError) Error() string { return "runs: " + e.Field + ": " + e.Problem }

// Artifacts is what a job left under its artifact path.
type Artifacts struct {
	State string
	// Bytes is the bundle's size, a gzipped tar, and Files how many
	// files it holds.
	Bytes int64
	Files int
	// Error is why they weren't collected, safe to show.
	Error string
	ref   string
}

// File is one of a job's artifact files.
type File struct {
	Path string
	Size int64
}

// Job is a non-interactive job.
type Job struct {
	// Seq orders jobs by when they were made, for List's pages.
	Seq           int64
	ID            string
	UserID        string
	Username      string
	VMID          string
	VMName        string
	TemplateID    string
	TemplateName  string
	Command       string
	ArtifactPath  string
	KeepOnFailure bool
	MaxRuntime    time.Duration
	ClientIP      string
	State         State
	// Error is why an errored job couldn't run to its end, safe to show.
	Error string
	// ExitCode is the command's exit status, nil when it has none: it
	// didn't end by itself.
	ExitCode *int
	Signal   string
	// CancelRequested is set from a cancel until the job is canceled.
	CancelRequested bool
	// ServerKept is set when the job failed and kept its server (§7.31),
	// and KeepRefused is why a failed job that asked to didn't: the
	// owner's server quota that refused one more server.
	ServerKept  bool
	KeepRefused string
	// OutputBytes is how much output is kept, OutputTruncated whether the
	// command wrote more than that, and OutputExpired whether it was
	// deleted at its retention.
	OutputBytes     int64
	OutputTruncated bool
	OutputExpired   bool
	Artifacts       Artifacts
	CreatedAt       time.Time
	StartedAt       time.Time
	EndedAt         time.Time
	// KeepUntil is when the output and artifacts are deleted.
	KeepUntil time.Time
	// Sessions are the ids of the sessions that ran and followed the
	// command, oldest first; Get alone fills them.
	Sessions []string
	// Warnings are the quota warnings of the start that returned the
	// job; nothing stores them.
	Warnings []string

	token   string
	outcome State
	// attached is how far the job's command got to its server: one of
	// the attach constants.
	attached int
}

// What run_jobs.attached holds.
const (
	// attachNone: the command wasn't sent; the next session starts it.
	attachNone = 0
	// attachSent: a session was opened to start the command, and
	// nothing says yet that the server has it. It is never sent again.
	attachSent = 1
	// attachStarted: the server's runner said it has the command.
	attachStarted = 2
)

// Label is the job's short name, as the feed shows it.
func (j Job) Label() string { return "job " + j.ID[:4] }

// Servers makes and ends the jobs' servers (vms.Service).
type Servers interface {
	CreateJob(ctx context.Context, c vms.Creator, req vms.CreateRequest, hook vms.JobHook) (vms.VM, jobs.Job, error)
	Get(ctx context.Context, id string) (vms.VM, error)
	TerminateJob(ctx context.Context, id, reason string) (vms.VM, jobs.Job, error)
	KeepJobTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, id string) (refused string, err error)
}

// Session is a job's session on its server (a *gateway.WebSession).
type Session interface {
	io.ReadWriteCloser
	CloseInput() error
	Exit() (status int, ok bool)
	// Refusal is why the gateway refused the session rather than run
	// its command, nil when it didn't; set once Read returned io.EOF.
	Refusal() *gateway.Refusal
}

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	Feed     *activity.Feed
	Servers  Servers
	// Open opens a job's session on its server (gateway.Server.OpenJob).
	Open func(ctx context.Context, r gateway.JobRequest) (Session, error)
	// User reads the user a job runs as.
	User func(ctx context.Context, id string) (auth.User, error)
	// Archive returns the archive backend, archive.ErrNoBackend when
	// there is none; nil keeps artifacts on the disk.
	Archive func() (archive.Backend, error)
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	// DiskLow, when set, reports whether the control server's disk is
	// below its reserve (retention.recordings.disk_reserve): artifacts
	// aren't collected then.
	DiskLow func(ctx context.Context) bool
	// Executable replaces Executable.
	Executable string
	Clock      clock.Clock
	Logger     *slog.Logger
	// OnWait, when set, is told each wait of a job's runner on the clock,
	// once its timer is set: tests advance a fake clock from it.
	OnWait func(d time.Duration)
}

// Service runs jobs.
type Service struct {
	o     Options
	st    *store.Store
	clock clock.Clock
	log   *slog.Logger
	// base is the context the runners live in.
	base context.Context
	wg   sync.WaitGroup

	mu      sync.Mutex
	runners map[string]*runner
	// sizes is how much output each running job has, and watch a channel
	// per job that is closed when its output or state changes.
	sizes map[string]int64
	watch map[string]chan struct{}
}

// runner is a job's goroutine.
type runner struct {
	// cancel is closed when the job is asked to cancel.
	cancel chan struct{}
	once   sync.Once
}

// New returns a Service whose runners end with ctx.
func New(ctx context.Context, o Options) *Service {
	s := &Service{o: o, st: o.Store, clock: o.Clock, log: o.Logger, base: ctx, runners: map[string]*runner{},
		sizes: map[string]int64{}, watch: map[string]chan struct{}{}}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	if s.o.Executable == "" {
		s.o.Executable = Executable
	}
	return s
}

// Wait waits for the runners to end, once the service's context ended.
func (s *Service) Wait() { s.wg.Wait() }

// Done is closed when the service stops: what follows its jobs, as an
// output stream, ends then.
func (s *Service) Done() <-chan struct{} { return s.base.Done() }

func newID() string { return strings.ToLower(rand.Text()) }

// dir is the folder of the job's output and artifacts.
func (s *Service) dir(id string) string {
	return filepath.Join(s.o.Config().Storage.DataDir, Dir, id)
}

// columns are what scan reads, in order.
const columns = `j.seq, j.id, j.user_id, coalesce(u.username, ''), j.vm_id, coalesce(v.name, ''), j.template_id,
	coalesce(t.name, j.template_id), j.command, coalesce(j.artifact_path, ''), j.keep_on_failure, j.max_runtime_seconds,
	j.client_ip, j.token, j.state, coalesce(j.outcome, ''), coalesce(j.error, ''), j.exit_code, coalesce(j.signal, ''),
	j.cancel_requested, j.server_kept, coalesce(j.keep_refused, ''), j.attached, j.output_bytes, j.output_truncated, j.artifacts_state, j.artifacts_bytes,
	j.artifacts_files, coalesce(j.artifacts_ref, ''), coalesce(j.artifacts_error, ''), j.created_at, j.started_at,
	j.ended_at, j.keep_until`

const from = ` FROM run_jobs j LEFT JOIN users u ON u.id = j.user_id LEFT JOIN vms v ON v.id = j.vm_id
	LEFT JOIN templates t ON t.id = j.template_id`

type scanner interface{ Scan(dest ...any) error }

func scan(r scanner) (Job, error) {
	var j Job
	var runtime int64
	var exit sql.NullInt64
	var started, ended, keep sql.NullTime
	if err := r.Scan(&j.Seq, &j.ID, &j.UserID, &j.Username, &j.VMID, &j.VMName, &j.TemplateID, &j.TemplateName, &j.Command,
		&j.ArtifactPath, &j.KeepOnFailure, &runtime, &j.ClientIP, &j.token, &j.State, &j.outcome, &j.Error, &exit, &j.Signal,
		&j.CancelRequested, &j.ServerKept, &j.KeepRefused, &j.attached, &j.OutputBytes, &j.OutputTruncated, &j.Artifacts.State, &j.Artifacts.Bytes,
		&j.Artifacts.Files, &j.Artifacts.ref, &j.Artifacts.Error, &j.CreatedAt, &started, &ended, &keep); err != nil {
		return Job{}, err
	}
	j.MaxRuntime = time.Duration(runtime) * time.Second
	if exit.Valid {
		n := int(exit.Int64)
		j.ExitCode = &n
	}
	j.StartedAt, j.EndedAt, j.KeepUntil = started.Time, ended.Time, keep.Time
	j.OutputExpired = j.State.Final() && !keep.Valid
	return j, nil
}

// live fills in what only the running service knows of j: how much
// output a job that isn't final has so far.
func (s *Service) live(j Job) Job {
	if j.State.Final() {
		return j
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := s.sizes[j.ID]; ok {
		j.OutputBytes = n
	}
	return j
}

// Get returns the job with the id, with its sessions.
func (s *Service) Get(ctx context.Context, id string) (Job, error) {
	j, err := s.get(ctx, id)
	if err != nil {
		return Job{}, err
	}
	// A job's own sessions are the ones of kind job on its server; the
	// read of its artifacts is a file transfer.
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id FROM sessions WHERE target_kind = 'vm' AND target_id = ?
		AND kind = 'job' AND coalesce(command, '') NOT LIKE '% --mode tar %' ORDER BY seq`, j.VMID)
	if err != nil {
		return Job{}, fmt.Errorf("runs: reading the sessions of %s: %w", id, err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var sid string
		if err := rows.Scan(&sid); err != nil {
			return Job{}, err
		}
		j.Sessions = append(j.Sessions, sid)
	}
	return j, rows.Err()
}

func (s *Service) get(ctx context.Context, id string) (Job, error) {
	j, err := scan(s.st.ReadDB().QueryRowContext(ctx, `SELECT `+columns+from+` WHERE j.id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	if err != nil {
		return Job{}, fmt.Errorf("runs: reading %s: %w", id, err)
	}
	return s.live(j), nil
}

// Filter narrows List.
type Filter struct {
	// UserID, when set, is the only user whose jobs are listed, and
	// Owner the same by id or username.
	UserID string
	Owner  string
	// State, when set, is the only state listed.
	State State
	// Before, when set, lists only jobs made before the one with this
	// Seq, and Limit is the most listed.
	Before int64
	Limit  int
}

// List returns the jobs the filter matches, newest first.
func (s *Service) List(ctx context.Context, f Filter) ([]Job, error) {
	var where []string
	var args []any
	if f.UserID != "" {
		where, args = append(where, "j.user_id = ?"), append(args, f.UserID)
	}
	if f.Owner != "" {
		where, args = append(where, "(j.user_id = ? OR u.username = ?)"), append(args, f.Owner, f.Owner)
	}
	if f.State != "" {
		where, args = append(where, "j.state = ?"), append(args, string(f.State))
	}
	if f.Before > 0 {
		where, args = append(where, "j.seq < ?"), append(args, f.Before)
	}
	q := `SELECT ` + columns + from
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY j.seq DESC"
	if f.Limit > 0 {
		q += " LIMIT ?"
		args = append(args, f.Limit)
	}
	rows, err := s.st.ReadDB().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("runs: listing: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Job
	for rows.Next() {
		j, err := scan(rows)
		if err != nil {
			return nil, fmt.Errorf("runs: listing: %w", err)
		}
		out = append(out, s.live(j))
	}
	return out, rows.Err()
}

// Files returns the job's artifact files, as its bundle lists them.
func (s *Service) Files(ctx context.Context, id string) ([]File, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT path, size_bytes FROM run_job_files WHERE job_id = ? ORDER BY seq`, id)
	if err != nil {
		return nil, fmt.Errorf("runs: reading the files of %s: %w", id, err)
	}
	defer func() { _ = rows.Close() }()
	var out []File
	for rows.Next() {
		var f File
		if err := rows.Scan(&f.Path, &f.Size); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// StartRequest is what a job's start asks for.
type StartRequest struct {
	// Template and Region are the server's, as a create's.
	Template string
	Region   string
	// Command is run by the user's shell on the server: one line.
	Command string
	// ArtifactPath, when set, is the folder on the server whose files
	// are collected when the command ends: absolute, or under the home.
	ArtifactPath string
	// KeepOnFailure keeps the server when the command fails.
	KeepOnFailure bool
	// ClientIP is the address the job was started from.
	ClientIP string
}

func target(j Job) audit.Target { return audit.Target{Type: "job", ID: j.ID, Name: j.Label()} }

// entry is the job's line on the activity feed, by the actor in ctx.
func (s *Service) entry(ctx context.Context, j Job, action, summary string) activity.Entry {
	e := activity.Entry{Kind: activity.KindJob, Action: action, OwnerID: j.UserID, TargetType: "job", TargetID: j.ID,
		TargetName: j.Label(), Summary: summary}
	if a := audit.ActorFrom(ctx); a.Kind != audit.KindSystem {
		e.ActorID, e.ActorName = a.ID, a.Name
	}
	return e
}

// brief is a command cut to fit a feed line.
func brief(command string) string {
	command = strings.Join(strings.Fields(command), " ")
	if len(command) > 60 {
		command = strings.ToValidUTF8(command[:57], "") + "..."
	}
	return command
}

// Start starts a job for the creator: its server, checked against their
// job quotas (a *quotas.ExceededError refuses it), and its row, in one
// transaction. It answers what a create does for a template or region
// that can't be used. Audited as job.create.
func (s *Service) Start(ctx context.Context, c vms.Creator, req StartRequest) (Job, error) {
	switch {
	case strings.TrimSpace(req.Command) == "":
		return Job{}, &InvalidError{Field: "command", Problem: "is required"}
	case len(req.Command) > MaxCommand || strings.ContainsAny(req.Command, "\x00\n\r"):
		return Job{}, &InvalidError{Field: "command", Problem: "must be one line of at most 4096 bytes, without NUL characters"}
	case len(req.ArtifactPath) > MaxArtifactPath || strings.ContainsAny(req.ArtifactPath, "\x00\n"):
		return Job{}, &InvalidError{Field: "artifact_path", Problem: "must be at most 1024 bytes, on one line"}
	}
	id := newID()
	now := s.clock.Now().UTC()
	j := Job{ID: id, UserID: c.UserID, Username: c.Username, Command: req.Command, ArtifactPath: req.ArtifactPath,
		KeepOnFailure: req.KeepOnFailure, ClientIP: req.ClientIP, State: StateStarting, token: newID() + newID(),
		Artifacts: Artifacts{State: ArtifactsNone}, CreatedAt: now}
	v, _, err := s.o.Servers.CreateJob(ctx, c, vms.CreateRequest{Name: "job-" + id[:8], Template: req.Template, Region: req.Region},
		func(tx *sql.Tx, record activity.RecordFunc, v vms.VM, set config.TemplateSettings) error {
			j.VMID, j.VMName, j.TemplateID, j.TemplateName = v.ID, v.Name, v.TemplateID, v.TemplateName
			j.MaxRuntime = set.Jobs.MaxRuntime.Std()
			if _, err := tx.ExecContext(ctx, `INSERT INTO run_jobs (id, seq, user_id, vm_id, template_id, command, artifact_path,
				keep_on_failure, max_runtime_seconds, client_ip, token, state, created_at)
				VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM run_jobs), ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				j.ID, j.UserID, j.VMID, j.TemplateID, j.Command, sql.NullString{String: j.ArtifactPath, Valid: j.ArtifactPath != ""},
				j.KeepOnFailure, int64(j.MaxRuntime/time.Second), j.ClientIP, j.token, string(j.State), now); err != nil {
				return err
			}
			if err := s.o.Recorder.RecordTx(ctx, tx, audit.Entry{Action: "job.create", Target: target(j), Details: map[string]any{
				"command": j.Command, "template": v.TemplateName, "vm_id": v.ID, "artifact_path": j.ArtifactPath,
				"keep_on_failure": j.KeepOnFailure}}); err != nil {
				return err
			}
			return record(s.entry(ctx, j, "job.create", brief(j.Command)+"  started"))
		})
	if err != nil {
		return Job{}, err
	}
	j.Warnings = v.Warnings
	// The runner starts whatever the read of the job's place in the list
	// comes to.
	s.spawn(id)
	if err := s.st.DB().QueryRowContext(ctx, `SELECT seq FROM run_jobs WHERE id = ?`, id).Scan(&j.Seq); err != nil {
		return Job{}, fmt.Errorf("runs: reading %s: %w", id, err)
	}
	return j, nil
}

// Cancel asks the job to cancel: its command is stopped and its server
// terminated. A job that ended answers ErrFinished. Audited as
// job.cancel.
func (s *Service) Cancel(ctx context.Context, id string) (Job, error) {
	j, err := s.get(ctx, id)
	if err != nil {
		return Job{}, err
	}
	err = s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		res, err := tx.ExecContext(ctx, `UPDATE run_jobs SET cancel_requested = 1 WHERE id = ?
			AND state IN ('starting', 'running', 'collecting')`, id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrFinished
		}
		return s.o.Recorder.RecordTx(ctx, tx, audit.Entry{Action: "job.cancel", Target: target(j)})
	})
	if err != nil {
		return Job{}, err
	}
	s.signal(id)
	return s.get(ctx, id)
}

// CancelUser cancels every job of the user that isn't final, for the
// system, as a `stop` cap on job hours or cost does (§7.21.1), and
// returns how many.
func (s *Service) CancelUser(ctx context.Context, userID string) (int, error) {
	list, err := s.List(ctx, Filter{UserID: userID})
	if err != nil {
		return 0, err
	}
	ctx = audit.WithActor(ctx, audit.System)
	n := 0
	for _, j := range list {
		if j.State.Final() || j.CancelRequested {
			continue
		}
		if _, err := s.Cancel(ctx, j.ID); err != nil && !errors.Is(err, ErrFinished) {
			return n, err
		}
		n++
	}
	return n, nil
}

// signal tells the job's runner that a cancel was asked for, starting
// one when it has none.
func (s *Service) signal(id string) {
	s.mu.Lock()
	r := s.runners[id]
	s.mu.Unlock()
	if r == nil {
		s.spawn(id)
		return
	}
	r.once.Do(func() { close(r.cancel) })
}

// Watch returns a channel that is closed when the job's output or state
// next changes.
func (s *Service) Watch(id string) <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.watch[id]
	if c == nil {
		c = make(chan struct{})
		s.watch[id] = c
	}
	return c
}

// changed wakes the job's watchers.
func (s *Service) changed(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.watch[id]; c != nil {
		close(c)
		delete(s.watch, id)
	}
}

// ReadOutput returns up to max bytes of the job's output from offset.
// Output that was deleted, or isn't there yet, reads as none.
func (s *Service) ReadOutput(id string, offset int64, max int) ([]byte, error) {
	f, err := os.Open(filepath.Join(s.dir(id), outputName)) // #nosec G304 -- the id is a job's.
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, max)
	n, err := f.ReadAt(buf, offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	return buf[:n], nil
}

// OpenArtifacts opens the job's artifact bundle, a gzipped tar, from the
// disk or the archive backend, and returns it with its size.
func (s *Service) OpenArtifacts(ctx context.Context, id string) (io.ReadCloser, int64, error) {
	j, err := s.get(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	if j.Artifacts.State != ArtifactsCollected {
		return nil, 0, ErrNoArtifacts
	}
	if j.Artifacts.ref == "" {
		f, err := os.Open(filepath.Join(s.dir(id), artifactsName)) // #nosec G304 -- the id is a job's.
		if errors.Is(err, os.ErrNotExist) {
			return nil, 0, ErrNoArtifacts
		}
		return f, j.Artifacts.Bytes, err
	}
	b, err := s.archive()
	if err != nil {
		return nil, 0, err
	}
	rc, err := b.Open(ctx, j.Artifacts.ref, j.Artifacts.Bytes)
	return rc, j.Artifacts.Bytes, err
}

// archive returns the archive backend, archive.ErrNoBackend for none.
func (s *Service) archive() (archive.Backend, error) {
	if s.o.Archive == nil {
		return nil, archive.ErrNoBackend
	}
	return s.o.Archive()
}

// AuditDownload records a download of the job's artifacts.
func (s *Service) AuditDownload(ctx context.Context, j Job) error {
	return s.o.Recorder.Record(ctx, audit.Entry{Action: "job.artifacts_download", Target: target(j),
		Details: map[string]any{"bytes": j.Artifacts.Bytes}})
}

// encode is s as one word no shell changes: unpadded URL-safe base64. A
// session's line is run by the account's login shell, which need not be
// a POSIX one (fish is offered, §7.9.2), so nothing in it is quoted.
func encode(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// CommandLine is what a job's session runs on its server: with start, to
// start the job's command and follow it, and otherwise to follow from
// offset a command that was started, which is reported lost when the
// server no longer has it.
func CommandLine(executable string, j Job, offset int64, start bool) string {
	if !start {
		return fmt.Sprintf("%s job-run --id %s --offset %d", executable, j.ID, offset)
	}
	return fmt.Sprintf("%s job-run --id %s --offset %d --start --max-runtime %ds --command-b64 %s", executable, j.ID, offset,
		int64(j.MaxRuntime/time.Second), encode(j.Command))
}

// TarLine is what the session that reads a job's artifacts runs.
func TarLine(executable string, j Job) string {
	return fmt.Sprintf("%s job-run --mode tar --path-b64 %s", executable, encode(j.ArtifactPath))
}
