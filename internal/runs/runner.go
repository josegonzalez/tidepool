package runs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/jobrun"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// Recover starts a runner for every job that isn't final, as a control
// server that starts does: each attaches to its job's command again from
// the output it has (§7.31). It also ends the servers of jobs that ended
// while their terminate didn't go through.
func (s *Service) Recover(ctx context.Context) error {
	list, err := s.List(ctx, Filter{})
	if err != nil {
		return err
	}
	for _, j := range list {
		if !j.State.Final() {
			s.spawn(j.ID)
		}
	}
	s.reap(ctx)
	return nil
}

// Run deletes expired output and artifacts, and checks the servers of
// ended jobs, at once and every SweepInterval until ctx ends.
func (s *Service) Run(ctx context.Context) {
	for {
		if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("runs: deleting expired job output", "error", err.Error())
		}
		s.reap(ctx)
		// A job whose runner gave up, as when its end couldn't be
		// recorded, gets another.
		if err := s.Recover(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("runs: following the jobs that run", "error", err.Error())
		}
		// The wait starts once the sweep is done.
		t := s.clock.NewTimer(SweepInterval)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}
}

// spawn starts the job's runner, unless it has one.
func (s *Service) spawn(id string) {
	s.mu.Lock()
	if _, ok := s.runners[id]; ok || s.base.Err() != nil {
		s.mu.Unlock()
		return
	}
	r := &runner{cancel: make(chan struct{})}
	s.runners[id] = r
	s.wg.Add(1)
	s.mu.Unlock()
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.runners, id)
			delete(s.sizes, id)
			s.mu.Unlock()
			s.changed(id)
		}()
		s.run(audit.WithActor(s.base, audit.System), id, r)
	}()
}

// wait waits for d, a cancel of the job or the end of ctx, and reports
// whether ctx goes on.
func (s *Service) wait(ctx context.Context, r *runner, d time.Duration) bool {
	t := s.clock.NewTimer(d)
	defer t.Stop()
	if s.o.OnWait != nil {
		s.o.OnWait(d)
	}
	select {
	case <-ctx.Done():
		return false
	case <-r.cancel:
	case <-t.C():
	}
	return true
}

// serverProblem is why a job can't go on with its server as it is, or
// "" when it can: a job needs a running server whose agent answers.
func serverProblem(v vms.VM) string {
	switch {
	case v.State == vms.StateFailed && v.Error != "":
		return "the job's server failed: " + v.Error
	case v.State != vms.StateRunning:
		return "the job's server is " + string(v.State)
	case v.AgentMissing:
		return "the agent of the job's server stopped answering"
	}
	return ""
}

// run takes the job through its states until it is final or ctx ends.
func (s *Service) run(ctx context.Context, id string, r *runner) {
	var t tries
	began := s.clock.Now()
	for ctx.Err() == nil {
		j, err := s.get(ctx, id)
		if err != nil {
			if ctx.Err() == nil {
				s.log.Error("runs: reading a job", "job", id, "error", err.Error())
			}
			return
		}
		if j.State.Final() {
			return
		}
		if j.State == StateCollecting && j.Artifacts.State == ArtifactsCollected {
			// The artifacts were recorded, and the job's end wasn't: the
			// control server stopped in between, or the write failed. Only
			// the end is left, whatever became of the server; reading them
			// again could lose the bundle.
			outcome := j.outcome
			if j.CancelRequested {
				outcome = StateCanceled
			}
			_ = s.finish(ctx, j, outcome, "")
			return
		}
		if j.State == StateCollecting && t.until.IsZero() {
			// Every try, and the waits between them, share the time the
			// artifacts may take: the server stays up for it.
			t.until = s.clock.Now().Add(CollectTimeout)
			// What a control server that was killed had read so far.
			_ = os.Remove(filepath.Join(s.dir(j.ID), artifactsName))
		}
		if j.CancelRequested {
			s.cancelNow(ctx, j)
			return
		}
		if j.State == StateRunning {
			// Looked at before the server is: whether it can be reached,
			// or read at all, doesn't give the job more time.
			t.deadline = j.deadline()
			if last := began.Add(LastLook); !t.deadline.IsZero() && j.attached != attachNone && t.deadline.Before(last) {
				t.deadline = last
			}
			if t.expired(s.clock.Now()) {
				if err := s.decide(ctx, j, jobrun.Result{State: jobrun.StateTimedOut}); err != nil {
					s.log.Error("runs: timing out a job; trying again", "job", id, "error", err.Error())
					s.wait(ctx, r, PollInterval)
				} else {
					t = tries{}
				}
				continue
			}
		}
		v, err := s.o.Servers.Get(ctx, j.VMID)
		switch {
		case errors.Is(err, vms.ErrNotFound):
			_ = s.finish(ctx, j, StateErrored, "the job's server is gone")
			return
		case err != nil:
			if !s.wait(ctx, r, PollInterval) {
				return
			}
			continue
		}
		problem := serverProblem(v)
		switch j.State {
		case StateStarting:
			waiting := v.State == vms.StatePending || v.State == vms.StateProvisioning || v.State == vms.StateBootstrapping
			switch {
			case problem == "":
				if err := s.setRunning(ctx, j); err != nil {
					s.log.Error("runs: starting a job", "job", id, "error", err.Error())
					return
				}
			case waiting:
				if !s.wait(ctx, r, PollInterval) {
					return
				}
			default:
				_ = s.finish(ctx, j, StateErrored, strings.Replace(problem, "server is", "server didn't start: it is", 1))
				return
			}
		case StateRunning:
			if problem != "" {
				_ = s.finish(ctx, j, StateErrored, problem)
				return
			}
			moved, progressed, err := s.attach(ctx, r, j, t.deadline)
			if moved {
				// The deadline was the command's: what follows it has a
				// time of its own.
				t = tries{}
			} else if progressed {
				t = tries{deadline: t.deadline}
			}
			switch {
			case moved || err == nil:
			case s.again(ctx, r, id, "following a job", &t, err):
			default:
				why := hopeless(err)
				if why == "" {
					why = serverText(err.Error())
				}
				_ = s.finish(ctx, j, StateErrored, "the job couldn't be followed on its server: "+why)
				return
			}
		case StateCollecting:
			if problem != "" {
				s.setArtifacts(ctx, j.ID, Artifacts{State: ArtifactsFailed, Error: problem}, nil)
			} else if failed := s.collect(ctx, r, j, t.until); failed != nil {
				if s.again(ctx, r, id, "reading a job's artifacts", &t, failed) {
					continue
				}
				why := hopeless(failed)
				if why == "" {
					why = failed.msg
				}
				s.setArtifacts(ctx, j.ID, Artifacts{State: ArtifactsFailed, Error: why}, nil)
			}
			if ctx.Err() != nil {
				return
			}
			select {
			case <-r.cancel:
				_ = s.finish(ctx, j, StateCanceled, "")
			default:
				_ = s.finish(ctx, j, j.outcome, "")
			}
			return
		}
	}
}

// tries counts the sessions of a job that failed in a row.
type tries struct {
	fails int
	// offline is set while the job waits for its server's agent to
	// connect again, to log it once.
	offline bool
	// until, when set, is when the job stops trying to read its
	// artifacts.
	until time.Time
	// deadline, when set, is when the job stops following its command
	// and is timed out (Job.deadline).
	deadline time.Time
}

// expired reports whether the job's command is out of time.
func (t *tries) expired(now time.Time) bool { return !t.deadline.IsZero() && !now.Before(t.deadline) }

// deadline is when the job's command is out of time, whatever its
// server's runner did: its longest runtime and a grace after it started.
// It is zero for a job without a longest runtime. Both are stored with
// the job, so a restart of the control server changes nothing.
func (j Job) deadline() time.Time {
	if j.MaxRuntime <= 0 || j.StartedAt.IsZero() {
		return time.Time{}
	}
	return j.StartedAt.Add(j.MaxRuntime + BackstopGrace)
}

// again waits after a session of the job that failed with err, and
// reports whether the job tries another: not when none can do better
// (hopeless), after MaxAttachFailures in a row, or when the wait would
// reach t.until. A wait ends at t.deadline, where the job is timed out
// rather than given up. A server whose agent isn't connected doesn't count as a
// failure: it isn't flagged as missing its agent (serverProblem), so the
// agent is expected back, as after a restart of the control server, and
// the job waits for it until the flag ends the wait. doing says in the
// log what the session was for. A service that stops ends the wait, and
// again reports true: the caller's loop sees it.
func (s *Service) again(ctx context.Context, r *runner, id, doing string, t *tries, err error) bool {
	if hopeless(err) != "" {
		return false
	}
	now := s.clock.Now()
	if t.expired(now) {
		return true
	}
	wait, away := PollInterval, agentOffline(err)
	if !away {
		if t.fails++; t.fails >= MaxAttachFailures {
			return false
		}
		wait = min(time.Duration(t.fails)*AttachBackoff, MaxAttachBackoff)
	}
	if !t.until.IsZero() && !now.Add(wait).Before(t.until) {
		return false
	}
	if !t.deadline.IsZero() {
		wait = min(wait, t.deadline.Sub(now))
	}
	switch {
	case !away:
		s.log.Warn("runs: "+doing+"; trying again", "job", id, "error", serverText(err.Error()))
	case !t.offline:
		t.offline = true
		s.log.Info("runs: a job's server isn't connected; waiting for its agent", "job", id)
	}
	s.wait(ctx, r, wait)
	return true
}

// hopeless is why no later session of the job can do better than the one
// that failed with err, safe to show, or "" when one may.
func hopeless(err error) string {
	if signInLapsed(err) {
		return lapsedMessage
	}
	if r, ok := errors.AsType[*gateway.Refusal](err); ok && r.Code == gateway.CodeUserDisabled {
		return disabledMessage
	}
	return ""
}

// disabledMessage is why a job whose owner was disabled can't go on.
const disabledMessage = "its owner's account is disabled, so no session can be opened as them"

// agentOffline reports whether a session couldn't be opened because the
// server's agent isn't connected right now.
func agentOffline(err error) bool {
	r, ok := errors.AsType[*gateway.Refusal](err)
	return ok && r.Code == gateway.CodeAgentOffline
}

// lapsedMessage is why a job whose owner's sign-in lapsed can't go on.
const lapsedMessage = "its owner's sign-in through the auth proxy lapsed, so no session can be opened as them; " +
	"sign in to Tidepool again, then run the job again"

// signInLapsed reports whether a session was refused because the job's
// owner hasn't signed in through the auth proxy recently
// (gateway.CodeProxyStale). No later session does better until they do.
func signInLapsed(err error) bool {
	r, ok := errors.AsType[*gateway.Refusal](err)
	return ok && r.Code == gateway.CodeProxyStale
}

// setRunning records that the job's server runs: its command starts
// now.
func (s *Service) setRunning(ctx context.Context, j Job) error {
	_, err := s.st.DB().ExecContext(ctx, `UPDATE run_jobs SET state = 'running', started_at = ? WHERE id = ? AND state = 'starting'`,
		s.clock.Now().UTC(), j.ID)
	s.changed(j.ID)
	return err
}

// capBuffer keeps the first max bytes written to it.
type capBuffer struct {
	mu  sync.Mutex
	b   []byte
	max int
	// mark, when set, is a line whose arrival calls onMark, once.
	mark   string
	onMark func()
}

func (c *capBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	if room := c.max - len(c.b); room > 0 {
		c.b = append(c.b, p[:min(room, len(p))]...)
	}
	var seen func()
	if c.onMark != nil && strings.Contains("\n"+string(c.b), "\n"+c.mark+"\n") {
		seen, c.onMark = c.onMark, nil
	}
	c.mu.Unlock()
	if seen != nil {
		seen()
	}
	return len(p), nil
}

func (c *capBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.b)
}

// maxServerText is the most bytes kept of what a server said of a
// failure.
const maxServerText = 300

// serverText makes what a server said of a failure safe to log, store
// and show: on one line, without control characters, and the start of it
// when it is long. The server's owner decides what it says.
func serverText(text string) string {
	// Invalid bytes grow to three each.
	text = strings.Join(strings.Fields(vms.Printable(text, 3*len(text))), " ")
	if len(text) > maxServerText {
		text = strings.ToValidUTF8(text[:maxServerText], "") + "..."
	}
	return text
}

// message is the first of the server's runner's own messages on a
// session's stderr, `tidepool: <message>`, or "".
func message(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if msg, ok := strings.CutPrefix(strings.TrimSpace(line), "tidepool: "); ok {
			return msg
		}
	}
	return ""
}

// open opens a session of the job on its server, as its user.
func (s *Service) open(ctx context.Context, j Job, command string, artifacts bool, stderr io.Writer) (Session, error) {
	u, err := s.o.User(ctx, j.UserID)
	if err != nil {
		return nil, fmt.Errorf("reading the job's user: %w", err)
	}
	return s.o.Open(ctx, gateway.JobRequest{User: u, ClientIP: j.ClientIP, Server: j.VMID, Command: command, Artifacts: artifacts,
		Stderr: stderr})
}

// setAttached records how far the job's command got to its server.
func (s *Service) setAttached(ctx context.Context, id string, attached int) error {
	_, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE run_jobs SET attached = ? WHERE id = ?`, attached, id)
	return err
}

// attach starts the job's command on its server, or follows it from the
// output kept so far, until it ends, and records how it ended. It
// reports whether the job moved on; false with an error is a session
// that couldn't be opened or ended early, or an end that couldn't be
// recorded, which the caller tries again, and false without one a cancel
// or the service stopping. progressed is set when the session brought
// output or stayed up for AttachSettled: the server was reached, so the
// failures before it no longer count. A session, or the wait for one to
// open, ends at the deadline when there is one, and the job is timed out.
//
// The command is started by one session only. That it was sent is
// recorded before the session opens, and taken back only when the
// session couldn't be opened at all, so whatever is lost between the two
// (the control server, the session) leaves a job that is followed and
// never started again: a server that no longer has the command then
// reports it lost.
func (s *Service) attach(ctx context.Context, r *runner, j Job, deadline time.Time) (moved, progressed bool, err error) {
	if err := os.MkdirAll(s.dir(j.ID), 0o700); err != nil {
		return false, false, err
	}
	f, err := os.OpenFile(filepath.Join(s.dir(j.ID), outputName), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600) // #nosec G304 -- the id is a job's.
	if err != nil {
		return false, false, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return false, false, err
	}
	// What is on the disk is what the job has: the next output follows it.
	size := info.Size()
	had := size
	s.grow(j.ID, size)

	start := j.attached == attachNone
	if start {
		if err := s.setAttached(ctx, j.ID, attachSent); err != nil {
			return false, false, err
		}
	}
	// unsent takes the send back: nothing reached the server, so the
	// next session starts the command.
	unsent := func() {
		if !start {
			return
		}
		if aerr := s.setAttached(ctx, j.ID, attachNone); aerr != nil {
			s.log.Error("runs: a job's command wasn't sent, which couldn't be recorded; it won't be started",
				"job", j.ID, "error", aerr.Error())
		}
	}
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	var started atomic.Bool
	started.Store(j.attached == attachStarted)
	stderr := &capBuffer{max: maxStderr}
	if start {
		// The server's runner says once it has the command.
		stderr.mark, stderr.onMark = jobrun.StartedLine, func() {
			started.Store(true)
			if aerr := s.setAttached(ctx, j.ID, attachStarted); aerr != nil {
				s.log.Warn("runs: recording that a job's command started", "job", j.ID, "error", aerr.Error())
			}
			s.changed(j.ID)
		}
	}
	var timedOut, canceled atomic.Bool
	opened := s.clock.Now()
	if !deadline.IsZero() {
		// The server's runner ends the command at its longest runtime;
		// this is for one that doesn't, or can't be reached.
		t := s.clock.AfterFunc(max(deadline.Sub(opened), 0), func() {
			timedOut.Store(true)
			cancel()
		})
		defer t.Stop()
	}
	go func() {
		select {
		case <-r.cancel:
			canceled.Store(true)
			cancel()
		case <-actx.Done():
		}
	}()
	sess, err := s.open(actx, j, CommandLine(s.o.Executable, j, size, start), false, stderr)
	if err != nil {
		unsent()
		if timedOut.Load() || canceled.Load() || ctx.Err() != nil {
			// The loop sees which.
			return false, false, nil
		}
		return false, false, err
	}
	defer func() { _ = sess.Close() }()
	if start {
		// The session that starts the command hands the server's runner
		// the token its result is signed with.
		_, _ = io.WriteString(sess, j.token+"\n")
	}
	_ = sess.CloseInput()

	truncated := j.OutputTruncated
	buf := make([]byte, 32<<10)
	for {
		n, rerr := sess.Read(buf)
		if n > 0 {
			p := buf[:n]
			if room := jobrun.MaxOutput - size; int64(len(p)) > room {
				p, truncated = p[:max(room, 0)], true
			}
			if len(p) > 0 {
				if _, err := f.Write(p); err != nil {
					return false, size > had, err
				}
				size += int64(len(p))
				s.grow(j.ID, size)
			}
		}
		if rerr != nil {
			break
		}
	}
	if refused := sess.Refusal(); refused != nil {
		// The gateway refused the session: it ran nothing on the server,
		// which wasn't reached or took no more sessions. That is no end
		// of the job's command, whatever the session's status says.
		unsent()
		return false, false, refused
	}
	progressed = size > had || s.clock.Now().Sub(opened) >= AttachSettled
	if _, err := s.st.DB().ExecContext(context.WithoutCancel(ctx), `UPDATE run_jobs SET output_bytes = ?, output_truncated = ?
		WHERE id = ?`, size, truncated, j.ID); err != nil {
		return false, progressed, err
	}
	j.OutputBytes, j.OutputTruncated = size, truncated
	switch {
	case canceled.Load() || ctx.Err() != nil:
		// The loop sees the cancel; a stopping service leaves the job
		// for the next one.
		return false, progressed, nil
	case timedOut.Load():
		err = s.decide(ctx, j, jobrun.Result{State: jobrun.StateTimedOut})
		return err == nil, progressed, err
	}
	res, ok := jobrun.ParseResult(stderr.String())
	status, exited := sess.Exit()
	switch {
	case ok && res.State == jobrun.StateLost && !started.Load():
		// The command was sent, and nothing ever said the server had it:
		// the control server stopped, or the session ended, in between.
		err = s.finish(ctx, j, StateErrored, "the job's server couldn't be told to start its command: the control server "+
			"stopped, or its session ended, while the command was sent; it isn't sent again")
	case ok && res.State == jobrun.StateLost:
		err = s.finish(ctx, j, StateErrored, "the job's command was lost on its server, as after a reboot; it isn't run again")
	case ok && res.State == jobrun.StateUnwritten:
		why := serverText(res.Error)
		if why == "" {
			why = "its disk may be full"
		}
		err = s.finish(ctx, j, StateErrored, "the job's command ended, but its result couldn't be written on its server: "+why)
	case ok && !res.Verify(j.token):
		err = s.finish(ctx, j, StateErrored, "the job's result on its server wasn't written by Tidepool, so it isn't trusted")
	case ok:
		if end := j.deadline(); !end.IsZero() && !s.clock.Now().Before(end) && res.EndedAt.After(end) {
			// A last look found a command that ended, but too late.
			res = jobrun.Result{State: jobrun.StateTimedOut, Truncated: res.Truncated}
		}
		err = s.decide(ctx, j, res)
	case exited && status != 0:
		err = s.finish(ctx, j, StateErrored, "the job couldn't be run on its server: "+runnerFailure(status, stderr.String()))
	default:
		err = errors.New("the session to the job's server ended before the command did")
	}
	return err == nil, progressed, err
}

// runnerFailure is why the server's runner ended with status without a
// result: its own message, or what the shell said of it. Only a shell
// that couldn't find the runner (status 127) means an agent too old to
// run jobs.
func runnerFailure(status int, stderr string) string {
	if msg := serverText(message(stderr)); msg != "" {
		return msg
	}
	if status == 127 {
		return "the server's agent is too old to run jobs; upgrade it, or use an image with a newer one"
	}
	msg := fmt.Sprintf("its runner ended with status %d", status)
	// The runner's own word that it started isn't why it ended.
	stderr = strings.TrimPrefix(strings.TrimSpace(stderr), jobrun.StartedLine)
	if line := serverText(strings.SplitN(strings.TrimSpace(stderr), "\n", 2)[0]); line != "" {
		msg += ": " + line
	}
	return msg
}

// grow records how much output the job has and wakes its watchers.
func (s *Service) grow(id string, size int64) {
	s.mu.Lock()
	s.sizes[id] = size
	s.mu.Unlock()
	s.changed(id)
}

// decide records how the job's command ended, and moves the job on: to
// collecting when it has artifacts to read, and otherwise to its end.
func (s *Service) decide(ctx context.Context, j Job, res jobrun.Result) error {
	// The signal's name is the server's word, though the result is signed:
	// its owner can read the key there.
	signal := serverText(res.Signal)
	outcome := StateFailed
	var exit sql.NullInt64
	switch res.State {
	case jobrun.StateTimedOut:
		outcome = StateTimedOut
	case jobrun.StateCanceled:
		outcome = StateCanceled
	default:
		exit = sql.NullInt64{Int64: int64(res.ExitCode), Valid: true}
		if res.ExitCode == 0 {
			outcome = StatePassed
		}
	}
	ctx = context.WithoutCancel(ctx)
	if _, err := s.st.DB().ExecContext(ctx, `UPDATE run_jobs SET exit_code = ?, signal = ?, outcome = ?,
		output_truncated = output_truncated OR ? WHERE id = ?`, exit, sql.NullString{String: signal, Valid: signal != ""},
		string(outcome), res.Truncated, j.ID); err != nil {
		return err
	}
	if j.ArtifactPath == "" || outcome == StateCanceled {
		return s.finish(ctx, j, outcome, "")
	}
	_, err := s.st.DB().ExecContext(ctx, `UPDATE run_jobs SET state = 'collecting' WHERE id = ? AND state = 'running'`, j.ID)
	s.changed(j.ID)
	return err
}

// cancelNow cancels the job: a running one's command is asked to stop
// on its server, for at most StopTimeout, and the job ends canceled, its
// server terminated whatever the ask came to.
func (s *Service) cancelNow(ctx context.Context, j Job) {
	if j.State == StateRunning {
		sctx, cancel := context.WithCancel(ctx)
		t := s.clock.AfterFunc(StopTimeout, cancel)
		stderr := &capBuffer{max: maxStderr}
		if sess, err := s.open(sctx, j, StopLine(s.o.Executable, j), false, stderr); err == nil {
			_ = sess.CloseInput()
			_, _ = io.Copy(io.Discard, sess)
			_ = sess.Close()
		}
		t.Stop()
		cancel()
	}
	_ = s.finish(ctx, j, StateCanceled, "")
}

// summary is the feed's line for a job that ended.
func summary(j Job, state State, now time.Time) string {
	word := strings.ReplaceAll(string(state), "_", " ")
	line := brief(j.Command) + "  " + word
	if !j.StartedAt.IsZero() && (state == StatePassed || state == StateFailed || state == StateTimedOut) {
		line += " in " + config.FormatDuration(now.Sub(j.StartedAt).Round(time.Second))
	}
	return line
}

// finish ends the job in state: its row, the audit log (job.end, by the
// system) and the feed, in one transaction, and then its server. A job
// that failed and asked to keep its server keeps it in that transaction
// too, as an ordinary server of the owner's, unless one of their server
// quotas refuses one more: the job then says why (KeepRefused) and its
// server is terminated like any other job's. Nothing happens to a job
// that ended already. An error, which is logged, is an end that wasn't
// recorded: the job is as it was.
func (s *Service) finish(ctx context.Context, j Job, state State, errMsg string) error {
	ctx = audit.WithActor(context.WithoutCancel(ctx), audit.System)
	now := s.clock.Now().UTC()
	keep := false
	ended := false
	err := s.o.Feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
		ended = false
		keep = j.KeepOnFailure && state == StateFailed
		refused := ""
		if keep {
			var err error
			switch refused, err = s.o.Servers.KeepJobTx(ctx, tx, record, j.VMID); {
			case errors.Is(err, vms.ErrNotFound):
				// The server is gone, or no longer a job's.
				keep = false
			case err != nil:
				return err
			case refused != "":
				keep = false
			}
		}
		res, err := tx.ExecContext(ctx, `UPDATE run_jobs SET state = ?, outcome = NULL, error = ?, ended_at = ?, keep_until = ?,
			cancel_requested = 0, server_kept = ?, keep_refused = ? WHERE id = ? AND state IN ('starting', 'running', 'collecting')`,
			string(state), sql.NullString{String: errMsg, Valid: errMsg != ""}, now,
			now.Add(s.o.Config().JobStorage.Retention.Std()), keep, sql.NullString{String: refused, Valid: refused != ""}, j.ID)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			if keep {
				// The job ended already: its server isn't kept twice.
				return errEnded
			}
			return nil
		}
		ended = true
		details := map[string]any{"state": string(state), "vm_id": j.VMID, "server_kept": keep}
		if refused != "" {
			details["keep_refused"] = refused
		}
		if errMsg != "" {
			details["error"] = errMsg
		}
		var exit sql.NullInt64
		if err := tx.QueryRowContext(ctx, `SELECT exit_code FROM run_jobs WHERE id = ?`, j.ID).Scan(&exit); err != nil {
			return err
		}
		if exit.Valid {
			details["exit_code"] = exit.Int64
		}
		if err := s.o.Recorder.RecordTx(ctx, tx, audit.Entry{Action: "job.end", Target: target(j), Details: details}); err != nil {
			return err
		}
		return record(s.entry(ctx, j, "job."+string(state), summary(j, state, now)))
	})
	if errors.Is(err, errEnded) {
		return nil
	}
	if err != nil {
		s.log.Error("runs: ending a job", "job", j.ID, "error", err.Error())
		return err
	}
	s.changed(j.ID)
	if !ended || keep {
		return nil
	}
	s.terminate(ctx, j.VMID, string(state))
	return nil
}

// errEnded undoes the transaction of a finish that found its job ended.
var errEnded = errors.New("runs: the job ended already")

// StopLine is what the session that stops a job's command runs.
func StopLine(executable string, j Job) string {
	return fmt.Sprintf("%s job-run --mode stop --id %s", executable, j.ID)
}

// terminate terminates a job's server; one that is going or gone
// already is fine. A failure is logged, and reap tries again.
func (s *Service) terminate(ctx context.Context, vmID, state string) {
	_, _, err := s.o.Servers.TerminateFor(ctx, vmID, "job_"+state)
	if err != nil && !errors.Is(err, vms.ErrState) && !errors.Is(err, vms.ErrNotFound) {
		s.log.Error("runs: terminating a job's server", "vm", vmID, "error", err.Error())
	}
}

// reap terminates the servers of ended jobs that weren't kept and are
// still there, as when the terminate failed or the control server
// stopped between a job's end and it.
func (s *Service) reap(ctx context.Context) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT j.vm_id, j.state FROM run_jobs j JOIN vms v ON v.id = j.vm_id
		WHERE j.state NOT IN ('starting', 'running', 'collecting') AND j.server_kept = 0 AND v.is_job = 1
		AND v.state NOT IN ('terminating', 'terminated')`)
	if err != nil {
		if ctx.Err() == nil {
			s.log.Error("runs: finding ended jobs' servers", "error", err.Error())
		}
		return
	}
	type left struct{ vm, state string }
	var list []left
	for rows.Next() {
		var l left
		if rows.Scan(&l.vm, &l.state) == nil {
			list = append(list, l)
		}
	}
	_ = rows.Close()
	for _, l := range list {
		s.terminate(audit.WithActor(ctx, audit.System), l.vm, l.state)
	}
}

// Sweep deletes the output and artifacts of the jobs past their
// retention (jobs.retention), and returns how many jobs it cleared.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	now := s.clock.Now().UTC()
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT id, coalesce(artifacts_ref, '') FROM run_jobs
		WHERE keep_until IS NOT NULL AND keep_until <= ? ORDER BY seq`, now)
	if err != nil {
		return 0, err
	}
	type expired struct{ id, ref string }
	var list []expired
	for rows.Next() {
		var e expired
		if err := rows.Scan(&e.id, &e.ref); err != nil {
			_ = rows.Close()
			return 0, err
		}
		list = append(list, e)
	}
	if err := rows.Close(); err != nil {
		return 0, err
	}
	n := 0
	for _, e := range list {
		if e.ref != "" {
			b, err := s.archive()
			if err == nil {
				err = b.Delete(ctx, e.ref)
			}
			if err != nil {
				// The next sweep tries again; the job keeps its date.
				s.log.Warn("runs: deleting a job's archived artifacts", "job", e.id, "error", err.Error())
				continue
			}
		}
		if err := os.RemoveAll(s.dir(e.id)); err != nil {
			s.log.Warn("runs: deleting a job's output", "job", e.id, "error", err.Error())
			continue
		}
		if err := s.st.Tx(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, `UPDATE run_jobs SET keep_until = NULL, output_bytes = 0, artifacts_ref = NULL,
				artifacts_state = CASE WHEN artifacts_state = 'collected' THEN 'expired' ELSE artifacts_state END
				WHERE id = ?`, e.id); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, `DELETE FROM run_job_files WHERE job_id = ?`, e.id)
			return err
		}); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}
