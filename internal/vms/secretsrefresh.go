package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// A refresh of a running server's secrets (§7.19.2): the owner asks,
// the control server audits it and writes a secrets step line, and the
// server's agent reads its plan again and runs the secrets step on its
// own, reporting its end. It follows a run of the owner's dotfiles
// again (RunDotfiles): one at a time on a server, which both the agent
// and the control server hold to, a cap per user, and an id that the
// agent's report carries.

// SecretsRefresher asks a server's agent to start the refresh of its
// secrets with the id, or, for the id 0, only whether it has one under
// way: a call through the server's tunnel, which answers at once. Its
// answers are a DotfilesRunner's: DotfilesIdle, DotfilesStarted or
// DotfilesTaken. An error that is ErrSecretsUnanswered means the agent
// was asked and its answer was lost, so the refresh may have started.
type SecretsRefresher func(ctx context.Context, vmID string, run int64) (AgentAnswer, error)

// ErrSecretsUnanswered is a SecretsRefresher's error when the agent
// took the request and its answer didn't come.
var ErrSecretsUnanswered = errors.New("vms: the agent's answer to the secrets refresh was lost")

// ErrNoSecretsRefresh means a server's secrets can't be refreshed now:
// it isn't running, or its agent isn't connected or can't refresh them.
var ErrNoSecretsRefresh = errors.New("vms: the server's agent can't refresh secrets now")

// ErrSecretsRefreshing means the server has a refresh under way.
var ErrSecretsRefreshing = errors.New("vms: a secrets refresh is under way on the server")

// ErrSecretsRefreshBusy means the user asked for MaxSecretsRefreshes
// refreshes in the last minute.
var ErrSecretsRefreshBusy = errors.New("vms: too many secrets refreshes were asked for")

const (
	// MaxSecretsRefreshes is how many refreshes a user may ask for in a
	// minute, over all their servers.
	MaxSecretsRefreshes = 6
	// SecretsRefreshTimeout is the agent's limit on a refresh.
	SecretsRefreshTimeout = 2 * time.Minute
	// secretsRefreshStale is how long after it was asked a refresh that
	// never reported its end is taken for over: the agent's limit and a
	// margin.
	secretsRefreshStale = SecretsRefreshTimeout + 2*time.Minute
)

// SecretsRefresh is a refresh of a server's secrets that was started.
type SecretsRefresh struct {
	// EventID is the progress line that records the request: the
	// refresh's end is the secrets step line after it.
	EventID int64
}

// RefreshSecrets starts a refresh of the running server's secrets
// (§7.19.2) and returns at once: the agent reads its plan again and
// fetches them on its own, and its report becomes a secrets step line
// in the server's progress log (ReportSecrets). The request is audited
// (secrets.refresh) and written to the log before the agent is asked. A
// server that isn't running, or whose agent can't be reached or can't
// refresh secrets, answers ErrNoSecretsRefresh; one with a refresh
// under way, ErrSecretsRefreshing; and an owner who asked for too many,
// ErrSecretsRefreshBusy. A refresh the log has under way that the agent
// says it doesn't have, as after the agent started again, is ended
// first. When the agent's answer is lost the refresh stays under way,
// so that its report is taken if it started, until it is stale.
func (s *Service) RefreshSecrets(ctx context.Context, id string) (SecretsRefresh, error) {
	v, err := s.Get(ctx, id)
	if err != nil {
		return SecretsRefresh{}, err
	}
	if v.State != StateRunning || s.secRun == nil {
		return SecretsRefresh{}, ErrNoSecretsRefresh
	}
	now := s.clock.Now().UTC()
	if !s.secRuns.take(v.OwnerID, now) {
		return SecretsRefresh{}, ErrSecretsRefreshBusy
	}
	if err := s.endLostSecrets(ctx, id, now); err != nil {
		return SecretsRefresh{}, err
	}
	var run SecretsRefresh
	err = s.st.Tx(ctx, func(tx *sql.Tx) error {
		run = SecretsRefresh{}
		var at sql.NullTime
		var state State
		if err := tx.QueryRowContext(ctx, `SELECT state, secrets_refresh_at FROM vms WHERE id = ?`, id).Scan(&state, &at); err != nil {
			return err
		}
		if state != StateRunning {
			return ErrNoSecretsRefresh
		}
		if at.Valid && now.Sub(at.Time) < secretsRefreshStale {
			return ErrSecretsRefreshing
		}
		if err := s.rec.RecordTx(ctx, tx, audit.Entry{Action: "secrets.refresh", Target: target(v),
			Details: map[string]any{"status": "requested"}}); err != nil {
			return err
		}
		e, err := s.addLineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepSecrets, Status: StatusStarted,
			Detail: "the owner asked to fetch the server's secrets again"})
		if err != nil {
			return err
		}
		run.EventID = e.ID
		_, err = tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = ?, secrets_refresh_id = ? WHERE id = ?`, now, e.ID, id)
		return err
	})
	if err != nil {
		return SecretsRefresh{}, err
	}
	ans, err := s.secRun(ctx, id, run.EventID)
	switch {
	case err == nil && ans.State == DotfilesStarted:
		return run, nil
	case errors.Is(err, ErrSecretsUnanswered):
		// It may run: its report says, or the stale window ends it.
		s.log.Warn("vms: the agent's answer to a secrets refresh was lost", "vm", id, "error", agentReason(err))
		return run, nil
	}
	// The agent took no refresh: the log says so, and the server is
	// free for another.
	why, out := "the server's agent has a secrets refresh under way", ErrSecretsRefreshing
	if err != nil {
		reason := agentReason(err)
		s.log.Warn("vms: starting a secrets refresh failed", "vm", id, "error", reason)
		why, out = "the server's agent couldn't be asked: "+reason, fmt.Errorf("%w: %s", ErrNoSecretsRefresh, reason)
	}
	if err := s.endSecrets(context.WithoutCancel(ctx), id, run.EventID, StatusFailed, why); err != nil {
		return SecretsRefresh{}, err
	}
	return SecretsRefresh{}, out
}

// endLostSecrets ends the refresh the server has under way when its
// agent says it has none, as an agent that started again does: the
// refresh ended without its report. An agent that can't be asked, or
// that has one, leaves it.
func (s *Service) endLostSecrets(ctx context.Context, id string, now time.Time) error {
	var at sql.NullTime
	var run int64
	err := s.st.ReadDB().QueryRowContext(ctx, `SELECT secrets_refresh_at, secrets_refresh_id FROM vms WHERE id = ?`, id).Scan(&at, &run)
	if err != nil || !at.Valid || now.Sub(at.Time) >= secretsRefreshStale {
		return err
	}
	ans, err := s.secRun(ctx, id, 0)
	if err != nil || ans.State != DotfilesIdle {
		return nil
	}
	status, detail := ans.lostEnd(run, "the refresh ended without a report, as when the server's agent started again")
	return s.endSecrets(ctx, id, run, status, detail)
}

// endSecrets ends the refresh with the id, which the agent never took
// or no longer has, with a line of the status.
func (s *Service) endSecrets(ctx context.Context, id string, run int64, status, why string) error {
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = NULL WHERE id = ? AND secrets_refresh_at IS NOT NULL AND secrets_refresh_id = ?`, id, run)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepSecrets, Status: status, Detail: Printable(why, MaxDetail)})
	})
}

// SecretsReport is the agent's report of the end of a refresh of the
// server's secrets: succeeded or failed, with the secrets fetched and
// skipped, by name and store.
type SecretsReport struct {
	// Run is the refresh's id, SecretsRefresh.EventID.
	Run    int64
	Status string
	Detail string
}

// ReportSecrets adds the report to the server's progress log as a
// secrets step line, its detail made printable and cut to MaxDetail
// bytes, and ends the refresh. A report for a server without a refresh
// under way, or of another refresh than the one it has, is dropped.
// Another status than succeeded or failed is ErrBadReport.
func (s *Service) ReportSecrets(ctx context.Context, id string, r SecretsReport) error {
	if r.Status != StatusSucceeded && r.Status != StatusFailed {
		return ErrBadReport
	}
	detail := Printable(r.Detail, MaxDetail)
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = NULL
			WHERE id = ? AND secrets_refresh_at IS NOT NULL AND secrets_refresh_id = ?`, id, r.Run)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil
		}
		return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepSecrets, Status: r.Status, Detail: detail})
	})
}
