package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
)

// Scheduled refreshes of the running servers' secrets (§7.19.2), every
// secrets.refresh_interval of the server's template version, off by
// default. They go to the agent as the owner's do (RefreshSecrets), one at
// a time on a server, and aren't counted among the owner's a minute. Only
// the first of failures in a row, the refresh that ends them, and a change
// in which of the owner's refs are skipped are written to the progress log,
// and the first two to the audit log.

const (
	// SecretsWarnAfter is how many scheduled refreshes fail in a row before
	// the server's owner and the admins are warned.
	SecretsWarnAfter = 3
	// SecretsCheckWait is how long RunSecretsRefreshes waits between two
	// looks for refreshes that are due.
	SecretsCheckWait = 30 * time.Second
	// secretsAskFor is how long an agent that can't be asked, as one that
	// is connecting again, is asked before the refresh counts as failed.
	secretsAskFor = 5 * time.Minute
	// secretsJitter is the most a refresh is put off by, as a part of the
	// interval, so servers started together don't ask the stores at once.
	secretsJitter = 0.1
	// maxSecretsAsks is how many agents are asked at once.
	maxSecretsAsks = 8
	// maxSecretsError bounds what is kept of the last failure's detail.
	maxSecretsError = 1 << 10
)

// SecretsHealth is how the refreshes of a server's secrets go.
type SecretsHealth struct {
	// At is when the server last fetched its secrets, at a start or a
	// refresh; zero when it never did.
	At time.Time
	// Failures is how many scheduled refreshes failed in a row, Since when
	// the first of them did, and Error why the last did.
	Failures int
	Since    time.Time
	Error    string
}

// Warn reports whether the owner and the admins are warned.
func (h SecretsHealth) Warn() bool { return h.Failures >= SecretsWarnAfter }

// SecretsInterval is how often the server's secrets are refreshed, by its
// template version; 0 for never.
func (s *Service) SecretsInterval(ctx context.Context, v VM) (time.Duration, error) {
	set, err := s.settings(ctx, versions{}, v)
	if err != nil {
		return 0, fmt.Errorf("vms: reading the template of %s: %w", v.ID, err)
	}
	return set.Secrets.RefreshInterval.Std(), nil
}

// secretsDue is when the refresh after now is due, NULL without an
// interval.
func (s *Service) secretsDue(now time.Time, interval time.Duration) sql.NullTime {
	if interval <= 0 {
		return sql.NullTime{}
	}
	return sql.NullTime{Time: now.Add(interval + s.secretsDelay(interval)), Valid: true}
}

// secretsDelay is a random part of the interval, at most secretsJitter.
func (s *Service) secretsDelay(interval time.Duration) time.Duration {
	random := rand.Float64 // #nosec G404 -- it spreads load, nothing more.
	if s.secretsRandom != nil {
		random = s.secretsRandom
	}
	return time.Duration(secretsJitter * random() * float64(interval))
}

// RunSecretsRefreshes starts the scheduled refreshes that are due until ctx
// ends. Those that came due while the control server was down are spread
// out rather than all asked for at once.
func (s *Service) RunSecretsRefreshes(ctx context.Context) {
	for first := true; ; first = false {
		if err := s.CheckSecretsRefreshes(ctx, first); err != nil && ctx.Err() == nil {
			s.log.Error("vms: checking for secrets refreshes that are due", "error", err.Error())
		}
		t := s.clock.NewTimer(SecretsCheckWait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C():
		}
	}
}

// dueSecrets is what the schedule knows of a running server.
type dueSecrets struct {
	due, at   sql.NullTime
	run       int64
	scheduled bool
}

// CheckSecretsRefreshes starts the scheduled refreshes that are due and
// waits until their agents were asked, and ends those whose report never
// came as failed. late puts those off that are long due.
func (s *Service) CheckSecretsRefreshes(ctx context.Context, late bool) error {
	if s.secRun == nil {
		return nil
	}
	list, err := s.List(ctx, Filter{State: StateRunning})
	if err != nil {
		return err
	}
	known, err := s.dueSecrets(ctx)
	if err != nil {
		return err
	}
	cache := versions{}
	slots := make(chan struct{}, maxSecretsAsks)
	var asked sync.WaitGroup
	defer asked.Wait()
	for _, v := range list {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d, ok := known[v.ID]
		if !ok || v.Pool == PoolUnclaimed {
			continue
		}
		now := s.clock.Now().UTC()
		if d.scheduled && d.at.Valid && now.Sub(d.at.Time) >= secretsRefreshStale {
			if err := s.endSecrets(ctx, v.ID, d.run, StatusFailed, "the server's agent didn't say how the refresh ended"); err != nil {
				s.log.Error("vms: ending a secrets refresh", "vm", v.ID, "error", err.Error())
			}
			continue
		}
		set, err := s.settings(ctx, cache, v)
		if err != nil {
			s.log.Error("vms: reading a server's template for its secrets", "vm", v.ID, "error", err.Error())
			continue
		}
		interval := set.Secrets.RefreshInterval.Std()
		if interval <= 0 {
			continue
		}
		if !d.due.Valid || (late && now.Sub(d.due.Time) > secretsAskFor) {
			next := s.secretsDue(now, interval)
			if d.due.Valid {
				next.Time = now.Add(s.secretsDelay(interval))
			}
			if _, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET secrets_refresh_due_at = ? WHERE id = ? AND state = ?`,
				next, v.ID, string(StateRunning)); err != nil {
				return err
			}
			continue
		}
		if now.Before(d.due.Time) {
			continue
		}
		slots <- struct{}{}
		asked.Go(func() {
			defer func() { <-slots }()
			if err := s.scheduledRefresh(ctx, v.ID, interval, d.due.Time); err != nil && ctx.Err() == nil {
				s.log.Error("vms: starting a scheduled secrets refresh", "vm", v.ID, "error", err.Error())
			}
		})
	}
	return nil
}

// dueSecrets reads the schedule of the running servers whose owner isn't
// disabled, whose agents get no secrets.
func (s *Service) dueSecrets(ctx context.Context) (map[string]dueSecrets, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT v.id, v.secrets_refresh_due_at, v.secrets_refresh_at, v.secrets_refresh_id,
		v.secrets_refresh_scheduled FROM vms v JOIN users u ON u.id = v.owner_id WHERE v.state = ? AND u.disabled_at IS NULL`, string(StateRunning))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]dueSecrets{}
	for rows.Next() {
		var id string
		var d dueSecrets
		if err := rows.Scan(&id, &d.due, &d.at, &d.run, &d.scheduled); err != nil {
			return nil, err
		}
		out[id] = d
	}
	return out, rows.Err()
}

// scheduledRefresh asks the server's agent for the refresh that was due. An
// agent that is busy, or can't be asked, is asked again at the next look,
// for secretsAskFor, and then the refresh failed.
func (s *Service) scheduledRefresh(ctx context.Context, id string, interval time.Duration, due time.Time) error {
	now := s.clock.Now().UTC()
	// Its id is no progress line's, as it has none: those count up from 1.
	run := now.UnixMilli()
	res, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = ?, secrets_refresh_id = ?, secrets_refresh_scheduled = 1,
		secrets_refresh_due_at = ? WHERE id = ? AND state = ? AND secrets_refresh_due_at = ?
		AND (secrets_refresh_at IS NULL OR secrets_refresh_at <= ?)`,
		now, run, s.secretsDue(now, interval), id, string(StateRunning), due, now.Add(-secretsRefreshStale))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		// The owner's own is under way, or the server is stopping.
		return nil
	}
	ans, err := s.secRun(ctx, id, run)
	if (err == nil && ans.State == DotfilesStarted) || errors.Is(err, ErrSecretsUnanswered) {
		return nil
	}
	// The outcome is written also when the control server is stopping.
	ctx = context.WithoutCancel(ctx)
	if now.Sub(due) < secretsAskFor {
		_, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = NULL, secrets_refresh_due_at = ?
			WHERE id = ? AND secrets_refresh_id = ? AND secrets_refresh_scheduled = 1 AND secrets_refresh_at IS NOT NULL`, due, id, run)
		return err
	}
	why := "the server's agent was busy with another refresh or its bootstrap"
	if err != nil {
		why = "the server's agent couldn't be asked: " + agentReason(err)
	}
	return s.endSecrets(ctx, id, run, StatusFailed, why)
}

// endSecretsTx ends the refresh with the id, if the server still has it
// under way, and writes what is said of it: the owner's always, and a
// scheduled one's as above.
func (s *Service) endSecretsTx(ctx context.Context, tx *sql.Tx, id string, run int64, status, detail string) error {
	var scheduled bool
	var failures int
	var skippedBefore string
	err := tx.QueryRowContext(ctx, `SELECT secrets_refresh_scheduled, secrets_failures, secrets_skipped FROM vms
		WHERE id = ? AND secrets_refresh_at IS NOT NULL AND secrets_refresh_id = ?`, id, run).Scan(&scheduled, &failures, &skippedBefore)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	now := s.clock.Now().UTC()
	names, lines := skippedSecrets(detail)
	q, args := `UPDATE vms SET secrets_refresh_at = NULL`, []any{}
	switch {
	case status == StatusSucceeded:
		q += `, secrets_refreshed_at = ?, secrets_failures = 0, secrets_failing_since = NULL, secrets_error = '', secrets_skipped = ?`
		args = append(args, now, names)
	case scheduled:
		q += `, secrets_failures = secrets_failures + 1, secrets_failing_since = coalesce(secrets_failing_since, ?), secrets_error = ?`
		args = append(args, now, Printable(detail, maxSecretsError))
	}
	if _, err := tx.ExecContext(ctx, q+` WHERE id = ?`, append(args, id)...); err != nil {
		return err
	}
	say, recorded := detail, false
	switch {
	case !scheduled:
	case status == StatusFailed && failures > 0:
		return nil
	case status == StatusFailed:
		say, recorded = "a scheduled refresh failed, and the next one tries again: "+detail, true
	case failures > 0:
		say, recorded = "the scheduled refresh of the server's secrets works again\n"+detail, true
	case names == skippedBefore:
		return nil
	case names == "":
		say = "a scheduled refresh fetched the secrets skipped before again"
	default:
		say = "a scheduled refresh kept the last value of secrets it couldn't fetch, or dropped those no longer allowed\n" + lines
	}
	if recorded {
		v, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.rec.RecordTx(audit.WithActor(ctx, audit.System), tx, audit.Entry{Action: "secrets.refresh", Target: target(v),
			Details: map[string]any{"status": status, "scheduled": true}}); err != nil {
			return err
		}
	}
	return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepSecrets, Status: status, Detail: Printable(say, MaxDetail)})
}

// skippedSecrets are the owner's refs a refresh skipped, as its detail
// lists them: their names and stores, sorted, without the reasons, which
// may differ each time, and the lines whole.
func skippedSecrets(detail string) (names, lines string) {
	var ns, ls []string
	for line := range strings.Lines(detail) {
		line = strings.TrimSpace(line)
		rest, ok := strings.CutPrefix(line, "skipped ")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, "): ")
		ns, ls = append(ns, name), append(ls, line)
	}
	slices.Sort(ns)
	return strings.Join(ns, "\n"), strings.Join(ls, "\n")
}

// SecretsListLimit is the most servers FailingSecrets returns.
const SecretsListLimit = 100

// FailingSecrets returns the running servers whose scheduled refreshes
// failed SecretsWarnAfter times in a row or more, the longest failing
// first, for "Needs attention".
func (s *Service) FailingSecrets(ctx context.Context) ([]VM, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT `+columns+from+` WHERE v.state = ? AND v.secrets_failures >= ?
		ORDER BY v.secrets_failing_since, v.id LIMIT ?`, string(StateRunning), SecretsWarnAfter, SecretsListLimit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []VM
	for rows.Next() {
		v, err := scanVM(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
