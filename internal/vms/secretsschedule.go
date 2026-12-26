package vms

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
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
	// maxOwnerSecretsAsks is how many of one owner's are.
	maxOwnerSecretsAsks = 2
	// secretsAhead is how far ahead of the clock a refresh may have begun.
	secretsAhead = time.Minute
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

// dueSecrets is a server's scheduled refresh: when it is due and was first
// tried, and the refresh under way.
type dueSecrets struct {
	id, owner      string
	interval       time.Duration
	due, tried, at sql.NullTime
	run            int64
	scheduled      bool
}

// secretsStale reports whether the refresh that started at at is over
// without a report: it ran longer than one may, or began in the future, as
// after a clock that ran ahead was set back.
func secretsStale(at, now time.Time) bool {
	return now.Sub(at) >= secretsRefreshStale || at.Sub(now) > secretsAhead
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
	// A refresh first tried before its owner was disabled has its time again
	// once they are enabled.
	if _, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET secrets_refresh_tried_at = NULL WHERE secrets_refresh_tried_at IS NOT NULL
		AND owner_id IN (SELECT id FROM users WHERE disabled_at IS NOT NULL)`); err != nil {
		return err
	}
	known, err := s.dueSecrets(ctx)
	if err != nil {
		return err
	}
	cache := versions{}
	var queue []dueSecrets
	for _, v := range list {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		d, ok := known[v.ID]
		if !ok || v.Pool == PoolUnclaimed {
			continue
		}
		now := s.clock.Now().UTC()
		if d.scheduled && d.at.Valid && secretsStale(d.at.Time, now) {
			if err := s.endSecrets(ctx, v.ID, d.run, StatusFailed, "the server's agent didn't say how the refresh ended", false); err != nil {
				s.log.Error("vms: ending a secrets refresh", "vm", v.ID, "error", err.Error())
			}
			continue
		}
		set, err := s.settings(ctx, cache, v)
		if err != nil {
			s.log.Error("vms: reading a server's template for its secrets", "vm", v.ID, "error", err.Error())
			continue
		}
		d.interval = set.Secrets.RefreshInterval.Std()
		if d.interval <= 0 {
			continue
		}
		next := s.secretsDue(now, d.interval)
		// One due later than any can be was set by a clock that ran ahead.
		most := now.Add(d.interval + time.Duration(secretsJitter*float64(d.interval)))
		switch {
		case !d.due.Valid || d.due.Time.After(most):
		case late && now.Sub(d.due.Time) > secretsAskFor:
			next.Time = now.Add(s.secretsDelay(d.interval))
		case now.Before(d.due.Time):
			continue
		default:
			queue = append(queue, d)
			continue
		}
		if _, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET secrets_refresh_due_at = ?, secrets_refresh_tried_at = NULL
			WHERE id = ? AND state = ?`, next, v.ID, string(StateRunning)); err != nil {
			return err
		}
	}
	s.askSecrets(ctx, queue)
	return nil
}

// askSecrets asks the agents of the queue: at most maxSecretsAsks at once,
// and maxOwnerSecretsAsks of one owner, as an agent that doesn't answer holds
// its place for a while. Those not tried before go first, and what is left
// after SecretsCheckWait waits for the next check.
func (s *Service) askSecrets(ctx context.Context, queue []dueSecrets) {
	slices.SortStableFunc(queue, func(a, b dueSecrets) int {
		if a.tried.Valid != b.tried.Valid {
			if b.tried.Valid {
				return -1
			}
			return 1
		}
		return a.due.Time.Compare(b.due.Time)
	})
	began := s.clock.Now()
	asking, total := map[string]int{}, 0
	done := make(chan string, maxSecretsAsks)
	for len(queue) > 0 && ctx.Err() == nil && s.clock.Now().Sub(began) < SecretsCheckWait {
		i := -1
		if total < maxSecretsAsks {
			i = slices.IndexFunc(queue, func(d dueSecrets) bool { return asking[d.owner] < maxOwnerSecretsAsks })
		}
		if i < 0 {
			asking[<-done]--
			total--
			continue
		}
		d := queue[i]
		queue = slices.Delete(queue, i, i+1)
		asking[d.owner]++
		total++
		go func() {
			defer func() { done <- d.owner }()
			if err := s.scheduledRefresh(ctx, d); err != nil && ctx.Err() == nil {
				s.log.Error("vms: starting a scheduled secrets refresh", "vm", d.id, "error", err.Error())
			}
		}()
	}
	for ; total > 0; total-- {
		<-done
	}
}

// dueSecrets reads the schedule of the running servers whose owner isn't
// disabled, whose agents get no secrets.
func (s *Service) dueSecrets(ctx context.Context) (map[string]dueSecrets, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, `SELECT v.id, v.owner_id, v.secrets_refresh_due_at, v.secrets_refresh_tried_at,
		v.secrets_refresh_at, v.secrets_refresh_id, v.secrets_refresh_scheduled
		FROM vms v JOIN users u ON u.id = v.owner_id WHERE v.state = ? AND u.disabled_at IS NULL`, string(StateRunning))
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]dueSecrets{}
	for rows.Next() {
		var d dueSecrets
		if err := rows.Scan(&d.id, &d.owner, &d.due, &d.tried, &d.at, &d.run, &d.scheduled); err != nil {
			return nil, err
		}
		out[d.id] = d
	}
	return out, rows.Err()
}

// scheduledRefresh asks the server's agent for the refresh that was due. An
// agent that is busy, or can't be asked, is asked again at the next look, for
// secretsAskFor after the first, and then the refresh failed. So is one that
// the owner's refreshes keep from starting: they put it off only when they
// succeed, so ones that fail can't hold it back unseen.
func (s *Service) scheduledRefresh(ctx context.Context, d dueSecrets) error {
	now := s.clock.Now().UTC()
	first := now
	// A first try before it was due was another one's.
	if d.tried.Valid && d.tried.Time.Before(now) && !d.tried.Time.Before(d.due.Time) {
		first = d.tried.Time
	}
	over := now.Sub(first) >= secretsAskFor
	next := s.secretsDue(now, d.interval)
	// Its id is no progress line's, as it has none: those count up from 1.
	run := now.UnixMilli()
	started := false
	err := s.st.Tx(ctx, func(tx *sql.Tx) error {
		started = false
		var at sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT secrets_refresh_at FROM vms WHERE id = ? AND state = ? AND secrets_refresh_due_at = ?`,
			d.id, string(StateRunning), d.due).Scan(&at)
		if errors.Is(err, sql.ErrNoRows) {
			// It stops, or the owner's refresh just succeeded.
			return nil
		}
		if err != nil {
			return err
		}
		if !at.Valid || secretsStale(at.Time, now) {
			started = true
			_, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = ?, secrets_refresh_id = ?, secrets_refresh_scheduled = 1,
				secrets_refresh_due_at = ?, secrets_refresh_tried_at = ? WHERE id = ?`, now, run, next, first, d.id)
			return err
		}
		if !over {
			_, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_tried_at = ? WHERE id = ?`, first, d.id)
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_due_at = ? WHERE id = ?`, next, d.id); err != nil {
			return err
		}
		return s.scheduledEndTx(ctx, tx, d.id, StatusFailed, "other refreshes of the server's secrets kept it from starting", false)
	})
	if err != nil || !started {
		return err
	}
	ans, err := s.secRun(ctx, d.id, run)
	if (err == nil && ans.State == DotfilesStarted) || errors.Is(err, ErrSecretsUnanswered) {
		return nil
	}
	// The outcome is written also when the control server is stopping.
	ctx = context.WithoutCancel(ctx)
	if !over {
		_, err := s.st.DB().ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = NULL, secrets_refresh_due_at = ?
			WHERE id = ? AND secrets_refresh_id = ? AND secrets_refresh_scheduled = 1 AND secrets_refresh_at IS NOT NULL`, d.due, d.id, run)
		return err
	}
	why := "the server's agent was busy with another refresh or its bootstrap"
	if err != nil {
		why = "the server's agent couldn't be asked: " + agentReason(err)
	}
	return s.endSecrets(ctx, d.id, run, StatusFailed, why, false)
}

// endSecrets ends the refresh with the id, if the server still has it under
// way, and writes what is said of it: the owner's always, and a scheduled
// one's as above. The owner's puts the next scheduled one off when it
// succeeded. full says that detail is the agent's report, which lists the refs
// it skipped.
func (s *Service) endSecrets(ctx context.Context, id string, run int64, status, detail string, full bool) error {
	var next sql.NullTime
	if status == StatusSucceeded {
		v, err := s.Get(ctx, id)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		interval, err := s.SecretsInterval(ctx, v)
		if err != nil {
			// The refresh ended all the same; the next check sets when the
			// next is due.
			s.log.Error("vms: reading a server's template for its secrets", "vm", id, "error", err.Error())
		}
		next = s.secretsDue(s.clock.Now().UTC(), interval)
	}
	return s.st.Tx(ctx, func(tx *sql.Tx) error {
		var scheduled bool
		err := tx.QueryRowContext(ctx, `SELECT secrets_refresh_scheduled FROM vms
			WHERE id = ? AND secrets_refresh_at IS NOT NULL AND secrets_refresh_id = ?`, id, run).Scan(&scheduled)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_at = NULL WHERE id = ?`, id); err != nil {
			return err
		}
		if scheduled {
			return s.scheduledEndTx(ctx, tx, id, status, detail, full)
		}
		if status == StatusSucceeded {
			if _, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_due_at = ?, secrets_refresh_tried_at = NULL WHERE id = ?`, next, id); err != nil {
				return err
			}
			names, _ := skippedSecrets(detail)
			if err := s.secretsFetchedTx(ctx, tx, id, names, full); err != nil {
				return err
			}
		}
		return s.secretsLineTx(ctx, tx, id, status, detail)
	})
}

// secretsFetchedTx records that the server fetched its secrets now, but for
// those skipped, which stay as they were known when full is unset.
func (s *Service) secretsFetchedTx(ctx context.Context, tx *sql.Tx, id, skipped string, full bool) error {
	_, err := tx.ExecContext(ctx, `UPDATE vms SET secrets_refreshed_at = ?, secrets_failures = 0, secrets_failing_since = NULL,
		secrets_error = '', secrets_skipped = CASE WHEN ? THEN ? ELSE secrets_skipped END WHERE id = ?`, s.clock.Now().UTC(), full, skipped, id)
	return err
}

func (s *Service) secretsLineTx(ctx context.Context, tx *sql.Tx, id, status, detail string) error {
	return s.lineTx(ctx, tx, id, Event{Kind: EventStep, Step: StepSecrets, Status: status, Detail: Printable(detail, MaxDetail)})
}

// scheduledEndTx records how a scheduled refresh ended and writes what
// changed (endSecrets).
func (s *Service) scheduledEndTx(ctx context.Context, tx *sql.Tx, id, status, detail string, full bool) error {
	var failures int
	var before string
	if err := tx.QueryRowContext(ctx, `SELECT secrets_failures, secrets_skipped FROM vms WHERE id = ?`, id).Scan(&failures, &before); err != nil {
		return err
	}
	names, lines := skippedSecrets(detail)
	if !full {
		names = before
	}
	var err error
	if status == StatusSucceeded {
		err = s.secretsFetchedTx(ctx, tx, id, names, full)
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE vms SET secrets_failures = secrets_failures + 1,
			secrets_failing_since = coalesce(secrets_failing_since, ?), secrets_error = ? WHERE id = ?`,
			s.clock.Now().UTC(), Printable(detail, maxSecretsError), id)
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, `UPDATE vms SET secrets_refresh_tried_at = NULL WHERE id = ?`, id)
	}
	if err != nil {
		return err
	}
	recorded := false
	switch {
	case status == StatusFailed && failures > 0:
		return nil
	case status == StatusFailed:
		detail, recorded = "a scheduled refresh failed, and the next one tries again: "+detail, true
	case failures > 0:
		detail, recorded = "the scheduled refresh of the server's secrets works again\n"+detail, true
	case names == before:
		return nil
	case names == "":
		detail = "a scheduled refresh fetched the secrets skipped before again"
	default:
		detail = "a scheduled refresh kept the last value of secrets it couldn't fetch, or dropped those no longer allowed\n" + lines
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
	return s.secretsLineTx(ctx, tx, id, status, detail)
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
