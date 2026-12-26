package quotas

import (
	"context"
	"database/sql"
	"fmt"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
)

// Warning levels: the share of a monthly cap that warns, and the cap
// itself.
const (
	LevelWarnAt = "warn_at"
	LevelLimit  = "limit"
)

// over reports whether a create or start, adding one server, goes past
// q given the use u: one more server than the limit, more storage than
// it, or a month's hours or cost already at it.
func over(q Quota, u Usage, add int64) bool {
	if q.IsUnlimited() {
		return false
	}
	switch q.Name {
	case ConcurrentVMs:
		return float64(u.ConcurrentVMs+1) > q.Limit
	case ConcurrentJobs:
		return float64(u.ConcurrentJobs+1) > q.Limit
	case Storage:
		return float64(u.StorageBytes+add) > q.Limit
	case Cost:
		// An unknown cost doesn't count toward the cap.
		return u.CostKnown && u.Of(Cost) >= q.Limit
	}
	return u.Of(q.Name) >= q.Limit
}

// atWarn reports whether the monthly quota q is past its warning share
// warnAt (a percentage) of its cap.
func atWarn(q Quota, u Usage, warnAt float64) bool {
	if q.IsUnlimited() || !q.Name.monthly() || warnAt <= 0 || (q.Name == Cost && !u.CostKnown) {
		return false
	}
	return u.Of(q.Name) >= q.Limit*warnAt/100
}

// warning is a warning to give.
type warning struct {
	quota Quota
	level string
	used  float64
}

// text is the warning as the user reads it.
func (w warning) text(warnAt float64) string {
	used := w.used
	limit := w.quota.LimitText()
	switch w.quota.Name {
	case Cost:
		return fmt.Sprintf("your servers' estimated cost this month is %s of your %s cap", Dollars(used*100), Dollars(w.quota.Limit*100))
	case VMHours:
		if w.level == LevelWarnAt {
			return fmt.Sprintf("you have used %s of your %s server hours this month (past %g%%)", hours(used), limit, warnAt)
		}
		return fmt.Sprintf("you have used %s of your %s server hours this month", hours(used), limit)
	case JobHours:
		if w.level == LevelWarnAt {
			return fmt.Sprintf("you have used %s of your %s job hours this month (past %g%%)", hours(used), limit, warnAt)
		}
		return fmt.Sprintf("you have used %s of your %s job hours this month", hours(used), limit)
	}
	return fmt.Sprintf("you are past your quota of %s %s", limit, w.quota.Name.Label())
}

// CheckTx checks the user's enforced quotas for a create or start, in
// the transaction that makes it, leaving out the server exclude (the one
// a start is for) from concurrent servers. A `block` or `stop` quota the
// server would go past answers an *ExceededError. Otherwise it returns
// the warnings to show: a `warn` quota gone past, and a monthly cap past
// quotas.warn_at. Each warning is recorded in the audit log and the
// activity feed (with record) the first time in the month.
func (s *Service) CheckTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, userID, exclude string) ([]string, error) {
	return s.CheckAddTx(ctx, tx, record, userID, exclude, 0)
}

// CheckAddTx is CheckTx for a create that also adds add bytes of new
// volumes to the user's storage (§7.21.1): the storage quota counts
// them as if they were made.
func (s *Service) CheckAddTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, userID, exclude string, add int64) ([]string, error) {
	return s.checkTx(ctx, tx, record, userID, exclude, add, false)
}

// CheckJobTx is CheckAddTx for a job's start (§7.31): it checks the
// user's concurrent jobs and job hours in place of their concurrent
// servers and server hours, with storage and cost as for a server.
func (s *Service) CheckJobTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, userID, exclude string, add int64) ([]string, error) {
	return s.checkTx(ctx, tx, record, userID, exclude, add, true)
}

func (s *Service) checkTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, userID, exclude string, add int64,
	job bool) ([]string, error) {
	warns, exceeded, err := s.evaluate(ctx, tx, userID, exclude, add, job)
	if err != nil {
		return nil, err
	}
	if exceeded != nil {
		return nil, exceeded
	}
	warnAt := float64(s.cfg().Quotas.WarnAt)
	out := make([]string, 0, len(warns))
	for _, w := range warns {
		out = append(out, w.text(warnAt))
		if err := s.warnTx(ctx, tx, record, userID, w, warnAt); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Explain is CheckTx without recording anything: the warnings a create
// or start would get now, or the *ExceededError that would refuse it,
// for a page that shows why after the fact.
func (s *Service) Explain(ctx context.Context, userID, exclude string) ([]string, error) {
	return s.explain(ctx, userID, exclude, false)
}

// ExplainJob is Explain for a job's start (§7.31), leaving out the job
// whose server is exclude.
func (s *Service) ExplainJob(ctx context.Context, userID, exclude string) ([]string, error) {
	return s.explain(ctx, userID, exclude, true)
}

func (s *Service) explain(ctx context.Context, userID, exclude string, job bool) ([]string, error) {
	warns, exceeded, err := s.evaluate(ctx, s.st.ReadDB(), userID, exclude, 0, job)
	if err != nil {
		return nil, err
	}
	if exceeded != nil {
		return nil, exceeded
	}
	warnAt := float64(s.cfg().Quotas.WarnAt)
	out := make([]string, 0, len(warns))
	for _, w := range warns {
		out = append(out, w.text(warnAt))
	}
	return out, nil
}

// evaluate checks the user's quotas for one more server, or one more
// job: the first `block` or `stop` quota it goes past, else the warnings.
func (s *Service) evaluate(ctx context.Context, q Querier, userID, exclude string, add int64, job bool) ([]warning, *ExceededError, error) {
	eff, err := s.Effective(ctx, q, userID)
	if err != nil {
		return nil, nil, err
	}
	u, err := s.Usage(ctx, q, userID, exclude)
	if err != nil {
		return nil, nil, err
	}
	warnAt := float64(s.cfg().Quotas.WarnAt)
	var warns []warning
	for _, qu := range eff {
		if !qu.Name.checkedFor(job) {
			continue
		}
		switch {
		case over(qu, u, add) && qu.Action != ActionWarn:
			return nil, &ExceededError{Quota: qu, Used: u.Of(qu.Name)}, nil
		case over(qu, u, add):
			warns = append(warns, warning{quota: qu, level: LevelLimit, used: u.Of(qu.Name)})
		case atWarn(qu, u, warnAt):
			warns = append(warns, warning{quota: qu, level: LevelWarnAt, used: u.Of(qu.Name)})
		}
	}
	return warns, nil, nil
}

// warnTx records w for the user, once in the month: an audit entry,
// quota.warn, and an activity entry the user and admins see.
func (s *Service) warnTx(ctx context.Context, tx *sql.Tx, record activity.RecordFunc, userID string, w warning, warnAt float64) error {
	now := s.clock.Now().UTC()
	res, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO quota_warnings (user_id, quota, period, level, at) VALUES (?, ?, ?, ?, ?)`,
		userID, string(w.quota.Name), Period(now), w.level, now)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil
	}
	var username string
	if err := tx.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, userID).Scan(&username); err != nil {
		return err
	}
	target := audit.Target{Type: "user", ID: userID, Name: username}
	if err := s.rec.RecordTx(ctx, tx, audit.Entry{Actor: &audit.System, Action: "quota.warn", Target: target, Details: map[string]any{
		"quota": string(w.quota.Name), "level": w.level, "limit": w.quota.LimitText(), "action": w.quota.Action,
		"used": round2(w.used)}}); err != nil {
		return err
	}
	return record(activity.Entry{Kind: activity.KindLifecycle, Action: "quota.warn", OwnerID: userID, TargetType: "user",
		TargetID: userID, TargetName: username, Summary: w.text(warnAt)})
}

// round2 rounds f to 2 decimals.
func round2(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

// Run sweeps every SweepInterval until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := s.clock.NewTicker(SweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
			if _, err := s.Sweep(ctx); err != nil && ctx.Err() == nil {
				s.log.Error("quotas: sweeping", "error", err.Error())
			}
		}
	}
}

// Sweep checks the monthly caps of every user whose servers accrue:
// it gives the warnings due (once a month each), and stops the running
// and bootstrapping servers of a user past a `stop` cap, and has one whose
// terminate can't push its sync home stop instead of running again. It
// returns how many servers it stopped, or had stop.
func (s *Service) Sweep(ctx context.Context) (int, error) {
	args := anys(AccruingStates)
	// Unclaimed pool servers have no owner: the pool budget covers them.
	users, err := s.strings(ctx, `SELECT DISTINCT owner_id FROM vms WHERE owner_id != '' AND state IN (`+
		placeholders(len(AccruingStates))+`) OR (owner_id != '' AND state = 'terminating' AND accrued_at IS NOT NULL)
		ORDER BY owner_id`, args...)
	if err != nil {
		return 0, fmt.Errorf("quotas: finding users to sweep: %w", err)
	}
	stopped := 0
	for _, id := range users {
		n, err := s.sweepUser(ctx, id)
		stopped += n
		if err != nil {
			// One user's failure doesn't keep the others' caps from
			// acting.
			s.log.Error("quotas: sweeping a user", "user", id, "error", err.Error())
		}
	}
	return stopped, nil
}

// sweepUser is Sweep for one user.
func (s *Service) sweepUser(ctx context.Context, userID string) (int, error) {
	q := s.st.ReadDB()
	eff, err := s.Effective(ctx, q, userID)
	if err != nil {
		return 0, err
	}
	u, err := s.Usage(ctx, q, userID, "")
	if err != nil {
		return 0, err
	}
	warnAt := float64(s.cfg().Quotas.WarnAt)
	var warns []warning
	stop, stopJobs := false, false
	for _, q := range eff {
		if !q.Name.monthly() {
			continue
		}
		switch {
		case over(q, u, 0):
			warns = append(warns, warning{quota: q, level: LevelLimit, used: u.Of(q.Name)})
			// A cost cap stops servers and jobs alike; an hours cap what
			// it counts.
			stop = stop || (q.Action == ActionStop && q.Name != JobHours)
			stopJobs = stopJobs || (q.Action == ActionStop && q.Name != VMHours)
		case atWarn(q, u, warnAt):
			warns = append(warns, warning{quota: q, level: LevelWarnAt, used: u.Of(q.Name)})
		}
	}
	if len(warns) > 0 {
		err := s.feed.Tx(ctx, func(tx *sql.Tx, record activity.RecordFunc) error {
			for _, w := range warns {
				if err := s.warnTx(ctx, tx, record, userID, w, warnAt); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return 0, fmt.Errorf("quotas: recording warnings: %w", err)
		}
	}
	if stopJobs && s.stopJobs != nil {
		if _, err := s.stopJobs(ctx, userID); err != nil {
			s.log.Warn("quotas: canceling the jobs of a user past a cap", "user", userID, "error", err.Error())
		}
	}
	if !stop || s.stop == nil {
		return 0, nil
	}
	ids, err := s.strings(ctx, `SELECT id FROM vms WHERE owner_id = ? AND is_job = 0 AND (state IN ('running', 'bootstrapping')
		OR (state = 'terminating' AND accrued_at IS NOT NULL AND sync_system = 0)) ORDER BY seq`, userID)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		if err := s.stop(ctx, id); err != nil {
			// The server moved on meanwhile, or the stop failed; the
			// next sweep tries again.
			s.log.Warn("quotas: stopping a server past a cap", "vm", id, "error", err.Error())
			continue
		}
		n++
	}
	return n, nil
}

// CheckStorageTx checks that growing the user's volumes by add bytes
// keeps within a `block` or `stop` storage quota, in the transaction
// that grows them, answering an *ExceededError when it doesn't.
func (s *Service) CheckStorageTx(ctx context.Context, tx *sql.Tx, userID string, add int64) error {
	eff, err := s.Effective(ctx, tx, userID)
	if err != nil {
		return err
	}
	u, err := s.Usage(ctx, tx, userID, "")
	if err != nil {
		return err
	}
	for _, q := range eff {
		if q.Name == Storage && q.Action != ActionWarn && over(q, u, add) {
			return &ExceededError{Quota: q, Used: u.Of(Storage)}
		}
	}
	return nil
}
