// Package quotas is Tidepool's quotas and cost estimates (PRD §7.21):
// the limits in effect for each user, what they use, the checks a create
// or start makes, the warnings, and the sweep that stops servers past a
// `stop` cap.
//
// A quota's defaults come from the configuration file's quotas block.
// Admins override them per user or per group: a user's own setting wins
// over their groups', and between groups the most generous applies (an
// unlimited limit, else the largest, and between equal limits the
// milder action: warn, then block, then stop).
//
// Concurrent servers counts the user's servers that use compute
// (pending, provisioning, bootstrapping, running and stopping). Storage
// counts every home and data volume they have at its provisioned size.
// Server hours and the estimated cost count the current UTC calendar
// month, from the cost ledger that internal/vms keeps and the servers'
// open periods. Job quotas are kept but not enforced until jobs arrive
// (§7.31).
package quotas

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/store"
)

// Name names a quota.
type Name string

// The quotas, in the PRD's order.
const (
	ConcurrentVMs  Name = "concurrent_vms"
	Storage        Name = "storage"
	VMHours        Name = "vm_hours"
	Cost           Name = "cost"
	ConcurrentJobs Name = "concurrent_jobs"
	JobHours       Name = "job_hours"
)

// All lists every quota in the PRD's order.
var All = []Name{ConcurrentVMs, Storage, VMHours, Cost, ConcurrentJobs, JobHours}

// Valid reports whether n is one of All.
func (n Name) Valid() bool { return slices.Contains(All, n) }

// Enforced reports whether n is checked: every quota is, the job quotas
// when a job starts (§7.31) and the server ones on creates and starts.
func (n Name) Enforced() bool { return n.Valid() }

// checkedFor reports whether n is checked for a job's start (job) or
// for a server's create or start: concurrent servers and server hours
// count only servers, the job quotas only jobs, and storage and cost
// both.
func (n Name) checkedFor(job bool) bool {
	switch n {
	case ConcurrentVMs, VMHours:
		return !job
	case ConcurrentJobs, JobHours:
		return job
	}
	return true
}

// monthly reports whether n counts a month's use, which warns at
// quotas.warn_at.
func (n Name) monthly() bool { return n == VMHours || n == Cost || n == JobHours }

// Label is n as the UI and messages name it.
func (n Name) Label() string {
	switch n {
	case ConcurrentVMs:
		return "concurrent servers"
	case Storage:
		return "storage"
	case VMHours:
		return "server hours this month"
	case Cost:
		return "estimated cost this month"
	case ConcurrentJobs:
		return "concurrent jobs"
	}
	return "job hours this month"
}

// The actions a quota takes when exceeded.
const (
	ActionWarn  = "warn"
	ActionBlock = "block"
	ActionStop  = "stop"
)

// Unlimited is the limit of a quota without one.
const Unlimited = -1

// Subject kinds of an override.
const (
	SubjectUser  = "user"
	SubjectGroup = "group"
)

// Sources of a quota in effect.
const (
	SourceDefault = "default"
	SourceUser    = "user"
	SourceGroup   = "group"
)

// LiveStates are the server states that count toward concurrent
// servers: those that use compute, or are about to.
var LiveStates = []string{"pending", "provisioning", "bootstrapping", "running", "stopping"}

// AccruingStates are the server states in which a server's instance
// accrues hours and its hourly cost. One that is terminating does too
// while its sync home is still to be pushed: its cost period is open.
var AccruingStates = []string{"bootstrapping", "running", "stopping"}

// Quota is a quota in effect for a user.
type Quota struct {
	Name Name
	// Limit is in the quota's unit: a count, bytes, hours, or dollars a
	// month; Unlimited for none.
	Limit float64
	// Action is ActionWarn, ActionBlock or ActionStop; empty with an
	// unlimited limit.
	Action string
	// Source is where it comes from, and Group the group's name for
	// SourceGroup.
	Source string
	Group  string
}

// IsUnlimited reports whether q has no limit.
func (q Quota) IsUnlimited() bool { return q.Limit == Unlimited }

// LimitText is q's limit as the configuration file writes it.
func (q Quota) LimitText() string { return FormatLimit(q.Name, q.Limit) }

// FormatLimit writes a limit of the quota n as the configuration file
// does: "unlimited", a count, a size, or a number.
func FormatLimit(n Name, limit float64) string {
	if limit == Unlimited {
		return "unlimited"
	}
	if n == Storage {
		return config.FormatSize(int64(limit))
	}
	return strconv.FormatFloat(limit, 'f', -1, 64)
}

// ParseLimit reads a limit of the quota n: "unlimited", or a whole
// number for counts, a size for storage, and a number of at least 0 for
// hours and dollars.
func ParseLimit(n Name, text string) (float64, error) {
	switch n {
	case ConcurrentVMs, ConcurrentJobs:
		var c config.Count
		err := c.UnmarshalText([]byte(text))
		return float64(c), err
	case Storage:
		var l config.SizeLimit
		err := l.UnmarshalText([]byte(text))
		return float64(l), err
	}
	var a config.Amount
	err := a.UnmarshalText([]byte(text))
	return float64(a), err
}

// defaults are the configuration's quotas.
func defaults(q config.Quotas) map[Name]Quota {
	return map[Name]Quota{
		ConcurrentVMs:  {Name: ConcurrentVMs, Limit: float64(q.ConcurrentVMs.Limit), Action: q.ConcurrentVMs.Action},
		Storage:        {Name: Storage, Limit: float64(q.Storage.Limit), Action: q.Storage.Action},
		VMHours:        {Name: VMHours, Limit: float64(q.VMHours.Limit), Action: q.VMHours.Action},
		Cost:           {Name: Cost, Limit: float64(q.Cost.Limit), Action: q.Cost.Action},
		ConcurrentJobs: {Name: ConcurrentJobs, Limit: float64(q.ConcurrentJobs.Limit), Action: q.ConcurrentJobs.Action},
		JobHours:       {Name: JobHours, Limit: float64(q.JobHours.Limit), Action: q.JobHours.Action},
	}
}

// Usage is what a user uses.
type Usage struct {
	ConcurrentVMs int
	StorageBytes  int64
	// VMHours and CostCents count the current UTC month.
	VMHours   float64
	CostCents float64
	// CostKnown reports whether any of the month's periods had a
	// provider's estimate; without one the cost is unknown, and 0.
	CostKnown      bool
	ConcurrentJobs int
	JobHours       float64
}

// Of is the use of the quota n, in its limit's unit.
func (u Usage) Of(n Name) float64 {
	switch n {
	case ConcurrentVMs:
		return float64(u.ConcurrentVMs)
	case Storage:
		return float64(u.StorageBytes)
	case VMHours:
		return u.VMHours
	case Cost:
		return u.CostCents / 100
	case ConcurrentJobs:
		return float64(u.ConcurrentJobs)
	}
	return u.JobHours
}

// Status is a user's quotas in effect and their use.
type Status struct {
	UserID   string
	Username string
	// Quotas are in All's order.
	Quotas []Quota
	Usage  Usage
	// Period is the UTC month the monthly quotas count, as 2026-12.
	Period string
	// WarnAt is the share of an hours or cost cap that warns, from 0 to
	// 100.
	WarnAt float64
}

// Quota returns the status's quota n.
func (s Status) Quota(n Name) Quota {
	for _, q := range s.Quotas {
		if q.Name == n {
			return q
		}
	}
	return Quota{Name: n, Limit: Unlimited}
}

// Override is an admin's setting of a quota for a user or a group.
type Override struct {
	SubjectKind string
	SubjectID   string
	SubjectName string
	Quota       Name
	Limit       float64
	Action      string
	UpdatedAt   time.Time
}

// ExceededError is a create or start a `block` or `stop` quota refuses.
type ExceededError struct {
	Quota Quota
	// Used is the use before the create or start, in the limit's unit.
	Used float64
}

func (e *ExceededError) Error() string { return "quotas: " + e.Message() }

// Message says which quota refused, safe to show the user.
func (e *ExceededError) Message() string {
	q := e.Quota
	switch q.Name {
	case ConcurrentVMs:
		return fmt.Sprintf("you have %d of your %s concurrent servers running or starting; stop or terminate one first",
			int(e.Used), q.LimitText())
	case Storage:
		return fmt.Sprintf("your volumes use %s of your %s storage quota, counting every home and data volume you have, attached or not, and your sync home",
			config.FormatSize(int64(e.Used)), q.LimitText())
	case VMHours:
		return fmt.Sprintf("you have used %s of your %s server hours this month", hours(e.Used), q.LimitText())
	case ConcurrentJobs:
		return fmt.Sprintf("you have %d of your %s concurrent jobs running or starting; wait for one to end, or cancel one",
			int(e.Used), q.LimitText())
	case JobHours:
		return fmt.Sprintf("you have used %s of your %s job hours this month", hours(e.Used), q.LimitText())
	}
	return fmt.Sprintf("your servers' estimated cost this month is %s, at your %s cap", Dollars(e.Used*100), Dollars(q.Limit*100))
}

// hours writes h with at most one decimal.
func hours(h float64) string { return strconv.FormatFloat(math.Floor(h*10)/10, 'f', -1, 64) }

// Dollars writes cents as dollars with cents, such as $24.10.
func Dollars(cents float64) string { return fmt.Sprintf("$%.2f", math.Round(cents)/100) }

// InvalidError is a quota setting that breaks a rule, naming the field.
type InvalidError struct {
	Field   string
	Problem string
}

func (e *InvalidError) Error() string { return "quotas: " + e.Field + ": " + e.Problem }

// ErrNotFound means there is no such user, group or setting.
var ErrNotFound = errors.New("quotas: not found")

// SweepInterval is how often Run checks the monthly `stop` caps.
const SweepInterval = 5 * time.Minute

// Options configures a Service.
type Options struct {
	Store    *store.Store
	Recorder *audit.Recorder
	Feed     *activity.Feed
	// Config returns the configuration in effect. Required.
	Config func() *config.Config
	Clock  clock.Clock
	Logger *slog.Logger
}

// Service manages quotas.
type Service struct {
	st    *store.Store
	rec   *audit.Recorder
	feed  *activity.Feed
	cfg   func() *config.Config
	clock clock.Clock
	log   *slog.Logger
	stop  func(ctx context.Context, vmID string) error
	// stopJobs cancels a user's running jobs (OnStopJobs).
	stopJobs func(ctx context.Context, userID string) (int, error)
}

// New returns a Service.
func New(o Options) *Service {
	s := &Service{st: o.Store, rec: o.Recorder, feed: o.Feed, cfg: o.Config, clock: o.Clock, log: o.Logger}
	if s.clock == nil {
		s.clock = clock.New()
	}
	if s.log == nil {
		s.log = slog.Default()
	}
	return s
}

// OnStop sets how the sweep stops a server past a `stop` cap.
func (s *Service) OnStop(fn func(ctx context.Context, vmID string) error) { s.stop = fn }

// OnStopJobs sets how the sweep cancels the running jobs of a user past
// a `stop` cap on job hours or cost (§7.31); fn returns how many it
// canceled.
func (s *Service) OnStopJobs(fn func(ctx context.Context, userID string) (int, error)) {
	s.stopJobs = fn
}

// Querier reads the database: the store's read handle or a transaction.
type Querier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// MonthStart is the start of the UTC month t is in.
func MonthStart(t time.Time) time.Time {
	t = t.UTC()
	return time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, time.UTC)
}

// Period names the UTC month t is in, as 2026-12.
func Period(t time.Time) string { return t.UTC().Format("2006-01") }

// actionRank orders actions from the mildest.
func actionRank(a string) int {
	switch a {
	case ActionWarn:
		return 0
	case ActionBlock:
		return 1
	}
	return 2
}

// generous reports whether a is more generous than b.
func generous(a, b Quota) bool {
	switch {
	case a.IsUnlimited() != b.IsUnlimited():
		return a.IsUnlimited()
	case a.Limit != b.Limit:
		return a.Limit > b.Limit
	}
	return actionRank(a.Action) < actionRank(b.Action)
}

// Effective returns the user's quotas in effect, in All's order.
func (s *Service) Effective(ctx context.Context, q Querier, userID string) ([]Quota, error) {
	byName := defaults(s.cfg().Quotas)
	for n, d := range byName {
		d.Source = SourceDefault
		byName[n] = d
	}
	proxy := s.cfg().Auth.Proxy.GroupsHeader != ""
	rows, err := q.QueryContext(ctx, `SELECT o.subject_kind, o.quota, o.limit_value, o.action, coalesce(g.name, '')
		FROM quotas o LEFT JOIN groups g ON o.subject_kind = 'group' AND g.id = o.subject_id
		WHERE (o.subject_kind = 'user' AND o.subject_id = ?)
		OR (o.subject_kind = 'group' AND g.id IS NOT NULL AND o.subject_id IN
			(SELECT m.group_id FROM group_members m WHERE m.user_id = ? AND (? OR m.source = 'local')))
		ORDER BY o.subject_kind DESC, g.name`, userID, userID, proxy)
	if err != nil {
		return nil, fmt.Errorf("quotas: reading settings: %w", err)
	}
	defer func() { _ = rows.Close() }()
	user := map[Name]bool{}
	group := map[Name]Quota{}
	for rows.Next() {
		var kind, name, limit, action, groupName string
		if err := rows.Scan(&kind, &name, &limit, &action, &groupName); err != nil {
			return nil, err
		}
		n := Name(name)
		v, err := ParseLimit(n, limit)
		if !n.Valid() || err != nil {
			continue
		}
		qu := Quota{Name: n, Limit: v, Action: action}
		if kind == SubjectUser {
			qu.Source = SourceUser
			byName[n], user[n] = qu, true
			continue
		}
		qu.Source, qu.Group = SourceGroup, groupName
		if cur, ok := group[n]; !ok || generous(qu, cur) {
			group[n] = qu
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for n, qu := range group {
		if !user[n] {
			byName[n] = qu
		}
	}
	out := make([]Quota, len(All))
	for i, n := range All {
		out[i] = byName[n]
	}
	return out, nil
}

// placeholders returns n comma-separated question marks.
func placeholders(n int) string { return strings.TrimSuffix(strings.Repeat("?, ", n), ", ") }

func anys(s []string) []any {
	out := make([]any, len(s))
	for i, v := range s {
		out[i] = v
	}
	return out
}

// ErrorUndeletable is the error of a volume whose provider can't delete
// it: it still exists at the provider, so it counts toward storage even
// when it is lost.
const ErrorUndeletable = "the provider can't delete volumes; delete it at the provider"

// Usage returns what the user uses now, leaving out the server exclude
// (the one a start is for) from concurrent servers, and its job from
// concurrent jobs.
func (s *Service) Usage(ctx context.Context, q Querier, userID, exclude string) (Usage, error) {
	var u Usage
	args := append([]any{userID, exclude}, anys(LiveStates)...)
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM vms WHERE owner_id = ? AND id != ? AND is_job = 0
		AND state IN (`+placeholders(len(LiveStates))+`)`, args...).Scan(&u.ConcurrentVMs); err != nil {
		return Usage{}, fmt.Errorf("quotas: counting servers: %w", err)
	}
	// Every home and data volume counts at its provisioned size,
	// attached or not, and one being grown at its new size; a lost one
	// doesn't, unless its provider can't delete it (ErrorUndeletable), as
	// it still exists. One the provider never said it made, which may not
	// exist, doesn't count once it is lost, nor while it is deleted. Each
	// snapshot counts at the size the provider reported, else its source
	// volume's size (§7.29), from when it is taken until it is gone; a
	// lost one doesn't count either. A sync home counts at the size the
	// control server last measured it in object storage (§7.9.5), and its
	// snapshots at the size it last measured their shared pool, each blob
	// once; a sync home's snapshot counts on its own, at the home's size,
	// only while it is being taken.
	if err := q.QueryRowContext(ctx, `SELECT
		(SELECT coalesce(sum(max(size_bytes, coalesce(resize_bytes, 0))), 0) FROM volumes WHERE owner_id = ?
			AND (state NOT IN ('lost', 'deleting') OR provider_volume_id IS NOT NULL AND (state = 'deleting' OR coalesce(error, '') = ?))) +
		(SELECT coalesce(sum(size_bytes), 0) FROM snapshots WHERE owner_id = ? AND state != 'lost'
			AND NOT (state = 'deleting' AND source != 'sync' AND provider_snapshot_id IS NULL)
			AND (source != 'sync' OR state = 'creating')) +
		coalesce((SELECT measured_bytes + snapshot_bytes FROM sync_homes WHERE user_id = ?), 0)`,
		userID, ErrorUndeletable, userID, userID).
		Scan(&u.StorageBytes); err != nil {
		return Usage{}, fmt.Errorf("quotas: counting storage: %w", err)
	}
	// A job counts from its start until it reaches a final state (§7.31).
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM run_jobs WHERE user_id = ? AND vm_id != ?
		AND state IN ('starting', 'running', 'collecting')`, userID, exclude).Scan(&u.ConcurrentJobs); err != nil {
		return Usage{}, fmt.Errorf("quotas: counting jobs: %w", err)
	}
	now := s.clock.Now().UTC()
	m, err := s.month(ctx, q, userID, now)
	if err != nil {
		return Usage{}, err
	}
	u.VMHours, u.JobHours, u.CostCents, u.CostKnown = m.hours, m.jobHours, m.cents, m.known
	return u, nil
}

// spend is a month's server hours, job server hours and estimated cost.
type spend struct {
	hours    float64
	jobHours float64
	cents    float64
	known    bool
}

// month sums the user's servers' hours and cost in now's UTC month:
// the ledger's periods and the open ones. The hours leave out the time
// the servers were paused (paused.go); the cost doesn't.
func (s *Service) month(ctx context.Context, q Querier, userID string, now time.Time) (spend, error) {
	start := MonthStart(now)
	var m spend
	paused, err := pausesOf(ctx, q, userID, start)
	if err != nil {
		return spend{}, err
	}
	rows, err := q.QueryContext(ctx, `SELECT coalesce(vm_id, ''), period_start, period_end, hourly_cents, estimate_cents, job FROM cost_ledger
		WHERE billed_to = ? AND volume_id IS NULL AND period_end > ?`, userID, start)
	if err != nil {
		return spend{}, fmt.Errorf("quotas: reading the cost ledger: %w", err)
	}
	for rows.Next() {
		var id string
		var from, to time.Time
		var rate sql.NullFloat64
		var cents float64
		var job bool
		if err := rows.Scan(&id, &from, &to, &rate, &cents, &job); err != nil {
			_ = rows.Close()
			return spend{}, err
		}
		// Periods never span months; one that ends past start began in
		// this month. A job server's hours are job hours (§7.31).
		if h := (to.Sub(from) - pausedIn(paused[id], from, to)).Hours(); job {
			m.jobHours += h
		} else {
			m.hours += h
		}
		m.cents += cents
		m.known = m.known || rate.Valid
	}
	if err := rows.Close(); err != nil {
		return spend{}, err
	}
	rows, err = q.QueryContext(ctx, `SELECT id, accrued_at, cost_hourly_cents, is_job FROM vms
		WHERE owner_id = ? AND accrued_at IS NOT NULL AND coalesce(pool_state, '') != 'unclaimed'`, userID)
	if err != nil {
		return spend{}, fmt.Errorf("quotas: reading open periods: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var from time.Time
		var rate sql.NullFloat64
		var job bool
		if err := rows.Scan(&id, &from, &rate, &job); err != nil {
			return spend{}, err
		}
		if from.Before(start) {
			from = start
		}
		if !now.After(from) {
			continue
		}
		h := now.Sub(from).Hours()
		if counted := h - pausedIn(paused[id], from, now).Hours(); job {
			m.jobHours += counted
		} else {
			m.hours += counted
		}
		if rate.Valid {
			m.cents += h * rate.Float64
			m.known = true
		}
	}
	if err := rows.Err(); err != nil {
		return spend{}, err
	}
	_ = rows.Close()
	cents, known, err := volumeMonth(ctx, q, userID, start, now)
	m.cents += cents
	m.known = m.known || known
	return m, err
}

// volumeMonth sums the cost of the user's volumes in the UTC month from
// start to now (§7.21.2): the ledger's volume periods and each volume's
// open period at its monthly rate over 730 hours. Volumes add no hours.
func volumeMonth(ctx context.Context, q Querier, userID string, start, now time.Time) (float64, bool, error) {
	var cents float64
	var known bool
	if err := q.QueryRowContext(ctx, `SELECT coalesce(sum(estimate_cents), 0), count(hourly_cents) > 0 FROM cost_ledger
		WHERE billed_to = ? AND volume_id IS NOT NULL AND period_end > ?`, userID, start).Scan(&cents, &known); err != nil {
		return 0, false, fmt.Errorf("quotas: reading the volumes' cost: %w", err)
	}
	rows, err := q.QueryContext(ctx, `SELECT accrued_at, monthly_cents FROM volumes
		WHERE owner_id = ? AND accrued_at IS NOT NULL AND monthly_cents IS NOT NULL`, userID)
	if err != nil {
		return 0, false, fmt.Errorf("quotas: reading the volumes' cost: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var from time.Time
		var monthly float64
		if err := rows.Scan(&from, &monthly); err != nil {
			return 0, false, err
		}
		known = true
		if from.Before(start) {
			from = start
		}
		if now.After(from) {
			cents += now.Sub(from).Hours() * monthly / hoursPerMonth
		}
	}
	return cents, known, rows.Err()
}

// hoursPerMonth is the hours a monthly rate counts, as internal/vms's
// HoursPerMonth.
const hoursPerMonth = 730

// Status returns the user's quotas in effect and their use.
func (s *Service) Status(ctx context.Context, userID string) (Status, error) {
	q := s.st.ReadDB()
	st := Status{UserID: userID, Period: Period(s.clock.Now()), WarnAt: float64(s.cfg().Quotas.WarnAt)}
	err := q.QueryRowContext(ctx, `SELECT username FROM users WHERE id = ?`, userID).Scan(&st.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return Status{}, ErrNotFound
	}
	if err != nil {
		return Status{}, err
	}
	if st.Quotas, err = s.Effective(ctx, q, userID); err != nil {
		return Status{}, err
	}
	if st.Usage, err = s.Usage(ctx, q, userID, ""); err != nil {
		return Status{}, err
	}
	return st, nil
}

// Statuses returns every user's status, by username.
func (s *Service) Statuses(ctx context.Context) ([]Status, error) {
	ids, err := s.strings(ctx, `SELECT id FROM users ORDER BY username COLLATE NOCASE`)
	if err != nil {
		return nil, err
	}
	out := make([]Status, 0, len(ids))
	for _, id := range ids {
		st, err := s.Status(ctx, id)
		if errors.Is(err, ErrNotFound) {
			// Deleted meanwhile.
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, nil
}

func (s *Service) strings(ctx context.Context, query string, args ...any) ([]string, error) {
	rows, err := s.st.ReadDB().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// TemplateCost is a template's servers' hours and estimated cost in the
// current UTC month.
type TemplateCost struct {
	TemplateID   string
	TemplateName string
	Hours        float64
	CostCents    float64
	CostKnown    bool
}

// TemplateCosts returns each template's hours and estimated cost this
// month, by name, leaving out templates with none.
func (s *Service) TemplateCosts(ctx context.Context) ([]TemplateCost, error) {
	now := s.clock.Now().UTC()
	start := MonthStart(now)
	q := s.st.ReadDB()
	byID := map[string]*TemplateCost{}
	add := func(id string, h, cents float64, known bool) {
		t := byID[id]
		if t == nil {
			t = &TemplateCost{TemplateID: id}
			byID[id] = t
		}
		t.Hours += h
		t.CostCents += cents
		t.CostKnown = t.CostKnown || known
	}
	rows, err := q.QueryContext(ctx, `SELECT template_id, period_start, period_end, hourly_cents, estimate_cents FROM cost_ledger
		WHERE volume_id IS NULL AND billed_to != 'pool' AND period_end > ?`, start)
	if err != nil {
		return nil, fmt.Errorf("quotas: reading the cost ledger: %w", err)
	}
	for rows.Next() {
		var id string
		var from, to time.Time
		var rate sql.NullFloat64
		var cents float64
		if err := rows.Scan(&id, &from, &to, &rate, &cents); err != nil {
			_ = rows.Close()
			return nil, err
		}
		add(id, to.Sub(from).Hours(), cents, rate.Valid)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	rows, err = q.QueryContext(ctx, `SELECT template_id, accrued_at, cost_hourly_cents FROM vms
		WHERE accrued_at IS NOT NULL AND is_job = 0 AND coalesce(pool_state, '') != 'unclaimed'`)
	if err != nil {
		return nil, fmt.Errorf("quotas: reading open periods: %w", err)
	}
	for rows.Next() {
		var id string
		var from time.Time
		var rate sql.NullFloat64
		if err := rows.Scan(&id, &from, &rate); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if from.Before(start) {
			from = start
		}
		if now.After(from) {
			h := now.Sub(from).Hours()
			add(id, h, h*rate.Float64, rate.Valid)
		}
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	out := make([]TemplateCost, 0, len(byID))
	for id, t := range byID {
		// A template deleted since keeps its id as its name.
		t.TemplateName = id
		if err := q.QueryRowContext(ctx, `SELECT name FROM templates WHERE id = ?`, id).Scan(&t.TemplateName); err != nil &&
			!errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		out = append(out, *t)
	}
	slices.SortFunc(out, func(a, b TemplateCost) int { return strings.Compare(a.TemplateName, b.TemplateName) })
	return out, nil
}

// Overview is every quota fact an admin sees: the defaults, the
// settings, every user's status and each template's cost this month.
type Overview struct {
	Period    string
	WarnAt    float64
	Defaults  []Quota
	Overrides []Override
	Users     []Status
	Templates []TemplateCost
}

// Overview returns the overview.
func (s *Service) Overview(ctx context.Context) (Overview, error) {
	ov := Overview{Period: Period(s.clock.Now()), WarnAt: float64(s.cfg().Quotas.WarnAt)}
	d := defaults(s.cfg().Quotas)
	for _, n := range All {
		q := d[n]
		q.Source = SourceDefault
		ov.Defaults = append(ov.Defaults, q)
	}
	var err error
	if ov.Overrides, err = s.Overrides(ctx); err != nil {
		return Overview{}, err
	}
	if ov.Users, err = s.Statuses(ctx); err != nil {
		return Overview{}, err
	}
	if ov.Templates, err = s.TemplateCosts(ctx); err != nil {
		return Overview{}, err
	}
	return ov, nil
}

// PoolSpend is what unclaimed warm pool servers (§7.5) cost in a UTC
// month: in all and by template, in cents.
type PoolSpend struct {
	Cents      float64
	Known      bool
	ByTemplate map[string]float64
}

// PoolSpend returns what unclaimed pool servers have cost in now's UTC
// month: the ledger's periods billed to the pool and the open periods of
// the pool servers that accrue now.
func (s *Service) PoolSpend(ctx context.Context) (PoolSpend, error) {
	q := s.st.ReadDB()
	now := s.clock.Now().UTC()
	start := MonthStart(now)
	out := PoolSpend{ByTemplate: map[string]float64{}}
	rows, err := q.QueryContext(ctx, `SELECT template_id, hourly_cents IS NOT NULL, estimate_cents FROM cost_ledger
		WHERE billed_to = 'pool' AND volume_id IS NULL AND period_end > ?`, start)
	if err != nil {
		return PoolSpend{}, fmt.Errorf("quotas: reading the pool's cost: %w", err)
	}
	for rows.Next() {
		var id string
		var known bool
		var cents float64
		if err := rows.Scan(&id, &known, &cents); err != nil {
			_ = rows.Close()
			return PoolSpend{}, err
		}
		out.Cents += cents
		out.ByTemplate[id] += cents
		out.Known = out.Known || known
	}
	if err := rows.Close(); err != nil {
		return PoolSpend{}, err
	}
	rows, err = q.QueryContext(ctx, `SELECT template_id, accrued_at, cost_hourly_cents FROM vms
		WHERE accrued_at IS NOT NULL AND pool_state = 'unclaimed'`)
	if err != nil {
		return PoolSpend{}, fmt.Errorf("quotas: reading the pool's open periods: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id string
		var from time.Time
		var rate sql.NullFloat64
		if err := rows.Scan(&id, &from, &rate); err != nil {
			return PoolSpend{}, err
		}
		if from.Before(start) {
			from = start
		}
		if rate.Valid && now.After(from) {
			c := now.Sub(from).Hours() * rate.Float64
			out.Cents += c
			out.ByTemplate[id] += c
			out.Known = true
		}
	}
	return out, rows.Err()
}
