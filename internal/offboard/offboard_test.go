package offboard_test

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/offboard"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

const day = 24 * time.Hour

type env struct {
	*vmstest.Env
	t       *testing.T
	auth    *auth.Service
	off     *offboard.Service
	servers *servers
	users   *users
	logs    *logtest.Buffer
	cleaned []string
}

// servers is the real servers service, with failures to inject.
type servers struct {
	*vms.Service
	stopErr, deleteErr, finishErr error
}

func (s *servers) FinishSyncHomeDeletes(ctx context.Context) (int, error) {
	if s.finishErr != nil {
		return 0, s.finishErr
	}
	return s.Service.FinishSyncHomeDeletes(ctx)
}

func (s *servers) StopUserServers(ctx context.Context, id string) (int, error) {
	if s.stopErr != nil {
		return 0, s.stopErr
	}
	return s.Service.StopUserServers(ctx, id)
}

func (s *servers) DeleteUserData(ctx context.Context, id string) (vms.OffboardResult, error) {
	if s.deleteErr != nil {
		return vms.OffboardResult{}, s.deleteErr
	}
	return s.Service.DeleteUserData(ctx, id)
}

// users is the real auth service, with failures to inject and a hook
// run before the user is marked offboarded.
type users struct {
	*auth.Service
	accessErr  error
	beforeMark func()
}

func (u *users) CompleteOffboarding(ctx context.Context, id string, kept []string,
	extra func(context.Context, *sql.Tx) (map[string]any, error)) (auth.User, auth.RemovedAccess, error) {
	if u.accessErr != nil {
		return auth.User{}, auth.RemovedAccess{}, u.accessErr
	}
	if u.beforeMark != nil {
		u.beforeMark()
	}
	return u.Service.CompleteOffboarding(ctx, id, kept, extra)
}

func newEnv(t *testing.T, cleanupErr error) *env {
	t.Helper()
	e := &env{Env: vmstest.New(t, nil), t: t, logs: &logtest.Buffer{}}
	var err error
	e.auth, err = auth.New(t.Context(), auth.Options{Store: e.Store, Recorder: e.Recorder,
		Config: func() *config.Config { return e.Config }, Clock: e.Clock})
	if err != nil {
		t.Fatal(err)
	}
	e.servers = &servers{Service: e.Service}
	e.users = &users{Service: e.auth}
	e.off = offboard.New(offboard.Options{Store: e.Store, Recorder: e.Recorder, Feed: e.Feed, Servers: e.servers, Users: e.users,
		Clock: e.Clock, Logger: slog.New(slog.NewTextHandler(e.logs, nil)), Cleanups: []offboard.Cleanup{{Name: "home_creds",
			Run: func(_ context.Context, _ *sql.Tx, id string) (any, error) {
				if cleanupErr != nil {
					return nil, cleanupErr
				}
				e.cleaned = append(e.cleaned, id)
				return []string{"aws"}, nil
			}}, {Name: "nothing", Run: func(context.Context, *sql.Tx, string) (any, error) { return nil, nil }}}})
	e.auth.OnUserDisabled(e.off.UserDisabled)
	return e
}

// bobServer makes bob a running server.
func (e *env) bobServer() vms.VM {
	e.t.Helper()
	v, job, err := e.Service.Create(e.Ctx, vms.Creator{UserID: vmstest.Bob, Username: "bob",
		Perms: permissions.Permissions{Templates: []string{permissions.Any}}}, vms.CreateRequest{})
	if err != nil {
		e.t.Fatal(err)
	}
	e.RunOK(job)
	if err := e.Bootstrap(v.ID); err != nil {
		e.t.Fatal(err)
	}
	return v
}

func (e *env) admin() *auth.Principal {
	return &auth.Principal{User: auth.User{ID: vmstest.Ada, Username: "ada"}, Role: auth.RoleAdmin}
}

func (e *env) disableBob() {
	e.t.Helper()
	if _, err := e.auth.SetDisabled(e.Ctx, e.admin(), vmstest.Bob, true); err != nil {
		e.t.Fatal(err)
	}
}

// sweep sweeps, failing the test on an error.
func (e *env) sweep() int {
	e.t.Helper()
	n, err := e.off.Sweep(e.Ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) bob() auth.User {
	e.t.Helper()
	u, err := e.auth.GetUser(e.Ctx, vmstest.Bob)
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.Store.DB().QueryRow(q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) warnings() int {
	return e.count(`SELECT count(*) FROM audit_events WHERE action = 'user.offboard_warn'`)
}

// offboard sweeps and runs the jobs until bob is offboarded.
func (e *env) offboard() {
	e.t.Helper()
	for range 10 {
		if e.sweep() == 1 {
			return
		}
		e.RunAll()
	}
	e.t.Fatal("bob was never offboarded")
}

func TestSweepWarnsThenDeletes(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	v := e.bobServer()
	e.disableBob()
	// Disabling stops the servers.
	if got, _ := e.Service.Get(e.Ctx, v.ID); got.State != vms.StateStopping {
		t.Fatalf("state = %s", got.State)
	}
	at := e.bob().VolumesDeleteAfter
	if e.sweep() != 0 || e.warnings() != 0 {
		t.Fatal("warned a month ahead")
	}
	// Seven days ahead, the first warning.
	e.Clock.Set(at.Add(-7*day + time.Hour))
	e.sweep()
	e.sweep()
	if e.warnings() != 1 || e.bob().OffboardWarned != 7*day {
		t.Fatalf("warnings = %d, %+v", e.warnings(), e.bob())
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'user.offboard_warning' AND summary LIKE '%in 7 days%'`); c != 1 {
		t.Errorf("feed = %d", c)
	}
	// A day ahead, the last, which gets its full day.
	e.Clock.Set(at.Add(-day + time.Hour))
	e.sweep()
	if e.warnings() != 2 || e.bob().OffboardWarned != day || !e.bob().VolumesDeleteAfter.Equal(at.Add(time.Hour)) {
		t.Fatalf("warnings = %d, %+v", e.warnings(), e.bob())
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'user.offboard_warning' AND summary LIKE '%in 1 day%'`); c != 1 {
		t.Errorf("feed = %d", c)
	}
	// Not before the day is up.
	e.Clock.Set(at.Add(time.Minute))
	e.sweep()
	if e.count(`SELECT count(*) FROM vms WHERE state = 'terminating'`) != 0 {
		t.Fatal("deleted before the last warning's day")
	}
	e.Clock.Set(at.Add(2 * time.Hour))
	e.offboard()
	u := e.bob()
	if !u.Offboarded() || len(e.cleaned) != 1 {
		t.Fatalf("bob = %+v, cleaned %v", u, e.cleaned)
	}
	if got, _ := e.Service.Get(e.Ctx, v.ID); got.State != vms.StateTerminated {
		t.Errorf("state = %s", got.State)
	}
	if c := e.count(`SELECT count(*) FROM audit_events WHERE action = 'user.offboard' AND details LIKE '%home_creds%aws%'`); c != 1 {
		t.Errorf("offboard audits = %d", c)
	}
	if c := e.count(`SELECT count(*) FROM activity_events WHERE action = 'user.offboarded' AND summary LIKE '%revoke%'`); c != 1 {
		t.Errorf("offboarded feed = %d", c)
	}
	// Done users aren't swept again.
	if e.sweep() != 0 {
		t.Error("swept an offboarded user")
	}
}

func TestSweepPastDateWarnsFirst(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.disableBob()
	if _, err := e.auth.SetDeleteAfter(e.Ctx, vmstest.Bob, e.Clock.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	u := e.bob()
	if u.OffboardWarned != day || !u.VolumesDeleteAfter.Equal(e.Clock.Now().Add(day)) {
		t.Fatalf("bob = %+v", u)
	}
	// A date a few hours on gets the last warning's full day.
	if _, err := e.auth.SetDeleteAfter(e.Ctx, vmstest.Bob, e.Clock.Now().Add(3*time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if u := e.bob(); !u.VolumesDeleteAfter.Equal(e.Clock.Now().Add(day)) {
		t.Errorf("bob = %+v", u)
	}
	e.Clock.Advance(day)
	e.offboard()
}

func TestHoldKeepsTheData(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.disableBob()
	at := e.bob().VolumesDeleteAfter
	if _, err := e.auth.SetHold(e.Ctx, e.admin(), vmstest.Bob, "legal hold"); err != nil {
		t.Fatal(err)
	}
	e.Clock.Set(at.Add(10 * day))
	if e.sweep() != 0 || e.warnings() != 0 {
		t.Fatal("swept a held user")
	}
	soon, held, err := e.off.Attention(e.Ctx)
	if err != nil || len(soon) != 0 || len(held) != 1 || held[0].HoldReason != "legal hold" {
		t.Fatalf("attention = %+v, %+v, %v", soon, held, err)
	}
	// Released past the date, the last warning comes first.
	if _, err := e.auth.ReleaseHold(e.Ctx, vmstest.Bob); err != nil {
		t.Fatal(err)
	}
	e.sweep()
	if u := e.bob(); u.Offboarded() || u.OffboardWarned != day {
		t.Fatalf("bob = %+v", u)
	}
	soon, held, err = e.off.Attention(e.Ctx)
	if err != nil || len(soon) != 1 || len(held) != 0 || soon[0].Username != "bob" {
		t.Errorf("attention = %+v, %+v, %v", soon, held, err)
	}
	// Held again while deleting: it stops before marking.
	e.Clock.Advance(day)
	e.users.beforeMark = func() {
		if _, err := e.auth.SetHold(e.Ctx, e.admin(), vmstest.Bob, "again"); err != nil {
			t.Fatal(err)
		}
	}
	if e.sweep() != 0 || e.bob().Offboarded() {
		t.Fatal("offboarded a held user")
	}
	// Enabled while deleting: likewise.
	e.users.beforeMark = func() {
		if _, err := e.auth.SetDisabled(e.Ctx, e.admin(), vmstest.Bob, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.auth.ReleaseHold(e.Ctx, vmstest.Bob); err != nil {
		t.Fatal(err)
	}
	e.exec(`UPDATE users SET offboard_warned = 86400, offboard_warned_at = ? WHERE id = ?`, e.Clock.Now().Add(-2*day), vmstest.Bob)
	if e.sweep() != 0 || e.bob().Offboarded() {
		t.Fatal("offboarded an enabled user")
	}
}

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.Store.DB().Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func TestSweepFaults(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	e := newEnv(t, boom)
	e.servers.stopErr = boom
	e.disableBob()
	if !strings.Contains(e.logs.String(), "stopping a disabled user's servers") {
		t.Errorf("logs = %s", e.logs)
	}
	if _, err := e.off.Sweep(e.Ctx); !errors.Is(err, boom) {
		t.Errorf("stop = %v", err)
	}
	e.servers.stopErr = nil
	// Finishing sync home deletes failing fails the sweep, but the
	// users are still swept.
	e.servers.finishErr = boom
	if _, err := e.off.Sweep(e.Ctx); !errors.Is(err, boom) {
		t.Errorf("finish = %v", err)
	}
	e.servers.finishErr = nil
	e.exec(`UPDATE users SET volumes_delete_after = ?, offboard_warned = 86400, offboard_warned_at = ? WHERE id = ?`,
		e.Clock.Now().Add(-time.Hour), e.Clock.Now().Add(-2*day), vmstest.Bob)
	e.servers.deleteErr = boom
	if _, err := e.off.Sweep(e.Ctx); !errors.Is(err, boom) {
		t.Errorf("delete = %v", err)
	}
	e.servers.deleteErr = nil
	e.users.accessErr = boom
	if _, err := e.off.Sweep(e.Ctx); !errors.Is(err, boom) {
		t.Errorf("access = %v", err)
	}
	e.users.accessErr = nil
	if _, err := e.off.Sweep(e.Ctx); !errors.Is(err, boom) {
		t.Errorf("cleanup = %v", err)
	}
	// A warning that can't be recorded fails the sweep.
	e2 := newEnv(t, nil)
	e2.disableBob()
	e2.Clock.Advance(29 * day)
	e2.exec(`CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if _, err := e2.off.Sweep(e2.Ctx); err == nil {
		t.Error("warned without the audit log")
	}
	e2.exec(`DROP TRIGGER fault`)
	// Marking fails with the users table changed under it.
	e2.exec(`UPDATE users SET volumes_delete_after = ?, offboard_warned = 86400, offboard_warned_at = ? WHERE id = ?`,
		e2.Clock.Now().Add(-time.Hour), e2.Clock.Now().Add(-2*day), vmstest.Bob)
	e2.users.beforeMark = func() {
		e2.exec(`CREATE TRIGGER fault BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	}
	if _, err := e2.off.Sweep(e2.Ctx); err == nil {
		t.Error("marked through a failing update")
	}
	e2.exec(`DROP TRIGGER fault`)
	e2.users.beforeMark = nil
	// The feed failing is only logged.
	e2.exec(`CREATE TRIGGER fault BEFORE INSERT ON activity_events BEGIN SELECT RAISE(ABORT, 'injected'); END`)
	if n, err := e2.off.Sweep(e2.Ctx); err != nil || n != 1 {
		t.Errorf("feed failing = %d, %v", n, err)
	}
	e2.exec(`DROP TRIGGER fault`)
	// Without the users table nothing is read.
	e2.exec(`ALTER TABLE users RENAME TO away`)
	if _, err := e2.off.Sweep(e2.Ctx); err == nil {
		t.Error("swept without users")
	}
	if _, _, err := e2.off.Attention(e2.Ctx); err == nil {
		t.Error("attention without users")
	}
	e2.exec(`ALTER TABLE away RENAME TO users`)
}

func TestRun(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.disableBob()
	e.exec(`ALTER TABLE users RENAME TO away`)
	ctx, cancel := context.WithCancel(e.Ctx)
	done := make(chan struct{})
	go func() {
		e.off.Run(ctx)
		close(done)
	}()
	if err := e.Clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.Clock.Advance(offboard.Interval)
	if err := e.Clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	if !strings.Contains(e.logs.String(), "sweeping disabled users") {
		t.Errorf("logs = %s", e.logs)
	}
	// New fills in its defaults.
	if s := offboard.New(offboard.Options{Store: e.Store}); s == nil {
		t.Error("no service")
	}
}

// A user disabled before offboarding existed gets the 7-day warning
// with a full 7 days, even when their date already passed.
func TestSweepLegacyUsers(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	e.disableBob()
	now := e.Clock.Now()
	e.exec(`UPDATE users SET offboard_warned = -1, volumes_delete_after = ? WHERE id = ?`, now.Add(-time.Hour), vmstest.Bob)
	e.sweep()
	u := e.bob()
	if u.OffboardWarned != 7*day || !u.VolumesDeleteAfter.Equal(now.Add(7*day)) {
		t.Fatalf("past the date = %+v", u)
	}
	// A date further than 7 days waits, then gets a full 7 days too.
	e2 := newEnv(t, nil)
	e2.disableBob()
	at := e2.Clock.Now().Add(10 * day)
	e2.exec(`UPDATE users SET offboard_warned = -1, volumes_delete_after = ? WHERE id = ?`, at, vmstest.Bob)
	e2.sweep()
	if u := e2.bob(); u.OffboardWarned != -time.Second {
		t.Fatalf("early = %+v", u)
	}
	e2.Clock.Advance(4 * day)
	e2.sweep()
	if u := e2.bob(); u.OffboardWarned != 7*day || !u.VolumesDeleteAfter.Equal(e2.Clock.Now().Add(7*day)) {
		t.Errorf("at 6 days = %+v", u)
	}
}
