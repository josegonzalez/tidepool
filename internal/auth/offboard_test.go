package auth

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

// disabledDev makes a developer, vera, disabled by the admin ada.
func disabledDev(t *testing.T, e *env) (by *Principal, dev User) {
	t.Helper()
	admin := e.addUser("ada", RoleAdmin, false)
	dev = e.addUser("vera", RoleDeveloper, false)
	by = &Principal{User: admin, Role: RoleAdmin}
	if _, err := e.svc.SetDisabled(context.Background(), by, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	return by, dev
}

// warned records the one-day warning, moving the date from was to at.
func warned(e *env, id string, was, at time.Time) (ok bool, err error) {
	err = e.st.Tx(context.Background(), func(tx *sql.Tx) error {
		ok, err = OffboardWarnedTx(context.Background(), tx, id, was, at, 24*time.Hour, start)
		return err
	})
	return ok, err
}

func TestOffboardDateAndHold(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	by, dev := disabledDev(t, e)
	at := start.Add(90 * 24 * time.Hour)
	if _, err := e.svc.SetDeleteAfter(ctx, dev.ID, time.Time{}); err == nil {
		t.Error("set no date")
	}
	u, err := e.svc.SetDeleteAfter(ctx, dev.ID, at)
	if err != nil || !u.VolumesDeleteAfter.Equal(at) {
		t.Fatalf("date = %+v, %v", u, err)
	}
	// The hold needs a one-line reason of at most 500 characters.
	for _, bad := range []string{" ", strings.Repeat("x", 501), "two\nlines"} {
		var ie *InputError
		if _, err := e.svc.SetHold(ctx, by, dev.ID, bad); !errors.As(err, &ie) {
			t.Errorf("reason %q = %v", bad, err)
		}
	}
	u, err = e.svc.SetHold(ctx, by, dev.ID, "legal hold")
	if err != nil || !u.Held() || u.HoldBy != by.User.ID || !u.HoldAt.Equal(start) {
		t.Fatalf("hold = %+v, %v", u, err)
	}
	// The same reason again changes nothing; another replaces it.
	if _, err := e.svc.SetHold(ctx, by, dev.ID, "legal hold"); err != nil {
		t.Error(err)
	}
	if u, err = e.svc.SetHold(ctx, nil, dev.ID, "case 2"); err != nil || u.HoldReason != "case 2" {
		t.Errorf("replace = %+v, %v", u, err)
	}
	// A held user isn't offboarded, even past the date and warned.
	makeDue(e, dev.ID)
	if _, _, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, nil); !errors.Is(err, ErrNotDue) {
		t.Errorf("complete held = %v", err)
	}
	if _, err := e.svc.SetDeleteAfter(ctx, dev.ID, at); err != nil {
		t.Fatal(err)
	}
	// Warnings aren't recorded while held.
	if ok, err := warned(e, dev.ID, at, at); err != nil || ok {
		t.Errorf("warned while held = %v, %v", ok, err)
	}
	u, err = e.svc.ReleaseHold(ctx, dev.ID)
	if err != nil || u.Held() {
		t.Fatalf("release = %+v, %v", u, err)
	}
	if _, err := e.svc.ReleaseHold(ctx, dev.ID); !errors.Is(err, ErrNotHeld) {
		t.Errorf("release twice = %v", err)
	}
	// A warning moves the date and is recorded.
	next := start.Add(24 * time.Hour)
	if ok, err := warned(e, dev.ID, at, next); err != nil || !ok {
		t.Fatalf("warned = %v, %v", ok, err)
	}
	u = e.user("vera")
	if u.OffboardWarned != 24*time.Hour || !u.OffboardWarnedAt.Equal(start) || !u.VolumesDeleteAfter.Equal(next) {
		t.Errorf("after warning = %+v", u)
	}
	// Releasing or moving the date starts the warnings again.
	if u, _ = e.svc.SetDeleteAfter(ctx, dev.ID, next); u.OffboardWarned != 0 {
		t.Errorf("warning kept = %+v", u)
	}
	// Not before the date and the last warning's day.
	if _, _, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, nil); !errors.Is(err, ErrNotDue) {
		t.Errorf("complete early = %v", err)
	}
	makeDue(e, dev.ID)
	u, _, err = e.svc.CompleteOffboarding(ctx, dev.ID, []string{"snapshot s1: kept"}, func(context.Context, *sql.Tx) (map[string]any, error) {
		return map[string]any{"home_files": 1}, nil
	})
	if err != nil || !u.Offboarded() || len(u.OffboardKept) != 1 {
		t.Fatalf("complete = %+v, %v", u, err)
	}
	if got := e.user("vera"); len(got.OffboardKept) != 1 || got.OffboardKept[0] != "snapshot s1: kept" {
		t.Errorf("kept = %q", got.OffboardKept)
	}
	// Once offboarded, nothing changes but enabling.
	if _, err := e.svc.SetHold(ctx, by, dev.ID, "late"); !errors.Is(err, ErrOffboarded) {
		t.Errorf("hold after = %v", err)
	}
	u, err = e.svc.SetDisabled(ctx, by, dev.ID, false)
	if err != nil || u.Offboarded() || u.Held() || !u.VolumesDeleteAfter.IsZero() || u.OffboardKept != nil {
		t.Errorf("enable = %+v, %v", u, err)
	}
	var details string
	if err := e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'user.enable'`).Scan(&details); err != nil ||
		!strings.Contains(details, "offboarding_cleared") || !strings.Contains(details, "offboarded_at") {
		t.Errorf("enable details = %s, %v", details, err)
	}
	if _, err := e.svc.SetDeleteAfter(ctx, dev.ID, at); !errors.Is(err, ErrNotDisabled) {
		t.Errorf("date when enabled = %v", err)
	}
	if _, err := e.svc.SetDeleteAfter(ctx, "nobody", at); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	acts := e.actions()
	for _, a := range []string{"user.offboard_date", "user.offboard_hold", "user.offboard_release", "user.offboard"} {
		if !contains(acts, a+" success anonymous") && !contains(acts, a+" success system") {
			t.Errorf("no %s in %v", a, acts)
		}
	}
}

// makeDue puts the user's date in the past with the last warning a full
// day old.
func makeDue(e *env, id string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`UPDATE users SET volumes_delete_after = ?, offboard_warned = 86400, offboard_warned_at = ?
		WHERE id = ?`, start.Add(-time.Hour), start.Add(-25*time.Hour), id); err != nil {
		e.t.Fatal(err)
	}
}

func TestEnableRecordsTheHold(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	by, dev := disabledDev(t, e)
	// Offboarding already started deleting the sync home: both say so.
	if _, err := e.st.DB().Exec(`INSERT INTO sync_homes (user_id, updated_at, deleting_at) VALUES (?, ?, ?)`, dev.ID, start, start); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetHold(ctx, by, dev.ID, "legal hold"); err != nil {
		t.Fatal(err)
	}
	if d := e.lastDetails("user.offboard_hold", "success"); !strings.Contains(d, `"sync_home_deleting":true`) {
		t.Errorf("hold details = %s", d)
	}
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, false); err != nil {
		t.Fatal(err)
	}
	if d := e.lastDetails("user.enable", "success"); !strings.Contains(d, `"sync_home_deleting":true`) {
		t.Errorf("enable details = %s", d)
	}
	var details string
	if err := e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'user.enable'`).Scan(&details); err != nil ||
		!strings.Contains(details, "legal hold") || !strings.Contains(details, "delete_after") || !strings.Contains(details, by.User.ID) {
		t.Errorf("enable details = %s, %v", details, err)
	}
}

func TestCompleteOffboarding(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.addUser("ada", RoleAdmin, false)
	dev := e.addUser("vera", RoleDeveloper, false)
	if _, err := e.st.DB().Exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, name, created_at)
		VALUES ('K1', ?, 'ssh-ed25519 AAAA', 'SHA256:k1', 'laptop', ?)`, dev.ID, start); err != nil {
		t.Fatal(err)
	}
	g, err := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetMember(ctx, g.ID, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	set, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("ops"), Permissions: &permissions.Permissions{HostShell: true}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, dev.ID, set.ID, true); err != nil {
		t.Fatal(err)
	}
	// A set gone from the database is still unassigned.
	if _, err := e.st.DB().Exec(`INSERT INTO subject_permission_sets (subject_kind, subject_id, permission_set_id)
		VALUES ('user', ?, 'config:gone')`, dev.ID); err != nil {
		t.Fatal(err)
	}
	var deleted []string
	e.svc.OnKeyDeleted(func(_, key string) { deleted = append(deleted, key) })
	ran := 0
	extra := func(context.Context, *sql.Tx) (map[string]any, error) { ran++; return nil, nil }
	// An enabled user is never due.
	makeDue(e, dev.ID)
	if _, _, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, extra); !errors.Is(err, ErrNotDue) || ran != 0 {
		t.Errorf("enabled = %v, ran %d", err, ran)
	}
	if _, err := e.svc.SetDisabled(ctx, &Principal{User: admin, Role: RoleAdmin}, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	makeDue(e, dev.ID)
	// A failing extra rolls everything back.
	boom := errors.New("boom")
	if _, _, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, func(context.Context, *sql.Tx) (map[string]any, error) {
		return nil, boom
	}); !errors.Is(err, boom) {
		t.Errorf("failing extra = %v", err)
	}
	if keys, _ := e.svc.ListKeys(ctx, dev.ID); len(keys) != 1 {
		t.Errorf("keys after a rollback = %v", keys)
	}
	u, got, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, extra)
	if err != nil || got != (RemovedAccess{Keys: 1, Groups: 1, PermissionSets: 2}) || !u.Offboarded() || ran != 1 {
		t.Fatalf("removed = %+v, %v, ran %d", got, err, ran)
	}
	if len(deleted) != 1 || deleted[0] != "K1" {
		t.Errorf("hooks = %v", deleted)
	}
	access, err := e.svc.UserAccess(ctx, dev.ID)
	if err != nil || len(access.Groups) != 0 || len(access.Sets) != 0 {
		t.Errorf("access = %+v, %v", access, err)
	}
	// Once offboarded it isn't due again.
	if _, _, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, extra); !errors.Is(err, ErrNotDue) {
		t.Errorf("again = %v", err)
	}
	if _, _, err := e.svc.CompleteOffboarding(ctx, "nobody", nil, extra); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown = %v", err)
	}
	if err := OffboardDueTx(ctx, e.st.ReadDB(), "nobody", start); !errors.Is(err, ErrNotFound) {
		t.Errorf("due of nobody = %v", err)
	}
}

func TestCompleteOffboardingFaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, fault := range []string{
		"CREATE TRIGGER fault BEFORE DELETE ON ssh_keys BEGIN SELECT RAISE(ABORT, 'injected'); END",
		"CREATE TRIGGER fault BEFORE DELETE ON group_members BEGIN SELECT RAISE(ABORT, 'injected'); END",
		"CREATE TRIGGER fault BEFORE DELETE ON subject_permission_sets BEGIN SELECT RAISE(ABORT, 'injected'); END",
		"CREATE TRIGGER fault BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END",
		"CREATE TRIGGER fault BEFORE UPDATE ON users BEGIN SELECT RAISE(ABORT, 'injected'); END",
		"ALTER TABLE ssh_keys RENAME TO away",
		"ALTER TABLE group_members RENAME TO away",
		"ALTER TABLE subject_permission_sets RENAME TO away",
	} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, nil)
			_, dev := disabledDev(t, e)
			if _, err := e.st.DB().Exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, name, created_at)
				VALUES ('K1', ?, 'ssh-ed25519 AAAA', 'SHA256:k1', 'laptop', ?)`, dev.ID, start); err != nil {
				t.Fatal(err)
			}
			g, _ := e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team")})
			_ = e.svc.SetMember(ctx, g.ID, dev.ID, true)
			if _, err := e.st.DB().Exec(`INSERT INTO subject_permission_sets (subject_kind, subject_id, permission_set_id)
				VALUES ('user', ?, 'config:gone')`, dev.ID); err != nil {
				t.Fatal(err)
			}
			makeDue(e, dev.ID)
			if _, err := e.st.DB().Exec(fault); err != nil {
				t.Fatal(err)
			}
			if _, _, err := e.svc.CompleteOffboarding(ctx, dev.ID, nil, nil); err == nil {
				t.Error("completed")
			}
		})
	}
	// A hold or an enable fails without the sync homes to look at.
	e := newEnv(t, nil)
	by, dev := disabledDev(t, e)
	if _, err := e.st.DB().Exec(`ALTER TABLE sync_homes RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetHold(ctx, by, dev.ID, "legal"); err == nil {
		t.Error("held without sync homes")
	}
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, false); err == nil {
		t.Error("enabled without sync homes")
	}
	// The warning's update fails with the users table changed under it.
	if _, err := e.st.DB().Exec(`ALTER TABLE users RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if _, err := warned(e, dev.ID, start, start); err == nil {
		t.Error("warned without users")
	}
	if err := OffboardDueTx(ctx, e.st.ReadDB(), dev.ID, start); err == nil {
		t.Error("due without users")
	}
}
