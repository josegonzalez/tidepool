package auth

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/permissions"
)

// accessFixture is a user in a group, with a token and a permission set
// assigned to both.
type accessFixture struct {
	e      *env
	admin  User
	vera   User
	group  Group
	set    PermissionSet
	token  Token
	bearer string
}

func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	ctx := context.Background()
	f := &accessFixture{e: newEnv(t, proxyConfig)}
	f.admin = f.e.addUser("ada", RoleAdmin, false)
	f.vera = f.e.addUser("vera", RoleDeveloper, false)
	var err error
	if f.group, err = f.e.svc.CreateGroup(ctx, GroupInput{Name: ptr("team"), ProxyGroup: ptr("team")}); err != nil {
		t.Fatal(err)
	}
	if f.set, err = f.e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("ops"),
		Permissions: &permissions.Permissions{HostShell: true}}); err != nil {
		t.Fatal(err)
	}
	if err := f.e.svc.SetMember(ctx, f.group.ID, f.vera.ID, true); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{SubjectUser, SubjectGroup} {
		id := f.vera.ID
		if kind == SubjectGroup {
			id = f.group.ID
		}
		if err := f.e.svc.SetAssigned(ctx, kind, id, f.set.ID, true); err != nil {
			t.Fatal(err)
		}
	}
	f.bearer, f.token = f.e.newToken(f.admin, f.vera, ScopeRead)
	return f
}

// fails runs each call and fails the test for any that succeeds.
func fails(t *testing.T, calls map[string]func() error) {
	t.Helper()
	for name, call := range calls {
		if err := call(); err == nil {
			t.Errorf("%s succeeded", name)
		}
	}
}

func TestAccessDatabaseErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	in := func() NewToken {
		return NewToken{Name: "n", Scope: ScopeRead, ExpiresAt: start.Add(time.Hour)}
	}

	for _, table := range []string{"api_tokens", "groups", "group_members", "permission_sets", "subject_permission_sets", "audit_events"} {
		t.Run(table, func(t *testing.T) {
			t.Parallel()
			f := newAccessFixture(t)
			e, svc := f.e, f.e.svc
			admin := &Principal{User: f.admin, Role: RoleAdmin}
			e.breakTable(table)
			calls := map[string]func() error{
				"CreatePermissionSet": func() error {
					_, err := svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("new")})
					return err
				},
				"UpdatePermissionSet": func() error {
					_, err := svc.UpdatePermissionSet(ctx, f.set.ID, PermissionSetInput{Description: ptr("changed")})
					return err
				},
				"DeletePermissionSet": func() error { return svc.DeletePermissionSet(ctx, f.set.ID) },
				"CreateGroup": func() error {
					_, err := svc.CreateGroup(ctx, GroupInput{Name: ptr("new")})
					return err
				},
				"UpdateGroup": func() error {
					_, err := svc.UpdateGroup(ctx, f.group.ID, GroupInput{ProxyGroup: ptr("other")})
					return err
				},
				"DeleteGroup":  func() error { return svc.DeleteGroup(ctx, f.group.ID) },
				"RemoveMember": func() error { return svc.SetMember(ctx, f.group.ID, f.vera.ID, false) },
				"Unassign":     func() error { return svc.SetAssigned(ctx, SubjectGroup, f.group.ID, f.set.ID, false) },
				"RevokeToken":  func() error { return svc.RevokeToken(ctx, f.vera.ID, f.token.ID) },
				"CreateToken": func() error {
					_, _, err := svc.CreateToken(ctx, admin, f.vera.ID, in())
					return err
				},
				"Disable": func() error {
					_, err := svc.SetDisabled(ctx, admin, f.vera.ID, true)
					return err
				},
			}
			switch table {
			case "audit_events":
				// Reads still work; every write fails with its entry.
			case "api_tokens":
				calls["ListTokens"] = func() error { _, err := svc.ListTokens(ctx, f.vera.ID); return err }
				calls["deleteExpiredTokens"] = func() error { _, err := deleteExpiredTokens(ctx, e.st.DB(), start); return err }
				calls["tokenLive"] = func() error { _, err := tokenLive(ctx, e.st.DB(), f.token.ID, start, 0); return err }
				for name := range calls {
					if name != "RevokeToken" && name != "CreateToken" && name != "Disable" && name != "ListTokens" &&
						name != "deleteExpiredTokens" && name != "tokenLive" {
						delete(calls, name)
					}
				}
				e.svc.deleteExpired(ctx)
				b := e.browser()
				b.header.Set("Authorization", "Bearer "+f.bearer)
				if w := b.do(http.MethodGet, "/api/me", ""); w.Code != http.StatusInternalServerError {
					t.Errorf("token lookup = %d", w.Code)
				}
			default:
				calls["ListPermissionSets"] = func() error { _, err := svc.ListPermissionSets(ctx); return err }
				calls["GetGroup"] = func() error { _, err := svc.GetGroup(ctx, f.group.ID); return err }
				calls["UserAccess"] = func() error { _, err := svc.UserAccess(ctx, f.vera.ID); return err }
				calls["Assign"] = func() error {
					return svc.SetAssigned(ctx, SubjectUser, f.admin.ID, f.set.ID, true)
				}
				delete(calls, "RevokeToken")
				delete(calls, "CreateToken")
				delete(calls, "Disable")
				switch table {
				case "groups":
					calls["ListGroups"] = func() error { _, err := svc.ListGroups(ctx); return err }
					for _, name := range []string{"Assign", "UpdatePermissionSet", "ListPermissionSets", "CreatePermissionSet", "DeletePermissionSet"} {
						delete(calls, name)
					}
				case "permission_sets":
					for _, name := range []string{"UpdateGroup", "DeleteGroup", "CreateGroup", "RemoveMember"} {
						delete(calls, name)
					}
				}
				if table == "subject_permission_sets" || table == "group_members" {
					// These leave the set and group rows readable.
					delete(calls, "CreatePermissionSet")
					delete(calls, "CreateGroup")
					delete(calls, "ListPermissionSets")
					if table == "subject_permission_sets" {
						delete(calls, "RemoveMember")
						delete(calls, "UpdateGroup")
					}
				}
				if table == "group_members" {
					delete(calls, "UpdatePermissionSet")
					delete(calls, "Unassign")
					delete(calls, "Assign")
				}
			}
			fails(t, calls)
		})
	}
}

// TestAccessWritesRollBack makes one kind of write to one table fail, and
// checks that a call that fails records nothing: a change and its audit
// entry commit or roll back together.
func TestAccessWritesRollBack(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, table := range []string{"api_tokens", "groups", "group_members", "permission_sets", "subject_permission_sets"} {
		for _, op := range []string{"INSERT", "UPDATE", "DELETE"} {
			t.Run(table+" "+op, func(t *testing.T) {
				t.Parallel()
				f := newAccessFixture(t)
				e, svc := f.e, f.e.svc
				admin := &Principal{User: f.admin, Role: RoleAdmin}
				otto := e.addUser("otto", RoleAdmin, false)
				// Demoting otto revokes this token.
				e.newToken(otto, otto, ScopeAdmin)
				if _, err := e.st.DB().Exec(`CREATE TRIGGER broken BEFORE ` + op + ` ON ` + table +
					` BEGIN SELECT RAISE(ABORT, 'broken'); END`); err != nil {
					t.Fatal(err)
				}
				entries := func() int {
					var n int
					if err := e.st.ReadDB().QueryRow(`SELECT COUNT(*) FROM audit_events`).Scan(&n); err != nil {
						t.Fatal(err)
					}
					return n
				}
				calls := []func() error{
					func() error {
						_, err := svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("new")})
						return err
					},
					func() error {
						_, err := svc.UpdatePermissionSet(ctx, f.set.ID, PermissionSetInput{Description: ptr("changed")})
						return err
					},
					func() error { return svc.SetAssigned(ctx, SubjectUser, f.admin.ID, f.set.ID, true) },
					func() error { return svc.SetAssigned(ctx, SubjectUser, f.vera.ID, f.set.ID, false) },
					func() error {
						_, err := svc.CreateGroup(ctx, GroupInput{Name: ptr("new")})
						return err
					},
					func() error {
						_, err := svc.UpdateGroup(ctx, f.group.ID, GroupInput{ProxyGroup: ptr("other")})
						return err
					},
					func() error { return svc.SetMember(ctx, f.group.ID, f.admin.ID, true) },
					func() error { return svc.SetMember(ctx, f.group.ID, f.vera.ID, false) },
					func() error {
						_, _, err := svc.CreateToken(ctx, admin, f.vera.ID, NewToken{Name: "n", Scope: ScopeRead,
							ExpiresAt: start.Add(time.Hour)})
						return err
					},
					func() error { return svc.RevokeToken(ctx, f.vera.ID, f.token.ID) },
					func() error {
						_, err := svc.UpdateUser(ctx, admin, otto.ID, UserChange{Role: ptr(RoleDeveloper)})
						return err
					},
					func() error { return svc.DeleteGroup(ctx, f.group.ID) },
					func() error { return svc.DeletePermissionSet(ctx, f.set.ID) },
				}
				failed := 0
				for i, call := range calls {
					before := entries()
					if err := call(); err != nil {
						failed++
						if after := entries(); after != before {
							t.Errorf("call %d failed (%v) but recorded %d entries", i, err, after-before)
						}
					}
				}
				// The service never updates these rows in place.
				noUpdates := op == "UPDATE" && table != "groups" && table != "permission_sets"
				if failed == 0 && !noUpdates {
					t.Error("no call failed")
				}
			})
		}
	}
}

func TestAccessCorruptRows(t *testing.T) {
	t.Parallel()
	f := newAccessFixture(t)
	ctx := context.Background()
	e := f.e
	if _, err := e.st.DB().Exec(`UPDATE permission_sets SET permissions = '{"bogus":1}' WHERE id = ?`, f.set.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.DB().Exec(`UPDATE api_tokens SET servers = 'not json' WHERE id = ?`, f.token.ID); err != nil {
		t.Fatal(err)
	}
	fails(t, map[string]func() error{
		"ListPermissionSets": func() error { _, err := e.svc.ListPermissionSets(ctx); return err },
		"GetGroup":           func() error { _, err := e.svc.GetGroup(ctx, f.group.ID); return err },
		"UserAccess":         func() error { _, err := e.svc.UserAccess(ctx, f.vera.ID); return err },
		"ListTokens":         func() error { _, err := e.svc.ListTokens(ctx, f.vera.ID); return err },
		"Disable": func() error {
			_, err := e.svc.SetDisabled(ctx, &Principal{User: f.admin, Role: RoleAdmin}, f.vera.ID, true)
			return err
		},
	})
}

// TestDeleteGroupTakesItsQuotas checks a group's quota settings go with
// it, and that a failure to remove them leaves the group.
func TestDeleteGroupTakesItsQuotas(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newAccessFixture(t)
	db := f.e.st.DB()
	if _, err := db.Exec(`INSERT INTO quotas (subject_kind, subject_id, quota, limit_value, action, updated_at)
		VALUES ('group', ?, 'cost', '5', 'warn', ?), ('user', ?, 'cost', '5', 'warn', ?)`, f.group.ID, start, f.group.ID, start); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TRIGGER fault BEFORE DELETE ON quotas BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if err := f.e.svc.DeleteGroup(ctx, f.group.ID); err == nil {
		t.Fatal("DeleteGroup() succeeded without removing its quotas")
	}
	if _, err := db.Exec(`DROP TRIGGER fault`); err != nil {
		t.Fatal(err)
	}
	if err := f.e.svc.DeleteGroup(ctx, f.group.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM quotas`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d quota rows left (%v), want the user's 1", n, err)
	}
}
