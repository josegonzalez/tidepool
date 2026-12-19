package auth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/config"
)

func TestUserByKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	u := e.addUser("vera", RoleDeveloper, false)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := e.svc.AddKey(ctx, u.ID, authorizedKey(t, pub, ""), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	got, gk, err := e.svc.UserByKey(ctx, k.Fingerprint)
	if err != nil || got.ID != u.ID || gk.ID != k.ID || gk.Name != "laptop" {
		t.Fatalf("UserByKey = %+v, %+v, %v", got, gk, err)
	}
	if _, _, err := e.svc.UserByKey(ctx, "SHA256:nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("UserByKey(unknown) = %v", err)
	}

	e.breakRead(t)
	if _, _, err := e.svc.UserByKey(ctx, k.Fingerprint); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("UserByKey with a broken table = %v", err)
	}
}

// breakRead makes reads of ssh_keys fail.
func (e *env) breakRead(t *testing.T) {
	t.Helper()
	if _, err := e.st.DB().Exec(`ALTER TABLE ssh_keys RENAME TO ssh_keys_gone`); err != nil {
		t.Fatal(err)
	}
}

func TestProxySignInStale(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	now := e.clock.Now()
	proxy := User{Source: SourceProxy, LastProxySignInAt: now.Add(-6 * 24 * time.Hour)}
	if e.svc.ProxySignInStale(proxy) {
		t.Error("a proxy user who signed in 6 days ago is stale")
	}
	proxy.LastProxySignInAt = now.Add(-7 * 24 * time.Hour)
	if !e.svc.ProxySignInStale(proxy) {
		t.Error("a proxy user who signed in 7 days ago isn't stale")
	}
	if e.svc.ProxySignInStale(User{Source: SourceBuiltin}) {
		t.Error("a built-in user is stale")
	}
	e.cfg.Auth.Proxy.TokenSignInWindow = config.Duration(0)
	if e.svc.ProxySignInStale(proxy) {
		t.Error("a proxy user is stale with the window off")
	}
}

func TestOnUserDisabled(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.addUser("ada", RoleAdmin, false)
	dev := e.addUser("vera", RoleDeveloper, false)
	var mu sync.Mutex
	var got []string
	var enabled []string
	e.svc.OnUserDisabled(func(id string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, id)
	})
	e.svc.OnUserEnabled(func(id string) {
		mu.Lock()
		defer mu.Unlock()
		enabled = append(enabled, id)
	})
	by := &Principal{User: admin, Role: RoleAdmin}
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetDisabled(ctx, by, dev.ID, false); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != dev.ID {
		t.Errorf("disabled hooks saw %v", got)
	}
	if len(enabled) != 1 || enabled[0] != dev.ID {
		t.Errorf("enabled hooks saw %v", enabled)
	}
}

// Changes to what users may do tell the OnAccessChanged functions which
// users they reached.
func TestOnAccessChanged(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	admin := e.addUser("ada", RoleAdmin, false)
	dev := e.addUser("vera", RoleDeveloper, false)
	var mu sync.Mutex
	var got [][]string
	e.svc.OnAccessChanged(func(ids []string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, ids)
	})
	ps, err := e.svc.CreatePermissionSet(ctx, PermissionSetInput{Name: ptr("ops")})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.SetAssigned(ctx, SubjectUser, dev.ID, ps.ID, true); err != nil {
		t.Fatal(err)
	}
	role := RoleAdmin
	if _, err := e.svc.UpdateUser(ctx, &Principal{User: admin, Role: RoleAdmin}, dev.ID, UserChange{Role: &role}); err != nil {
		t.Fatal(err)
	}
	// Nobody reached: nothing is called.
	e.svc.accessChanged(nil)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || len(got[0]) != 1 || got[0][0] != dev.ID || len(got[1]) != 1 || got[1][0] != dev.ID {
		t.Errorf("access hooks saw %v", got)
	}
}

func TestOnKeyDeleted(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	dev := e.addUser("vera", RoleDeveloper, false)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := e.svc.AddKey(ctx, dev.ID, authorizedKey(t, pub, ""), "laptop")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var got []string
	e.svc.OnKeyDeleted(func(userID, keyID string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, userID+"/"+keyID)
	})
	if err := e.svc.DeleteKey(ctx, dev.ID, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := e.svc.DeleteKey(ctx, dev.ID, k.ID); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != dev.ID+"/"+k.ID {
		t.Errorf("key hooks saw %v", got)
	}
}

func TestOnKeyAdded(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	dev := e.addUser("vera", RoleDeveloper, false)
	var mu sync.Mutex
	var got []string
	e.svc.OnKeyAdded(func(userID string) {
		mu.Lock()
		defer mu.Unlock()
		got = append(got, userID)
	})
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.svc.AddKey(ctx, dev.ID, authorizedKey(t, pub, ""), "laptop"); err != nil {
		t.Fatal(err)
	}
	// A key that isn't added calls nothing.
	if _, err := e.svc.AddKey(ctx, dev.ID, "nope", "bad"); err == nil {
		t.Fatal("added a bad key")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 || got[0] != dev.ID {
		t.Errorf("added hooks saw %v", got)
	}
}

func TestKeysAddedBeforeCreatedViaAreUnknown(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil)
	ctx := context.Background()
	dev := e.addUser("vera", RoleDeveloper, false)
	// A key added before migration 0013, without created_via.
	if _, err := e.st.DB().Exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, name, created_at)
		VALUES ('K1', ?, 'ssh-ed25519 AAAA', 'SHA256:old', 'old', ?)`, dev.ID, start); err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := e.svc.AddKey(ctx, dev.ID, authorizedKey(t, pub, ""), "new"); err != nil {
		t.Fatal(err)
	}
	keys, err := e.svc.ListKeys(ctx, dev.ID)
	if err != nil || len(keys) != 2 || keys[0].CreatedVia != KeyViaUnknown || keys[1].CreatedVia != TokenViaSession {
		t.Errorf("keys = %+v, %v", keys, err)
	}
}
