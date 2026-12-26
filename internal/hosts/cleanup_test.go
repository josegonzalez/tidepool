package hosts

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/permissions"
)

func TestCleanedUp(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	web := e.profile("web", `{}`)
	before := start.Add(-time.Minute)
	e.agentHost("h1", "web1", web.ID, nil)
	gone := func(id string, issued time.Time, did *enroll.Cleanup) (homes, ok bool) {
		t.Helper()
		homes, ok, err := e.svc.CleanedUp(ctx, id, issued, did)
		if err != nil {
			t.Fatal(err)
		}
		return homes, ok
	}
	if _, ok := gone("h1", before, &enroll.Cleanup{}); ok {
		t.Error("a live host is gone")
	}
	if _, ok := gone("nope", before, nil); ok {
		t.Error("an unknown host is gone")
	}
	if _, err := e.st.DB().Exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u2', 'ivy', 'developer', 'builtin', 0, 10001, 10001, ?)`, start); err != nil {
		t.Fatal(err)
	}
	e.made(Account{HostID: "h1", UserID: "u2", Login: "ivy", UID: 10001, GID: 10001})
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{RemoveHomes: true}); err != nil {
		t.Fatal(err)
	}
	h, err := e.svc.Host(ctx, admin, "h1")
	if err != nil || h.Cleanup.State != CleanupPending || !h.Cleanup.RemoveHomes {
		t.Fatalf("deregistered = %+v, %v", h.Cleanup, err)
	}
	if left, err := e.svc.AccountsLeft(ctx, h); err != nil || !slices.Equal(left, []string{"ivy"}) {
		t.Errorf("accounts left = %v, %v", left, err)
	}
	// A certificate issued since can't be one of the host's.
	if _, ok := gone("h1", start, nil); ok {
		t.Error("gone for a certificate issued since")
	}
	if homes, ok := gone("h1", before, nil); !homes || !ok {
		t.Errorf("gone = %v, %v", homes, ok)
	}
	// What the agent says is bounded and printable, and counts once.
	many := slices.Repeat([]string{"x"}, maxCleanupItems+5)
	many[0], many[1] = "the \x1b[31maccount\nivy", " "
	gone("h1", before, &enroll.Cleanup{Removed: many, Left: []string{"the home"}})
	gone("h1", before, &enroll.Cleanup{Removed: []string{"other"}})
	h, err = e.svc.Host(ctx, admin, "h1")
	if c := h.Cleanup; err != nil || c.State != CleanupPartial || len(c.Removed) != maxCleanupItems-1 || c.Removed[0] != "the  [31maccount ivy" ||
		!slices.Equal(c.Left, []string{"the home"}) || !c.At.Equal(start) {
		t.Errorf("cleaned up = %+v, %v", c, err)
	}
	if left, err := e.svc.AccountsLeft(ctx, h); err != nil || left != nil {
		t.Errorf("accounts left = %v, %v", left, err)
	}
	if n := strings.Count(strings.Join(e.actions(), " "), "host.cleanup"); n != 1 {
		t.Errorf("%d host.cleanup records", n)
	}

	// One deregistered by an earlier release isn't cleaned up.
	e.agentHost("h2", "web2", web.ID, nil)
	if _, err := e.st.DB().Exec(`UPDATE hosts SET state = 'deregistered', deregistered_at = ? WHERE id = 'h2'`, start); err != nil {
		t.Fatal(err)
	}
	if _, ok := gone("h2", before, nil); ok {
		t.Error("an earlier release's is gone")
	}
}

func TestCleanupFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	d, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(ctx)
	cancel()
	if _, gone, err := e.svc.CleanedUp(ended, "h1", start.Add(-time.Hour), nil); gone || err == nil {
		t.Errorf("a failing read = %v, %v", gone, err)
	}
	if _, err := e.svc.AccountsLeft(ended, d.Host); err == nil {
		t.Error("a failing read lists accounts")
	}
	if _, err := e.st.DB().Exec(`CREATE TRIGGER no BEFORE UPDATE ON hosts BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if _, gone, err := e.svc.CleanedUp(ctx, "h1", start.Add(-time.Hour), &enroll.Cleanup{}); gone || err == nil {
		t.Errorf("a failing write = %v, %v", gone, err)
	}
	if _, err := e.st.DB().Exec(`DROP TRIGGER no; UPDATE hosts SET cleanup_left = 'x'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Host(ctx, admin, "h1"); err == nil {
		t.Error("a list that isn't one is read")
	}
}

// TestDeregisterShared: the agent of a machine that is also registered
// without one would end the logins there too.
func TestDeregisterShared(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	web, db := e.profile("web", `{}`), e.profile("db", `{}`)
	key := func(host, fingerprint, state string) {
		t.Helper()
		if _, err := e.st.DB().Exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
			VALUES (?, 'host', ?, 'ssh-ed25519', 'k', ?, 'agent', ?, ?)`, host+fingerprint+state, host, fingerprint, state, start); err != nil {
			t.Fatal(err)
		}
	}
	enroller := Caller{UserID: "u2", Perms: permissions.Permissions{
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}, Labels: permissions.Labels{}}}}}
	for _, h := range [][2]string{{"h1", web.ID}, {"h2", db.ID}, {"h3", web.ID}, {"h4", web.ID}} {
		e.agentHost(h[0], "name-"+h[0], h[1], nil)
		key(h[0], "SHA256:one", "pinned")
	}
	if _, err := e.st.DB().Exec(`UPDATE hosts SET mode = 'agentless' WHERE id IN ('h2', 'h3')`); err != nil {
		t.Fatal(err)
	}
	var shared *SharedError
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); !errors.As(err, &shared) || !slices.Equal(shared.Names, []string{"name-h2", "name-h3"}) || shared.More {
		t.Fatalf("as an admin = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, enroller, "h1", DeregisterOptions{}); !errors.As(err, &shared) || !strings.Contains(err.Error(), "name-h3 and others") {
		t.Errorf("as an enroller = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, enroller, "h1", DeregisterOptions{RemoveHomes: true}); !errors.Is(err, ErrRemoveHomes) {
		t.Errorf("homes, as an enroller = %v", err)
	}
	var bad *InvalidError
	if _, err := e.svc.Deregister(ctx, admin, "h3", DeregisterOptions{RemoveHomes: true}); !errors.As(err, &bad) {
		t.Errorf("homes, without an agent = %v", err)
	}
	// One without an agent changes nothing for the others.
	if d, err := e.svc.Deregister(ctx, admin, "h3", DeregisterOptions{}); err != nil || d.Cleanup.State != "" {
		t.Errorf("without an agent = %+v, %v", d.Cleanup, err)
	}
	if _, err := e.svc.Deregister(ctx, enroller, "h1", DeregisterOptions{}); !errors.As(err, &shared) || !strings.Contains(err.Error(), "registered as another host,") {
		t.Errorf("one the enroller can't see = %v", err)
	}
	// To be told that a host is closed isn't to be told of the others.
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{Closed: true}); !errors.As(err, &shared) {
		t.Errorf("told that it is closed = %v", err)
	}
	// The code is the server's to make, for these hosts and this one alone.
	secret := []byte("key")
	code := shared.Code(secret)
	other := *shared
	other.host = "h2"
	if code == shared.Code(nil) || code == shared.Code([]byte("another")) || code == other.Code(secret) {
		t.Error("the code goes without the key or the host")
	}
	for _, o := range []DeregisterOptions{{OtherHostsSeen: shared.Code(nil)}, {OtherHostsSeen: "", CodeKey: secret}, {OtherHostsSeen: shared.Code(nil), CodeKey: secret}, {OtherHostsSeen: other.Code(secret), CodeKey: secret}} {
		if _, err := e.svc.Deregister(ctx, admin, "h1", o); !errors.As(err, &shared) {
			t.Errorf("with the code %q = %v", o.OtherHostsSeen, err)
		}
	}
	if !shared.seen(DeregisterOptions{OtherHostsSeen: code, CodeKey: secret}) {
		t.Error("its own code doesn't confirm it")
	}
	if d, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{OtherHosts: true}); err != nil || d.Shared == nil || !slices.Equal(d.Shared.Names, []string{"name-h2"}) {
		t.Errorf("told of it = %+v, %v", d.Shared, err)
	}
	// Force doesn't hide them.
	if d, err := e.svc.Deregister(ctx, enroller, "h4", DeregisterOptions{Force: true}); err != nil || d.Shared == nil || len(d.Shared.Names) != 0 || !d.Shared.More {
		t.Errorf("forced = %+v, %v", d.Shared, err)
	}
	e.rec.Flush()
	var named int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE action = 'host.deregister' AND details LIKE '%"other_hosts":[{"id":"h2","name":"name-h2"}]%'`).Scan(&named); err != nil || named != 2 {
		t.Errorf("%d deregistrations audited with the other host, %v", named, err)
	}
	if _, err := e.st.DB().Exec(`ALTER TABLE host_keys RENAME COLUMN fingerprint TO x`); err != nil {
		t.Fatal(err)
	}
	e.agentHost("h5", "web5", web.ID, nil)
	if _, err := e.svc.Deregister(ctx, admin, "h5", DeregisterOptions{}); err == nil {
		t.Error("deregistered without reading the keys")
	}
}
