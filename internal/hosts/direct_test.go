package hosts

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

const directSpec = `{"enforcement":"direct_allowed","login_mode":"both","sudo":true}`

// directEnv is a host h1 that takes direct logins, and bob (u2), who may log
// in to it.
type directEnv struct {
	*env
	key ssh.PublicKey
	bob Caller
	mu  sync.Mutex
	// sets are what the agent was given, which it answers with agentErr.
	sets     []tunnel.DirectSet
	agentErr error
	// offline is set while the agent has no tunnel.
	offline atomic.Bool
	// refused are the logins its sshd lets in for no shell.
	refused []string
	// during, when set, runs as the agent is given a set.
	during func()
	// accounts are the logins it made.
	accounts   []string
	accountErr error
}

func directKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (e *directEnv) exec(q string, args ...any) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *directEnv) addKey(userID string, k ssh.PublicKey) string {
	e.t.Helper()
	fp := ssh.FingerprintSHA256(k)
	e.exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, created_via, created_at) VALUES (?, ?, ?, ?, 'session', ?)`,
		fp, userID, string(ssh.MarshalAuthorizedKey(k)), fp, start)
	return fp
}

func newDirectEnv(t *testing.T) *directEnv {
	t.Helper()
	e := &directEnv{env: newEnv(t), key: directKey(t)}
	e.svc.EnableDirect(DirectOptions{Sign: e.pki.SignUserCert,
		Agent: func(_ context.Context, id string, d tunnel.DirectSet) ([]string, error) {
			e.mu.Lock()
			during, err := e.during, e.agentErr
			refused := e.refused
			e.during = nil
			if err == nil {
				e.sets = append(e.sets, d)
			}
			e.mu.Unlock()
			if id != "h1" {
				return nil, errors.New("no tunnel")
			}
			if during != nil {
				during()
			}
			return refused, err
		},
		Online: func(id string) bool { return id == "h1" && !e.offline.Load() },
		Account: func(_ context.Context, userID string, h Host, login string) error {
			if userID != "u2" || h.ID != "h1" {
				t.Errorf("an account for %s on %s", userID, h.ID)
			}
			e.accounts = append(e.accounts, login)
			return e.accountErr
		}})
	e.exec(`INSERT INTO users (id, username, role, source, must_change_password, uid, gid, created_at)
		VALUES ('u2', 'bob', 'developer', 'builtin', 0, 10001, 10001, ?)`, start)
	e.agentHost("h1", "web1", e.profile("open", directSpec).ID, map[string]string{"env": "prod"})
	e.exec(`INSERT INTO host_keys (id, target_kind, target_id, algorithm, public_key, fingerprint, source, state, seen_at)
		VALUES ('k1', 'host', 'h1', 'ssh-ed25519', 'ssh-ed25519 AAAA', 'SHA256:x', 'agent', 'pinned', ?)`, start)
	e.addKey("u2", e.key)
	e.bob = Caller{UserID: "u2", Login: "bob", UID: 10001, GID: 10001, Perms: asks("env", "prod")}
	e.bob.Perms.HostLogins[0].Logins = []string{"deploy", "ops", permissions.Self}
	e.madeBy(e.bob, true, nil)
	addr := "web1.example.com"
	if _, err := e.svc.Update(t.Context(), admin, "h1", HostChange{DirectAddress: &addr}); err != nil {
		t.Fatal(err)
	}
	e.ready()
	return e
}

func (e *directEnv) ready() {
	e.t.Helper()
	if ok, _, err := e.svc.DirectReported(e.t.Context(), "h1", true, ""); !ok || err != nil {
		e.t.Fatalf("reported = %v, %v", ok, err)
	}
}

func (e *directEnv) cert(login string) (DirectCert, error) {
	return e.svc.DirectCertificate(e.t.Context(), "u2", "h1", login, e.key)
}

// given are the leases the agent was last given.
func (e *directEnv) given() []tunnel.DirectLogin {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.sets) == 0 {
		return nil
	}
	return e.sets[len(e.sets)-1].Logins
}

func (e *directEnv) must(login string) (DirectCert, *ssh.Certificate) {
	e.t.Helper()
	d, err := e.cert(login)
	if err != nil {
		e.t.Fatalf("a certificate for %s: %v", login, err)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.Certificate))
	if err != nil {
		e.t.Fatal(err)
	}
	return d, k.(*ssh.Certificate)
}

func (e *directEnv) end() {
	e.t.Helper()
	if err := e.svc.EndDirect(e.t.Context()); err != nil {
		e.t.Fatal(err)
	}
}

// left are the logins of the leases there are.
func (e *directEnv) left() string {
	e.t.Helper()
	d, _, _, err := e.svc.DirectPlan(e.t.Context(), "h1")
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, l := range d.Logins {
		out = append(out, l.Login)
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func TestDirectCertificate(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	d, c := e.must("deploy")
	got := e.given()
	if len(got) != 1 || got[0].Login != "deploy" || got[0].AgentForwarding {
		t.Fatalf("the agent got %+v", got)
	}
	want := "tidepool:direct:h1:deploy:" + got[0].Lease
	if !slices.Equal(c.ValidPrincipals, []string{want}) || string(c.Key.Marshal()) != string(e.key.Marshal()) || len(c.CriticalOptions) != 0 ||
		len(c.Extensions) != 1 || c.ValidBefore != uint64(start.Add(time.Hour).Unix()) {
		t.Errorf("certificate = %+v", c)
	}
	if _, ok := c.Extensions["permit-pty"]; !ok {
		t.Errorf("extensions = %v", c.Extensions)
	}
	if !d.ExpiresAt.Equal(start.Add(time.Hour)) || d.Host.DirectAddress != "web1.example.com" || d.Host.DirectPort != 22 || !slices.Equal(d.HostKeys, []string{"ssh-ed25519 AAAA"}) {
		t.Errorf("answer = %+v", d)
	}
	if len(e.accounts) != 0 || e.actions()[len(e.actions())-1] != "host.direct.certificate" {
		t.Errorf("made %q, audited %q", e.accounts, e.actions())
	}

	// Another in time has the same lease, which the agent has already.
	e.clock.Advance(30 * time.Minute)
	_, c = e.must("deploy")
	if !slices.Equal(c.ValidPrincipals, []string{want}) || len(e.sets) != 1 || c.ValidBefore != uint64(start.Add(90*time.Minute).Unix()) {
		t.Errorf("again = %v, %d sets", c.ValidPrincipals, len(e.sets))
	}
	// So has one after it expired, which the agent is given again.
	e.clock.Advance(time.Hour)
	_, c = e.must("deploy")
	if !slices.Equal(c.ValidPrincipals, []string{want}) || len(e.given()) != 1 || len(e.sets) != 2 {
		t.Errorf("after the lease = %v, %+v", c.ValidPrincipals, e.given())
	}

	// Their own account is made first, and their agent goes along when they
	// may forward it.
	e.bob.Perms.AgentForwarding = true
	e.madeBy(e.bob, true, nil)
	d, c = e.must("bob")
	if _, ok := c.Extensions["permit-agent-forwarding"]; !ok || !d.AgentForwarding || !slices.Equal(e.accounts, []string{"bob"}) {
		t.Errorf("their own = %v, made %q", c.Extensions, e.accounts)
	}
	// So does one there is already.
	n := len(e.sets)
	e.must("deploy")
	if len(e.sets) != n+1 || !e.given()[0].AgentForwarding {
		t.Errorf("with forwarding = %+v", e.given())
	}
}

func TestDirectRefused(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		change func(e *directEnv)
		login  string
		want   error
		reason string
	}{
		"another login":            {nil, "root", ErrDirectLogin, ""},
		"no login":                 {nil, "a b", ErrDirectLogin, ""},
		"no address":               {func(e *directEnv) { e.exec(`UPDATE hosts SET direct_address = ''`) }, "deploy", nil, DirectNoAddress},
		"without an agent":         {func(e *directEnv) { e.exec(`UPDATE hosts SET mode = 'agentless'`) }, "deploy", nil, DirectAgentless},
		"no host key":              {func(e *directEnv) { e.exec(`DELETE FROM host_keys`) }, "deploy", nil, DirectNoHostKey},
		"an agent that is offline": {func(e *directEnv) { e.offline.Store(true) }, "deploy", nil, DirectWaiting},
		"an agent that waits":      {func(e *directEnv) { _ = e.svc.AgentConnected(e.t.Context(), "h1", "1") }, "deploy", nil, DirectWaiting},
		"an agent that can't":      {func(e *directEnv) { _, _, _ = e.svc.DirectReported(e.t.Context(), "h1", true, "a ForceCommand") }, "deploy", nil, DirectFailed},
		"another key":              {func(e *directEnv) { e.key = directKey(e.t) }, "deploy", ErrDirectKey, ""},
		"another user's key": {func(e *directEnv) {
			e.key = directKey(e.t)
			e.addKey("u1", e.key)
		}, "deploy", ErrDirectKey, ""},
		"a disabled user":         {func(e *directEnv) { e.madeBy(Caller{}, false, nil) }, "deploy", ErrNotFound, ""},
		"a user who can't see it": {func(e *directEnv) { e.madeBy(Caller{UserID: "u2"}, true, nil) }, "deploy", ErrNotFound, ""},
		"gateway_only": {func(e *directEnv) {
			p := e.profile("closed", `{"enforcement":"gateway_only"}`).ID
			e.exec(`UPDATE hosts SET profile_id = ?`, p)
		}, "deploy", nil, DirectProfile},
		"break-glass": {func(e *directEnv) {
			p := e.profile("glass", `{"enforcement":"direct_allowed","login_mode":"both","breakglass":true}`).ID
			e.exec(`UPDATE hosts SET profile_id = ?`, p)
			e.bob.Perms.BreakGlass = true
			e.madeBy(e.bob, true, nil)
			g := e.addGrant(Grant{Login: "root", ExpiresAt: start.Add(time.Hour)}, "h1")
			e.exec(`UPDATE access_grants SET source = 'breakglass' WHERE id = ?`, g.ID)
		}, "root", ErrDirectGlass, ""},
		"an account that can't be made": {func(e *directEnv) { e.accountErr = &DirectAccountError{Message: "taken"} }, "bob", &DirectAccountError{Message: "taken"}, ""},
		"an agent that doesn't answer":  {func(e *directEnv) { e.agentErr = errors.New("gone") }, "deploy", ErrDirectAgent, ""},
		"too many of theirs":            {func(e *directEnv) { e.fill("u2", directPerUser) }, "deploy", ErrDirectLimit, ""},
		"too many":                      {func(e *directEnv) { e.fill("u1", tunnel.MaxDirectLogins) }, "deploy", ErrDirectLimit, ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirectEnv(t)
			if tc.change != nil {
				tc.change(e)
			}
			_, err := e.cert(tc.login)
			var off *DirectUnavailableError
			var account *DirectAccountError
			switch {
			case tc.reason != "":
				if !errors.As(err, &off) || off.Reason != tc.reason || !strings.Contains(err.Error(), tc.reason) {
					t.Errorf("err = %v, want %s", err, tc.reason)
				}
			case errors.As(tc.want, &account):
				if !errors.As(err, &account) || !strings.Contains(err.Error(), "taken") {
					t.Errorf("err = %v", err)
				}
			case !errors.Is(err, tc.want):
				t.Errorf("err = %v, want %v", err, tc.want)
			}
			if slices.Contains(e.actions(), "host.direct.certificate") {
				t.Error("a certificate was audited")
			}
		})
	}
}

// fill adds n leases of the user's to h1, each with a key of theirs.
func (e *directEnv) fill(user string, n int) {
	for i := range n {
		e.exec(`INSERT INTO ssh_keys (id, user_id, public_key, fingerprint, created_via, created_at) VALUES (?1, ?2, ?1, ?1, 'session', ?3)`, fmt.Sprint(i), user, start)
		e.exec(`INSERT INTO host_direct_leases (id, host_id, user_id, login, fingerprint, created_at, expires_at) VALUES (?, 'h1', ?, 'deploy', ?, ?, ?)`,
			fmt.Sprintf("l%d", i), user, fmt.Sprint(i), start, start.Add(time.Hour))
	}
}

// TestDirectRootRefused: a login that the host's sshd lets in for no shell
// gets no certificate, also when it is asked for again, until sshd changes.
func TestDirectRootRefused(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.refused = []string{"deploy"}
	for range 2 {
		if _, err := e.cert("deploy"); !errors.Is(err, ErrDirectRoot) {
			t.Errorf("err = %v", err)
		}
	}
	if got := e.actions(); slices.Contains(got, "host.direct.certificate") || !slices.Contains(got, "host.direct.end") {
		t.Errorf("audited %q", got)
	}
	if ids, err := e.svc.directDue(t.Context()); err != nil || !slices.Equal(ids, []string{"h1"}) {
		t.Errorf("due = %q, %v", ids, err)
	}
	e.failOn("UPDATE", "host_direct_leases")
	if _, err := e.cert("deploy"); err == nil || errors.Is(err, ErrDirectRoot) {
		t.Errorf("a lease that can't be ended = %v", err)
	}
}

func TestDirectOff(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if !e.svc.DirectEnabled() {
		t.Error("not enabled")
	}
	h, err := e.svc.Host(t.Context(), admin, "h1")
	if err != nil {
		t.Fatal(err)
	}
	state := func() Direct {
		t.Helper()
		es, err := e.svc.Enforcements(t.Context(), []Host{h})
		if err != nil {
			t.Fatal(err)
		}
		return es[0].Direct
	}
	if d := state(); d != (Direct{}) {
		t.Errorf("direct = %+v", d)
	}
	e.svc.direct = nil
	if d := state(); d.Reason != DirectOff {
		t.Errorf("turned off = %+v", d)
	}
	var off *DirectUnavailableError
	if _, err := e.cert("deploy"); !errors.As(err, &off) || off.Reason != DirectOff {
		t.Errorf("err = %v", err)
	}
	if _, on, ok, err := e.svc.DirectPlan(t.Context(), "h1"); on || ok || err != nil {
		t.Errorf("plan = %v, %v, %v", on, ok, err)
	}
	e.svc.RunDirect(t.Context())
}

func TestDirectRate(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	for range directCerts {
		e.must("deploy")
	}
	_, err := e.cert("deploy")
	if r, ok := errors.AsType[*DirectRateError](err); !ok || r.Wait <= 0 || !strings.Contains(err.Error(), "too many") {
		t.Errorf("err = %v", err)
	}
	for range directReports {
		_, _, _ = e.svc.DirectReported(t.Context(), "h1", true, "")
	}
	if ok, wait, err := e.svc.DirectReported(t.Context(), "h1", true, ""); ok || wait <= 0 || err != nil {
		t.Errorf("reports = %v, %v, %v", ok, wait, err)
	}
	if _, _, err := e.svc.DirectReported(t.Context(), "nope", true, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("no such host = %v", err)
	}
}

// TestDirectEnds checks what ends a lease, and that the same access has
// another when it comes back.
func TestDirectEnds(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// lose takes the access away, and back gives it back.
		lose, back func(e *directEnv)
		// left are the logins of the leases that stay.
		left, reason string
	}{
		"the login": {func(e *directEnv) {
			p := e.bob
			p.Perms = grants("env", "prod", "ops")
			e.madeBy(p, true, nil)
		}, func(e *directEnv) { e.madeBy(e.bob, true, nil) }, "ops", "not a login"},
		"the user":    {func(e *directEnv) { e.madeBy(Caller{}, false, nil) }, func(e *directEnv) { e.madeBy(e.bob, true, nil) }, "", "the host, or the user's access to it, is gone"},
		"the key":     {func(e *directEnv) { e.exec(`DELETE FROM ssh_keys`) }, func(e *directEnv) { e.addKey("u2", e.key) }, "", "not a key"},
		"the address": {func(e *directEnv) { e.exec(`UPDATE hosts SET direct_address = ''`) }, func(e *directEnv) { e.exec(`UPDATE hosts SET direct_address = 'a'`) }, "", "no_address"},
		"the label":   {func(e *directEnv) { e.exec(`UPDATE host_labels SET value = 'dev'`) }, func(e *directEnv) { e.exec(`UPDATE host_labels SET value = 'prod'`) }, "", "the host, or the user's access to it, is gone"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirectEnv(t)
			_, was := e.must("deploy")
			e.must("ops")
			e.end()
			if e.left() != "deploy ops" {
				t.Fatalf("left %q", e.left())
			}
			tc.lose(e)
			e.end()
			tc.back(e)
			if e.left() != tc.left {
				t.Errorf("left %q", e.left())
			}
			var details string
			if err := e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'host.direct.end'`).Scan(&details); err != nil || !strings.Contains(details, tc.reason) {
				t.Errorf("audited %s, %v", details, err)
			}
			_, now := e.must("deploy")
			if slices.Equal(was.ValidPrincipals, now.ValidPrincipals) {
				t.Errorf("the old certificate is good again: %q", now.ValidPrincipals)
			}
			for _, l := range e.given() {
				if strings.HasSuffix(was.ValidPrincipals[0], l.Lease) {
					t.Errorf("the agent still has %+v", l)
				}
			}
		})
	}
}

func TestDirectForwardingEnds(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	with := e.bob
	with.Perms.AgentForwarding = true
	e.madeBy(with, true, nil)
	e.must("deploy")
	e.madeBy(e.bob, true, nil)
	e.end()
	if e.left() != "" {
		t.Errorf("left %q", e.left())
	}
}

// TestDirectGrant: a certificate lasts no longer than the grant the login
// depends on.
func TestDirectGrant(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.addGrant(Grant{Login: "root", ExpiresAt: start.Add(20 * time.Minute)}, "h1")
	d, c := e.must("root")
	if !d.ExpiresAt.Equal(start.Add(20*time.Minute)) || c.ValidBefore != uint64(start.Add(20*time.Minute).Unix()) {
		t.Errorf("until %v", d.ExpiresAt)
	}
	e.clock.Advance(20 * time.Minute)
	e.end()
	if e.left() != "" || slices.Contains(e.actions(), "host.direct.end") {
		t.Errorf("left %q, audited %q", e.left(), e.actions())
	}
	// What ended long ago is forgotten.
	e.clock.Advance(directKept + time.Second)
	e.end()
	var n int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM host_direct_leases`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d kept, %v", n, err)
	}
}

// TestDirectGrantCutShort: where a grant's sessions go on after it, one that a
// lower limit ends early lets nobody new in, though the lease was to last.
func TestDirectGrantCutShort(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	var profile string
	if err := e.st.DB().QueryRow(`SELECT profile_id FROM hosts WHERE id = 'h1'`).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	publish := func(most string) {
		t.Helper()
		spec := hspec(t, strings.TrimSuffix(directSpec, "}")+`,"grant_expiry":"continue","jit_max_duration":"`+most+`"}`)
		if _, err := e.svc.UpdateProfile(t.Context(), "u1", profile, ProfileChange{Spec: &spec}); err != nil {
			t.Fatal(err)
		}
	}
	publish("2h")
	e.addGrant(Grant{Login: "root", ExpiresAt: start.Add(2 * time.Hour)}, "h1")
	e.must("root")
	e.clock.Advance(10 * time.Minute)
	e.end()
	if e.left() != "root" {
		t.Fatalf("left %q", e.left())
	}
	before, _, _, _ := e.svc.DirectPlan(t.Context(), "h1")
	publish("5m")
	if err := e.svc.EndGrants(t.Context()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		e.end()
		after, _, _, err := e.svc.DirectPlan(t.Context(), "h1")
		if err != nil || len(after.Logins) != 0 || len(after.Ended) != 0 || after.Revision != before.Revision+1 {
			t.Errorf("plan = %+v after %d, %v", after, before.Revision, err)
		}
	}
	if slices.Contains(e.actions(), "host.direct.end") {
		t.Error("the open sessions end")
	}
}

// TestDirectLostMeanwhile: whoever loses the access while the agent is given
// their lease gets no certificate, and the lease ends.
func TestDirectLostMeanwhile(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.during = func() {
		e.madeBy(Caller{UserID: "u2"}, true, nil)
		e.end()
	}
	if _, err := e.cert("deploy"); !errors.Is(err, ErrDirectLogin) {
		t.Errorf("err = %v", err)
	}
	if e.left() != "" || slices.Contains(e.actions(), "host.direct.certificate") {
		t.Errorf("left %q, audited %q", e.left(), e.actions())
	}
	// Or before the lease is made.
	e.madeBy(e.bob, true, nil)
	e.svc.direct.Account = func(context.Context, string, Host, string) error {
		e.madeBy(Caller{UserID: "u2"}, true, nil)
		return nil
	}
	if _, err := e.cert("bob"); !errors.Is(err, ErrNotFound) || e.left() != "" {
		t.Errorf("err = %v, left %q", err, e.left())
	}
}

func TestDirectPlan(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.must("deploy")
	d, on, ok, err := e.svc.DirectPlan(t.Context(), "h1")
	if err != nil || !on || !ok || len(d.Logins) != 1 || d.Revision != 1 {
		t.Errorf("plan = %+v, %v, %v, %v", d, on, ok, err)
	}
	e.exec(`UPDATE hosts SET direct_address = ''`)
	d, on, ok, err = e.svc.DirectPlan(t.Context(), "h1")
	if err != nil || on || !ok || len(d.Logins) != 0 || d.Revision != 1 {
		t.Errorf("without an address = %+v, %v, %v, %v", d, on, ok, err)
	}
	if _, _, _, err := e.svc.DirectPlan(t.Context(), "nope"); err == nil {
		t.Error("a plan for no host")
	}
}

func TestDirectAddress(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	set := func(address string, port int) (Host, error) {
		ch := HostChange{DirectAddress: &address}
		if port != 0 {
			ch.DirectPort = &port
		}
		return e.svc.Update(t.Context(), admin, "h1", ch)
	}
	if h, err := set("10.0.0.5", 2222); err != nil || h.DirectAddress != "10.0.0.5" || h.DirectPort != 2222 {
		t.Errorf("set = %+v, %v", h, err)
	}
	for _, bad := range []string{"localhost", "a b", "-oProxyCommand=x"} {
		if _, err := set(bad, 0); err == nil || !strings.Contains(err.Error(), "direct_address") {
			t.Errorf("%q = %v", bad, err)
		}
	}
	if _, err := set("10.0.0.5", 70000); err == nil || !strings.Contains(err.Error(), "direct_port") {
		t.Errorf("a port = %v", err)
	}
	if _, err := set("", 2222); err == nil || !strings.Contains(err.Error(), "needs a direct_address") {
		t.Errorf("a port without an address = %v", err)
	}
	if h, err := set("", 0); err != nil || h.DirectAddress != "" || h.DirectPort != 22 {
		t.Errorf("taken away = %+v, %v", h, err)
	}
	r, err := e.svc.Register(t.Context(), admin, NewHost{Name: "nas", Address: "10.0.0.6", Profile: "open"})
	if err != nil {
		t.Fatal(err)
	}
	a := "10.0.0.7"
	if _, err := e.svc.Update(t.Context(), admin, r.ID, HostChange{DirectAddress: &a}); !errors.Is(err, ErrNoAgent) {
		t.Errorf("without an agent = %v", err)
	}
}

func TestRunDirect(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.must("deploy")
	calls := make(chan struct{}, 100)
	next := e.svc.direct.Agent
	e.svc.direct.Agent = func(ctx context.Context, id string, d tunnel.DirectSet) ([]string, error) {
		refused, err := next(ctx, id, d)
		calls <- struct{}{}
		return refused, err
	}
	logs := make(logged, 100)
	e.svc.log = slog.New(slog.NewTextHandler(logs, nil))
	var mu sync.Mutex
	may := true
	e.creator = func(context.Context, string) (Caller, bool, error) {
		mu.Lock()
		defer mu.Unlock()
		return e.bob, may, nil
	}
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.svc.RunDirect(ctx); close(done) }()
	mu.Lock()
	may = false
	mu.Unlock()
	e.mu.Lock()
	e.agentErr = errors.New("busy")
	e.mu.Unlock()
	e.svc.CheckDirect()
	e.svc.CheckDirect()
	select {
	case l := <-logs:
		if !strings.Contains(l, "busy") {
			t.Errorf("logged %q", l)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for the failure")
	}
	e.mu.Lock()
	e.agentErr = nil
	e.mu.Unlock()
	timeout := time.After(10 * time.Second)
	for len(e.given()) != 0 {
		e.svc.CheckDirect()
		select {
		case <-calls:
		case <-timeout:
			t.Fatal("timed out waiting for the agent to be given the end")
		}
	}
	stop()
	<-done
}

// TestDirectPushes: an agent is given one list at a time, and again when it
// connected meanwhile.
func TestDirectPushes(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	e.must("deploy")
	if ids, err := e.svc.directDue(t.Context()); err != nil || len(ids) != 0 {
		t.Errorf("due = %q, %v", ids, err)
	}
	e.svc.directPushes.forget("h1")
	e.during = func() {
		if ids, err := e.svc.directDue(t.Context()); err != nil || len(ids) != 0 {
			t.Errorf("due meanwhile = %q, %v", ids, err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if _, err := e.svc.pushDirect(ctx, "h1"); !errors.Is(err, context.Canceled) {
			t.Errorf("a second = %v", err)
		}
		e.svc.directPushes.forget("h1")
	}
	n := len(e.sets)
	if _, err := e.svc.pushDirect(t.Context(), "h1"); err != nil {
		t.Fatal(err)
	}
	e.offline.Store(true)
	if ids, err := e.svc.directDue(t.Context()); err != nil || len(ids) != 0 {
		t.Errorf("due while it is offline = %q, %v", ids, err)
	}
	e.offline.Store(false)
	if ids, err := e.svc.directDue(t.Context()); err != nil || !slices.Equal(ids, []string{"h1"}) {
		t.Errorf("due after it connected = %q, %v", ids, err)
	}
	if _, err := e.svc.pushDirect(t.Context(), "h1"); err != nil || len(e.sets) != n+2 {
		t.Errorf("%d sets, %v", len(e.sets)-n, err)
	}
	// One that waits for another goes by what that one gave.
	release, second := make(chan struct{}), make(chan error, 1)
	e.exec(`UPDATE hosts SET direct_revision = direct_revision + 1`)
	started := make(chan struct{})
	e.during = func() {
		close(started)
		<-release
	}
	first := make(chan error, 1)
	go func() { _, err := e.svc.pushDirect(t.Context(), "h1"); first <- err }()
	<-started
	go func() { _, err := e.svc.pushDirect(t.Context(), "h1"); second <- err }()
	close(release)
	if err := errors.Join(<-first, <-second); err != nil || len(e.sets) != n+3 {
		t.Errorf("%d sets, %v", len(e.sets)-n, err)
	}
}

func TestDirectFailures(t *testing.T) {
	t.Parallel()
	boom := errors.New("boom")
	for name, change := range map[string]func(e *directEnv){
		"the user":     func(e *directEnv) { e.madeBy(Caller{}, false, boom) },
		"the lease":    func(e *directEnv) { e.failOn("INSERT", "host_direct_leases") },
		"the audit":    func(e *directEnv) { e.failOn("INSERT", "audit_events") },
		"the revision": func(e *directEnv) { e.failOn("UPDATE", "hosts") },
		"the signature": func(e *directEnv) {
			e.svc.direct.Sign = func(pki.UserCertRequest) (*ssh.Certificate, error) { return nil, boom }
		},
		"the account": func(e *directEnv) { e.accountErr = boom },
		"the user again": func(e *directEnv) {
			e.svc.direct.Account = func(context.Context, string, Host, string) error {
				e.madeBy(Caller{}, false, boom)
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newDirectEnv(t)
			change(e)
			if _, err := e.cert("bob"); !isBoom(err) {
				t.Errorf("err = %v", err)
			}
		})
	}
	for name, change := range map[string]func(e *directEnv){
		"the user":     func(e *directEnv) { e.madeBy(Caller{}, false, boom) },
		"the lease":    func(e *directEnv) { e.madeBy(Caller{}, false, nil); e.failOn("UPDATE", "host_direct_leases") },
		"the audit":    func(e *directEnv) { e.madeBy(Caller{}, false, nil); e.failOn("INSERT", "audit_events") },
		"the revision": func(e *directEnv) { e.madeBy(Caller{}, false, nil); e.failOn("UPDATE", "hosts") },
	} {
		t.Run("ending: "+name, func(t *testing.T) {
			t.Parallel()
			e := newDirectEnv(t)
			e.must("deploy")
			change(e)
			if err := e.svc.EndDirect(t.Context()); !isBoom(err) {
				t.Errorf("err = %v", err)
			}
		})
	}
	// A lease that lasts longer, and one that ended, can't be written.
	e := newDirectEnv(t)
	e.must("deploy")
	e.failOn("UPDATE", "host_direct_leases")
	if _, err := e.cert("deploy"); !isBoom(err) {
		t.Errorf("renewing = %v", err)
	}
	e.clock.Advance(2 * time.Hour)
	if _, err := e.cert("deploy"); !isBoom(err) {
		t.Errorf("a new one = %v", err)
	}
	// Tables that can't be read.
	for _, q := range []string{`ALTER TABLE ssh_keys RENAME TO a`, `ALTER TABLE host_keys RENAME TO b`, `ALTER TABLE access_grants RENAME TO c`,
		`ALTER TABLE host_accounts RENAME TO d`, `ALTER TABLE host_profiles RENAME TO e`, `ALTER TABLE host_direct_leases RENAME TO f`, `ALTER TABLE hosts RENAME TO g`} {
		e.exec(q)
		if _, err := e.cert("deploy"); err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("after %s = %v", q, err)
		}
	}
	if err := e.svc.EndDirect(t.Context()); err == nil {
		t.Error("ended without the table")
	}
	if _, err := e.svc.directDue(t.Context()); err == nil {
		t.Error("due without the table")
	}
	if _, err := e.svc.pushDirect(t.Context(), "h1"); err == nil {
		t.Error("pushed without the table")
	}
	if _, _, err := e.svc.DirectReported(t.Context(), "h1", true, ""); err == nil {
		t.Error("reported without the table")
	}
	if _, _, _, err := e.svc.DirectPlan(t.Context(), "h1"); err == nil {
		t.Error("a plan without the table")
	}
	logs := make(logged, 10)
	e.svc.log = slog.New(slog.NewTextHandler(logs, nil))
	ctx, stop := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { e.svc.RunDirect(ctx); close(done) }()
	for range 2 {
		select {
		case <-logs:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for the failures")
		}
	}
	stop()
	<-done
}
