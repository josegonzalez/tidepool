package hosts

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestPinKey: an admin pastes keys for an agentless host, whose state the
// host then shows (PRD §7.11.7).
func TestPinKey(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	r, err := e.svc.Register(ctx, admin, NewHost{Name: "nas", Address: "10.0.0.5", Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	state := func(id, want string) {
		t.Helper()
		h, err := e.svc.Host(ctx, admin, id)
		if err != nil || h.KeyState != want {
			t.Errorf("key state = %q, %v; want %q", h.KeyState, err, want)
		}
	}
	state(r.ID, "")
	present := func(line string) {
		pub, _, _, _, _ := ssh.ParseAuthorizedKey([]byte(line))
		_ = e.svc.keys.Check(ctx, pki.Identity{Kind: pki.KindHost, ID: r.ID}, pub)
	}
	present(hostKeyLine(t))
	state(r.ID, hostkeys.StatePending)
	one, two := hostKeyLine(t), hostKeyLine(t)
	for _, k := range []string{"10.0.0.5 " + one, two} {
		if fp, err := e.svc.PinKey(ctx, admin, r.ID, k, false, ""); err != nil || !strings.HasPrefix(fp, "SHA256:") {
			t.Fatalf("PinKey = %q, %v", fp, err)
		}
	}
	state(r.ID, hostkeys.StateChanged)
	if _, err := e.svc.PinKey(ctx, admin, r.ID, one, true, ""); err != nil {
		t.Fatal(err)
	}
	if ks, _ := e.svc.keys.List(ctx, pki.KindHost, r.ID); len(ks) != 2 || ks[0].DecidedBy != "u1" {
		t.Errorf("keys = %+v", ks)
	}
	if acts := e.actions(); acts[len(acts)-1] != "host_key.pin" {
		t.Errorf("audit = %v", acts)
	}

	var ie *InvalidError
	if _, err := e.svc.PinKey(ctx, admin, r.ID, "10.0.0.6 "+one, false, ""); !errors.As(err, &ie) || ie.Field() != "host_key" {
		t.Errorf("another host's line = %v", err)
	}
	if _, err := e.svc.PinKey(ctx, Caller{UserID: "u2"}, r.ID, one, false, ""); !errors.Is(err, ErrForbidden) {
		t.Errorf("a developer's = %v", err)
	}
	if _, err := e.svc.PinKey(ctx, admin, "nope", one, false, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("no host's = %v", err)
	}
	// Another host's admin-pinned key takes a confirmation, which the audit
	// entries of both ways to paste it keep.
	_, err = e.svc.Register(ctx, admin, NewHost{Name: "copy", Address: "10.0.0.7", Profile: "web", HostKey: one})
	se, ok := errors.AsType[*hostkeys.SharedError](err)
	if !ok {
		t.Fatalf("registering a copy = %v", err)
	}
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: "copy", Address: "10.0.0.7", Profile: "web", HostKey: one, HostKeySharing: se.Sharing}); err != nil {
		t.Fatal(err)
	}
	third, err := e.svc.Register(ctx, admin, NewHost{Name: "third", Address: "10.0.0.8", Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.PinKey(ctx, admin, third.ID, one, false, se.Sharing)
	if se, ok = errors.AsType[*hostkeys.SharedError](err); !ok {
		t.Fatalf("pasting with the code for one machine less = %v", err)
	}
	if _, err := e.svc.PinKey(ctx, admin, third.ID, one, false, se.Sharing); err != nil {
		t.Fatal(err)
	}
	var shared int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE details LIKE '%"shared_with":[{%'`).Scan(&shared); err != nil || shared != 2 {
		t.Errorf("%d entries with shared_with, %v", shared, err)
	}
	e.agentHost("h1", "web1", web.ID, nil)
	if _, err := e.svc.PinKey(ctx, admin, "h1", one, false, ""); !errors.Is(err, ErrAgentKeys) {
		t.Errorf("one for a host with an agent = %v", err)
	}
	if err := e.svc.keys.Report(ctx, pki.Identity{Kind: pki.KindHost, ID: "h1"}, []string{hostKeyLine(t)}); err != nil {
		t.Fatal(err)
	}
	state("h1", hostkeys.StatePinned)

	if _, err := e.st.DB().Exec(`ALTER TABLE host_keys RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Host(ctx, admin, r.ID); err == nil {
		t.Error("Host succeeded without the keys")
	}
	if _, err := e.svc.Hosts(ctx, admin); err == nil {
		t.Error("Hosts succeeded without the keys")
	}
	if _, err := e.svc.PinKey(ctx, admin, r.ID, one, false, ""); err == nil {
		t.Error("PinKey succeeded without the keys")
	}
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: "n2", Address: "10.0.0.6", Profile: "web", HostKey: one}); err == nil {
		t.Error("Register succeeded without the keys")
	}
}

// TestWhoVouchesForAHost: an admin's name for a host stays theirs, and
// whoever enrolled its agent last vouches for its keys.
func TestWhoVouchesForAHost(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	check := func(id string, named, enrolled int, by string) {
		t.Helper()
		var n, a int
		var who string
		if err := e.st.DB().QueryRow(`SELECT named_by_admin, enrolled_by_admin, coalesce(agent_enrolled_by, enrolled_by) FROM hosts WHERE id = ?`,
			id).Scan(&n, &a, &who); err != nil || n != named || a != enrolled || who != by {
			t.Errorf("named %d, enrolled %d by %q, %v; want %d, %d by %q", n, a, who, err, named, enrolled, by)
		}
		if h, _ := e.svc.Host(ctx, admin, id); h.NamedByAdmin != (named == 1) {
			t.Errorf("NamedByAdmin = %v", h.NamedByAdmin)
		}
	}
	vera := enrollers(web.ID)["an enroller"].by
	prod := map[string]string{"env": "prod"}
	join := func(by Caller, n NewJoinToken, name string) string {
		t.Helper()
		tok := e.joinToken(n)
		e.madeBy(by, true, nil)
		got, err := e.tok.Enroll(ctx, tok.Value, csr(t), enroll.HostFacts{Name: name, OS: "linux", Arch: "amd64"})
		if err != nil {
			t.Fatal(err)
		}
		return got.Identity.ID
	}
	admins := join(admin, NewJoinToken{Profile: "web", Labels: prod}, "web1")
	check(admins, 1, 1, "u1")
	join(vera, NewJoinToken{HostID: admins}, "x")
	check(admins, 1, 0, "u2")
	veras := join(vera, NewJoinToken{Profile: "web", Labels: prod}, "web2")
	check(veras, 0, 0, "u1") // the test's token is ada's; vera stands behind it
	join(admin, NewJoinToken{HostID: veras}, "x")
	check(veras, 0, 1, "u1")
	if r, err := e.svc.Register(ctx, admin, NewHost{Name: "nas", Address: "10.0.0.5", Profile: "web"}); err != nil {
		t.Fatal(err)
	} else {
		check(r.ID, 1, 1, "u1")
	}
}
