package hosts

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
)

var admin = Caller{UserID: "u1", Admin: true}

func hostKeyLine(t *testing.T) string {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
}

// agentHost adds an agent-enrolled host with agent-reported labels, as
// enrollment will.
func (e *env) agentHost(id, name, profileID string, labels map[string]string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`INSERT INTO hosts (id, name, profile_id, mode, state, enrolled_by, enrolled_at, updated_at)
		VALUES (?, ?, ?, 'agent', 'active', 'u1', ?, ?)`, id, name, profileID, start, start); err != nil {
		e.t.Fatal(err)
	}
	for k, v := range labels {
		src := LabelEnrollment
		if k == "os" {
			src = LabelAgent
		}
		if _, err := e.st.DB().Exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES (?, ?, ?, ?)`, id, k, v, src); err != nil {
			e.t.Fatal(err)
		}
	}
}

func names(hs []Host) string {
	out := make([]string, len(hs))
	for i, h := range hs {
		out[i] = h.Name
	}
	return strings.Join(out, " ")
}

func TestRegister(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web := e.profile("web", `{}`)
	line := hostKeyLine(t)
	r, err := e.svc.Register(ctx, admin, NewHost{Name: "db1", Address: "10.0.0.5", Profile: "WEB",
		Labels: map[string]string{"env": "prod"}, HostKey: "db1.example.com,10.0.0.5 " + line})
	if err != nil || r.Port != 22 || r.Mode != ModeAgentless || r.ProfileID != web.ID || r.ProfileName != "web" ||
		!strings.HasPrefix(r.Fingerprint, "SHA256:") || fmt.Sprint(r.Labels) != "[{env prod enrollment}]" {
		t.Fatalf("Register = %+v, %v", r, err)
	}
	got, err := e.svc.Host(ctx, admin, r.ID)
	if err != nil || got.Address != "10.0.0.5" || got.EnrolledByName != "ada" || got.State != StateActive {
		t.Errorf("Host = %+v, %v", got, err)
	}
	var keys int
	_ = e.st.DB().QueryRow(`SELECT count(*) FROM host_keys WHERE target_kind = 'host' AND target_id = ? AND source = 'pasted'`, r.ID).Scan(&keys)
	if keys != 1 {
		t.Errorf("pinned keys = %d", keys)
	}
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: "DB1", Address: "db.example.com", Port: 2222, Profile: web.ID}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a taken name = %v", err)
	}
	var ie *InvalidError
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: "x", Address: "a.b", Profile: "nope"}); !errors.As(err, &ie) || ie.Field() != "profile" {
		t.Errorf("an unknown profile = %v", err)
	}
	_, err = e.svc.Register(ctx, admin, NewHost{Name: "-x", Address: "bad address", Port: 70000, Profile: "web",
		Labels: map[string]string{"os": "linux", "Bad": "x", "env": "*"}, HostKey: "nonsense"})
	if !errors.As(err, &ie) || len(ie.Problems) != 7 || ie.Field() != "name" {
		t.Errorf("invalid fields = %v", err)
	}
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: "z", Address: "10.0.0.6", Profile: "web",
		HostKey: "10.0.0.5 " + line}); !errors.As(err, &ie) || ie.Field() != "host_key" {
		t.Errorf("another host's known_hosts line = %v", err)
	}
	if _, err := e.svc.Register(ctx, Caller{UserID: "u2"}, NewHost{Name: "y", Address: "a.b", Profile: "web"}); !errors.Is(err, ErrForbidden) {
		t.Errorf("a developer registering = %v", err)
	}
	if acts := e.actions(); acts[len(acts)-1] != "host.register" {
		t.Errorf("audit = %v", acts)
	}
}

func TestVisibility(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web, db := e.profile("web", `{}`), e.profile("db", `{}`)
	e.agentHost("h1", "web1", web.ID, map[string]string{"env": "prod", "os": "linux"})
	e.agentHost("h2", "web2", web.ID, map[string]string{"env": "dev"})
	e.agentHost("h3", "db1", db.ID, map[string]string{"team": "data"})
	e.agentHost("h4", "bare", db.ID, nil)

	all, err := e.svc.Hosts(ctx, admin)
	if err != nil || names(all) != "bare db1 web1 web2" || fmt.Sprint(all[2].Labels) != "[{env prod enrollment} {os linux agent}]" {
		t.Fatalf("admin's hosts = %+v, %v", all, err)
	}
	for _, tc := range []struct {
		perms permissions.Permissions
		want  string
	}{
		{permissions.Permissions{HostLogins: []permissions.HostLogin{{Labels: permissions.Labels{"env": "prod"}, Logins: []string{"x"}}}}, "web1"},
		{permissions.Permissions{ApproveAccess: []permissions.ApproveAccess{{Labels: permissions.Labels{"env": "*"}}}}, "web1 web2"},
		{permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{db.ID}}}}, "bare db1"},
		{permissions.Permissions{}, ""},
	} {
		hs, err := e.svc.Hosts(ctx, Caller{UserID: "u2", Perms: tc.perms})
		if err != nil || names(hs) != tc.want {
			t.Errorf("hosts for %+v = %q, %v; want %q", tc.perms, names(hs), err, tc.want)
		}
	}
	dev := Caller{UserID: "u2", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{db.ID}}}}}
	if _, err := e.svc.Host(ctx, dev, "h1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a host the caller can't see = %v", err)
	}
	if _, err := e.svc.Host(ctx, admin, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing host = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, dev, "h3", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Host(ctx, dev, "h3"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a deregistered host for a developer = %v", err)
	}
	if h, err := e.svc.Host(ctx, admin, "h3"); err != nil || h.State != StateDeregistered || h.DeregisteredAt.IsZero() {
		t.Errorf("a deregistered host for an admin = %+v, %v", h, err)
	}
	if refs, err := e.svc.ProfileRefs(ctx); err != nil || fmt.Sprint(refs) != fmt.Sprintf("[{%s db} {%s web}]", db.ID, web.ID) {
		t.Errorf("ProfileRefs = %v, %v", refs, err)
	}
}

func TestSetLabels(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, map[string]string{"env": "dev", "os": "linux", "team": "core"})

	h, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: map[string]string{"env": "prod", "team": "core"}, Remove: []string{"gone"}})
	if err != nil || fmt.Sprint(h.Labels) != "[{env prod ui} {os linux agent} {team core enrollment}]" {
		t.Fatalf("SetLabels = %+v, %v", h.Labels, err)
	}
	n := len(e.actions())
	if _, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: map[string]string{"env": "prod"}}); err != nil || len(e.actions()) != n {
		t.Errorf("an unchanged edit = %v, %d entries", err, len(e.actions())-n)
	}
	var ie *InvalidError
	for _, ch := range []LabelChange{
		{Set: map[string]string{"os": "bsd"}},
		{Set: map[string]string{"a": "1"}, Remove: []string{"a"}},
		{Remove: []string{"os"}},
	} {
		if _, err := e.svc.SetLabels(ctx, admin, "h1", ch); !errors.As(err, &ie) {
			t.Errorf("SetLabels(%+v) = %v", ch, err)
		}
	}
	many := map[string]string{}
	for i := range MaxLabels {
		many[fmt.Sprintf("k%d", i)] = "v"
	}
	if _, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: many}); !errors.As(err, &ie) || ie.Field() != "labels" {
		t.Errorf("too many labels = %v", err)
	}
	// The agent's label doesn't count, and a host with too many can lose
	// or change its labels, but not gain any.
	fill := map[string]string{}
	for i := range MaxLabels - 2 {
		fill[fmt.Sprintf("k%d", i)] = "v"
	}
	if h, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: fill}); err != nil || len(h.Labels) != MaxLabels+1 {
		t.Fatalf("filling the labels = %d, %v", len(h.Labels), err)
	}
	if _, err := e.st.DB().Exec(`INSERT INTO host_labels (host_id, key, value, source) VALUES ('h1', 'over1', 'v', 'ui'), ('h1', 'over2', 'v', 'ui')`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: map[string]string{"k1": "w"}, Remove: []string{"over1"}}); err != nil {
		t.Errorf("editing a host with too many labels = %v", err)
	}
	if _, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: map[string]string{"new": "v"}}); !errors.As(err, &ie) {
		t.Errorf("adding to a host with too many labels = %v", err)
	}
	gone := []string{"over2"}
	for k := range fill {
		gone = append(gone, k)
	}
	if _, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Remove: gone}); err != nil {
		t.Fatal(err)
	}

	enroller := Caller{UserID: "u2", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{
		{Profiles: []string{web.ID}, Labels: permissions.Labels{"env": "*", "team": "core"}}}}}
	if _, err := e.svc.SetLabels(ctx, enroller, "h1", LabelChange{Set: map[string]string{"env": "staging"}}); err != nil {
		t.Errorf("an enroller within scope = %v", err)
	}
	for _, ch := range []LabelChange{
		{Set: map[string]string{"team": "other"}},
		{Set: map[string]string{"zone": "a"}},
	} {
		if _, err := e.svc.SetLabels(ctx, enroller, "h1", ch); !errors.Is(err, ErrForbidden) {
			t.Errorf("an enroller out of scope (%+v) = %v", ch, err)
		}
	}
	if _, err := e.svc.SetLabels(ctx, Caller{UserID: "u3"}, "h1", LabelChange{Set: map[string]string{"a": "b"}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a caller who can't see the host = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.SetLabels(ctx, admin, "h1", LabelChange{Set: map[string]string{"a": "b"}}); !errors.Is(err, ErrDeregistered) {
		t.Errorf("a deregistered host = %v", err)
	}
}

func TestUpdate(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	web, db := e.profile("web", `{}`), e.profile("db", `{}`)
	r, err := e.svc.Register(ctx, admin, NewHost{Name: "db1", Address: "10.0.0.5", Profile: "web"})
	if err != nil {
		t.Fatal(err)
	}
	e.agentHost("h1", "web1", web.ID, nil)
	addr, port, prof := "db1.internal", 2222, "db"
	h, err := e.svc.Update(ctx, admin, r.ID, HostChange{Profile: &prof, Address: &addr, Port: &port})
	if err != nil || h.ProfileID != db.ID || h.Address != addr || h.Port != port {
		t.Fatalf("Update = %+v, %v", h, err)
	}
	n := len(e.actions())
	if _, err := e.svc.Update(ctx, admin, r.ID, HostChange{Port: &port}); err != nil || len(e.actions()) != n {
		t.Errorf("an unchanged update = %v", err)
	}
	if h, err := e.svc.Update(ctx, admin, "h1", HostChange{Profile: &prof}); err != nil || h.ProfileName != "db" {
		t.Errorf("an agent host's profile = %+v, %v", h, err)
	}
	if _, err := e.svc.Update(ctx, admin, "h1", HostChange{Address: &addr}); !errors.Is(err, ErrMode) {
		t.Errorf("an agent host's address = %v", err)
	}
	bad, badPort, nope := "a b", 0, "nope"
	var ie *InvalidError
	if _, err := e.svc.Update(ctx, admin, r.ID, HostChange{Address: &bad, Port: &badPort}); !errors.As(err, &ie) || len(ie.Problems) != 2 {
		t.Errorf("an invalid update = %v", err)
	}
	if _, err := e.svc.Update(ctx, admin, r.ID, HostChange{Profile: &nope}); !errors.As(err, &ie) || ie.Field() != "profile" {
		t.Errorf("an unknown profile = %v", err)
	}
	if _, err := e.svc.Update(ctx, Caller{UserID: "u2"}, r.ID, HostChange{Port: &port}); !errors.Is(err, ErrForbidden) {
		t.Errorf("a developer's update = %v", err)
	}
	if _, err := e.svc.Update(ctx, admin, "missing", HostChange{Port: &port}); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing host = %v", err)
	}
}

func TestDeregister(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	web, db := e.profile("web", `{}`), e.profile("db", `{}`)
	e.agentHost("h1", "web1", web.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "db1", db.ID, nil)
	tok, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", HostID: "h1"})
	if err != nil {
		t.Fatal(err)
	}
	enroller := Caller{UserID: "u2", Perms: permissions.Permissions{
		EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}, Labels: permissions.Labels{"env": "prod"}}},
		HostLogins:  []permissions.HostLogin{{Labels: permissions.Labels{}, Logins: []string{"x"}}}}}
	if _, err := e.svc.Deregister(ctx, enroller, "h2", DeregisterOptions{}); !errors.Is(err, ErrForbidden) {
		t.Errorf("an enroller out of scope = %v", err)
	}
	d, err := e.svc.Deregister(ctx, enroller, "h1", DeregisterOptions{})
	if err != nil || d.Tokens != 1 || d.Certs != 0 || d.State != StateDeregistered {
		t.Fatalf("Deregister = %+v, %v", d, err)
	}
	if got, _ := e.tok.GetToken(ctx, tok.ID); got.RevokedAt.IsZero() {
		t.Error("the re-enroll token isn't revoked")
	}
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); !errors.Is(err, ErrDeregistered) {
		t.Errorf("deregistering again = %v", err)
	}
	// The name is free again.
	if _, err := e.svc.Register(ctx, admin, NewHost{Name: "WEB1", Address: "10.0.0.9", Profile: "web"}); err != nil {
		t.Errorf("reusing a deregistered host's name = %v", err)
	}
	if acts := e.actions(); !strings.Contains(strings.Join(acts, " "), "join_token.revoke host.deregister") {
		t.Errorf("audit = %v", acts)
	}
}

func TestJoinTokens(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u2"})
	web, db := e.profile("web", `{}`), e.profile("db", `{}`)
	e.profile("cache", `{}`)
	e.agentHost("h1", "web1", web.ID, map[string]string{"env": "prod"})
	e.agentHost("h2", "web2", web.ID, map[string]string{"env": "dev"})
	r, _ := e.svc.Register(ctx, admin, NewHost{Name: "nas", Address: "10.0.0.9", Profile: "web", Labels: map[string]string{"env": "prod"}})
	enroller := Caller{UserID: "u2", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{
		{Profiles: []string{web.ID}, Labels: permissions.Labels{"env": "prod"}}, {Profiles: []string{permissions.Any}, Labels: permissions.Labels{"env": "lab"}}}}}

	tok, err := e.svc.CreateJoinToken(ctx, enroller, NewJoinToken{Profile: "web", Labels: map[string]string{"env": "prod"}})
	if err != nil || !strings.HasPrefix(tok.Value, "tpj_") || tok.ProfileID != web.ID || tok.ProfileName != "web" || tok.Kind != pki.KindHost {
		t.Fatalf("CreateJoinToken = %+v, %v", tok, err)
	}
	if tok, err := e.svc.CreateJoinToken(ctx, enroller, NewJoinToken{Profile: db.ID, Labels: map[string]string{"env": "lab"}}); err != nil || tok.ProfileName != "db" {
		t.Errorf("a token for any profile = %+v, %v", tok, err)
	}
	if tok, err := e.svc.CreateJoinToken(ctx, enroller, NewJoinToken{HostID: "h1"}); err != nil || tok.TargetID != "h1" || tok.ProfileName != "web" {
		t.Errorf("a re-enroll token = %+v, %v", tok, err)
	}
	if tok, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "cache"}); err != nil || tok.Labels == nil {
		t.Errorf("an admin's token = %+v, %v", tok, err)
	}
	var ie *InvalidError
	for _, tc := range []struct {
		n    NewJoinToken
		want error
	}{
		{NewJoinToken{Profile: "web", Labels: map[string]string{"env": "dev"}}, ErrForbidden},
		{NewJoinToken{Profile: "web"}, ErrForbidden},
		{NewJoinToken{Profile: "web", Labels: map[string]string{"env": "prod", "zone": "a"}}, ErrForbidden},
		{NewJoinToken{HostID: "h2"}, nil},
		{NewJoinToken{Profile: "db", HostID: "h1"}, nil},
		{NewJoinToken{HostID: "h1", Labels: map[string]string{"env": "prod"}}, nil},
		{NewJoinToken{}, nil},
		{NewJoinToken{Profile: "nope", Labels: map[string]string{"env": "prod"}}, ErrForbidden},
		{NewJoinToken{Profile: "web", Labels: map[string]string{"os": "linux"}}, nil},
		{NewJoinToken{Profile: "web", HostID: "missing"}, nil},
		{NewJoinToken{HostID: r.ID}, nil},
		{NewJoinToken{HostID: "h1", Name: "other"}, nil},
		{NewJoinToken{Profile: "web", Name: "named", Labels: map[string]string{"env": "prod"}}, ErrForbidden},
	} {
		_, err := e.svc.CreateJoinToken(ctx, enroller, tc.n)
		if (tc.want == nil && !errors.As(err, &ie)) || (tc.want != nil && !errors.Is(err, tc.want)) {
			t.Errorf("CreateJoinToken(%+v) = %v", tc.n, err)
		}
	}

	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "nope"}); !errors.As(err, &ie) {
		t.Errorf("an admin's token for an unknown profile = %v", err)
	}

	// An admin names the host in the token, unless a live host has it.
	if tok, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", Name: "web9"}); err != nil || tok.HostName != "web9" {
		t.Errorf("a named token = %+v, %v", tok, err)
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", Name: "NAS"}); !errors.Is(err, ErrNameTaken) {
		t.Errorf("a taken name = %v", err)
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", Name: "-x"}); !errors.As(err, &ie) {
		t.Errorf("a bad name = %v", err)
	}

	// Only its maker or an admin revokes a token; a vm token isn't a
	// host token.
	other := Caller{UserID: "u3"}
	if err := e.svc.RevokeJoinToken(ctx, other, tok.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("someone else's token = %v", err)
	}
	if err := e.svc.RevokeJoinToken(ctx, enroller, tok.ID); err != nil {
		t.Errorf("revoking one's own token = %v", err)
	}
	if got, _ := e.tok.GetToken(ctx, tok.ID); got.RevokedAt.IsZero() {
		t.Error("the token isn't revoked")
	}
	if err := e.svc.RevokeJoinToken(ctx, admin, "missing"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing token = %v", err)
	}
	_, vm, err := e.tok.CreateToken(ctx, enrollVM("vm1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeJoinToken(ctx, admin, vm.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a vm token = %v", err)
	}

	// Deregistered hosts take no re-enroll token.
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", HostID: "h1"}); !errors.Is(err, ErrDeregistered) {
		t.Errorf("a deregistered host's token = %v", err)
	}

	ps, err := e.svc.EnrollableProfiles(ctx, Caller{UserID: "u2", Perms: permissions.Permissions{EnrollHosts: []permissions.EnrollHosts{{Profiles: []string{web.ID}}}}})
	if err != nil || len(ps) != 1 || ps[0].Name != "web" {
		t.Errorf("EnrollableProfiles = %+v, %v", ps, err)
	}
	if ps, _ := e.svc.EnrollableProfiles(ctx, enroller); len(ps) != 3 {
		t.Errorf("EnrollableProfiles with * = %d", len(ps))
	}
	if ps, _ := e.svc.EnrollableProfiles(ctx, Caller{UserID: "u3"}); len(ps) != 0 {
		t.Errorf("EnrollableProfiles without enroll_hosts = %d", len(ps))
	}
}

func enrollVM(id string) enroll.NewToken { return enroll.NewToken{Kind: pki.KindVM, TargetID: id} }

// TestHostOfDeletedProfile checks that a deregistered host still reads
// once its profile is deleted, without the profile's name.
func TestHostOfDeletedProfile(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := context.Background()
	p := e.profile("web", `{}`)
	e.agentHost("h1", "one", p.ID, map[string]string{"env": "prod"})
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.DeleteProfile(ctx, p.ID); err != nil {
		t.Fatal(err)
	}
	h, err := e.svc.Host(ctx, admin, "h1")
	if err != nil || h.Name != "one" || h.ProfileID != p.ID || h.ProfileName != "" || h.LabelMap()["env"] != "prod" {
		t.Errorf("Host = %+v, %v", h, err)
	}
}

// TestCheckAddress checks the addresses a host can't be registered at.
func TestCheckAddress(t *testing.T) {
	t.Parallel()
	for _, a := range []string{"10.0.0.5", "db1", "db1.internal", "2001:db8::1", "::ffff:10.0.0.5", "0xdb.example.com", "10.example"} {
		if p := checkAddress(a); p != "" {
			t.Errorf("checkAddress(%q) = %q", a, p)
		}
	}
	for _, a := range []string{"", "a b", "0.0.0.0", "::", "127.0.0.1", "127.8.9.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "fe80::1",
		"fe80::1%eth0", "224.0.0.1", "ff02::1", "127.1", "2130706433", "0x7f000001", "0X7F.1", "0177.0.0.1", "0x7f.0.0.0x1", "10.0.0.256",
		"localhost", "LocalHost", "db.localhost", strings.Repeat("a.", 130) + "b"} {
		if p := checkAddress(a); !strings.HasPrefix(p, "address: ") {
			t.Errorf("checkAddress(%q) = %q", a, p)
		}
	}
}

// TestJoinTokenList checks what admins see of the usable tokens, and the
// cap on them.
func TestJoinTokenList(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	web := e.profile("web", `{}`)
	first, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web", Name: "web9", Labels: map[string]string{"env": "prod"}})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := e.svc.JoinTokens(ctx, admin)
	if err != nil || len(ts) != 1 || ts[0].ID != first.ID || ts[0].ProfileID != web.ID || ts[0].ProfileName != "web" ||
		ts[0].CreatedByName != "ada" || ts[0].HostName != "web9" || ts[0].Labels["env"] != "prod" {
		t.Errorf("JoinTokens = %+v, %v", ts, err)
	}
	if _, err := e.svc.JoinTokens(ctx, Caller{UserID: "u2"}); !errors.Is(err, ErrForbidden) {
		t.Errorf("a developer's list = %v", err)
	}
	for range enroll.MaxHostTokensPerUser - 1 {
		if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web"}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web"}); !errors.Is(err, enroll.ErrTooManyTokens) {
		t.Errorf("one token too many = %v", err)
	}
	if err := e.svc.RevokeJoinToken(ctx, admin, first.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: "web"}); err != nil {
		t.Errorf("a token after revoking one = %v", err)
	}
}

// TestJoinTokenRaces makes tokens while their host is deregistered or
// their profile deleted: no usable token is left for either.
func TestJoinTokenRaces(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := audit.WithActor(context.Background(), audit.Actor{Kind: audit.KindUser, ID: "u1"})
	keep := e.profile("keep", `{}`)
	for i := range 20 {
		host := fmt.Sprintf("h%d", i)
		e.agentHost(host, host, keep.ID, nil)
		p := e.profile(fmt.Sprintf("p%d", i), `{}`)
		var wg sync.WaitGroup
		for _, f := range []func(){
			func() { _, _ = e.svc.CreateJoinToken(ctx, admin, NewJoinToken{HostID: host}) },
			func() { _, _ = e.svc.Deregister(ctx, admin, host, DeregisterOptions{}) },
			func() { _, _ = e.svc.CreateJoinToken(ctx, admin, NewJoinToken{Profile: p.ID}) },
			func() { _ = e.svc.DeleteProfile(ctx, p.ID) },
		} {
			wg.Go(f)
		}
		wg.Wait()
	}
	var stray int
	if err := e.st.DB().QueryRow(`SELECT count(*) FROM join_tokens t WHERE revoked_at IS NULL AND (
		EXISTS (SELECT 1 FROM hosts h WHERE h.id = t.target_id AND h.deregistered_at IS NOT NULL) OR
		NOT EXISTS (SELECT 1 FROM host_profiles p WHERE p.id = t.profile_id))`).Scan(&stray); err != nil || stray != 0 {
		t.Errorf("usable tokens for a host or profile that is gone = %d, %v", stray, err)
	}
}
