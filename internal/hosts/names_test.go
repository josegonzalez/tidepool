package hosts

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// TestNames: certificates for a host with an agent name it alone from when
// its sshd was seen to take that until its agent says otherwise or connects
// again.
func TestNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	if _, err := e.svc.TryNames(ctx, "h1", "root"); !errors.Is(err, ErrNamesTry) {
		t.Errorf("without a gateway = %v", err)
	}
	ok, terr := true, error(nil)
	var during func()
	e.svc.tryName = func(_ context.Context, h Host, login string) (bool, error) {
		if h.ID != "h1" || login != "root" {
			t.Errorf("tried %s on %s", login, h.ID)
		}
		if during != nil {
			during()
		}
		return ok, terr
	}
	try := func(want bool, is error) {
		t.Helper()
		if got, err := e.svc.TryNames(ctx, "h1", "root"); got != want || !errors.Is(err, is) {
			t.Errorf("tried = %v, %v; want %v, %v", got, err, want, is)
		}
	}
	names := func(want string, named ...string) {
		t.Helper()
		h, err := e.svc.Host(ctx, admin, "h1")
		if err != nil || !strings.Contains(h.NamesError, want) || (want == "") != (h.NamesError == "") || !slices.Equal(h.CertPrincipals("x"), named) {
			t.Errorf("names %q with %q, %v; want %q, %q", h.CertPrincipals("x"), h.NamesError, err, named, want)
		}
	}
	count := func(a string) (n int) {
		for _, x := range e.actions() {
			if x == a {
				n++
			}
		}
		return n
	}
	beat := func() {
		t.Helper()
		if err := e.svc.Heartbeat(ctx, "h1"); err != nil {
			t.Fatal(err)
		}
	}
	connect := func() {
		t.Helper()
		if err := e.svc.AgentConnected(ctx, "h1", "1"); err != nil {
			t.Fatal(err)
		}
	}
	const own, both = "tidepool:host:h1:x", "x"
	names("", own, both)
	try(true, nil)
	names("", own)
	if count("host.names_applied") != 1 {
		t.Errorf("audited %q", e.actions())
	}
	// What isn't an answer changes nothing.
	terr = errors.New("turned away")
	try(false, ErrNamesTry)
	names("", own)
	terr = nil
	// Two don't ask at once.
	during = func() {
		during = nil
		try(false, ErrNamesBusy)
	}
	try(true, nil)
	// An agent that connects meanwhile may be another release.
	during = connect
	try(false, ErrNamesTry)
	during = nil
	names("", own, both)
	// It has some time to say so again before it counts as lost.
	beat()
	if count("host.names_lost") != 0 {
		t.Errorf("audited %q", e.actions())
	}
	e.clock.Advance(NamesSilent)
	hub := events.New(events.Options{Clock: e.clock})
	e.svc.SetFeed(activity.New(activity.Options{Store: e.st, Hub: hub, Clock: e.clock}))
	beat()
	beat()
	if count("host.names_lost") != 1 {
		t.Errorf("audited %q", e.actions())
	}
	try(true, nil)
	ok = false
	try(false, nil)
	names("sshd refused", own, both)
	ok = true
	try(true, nil)
	if err := e.svc.NamesLost(ctx, "h1", "a Match block"); err != nil {
		t.Fatal(err)
	}
	names("a Match block", own, both)
	// Past the limit certificates still follow, and a heartbeat records it.
	for range 2 * trustReports {
		try(true, nil)
		names("", own)
		if err := e.svc.NamesLost(ctx, "h1", "again"); err != nil {
			t.Fatal(err)
		}
	}
	try(true, nil)
	names("", own)
	e.clock.Advance(24 * time.Hour)
	beat()
	if a, l := count("host.names_applied"), count("host.names_lost"); a > l+1 || a < l {
		t.Errorf("%d applied, %d lost", a, l)
	}

	for _, table := range []string{"activity_events", "audit_events"} {
		e.failOn("INSERT", table)
		if err := e.svc.NamesLost(ctx, "h1", "x"); !isBoom(err) {
			t.Errorf("%s = %v", table, err)
		}
		e.allow("INSERT", table)
	}
	names("x", own, both)
	e.failOn("UPDATE", "hosts")
	if _, err := e.svc.TryNames(ctx, "h1", "root"); !isBoom(err) {
		t.Errorf("not kept = %v", err)
	}
	if err := e.svc.NamesLost(ctx, "h1", "x"); !isBoom(err) {
		t.Errorf("not kept = %v", err)
	}
	e.allow("UPDATE", "hosts")
	if err := e.svc.NamesLost(ctx, "gone", "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no host = %v", err)
	}
	if _, err := e.svc.TryNames(ctx, "gone", "root"); !errors.Is(err, ErrNotFound) {
		t.Errorf("no host tried = %v", err)
	}
	if _, err := e.svc.Deregister(ctx, admin, "h1", DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	try(false, ErrNotFound)
}

// TestCertNames: a host registered now takes only its own name unless told
// otherwise, and an admin may change that.
func TestCertNames(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	reg := func(name, names string) (Host, error) {
		r, err := e.svc.Register(ctx, admin, NewHost{Name: name, Address: "10.0.0.5", Profile: "web", CertNames: names})
		return r.Host, err
	}
	h, err := reg("a", "")
	if err != nil || h.CertNames != CertNamesHost || !slices.Equal(h.CertPrincipals("x"), []string{CertPrefix(h.ID) + "x"}) {
		t.Errorf("by default = %+v, %v", h, err)
	}
	if h, err := reg("b", CertNamesLogin); err != nil || h.NamedOnly() {
		t.Errorf("login = %+v, %v", h, err)
	}
	var ve *InvalidError
	if _, err := reg("c", "both"); !errors.As(err, &ve) {
		t.Errorf("another = %v", err)
	}
	for names, only := range map[string]bool{CertNamesLogin: false, CertNamesHost: true} {
		if got, err := e.svc.Update(ctx, admin, h.ID, HostChange{CertNames: &names}); err != nil || got.NamedOnly() != only {
			t.Errorf("%s = %+v, %v", names, got, err)
		}
	}
	// It adds nothing where an agent has set the lines, which may go again.
	e.agentHost("h1", "web1", web.ID, nil)
	e.svc.tryName = func(context.Context, Host, string) (bool, error) { return true, nil }
	host := CertNamesHost
	for _, applied := range []bool{true, false} {
		err := e.svc.NamesLost(ctx, "h1", "its own settings")
		if applied {
			_, err = e.svc.TryNames(ctx, "h1", "root")
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := e.svc.Update(ctx, admin, "h1", HostChange{CertNames: &host}); errors.Is(err, ErrNamesApplied) != applied || !applied && err != nil {
			t.Errorf("a host with an agent, applied %v = %v", applied, err)
		}
	}
	bad := "x"
	if _, err := e.svc.Update(ctx, admin, h.ID, HostChange{CertNames: &bad}); !errors.As(err, &ve) {
		t.Errorf("another = %v", err)
	}
	if got := PrincipalsLines("h1"); len(got) != 2 || got[0] != "AuthorizedPrincipalsCommand /bin/echo tidepool:host:h1:%u" {
		t.Errorf("lines = %q", got)
	}
}

// A refused login has a host's sshd asked again for the login it took a
// certificate for, and only when that is refused too do certificates name
// the plain login.
func TestNamesRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	takes, terr, asked := true, error(nil), 0
	e.svc.tryName = func(_ context.Context, _ Host, login string) (bool, error) {
		asked++
		if login != "root" {
			t.Errorf("asked for %q", login)
		}
		return takes, terr
	}
	only := func(what string, want bool, asks int) {
		t.Helper()
		h, err := e.svc.Host(ctx, admin, "h1")
		if err != nil || h.NamedOnly() != want || asked != asks {
			t.Errorf("%s: named only %v, asked %d, %v; want %v, %d", what, h.NamedOnly(), asked, err, want, asks)
		}
		asked = 0
	}
	refused := func(is error) {
		t.Helper()
		if err := e.svc.NamesRefused(ctx, "h1"); !errors.Is(err, is) {
			t.Errorf("refused = %v", err)
		}
	}
	refused(nil)
	only("never taken", false, 0)
	try := func() {
		t.Helper()
		if ok, err := e.svc.TryNames(ctx, "h1", "root"); !ok || err != nil {
			t.Fatalf("tried = %v, %v", ok, err)
		}
	}
	try()
	asked = 0
	refused(nil)
	only("a login refused for something else", true, 1)
	terr = errors.New("turned away")
	refused(terr)
	only("no answer", true, 1)
	terr = nil
	// Users who have logins refused can't have it asked without end.
	for range 2 * namesChecks {
		refused(nil)
	}
	only("many", true, namesChecks-2)
	takes = false
	refused(nil)
	only("out of budget", true, 0)
	e.clock.Advance(namesCheckEvery)
	refused(nil)
	only("refused", false, 1)
	e.clock.Advance(namesCheckEvery)
	refused(nil)
	only("known already", false, 0)
	// The agent that asks again has it back, until its tunnel opens anew.
	takes = true
	try()
	asked = 0
	if err := e.svc.AgentConnected(ctx, "h1", "1"); err != nil {
		t.Fatal(err)
	}
	refused(nil)
	only("connected again", false, 0)
}

// Agents have a budget for what they say and ask, but one whose sshd is
// about to stop taking the host's name is always heard.
func TestNamesCall(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	e.agentHost("h1", "web1", e.profile("web", `{}`).ID, nil)
	e.svc.tryName = func(context.Context, Host, string) (bool, error) { return true, nil }
	call := func(what string, lost, want bool) {
		t.Helper()
		ok, wait, err := e.svc.NamesCall(ctx, "h1", lost)
		if ok != want || err != nil || !ok && (wait <= 0 || wait > namesCallEvery) {
			t.Errorf("%s = %v, %s, %v", what, ok, wait, err)
		}
	}
	for range namesCalls {
		call("within the budget", false, true)
	}
	call("a login too many", false, false)
	call("lost, and known", true, false)
	if _, err := e.svc.TryNames(ctx, "h1", "root"); err != nil {
		t.Fatal(err)
	}
	call("lost", true, true)
	call("a login still", false, false)
	e.clock.Advance(namesCallEvery)
	call("later", false, true)
	if _, _, err := e.svc.NamesCall(ctx, "gone", true); err != nil {
		t.Errorf("another host = %v", err)
	}
}

// A machine registered with an agent and without one takes certificates for
// both, so its agent isn't to have it take its own alone. Another host's
// agent can't bring that about.
func TestAgentCertPrefix(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ctx := t.Context()
	web := e.profile("web", `{}`)
	e.agentHost("h1", "web1", web.ID, nil)
	e.agentHost("h2", "web2", web.ID, nil)
	e.svc.tryName = func(context.Context, Host, string) (bool, error) { return true, nil }
	var told []string
	e.svc.OnPolicy(func(id string) { told = append(told, id) })
	want := func(what, id, problem string) {
		t.Helper()
		got, err := e.svc.AgentCertPrefix(ctx, id)
		h, herr := e.svc.Host(ctx, admin, id)
		if err != nil || herr != nil || (got != "") != (problem == "") || got != "" && got != CertPrefix(id) || !strings.Contains(h.NamesError, problem) ||
			problem != "" && h.NamedOnly() {
			t.Errorf("%s = %q, %v; %q", what, got, err, h.NamesError)
		}
	}
	report := func(id, key string) {
		t.Helper()
		if err := e.svc.keys.Report(ctx, pki.Identity{Kind: pki.KindHost, ID: id}, []string{key}); err != nil {
			t.Fatal(err)
		}
	}
	want("before its keys are known", "h1", "hasn't reported")
	// What is kept already isn't written with each plan.
	e.failOn("UPDATE", "hosts")
	want("the next plan", "h1", "hasn't reported")
	e.allow("UPDATE", "hosts")
	key := hostKeyLine(t)
	report("h1", key)
	want("its keys known", "h1", "")
	report("h2", key)
	want("another agent has its key", "h1", "")
	want("the other", "h2", "")
	if _, err := e.svc.TryNames(ctx, "h1", "root"); err != nil {
		t.Fatal(err)
	}

	n := NewHost{Name: "again", Address: "10.0.0.7", Profile: "web", HostKey: key}
	_, err := e.svc.Register(ctx, admin, n)
	se, ok := errors.AsType[*hostkeys.SharedError](err)
	if !ok {
		t.Fatalf("registering it again = %v", err)
	}
	want("unconfirmed", "h1", "")
	n.HostKeySharing = se.Sharing
	told = nil
	r, err := e.svc.Register(ctx, admin, n)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(told, "h1") {
		t.Errorf("read their plans again: %q", told)
	}
	want("registered twice", "h1", `agentless host "again"`)
	if _, err := e.svc.Deregister(ctx, admin, r.ID, DeregisterOptions{}); err != nil {
		t.Fatal(err)
	}
	want("the other gone", "h1", "")

	if _, err := e.st.DB().Exec(`ALTER TABLE host_keys RENAME TO away`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AgentCertPrefix(ctx, "h1"); err == nil {
		t.Error("read without the keys")
	}
}
