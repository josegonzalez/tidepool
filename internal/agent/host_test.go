package agent

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/enroll"
	"github.com/josegonzalez/tidepool/internal/homeseed"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

const otherCAKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFpkuoNTWwQJUiTq/BwNR0ktA7WGEnupgwc+D0jBAP/7 next"

// hostsByName enrolls each host with its name as its id, but "taken".
type hostsByName struct{}

func (hostsByName) EnrollHostTx(_ context.Context, _ *sql.Tx, _ enroll.Token, f enroll.HostFacts) (enroll.EnrolledHost, error) {
	if f.Name == "known" && !slices.Equal(f.Accounts, []enroll.MadeAccount{{Login: "ivy", UID: 10001}}) {
		return enroll.EnrolledHost{}, enroll.ErrHostName
	}
	if f.Name == "taken" {
		return enroll.EnrolledHost{}, enroll.ErrHostNameTaken
	}
	return enroll.EnrolledHost{ID: f.Name, Name: f.Name}, nil
}

// newHostAgent returns an agent that enrolls the host name with a new
// host join token.
func (e *env) newHostAgent(t *testing.T, dir, name string, sys System) *Agent {
	t.Helper()
	v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.System), enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1"})
	if err != nil {
		t.Fatal(err)
	}
	e.setToken(v)
	a := e.newAgentOn(t, dir, sys)
	a.enroll = &EnrollOptions{Name: name, Hostname: name, OS: "linux", Arch: "arm64", Root: func() bool { return true }}
	return a
}

func (e *env) setHostPlan(keys ...string) {
	e.setEnforcement(gen.AgentHostPlanEnforcementKeep, nil, keys...)
}

// setEnforcement is setHostPlan with how users log in and the pinned keys.
func (e *env) setEnforcement(how gen.AgentHostPlanEnforcement, pinned []string, keys ...string) {
	b, _ := json.Marshal(gen.AgentHostPlan{SshCaKeys: keys, CaBundle: string(e.pki.TLSCAPEM()), Enforcement: how, HostKeys: pinned,
		Heartbeat: gen.AgentHeartbeatPlan{IntervalSeconds: 60, Signals: []gen.AgentHeartbeatPlanSignals{}, Processes: []string{}}})
	e.setPlan(http.StatusOK, string(b))
}

// TestHostAgent enrolls a host, whose agent has sshd trust the SSH CA,
// follows its keys, and sends heartbeats and its sshd's host keys, and
// nothing else.
func TestHostAgent(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	// With the agent's version, the agent reports host keys.
	e.mu.Lock()
	e.version = "test"
	e.mu.Unlock()
	e.setPlan(http.StatusInternalServerError, `{"error":{"code":"internal_error","message":"no"}}`)
	m := agenttest.New(t)
	m.Write(agenttest.HostKeyPub, agenttest.PublicHostKey+"\n")
	run(t, e.newHostAgent(t, t.TempDir(), "web1", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}))
	eventually(t, "a failed plan", func() bool { return strings.Contains(e.agentLg.String(), "reading the host's plan failed") })
	e.setHostPlan(testCAKey)
	e.advanceUntil(t, "the drop-in", time.Second, func() bool { return m.Read(SSHDDropIn) != "" })
	eventually(t, "sshd's reload", func() bool { return strings.Contains(e.agentLg.String(), "sshd trusts the SSH CA") })
	if got := m.Read(SSHDDropIn); got != "TrustedUserCAKeys "+SSHCAFile+"\n" {
		t.Errorf("drop-in = %q", got)
	}
	if got := m.Read(SSHCAFile); got != testCAKey+"\n" {
		t.Errorf("CA file = %q", got)
	}
	who := pki.Identity{Kind: pki.KindHost, ID: "web1"}
	tn, ok := e.hub.Get(who)
	if !ok {
		t.Fatal("the host has no tunnel")
	}

	// A rotation's refresh brings the keys at once, without a reload.
	ran := m.Ran()
	e.setHostPlan(testCAKey, otherCAKey)
	tunnel.RefreshAll(t.Context(), e.hub, e.clock, slog.Default())
	eventually(t, "the next key", func() bool { return m.Read(SSHCAFile) == testCAKey+"\n"+otherCAKey+"\n" })

	// Even a plan that names a server's steps gets none of them run.
	run1, seed := "R1", true
	b, _ := json.Marshal(gen.AgentBootstrap{Bootstrap: true, Run: &run1, Steps: []gen.BootstrapStep{gen.Sshd, gen.Account, gen.SetupScript},
		Account:   gen.AgentAccount{Login: "ada", Uid: 10000, Gid: 10000, Principal: "p", Sudo: true},
		SshCaKeys: []string{testCAKey}, SetupScript: "#!/bin/sh\n", Attempts: 1, HomeSeed: &gen.AgentHomeSeedPlan{OnlyIfNew: &seed}})
	e.setPlan(http.StatusOK, string(b))
	tunnel.RefreshAll(t.Context(), e.hub, e.clock, slog.Default())
	eventually(t, "the third plan's key", func() bool { return m.Read(SSHCAFile) == testCAKey+"\n" })
	for _, c := range m.Ran()[len(ran):] {
		if c != "sshd -T" {
			t.Errorf("ran %q", c)
		}
	}
	if strings.Contains(m.Read("/etc/passwd"), "ada") || m.Read(SudoersFile) != "" {
		t.Error("the host got a server's account")
	}
	if _, err := os.Stat(m.Path(PrincipalsDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the principals folder: %v", err)
	}
	e.advanceUntil(t, "another heartbeat", 10*time.Second, func() bool { return len(e.sent(tunnel.MessageHeartbeat)) > 1 })
	for _, typ := range []string{tunnel.MessageStep, tunnel.MessageBootstrap, tunnel.MessageDotfiles} {
		if got := e.sent(typ); len(got) > 0 {
			t.Errorf("the host sent %s: %q", typ, got)
		}
	}
	keys := e.sent(tunnel.MessageHostKeys)
	if len(keys) != 1 || !slices.Equal(hostKeysOf(t, keys[0]), []string{agenttest.PublicHostKey}) {
		t.Errorf("the host's keys: %q", keys)
	}
	if again, _ := e.hub.Get(who); again != tn {
		t.Error("the tunnel didn't stay open")
	}
}

func TestHostEnrollRefused(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	var ae *APIError
	if err := e.newHostAgent(t, t.TempDir(), "taken", sys).Run(t.Context()); !errors.As(err, &ae) || ae.Code != "name_taken" {
		t.Errorf("a taken name = %v", err)
	}
	// A token that can't change ends the agent once it is refused.
	a := e.newHostAgent(t, t.TempDir(), "web1", sys)
	a.enroll.FixedToken = true
	e.setToken("tpj_" + strings.Repeat("0", 64))
	if err := a.Run(t.Context()); !errors.As(err, &ae) || ae.Code != "invalid_token" {
		t.Errorf("a refused token = %v", err)
	}
	// One in a file is waited for.
	a = e.newHostAgent(t, t.TempDir(), "web1", sys)
	e.setToken("tpj_" + strings.Repeat("1", 64))
	stop := run(t, a)
	eventually(t, "a refused token", func() bool { return strings.Contains(e.agentLg.String(), "invalid_token") })
	stop()
	// A server's state directory isn't a host's.
	dir := t.TempDir()
	if err := saveIdentity(dir, identityAt(t, e.clock.Now())); err != nil {
		t.Fatal(err)
	}
	if err := e.newHostAgent(t, dir, "web1", sys).Run(t.Context()); !errors.Is(err, ErrNotHost) {
		t.Errorf("a server's identity = %v", err)
	}
	if a := e.newAgentOn(t, t.TempDir(), sys); a.final(&APIError{Code: "name_taken"}) {
		t.Error("a server's agent ends on a refusal")
	}
}

// TestHostRefusesServerStreams: a registered host's agent hands every
// stream made for a server to the dialer, which refuses it. It answers
// guest streams, which make its users' accounts.
func TestHostRefusesServerStreams(t *testing.T) {
	t.Parallel()
	var next []string
	no := func(context.Context, *tunnel.Stream) { t.Error("served a server's stream") }
	r := refreshStreams{refresh: make(chan struct{}, 1), host: func() bool { return true }, sync: no, unmount: no,
		notice: func(string) { t.Error("served a notice") },
		homeApply: func(context.Context, *homeseed.Preview) (homeseed.Result, error) {
			t.Error("applied a home")
			return homeseed.Result{}, nil
		},
		dotfiles: func(context.Context, tunnel.Header) tunnel.DotfilesAnswer {
			t.Error("ran dotfiles")
			return tunnel.DotfilesAnswer{}
		},
		next: streamFunc(func(h tunnel.Header) { next = append(next, h.Type) })}
	types := []string{tunnel.TypeDial, tunnel.TypeSync, tunnel.TypeUnmount, tunnel.TypeGuest, tunnel.TypeNotice, tunnel.TypeHomeApply, tunnel.TypeDotfiles, tunnel.TypeSecrets}
	for _, typ := range types {
		r.ServeStream(t.Context(), tunnel.Header{Type: typ}, nil)
	}
	if !slices.Equal(next, types) {
		t.Errorf("handed on %q", next)
	}
	served := 0
	r.guest = func(context.Context, *tunnel.Stream) { served++ }
	r.ServeStream(t.Context(), tunnel.Header{Type: tunnel.TypeGuest}, nil)
	if served != 1 || len(next) != len(types) {
		t.Errorf("served %d guest streams, handed on %q", served, next)
	}
}

type streamFunc func(h tunnel.Header)

func (f streamFunc) ServeStream(_ context.Context, h tunnel.Header, _ *tunnel.Stream) { f(h) }

// enrolled runs an agent of the host web1 in dir until it has enrolled.
func (e *env) enrolled(t *testing.T, dir string, sys System) Identity {
	t.Helper()
	e.setHostPlan(testCAKey)
	stop := run(t, e.newHostAgent(t, dir, "web1", sys))
	defer stop()
	eventually(t, "the tunnel", func() bool { _, ok := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "web1"}); return ok })
	id, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestHostRunsWithoutToken: an enrolled host doesn't ask for a token
// again, as after a restart or an upgrade that replaced the process,
// when standard input is at its end.
func TestHostRunsWithoutToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	dir := t.TempDir()
	first := e.enrolled(t, dir, sys)
	a := e.newHostAgent(t, dir, "web1", sys)
	a.enroll.FixedToken = true
	a.token = func() (string, error) { t.Error("the token was read"); return "", errors.New("the end") }
	run(t, a)
	eventually(t, "the second run's tunnel", func() bool { return strings.Count(e.agentLg.String(), "the tunnel is open") == 2 })
	if id, err := loadIdentity(dir); err != nil || serial(id) != serial(first) {
		t.Errorf("the identity changed: %v", err)
	}
	if !strings.Contains(e.agentLg.String(), `already enrolled, so no join token is read","host":"web1"`) {
		t.Errorf("logs = %s", e.agentLg.String())
	}
}

// TestHostWithNewToken: a token file with a new token enrolls the host
// again when it is for this host, and otherwise ends or is ignored.
func TestHostWithNewToken(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	m.Write("/etc/machine-id", "m1\n")
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	dir := t.TempDir()
	first := e.enrolled(t, dir, sys)

	var other *OtherHostError
	err := e.newHostAgent(t, dir, "web2", sys).Run(t.Context())
	if !errors.As(err, &other) || other.ID != "web1" || other.Cloned || !strings.Contains(err.Error(), "web1 (web1)") {
		t.Errorf("a token for another host = %v", err)
	}

	// One the control server refuses is ignored, and not sent again.
	a := e.newHostAgent(t, dir, "web1", sys)
	bad := "tpj_" + strings.Repeat("2", 64)
	e.setToken(bad)
	stop := run(t, a)
	eventually(t, "the refusal", func() bool { return strings.Contains(e.agentLg.String(), "refused the join token; going on") })
	eventually(t, "the tunnel", func() bool { _, ok := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "web1"}); return ok })
	stop()
	if rec, ok := a.hostRecord(); !ok || rec.Token != tokenSum(bad) || rec.ID != "web1" {
		t.Errorf("record = %+v, %v", rec, ok)
	}

	// One for this host enrolls it again.
	a = e.newHostAgent(t, dir, "web1", sys)
	v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.System), enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1", TargetID: "web1"})
	if err != nil {
		t.Fatal(err)
	}
	e.setToken(v)
	stop = run(t, a)
	eventually(t, "enrolling again", func() bool { return strings.Contains(e.agentLg.String(), "enrolled this host again") })
	eventually(t, "a new identity", func() bool { id, err := loadIdentity(dir); return err == nil && serial(id) != serial(first) })
	stop()

	// The same state directory on another machine.
	m.Write("/etc/machine-id", "m2\n")
	err = e.newHostAgent(t, dir, "web1", sys).Run(t.Context())
	if !errors.As(err, &other) || !other.Cloned || !strings.Contains(err.Error(), "another machine") {
		t.Errorf("a clone = %v", err)
	}
}

// TestNewTokenUnchecked: a host whose new token can't be checked goes on.
func TestNewTokenUnchecked(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	dir := t.TempDir()
	id := e.enrolled(t, dir, sys)
	a := e.newHostAgent(t, dir, "web1", sys)
	a.cur = &id
	a.enroll.Root = func() bool { return false }
	if err := a.checkEnrolled(t.Context()); err != nil || a.checked {
		t.Errorf("without root = %v, checked %v", err, a.checked)
	}
	a.token = func() (string, error) { return "", errors.New("gone") }
	if err := a.checkEnrolled(t.Context()); err != nil || !a.checked {
		t.Errorf("an unreadable token = %v, checked %v", err, a.checked)
	}
}

// TestHostPreflight: what would lose the host's identity ends the agent
// before the token is used.
func TestHostPreflight(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setHostPlan(testCAKey)
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	with := func(change func(a *Agent)) error {
		t.Helper()
		a := e.newHostAgent(t, t.TempDir(), "web1", sys)
		change(a)
		return a.Run(t.Context())
	}
	if err := with(func(a *Agent) { a.enroll.Root = func() bool { return false } }); !errors.Is(err, ErrNotRoot) {
		t.Errorf("without root = %v", err)
	}
	// By default the effective user says.
	if os.Geteuid() != 0 {
		if err := with(func(a *Agent) { a.enroll.Root = nil }); !errors.Is(err, ErrNotRoot) {
			t.Errorf("as this user = %v", err)
		}
	}
	if err := with(func(a *Agent) { a.token = func() (string, error) { return "", errors.New("broken") } }); !errors.Is(err, ErrToken) {
		t.Errorf("a token that can't be read = %v", err)
	}
	if err := with(func(a *Agent) { a.token, a.enroll.FixedToken = func() (string, error) { return "", nil }, true }); !errors.Is(err, ErrNoJoinToken) {
		t.Errorf("no token = %v", err)
	}
	if err := with(func(a *Agent) {
		if err := os.Mkdir(filepath.Join(a.dir, hostRecordName), 0o700); err != nil {
			t.Error(err)
		}
	}); !errors.Is(err, ErrStateDir) {
		t.Errorf("a state directory that can't be written = %v", err)
	}
	// Nor does it enroll without knowing which accounts were made on it.
	m.Write(GuestsDir+"/ivy/x", "")
	if err := with(func(*Agent) {}); !errors.Is(err, ErrAccounts) {
		t.Errorf("accounts that can't be read = %v", err)
	}
	m.RemoveAll(GuestsDir)
	// The token still works.
	run(t, e.sameToken(t, t.TempDir(), sys))
	eventually(t, "the host's tunnel", func() bool { _, ok := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "web1"}); return ok })
}

// A machine that was a host before names the accounts made on it.
func TestHostEnrollNamesAccounts(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setHostPlan(testCAKey)
	m := agenttest.New(t)
	m.Write(GuestsDir+"/ivy", "10001\nmade\nchecked\n")
	run(t, e.newHostAgent(t, t.TempDir(), "known", HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}))
	eventually(t, "the tunnel", func() bool { _, ok := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "known"}); return ok })
}

// sameToken is an agent of the host web1 with the token set already.
func (e *env) sameToken(t *testing.T, dir string, sys System) *Agent {
	t.Helper()
	a := e.newAgentOn(t, dir, sys)
	a.enroll = &EnrollOptions{Name: "web1", OS: "linux", Arch: "arm64", Root: func() bool { return true }}
	return a
}

// TestHostForgetsServer: what a server's agent left in the state
// directory, as its offline action, doesn't apply to a host.
func TestHostForgetsServer(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	leave := func(dir string) *Agent {
		t.Helper()
		for f, b := range map[string]string{offlineFile: `{"action":"stop","grace_seconds":1}`, directStateName: `{"server_id":"v1","login":"ada"}`, sshdConfigured: "", sshdUntoldName: "", sshdToldName: "{}"} {
			if err := os.WriteFile(filepath.Join(dir, f), []byte(b), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		a := e.newHostAgent(t, dir, "web1", sys)
		a.off.plan = gen.AgentOfflinePlan{Action: gen.AgentOfflinePlanActionStop, GraceSeconds: 1}
		return a
	}
	left := func(dir string) (n int) {
		for _, f := range []string{offlineFile, directStateName, sshdConfigured, sshdUntoldName, sshdToldName} {
			if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
				n++
			}
		}
		return n
	}
	// Enrolling, while the control server refuses it.
	dir := t.TempDir()
	a := leave(dir)
	e.setToken("tpj_" + strings.Repeat("3", 64))
	stop := run(t, a)
	eventually(t, "a refusal", func() bool { return strings.Contains(e.agentLg.String(), "invalid_token") })
	e.advanceUntil(t, "another attempt", time.Minute, func() bool { return strings.Count(e.agentLg.String(), "can't reach the control server") > 1 })
	stop()
	if left(dir) != 0 || slices.Contains(m.Ran(), "poweroff") || a.direct.config().Login != "" {
		t.Errorf("left %d files, ran %q", left(dir), m.Ran())
	}
	// Enrolled, also with plain tidepool agent.
	dir = t.TempDir()
	e.enrolled(t, dir, sys)
	a = leave(dir)
	a.enroll = nil
	stop = run(t, a)
	eventually(t, "the files to go", func() bool { return left(dir) == 0 })
	stop()
	// A server's state directory keeps its settings.
	dir = t.TempDir()
	if err := saveIdentity(dir, identityAt(t, e.clock.Now())); err != nil {
		t.Fatal(err)
	}
	if err := leave(dir).Run(t.Context()); !errors.Is(err, ErrNotHost) || left(dir) != 5 {
		t.Errorf("a server's directory = %v, %d files left", err, left(dir))
	}
	// A file that can't go is ignored.
	a = e.newHostAgent(t, t.TempDir(), "web1", sys)
	if err := os.MkdirAll(filepath.Join(a.dir, offlineFile, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	a.forgetServer()
	if !strings.Contains(e.agentLg.String(), "removing a server's settings failed") {
		t.Error("the failure isn't logged")
	}
}

// TestHostReportsTrust: the control server hears what keeps sshd from the
// CA's keys, and that nothing does, once on each tunnel and as it changes.
func TestHostReportsTrust(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setHostPlan(testCAKey)
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	dir := t.TempDir()
	reports := func(n int) []string {
		t.Helper()
		eventually(t, "the report", func() bool { return len(e.sent(tunnel.MessageHostTrust)) >= n })
		return e.sent(tunnel.MessageHostTrust)
	}
	refresh := func(ks ...string) {
		t.Helper()
		e.setHostPlan(ks...)
		tunnel.RefreshAll(t.Context(), e.hub, e.clock, slog.Default())
		eventually(t, "the plan", func() bool { return strings.Count(m.Read(SSHCAFile), "\n") == len(ks) })
	}
	m.Write(SSHDConfig, "TrustedUserCAKeys /etc/ssh/corp.pub\n")
	stop := run(t, e.newHostAgent(t, dir, "web1", sys))
	reports(1)
	// The plan that says nothing new is over before the settings change.
	failed := func() int { return strings.Count(e.agentLg.String(), "having sshd trust the SSH CA failed") }
	eventually(t, "the first plan's end", func() bool { return failed() == 1 })
	refresh(testCAKey, otherCAKey)
	eventually(t, "the second plan's end", func() bool { return failed() == 2 })
	m.Write(SSHDConfig, "Port 22\n")
	refresh(testCAKey)
	reports(2)
	m.Write(SSHDConfig, "TrustedUserCAKeys /etc/ssh/corp.pub\n")
	refresh(testCAKey, otherCAKey)
	reports(3)
	stop()
	// Mended while the agent was down.
	m.Write(SSHDConfig, "Port 22\n")
	a := e.newHostAgent(t, dir, "web1", sys)
	a.enroll.FixedToken = true
	run(t, a)
	reports(4)
	// Each tunnel starts with a report, also when nothing changed, as the
	// last one may not have reached the control server's database.
	tn, _ := e.hub.Get(pki.Identity{Kind: pki.KindHost, ID: "web1"})
	_ = tn.Close()
	e.advanceUntil(t, "the next tunnel's report", 100*time.Millisecond, func() bool { return len(e.sent(tunnel.MessageHostTrust)) >= 5 })
	reports(5)
	// A Match block's own CA is said, though sshd follows Tidepool's.
	m.Write(SSHDConfig, m.Read(SSHDConfig)+"Match User x\n  TrustedUserCAKeys /etc/ssh/match.pub\n")
	refresh(testCAKey)
	got := reports(6)
	for i, r := range got {
		if strings.Contains(r, `"match_ca":"/etc/ssh/match.pub"`) != (i == 5) {
			t.Errorf("report %d = %q", i, r)
		}
	}
	for i, problem := range []bool{true, false, true, false, false, false} {
		if strings.Contains(got[i], "/etc/ssh/corp.pub") != problem || strings.Contains(got[i], `"error":""`) == problem {
			t.Errorf("report %d = %q", i, got[i])
		}
	}
}

// TestEnrollAgainClosesTunnel: enrolling a live host again, as from
// another machine, ends the tunnel of the agent it had at once.
func TestEnrollAgainClosesTunnel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setHostPlan(testCAKey)
	m := agenttest.New(t)
	sys := HostSystem{Root: m.Root, Command: m.Run, Kill: m.Kill}
	run(t, e.newHostAgent(t, t.TempDir(), "web1", sys))
	who := pki.Identity{Kind: pki.KindHost, ID: "web1"}
	eventually(t, "the tunnel", func() bool { _, ok := e.hub.Get(who); return ok })
	v, _, err := e.svc.CreateToken(audit.WithActor(t.Context(), audit.System), enroll.NewToken{Kind: pki.KindHost, ProfileID: "p1", TargetID: "web1"})
	if err != nil {
		t.Fatal(err)
	}
	_, req := newKey()
	blk, _ := pem.Decode([]byte(req))
	csr, err := x509.ParseCertificateRequest(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Enroll(t.Context(), v, csr, enroll.HostFacts{Name: "web1"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.hub.Get(who); ok {
		t.Error("the old agent's tunnel is still open")
	}
}
