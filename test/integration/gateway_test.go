//go:build integration

package integration

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/commands"
	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/hostkeys/hostkeysapi"
	"github.com/josegonzalez/tidepool/internal/jobs"
	"github.com/josegonzalez/tidepool/internal/mosh"
	"github.com/josegonzalez/tidepool/internal/permissions"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/pki/pkitest"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
	"github.com/josegonzalez/tidepool/internal/templates"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// gatewayVM is the test server's id, as its agent's tunnel names it.
const gatewayVM = "dddddddddddddddddddddddddd"

// moshPorts is the gateway's mosh UDP range in the test.
var moshPorts = config.PortRange{Low: 60100, High: 60109}

// servers is the one test server, for gateway.Connector: a start makes
// it running at once, with a progress line, as its agent would.
type servers struct {
	hub *events.Hub
	mu  sync.Mutex
	vm  vms.VM
	log []vms.Event
}

func (s *servers) get() vms.VM {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.vm
}

func (s *servers) set(state vms.State) vms.VM {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vm.State, s.vm.UpdatedAt = state, time.Now()
	return s.vm
}

func (s *servers) List(_ context.Context, f vms.Filter) ([]vms.VM, error) {
	if v := s.get(); f.OwnerID == v.OwnerID && (f.Name == "" || f.Name == v.Name) {
		return []vms.VM{v}, nil
	}
	return nil, nil
}

func (s *servers) Get(_ context.Context, id string) (vms.VM, error) {
	if v := s.get(); v.ID == id {
		return v, nil
	}
	return vms.VM{}, vms.ErrNotFound
}

func (s *servers) Events(context.Context, string) ([]vms.Event, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.log, nil
}

func (s *servers) Start(_ context.Context, id string) (vms.VM, jobs.Job, error) {
	if s.get().State != vms.StateStopped {
		return vms.VM{}, jobs.Job{}, vms.ErrState
	}
	v := s.set(vms.StateBootstrapping)
	s.hub.Publish(vms.StreamState, v)
	line := vms.Event{ID: 1, At: time.Now(), Kind: "step", Step: "sshd", Status: "ok"}
	s.mu.Lock()
	s.log = append(s.log, line)
	s.mu.Unlock()
	s.hub.Publish(vms.StreamProgress, vms.Line{VMID: id, Event: line})
	s.hub.Publish(vms.StreamState, s.set(vms.StateRunning))
	return v, jobs.Job{}, nil
}

func (s *servers) Create(context.Context, vms.Creator, vms.CreateRequest) (vms.VM, jobs.Job, error) {
	return vms.VM{}, jobs.Job{}, errors.New("no creates here")
}

func (s *servers) Hub() *events.Hub { return s.hub }

// noTemplates is a Templates with none.
type noTemplates struct{}

func (noTemplates) Usable(context.Context, permissions.Permissions) ([]templates.Template, error) {
	return nil, nil
}

func (noTemplates) Get(context.Context, string) (templates.Template, error) {
	return templates.Template{}, templates.ErrNotFound
}

// lookBin finds an OpenSSH binary, skipping the test outside CI when it
// is missing.
func lookBin(t *testing.T, name string, dirs ...string) string {
	t.Helper()
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, d := range dirs {
		if p := filepath.Join(d, name); fileExists(p) {
			return p
		}
	}
	if os.Getenv("CI") != "" {
		t.Fatalf("%s is not installed", name)
	}
	t.Skipf("%s is not installed", name)
	return ""
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// writeKey writes an OpenSSH private key file for k.
func writeKey(t *testing.T, path string, k ed25519.PrivateKey) {
	t.Helper()
	b, err := ssh.MarshalPrivateKey(k, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(b), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestGatewayToOpenSSH connects the OpenSSH client through the gateway
// and a real agent tunnel to an OpenSSH sshd that trusts the SSH CA the
// way a server's does (TrustedUserCAKeys and an AuthorizedPrincipalsFile
// naming tidepool:<server>:<login>), so the certificate, its principal
// and its source-address are checked by sshd itself.
func TestGatewayToOpenSSH(t *testing.T) {
	t.Parallel()
	sshdBin := lookBin(t, "sshd", "/usr/sbin")
	sshBin := lookBin(t, "ssh")
	sftpBin := lookBin(t, "sftp")
	scpBin := lookBin(t, "scp")
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if vms.Login(me.Username, 10000) != me.Username {
		t.Skipf("the account %q isn't a login the gateway uses as it is", me.Username)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := t.TempDir()
	logs := &logBuffer{}
	log := slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug}))

	// Tidepool's side: the store, users, the PKI and the tunnel hub.
	st := storetest.New(t)
	rec := audit.New(audit.Options{Store: st, Logger: log})
	cfg := config.Default()
	authSvc, err := auth.New(ctx, auth.Options{Store: st, Recorder: rec, Config: func() *config.Config { return cfg }, Logger: log,
		HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	keyring, err := pki.Load(ctx, pki.Options{Source: pkitest.Keys(t), Store: st})
	if err != nil {
		t.Fatal(err)
	}
	u, err := authSvc.CreateUser(ctx, auth.NewUser{Username: me.Username, Role: auth.RoleDeveloper, Password: "a temporary password"})
	if err != nil {
		t.Fatal(err)
	}
	// The server's row, which the host keys its agent reports belong to.
	if _, err := st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region, arch,
		state, created_at, updated_at) VALUES (?, 1, ?, 'brave-otter', 't', 1, 'p', 'r', 'amd64', 'running', ?, ?)`,
		gatewayVM, u.ID, time.Now(), time.Now()); err != nil {
		t.Fatal(err)
	}
	_, userKey, _ := ed25519.GenerateKey(rand.Reader)
	userPub, _ := ssh.NewPublicKey(userKey.Public())
	if _, err := authSvc.AddKey(ctx, u.ID, string(ssh.MarshalAuthorizedKey(userPub)), "test"); err != nil {
		t.Fatal(err)
	}
	writeKey(t, filepath.Join(dir, "id_user"), userKey)

	// The server's sshd, configured as #38's bootstrap does.
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	writeKey(t, filepath.Join(dir, "ssh_host_ed25519_key"), hostKey)
	if err := os.WriteFile(filepath.Join(dir, "ca.pub"), []byte(keyring.SSHCAPublicKey()), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.MkdirAll(filepath.Join(dir, "principals"), 0o755)
	principal := vms.Principal(gatewayVM, me.Username)
	if err := os.WriteFile(filepath.Join(dir, "principals", me.Username), []byte(principal+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sshdLog := filepath.Join(dir, "sshd.log")
	sshdPort := startSSHD(t, sshdBin, dir, sshdLog)
	_, port, _ := net.SplitHostPort(sshdPort)

	// The host keys the gateway checks sshd's against (§7.11.7).
	// Its clock is the test's, so the agent's reports below may change the
	// keys more often than hostkeys.ReportInterval allows; the service
	// takes reports only for a server it has a row for.
	keysClock := clock.NewFake(time.Now())
	hostKeys := hostkeys.New(hostkeys.Options{Store: st, Recorder: rec, Clock: keysClock, Logger: log})

	// The agent's tunnel, and its agent serving dial streams.
	hub := tunnel.NewTunnelHub(tunnel.RegistryOptions{Logger: log})
	t.Cleanup(hub.Close)
	ca := newGatewayTLSCA(t)
	ts := httptest.NewUnstartedServer(tunnel.Handler(tunnel.HandlerOptions{
		Hub:      hub,
		Agent:    agentOf(pki.KindVM),
		Check:    func(context.Context, *x509.Certificate) error { return nil },
		Messages: hostkeysapi.AgentMessages(hostKeys),
		Recorder: rec,
		Logger:   log,
	}))
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{ca.issue(t, 2, "server", true)}, ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs: ca.pool, MinVersion: tls.VersionTLS13}
	ts.StartTLS()
	t.Cleanup(ts.Close)
	agent, err := tunnel.Dial(ctx, tunnel.DialOptions{URL: ts.URL, Logger: log, Hello: tunnel.Hello{Version: "1.0.0"},
		TLS: &tls.Config{RootCAs: ca.pool, MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{ca.issue(t, 3, gatewayVM, false)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = agent.Close() })
	go agent.Serve(ctx, tunnel.LoopbackDialer{})

	// The gateway.
	sshdPortNum := 0
	_, _ = fmt.Sscan(port, &sshdPortNum)
	fleet := &servers{hub: events.New(events.Options{}), vm: vms.VM{ID: gatewayVM, OwnerID: u.ID, Name: "brave-otter", State: vms.StateRunning}}
	t.Cleanup(fleet.hub.Close)
	connectOpts := gateway.ConnectOptions{Fleet: fleet, Templates: noTemplates{},
		Permissions: func(context.Context, string) (permissions.Permissions, error) { return permissions.Permissions{}, nil },
		Config:      config.Default, Logger: log}
	// Sessions are recorded under the output policy, so file transfers
	// are checked to speak their protocol and their files listed.
	feedHub := events.New(events.Options{})
	t.Cleanup(feedHub.Close)
	sessions, err := recording.New(recording.Options{Store: st, Recorder: rec,
		Feed: activity.New(activity.Options{Store: st, Hub: feedHub, Logger: log}),
		Lookup: func(context.Context, gateway.TapInfo) (recording.TargetInfo, error) {
			return recording.TargetInfo{OwnerID: u.ID, Policy: recording.PolicyOutput}, nil
		},
		DataDir: func() string { return dir }, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	gwOpts := gateway.Options{HostKey: keyring.GatewayHostKey(), CA: keyring, Users: authSvc,
		Resolve: gateway.Connector(connectOpts), Jump: gateway.Jumper(connectOpts), Dial: gateway.TunnelDialer(hub, sshdPortNum),
		ContainerDial: gateway.TunnelContainerDialer(hub), HostKeys: hostKeys, Recorder: rec, Tap: sessions, Logger: log}
	// The user may forward ports (§7.11.4), for the TCP forward below.
	gwOpts.Permissions = func(context.Context, string) (permissions.Permissions, error) {
		return permissions.Permissions{PortForwarding: true}, nil
	}
	// Mosh (§7.13.2) runs the real mosh-server, with the built binary's
	// mosh-attach in its terminal, when the machine has it.
	var moshSvc *mosh.Service
	if _, err := exec.LookPath("mosh-server"); err == nil {
		moshSvc, err = mosh.New(mosh.Options{Ports: moshPorts, Attach: []string{buildTidepool(t), "mosh-attach"}, Logger: log})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = moshSvc.Serve(ctx) }()
		gwOpts.Mosh = moshSvc
	}
	gw, err := gateway.New(gwOpts)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- gw.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve = %v", err)
		}
	})
	gwHost, gwPort, _ := net.SplitHostPort(ln.Addr().String())
	knownHosts := filepath.Join(dir, "known_hosts")
	line := "[" + gwHost + "]:" + gwPort + " " + string(ssh.MarshalAuthorizedKey(keyring.GatewayHostKey().PublicKey()))
	if err := os.WriteFile(knownHosts, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := []string{"-F", "/dev/null", "-o", "UserKnownHostsFile=" + knownHosts, "-o", "StrictHostKeyChecking=yes",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes", "-i", filepath.Join(dir, "id_user")}

	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, ok := hub.Get(pki.Identity{Kind: pki.KindVM, ID: gatewayVM}); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the agent's tunnel didn't open")
		}
		time.Sleep(20 * time.Millisecond)
	}

	// sshd's key isn't pinned yet: the gateway refuses the connection
	// and the key waits for an admin, who accepts it.
	out, err := command(t, sshBin, append(opts, "-p", gwPort, "brave-otter@"+gwHost, "true")...).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), "presented an SSH host key Tidepool hasn't pinned") {
		t.Fatalf("an unpinned host key = %v %q", err, out)
	}
	waiting, err := hostKeys.List(ctx, pki.KindVM, gatewayVM)
	hostPub, _ := ssh.NewPublicKey(hostKey.Public())
	if err != nil || len(waiting) != 1 || waiting[0].State != hostkeys.StatePending || waiting[0].Fingerprint != ssh.FingerprintSHA256(hostPub) {
		t.Fatalf("waiting = %+v, %v", waiting, err)
	}
	if _, err := hostKeys.Accept(ctx, pki.KindVM, gatewayVM, waiting[0].ID, hostkeys.Confirm{}); err != nil {
		t.Fatal(err)
	}

	// A command, through the gateway and the tunnel, as the user's login.
	out, err = command(t, sshBin,
		append(opts, "-p", gwPort, "brave-otter@"+gwHost, "echo", "hello from", "$USER")...).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "hello from "+me.Username {
		sshdOut, _ := os.ReadFile(sshdLog)
		t.Fatalf("ssh = %v\n%s\nsshd:\n%s\ngateway:\n%s", err, out, sshdOut, logs.String())
	}
	// The exit status comes back.
	err = command(t, sshBin, append(opts, "-p", gwPort, "brave-otter@"+gwHost, "exit 7")...).Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 7 {
		t.Errorf("exit 7 = %v", err)
	}
	// sftp, a subsystem.
	batch := filepath.Join(dir, "batch")
	if err := os.WriteFile(batch, []byte("put "+filepath.Join(dir, "ca.pub")+" "+filepath.Join(dir, "copied.pub")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := command(t, sftpBin, append(opts, "-P", gwPort, "-b", batch, "brave-otter@"+gwHost)...).CombinedOutput(); err != nil {
		t.Errorf("sftp = %v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "copied.pub")); string(b) != keyring.SSHCAPublicKey() {
		t.Errorf("sftp copied %q", b)
	}
	caSize := len(keyring.SSHCAPublicKey())
	transferFiles(t, sessions, recording.KindSFTP, fmt.Sprintf("upload %s %d/%d complete", filepath.Join(dir, "copied.pub"), caSize, caSize))
	// File transfers list their files (§7.11.4): sftp, scp over sftp and
	// the legacy scp protocol, one way and the other, recursively, and a
	// file that isn't there. sftp looks a file up before opening it, so
	// one that isn't there is never opened, nor listed.
	tree := filepath.Join(dir, "tree")
	_ = os.MkdirAll(filepath.Join(tree, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(tree, "a.txt"), []byte("hello"), 0o644)
	_ = os.WriteFile(filepath.Join(tree, "sub", "b.txt"), []byte("world!"), 0o644)
	if err := os.WriteFile(batch, []byte("get "+filepath.Join(dir, "copied.pub")+" "+filepath.Join(dir, "got.pub")+"\n"+
		"-get "+filepath.Join(dir, "missing")+" "+filepath.Join(dir, "missing.got")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := command(t, sftpBin, append(opts, "-P", gwPort, "-b", batch, "brave-otter@"+gwHost)...).CombinedOutput(); err != nil {
		t.Errorf("sftp get = %v\n%s", err, out)
	}
	transferFiles(t, sessions, recording.KindSFTP, fmt.Sprintf("download %s %d/%d complete", filepath.Join(dir, "copied.pub"), caSize, caSize))
	scp := func(args ...string) {
		t.Helper()
		if out, err := command(t, scpBin, append(append(opts, "-P", gwPort), args...)...).CombinedOutput(); err != nil {
			t.Fatalf("scp %v = %v\n%s", args, err, out)
		}
	}
	up := filepath.Join(dir, "up")
	_ = os.Mkdir(up, 0o755)
	scp("-O", "-r", tree, "brave-otter@"+gwHost+":"+up)
	transferFiles(t, sessions, recording.KindExec, "upload "+filepath.Join(up, "tree", "a.txt")+" 5/5 complete",
		"upload "+filepath.Join(up, "tree", "sub", "b.txt")+" 6/6 complete")
	scp("-O", "brave-otter@"+gwHost+":"+filepath.Join(up, "tree", "a.txt"), filepath.Join(dir, "down.txt"))
	transferFiles(t, sessions, recording.KindExec, "download "+filepath.Join(up, "tree", "a.txt")+" 5/5 complete")
	missing := filepath.Join(dir, "missing")
	if out, err := command(t, scpBin, append(opts, "-O", "-P", gwPort, "brave-otter@"+gwHost+":"+missing, dir)...).CombinedOutput(); err == nil {
		t.Errorf("scp of a missing file = %s", out)
	}
	transferFiles(t, sessions, recording.KindExec, "download "+missing+" 0/0 failed (scp: "+missing+": No such file or directory)")
	scp(filepath.Join(tree, "a.txt"), "brave-otter@"+gwHost+":"+filepath.Join(dir, "over-sftp.txt"))
	transferFiles(t, sessions, recording.KindSFTP, "upload "+filepath.Join(dir, "over-sftp.txt")+" 5/5 complete")
	// A rotated SSH CA (§8.7.4): while the next key is published, sshd
	// trusts both from one keys file, as the agent writes it, and the
	// old key still signs; once the new key signs, sshd takes its
	// certificates without a reload.
	trust := func() {
		t.Helper()
		keys := strings.Join(keyring.SSHCAPublicKeys(), "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, "ca.pub"), []byte(keys), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	login := func(what string) {
		t.Helper()
		out, err := command(t, sshBin, append(opts, "-p", gwPort, "brave-otter@"+gwHost, "echo", "ok")...).CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "ok" {
			sshdOut, _ := os.ReadFile(sshdLog)
			t.Fatalf("ssh %s = %v\n%s\nsshd:\n%s", what, err, out, sshdOut)
		}
	}
	if _, err := keyring.Rotate(ctx, pki.SSHCAKey, false); err != nil {
		t.Fatal(err)
	}
	trust()
	login("while the next SSH CA key is published")
	if _, err := keyring.Cancel(ctx, pki.SSHCAKey); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Rotate(ctx, pki.SSHCAKey, true); err != nil {
		t.Fatal(err)
	}
	trust()
	login("with a new SSH CA key")

	// A refusal is one line on stderr and exit status 1.
	out, err = command(t, sshBin, append(opts, "-p", gwPort, "nope@"+gwHost, "true")...).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), `tidepool: you have no server named "nope"`) {
		t.Errorf("refusal = %v %q", err, out)
	}

	forwardTCP(t, sshBin, opts, gwHost, gwPort, sessions)

	// ProxyJump (§7.11.2), with the Host entry `tidepool ssh-config`
	// writes: the jump connection checks the gateway's key under its own
	// name, and the nested one under HostKeyAlias, the same entry. The
	// config file is the client's whole configuration, which ssh passes
	// on to the jump's own ssh.
	cfgFile := filepath.Join(dir, "ssh_config")
	alias := "[" + gwHost + "]:" + gwPort
	cfgText := "Host brave-otter\n  HostName brave-otter\n  Port 22\n  User " + me.Username + "\n  ProxyJump " + me.Username + "@" + gwHost + ":" +
		gwPort + "\n  HostKeyAlias " + alias + "\n\nHost *\n  UserKnownHostsFile " + knownHosts + "\n  StrictHostKeyChecking yes\n" +
		"  IdentitiesOnly yes\n  IdentityAgent none\n  BatchMode yes\n  IdentityFile " + filepath.Join(dir, "id_user") + "\n"
	if err := os.WriteFile(cfgFile, []byte(cfgText), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = command(t, sshBin, "-F", cfgFile, "brave-otter", "echo", "jumped", "$USER").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "jumped "+me.Username {
		t.Fatalf("ssh through ProxyJump = %v\n%s\ngateway:\n%s", err, out, logs.String())
	}
	err = command(t, sshBin, "-F", cfgFile, "brave-otter", "exit 5").Run()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 5 {
		t.Errorf("exit 5 through ProxyJump = %v", err)
	}
	// ssh -J by the server's id, the alias given on the command line.
	out, err = command(t, sshBin, "-F", cfgFile, "-J", me.Username+"@"+gwHost+":"+gwPort, "-o", "HostKeyAlias="+alias, gatewayVM,
		"echo", "by-id").CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "by-id" {
		t.Errorf("ssh -J by id = %v\n%s", err, out)
	}
	// A host that isn't one of the user's servers isn't reached.
	out, err = command(t, sshBin, "-F", cfgFile, "-J", me.Username+"@"+gwHost+":"+gwPort, "-o", "HostKeyAlias="+alias, "localhost",
		"true").CombinedOutput()
	if err == nil || !strings.Contains(string(out), `you have no server named \"localhost\" to jump to`) &&
		!strings.Contains(string(out), `you have no server named "localhost" to jump to`) {
		t.Errorf("ssh -J to localhost = %v\n%s", err, out)
	}

	// The menu, on a terminal: picking the server connects, and what was
	// typed after the choice reaches the server's shell.
	menu := command(t, sshBin, append(opts, "-tt", "-p", gwPort, gwHost)...)
	menu.Stdin = strings.NewReader("1\recho picked-$USER; exit\r")
	out, err = menu.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "tidepool: servers of "+me.Username) || !strings.Contains(string(out), "picked-"+me.Username) {
		t.Errorf("menu = %v %q", err, out)
	}

	// A stopped server starts on connect (connect.on_stopped is create by
	// default), its progress on stderr, and the command runs.
	fleet.set(vms.StateStopped)
	var stdout, stderr strings.Builder
	started := command(t, sshBin, append(opts, "-p", gwPort, "brave-otter@"+gwHost, "echo", "started")...)
	started.Stdout, started.Stderr = &stdout, &stderr
	if err := started.Run(); err != nil || strings.TrimSpace(stdout.String()) != "started" ||
		!strings.Contains(stderr.String(), `tidepool: Starting server "brave-otter"`) || !strings.Contains(stderr.String(), "sshd ok") {
		t.Errorf("start on connect = %v, stdout %q, stderr %q", err, stdout.String(), stderr.String())
	}

	// The agent reports keys over its mTLS tunnel; sshd's no longer
	// among them is refused as a changed key, and reporting it again
	// lets the connection through.
	report := func(keys ...string) {
		t.Helper()
		keysClock.Advance(hostkeys.ReportInterval)
		b, _ := json.Marshal(map[string][]string{"keys": keys})
		if err := agent.Send(tunnel.MessageHostKeys, b); err != nil {
			t.Fatal(err)
		}
		deadline := time.Now().Add(15 * time.Second)
		for {
			pinned, _ := hostKeys.List(ctx, pki.KindVM, gatewayVM)
			if len(pinned) > 0 && pinned[0].PublicKey == keys[0] {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("the report wasn't pinned: %+v", pinned)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	_, otherHost, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _ := ssh.NewPublicKey(otherHost.Public())
	report(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherPub))))
	out, err = command(t, sshBin, append(opts, "-p", gwPort, "brave-otter@"+gwHost, "true")...).CombinedOutput()
	if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 1 || !strings.Contains(string(out), "doesn't match the keys Tidepool pinned") {
		t.Errorf("a changed host key = %v %q", err, out)
	}
	report(strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostPub))))
	login("after the agent reported its key")

	// A real mosh client through the gateway: its bootstrap runs over
	// the gateway's SSH, its UDP ends at the gateway's mosh-server, and
	// the session is a recorded mosh session on the server.
	t.Run("mosh", func(t *testing.T) {
		moshBin := lookBin(t, "mosh")
		scriptBin := lookBin(t, "script")
		if moshSvc == nil {
			lookBin(t, "mosh-server")
		}
		sshCmd := strings.Join(append(append([]string{sshBin}, opts...), "-p", gwPort), " ")
		// script's terminal has no size, which mosh's client needs.
		line := "stty rows 24 cols 80; " + moshBin + " --ssh='" + sshCmd + "' --predict=never brave-otter@" + gwHost +
			" -- sh -c 'echo mosh-ok-$USER; sleep 1'"
		// The session's end is waited for on the activity feed, which
		// sees it once it is written.
		ended, err := feedHub.Subscribe(events.SubscribeOptions{Filter: func(ev events.Event) bool {
			e, ok := ev.Data.(activity.Entry)
			return ok && e.Kind == activity.KindSession && e.Action == "session.end"
		}})
		if err != nil {
			t.Fatal(err)
		}
		defer ended.Close()
		// mosh's client needs a terminal: script gives it one.
		cmd := command(t, scriptBin, "-qfec", line, "/dev/null")
		cmd.Env = append(os.Environ(), "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TERM=xterm")
		stdin, _ := cmd.StdinPipe()
		defer func() { _ = stdin.Close() }()
		var out strings.Builder
		cmd.Stdout, cmd.Stderr = &out, &out
		if err := cmd.Run(); err != nil || !strings.Contains(out.String(), "mosh-ok-"+me.Username) {
			t.Fatalf("mosh = %v\n%q\ngateway:\n%s", err, out.String(), logs.String())
		}
		timeout := time.After(15 * time.Second)
		for {
			var command, reason string
			err := st.ReadDB().QueryRow(`SELECT coalesce(command, ''), coalesce(end_reason, '') FROM sessions
				WHERE kind = 'mosh' ORDER BY seq DESC LIMIT 1`).Scan(&command, &reason)
			if err == nil && reason != "" {
				if command != "'sh' '-c' 'echo mosh-ok-$USER; sleep 1'" || reason != "exit" {
					t.Errorf("mosh session: command %q, ended %q", command, reason)
				}
				break
			}
			select {
			case <-ended.C():
			case <-timeout:
				t.Fatalf("no ended mosh session: %v", err)
			}
		}
		// mosh-server exited with the session, and every port of the
		// range is free again. mosh-server is a daemon, not a child of
		// anything here, so nothing tells when it exited: its ports are
		// tried until they are free.
		deadline := time.Now().Add(15 * time.Second)
		for port := moshPorts.Low; port <= moshPorts.High; port++ {
			for {
				pc, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
				if err == nil {
					_ = pc.Close()
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("UDP port %d is still in use: %v", port, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		if n := moshSvc.Sessions(); n != 0 {
			t.Errorf("mosh sessions %d after the client left", n)
		}
	})

	// sshd took the certificate for the principal, from the tunnel's
	// loopback, never the user's key.
	sshdOut, _ := os.ReadFile(sshdLog)
	if !strings.Contains(string(sshdOut), "ED25519-CERT") || !strings.Contains(string(sshdOut), "ID tidepool:"+me.Username+":vm:"+gatewayVM) ||
		!strings.Contains(string(sshdOut), "from 127.0.0.1") {
		t.Errorf("sshd's log doesn't show the certificate login:\n%s", sshdOut)
	}
	if strings.Contains(string(sshdOut), ssh.FingerprintSHA256(userPub)) {
		t.Error("the user's key reached sshd")
	}
}

// transferFiles waits for the latest session to end, and checks that it
// was a transfer of kind with the files want, unrecorded.
func transferFiles(t *testing.T, svc *recording.Service, kind string, want ...string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		list, err := svc.List(context.Background(), recording.Filter{Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 1 && list[0].Kind == kind && list[0].Transfer != "" && !list[0].Live() {
			s := list[0]
			files, err := svc.Files(context.Background(), s.ID)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, f := range files {
				line := fmt.Sprintf("%s %s %d/%d %s", f.Direction, f.Path, f.Transferred, f.Size, f.Outcome)
				if f.Error != "" {
					line += " (" + f.Error + ")"
				}
				got = append(got, line)
			}
			// Files in a folder go in the order the folder lists them.
			slices.Sort(got)
			slices.Sort(want)
			if strings.Join(got, "; ") != strings.Join(want, "; ") || s.FilesIncomplete || s.Recording != nil {
				t.Errorf("%s %q: files %q, incomplete %v, recording %+v", kind, s.Command, got, s.FilesIncomplete, s.Recording)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no %s transfer ended: %+v", kind, list)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// forwardTCP forwards a local port to a listener on the server's
// loopback with the arguments `tidepool forward` gives ssh (§7.18.3),
// sends bytes through it, and checks the forward is kept as a session
// with no recording (§7.11.4). The server has no devcontainer, so its
// forwards go through its sshd (§7.20.3): one closed for writing is still
// answered, and an address sshd's PermitOpen leaves out is refused.
func forwardTCP(t *testing.T, sshBin string, opts []string, gwHost, gwPort string, svc *recording.Service) {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
			}()
		}
	}()
	_, port, _ := net.SplitHostPort(echo.Addr().String())
	stdio := func(addr string) ([]byte, error) {
		c := command(t, sshBin, append(slices.Clone(opts), "-p", gwPort, "-W", net.JoinHostPort(addr, port), gatewayVM+"@"+gwHost)...)
		c.Stdin = strings.NewReader("ping")
		return c.CombinedOutput()
	}
	if out, err := stdio("127.0.0.1"); err != nil || string(out) != "ping" {
		t.Errorf("ssh -W 127.0.0.1 = %v %q", err, out)
	}
	if out, err := stdio("localhost"); err == nil || !strings.Contains(string(out), "prohibited") {
		t.Errorf("ssh -W to an address sshd refuses = %v %q", err, out)
	}
	local := freePort(t)
	var stderr strings.Builder
	portNum, _ := strconv.Atoi(port)
	gwPortNum, _ := strconv.Atoi(gwPort)
	fwd := command(t, sshBin, append(slices.Clone(opts),
		commands.ForwardArgs(gen.Gateway{Host: gwHost, Port: gwPortNum}, gatewayVM, local, portNum)...)...)
	fwd.Stderr = &stderr
	if err := fwd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() {
		_ = fwd.Wait()
		close(exited)
	}()
	stop := func() {
		_ = fwd.Process.Kill()
		<-exited
	}
	// ssh listens once it has authenticated, so the first tries may fail.
	through := func() bool {
		c, err := net.DialTimeout("tcp", local, time.Second)
		if err != nil {
			return false
		}
		defer func() { _ = c.Close() }()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, 4)
		if _, err := c.Write([]byte("ping")); err != nil {
			return false
		}
		_, err = io.ReadFull(c, buf)
		return err == nil && string(buf) == "ping"
	}
	deadline := time.Now().Add(15 * time.Second)
	for !through() {
		select {
		case <-exited:
			t.Fatalf("ssh -N -L ended:\n%s", stderr.String())
		case <-time.After(20 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			stop()
			t.Fatalf("nothing came through the forward:\n%s", stderr.String())
		}
	}
	stop()
	for {
		list, err := svc.List(context.Background(), recording.Filter{Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(list) == 1 && list[0].Kind == recording.KindForward && !list[0].Live() {
			if s := list[0]; s.Command != "direct-tcpip 127.0.0.1:"+port || s.Recording != nil {
				t.Errorf("forward session %q, recording %+v", s.Command, s.Recording)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("no forward session ended: %+v", list)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// agentOf identifies the agents of machines of a kind by the name in
// their certificates.
func agentOf(kind string) func(r *http.Request) (pki.Identity, string, bool) {
	return func(r *http.Request) (pki.Identity, string, bool) {
		if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			return pki.Identity{}, "", false
		}
		c := r.TLS.VerifiedChains[0][0]
		return pki.Identity{Kind: kind, ID: c.Subject.CommonName}, c.SerialNumber.String(), true
	}
}

// startSSHD starts sshd on a free port with dir's keys, CA and
// principals, and returns its address. Another process can take the
// port between freePort and sshd binding it, so it tries a few ports.
func startSSHD(t *testing.T, bin, dir, logFile string) string {
	t.Helper()
	for range 3 {
		addr := freePort(t)
		_, port, _ := net.SplitHostPort(addr)
		// A server's sshd has principals files; a registered host's takes a
		// certificate that names the login.
		principals := ""
		if fileExists(filepath.Join(dir, "principals")) {
			principals = "AuthorizedPrincipalsFile " + filepath.Join(dir, "principals", "%u")
		}
		config := strings.Join([]string{
			"Port " + port,
			"ListenAddress 127.0.0.1",
			"HostKey " + filepath.Join(dir, "ssh_host_ed25519_key"),
			"PidFile " + filepath.Join(dir, "sshd.pid"),
			"TrustedUserCAKeys " + filepath.Join(dir, "ca.pub"),
			principals,
			"AuthorizedKeysFile none",
			"PasswordAuthentication no",
			"KbdInteractiveAuthentication no",
			"UsePAM no",
			"StrictModes no",
			"Subsystem sftp internal-sftp",
			// Forwards to localhost are refused, for forwardTCP.
			"PermitOpen 127.0.0.1:*",
			"LogLevel VERBOSE",
		}, "\n") + "\n"
		if err := os.WriteFile(filepath.Join(dir, "sshd_config"), []byte(config), 0o600); err != nil {
			t.Fatal(err)
		}
		sshd := exec.Command(bin, "-D", "-f", filepath.Join(dir, "sshd_config"), "-E", logFile)
		if err := sshd.Start(); err != nil {
			t.Fatal(err)
		}
		exited := make(chan struct{})
		go func() {
			_ = sshd.Wait()
			close(exited)
		}()
		if waitListening(addr, exited) {
			t.Cleanup(func() {
				_ = sshd.Process.Kill()
				<-exited
			})
			return addr
		}
		_ = sshd.Process.Kill()
		<-exited
	}
	out, _ := os.ReadFile(logFile)
	t.Fatalf("sshd didn't start:\n%s", out)
	return ""
}

// waitListening waits for addr to take connections, and reports whether
// it did before exited closed or 15 seconds passed.
func waitListening(addr string, exited <-chan struct{}) bool {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = c.Close()
			return true
		}
		select {
		case <-exited:
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
	return false
}

// command is name with args, ended if it runs longer than 30 seconds.
func command(t *testing.T, name string, args ...string) *exec.Cmd {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	t.Cleanup(cancel)
	return exec.CommandContext(ctx, name, args...)
}

// gatewayTLSCA issues the tunnel's TLS certificates.
type gatewayTLSCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newGatewayTLSCA(t *testing.T) *gatewayTLSCA {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &gatewayTLSCA{cert: c, key: k, pool: pool}
}

func (ca *gatewayTLSCA) issue(t *testing.T, serial int64, cn string, server bool) tls.Certificate {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	if server {
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, k.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}
