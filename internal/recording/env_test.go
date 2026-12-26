package recording

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/audit"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/events"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/logtest"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/store"
	"github.com/josegonzalez/tidepool/internal/store/storetest"
)

var start = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

// env is a gateway that records through a Service, in front of a Go
// sshd (testSSHD) it dials directly.
type env struct {
	t      *testing.T
	ctx    context.Context
	clock  *clock.Fake
	st     *store.Store
	rec    *audit.Recorder
	feed   *activity.Feed
	auth   *auth.Service
	logs   *logtest.Buffer
	dir    string
	svc    *Service
	sshd   *testSSHD
	gw     *gateway.Server
	addr   string
	hostPK ssh.PublicKey

	mu       sync.Mutex
	policy   map[string]string // server id: policy
	owner    map[string]string // server id: owner id
	lookupFn func(gateway.Target) (TargetInfo, error)
	ended    chan string
	// finished are the recordings Options.Finished was given.
	finished []string
	// gate holds a "gate-<name>" connection's flow until it is closed;
	// flowing is told when such a flow starts.
	gate, flowing chan struct{}
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e := &env{t: t, ctx: ctx, clock: clock.NewFake(start), st: storetest.New(t), logs: &logtest.Buffer{}, dir: t.TempDir(),
		policy: map[string]string{}, owner: map[string]string{}, ended: make(chan string, 16), gate: make(chan struct{}), flowing: make(chan struct{}, 1)}
	log := slog.New(slog.NewJSONHandler(e.logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.rec = audit.New(audit.Options{Store: e.st, Clock: e.clock, Logger: log})
	e.feed = activity.New(activity.Options{Store: e.st, Hub: events.New(events.Options{Clock: e.clock}), Clock: e.clock, Logger: log})
	cfg := config.Default()
	var err error
	e.auth, err = auth.New(ctx, auth.Options{Store: e.st, Recorder: e.rec, Config: func() *config.Config { return cfg },
		Clock: e.clock, Logger: log, HashParams: auth.HashParams{Memory: 64, Time: 1, Threads: 1}})
	if err != nil {
		t.Fatal(err)
	}
	e.svc, err = New(Options{Store: e.st, Recorder: e.rec, Feed: e.feed, Lookup: e.lookup, DataDir: func() string { return e.dir },
		Retention: func() Retention { return Retention{ArchiveAfter: 7 * 24 * time.Hour, Local: 30 * 24 * time.Hour} },
		Finished: func(_ context.Context, _ *sql.Tx, id string) error {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.finished = append(e.finished, id)
			return nil
		},
		Clock: e.clock, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.onEnd = func(id string) { e.ended <- id }
	e.sshd = newTestSSHD(t)

	_, hostPriv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromSigner(hostPriv)
	e.hostPK = host.PublicKey()
	_, caPriv, _ := ed25519.GenerateKey(rand.Reader)
	ca, _ := ssh.NewSignerFromSigner(caPriv)
	e.gw, err = gateway.New(gateway.Options{HostKey: host, CA: testCA{ca}, Users: e.auth, Resolve: e.resolve,
		Dial: func(ctx context.Context, _ gateway.Target) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", e.sshd.addr)
		}, HostKeys: anyHostKey{}, Recorder: e.rec, Tap: e.svc, Clock: e.clock, Logger: log})
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	e.addr = ln.Addr().String()
	served := make(chan error, 1)
	go func() { served <- e.gw.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-served; err != nil {
			t.Errorf("Serve = %v", err)
		}
	})
	return e
}

func (e *env) lookup(_ context.Context, info gateway.TapInfo) (TargetInfo, error) {
	t := info.Target
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lookupFn != nil {
		return e.lookupFn(t)
	}
	return TargetInfo{OwnerID: e.owner[t.Agent.ID], Policy: e.policy[t.Agent.ID]}, nil
}

// resolve routes a login to the server of that name, whose id is the
// name padded; the server is made on the fly in vms.
// resolve routes a login name to vm-<name>; "flow-<name>" goes through
// a connect flow first, as the menu and waiting for a server do, and
// "gate-<name>" through one that waits until e.gate is closed.
func (e *env) resolve(_ context.Context, u auth.User, requested string) (gateway.Route, error) {
	name, flow := strings.CutPrefix(requested, "flow-")
	name, gate := strings.CutPrefix(name, "gate-")
	t := gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID(name)}, Name: name, Login: u.Username}
	r := gateway.Route{Target: t}
	if flow || gate {
		r.Connect = func(ctx context.Context, _ *gateway.Term) (gateway.Target, error) {
			if gate {
				e.flowing <- struct{}{}
				select {
				case <-e.gate:
				case <-ctx.Done():
					return t, ctx.Err()
				}
			}
			return t, nil
		}
	}
	return r, nil
}

func serverID(name string) string { return "vm-" + name }

// server adds a server row of owner's with the policy.
func (e *env) server(owner auth.User, name, policy string) string {
	e.t.Helper()
	id := serverID(name)
	if _, err := e.st.DB().Exec(`INSERT INTO vms (id, seq, owner_id, name, template_id, template_version, provider_id, region,
		arch, state, created_at, updated_at) VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM vms), ?, ?, 't', 1, 'p', 'r',
		'amd64', 'running', ?, ?)`, id, owner.ID, name, start, start); err != nil {
		e.t.Fatal(err)
	}
	e.mu.Lock()
	e.policy[id], e.owner[id] = policy, owner.ID
	e.mu.Unlock()
	return id
}

func (e *env) user(name string) auth.User {
	e.t.Helper()
	u, err := e.auth.CreateUser(e.ctx, auth.NewUser{Username: name, Role: auth.RoleDeveloper, Password: "a temporary password"})
	if err != nil {
		e.t.Fatal(err)
	}
	return u
}

func (e *env) key(u auth.User) ssh.Signer {
	e.t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	if _, err := e.auth.AddKey(e.ctx, u.ID, string(ssh.MarshalAuthorizedKey(k)), ""); err != nil {
		e.t.Fatal(err)
	}
	s, _ := ssh.NewSignerFromSigner(priv)
	return s
}

// dial connects to the gateway as u, asking for server.
func (e *env) dial(u auth.User, server string) *ssh.Client {
	e.t.Helper()
	c, err := ssh.Dial("tcp", e.addr, &ssh.ClientConfig{User: server, Auth: []ssh.AuthMethod{ssh.PublicKeys(e.key(u))},
		HostKeyCallback: ssh.FixedHostKey(e.hostPK), Timeout: 5 * time.Second})
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = c.Close() })
	return c
}

// waitEnded waits for n sessions to end and returns their ids.
func (e *env) waitEnded(n int) []string {
	e.t.Helper()
	var out []string
	timeout := time.After(10 * time.Second)
	for len(out) < n {
		select {
		case id := <-e.ended:
			out = append(out, id)
		case <-timeout:
			e.t.Fatalf("waited for %d sessions to end, got %d", n, len(out))
		}
	}
	return out
}

// session reads a session that has ended.
func (e *env) session(id string) Session {
	e.t.Helper()
	s, err := e.svc.Get(e.ctx, id)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// cast reads a recording's file as its header and events.
func (e *env) cast(r *Recording) (Header, [][]any) {
	e.t.Helper()
	if r == nil {
		e.t.Fatal("no recording")
	}
	b, err := os.ReadFile(filepath.Join(e.dir, r.LocalPath))
	if err != nil {
		e.t.Fatal(err)
	}
	return parseCast(e.t, b)
}

func parseCast(t *testing.T, b []byte) (Header, [][]any) {
	t.Helper()
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	var h Header
	if err := json.Unmarshal([]byte(lines[0]), &h); err != nil {
		t.Fatalf("header %q: %v", lines[0], err)
	}
	var evs [][]any
	for _, l := range lines[1:] {
		var ev []any
		if err := json.Unmarshal([]byte(l), &ev); err != nil {
			t.Fatalf("event %q: %v", l, err)
		}
		evs = append(evs, ev)
	}
	return h, evs
}

// stream joins the data of the events of code.
func stream(evs [][]any, code string) string {
	var b strings.Builder
	for _, ev := range evs {
		if ev[1] == code {
			b.WriteString(ev[2].(string))
		}
	}
	return b.String()
}

// markers returns the labels of the recording's markers.
func markers(evs [][]any) []string {
	var out []string
	for _, ev := range evs {
		if ev[1] == EventMarker {
			out = append(out, ev[2].(string))
		}
	}
	return out
}

// lastMarker returns the label of the recording's last marker, which
// says how the session ended.
func lastMarker(evs [][]any) string {
	m := markers(evs)
	if len(m) == 0 {
		return ""
	}
	return m[len(m)-1]
}

// audited returns the session audit entries as "action outcome code".
func (e *env) audited() []string {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT action, outcome, coalesce(error_code, '') FROM audit_events
		WHERE action LIKE 'session.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []string
	for rows.Next() {
		var a, o, c string
		if err := rows.Scan(&a, &o, &c); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, strings.TrimSpace(a+" "+o+" "+c))
	}
	return out
}

// anyHostKey takes any host key testSSHD presents: the gateway's host key
// checks have tests of their own.
type anyHostKey struct{}

func (anyHostKey) Algorithms(context.Context, pki.Identity) ([]string, error) { return nil, nil }
func (anyHostKey) Check(context.Context, pki.Identity, ssh.PublicKey) error   { return nil }
func (anyHostKey) Held(context.Context, pki.Identity, string) (bool, error)   { return false, nil }

// testCA signs the hop's certificates with a key of its own; testSSHD
// takes any key.
type testCA struct{ signer ssh.Signer }

func (c testCA) SignUserCert(r pki.UserCertRequest) (*ssh.Certificate, error) {
	cert := &ssh.Certificate{Key: r.Key, Serial: 1, CertType: ssh.UserCert, KeyId: r.KeyID, ValidPrincipals: []string{r.Principal},
		ValidBefore: ssh.CertTimeInfinity, Permissions: ssh.Permissions{Extensions: r.Extensions, CriticalOptions: r.CriticalOptions}}
	if err := cert.SignCert(rand.Reader, c.signer); err != nil {
		return nil, err
	}
	return cert, nil
}

// testSSHD is a Go sshd whose sessions run a few commands:
//
//   - a shell echoes what it reads until it reads "exit", then exits 0;
//   - "echo <words>" writes them and a newline;
//   - "stderr <words>" writes them on stderr;
//   - "exit <n>" exits n;
//   - "cat" copies its input until EOF;
//   - "scp -t", "scp -f", "rsync --server" and the sftp subsystem start
//     as their protocols do, then copy their input until EOF; with swap
//     set, they are a shell instead, which prompts and copies its input,
//     and an scp path ending in /partial writes half a line and exits;
//   - "hang" waits until the session or connection closes, and
//     "exit-hang" does once the gateway has read exit status 0;
//   - "signal" ends with signal KILL;
//   - "bytes <hex>" writes the bytes.
type testSSHD struct {
	t    *testing.T
	addr string
	cfg  *ssh.ServerConfig

	mu    sync.Mutex
	conns []*ssh.ServerConn
	// hung is told when a session starts hanging.
	hung chan struct{}
	// swap makes scp, sftp and rsync a shell, as a server's root might.
	swap atomic.Bool
	// scripts are the server's side of scripted transfers, by command
	// (script).
	scripts map[string]script
}

func newTestSSHD(t *testing.T) *testSSHD {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hk, _ := ssh.NewSignerFromSigner(priv)
	d := &testSSHD{t: t, hung: make(chan struct{}, 16)}
	d.cfg = &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
	d.cfg.AddHostKey(hk)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	d.addr = ln.Addr().String()
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go d.serve(nc)
		}
	}()
	return d
}

// closeAll drops every connection, as a server going away does.
func (d *testSSHD) closeAll() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.conns {
		_ = c.Close()
	}
}

func (d *testSSHD) serve(nc net.Conn) {
	sc, chans, reqs, err := ssh.NewServerConn(nc, d.cfg)
	if err != nil {
		return
	}
	d.mu.Lock()
	d.conns = append(d.conns, sc)
	d.mu.Unlock()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		go d.session(sc, ch, creqs)
	}
}

func exit(ch ssh.Channel, status int) {
	_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(status)}))
	_ = ch.Close()
}

func (d *testSSHD) session(sc *ssh.ServerConn, ch ssh.Channel, reqs <-chan *ssh.Request) {
	for req := range reqs {
		switch req.Type {
		case "pty-req", "env", "window-change":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "shell":
			_ = req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			var seen bytes.Buffer
			buf := make([]byte, 1024)
			for {
				n, err := ch.Read(buf)
				_, _ = ch.Write(buf[:n])
				seen.Write(buf[:n])
				if bytes.Contains(seen.Bytes(), []byte("exit")) {
					exit(ch, 0)
					return
				}
				if err != nil {
					exit(ch, 0)
					return
				}
			}
		case "exec", "subsystem":
			var m struct{ Command string }
			_ = ssh.Unmarshal(req.Payload, &m)
			_ = req.Reply(true, nil)
			go ssh.DiscardRequests(reqs)
			d.exec(sc, ch, m.Command)
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (d *testSSHD) exec(sc *ssh.ServerConn, ch ssh.Channel, command string) {
	d.mu.Lock()
	sc2, scripted := d.scripts[command]
	d.mu.Unlock()
	if scripted {
		sc2.serve(ch)
		return
	}
	name, arg, _ := strings.Cut(command, " ")
	switch name {
	case "echo":
		_, _ = io.WriteString(ch, arg+"\n")
		exit(ch, 0)
	case "stderr":
		_, _ = io.WriteString(ch.Stderr(), arg+"\n")
		exit(ch, 0)
	case "exit":
		n, _ := strconv.Atoi(arg)
		exit(ch, n)
	case "cat":
		_, _ = io.Copy(ch, ch)
		exit(ch, 0)
	case "scp", "sftp", "rsync":
		d.transfer(ch, name, arg)
	case "bytes":
		var b []byte
		_, _ = fmt.Sscanf(arg, "%x", &b)
		_, _ = ch.Write(b)
		exit(ch, 0)
	case "signal":
		_, _ = ch.SendRequest("exit-signal", false, ssh.Marshal(struct {
			Signal     string
			CoreDumped bool
			Error      string
			Lang       string
		}{"KILL", false, "", ""}))
		_ = ch.Close()
	case "exit-hang":
		_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
		// The gateway answers what it reads in order, so it has the exit
		// status once it answered this.
		_, _, _ = sc.SendRequest("keepalive@openssh.com", true, nil)
		d.hung <- struct{}{}
		_, _ = io.Copy(io.Discard, ch)
		_ = sc.Wait()
	case "hang":
		d.hung <- struct{}{}
		_, _ = io.Copy(io.Discard, ch)
		_ = sc.Wait()
	default:
		_, _ = io.WriteString(ch.Stderr(), "unknown command\n")
		exit(ch, 127)
	}
}

// runCmd runs cmd in a new session and returns its stdout and exit
// status.
func runCmd(t *testing.T, c *ssh.Client, cmd string) (string, int) {
	t.Helper()
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	var out, errOut bytes.Buffer
	s.Stdout = &out
	s.Stderr = &errOut
	err = s.Run(cmd)
	var ee *ssh.ExitError
	switch {
	case errors.As(err, &ee):
		return out.String() + errOut.String(), ee.ExitStatus()
	case err != nil:
		return out.String() + errOut.String(), -1
	}
	return out.String() + errOut.String(), 0
}
