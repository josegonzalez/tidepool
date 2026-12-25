package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// webOutput reads a web session's output in the background.
type webOutput struct {
	mu   sync.Mutex
	buf  strings.Builder
	done chan struct{}
}

func readWeb(w *WebSession) *webOutput {
	o := &webOutput{done: make(chan struct{})}
	go func() {
		defer close(o.done)
		p := make([]byte, 1024)
		for {
			n, err := w.Read(p)
			o.mu.Lock()
			o.buf.Write(p[:n])
			o.mu.Unlock()
			if err != nil {
				return
			}
		}
	}()
	return o
}

func (o *webOutput) String() string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.buf.String()
}

// waitFor waits until the output holds s.
func (o *webOutput) waitFor(t *testing.T, s string) {
	t.Helper()
	eventually(t, "output "+s, func() bool { return strings.Contains(o.String(), s) })
}

// waitEnd waits until the output ended.
func (o *webOutput) waitEnd(t *testing.T) string {
	t.Helper()
	select {
	case <-o.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the web session didn't end")
	}
	return o.String()
}

// webEnv is an env with a developer who owns a running server.
func webEnv(t *testing.T, mods ...func(*envConfig)) (*env, auth.User, *fakeTap) {
	t.Helper()
	tap := newFakeTap()
	e := newEnv(t, append([]func(*envConfig){func(c *envConfig) { c.tap = tap }}, mods...)...)
	vera := e.user("vera", auth.RoleDeveloper)
	e.server(vera, "brave-otter", vms.StateRunning)
	return e, vera, tap
}

func (e *env) openWeb(ctx context.Context, u auth.User, server string) (*WebSession, error) {
	return e.gw.OpenWeb(ctx, WebRequest{User: u, ClientIP: "127.0.0.1", Server: server, Cols: 100, Rows: 30})
}

func TestWebTerminalTakesTheGatewayPath(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	if _, err := w.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	out.waitFor(t, "hello")
	if err := w.Resize(120, 0); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the resize", func() bool {
		_, reqs, _ := e.sshd.recorded()
		return slices.Contains(reqs, "window-change")
	})
	if e.gw.Conns() != 1 {
		t.Errorf("conns = %d", e.gw.Conns())
	}
	_ = w.Close()
	if r := tap.waitClosed(t); r != EndClient {
		t.Errorf("closed %q", r)
	}
	out.waitEnd(t)
	if _, ok := w.Exit(); ok {
		t.Error("a session the user left has an exit status")
	}
	certs, reqs, _ := e.sshd.recorded()
	if len(certs) != 1 || !slices.Equal(reqs[:2], []string{"pty-req", "shell"}) {
		t.Errorf("certs %d, requests %q", len(certs), reqs)
	}
	if len(tap.info) != 1 || !tap.info[0].Web || tap.info[0].User.Username != "vera" || tap.info[0].Target.Name != "brave-otter" {
		t.Errorf("info %+v", tap.info)
	}
	e.waitAudited("gateway.connect success  vera " + vmID)
	eventually(t, "the connection to close", func() bool { return e.gw.Conns() == 0 })
}

func TestWebTerminalRefusalsShowInTheTerminal(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	w, err := e.openWeb(e.ctx, vera, "bbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	got := readWeb(w).waitEnd(t)
	if !strings.Contains(got, "tidepool: you have no server with the id") {
		t.Errorf("output %q", got)
	}
	if status, ok := w.Exit(); status != 1 || !ok {
		t.Errorf("exit = %d, %v", status, ok)
	}
	_ = w.Close()
	e.waitAudited("gateway.refuse failure no_server vera ")
}

// TestWebTerminalHostShell: the web terminal's host shell asks for the
// server itself, which a developer without host_shell is refused.
func TestWebTerminalHostShell(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	w, err := e.gw.OpenWeb(e.ctx, WebRequest{User: vera, ClientIP: "127.0.0.1", Server: vmID, Cols: 100, Rows: 30, Host: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := readWeb(w).waitEnd(t); !strings.Contains(got, "needs the host_shell permission") {
		t.Errorf("output %q", got)
	}
	_ = w.Close()
}

func TestWebTerminalRunsTheConnectFlow(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	e.setConnect("refuse", "refuse")
	e.serverID(vera, "cccccccccccccccccccccccccc", "calm-heron", vms.StateStopped)
	w, err := e.openWeb(e.ctx, vera, "cccccccccccccccccccccccccc")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if got := readWeb(w).waitEnd(t); !strings.Contains(got, "start it with `tidepool start calm-heron`") {
		t.Errorf("output %q", got)
	}
}

func TestWebTerminalEndsWithItsContext(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	ctx, cancel := context.WithCancel(e.ctx)
	w, err := e.openWeb(ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	cancel()
	if r := tap.waitClosed(t); r != EndGateway {
		t.Errorf("closed %q", r)
	}
	out.waitEnd(t)
	_ = w.Close()
}

func TestWebTerminalClosesWhenTheUserIsDisabled(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	e.gw.UserDisabled(vera.ID)
	if r := tap.waitClosed(t); r != EndGateway {
		t.Errorf("closed %q", r)
	}
	out.waitEnd(t)
}

func TestWebTerminalServerClosing(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	e.sshd.closeAll()
	if r := tap.waitClosed(t); r != EndTarget {
		t.Errorf("closed %q", r)
	}
	out.waitEnd(t)
	if _, ok := w.Exit(); ok {
		t.Error("a closed session has an exit status")
	}
}

func TestWebTerminalLimits(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t, func(c *envConfig) { c.limits.MaxPerUser = 1 })
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	_, err = e.openWeb(e.ctx, vera, vmID)
	if r := (&Refusal{}); !errors.As(err, &r) || r.Code != CodeTooMany {
		t.Errorf("second terminal = %v", err)
	}
	e.waitAudited("gateway.connect success  vera "+vmID, "gateway.refuse failure too_many_connections vera ")

	// A gateway with every connection taken, and one that is stopping.
	e.gw.mu.Lock()
	e.gw.lim.MaxConns = 1
	e.gw.mu.Unlock()
	if _, err := e.openWeb(e.ctx, e.admin, vmID); !errors.As(err, new(*Refusal)) {
		t.Errorf("a full gateway = %v", err)
	}
	e.gw.mu.Lock()
	e.gw.closed = true
	e.gw.mu.Unlock()
	r := &Refusal{}
	if _, err := e.openWeb(e.ctx, e.admin, vmID); !errors.As(err, &r) || r.Code != CodeUnavailable {
		t.Errorf("a stopping gateway = %v", err)
	}
}

func TestWebTerminalAllow(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t, func(c *envConfig) {
		c.allow = func(context.Context, auth.User) error { return errors.New("not today") }
	})
	w, err := e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	if got := readWeb(w).waitEnd(t); !strings.Contains(got, "tidepool: not today") {
		t.Errorf("output %q", got)
	}
}

func TestWebTerminalCanceledBeforeItOpens(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	ctx, cancel := context.WithCancel(e.ctx)
	cancel()
	if _, err := e.openWeb(ctx, vera, vmID); err == nil {
		t.Error("a canceled terminal opened")
	}
	eventually(t, "the connection to close", func() bool { return e.gw.Conns() == 0 })
}

// lockedWriter keeps stdout and stderr writes whole.
func TestLockedWriter(t *testing.T) {
	t.Parallel()
	pr, pw := io.Pipe()
	l := &lockedWriter{w: pw}
	go func() { _, _ = l.Write([]byte("x")); _ = pw.Close() }()
	b, _ := io.ReadAll(pr)
	if string(b) != "x" {
		t.Errorf("read %q", b)
	}
}

// webAudits are the details of the gateway's audit entries, oldest
// first.
func (e *env) webAudits() []map[string]any {
	e.t.Helper()
	e.rec.Flush()
	rows, err := e.st.ReadDB().Query(`SELECT coalesce(details, '{}') FROM audit_events WHERE action LIKE 'gateway.%' ORDER BY id`)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []map[string]any
	for rows.Next() {
		var raw string
		if err := rows.Scan(&raw); err != nil {
			e.t.Fatal(err)
		}
		d := map[string]any{}
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, d)
	}
	return out
}

// A web terminal's entries say it came from the web, with no key:
// refusals, connections closed before their hop and connections.
func TestWebTerminalAuditsHowTheUserCame(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	w, err := e.openWeb(e.ctx, vera, "bbbbbbbbbbbbbbbbbbbbbbbbbb")
	if err != nil {
		t.Fatal(err)
	}
	readWeb(w).waitEnd(t)
	_ = w.Close()

	e.setConnect("wait", "wait")
	e.serverID(vera, "cccccccccccccccccccccccccc", "calm-heron", vms.StateBootstrapping)
	ctx, cancel := context.WithCancel(e.ctx)
	w, err = e.openWeb(ctx, vera, "cccccccccccccccccccccccccc")
	if err != nil {
		t.Fatal(err)
	}
	readWeb(w).waitFor(t, "Waiting for server")
	cancel()
	_ = w.Close()

	w, err = e.openWeb(e.ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	_ = w.Close()

	e.waitAudited("gateway.refuse failure no_server vera ", "gateway.refuse failure connection_closed vera cccccccccccccccccccccccccc",
		"gateway.connect success  vera "+vmID)
	for _, d := range e.webAudits() {
		if d["via"] != "web" {
			t.Errorf("details %v: not via web", d)
		}
		if _, ok := d["key_fingerprint"]; ok {
			t.Errorf("details %v name a key", d)
		}
		if _, ok := d["key_id"]; ok {
			t.Errorf("details %v name a key", d)
		}
	}
}

// The web terminal closing its side as its context ends, as it does when
// the browser's sign-in ends, is the gateway closing the session.
func TestWebTerminalContextEndingIsTheGatewaysClose(t *testing.T) {
	t.Parallel()
	e, vera, tap := webEnv(t)
	ctx, cancel := context.WithCancel(e.ctx)
	w, err := e.openWeb(ctx, vera, vmID)
	if err != nil {
		t.Fatal(err)
	}
	out := readWeb(w)
	_, _ = w.Write([]byte("hi"))
	out.waitFor(t, "hi")
	cancel()
	_ = w.Close()
	if r := tap.waitClosed(t); r != EndGateway {
		t.Errorf("closed %q", r)
	}
}

// Web terminals opened while the gateway shuts down are refused, or
// closed with it, and Serve waits for them (run with -race).
func TestWebTerminalDuringShutdown(t *testing.T) {
	t.Parallel()
	e, vera, _ := webEnv(t)
	var opened sync.WaitGroup
	start := make(chan struct{})
	for range 8 {
		opened.Go(func() {
			<-start
			w, err := e.openWeb(context.Background(), vera, vmID)
			if err != nil {
				if r := (&Refusal{}); errors.As(err, &r) && r.Code != CodeUnavailable && r.Code != CodeTooMany {
					t.Errorf("refused %v", r)
				}
				return
			}
			readWeb(w).waitEnd(t)
			_ = w.Close()
		})
	}
	close(start)
	e.cancel()
	err := <-e.served
	e.served <- err
	opened.Wait()
	if n := e.gw.Conns(); n != 0 {
		t.Errorf("%d connections left", n)
	}
}
