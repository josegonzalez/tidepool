package commands

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"sync"
	"testing"

	"github.com/josegonzalez/cli-skeleton/command"

	"github.com/josegonzalez/tidepool/internal/config"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/mosh"
)

// moshSession is a session on a server that prints a line and exits
// with a status.
type moshSession struct {
	r      *io.PipeReader
	w      *io.PipeWriter
	status int
	input  chan string
}

func (m *moshSession) Read(p []byte) (int, error) { return m.r.Read(p) }

func (m *moshSession) Write(p []byte) (int, error) {
	m.input <- string(p)
	return len(p), nil
}
func (m *moshSession) Resize(int, int) error { return nil }
func (m *moshSession) Exit() (int, bool)     { return m.status, true }
func (m *moshSession) Close() error          { return m.w.Close() }

// lockedBuffer is a terminal's output.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func TestMoshAttachRelaysTheSession(t *testing.T) {
	t.Parallel()
	inR, inW := io.Pipe()
	defer func() { _ = inW.Close() }()
	out := &lockedBuffer{}
	codes := make(chan int, 1)
	// mosh-server is a fake that runs mosh-attach in the process with the
	// environment the gateway gives it.
	run := func(_ context.Context, _, env []string) ([]byte, []byte, error) {
		vars := map[string]string{}
		for _, kv := range env {
			k, v, _ := strings.Cut(kv, "=")
			vars[k] = v
		}
		c := &MoshAttachCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), stdin: inR, stdout: out, tty: -1,
			getenv: func(k string) string { return vars[k] }}
		go func() { codes <- c.Run([]string{"--quiet"}) }()
		return []byte("MOSH CONNECT 60001 AAAAAAAAAAAAAAAAAAAAAA\n"), nil, nil
	}
	svc, err := mosh.New(mosh.Options{Ports: config.PortRange{Low: 60000, High: 60001}, Server: "/bin/true",
		Attach: []string{"tidepool", "mosh-attach"}, Run: run, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- svc.Serve(t.Context()) }()
	defer func() {
		svc.Close()
		if err := <-served; err != nil {
			t.Errorf("Serve() = %v", err)
		}
	}()
	pr, pw := io.Pipe()
	sess := &moshSession{r: pr, w: pw, status: 4, input: make(chan string, 4)}
	open := func(context.Context, gateway.MoshOpen) (gateway.MoshSession, error) { return sess, nil }
	if _, err := svc.Start(t.Context(), gateway.MoshStart{Command: "mosh-server new", Open: open}); err != nil {
		t.Fatal(err)
	}
	_, _ = inW.Write([]byte("typed"))
	if got := <-sess.input; got != "typed" {
		t.Fatalf("input %q", got)
	}
	_, _ = pw.Write([]byte("from the server"))
	_ = pw.Close()
	if code := <-codes; code != 4 {
		t.Fatalf("exit code %d, want 4", code)
	}
	if !strings.Contains(out.String(), "from the server") {
		t.Fatalf("output %q", out.String())
	}
}

func TestMoshAttachNeedsTheGateway(t *testing.T) {
	t.Parallel()
	c := &MoshAttachCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), stdin: strings.NewReader(""),
		stdout: io.Discard, tty: -1, getenv: func(string) string { return "" }}
	if code := c.Run([]string{"--quiet"}); code == 0 {
		t.Fatal("mosh-attach without its environment succeeded")
	}
	status, err := c.attach(t.Context())
	if status != 1 || !errors.Is(err, errNoMoshEnv) {
		t.Fatalf("attach() = %d, %v", status, err)
	}
	// A socket that isn't there: it says why on the terminal and exits
	// 1.
	c.getenv = func(k string) string {
		return map[string]string{mosh.EnvSocket: "/nonexistent/s", mosh.EnvToken: "t"}[k]
	}
	var out strings.Builder
	c.stdout = &out
	if code := c.Run([]string{"--quiet"}); code != 1 {
		t.Fatalf("exit code %d, want 1", code)
	}
	if !strings.HasPrefix(out.String(), "tidepool: mosh: connecting to the gateway") {
		t.Fatalf("terminal %q", out.String())
	}
	c.stdout = io.Discard
	_, _ = c.AutocompleteFlags(), c.AutocompleteArgs()
	if !c.Hidden() || c.Name() != "mosh-attach" || c.Synopsis() == "" || len(c.Examples()) != 1 || len(c.Arguments()) != 0 ||
		!strings.Contains(c.Help(), "mosh-attach") {
		t.Fatal("the command's description is incomplete")
	}
}

func TestMoshAttachDefaults(t *testing.T) {
	t.Parallel()
	c := &MoshAttachCommand{}
	c.defaults()
	if c.stdin == nil || c.stdout == nil || c.getenv == nil || c.winch == nil {
		t.Fatal("defaults left a seam unset")
	}
	ch := make(chan os.Signal, 1)
	c.winch(ch)
	signal.Stop(ch)
}

func TestMoshBind(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{":22": "", "0.0.0.0:22": "", "[::]:22": "", "192.0.2.1:22": "192.0.2.1",
		"[2001:db8::1]:2222": "2001:db8::1", "gateway.example.com:22": "", "nonsense": ""} {
		if got := moshBind(in); got != want {
			t.Errorf("moshBind(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMoshServiceNeedsTheBinary(t *testing.T) {
	t.Parallel()
	c := &ServerCommand{executable: func() (string, error) { return "", errors.New("no binary") }}
	if _, err := c.moshService(config.Default(), slog.New(slog.DiscardHandler)); err == nil ||
		!strings.Contains(err.Error(), "no binary") {
		t.Fatalf("moshService() = %v", err)
	}
	c.executable = func() (string, error) { return "/usr/local/bin/tidepool", nil }
	cfg := config.Default()
	cfg.Server.MoshUDPPorts = config.PortRange{Low: 5, High: 1}
	if _, err := c.moshService(cfg, slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("moshService() with a bad port range succeeded")
	}
}
