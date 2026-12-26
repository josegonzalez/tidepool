package agent

import (
	"context"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/server"
)

const notice = "brave-otter stops for being idle in 15 minutes"

// TestDirectNotice: a notice (§7.22) is written into the server's direct
// sessions, through their recorders.
func TestDirectNotice(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	k1, _ := authorizedKey(t)
	_ = e.d.apply(plan("ada", os.Getuid(), gen.AgentBootstrapRecordingOutput, false, false, k1), "vm-1")
	// Before the recorders are served, a notice goes nowhere.
	e.d.notice(notice)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ran := make(chan struct{})
	go func() { e.d.run(ctx); close(ran) }()
	<-e.d.ready
	for {
		e.d.mu.Lock()
		srv := e.d.srv
		e.d.mu.Unlock()
		if srv != nil {
			break
		}
		runtime.Gosched()
	}
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	errR, errW, _ := os.Pipe()
	defer func() { _ = inW.Close(); _ = outR.Close(); _ = errR.Close() }()
	env := map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; read x"}
	done := make(chan int)
	go func() {
		done <- directsession.Wrap(ctx, directsession.WrapOptions{Getenv: func(k string) string { return env[k] },
			Environ: []string{"PATH=/usr/bin:/bin"}, Stdin: inR, Stdout: outW, Stderr: errW, Socket: e.d.socket, Shell: "/bin/sh"})
		_ = outW.Close()
		_ = errW.Close()
	}()
	buf := make([]byte, len("ready\n"))
	if _, err := io.ReadFull(outR, buf); err != nil {
		t.Fatal(err)
	}
	e.d.notice(notice)
	// The wrapper writes the notice from a goroutine of its own, so the
	// session ends only once it is on stderr.
	want := "tidepool: " + notice + "\r\n"
	got := make([]byte, 0, len(want))
	chunk := make([]byte, len(want))
	for !strings.Contains(string(got), want) {
		n, err := errR.Read(chunk)
		got = append(got, chunk[:n]...)
		if err != nil {
			t.Fatalf("stderr = %q: %v", got, err)
		}
	}
	_, _ = inW.WriteString("\n")
	if code := <-done; code != 0 {
		t.Fatalf("code = %d", code)
	}
	cancel()
	<-ran
}

// TestAgentTakesNotices: the agent answers the control server's notice
// streams.
func TestAgentTakesNotices(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	a := e.newAgent(t, t.TempDir())
	run(t, a)
	e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	if err := tn.Notice(t.Context(), notice); err != nil {
		t.Fatalf("notice = %v", err)
	}
	// One without a message is answered too.
	if err := tn.Notice(t.Context(), ""); err != nil {
		t.Fatalf("empty notice = %v", err)
	}
}
