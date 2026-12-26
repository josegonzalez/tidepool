package agent

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/server"
	"github.com/josegonzalez/tidepool/internal/tunnel"
)

// echo listens on the loopback and echoes what it reads.
func echo(t *testing.T) int {
	t.Helper()
	ln := listen(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// TestAgentJoinsTunnelsAndRenews joins with a token, opens the tunnel,
// carries a stream through it, and at half the certificate's life
// renews and reconnects with the new certificate, the old tunnel closed
// with the certificate it opened with.
func TestAgentJoinsTunnelsAndRenews(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	first := e.tunnelSerial(t, "")

	conn, err := tunnel.DialAgent(t.Context(), e.hub, vm1, "u1", echo(t), false)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(conn, "ping\n")
	if line, _ := bufio.NewReader(conn).ReadString('\n'); line != "ping\n" {
		t.Errorf("through the tunnel = %q", line)
	}
	_ = conn.Close()

	// The hub's expiry timer, and the agent's renewal and stable timers.
	if err := e.clock.BlockUntil(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(pki.AgentCertLifetime / 2)
	second := e.tunnelSerial(t, first)
	got := e.audited(t)
	for _, w := range []string{"join_token.use success", "agent_cert.issue success", "agent_cert.renew success"} {
		if !strings.Contains(got, w) {
			t.Errorf("audit has no %q:\n%s", w, got)
		}
	}
	if strings.Contains(got, "agent_cert.address_change") {
		t.Error("a renewal from the same address was audited as a change")
	}
	if second == first {
		t.Error("the tunnel didn't reconnect with the renewed certificate")
	}
}

// TestAgentRejoinsAfterExpiry stops an agent until its certificate has
// expired: it drops it and joins with the new token, without presenting
// it (§7.4.4).
func TestAgentRejoinsAfterExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	e.newToken(t)
	stop := run(t, e.newAgent(t, dir))
	first := e.tunnelSerial(t, "")
	stop()
	eventually(t, "the tunnel to close", func() bool { return e.hub.Len() == 0 })

	e.clock.Advance(pki.AgentCertLifetime + time.Minute)
	e.newToken(t)
	run(t, e.newAgent(t, dir))
	if second := e.tunnelSerial(t, first); second == first {
		t.Error("the agent kept its expired certificate")
	}
	if !strings.Contains(e.agentLg.String(), "the certificate expired; joining again") {
		t.Errorf("logs:\n%s", e.agentLg.String())
	}
}

// TestAgentRevokedTunnelCloses revokes the server's certificate, as
// terminating it does: the tunnel closes at once, and the agent, refused,
// drops its identity and waits for a join token.
func TestAgentRevokedTunnelCloses(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	e.newToken(t)
	run(t, e.newAgent(t, dir))
	e.tunnelSerial(t, "")
	e.setToken("")
	if _, _, err := e.svc.RevokeServer(t.Context(), vm1.ID); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the tunnel to close", func() bool { return e.hub.Len() == 0 })
	// The agent waits its backoff, is refused, drops its identity, and
	// has no token to join with.
	e.advanceUntil(t, "the agent to say it has no token", time.Second, func() bool {
		return strings.Contains(e.agentLg.String(), "no join token")
	})
	if _, err := os.Stat(filepath.Join(dir, identityFile)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the refused certificate is kept: %v", err)
	}
	if e.hub.Len() != 0 {
		t.Error("a revoked tunnel is open")
	}
}

// TestTunnelCountsAgainstAgentCap holds the tunnel with a cap of one
// connection per agent: another request of the agent is refused.
func TestTunnelCountsAgainstAgentCap(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{PerAgent: 1})
	dir := t.TempDir()
	e.newToken(t)
	a := e.newAgent(t, dir)
	run(t, a)
	e.tunnelSerial(t, "")
	id, err := loadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(2 * time.Minute)
	_, err = a.renew(t.Context(), id)
	var ae *APIError
	if !errors.As(err, &ae) || ae.Status != 429 || ae.Code != "too_many_connections" {
		t.Errorf("renew beside the tunnel = %v", err)
	}
}

// TestAgentRenewsFromAnotherAddress isn't reachable in-process (one
// address); enroll's tests cover agent_cert.address_change.

func TestAgentJoinRefusedBacksOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.setToken("tpj_" + strings.Repeat("0", 64))
	run(t, e.newAgent(t, t.TempDir()))
	eventually(t, "a refused join", func() bool { return strings.Contains(e.agentLg.String(), "invalid_token") })
	// The agent waits on its clock, then tries again.
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	// It doesn't send the refused token again, which would count
	// against its address, but waits for a new one.
	e.advanceUntil(t, "a wait for a new token", time.Minute, func() bool {
		return strings.Contains(e.agentLg.String(), "waiting for a new one")
	})
	if n := strings.Count(e.agentLg.String(), "invalid_token"); n != 1 {
		t.Errorf("the refused token was sent %d times", n)
	}
	e.newToken(t)
	// One move of the longest backoff wakes the agent. Moving the clock
	// on while it joins could take the new token past its TTL.
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(time.Minute)
	eventually(t, "a join with the new token", func() bool { return e.hub.Len() == 1 })
}

func TestRunStopsDuringWait(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	stop := run(t, e.newAgent(t, t.TempDir()))
	if err := e.clock.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	stop()
	if !strings.Contains(e.agentLg.String(), ErrNoJoinToken.Error()) {
		t.Errorf("logs:\n%s", e.agentLg.String())
	}
}

func TestSessionEndsWithContext(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	dir := t.TempDir()
	e.newToken(t)
	a := e.newAgent(t, dir)
	id, err := a.identity(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	listening := make(chan struct{})
	a.onListen = func() { close(listening) }
	done := make(chan error, 1)
	go func() { done <- a.session(ctx, id) }()
	<-listening
	cancel()
	if err := <-done; err != nil {
		t.Errorf("session = %v", err)
	}
}

// TestRenewalFailureKeepsTheTunnel fails the renewal: the tunnel stays
// open, with its streams, and the agent tries again on its own backoff,
// then reconnects with the certificate a renewal that succeeds brings.
func TestRenewalFailureKeepsTheTunnel(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	e.setFailRenew(true)
	run(t, e.newAgent(t, t.TempDir()))
	first := e.tunnelSerial(t, "")
	tn, _ := e.hub.Get(vm1)
	if err := e.clock.BlockUntil(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(pki.AgentCertLifetime / 2)
	eventually(t, "a failed renewal", func() bool { return strings.Contains(e.agentLg.String(), "renewing the certificate failed") })
	// Retried on the renewal's backoff, the tunnel still open.
	e.advanceUntil(t, "a second failed renewal", 100*time.Millisecond, func() bool {
		return strings.Count(e.agentLg.String(), "renewing the certificate failed") >= 2
	})
	if now, _ := e.hub.Get(vm1); now != tn {
		t.Error("a failed renewal closed the tunnel")
	}
	if n := strings.Count(e.agentLg.String(), "the tunnel is open"); n != 1 {
		t.Errorf("the tunnel opened %d times", n)
	}
	e.setFailRenew(false)
	e.advanceUntil(t, "a renewal", 100*time.Millisecond, func() bool {
		tn, ok := e.hub.Get(vm1)
		return ok && tn.Serial != first
	})
}

// TestClosedTunnelBacksOff closes the tunnel each time it opens, as for
// two agents that share an identity: the waits between reconnects grow,
// and start over only after a tunnel stayed open for stableAfter.
func TestClosedTunnelBacksOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	var last *tunnel.Tunnel
	reopen := func() {
		t.Helper()
		e.advanceUntil(t, "the tunnel to reopen", 100*time.Millisecond, func() bool {
			tn, ok := e.hub.Get(vm1)
			if ok && tn != last {
				last = tn
				return true
			}
			return false
		})
	}
	reopen()
	for _, want := range []string{"500ms", "1s", "2s"} {
		_ = last.Close()
		eventually(t, "a wait of "+want, func() bool { return strings.Contains(e.agentLg.String(), `"wait":"`+want+`"`) })
		reopen()
	}
	// A tunnel that stays open starts the backoff over.
	if err := e.clock.BlockUntil(t.Context(), 3); err != nil {
		t.Fatal(err)
	}
	e.clock.Advance(stableAfter)
	before := strings.Count(e.agentLg.String(), `"wait":"500ms"`)
	_ = last.Close()
	eventually(t, "the backoff to start over", func() bool {
		return strings.Count(e.agentLg.String(), `"wait":"500ms"`) > before
	})
}

// TestTunnelEndsHeldStreams closes the tunnel while a stream's local
// side holds its connection open: the agent ends the stream and
// reconnects instead of waiting on it.
func TestTunnelEndsHeldStreams(t *testing.T) {
	t.Parallel()
	e := newEnv(t, server.AgentLimits{})
	e.newToken(t)
	run(t, e.newAgent(t, t.TempDir()))
	e.tunnelSerial(t, "")
	ln := listen(t)
	held := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			held <- c
		}
	}()
	tn, _ := e.hub.Get(vm1)
	conn, err := tn.Dial(t.Context(), ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	local := <-held
	t.Cleanup(func() { _ = local.Close() })
	// The gateway's side ends; the local side keeps its connection.
	_ = conn.Close()
	_ = tn.Close()
	e.advanceUntil(t, "a new tunnel", 100*time.Millisecond, func() bool {
		now, ok := e.hub.Get(vm1)
		return ok && now != tn
	})
	_ = local.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, local); err != nil {
		t.Errorf("the local connection wasn't closed: %v", err)
	}
}
