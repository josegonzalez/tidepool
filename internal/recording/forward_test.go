package recording

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// forwardTap opens the watch of a forwarded channel of kind to server
// name.
func (e *env) forwardTap(name, kind, command string) gateway.SessionTap {
	e.t.Helper()
	u := e.user("u-" + name)
	e.server(u, name, PolicyOutputInput)
	return e.svc.Open(e.ctx, gateway.TapInfo{User: u, ClientIP: "192.0.2.1", Forward: kind, Command: command,
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID(name)}, Name: name, Login: u.Username}})
}

func TestForwardsAreMetadataOnly(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ft := e.forwardTap("dev", KindForward, "direct-tcpip localhost:5432")
	if err := ft.Request(true, "anything", nil); err != nil {
		t.Error(err)
	}
	_ = ft.Input([]byte("abc"))
	_ = ft.Output([]byte("hello"))
	ft.Close(gateway.EndMaxDuration)
	sess := e.session(e.waitEnded(1)[0])
	if sess.Kind != KindForward || sess.Command != "direct-tcpip localhost:5432" || sess.BytesIn != 3 || sess.BytesOut != 5 ||
		sess.EndReason != gateway.EndMaxDuration || sess.Recording != nil || sess.Path != PathGateway || sess.ClientAddr != "192.0.2.1" {
		t.Errorf("session %+v", sess)
	}
	// Nothing is audited or posted for it.
	e.rec.Flush()
	var n int
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM audit_events WHERE action LIKE 'session.%'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d session audit entries, %v", n, err)
	}
	if err := e.st.ReadDB().QueryRow(`SELECT count(*) FROM activity_events`).Scan(&n); err != nil || n != 0 {
		t.Errorf("%d activity entries, %v", n, err)
	}
}

// TestRemoteForwardRows: the row of a request for a remote forward says what
// became of it, and never more than is known.
func TestRemoteForwardRows(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("u-dev")
	e.server(u, "dev", PolicyOutputInput)
	const tcp, socket = "tcpip-forward localhost:0", "streamlocal-forward@openssh.com /run/x"
	open := func(command, answer string) (gateway.SessionTap, string) {
		t.Helper()
		ft := e.svc.Open(e.ctx, gateway.TapInfo{User: u, Forward: KindForward, Command: command, Answer: answer,
			Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID("dev")}, Name: "dev", Login: u.Username}})
		if err := ft.Request(true, "tcpip-forward", nil); err != nil {
			t.Fatal(err)
		}
		return ft, ft.(*forwardTap).id
	}
	for _, x := range []struct {
		name, command, asked, answer string
		port                         uint32
		want, says                   string
	}{
		{"a port", tcp, gateway.AnswerUnrecorded, gateway.AnswerGranted, 40123, gateway.AnswerGranted,
			"granted by the host on port 40123, until canceled or the connection ends"},
		{"no port", tcp, gateway.AnswerUnrecorded, gateway.AnswerGranted, 0, gateway.AnswerGranted,
			"granted by the host on a port that isn't known, until canceled or the connection ends"},
		{"a socket", socket, gateway.AnswerUnrecorded, gateway.AnswerGranted, 0, gateway.AnswerGranted,
			"granted by the host, until canceled or the connection ends"},
		{"refused", tcp, gateway.AnswerUnrecorded, gateway.AnswerRefused, 0, gateway.AnswerRefused, "refused by the host"},
		{"silent", tcp, gateway.AnswerUnrecorded, gateway.AnswerNone, 0, gateway.AnswerNone, "the gateway received no answer from the host"},
		{"not wanted", tcp, gateway.AnswerNotWanted, "", 0, gateway.AnswerNotWanted, "the client asked for no answer, so the host may be listening"},
		{"never told", tcp, gateway.AnswerUnrecorded, "", 0, gateway.AnswerUnrecorded, "no answer was recorded"},
		{"a channel", "forwarded-tcpip localhost:1", "", "", 0, "", ""},
	} {
		ft, id := open(x.command, x.asked)
		if x.answer != "" {
			ft.(gateway.ForwardTap).Answered(x.answer, x.port)
		}
		// Nothing is written before the end.
		if s := e.session(id); !s.Live() || s.ForwardAnswer != x.asked || s.ForwardPort != 0 {
			t.Errorf("%s: open: %+v", x.name, s)
		}
		ft.Close(gateway.EndTarget)
		s := e.session(id)
		if s.Live() || s.ForwardAnswer != x.want || s.ForwardPort != int(x.port) || s.EndReason != gateway.EndTarget {
			t.Errorf("%s: ended: %+v", x.name, s)
		}
		if got := ForwardSays(s.Command, s.ForwardAnswer, s.ForwardPort); got != x.says {
			t.Errorf("%s: says %q, want %q", x.name, got, x.says)
		}
	}

	// An end that can't be written claims nothing, also after a restart, and
	// keeps what was known when the client asked.
	rename := func(from, to string) {
		t.Helper()
		if _, err := e.st.DB().Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to); err != nil {
			t.Fatal(err)
		}
	}
	lost := map[string]string{}
	for _, asked := range []string{gateway.AnswerUnrecorded, gateway.AnswerNotWanted} {
		ft, id := open(tcp, asked)
		lost[id] = asked
		if asked == gateway.AnswerUnrecorded {
			ft.(gateway.ForwardTap).Answered(gateway.AnswerGranted, 1)
		}
		rename("sessions", "sessions_gone")
		ft.Close(gateway.EndTarget)
		rename("sessions_gone", "sessions")
		if s := e.session(id); !s.Live() || s.ForwardAnswer != asked || s.ForwardPort != 0 {
			t.Errorf("%s, after a failed write: %+v", asked, s)
		}
	}
	if n, err := e.svc.Recover(e.ctx); err != nil || n != 2 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	for id, asked := range lost {
		if s := e.session(id); s.EndReason != EndServerRestart || s.ForwardAnswer != asked || s.ForwardPort != 0 {
			t.Errorf("%s, after a restart: %+v", asked, s)
		}
	}
}

func TestForwardRowFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	// A row that can't be written ends the forward.
	u := e.user("u-x")
	if _, err := e.st.DB().Exec(`ALTER TABLE sessions RENAME TO sessions_gone`); err != nil {
		t.Fatal(err)
	}
	ft := e.svc.Open(e.ctx, gateway.TapInfo{User: u, Forward: KindAgent, Command: "auth-agent@openssh.com",
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: "x"}}})
	if err := ft.Request(false, "auth-agent@openssh.com", nil); !errors.Is(err, errForwardRow) {
		t.Errorf("Request = %v", err)
	}
	if err := ft.Input([]byte("x")); !errors.Is(err, errForwardRow) {
		t.Errorf("Input = %v", err)
	}
	if err := ft.Output([]byte("x")); !errors.Is(err, errForwardRow) {
		t.Errorf("Output = %v", err)
	}
	ft.Close(gateway.EndClient)
	if !strings.Contains(e.logs.String(), "starting a forwarded channel's session") {
		t.Error("the failure wasn't logged")
	}
	// An end that can't be written is logged.
	if _, err := e.st.DB().Exec(`ALTER TABLE sessions_gone RENAME TO sessions`); err != nil {
		t.Fatal(err)
	}
	ft = e.forwardTap("dev", KindForward, "forwarded-tcpip 0.0.0.0:8080")
	if _, err := e.st.DB().Exec(`ALTER TABLE sessions RENAME TO sessions_gone`); err != nil {
		t.Fatal(err)
	}
	ft.Close(gateway.EndTarget)
	e.waitEnded(1)
	if !strings.Contains(e.logs.String(), "ending a forwarded channel's session") {
		t.Error("the end's failure wasn't logged")
	}
}

// A session the gateway ended at its limits says so in its recording.
func TestLimitEndMarkers(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	for name, c := range map[string]struct{ reason, marker string }{
		"long": {gateway.EndMaxDuration, "session ended: it reached the longest a session may last"},
		"idle": {gateway.EndIdle, "session ended: it was idle too long"},
	} {
		tp := e.directTap(name)
		if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "top"})); err != nil {
			t.Fatal(err)
		}
		tp.Close(c.reason)
		sess := e.session(e.waitEnded(1)[0])
		_, evs := e.cast(sess.Recording)
		if sess.EndReason != c.reason || lastMarker(evs) != c.marker {
			t.Errorf("%s: reason %q, marker %q", name, sess.EndReason, lastMarker(evs))
		}
	}
}

// Forwarded channels left open are closed at the next start without an
// audit entry.
func TestRecoverForwards(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	id := e.server(ana, "dev", PolicyOutput)
	e.openSession("f", ana.ID, id, "")
	e.openSession("g", ana.ID, id, "")
	e.openSession("s", ana.ID, id, "")
	if _, err := e.st.DB().Exec(`UPDATE sessions SET kind = CASE id WHEN 'f' THEN ? ELSE ? END WHERE id IN ('f', 'g')`,
		KindForward, KindAgent); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Recover(e.ctx); err != nil || n != 3 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	for _, id := range []string{"f", "g", "s"} {
		if sess := e.session(id); sess.EndReason != EndServerRestart {
			t.Errorf("%s ended %q", id, sess.EndReason)
		}
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.end success"}) {
		t.Errorf("audited %q", got)
	}
}
