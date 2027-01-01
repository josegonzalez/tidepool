package ui

import (
	"net/http"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/hosts"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// TestRemoteForwardViews: a request for a remote forward says what became of
// it where others say how long they took, as its end isn't the forward's.
func TestRemoteForwardViews(t *testing.T) {
	t.Parallel()
	now := vmstest.Start
	const granted = "granted by the host on port 40123, until canceled or the connection ends"
	for _, x := range []struct {
		name, answer string
		port         int
		ended        time.Time
		reason       string
		took, review string
		end          string
	}{
		{"granted", gateway.AnswerGranted, 40123, now, gateway.EndTarget, granted, granted, ""},
		{"waiting", gateway.AnswerUnrecorded, 0, time.Time{}, "", "0s, no answer was recorded", "still runs, no answer was recorded", ""},
		{"restarted", gateway.AnswerUnrecorded, 0, now, recording.EndServerRestart, "no answer was recorded", "no answer was recorded", "Tidepool restarted"},
		{"a channel", "", 0, now, gateway.EndTarget, "0s", "0s", "the server closed it"},
	} {
		v := viewSession(recording.Session{Kind: recording.KindForward, Command: "tcpip-forward localhost:0", StartedAt: now, EndedAt: x.ended,
			EndReason: x.reason, ForwardAnswer: x.answer, ForwardPort: x.port}, now)
		if v.Duration != x.took || v.End != x.end || (v.Ended.ISO != "") != (x.answer == "") {
			t.Errorf("%s: session %q, %q, ended %q", x.name, v.Duration, v.End, v.Ended.ISO)
		}
		r := reviewSessionRows([]hosts.ReviewSession{{Kind: recording.KindForward, Command: "tcpip-forward localhost:0", StartedAt: now, EndedAt: x.ended,
			ForwardAnswer: x.answer, ForwardPort: x.port}}, nil, now)
		if r[0].Took != x.review {
			t.Errorf("%s: review %q", x.name, r[0].Took)
		}
	}
	s := newVMSite(t)
	id := s.host("{}", false)
	s.setPerms(onProd("deploy"), nil)
	s.exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind, path, command, started_at, ended_at, end_reason, forward_answer, forward_port)
		VALUES ('f1', 1, 'host', ?, 'db-1', ?, 'deploy', 'forward', 'gateway', 'tcpip-forward localhost:0', ?, ?, 'target_closed', 'granted', 40123)`, id, vmstest.Bob, now, now)
	for _, page := range []string{"/sessions", "/sessions/f1", "/hosts/" + id} {
		w := s.send(http.MethodGet, page, nil)
		expectPage(t, w, http.StatusOK, granted)
		lacks(t, w, "the server closed it")
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/f1", nil), http.StatusOK, "a request for a remote forward")
}
