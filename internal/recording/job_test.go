package recording

import (
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

// A job's session is a session of its own kind: its command's output is
// recorded under the server's policy, its stderr, which is the job
// runner's own, is not, and the session that reads its artifacts is
// metadata only (§7.31).
func TestTapJobSession(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("u-job")
	e.server(u, "job", PolicyOutput)
	info := gateway.TapInfo{User: u, ClientIP: "192.0.2.1", Job: gateway.JobCommand,
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: serverID("job")}, Name: "job", Login: u.Username}}
	tp := e.svc.Open(e.ctx, info).(*tap)
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "tidepool job-run --id j1 -- 'make test'"})); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte("ok\n"))
	if err := tp.Stderr([]byte(`tidepool-job-result: {"mac":"secret"}` + "\n")); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndTarget)
	sess := e.session(e.waitEnded(1)[0])
	if sess.Kind != KindJob || sess.PTY || sess.Command != "tidepool job-run --id j1 -- 'make test'" {
		t.Errorf("session %+v", sess)
	}
	if _, evs := e.cast(sess.Recording); stream(evs, EventOutput) != "ok\n" {
		t.Errorf("the recording's output = %q", stream(evs, EventOutput))
	}

	info.Job = gateway.JobArtifacts
	tp = e.svc.Open(e.ctx, info).(*tap)
	if err := tp.Request(true, "exec", ssh.Marshal(execReq{Command: "tar -cf - -C 'dist' ."})); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte("a tar's bytes"))
	tp.Close(gateway.EndTarget)
	ended := e.waitEnded(1)
	sess = e.session(ended[len(ended)-1])
	if sess.Kind != KindJob || sess.Recording != nil {
		t.Errorf("the artifacts session %+v", sess)
	}
}
