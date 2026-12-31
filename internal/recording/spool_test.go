package recording

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
)

func newSpool(t *testing.T, policy string, max int64) (*Spool, *clock.Fake, *atomic.Int32) {
	t.Helper()
	clk := clock.NewFake(start)
	var changes atomic.Int32
	sp, err := NewSpool(SpoolOptions{Dir: filepath.Join(t.TempDir(), "spool"), Policy: func() string { return policy },
		MaxBytes: max, Changed: func() { changes.Add(1) }, Clock: clk, Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	return sp, clk, &changes
}

func directInfo() gateway.TapInfo {
	return gateway.TapInfo{User: auth.User{Username: "ada"}, ClientIP: "203.0.113.7", Key: "SHA256:k",
		Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: "vm-1"}, Name: "box", Login: "ada"}}
}

type ptyPayload struct {
	Term          string
	Columns, Rows uint32
	Width, Height uint32
	Modes         string
}

func TestSpoolRecordsASession(t *testing.T) {
	t.Parallel()
	sp, clk, changes := newSpool(t, PolicyOutputInput, 0)
	if sp.Dir() == "" {
		t.Fatal("no dir")
	}
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "pty-req", ssh.Marshal(ptyPayload{Term: "xterm", Columns: 80, Rows: 24})); err != nil {
		t.Fatal(err)
	}
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	clk.Advance(time.Second)
	_ = tp.Output([]byte("$ "))
	_ = tp.Input([]byte("exit\r"))
	_ = tp.Request(false, "exit-status", ssh.Marshal(struct{ Status uint32 }{0}))
	tp.Close(gateway.EndTarget)
	list, err := sp.List()
	if err != nil || len(list) != 1 {
		t.Fatalf("list = %+v, %v", list, err)
	}
	e := list[0]
	if e.Kind != KindSSH || !e.PTY || e.Login != "ada" || e.ClientAddr != "203.0.113.7" || e.KeyFingerprint != "SHA256:k" ||
		!e.Recorded || e.End == nil || e.End.Reason != EndExit || e.End.Size == 0 || e.End.Incomplete {
		t.Errorf("entry = %+v %+v", e, e.End)
	}
	b, _ := os.ReadFile(sp.CastPath(e.ID))
	if !strings.Contains(string(b), `"o", "$ "`) || !strings.Contains(string(b), `"i", "exit\r"`) {
		t.Errorf("cast = %s", b)
	}
	if changes.Load() < 2 {
		t.Errorf("%d changes", changes.Load())
	}
	if err := sp.Remove(e.ID); err != nil {
		t.Fatal(err)
	}
	if list, _ := sp.List(); len(list) != 0 {
		t.Errorf("left %+v", list)
	}
}

func TestSpoolPolicies(t *testing.T) {
	t.Parallel()
	// Off: metadata only, with the files of an sftp session.
	sp, _, _ := newSpool(t, PolicyOff, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "exec", ssh.Marshal(struct{ Command string }{"ls"})); err != nil {
		t.Fatal(err)
	}
	tp.Close(gateway.EndClient)
	list, _ := sp.List()
	if len(list) != 1 || list[0].Recorded || list[0].Kind != KindExec || list[0].End.Reason != gateway.EndClient {
		t.Errorf("off = %+v", list)
	}
	// An unknown policy records output.
	sp, _, _ = newSpool(t, "weird", 0)
	tp = sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Input([]byte("secret"))
	_ = tp.Output([]byte("shown"))
	tp.Close(gateway.EndTarget)
	list, _ = sp.List()
	b, _ := os.ReadFile(sp.CastPath(list[0].ID))
	if strings.Contains(string(b), "secret") || !strings.Contains(string(b), "shown") {
		t.Errorf("cast = %s", b)
	}
	// No policy known yet: refused.
	sp, _, _ = newSpool(t, "", 0)
	tp = sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err == nil {
		t.Error("a session ran with no policy known")
	}
	tp.Close(gateway.EndTarget)
}

func TestSpoolRecordsATransferThatStopsSpeaking(t *testing.T) {
	t.Parallel()
	sp, _, _ := newSpool(t, PolicyOutput, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "subsystem", ssh.Marshal(struct{ Command string }{"sftp"})); err != nil {
		t.Fatal(err)
	}
	list, _ := sp.List()
	if len(list) != 1 || list[0].Recorded || list[0].Kind != KindSFTP {
		t.Fatalf("started = %+v", list)
	}
	_ = tp.Output([]byte("this is a shell, not sftp\n"))
	tp.Close(gateway.EndTarget)
	list, _ = sp.List()
	if len(list) != 1 || !list[0].Recorded || list[0].End == nil {
		t.Errorf("ended = %+v", list)
	}
}

func TestSpoolFull(t *testing.T) {
	t.Parallel()
	for _, policy := range []string{PolicyOff, PolicyOutput} {
		sp, _, _ := newSpool(t, policy, 10)
		if err := os.WriteFile(filepath.Join(sp.Dir(), "junk.json"), []byte(strings.Repeat("x", 20)), 0o600); err != nil {
			t.Fatal(err)
		}
		tp := sp.Open(context.Background(), directInfo())
		if err := tp.Request(true, "shell", nil); err == nil {
			t.Errorf("%s: a session started in a full spool", policy)
		}
		tp.Close(gateway.EndTarget)
	}
}

// TestSpoolFullAfterTheAccessWent: a session whose access was taken away keeps
// that reason when its recording takes no more, as its user can bring that
// about, but not when a write fails. It is incomplete either way.
func TestSpoolFullAfterTheAccessWent(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		output int
		fails  bool
		reason string
		want   string
	}{
		"full while it runs":              {2 * bufferSize, false, EndAccessRevoked, EndAccessRevoked},
		"full as it closes":               {4000, false, EndAccessRevoked, EndAccessRevoked},
		"a write fails while it runs":     {2 * bufferSize, true, EndAccessRevoked, EndRecordingFailed},
		"a write fails as it closes":      {4000, true, EndAccessRevoked, EndRecordingFailed},
		"full, and ended for its failure": {2 * bufferSize, false, EndRecordingFailed, EndRecordingFailed},
		"full as its client goes":         {4000, false, gateway.EndClient, EndRecordingFailed},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			limit := int64(3000)
			if c.fails {
				limit = 0
			}
			sp, _, _ := newSpool(t, PolicyOutput, limit)
			if c.fails {
				create := sp.svc.create
				sp.svc.create = func(path string) (File, error) {
					f, err := create(path)
					return &failingWrites{File: f}, err
				}
			}
			tp := sp.Open(context.Background(), directInfo())
			if err := tp.Request(true, "shell", nil); err != nil {
				t.Fatal(err)
			}
			if err := tp.Output([]byte(strings.Repeat("x", c.output))); (err != nil) != (c.output > bufferSize) {
				t.Errorf("Output = %v", err)
			}
			tp.Close(c.reason)
			l, err := sp.List()
			if err != nil || len(l) != 1 || l[0].End == nil {
				t.Fatalf("spool = %+v, %v", l, err)
			}
			if e := l[0].End; e.Reason != c.want || !e.Incomplete || e.Size == 0 {
				t.Errorf("end = %+v, want %s", e, c.want)
			}
		})
	}
}

// failingWrites is a recording's file that takes its header and nothing more.
type failingWrites struct {
	File
	wrote bool
}

func (f *failingWrites) Write(p []byte) (int, error) {
	if f.wrote {
		return 0, errors.New("i/o error")
	}
	f.wrote = true
	return f.File.Write(p)
}

func TestSpoolRecover(t *testing.T) {
	t.Parallel()
	sp, clk, _ := newSpool(t, PolicyOutput, 0)
	tp := sp.Open(context.Background(), directInfo())
	if err := tp.Request(true, "shell", nil); err != nil {
		t.Fatal(err)
	}
	_ = tp.Output([]byte("half"))
	// The agent stops here: the session isn't closed.
	open, _ := sp.List()
	f, _ := os.OpenFile(sp.CastPath(open[0].ID), os.O_APPEND|os.O_WRONLY, 0)
	_, _ = f.WriteString(`[1.0, "o", "cut`)
	_ = f.Close()
	// An ended one, a broken one and one naming another are left be.
	ended := SpoolEntry{ID: "done", Kind: KindSSH, StartedAt: start, End: &SpoolEnd{At: start, Reason: EndExit}}
	if err := sp.write(ended); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sp.Dir(), "broken.json"), []byte("{"), 0o600)
	_ = os.WriteFile(filepath.Join(sp.Dir(), "liar.json"), []byte(`{"id":"other"}`), 0o600)
	_ = os.Symlink(filepath.Join(sp.Dir(), "done.json"), filepath.Join(sp.Dir(), "link.json"))
	_ = os.Mkdir(filepath.Join(sp.Dir(), "dir.json"), 0o700)
	clk.Advance(time.Hour)
	if err := sp.Recover(); err != nil {
		t.Fatal(err)
	}
	list, _ := sp.List()
	if len(list) != 2 {
		t.Fatalf("list = %+v", list)
	}
	for _, e := range list {
		if e.ID == "done" {
			continue
		}
		if e.End == nil || e.End.Reason != EndRecordingFailed || !e.End.Incomplete || e.End.Size == 0 {
			t.Errorf("recovered = %+v", e.End)
		}
		b, _ := os.ReadFile(sp.CastPath(e.ID))
		if strings.Contains(string(b), "cut") {
			t.Errorf("cast keeps a broken line: %s", b)
		}
	}
	tp.Close(gateway.EndTarget)
}

func TestSpoolErrors(t *testing.T) {
	t.Parallel()
	if _, err := NewSpool(SpoolOptions{}); err == nil {
		t.Error("a spool with no folder")
	}
	file := filepath.Join(t.TempDir(), "f")
	_ = os.WriteFile(file, nil, 0o600)
	if _, err := NewSpool(SpoolOptions{Dir: filepath.Join(file, "x"), Policy: func() string { return "" }}); err == nil {
		t.Error("a spool under a file")
	}
	sp, err := NewSpool(SpoolOptions{Dir: filepath.Join(t.TempDir(), "s"), Policy: func() string { return PolicyOff }})
	if err != nil {
		t.Fatal(err)
	}
	if err := sp.Remove("nothing"); err == nil {
		t.Error("removed nothing")
	}
	_ = os.RemoveAll(sp.Dir())
	if _, err := sp.List(); err == nil {
		t.Error("listed a missing folder")
	}
	if err := sp.Recover(); err == nil {
		t.Error("recovered a missing folder")
	}
	if sp.used() != 0 {
		t.Error("a missing folder holds bytes")
	}
	if err := sp.write(SpoolEntry{ID: "x"}); err == nil {
		t.Error("wrote to a missing folder")
	}
}
