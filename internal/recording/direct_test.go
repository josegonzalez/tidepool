package recording

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// vmID is a server's agent.
func vmID(id string) pki.Identity { return pki.Identity{Kind: pki.KindVM, ID: id} }

// directLogin is the account of u on its servers.
func directLogin(u auth.User) string { return vms.Login(u.Username, u.UID) }

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestDirectSessionFlow(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutputInput)
	e.clock.Advance(time.Minute)
	d := DirectStart{Ref: "abc123", Kind: KindSSH, Login: directLogin(u), PTY: true, StartedAt: start.Add(30 * time.Second),
		ClientAddr: "203.0.113.9", KeyFingerprint: "SHA256:abc"}
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), d)
	if err != nil {
		t.Fatal(err)
	}
	if s.Path != PathDirect || s.UserID != u.ID || s.TargetID != vm || !s.StartedAt.Equal(d.StartedAt) {
		t.Fatalf("session = %+v", s)
	}
	// The same report again names the same session.
	again, err := e.svc.StartDirect(e.ctx, vmID(vm), d)
	if err != nil || again.ID != s.ID {
		t.Fatalf("again = %+v, %v", again, err)
	}
	cast := []byte(`{"version":2,"width":80,"height":24}` + "\n" + `[0.5, "o", "hi"]` + "\n")
	n, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader(cast[:10]), 10)
	if err != nil || n != 10 {
		t.Fatalf("append = %d, %v", n, err)
	}
	// A wrong offset says where the recording ends.
	var off *OffsetError
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 3, bytes.NewReader(cast), 1); !errors.As(err, &off) || off.Size != 10 ||
		off.Error() == "" {
		t.Fatalf("offset error = %v", err)
	}
	got, _ := e.svc.Get(e.ctx, s.ID)
	if size, err := e.svc.DirectSize(*got.Recording); err != nil || size != 10 {
		t.Fatalf("size = %d, %v", size, err)
	}
	if again, _ := e.svc.StartDirect(e.ctx, vmID(vm), d); again.Recording == nil {
		t.Fatal("the session lost its recording")
	}
	rest := cast[10:]
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 10, bytes.NewReader(rest), int64(len(rest))); err != nil {
		t.Fatal(err)
	}
	exit := 0
	err = e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{EndedAt: start.Add(50 * time.Second), Reason: EndExit, ExitStatus: &exit,
		BytesIn: 3, BytesOut: 2, Recording: &DirectRecording{Size: int64(len(cast)), SHA256: sum(cast)}})
	if err != nil {
		t.Fatal(err)
	}
	got, _ = e.svc.Get(e.ctx, s.ID)
	if got.Live() || got.EndReason != EndExit || got.Recording.State != StateLocal || got.Recording.Incomplete ||
		got.Recording.SHA256 != sum(cast) || got.Recording.Policy != PolicyOutputInput {
		t.Fatalf("ended = %+v %+v", got, got.Recording)
	}
	if size, err := e.svc.DirectSize(*got.Recording); err != nil || size != int64(len(cast)) {
		t.Fatalf("size = %d, %v", size, err)
	}
	if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{Reason: EndExit}); !errors.Is(err, ErrDirectEnded) {
		t.Errorf("second end = %v", err)
	}
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader(nil), 0); !errors.Is(err, ErrDirectEnded) {
		t.Errorf("append after end = %v", err)
	}
	var n2 int
	_ = e.st.DB().QueryRow(`SELECT count(*) FROM audit_events WHERE action IN ('session.start', 'session.end')`).Scan(&n2)
	if n2 != 2 {
		t.Errorf("%d audit entries", n2)
	}
	var details string
	_ = e.st.DB().QueryRow(`SELECT details FROM audit_events WHERE action = 'session.start'`).Scan(&details)
	if !strings.Contains(details, `"key_fingerprint":"SHA256:abc"`) || !strings.Contains(details, `"key_fingerprint_verified":false`) ||
		!strings.Contains(details, `"session":"`+s.ID+`"`) {
		t.Errorf("details = %s", details)
	}
}

// TestDirectStoreFailures fails each write a direct session makes, with
// a trigger, and checks the error comes back.
func TestDirectStoreFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	n := 0
	fail := func(event, table, when string) func() {
		n++
		name := fmt.Sprint("fail", n)
		if _, err := e.st.DB().Exec(fmt.Sprintf(`CREATE TRIGGER %s BEFORE %s ON %s %s BEGIN SELECT RAISE(ABORT, 'broken'); END`,
			name, event, table, when)); err != nil {
			t.Fatal(err)
		}
		return func() { _, _ = e.st.DB().Exec(`DROP TRIGGER ` + name) }
	}
	start := func(ref string) error {
		_, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: ref, Kind: KindSFTP, Login: directLogin(u), Command: "sftp"})
		return err
	}
	for i, tc := range []struct{ event, table string }{{"INSERT", "sessions"}, {"INSERT", "audit_events"}, {"INSERT", "activity_events"}} {
		undo := fail(tc.event, tc.table, "")
		if err := start(fmt.Sprint("s", i)); err == nil {
			t.Errorf("start with %s failing", tc.table)
		}
		undo()
	}
	undo := fail("INSERT", "recordings", "")
	if err := start("rec"); err != nil {
		t.Fatal(err)
	}
	s, _ := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "rec", Kind: KindSFTP, Login: directLogin(u), Command: "sftp"})
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader([]byte("{}\n")), 3); err == nil {
		t.Error("append with recordings failing")
	}
	undo()
	// A piece shorter than it said keeps what arrived.
	if got, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader([]byte("{}\n")), 10); err == nil || got != 3 {
		t.Errorf("short piece = %d, %v", got, err)
	}
	files := []TransferFile{{Path: "/a", Direction: DirUpload, Outcome: OutcomeComplete}}
	for _, tc := range []struct{ event, table, when string }{
		{"UPDATE", "sessions", ""}, {"INSERT", "session_files", ""}, {"UPDATE", "recordings", ""},
		{"INSERT", "audit_events", ""}, {"INSERT", "activity_events", ""},
	} {
		undo := fail(tc.event, tc.table, tc.when)
		if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{Reason: EndExit, Files: files}); err == nil {
			t.Errorf("end with %s %s failing", tc.event, tc.table)
		}
		undo()
	}
	if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{Reason: EndRecordingFailed, Files: files}); err != nil {
		t.Fatal(err)
	}
}

func TestDirectRecordingFailures(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "f1", Kind: KindSSH, Login: directLogin(u)})
	if err != nil {
		t.Fatal(err)
	}
	// The recording's file can't be made.
	e.svc.create = func(string) (File, error) { return nil, os.ErrPermission }
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader([]byte("x")), 1); !errors.Is(err, os.ErrPermission) {
		t.Errorf("create = %v", err)
	}
	// The template's policy can't be read.
	e.mu.Lock()
	e.lookupFn = func(gateway.Target) (TargetInfo, error) { return TargetInfo{}, os.ErrDeadlineExceeded }
	e.mu.Unlock()
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader([]byte("x")), 1); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("lookup = %v", err)
	}
	if _, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "f2", Kind: KindSSH, Login: directLogin(u)}); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("start = %v", err)
	}
}

func TestDirectSessionMismatch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "r1", Kind: KindExec, Login: directLogin(u), Command: "ls"})
	if err != nil {
		t.Fatal(err)
	}
	if !s.StartedAt.Equal(start) {
		t.Errorf("a missing start isn't now: %s", s.StartedAt)
	}
	data := []byte("{\"version\":2}\n[0.1, \"o\", \"x\"]\npartial")
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader(data), int64(len(data))); err != nil {
		t.Fatal(err)
	}
	// The agent says it recorded more than arrived: incomplete, cut to
	// the last whole line. An end in the future is now.
	if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{EndedAt: start.Add(time.Hour), Reason: EndSignal,
		Recording: &DirectRecording{Size: 999, SHA256: "nope"}}); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(e.ctx, s.ID)
	if !got.Recording.Incomplete || got.Recording.Size != int64(len(data)-len("partial")) || !got.EndedAt.Equal(start) {
		t.Fatalf("got = %+v %+v", got, got.Recording)
	}
}

func TestDirectSessionTrust(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u, other := e.user("ada"), e.user("bob")
	vm := e.server(u, "box", PolicyOutput)
	vm2 := e.server(other, "crate", PolicyOutput)
	login := directLogin(u)
	for name, d := range map[string]DirectStart{
		"bad ref":   {Ref: "UPPER", Kind: KindSSH, Login: login},
		"bad kind":  {Ref: "a", Kind: KindWeb, Login: login},
		"bad login": {Ref: "a", Kind: KindSSH, Login: directLogin(other)},
	} {
		if _, err := e.svc.StartDirect(e.ctx, vmID(vm), d); !errors.Is(err, ErrDirectInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.StartDirect(e.ctx, vmID("nosuch"), DirectStart{Ref: "a", Kind: KindSSH, Login: login}); !errors.Is(err, ErrDirectServer) {
		t.Errorf("unknown server: %v", err)
	}
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "a", Kind: KindSSH, Login: login})
	if err != nil {
		t.Fatal(err)
	}
	// Another server's agent can't write it, even with its ref.
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm2), s.ID, 0, bytes.NewReader(nil), 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("other server's append: %v", err)
	}
	if err := e.svc.EndDirect(e.ctx, vmID(vm2), s.ID, DirectEnd{Reason: EndExit}); !errors.Is(err, ErrNotFound) {
		t.Errorf("other server's end: %v", err)
	}
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), "nosuch", 0, bytes.NewReader(nil), 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown session: %v", err)
	}
	// A gateway session of the same server can't be touched.
	if _, err := e.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, started_at)
		VALUES ('gw', 999, 'vm', ?, 'box', ?, 'ssh', 'gateway', ?)`, vm, u.ID, start); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), "gw", 0, bytes.NewReader(nil), 0); !errors.Is(err, ErrNotFound) {
		t.Errorf("gateway session's append: %v", err)
	}
	if err := e.svc.EndDirect(e.ctx, vmID(vm), "gw", DirectEnd{Reason: EndExit}); !errors.Is(err, ErrNotFound) {
		t.Errorf("gateway session's end: %v", err)
	}
	for name, end := range map[string]DirectEnd{
		"reason":   {Reason: gateway.EndGateway},
		"files":    {Reason: EndExit, Files: []TransferFile{{Direction: "sideways", Outcome: OutcomeComplete}}},
		"negative": {Reason: EndExit, BytesIn: -1},
		"too many": {Reason: EndExit, Files: make([]TransferFile, MaxFiles+1)},
		"omitted":  {Reason: EndExit, FilesOmitted: -1},
	} {
		if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, end); !errors.Is(err, ErrDirectInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, strings.NewReader(""), MaxDirectRecording+1); !errors.Is(err, ErrDirectTooLarge) {
		t.Errorf("too large: %v", err)
	}
	// A terminated server takes nothing.
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, vm); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "b", Kind: KindSSH, Login: login}); !errors.Is(err, ErrDirectServer) {
		t.Errorf("terminated: %v", err)
	}
}

func TestDirectSessionPolicyOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOff)
	s, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "x", Kind: KindSFTP, Login: directLogin(u), Command: "sftp"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Transfer != transferSFTP {
		t.Errorf("transfer = %q", s.Transfer)
	}
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader([]byte("x")), 1); !errors.Is(err, ErrDirectNotRecorded) {
		t.Errorf("append under off: %v", err)
	}
	files := []TransferFile{{Path: "/home/ada/a.txt", Direction: DirUpload, Size: 3, Transferred: 3, Outcome: OutcomeComplete}}
	if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{Reason: gateway.EndClient, Files: files, FilesOmitted: 2}); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Files(e.ctx, s.ID)
	if len(got) != 1 || got[0].Path != "/home/ada/a.txt" {
		t.Errorf("files = %+v", got)
	}
}

func TestDirectSessionLimits(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOff)
	if _, err := e.st.DB().Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)
		INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, started_at)
		SELECT 'd' || i, 1000 + i, 'vm', ?, 'box', ?, 'ssh', 'direct', ? FROM n`, MaxDirectOpen, vm, u.ID, start); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "z", Kind: KindSSH, Login: directLogin(u)}); !errors.Is(err, ErrDirectTooMany) {
		t.Errorf("past the limit: %v", err)
	}
	// Recover leaves a live server's direct sessions to its agent, and
	// closes those of a terminated one.
	n, err := e.svc.Recover(e.ctx)
	if err != nil || n != 0 {
		t.Fatalf("recover = %d, %v", n, err)
	}
	if _, err := e.st.DB().Exec(`UPDATE vms SET state = 'terminated' WHERE id = ?`, vm); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.Recover(e.ctx); err != nil || n != MaxDirectOpen {
		t.Fatalf("recover after termination = %d, %v", n, err)
	}
}

func TestDirectRecordingGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	u := e.user("ada")
	vm := e.server(u, "box", PolicyOutput)
	s, _ := e.svc.StartDirect(e.ctx, vmID(vm), DirectStart{Ref: "q", Kind: KindSSH, Login: directLogin(u)})
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 0, bytes.NewReader([]byte("{}\n")), 3); err != nil {
		t.Fatal(err)
	}
	got, _ := e.svc.Get(e.ctx, s.ID)
	path, _ := e.svc.abs(got.Recording.LocalPath)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.DirectSize(*got.Recording); err == nil {
		t.Error("a missing file has a size")
	}
	if _, err := e.svc.AppendDirect(e.ctx, vmID(vm), s.ID, 3, bytes.NewReader([]byte("x")), 1); err == nil {
		t.Error("appended to a missing file")
	}
	if err := e.svc.EndDirect(e.ctx, vmID(vm), s.ID, DirectEnd{Reason: EndExit}); err != nil {
		t.Fatal(err)
	}
	got, _ = e.svc.Get(e.ctx, s.ID)
	if got.Recording.State != StateDeleted || !got.Recording.Incomplete {
		t.Errorf("recording = %+v", got.Recording)
	}
}
