package recording

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// openSession writes a session row left open, with a recording at rel
// when rel isn't empty.
func (e *env) openSession(id, userID, targetID, rel string) {
	e.t.Helper()
	if _, err := e.st.DB().Exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, kind, path, started_at)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), 'vm', ?, 'dev', ?, 'ssh', 'gateway', ?)`,
		id, targetID, userID, start.Add(-time.Hour)); err != nil {
		e.t.Fatal(err)
	}
	if rel != "" {
		if _, err := e.st.DB().Exec(`INSERT INTO recordings (id, session_id, policy, state, local_path) VALUES (?, ?, 'output',
			'recording', ?)`, "r-"+id, id, rel); err != nil {
			e.t.Fatal(err)
		}
	}
}

func TestRecoverClosesWhatWasLeftOpen(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	id := e.server(ana, "dev", PolicyOutput)
	rel := filepath.Join(Dir, "2026", "12", "18", "r-a.cast")
	abs := filepath.Join(e.dir, rel)
	_ = os.MkdirAll(filepath.Dir(abs), 0o700)
	whole := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1, \"o\", \"hi\"]\n"
	if err := os.WriteFile(abs, []byte(whole+`[0.2, "o", "cut of`), 0o600); err != nil {
		t.Fatal(err)
	}
	written := start.Add(-30 * time.Minute)
	_ = os.Chtimes(abs, written, written)
	e.openSession("a", ana.ID, id, rel)
	e.openSession("b", ana.ID, id, filepath.Join(Dir, "2026", "12", "18", "r-b.cast")) // its file is gone
	e.openSession("c", ana.ID, id, "")

	n, err := e.svc.Recover(e.ctx)
	if err != nil || n != 3 {
		t.Fatalf("Recover = %d, %v", n, err)
	}
	a := e.session("a")
	if a.EndReason != EndServerRestart || !a.EndedAt.Equal(written) {
		t.Errorf("a ended %q at %v", a.EndReason, a.EndedAt)
	}
	sum := sha256.Sum256([]byte(whole))
	if r := a.Recording; r.State != StateLocal || !r.Incomplete || r.Size != int64(len(whole)) || r.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("a recording %+v", r)
	}
	if b, _ := os.ReadFile(abs); string(b) != whole {
		t.Errorf("file %q", b)
	}
	b := e.session("b")
	if b.Recording.State != StateDeleted || b.Recording.LocalPath != "" || !b.EndedAt.Equal(start) {
		t.Errorf("b = %+v %+v", b, b.Recording)
	}
	if c := e.session("c"); c.EndReason != EndServerRestart || c.Recording != nil {
		t.Errorf("c = %+v", c)
	}
	if got := e.audited(); !slices.Equal(got, []string{"session.end success", "session.end success", "session.end success"}) {
		t.Errorf("audited %q", got)
	}
	if _, err := e.svc.OpenFile(*b.Recording); !errors.Is(err, ErrNotReady) {
		t.Errorf("OpenFile of a deleted recording = %v", err)
	}
	f, err := e.svc.OpenFile(*a.Recording)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(f)
	_ = f.Close()
	if string(got) != whole {
		t.Errorf("OpenFile read %q", got)
	}
	if n, err := e.svc.Recover(e.ctx); err != nil || n != 0 {
		t.Errorf("second Recover = %d, %v", n, err)
	}
}

func TestRecoverFailures(t *testing.T) {
	t.Parallel()
	// A recording Recover can't repair is logged and marked incomplete,
	// and the others are still closed: a path outside the recordings
	// folder, a folder where the file should be, and a symbolic link.
	e2 := newEnv(t)
	bo := e2.user("bo")
	e2.openSession("a", bo.ID, "vm-x", "../outside.cast")
	rel := filepath.Join(Dir, "d.cast")
	_ = os.MkdirAll(filepath.Join(e2.dir, rel), 0o700)
	e2.openSession("d", bo.ID, "vm-x", rel)
	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(Dir, "l.cast")
	if err := os.Symlink(target, filepath.Join(e2.dir, link)); err != nil {
		t.Fatal(err)
	}
	e2.openSession("l", bo.ID, "vm-x", link)
	if n, err := e2.svc.Recover(e2.ctx); err != nil || n != 3 {
		t.Errorf("Recover = %d, %v", n, err)
	}
	for _, id := range []string{"a", "d", "l"} {
		sess := e2.session(id)
		if sess.EndReason != EndServerRestart || sess.Recording.State != StateLocal || !sess.Recording.Incomplete {
			t.Errorf("%s: %+v, recording %+v", id, sess, sess.Recording)
		}
	}
	if !strings.Contains(e2.logs.String(), "repairing a recording left open") {
		t.Errorf("logs %s", e2.logs.String())
	}
	if b, _ := os.ReadFile(target); string(b) != "{}\n" {
		t.Errorf("the link's target was changed: %q", b)
	}
	_ = e2.st.Close()
	if _, err := e2.svc.Recover(e2.ctx); err == nil {
		t.Error("Recover on a closed store succeeded")
	}
}

func TestListAndGet(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana, bo := e.user("ana"), e.user("bo")
	dev := e.server(ana, "dev", PolicyOutput)
	e.server(bo, "box", PolicyOff)
	runCmd(t, e.dial(ana, "dev"), "echo 1")
	runCmd(t, e.dial(bo, "box"), "echo 2")
	// Bo on ana's server, as sharing will allow.
	runCmd(t, e.dial(bo, "dev"), "echo 3")
	e.waitEnded(3)

	cmds := func(f Filter) []string {
		t.Helper()
		list, err := e.svc.List(e.ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, s := range list {
			out = append(out, s.Command)
		}
		return out
	}
	if got := cmds(Filter{}); !slices.Equal(got, []string{"echo 3", "echo 2", "echo 1"}) {
		t.Errorf("all = %q", got)
	}
	if got := cmds(Filter{VisibleTo: ana.ID}); !slices.Equal(got, []string{"echo 3", "echo 1"}) {
		t.Errorf("ana sees %q", got)
	}
	if got := cmds(Filter{VisibleTo: bo.ID}); !slices.Equal(got, []string{"echo 3", "echo 2"}) {
		t.Errorf("bo sees %q", got)
	}
	// With ana's server shared with bo, bo sees every session on it.
	if got := cmds(Filter{VisibleTo: bo.ID, SharedTargets: []string{dev, "vm-other"}}); !slices.Equal(got, []string{"echo 3", "echo 2", "echo 1"}) {
		t.Errorf("bo sees %q with dev shared", got)
	}
	if got := cmds(Filter{TargetKind: "vm", TargetID: dev, UserID: ana.ID}); !slices.Equal(got, []string{"echo 1"}) {
		t.Errorf("ana on dev = %q", got)
	}
	if got := cmds(Filter{TargetIDs: []string{"vm-box"}}); !slices.Equal(got, []string{"echo 2"}) {
		t.Errorf("box = %q", got)
	}
	list, _ := e.svc.List(e.ctx, Filter{Limit: 1})
	if got := cmds(Filter{Before: list[0].Seq, Limit: 1}); !slices.Equal(got, []string{"echo 2"}) {
		t.Errorf("second page = %q", got)
	}
	first := list[0]
	if first.Recording == nil {
		t.Fatal("no recording")
	}
	got, err := e.svc.ByRecording(e.ctx, first.Recording.ID)
	if err != nil || got.ID != first.ID {
		t.Errorf("ByRecording = %+v, %v", got, err)
	}
	if _, err := e.svc.Get(e.ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get = %v", err)
	}
	if _, err := e.svc.OpenFile(Recording{State: StateRecording, LocalPath: "x"}); !errors.Is(err, ErrNotReady) {
		t.Errorf("OpenFile while recording = %v", err)
	}
	gone := *first.Recording
	_ = os.Remove(filepath.Join(e.dir, gone.LocalPath))
	if _, err := e.svc.OpenFile(gone); !errors.Is(err, ErrNotReady) {
		t.Errorf("OpenFile of a missing file = %v", err)
	}
	_ = e.st.Close()
	if _, err := e.svc.List(e.ctx, Filter{}); err == nil {
		t.Error("List on a closed store succeeded")
	}
	if _, err := e.svc.Recover(e.ctx); err == nil {
		t.Error("Recover on a closed store succeeded")
	}
}

// Recover removes recording files no row names once they are older than
// OrphanGrace, and keeps newer ones and the ones rows name.
func TestRecoverSweepsOrphans(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ana := e.user("ana")
	e.server(ana, "dev", PolicyOutput)
	runCmd(t, e.dial(ana, "dev"), "echo hi")
	kept := e.session(e.waitEnded(1)[0]).Recording
	dir := filepath.Join(e.dir, Dir, "2026", "12", "17")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, young, other := filepath.Join(dir, "old.cast"), filepath.Join(dir, "young.cast"), filepath.Join(dir, "notes.txt")
	for _, p := range []string{old, young, other} {
		if err := os.WriteFile(p, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// The fake clock is the server's now; file times are set from it.
	past := e.clock.Now().Add(-OrphanGrace - time.Minute)
	_ = os.Chtimes(old, past, past)
	_ = os.Chtimes(filepath.Join(e.dir, kept.LocalPath), past, past)
	_ = os.Chtimes(young, e.clock.Now(), e.clock.Now())
	_ = os.Chtimes(other, past, past)
	if _, err := e.svc.Recover(e.ctx); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{old: false, young: true, other: true, filepath.Join(e.dir, kept.LocalPath): true} {
		if _, err := os.Stat(p); (err == nil) != want {
			t.Errorf("%s exists = %v, want %v", p, err == nil, want)
		}
	}

	// A recordings folder that is a file is logged, and Recover goes on.
	e2 := newEnv(t)
	if err := os.WriteFile(filepath.Join(e2.dir, Dir), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e2.svc.Recover(e2.ctx); err != nil {
		t.Errorf("Recover = %v", err)
	}
	if !strings.Contains(e2.logs.String(), "sweeping recording files") {
		t.Errorf("logs %s", e2.logs.String())
	}

	// So is a folder it can't read, except as root, who reads anywhere.
	if os.Geteuid() == 0 {
		return
	}
	e3 := newEnv(t)
	locked := filepath.Join(e3.dir, Dir, "locked")
	if err := os.MkdirAll(locked, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(locked, 0)
	defer func() { _ = os.Chmod(locked, 0o700) }()
	if _, err := e3.svc.Recover(e3.ctx); err != nil {
		t.Errorf("Recover = %v", err)
	}
	if !strings.Contains(e3.logs.String(), "sweeping recording files") {
		t.Errorf("logs %s", e3.logs.String())
	}
}
