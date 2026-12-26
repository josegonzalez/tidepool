package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/agent/agenttest"
	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/directsession"
	"github.com/josegonzalez/tidepool/internal/recording"
)

func authorizedKey(t *testing.T) (string, string) {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(pub)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))), ssh.FingerprintSHA256(k)
}

// shortDir is a folder for a socket, whose path macOS caps at 104 bytes.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ag")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

type directEnv struct {
	m     *agenttest.Machine
	d     *directSessions
	clk   *clock.Fake
	state string
}

func newDirectEnv(t *testing.T) *directEnv {
	t.Helper()
	e := &directEnv{m: agenttest.New(t), clk: clock.NewFake(time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)), state: t.TempDir()}
	// The account the keys are for, which the account step made.
	e.m.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000::/home/ada:/bin/bash\n")
	e.d = newDirectSessions(HostSystem{Root: e.m.Root, Command: e.m.Run, Kill: e.m.Kill}, e.state, "", filepath.Join(shortDir(t), "s.sock"), e.clk,
		slog.New(slog.DiscardHandler), Backoff{Min: time.Second, Max: time.Minute, Rand: func() float64 { return 0 }})
	return e
}

func plan(login string, uid int, policy gen.AgentBootstrapRecording, port, agentFwd bool, keys ...string) gen.AgentBootstrap {
	p := gen.AgentBootstrap{Account: gen.AgentAccount{Login: login, Uid: uid}, DirectKeys: &keys,
		DirectPortForwarding: &port, DirectAgentForwarding: &agentFwd}
	if policy != "" {
		p.Recording = &policy
	}
	return p
}

func TestDirectApplyWritesKeys(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	k1, _ := authorizedKey(t)
	_ = e.d.apply(plan("ada", 1000, gen.AgentBootstrapRecordingOutputInput, true, true, k1, "not a key", "ssh-ed25519 !!!", k1+" a comment"), "vm-1")
	got := e.m.Read(AuthorizedKeysDir + "/ada")
	want := `restrict,pty,port-forwarding,agent-forwarding,command="/usr/local/bin/tidepool session-record" ` + k1 + "\n"
	if !strings.HasSuffix(got, want) || strings.Count(got, "command=") != 1 {
		t.Errorf("keys = %q", got)
	}
	if c := e.d.config(); c.ServerID != "vm-1" || c.Login != "ada" || c.UID != 1000 || c.Policy != recording.PolicyOutputInput {
		t.Errorf("config = %+v", c)
	}
	// The account logs in with Tidepool's shell.
	if got := e.m.Read("/etc/passwd"); !strings.Contains(got, "ada:x:1000:1000::/home/ada:"+directsession.ShellPath) {
		t.Errorf("passwd = %q", got)
	}
	// The settings, and the keys it allowed, outlive the agent.
	again := newDirectSessions(HostSystem{Root: e.m.Root}, e.state, "/opt/tidepool", "", e.clk, slog.New(slog.DiscardHandler), Backoff{})
	if again.config() != e.d.config() {
		t.Errorf("reloaded %+v", again.config())
	}
	if len(again.allowed) != 1 || len(e.d.allowed) != 1 {
		t.Errorf("allowed %v, was %v", again.allowed, e.d.allowed)
	}
	for fp, opts := range again.allowed {
		if e.d.allowed[fp] != opts {
			t.Errorf("allowed %q %q, was %v", fp, opts, e.d.allowed)
		}
	}
	// An account the account step hasn't made yet gets no keys.
	_ = e.d.apply(plan("bob", 1001, "", false, false, k1), "vm-1")
	if got := e.m.Read(AuthorizedKeysDir + "/bob"); strings.Contains(got, "ssh-") {
		t.Errorf("keys = %q", got)
	}
	// Nor one whose shell can't be set.
	e.m.Write("/etc/passwd", "bob:x:1001:1001::/home/bob:/bin/sh\n")
	e.m.Fail("usermod", errors.New("exit status 1"), "")
	_ = e.d.apply(plan("bob", 1001, "", false, false, k1), "vm-1")
	if got := e.m.Read(AuthorizedKeysDir + "/bob"); strings.Contains(got, "ssh-") {
		t.Errorf("keys = %q", got)
	}
	e.m.Write("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nada:x:1000:1000::/home/ada:"+directsession.ShellPath+"\n")
	// No forwarding, no policy: output, and the same file is left alone.
	_ = e.d.apply(plan("ada", 1000, "", false, false, k1), "vm-1")
	if got := e.m.Read(AuthorizedKeysDir + "/ada"); !strings.Contains(got, `restrict,pty,command=`) {
		t.Errorf("keys = %q", got)
	}
	_ = e.d.apply(plan("ada", 1000, "", false, false, k1), "vm-1")
	if e.d.config().Policy != recording.PolicyOutput {
		t.Errorf("policy = %q", e.d.config().Policy)
	}
	// Logins and paths the agent won't write.
	if _, _, err := e.d.keysFile("../root", nil, nil, false); err == nil {
		t.Error("wrote a bad login")
	}
	e.d.self = `/bin/a "b`
	if _, _, err := e.d.keysFile("ada", nil, nil, false); err == nil {
		t.Error("wrote a path with a quote")
	}
	e.d.self = DefaultExecutable
	_ = e.d.apply(plan("Bad Login", 1000, "", false, false), "vm-1") // logged
}

func TestRevoked(t *testing.T) {
	t.Parallel()
	prev := map[string]string{"a": "restrict,pty,port-forwarding", "b": "restrict,pty"}
	for name, tc := range map[string]struct {
		now  map[string]string
		want bool
	}{
		"same":         {map[string]string{"a": "restrict,pty,port-forwarding", "b": "restrict,pty"}, false},
		"key added":    {map[string]string{"a": "restrict,pty,port-forwarding", "b": "restrict,pty", "c": "restrict"}, false},
		"more allowed": {map[string]string{"a": "restrict,pty,port-forwarding,agent-forwarding", "b": "restrict,pty,agent-forwarding"}, false},
		"key deleted":  {map[string]string{"a": "restrict,pty,port-forwarding"}, true},
		"less allowed": {map[string]string{"a": "restrict,pty", "b": "restrict,pty"}, true},
		"none":         {map[string]string{}, true},
	} {
		if got := revoked(prev, tc.now); got != tc.want {
			t.Errorf("%s: revoked = %v", name, got)
		}
	}
}

// fakeControl answers the agent's direct session requests as the
// control server does.
type fakeControl struct {
	mu    sync.Mutex
	calls []string
	// starts are the sessions reported.
	starts []gen.AgentSessionStart
	cast   []byte
	ends   []gen.AgentSessionEnd
	// fail answers the next request to a path with the prefix.
	fail map[string]error
}

func (f *fakeControl) send(_ context.Context, method, path, ctype string, body []byte, out any) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, method+" "+strings.SplitN(path, "?", 2)[0])
	// As the control server reads no more of a report.
	if len(body) > 2<<20 && !strings.HasPrefix(path, "/agent/recordings/") {
		return &APIError{Status: 413, Code: "payload_too_large"}
	}
	for prefix, err := range f.fail {
		if strings.HasPrefix(path, prefix) {
			delete(f.fail, prefix)
			return err
		}
	}
	var resp any
	switch {
	case path == "/agent/sessions":
		var in gen.AgentSessionStart
		_ = json.Unmarshal(body, &in)
		f.starts = append(f.starts, in)
		resp = gen.AgentSession{Id: "s-1", RecordingSize: int64(len(f.cast))}
	case strings.HasPrefix(path, "/agent/recordings/"):
		f.cast = append(f.cast, body...)
		resp = gen.AgentRecordingSize{Size: int64(len(f.cast))}
	case strings.HasSuffix(path, "/end"):
		var in gen.AgentSessionEnd
		_ = json.Unmarshal(body, &in)
		f.ends = append(f.ends, in)
	}
	if out != nil && resp != nil {
		b, _ := json.Marshal(resp)
		return json.Unmarshal(b, out)
	}
	return nil
}

func TestDirectSessionRecordedAndRevoked(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	k1, fp := authorizedKey(t)
	k2, _ := authorizedKey(t)
	uid := os.Getuid()
	_ = e.d.apply(plan("ada", uid, gen.AgentBootstrapRecordingOutputInput, false, false, k1, k2), "vm-1")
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
	// A direct session, through the wrapper sshd runs.
	inR, inW, _ := os.Pipe()
	outR, outW, _ := os.Pipe()
	_, errW, _ := os.Pipe()
	defer func() { _ = inW.Close(); _ = outR.Close() }()
	auth := filepath.Join(t.TempDir(), "auth")
	_ = os.WriteFile(auth, []byte("publickey "+k1+"\n"), 0o600)
	env := map[string]string{"SSH_ORIGINAL_COMMAND": "echo ready; while read x; do echo got $x; done", "SSH_USER_AUTH": auth}
	done := make(chan int)
	go func() {
		done <- directsession.Wrap(ctx, directsession.WrapOptions{Getenv: func(k string) string { return env[k] },
			Environ: []string{"PATH=/usr/bin:/bin"}, Stdin: inR, Stdout: outW, Stderr: errW, Socket: e.d.socket, Shell: "/bin/sh"})
		_ = outW.Close()
		_ = errW.Close()
	}()
	expectOut := func(want string) {
		t.Helper()
		buf := make([]byte, len(want))
		if _, err := io.ReadFull(outR, buf); err != nil || string(buf) != want {
			t.Fatalf("read %q, %v", buf, err)
		}
	}
	expectOut("ready\n")
	// A key added leaves it running: it still answers.
	k3, _ := authorizedKey(t)
	_ = e.d.apply(plan("ada", uid, gen.AgentBootstrapRecordingOutputInput, false, false, k1, k2, k3), "vm-1")
	_, _ = inW.WriteString("one\n")
	expectOut("got one\n")
	// A key deleted ends it.
	_ = e.d.apply(plan("ada", uid, gen.AgentBootstrapRecordingOutputInput, false, false, k1, k3), "vm-1")
	if code := <-done; code != 1 {
		t.Fatalf("code = %d", code)
	}
	// The spool holds it, ended, until the control server has it.
	var list []recording.SpoolEntry
	for {
		list, _ = e.d.spool.List()
		if len(list) == 1 && list[0].End != nil {
			break
		}
		runtime.Gosched()
	}
	if list[0].KeyFingerprint != fp || list[0].End.Reason != recording.EndAccessRevoked {
		t.Errorf("entry = %+v %+v", list[0], list[0].End)
	}
	fc := &fakeControl{}
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
		t.Fatal(err)
	}
	if len(fc.ends) != 1 || fc.ends[0].Reason != gen.AgentSessionEndReasonAccessRevoked || fc.ends[0].Recording == nil ||
		fc.ends[0].Recording.SizeBytes != int64(len(fc.cast)) || !strings.Contains(string(fc.cast), "ready") {
		t.Errorf("sent %v %+v %q", fc.calls, fc.ends, fc.cast)
	}
	if list, _ := e.d.spool.List(); len(list) != 0 {
		t.Errorf("spool keeps %d", len(list))
	}
	cancel()
	<-ran
}

func spoolEntry(t *testing.T, d *directSessions, id string, cast string, end *recording.SpoolEnd) {
	t.Helper()
	dir := filepath.Join(d.stateDir, spoolDirName)
	e := recording.SpoolEntry{ID: id, Kind: recording.KindExec, Login: "ada", StartedAt: time.Now().UTC(), Command: "ls",
		Recorded: cast != "", End: end}
	b, _ := json.Marshal(e)
	if err := os.WriteFile(filepath.Join(dir, id+".json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if cast != "" {
		if err := os.WriteFile(filepath.Join(dir, id+".cast"), []byte(cast), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDirectUploadRetries(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	ended := &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit, Size: 6, SHA256: "x",
		Files: []recording.TransferFile{{Path: "/a", Direction: recording.DirUpload, Size: 1, Transferred: 1, Outcome: recording.OutcomeComplete}}}
	spoolEntry(t, e.d, "aaa", "{}\nxy\n", ended)
	ctx := context.Background()

	// The control server can't be reached: nothing is lost.
	fc := &fakeControl{fail: map[string]error{"/agent/sessions": errors.New("down")}}
	if _, err := e.d.uploadOnce(ctx, fc.send); err == nil {
		t.Fatal("no error")
	}
	// Rate limited mid-recording: it says how long to wait.
	fc.fail = map[string]error{"/agent/recordings/": &APIError{Status: 429, Code: "rate_limited", RetryAfter: 3 * time.Second}}
	if wait, err := e.d.uploadOnce(ctx, fc.send); err == nil || wait != 3*time.Second {
		t.Fatalf("wait = %s, %v", wait, err)
	}
	// Until then it sends reports alone.
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil || len(fc.cast) != 0 || len(fc.ends) != 0 {
		t.Fatalf("before it may: %v, sent %q", err, fc.cast)
	}
	e.clk.Advance(3 * time.Second)
	// The copies disagree: the agent asks again where to go on from.
	fc.fail = map[string]error{"/agent/recordings/": &APIError{Status: 409, Code: "offset_mismatch"}}
	if _, err := e.d.uploadOnce(ctx, fc.send); err == nil {
		t.Fatal("no error")
	}
	// An end that fails stays spooled.
	fc.fail = map[string]error{"/agent/sessions/s-1/end": errors.New("down")}
	if _, err := e.d.uploadOnce(ctx, fc.send); err == nil {
		t.Fatal("no error")
	}
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
		t.Fatal(err)
	}
	if string(fc.cast) != "{}\nxy\n" || len(fc.ends) != 1 || fc.ends[0].Files == nil || len(*fc.ends[0].Files) != 1 {
		t.Errorf("cast %q ends %+v", fc.cast, fc.ends)
	}
}

// TestDirectUploadOfACutCommand: a session whose command was cut is
// reported with its length and its transfer, and without them to a control server that was
// rolled back and refuses the fields, instead of being dropped.
func TestDirectUploadOfACutCommand(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		fail map[string]error
		want *int64
	}{
		"taken":       {nil, new(int64(5000))},
		"rolled back": {map[string]error{"/agent/sessions": &APIError{Status: 400, Code: "bad_request"}}, nil},
	} {
		e := newDirectEnv(t)
		if err := e.d.openSpool(); err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(recording.SpoolEntry{ID: "cut", Kind: recording.KindExec, Login: "ada", StartedAt: time.Now().UTC(),
			Command: "scp -v", CommandBytes: 5000, Transfer: "scp", End: &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit}})
		if err := os.WriteFile(filepath.Join(e.d.stateDir, spoolDirName, "cut.json"), b, 0o600); err != nil {
			t.Fatal(err)
		}
		fc := &fakeControl{fail: tc.fail}
		if _, err := e.d.uploadOnce(t.Context(), fc.send); err != nil {
			t.Fatal(err)
		}
		if len(fc.starts) != 1 || len(fc.ends) != 1 || *fc.starts[0].Command != "scp -v" ||
			(fc.starts[0].Transfer == nil) != (tc.want == nil) || tc.want != nil && *fc.starts[0].Transfer != "scp" ||
			(fc.starts[0].CommandBytes == nil) != (tc.want == nil) || tc.want != nil && *fc.starts[0].CommandBytes != *tc.want {
			t.Errorf("%s: starts %+v, %d ends", name, fc.starts, len(fc.ends))
		}
	}
}

func TestDirectUploadRefusals(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	end := &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit}
	// A session the control server won't take is dropped.
	spoolEntry(t, e.d, "bad", "", end)
	fc := &fakeControl{fail: map[string]error{"/agent/sessions": &APIError{Status: 400, Code: "bad_request"}}}
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
		t.Fatal(err)
	}
	// A recording it takes no more of ends incomplete.
	for code, status := range map[string]int{"recording_too_large": 413, "unknown_session": 404} {
		spoolEntry(t, e.d, "big", "{}\n", end)
		fc = &fakeControl{fail: map[string]error{"/agent/recordings/": &APIError{Status: status, Code: code}}}
		if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
			t.Fatal(err)
		}
		if len(fc.ends) != 1 || !fc.ends[0].Recording.Incomplete {
			t.Errorf("%s: ends %+v", code, fc.ends)
		}
	}
	// An end the control server already has drops the session too.
	spoolEntry(t, e.d, "dup", "", end)
	fc = &fakeControl{fail: map[string]error{"/agent/sessions/s-1/end": &APIError{Status: 409, Code: "session_ended"}}}
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
		t.Fatal(err)
	}
	// A recording whose file is gone.
	spoolEntry(t, e.d, "gone", "{}\n", end)
	_ = os.Remove(e.d.spool.CastPath("gone"))
	fc = &fakeControl{}
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.d.spool.List(); len(list) != 0 {
		t.Errorf("spool keeps %+v", list)
	}
	// A session still open is started and left.
	spoolEntry(t, e.d, "open", "{}\n", nil)
	if _, err := e.d.uploadOnce(ctx, fc.send); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.d.spool.List(); len(list) != 1 {
		t.Errorf("spool keeps %+v", list)
	}
}

// TestDirectUploadOfManyFiles: what one user's session says of its files keeps
// neither its own end nor another user's session from the control server.
func TestDirectUploadOfManyFiles(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	files := make([]recording.TransferFile, recording.MaxFiles)
	for i := range files {
		// Each byte takes six in JSON.
		files[i] = recording.TransferFile{Path: strings.Repeat("<", 1024), Direction: recording.DirDownload, Outcome: recording.OutcomeComplete}
	}
	many := &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit, Files: files, FilesOmitted: 5}
	spoolEntry(t, e.d, "aaa", "", many)
	spoolEntry(t, e.d, "bbb", "", &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit})
	fc := &fakeControl{}
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err != nil {
		t.Fatal(err)
	}
	if len(fc.starts) != 2 || len(fc.ends) != 2 || fc.ends[0].Files == nil {
		t.Fatalf("sent %d starts and %d ends", len(fc.starts), len(fc.ends))
	}
	kept, omitted := len(*fc.ends[0].Files), *fc.ends[0].FilesOmitted
	if kept < 300 || kept+omitted != len(files)+5 {
		t.Errorf("sent %d files, %d omitted", kept, omitted)
	}
	// A control server that takes even less gets the end without files.
	spoolEntry(t, e.d, "aaa", "", many)
	fc = &fakeControl{fail: map[string]error{"/agent/sessions/s-1/end": &APIError{Status: 413, Code: "payload_too_large"}}}
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err != nil {
		t.Fatal(err)
	}
	if len(fc.ends) != 1 || len(*fc.ends[0].Files) != 0 || *fc.ends[0].FilesOmitted != len(files)+5 {
		t.Errorf("without files: %+v", fc.ends)
	}
	// And one that takes no start drops the session.
	spoolEntry(t, e.d, "aaa", "", many)
	fc = &fakeControl{fail: map[string]error{"/agent/sessions": &APIError{Status: 413, Code: "payload_too_large"}}}
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err != nil {
		t.Fatal(err)
	}
	if list, _ := e.d.spool.List(); len(list) != 0 {
		t.Errorf("the spool keeps %d", len(list))
	}
}

// TestDirectUploadGoesOn: a session that can't be sent keeps the others from
// being sent only when none can.
func TestDirectUploadGoesOn(t *testing.T) {
	t.Parallel()
	end := &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit}
	for name, tc := range map[string]struct {
		err  error
		ends int
		wait time.Duration
	}{
		"one that fails there":  {&APIError{Status: 500, Code: "internal_error"}, 1, uploadEvery},
		"too many open":         {&APIError{Status: 429, Code: "too_many_sessions", RetryAfter: time.Minute}, 0, uploadEvery},
		"asked too often":       {&APIError{Status: 429, Code: "rate_limited", RetryAfter: time.Second}, 0, time.Second},
		"no control server":     {errors.New("down"), 0, 0},
		"an agent of no server": {&APIError{Status: 403, Code: "not_a_server"}, 0, 0},
	} {
		e := newDirectEnv(t)
		if err := e.d.openSpool(); err != nil {
			t.Fatal(err)
		}
		spoolEntry(t, e.d, "aaa", "", end)
		spoolEntry(t, e.d, "bbb", "", end)
		fc := &fakeControl{fail: map[string]error{"/agent/sessions": tc.err}}
		wait, err := e.d.uploadOnce(t.Context(), fc.send)
		if err == nil || len(fc.ends) != tc.ends || wait != tc.wait {
			t.Errorf("%s: %d ends, wait %s, %v", name, len(fc.ends), wait, err)
		}
	}
	// The end of one that was started still makes room.
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	spoolEntry(t, e.d, "aaa", "", end)
	spoolEntry(t, e.d, "bbb", "", end)
	e.d.sent["bbb"] = &sentState{id: "s-2"}
	fc := &fakeControl{fail: map[string]error{"/agent/sessions": &APIError{Status: 429, Code: "too_many_sessions"}}}
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err == nil || len(fc.ends) != 1 {
		t.Errorf("too many open: %d ends, %v", len(fc.ends), err)
	}
	// A recording that can't be read.
	e = newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	spoolEntry(t, e.d, "aaa", "{}\n", end)
	if err := os.Remove(e.d.spool.CastPath("aaa")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(e.d.spool.CastPath("aaa"), 0o700); err != nil {
		t.Fatal(err)
	}
	spoolEntry(t, e.d, "bbb", "", end)
	fc = &fakeControl{}
	if _, err := e.d.uploadOnce(t.Context(), fc.send); err == nil || len(fc.ends) != 1 {
		t.Errorf("a recording that can't be read: %d ends, %v", len(fc.ends), err)
	}
}

// TestDirectUploadTakesTurns: one user's many sessions and long recordings
// don't keep another's from being reported.
func TestDirectUploadTakesTurns(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC()
	put := func(id, login string, after int, cast string) {
		t.Helper()
		b, _ := json.Marshal(recording.SpoolEntry{ID: id, Kind: recording.KindExec, Login: login, Command: id, Recorded: cast != "",
			StartedAt: at.Add(time.Duration(after) * time.Second), End: &recording.SpoolEnd{At: at, Reason: recording.EndExit}})
		for name, text := range map[string]string{id + ".json": string(b), id + ".cast": cast} {
			if text == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(e.d.stateDir, spoolDirName, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	long := strings.Repeat("x", 2*maxPiece+1)
	put("a1", "ada", 0, long)
	put("a2", "ada", 1, "")
	put("a3", "ada", 2, "")
	put("b1", "bob", 3, "")
	put("b2", "bob", 4, "short")
	// Each session has an id and a recording of its own there.
	var did []string
	got := map[string]int64{}
	limited := false
	send := func(_ context.Context, _, path, _ string, body []byte, out any) error {
		var resp any
		switch id, _, _ := strings.Cut(strings.TrimPrefix(path, "/agent/recordings/"), "?"); {
		case path == "/agent/sessions":
			var in gen.AgentSessionStart
			_ = json.Unmarshal(body, &in)
			did = append(did, "start "+in.Ref)
			resp = gen.AgentSession{Id: in.Ref}
		case strings.HasSuffix(path, "/end"):
			did = append(did, "end "+strings.TrimSuffix(strings.TrimPrefix(path, "/agent/sessions/"), "/end"))
			return nil
		case limited:
			return &APIError{Status: 429, Code: "rate_limited", RetryAfter: 2 * time.Second}
		default:
			did = append(did, "piece "+id)
			got[id] += int64(len(body))
			resp = gen.AgentRecordingSize{Size: got[id]}
		}
		b, _ := json.Marshal(resp)
		return json.Unmarshal(b, out)
	}
	if _, err := e.d.uploadOnce(t.Context(), send); err != nil {
		t.Fatal(err)
	}
	want := "start a1, start b1, start a2, start b2, start a3, end b1, end a2, end a3, piece a1, piece b2, end b2, piece a1, piece a1, end a1"
	if s := strings.Join(did, ", "); s != want {
		t.Errorf("sent %s\nwant %s", s, want)
	}
	// While it takes no recordings it still gets the reports.
	limited, did = true, nil
	put("a4", "ada", 5, "more")
	if wait, err := e.d.uploadOnce(t.Context(), send); err == nil || wait != 2*time.Second {
		t.Errorf("limited: wait %s, %v", wait, err)
	}
	put("b3", "bob", 6, "")
	if _, err := e.d.uploadOnce(t.Context(), send); err != nil {
		t.Error(err)
	}
	if s := strings.Join(did, ", "); s != "start a4, start b3, end b3" {
		t.Errorf("limited, sent %s", s)
	}
	limited, did = false, nil
	e.clk.Advance(2 * time.Second)
	if _, err := e.d.uploadOnce(t.Context(), send); err != nil || strings.Join(did, ", ") != "piece a4, end a4" {
		t.Errorf("after: sent %s, %v", did, err)
	}
}

// TestDirectUploadFailureWaits: a report that failed is sent again soon, also
// while another login's long recording is being sent slowly.
func TestDirectUploadFailureWaits(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	end := &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit}
	spoolEntry(t, e.d, "aaa", strings.Repeat("x", 20*maxPiece), end)
	e.d.sent["aaa"] = &sentState{id: "s-1"}
	spoolEntry(t, e.d, "bbb", "", end)
	starts, pieces := 0, 0
	send := func(_ context.Context, _, path, _ string, body []byte, out any) error {
		var resp any
		switch {
		case path == "/agent/sessions":
			if starts++; starts == 1 {
				return &APIError{Status: 500, Code: "internal_error"}
			}
			resp = gen.AgentSession{Id: "s-2"}
		case strings.HasSuffix(path, "/end"):
			return nil
		default:
			pieces++
			e.clk.Advance(2 * time.Second)
			resp = gen.AgentRecordingSize{Size: int64(pieces) * maxPiece}
		}
		b, _ := json.Marshal(resp)
		return json.Unmarshal(b, out)
	}
	if wait, err := e.d.uploadOnce(t.Context(), send); err == nil || wait != uploadEvery || starts != 1 || pieces != 3 {
		t.Errorf("the first round: %d starts, %d pieces, wait %s, %v", starts, pieces, wait, err)
	}
	if _, err := e.d.uploadOnce(t.Context(), send); err != nil || starts != 2 || pieces != 20 {
		t.Errorf("the second: %d starts, %d pieces, %v", starts, pieces, err)
	}
}

func TestDirectUploadLoop(t *testing.T) {
	t.Parallel()
	e := newDirectEnv(t)
	ctx, cancel := context.WithCancel(context.Background())
	fc := &fakeControl{fail: map[string]error{"/agent/sessions": errors.New("down")}}
	done := make(chan struct{})
	go func() { e.d.upload(ctx, fc.send); close(done) }()
	if err := e.d.openSpool(); err != nil {
		t.Fatal(err)
	}
	spoolEntry(t, e.d, "one", "", &recording.SpoolEnd{At: time.Now().UTC(), Reason: recording.EndExit})
	e.d.changed()
	// The first try fails: it waits out the backoff, then sends.
	if err := e.clk.BlockUntil(ctx, 2); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(time.Second)
	for {
		if list, _ := e.d.spool.List(); len(list) == 0 {
			break
		}
		e.clk.Advance(uploadEvery)
	}
	cancel()
	<-done
	// Without a spool it waits only for its end.
	idle := newDirectEnv(t)
	ctx, cancel = context.WithCancel(context.Background())
	cancel()
	idle.d.upload(ctx, fc.send)
}
