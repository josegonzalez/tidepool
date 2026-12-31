package ui

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

// addSession adds a session of user (a user id) on the server, started
// at vmstest.Start. ended leaves it running when zero; state, when not
// empty, gives it a recording in that state.
func (s *vmSite) addSession(id, user, serverID string, ended time.Duration, state string, incomplete bool) {
	s.t.Helper()
	exec := func(q string, args ...any) {
		s.t.Helper()
		if _, err := s.Store.DB().Exec(q, args...); err != nil {
			s.t.Fatal(err)
		}
	}
	var end any
	reason, status := any(nil), any(nil)
	if ended > 0 {
		end, reason, status = vmstest.Start.Add(ended), recording.EndExit, 3
	}
	exec(`INSERT INTO sessions (id, seq, target_kind, target_id, target_name, user_id, login, kind, path, command, pty, started_at,
		ended_at, end_reason, exit_status, bytes_in, bytes_out)
		VALUES (?, (SELECT coalesce(max(seq), 0) + 1 FROM sessions), 'vm', ?, 'brave-otter', ?, 'dev', 'ssh', 'gateway', '', 1, ?,
		?, ?, ?, 0, 0)`, id, serverID, user, vmstest.Start, end, reason, status)
	if state == "" {
		return
	}
	rel := filepath.Join(recording.Dir, id+".cast")
	if err := os.MkdirAll(filepath.Join(s.dataDir, recording.Dir), 0o700); err != nil {
		s.t.Fatal(err)
	}
	body := "{\"version\":2,\"width\":80,\"height\":24}\n[0.1, \"o\", \"hi\"]\n"
	if err := os.WriteFile(filepath.Join(s.dataDir, rel), []byte(body), 0o600); err != nil {
		s.t.Fatal(err)
	}
	exec(`INSERT INTO recordings (id, session_id, policy, state, local_path, size_bytes, incomplete)
		VALUES (?, ?, 'output_input', ?, ?, ?, ?)`, "r-"+id, id, state, rel, 2500, incomplete)
}

func TestServerPageSessions(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	page := "/vms/" + v.ID
	w := s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `<h2 id="sessions-heading">Sessions</h2>`, `data-empty="sessions"`)

	s.addSession("s1", vmstest.Bob, v.ID, time.Minute+2*time.Second, recording.StateLocal, false)
	s.addSession("s2", vmstest.Ada, v.ID, 0, recording.StateRecording, false)
	s.addSession("s3", vmstest.Bob, v.ID, time.Second, "", false)
	s.addSession("s4", vmstest.Bob, v.ID, time.Second, recording.StateLocal, true)
	s.Clock.Advance(time.Hour)
	w = s.send(http.MethodGet, page, nil)
	expectPage(t, w, http.StatusOK, `<tr role="row" data-session="s1">`, `href="/sessions/s1">Play`, "1m2s",
		`<span class="session-live">live</span> 1h0m`, `href="/sessions/s3">Details`, "not recorded", "output&#43;input",
		"(incomplete)", `data-local="seconds"`)
	lacks(t, w, `data-empty="sessions"`, "Command cut")

	// A command that was cut says so wherever it is shown.
	if _, err := s.Store.DB().Exec(`UPDATE sessions SET command = 'true;', command_bytes = 5000 WHERE id = 's1'`); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{page, "/sessions", "/sessions/s1"} {
		expectPage(t, s.send(http.MethodGet, p, nil), http.StatusOK, "Command cut: only its start was kept, of 5000 bytes in all", "true;")
	}

	// A broken store fails the page.
	if _, err := s.Store.DB().Exec(`DROP TABLE recordings`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, page, nil), http.StatusInternalServerError, "could not be rendered")
}

func TestSessionPage(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	s.addSession("s1", vmstest.Bob, v.ID, time.Minute, recording.StateLocal, true)
	s.addSession("s2", vmstest.Bob, v.ID, 0, recording.StateRecording, false)
	s.addSession("s3", vmstest.Bob, v.ID, time.Second, "", false)
	s.addSession("s4", vmstest.Bob, v.ID, time.Second, recording.StateDeleted, false)
	other := s.create("ada", "calm-heron")
	s.addSession("s5", vmstest.Ada, other.ID, time.Second, "", false)

	w := s.send(http.MethodGet, "/sessions/s1", nil)
	expectPage(t, w, http.StatusOK, "<title>bob on brave-otter · Tidepool</title>",
		`<h1 id="session-heading">bob on <a href="/vms/`+v.ID+`">brave-otter</a></h1>`, "ssh via gateway", "· 1m0s",
		"recording output&#43;input (incomplete)", "exited 3", `href="/api/recordings/r-s1.cast" download>Download .cast</a>`, "2.4 KiB",
		`data-cast="/api/recordings/r-s1.cast"`, "vendor/asciinema-player.min.", "vendor/asciinema-player.",
		`<p class="session-incomplete" role="note">The recording may not hold the end of the session.</p>`,
		"<code>tidepool recordings play r-s1</code>")
	if got := w.Header().Get("Content-Security-Policy"); got != PlayerContentSecurityPolicy {
		t.Errorf("policy %q", got)
	}

	w = s.send(http.MethodGet, "/sessions/s2", nil)
	expectPage(t, w, http.StatusOK, `<span class="session-live">live</span>`, "still running")
	lacks(t, w, "asciinema-player.min", "Download .cast")
	expectPage(t, s.send(http.MethodGet, "/sessions/s3", nil), http.StatusOK, "wasn&#39;t recorded", "recording not recorded")
	expectPage(t, s.send(http.MethodGet, "/sessions/s4", nil), http.StatusOK, "deleted under its retention")

	// Another developer's session on another server, or one that isn't
	// there, is missing; an admin sees it.
	expectPage(t, s.send(http.MethodGet, "/sessions/s5", nil), http.StatusNotFound, "No such session")
	expectPage(t, s.send(http.MethodGet, "/sessions/nope", nil), http.StatusNotFound, "No such session")
	expectPage(t, s.send(http.MethodGet, "/sessions/s5", nil, "X-Test-User", "ada"), http.StatusOK, "ada on")

	if _, err := s.Store.DB().Exec(`DROP TABLE recordings`); err != nil {
		t.Fatal(err)
	}
	expectPage(t, s.send(http.MethodGet, "/sessions/s1", nil), http.StatusInternalServerError, "could not be rendered")
}

// A file transfer's page lists its files in place of the player, or
// below it when it was recorded.
func TestSessionPageFiles(t *testing.T) {
	t.Parallel()
	s := newVMSite(t)
	v := s.create("bob", "brave-otter")
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := s.Store.DB().Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	for id, proto := range map[string]string{"t1": "sftp", "t2": "scp", "t3": "scp", "t4": "rsync", "t5": "sftp"} {
		ended, state := time.Second, ""
		switch id {
		case "t3":
			ended = 0
		case "t5":
			state = recording.StateLocal
		}
		s.addSession(id, vmstest.Bob, v.ID, ended, state, false)
		exec(`UPDATE sessions SET kind = 'sftp', transfer = ? WHERE id = ?`, proto, id)
	}
	exec(`UPDATE sessions SET files_incomplete = 1, files_omitted = 12 WHERE id = 't1'`)
	exec(`INSERT INTO session_files (session_id, seq, path, direction, size_bytes, transferred_bytes, outcome, error) VALUES
		('t1', 1, '/srv/app/config.yml', 'upload', 2048, 2048, 'complete', NULL),
		('t1', 2, '/srv/app/big.tar', 'download', 10485760, 4194304, 'partial', NULL),
		('t1', 3, '/etc/shadow', 'download', 0, 0, 'failed', 'Permission denied'),
		('t5', 1, '/x', 'upload', 1, 1, 'complete', NULL)`)

	w := s.send(http.MethodGet, "/sessions/t1", nil)
	expectPage(t, w, http.StatusOK, `<h2 id="files-heading">Files</h2>`, `data-transfer="sftp"`, "kept as metadata only",
		"The file list is incomplete", `<td role="cell" data-label="Path" class="mono wrap as-sent">/srv/app/config.yml</td>`, "2 KiB",
		"4 MiB of 10 MiB", `<span class="file-outcome file-partial">partial</span>`,
		`<span class="file-outcome file-failed">failed</span><span class="file-error muted small as-sent">Permission denied</span>`,
		"and 12 more files, not listed")
	lacks(t, w, "session-player-card", "asciinema-player.min")
	expectPage(t, s.send(http.MethodGet, "/sessions/t2", nil), http.StatusOK, `data-empty="files"`, "No files were opened.")
	expectPage(t, s.send(http.MethodGet, "/sessions/t3", nil), http.StatusOK, "listed once the session ends")
	expectPage(t, s.send(http.MethodGet, "/sessions/t4", nil), http.StatusOK, "rsync sessions don't list their files")
	// A transfer that was recorded has both.
	w = s.send(http.MethodGet, "/sessions/t5", nil)
	expectPage(t, w, http.StatusOK, `data-cast="/api/recordings/r-t5.cast"`, `<h2 id="files-heading">Files</h2>`, "/x")
	lacks(t, w, "kept as metadata only")

	exec(`DROP TABLE session_files`)
	expectPage(t, s.send(http.MethodGet, "/sessions/t1", nil), http.StatusInternalServerError, "could not be rendered")
}

func TestViewSession(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	zero := 0
	v := viewSession(recording.Session{ID: "s", TargetKind: "host", TargetID: "h1", TargetName: "db1", Kind: recording.KindExec, Path: "gateway",
		StartedAt: now, EndedAt: now.Add(time.Second), EndReason: recording.EndExit, ExitStatus: &zero}, now)
	if v.User != "a deleted user" || v.TargetHref != "/hosts/h1" || v.End != "exited" || v.Kind != "exec via gateway" ||
		v.Started.Text != "Jan 2 03:04:05" {
		t.Errorf("view %+v", v)
	}
	d := viewSession(recording.Session{ID: "d", TargetKind: "vm", Kind: recording.KindMosh, Path: recording.PathDirect,
		StartedAt: now, EndedAt: now, EndReason: recording.EndAccessRevoked}, now)
	if d.Kind != "mosh direct, recorded by the server's agent" || d.End != "access was taken away" {
		t.Errorf("direct view %+v", d)
	}
	d = viewSession(recording.Session{ID: "h", TargetKind: "host", Kind: recording.KindSSH, Path: recording.PathDirect, StartedAt: now, EndedAt: now}, now)
	if !strings.HasSuffix(d.Kind, " direct, recorded by the host's agent") {
		t.Errorf("a host's = %+v", d)
	}
	for n, want := range map[int64]string{0: "0 B", 1023: "1023 B", 1024: "1 KiB", 1536: "1.5 KiB", 150 << 20: "150 MiB",
		3 << 50: "3072 TiB"} {
		if got := size(n); got != want {
			t.Errorf("size(%d) = %q, want %q", n, got, want)
		}
	}
	// Each kind of session that isn't recorded says why.
	ended := recording.Session{StartedAt: now, EndedAt: now}
	for want, s := range map[string]recording.Session{
		"its files are listed":                 {Kind: recording.KindSFTP, Transfer: "sftp"},
		"rsync file transfer":                  {Kind: recording.KindExec, Transfer: recording.TransferRsync},
		"from before transfers listed":         {Kind: recording.KindExec, Command: "scp -t /tmp"},
		"forwarded channels are never":         {Kind: recording.KindForward},
		"agent channels are never":             {Kind: recording.KindAgent},
		"its template records no sessions":     {Kind: recording.KindExec, Command: "ls"},
		"its template records no sessions.":    {Kind: recording.KindExec, Command: "scp -t /tmp", PTY: true},
		"which its cut command doesn't show":   {Kind: recording.KindExec, Path: recording.PathDirect, Command: "rsync --server", CommandBytes: 5000},
		"its template records no session":      {Kind: recording.KindExec, Path: recording.PathGateway, Command: "ls", CommandBytes: 5000},
		"template records no sessions.":        {Kind: recording.KindWeb, PTY: true},
		"its files are listed, never their co": {Kind: recording.KindExec, Command: "scp -t /tmp", Transfer: "scp"},
	} {
		s.StartedAt, s.EndedAt = ended.StartedAt, ended.EndedAt
		if got := viewSession(s, now).Waiting; !strings.Contains(got, want) {
			t.Errorf("%+v: %q, want %q", s, got, want)
		}
	}
	// A file's bytes moved are shown only when fewer than its size went
	// through and it didn't complete.
	files := viewFiles([]recording.TransferFile{{Size: 10, Transferred: 4, Outcome: recording.OutcomePartial},
		{Size: 10, Transferred: 4, Outcome: recording.OutcomeComplete}, {Size: 3, Transferred: 6, Outcome: recording.OutcomeFailed}})
	if !files[0].Partly || files[1].Partly || files[2].Partly {
		t.Errorf("files %+v", files)
	}
}

func TestPlayerContentSecurityPolicy(t *testing.T) {
	t.Parallel()
	// The player's policy is the UI's, with only the script and style
	// sources widened.
	want := strings.Replace(strings.Replace(ContentSecurityPolicy, "script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'", 1),
		"style-src 'self'", "style-src 'self' 'unsafe-inline'", 1)
	if PlayerContentSecurityPolicy != want {
		t.Errorf("policy %q, want %q", PlayerContentSecurityPolicy, want)
	}
}
