package commands

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/api/gen"
)

// testBreakglassCLI breaks glass on the host nas as vera with a vm_control
// token (veraFile), and reviews it as TestCLI's admin.
func testBreakglassCLI(t *testing.T, veraFile string) {
	t.Helper()
	dir := t.TempDir()
	set, spec := filepath.Join(dir, "set.yml"), filepath.Join(dir, "spec.yml")
	for path, text := range map[string]string{
		set:  "break_glass: true\nrequest_access:\n  - labels: {env: staging}\n    logins: [root]\n",
		spec: "breakglass: true\nstanding_access: false\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ok(t, "permission-sets", "create", "breakers", "--permissions-file", set)
	ok(t, "permission-sets", "grant", "breakers", "--user", "vera")
	args := []string{"breakglass", "nas", "--login", "root", "--duration", "1h", "--reason", "INC-412: the disk is full", "--token-file", veraFile}
	if out := fail(t, append(args, "--yes")...); !strings.Contains(out, "You may not break glass for that login there") {
		t.Errorf("breakglass where the profile doesn't allow it = %q", out)
	}
	ok(t, "host-profiles", "create", "glass", "--spec-file", spec)
	ok(t, "hosts", "edit", "nas", "--profile", "glass")
	if out := ok(t, "hosts", "show", "nas", "--token-file", veraFile); !strings.Contains(out, "tidepool breakglass nas") {
		t.Errorf("hosts show = %q", out)
	}
	fail(t, "breakglass", "--duration", "1h", "--reason", "x", "--token-file", veraFile)
	fail(t, "breakglass", "nothing", "--duration", "1h", "--reason", "x", "--token-file", veraFile)
	if out := fail(t, args...); !strings.Contains(out, "Give --yes") {
		t.Errorf("breakglass without a terminal = %q", out)
	}
	fail(t, "breakglass", "nas", "--login", "root", "--duration", "1000h", "--reason", "x", "--yes", "--token-file", veraFile)
	r := runCLI(t, append(args, "--yes")...)
	m := regexp.MustCompile(`You have root on nas until \S+; the grant is (\S+)`).FindStringSubmatch(r.stdout)
	if r.code != 0 || m == nil || !strings.Contains(r.stdout+r.stderr, "messages nobody") {
		t.Fatalf("breakglass = %+v", r)
	}
	id := m[1]
	if out := ok(t, "access", "reviews"); !strings.Contains(out, id) || !strings.Contains(out, "the grant still runs") || !strings.Contains(out, "INC-412") {
		t.Errorf("access reviews = %q", out)
	}
	ok(t, "access", "reviews", "--json")
	fail(t, "access", "reviews", "--token-file", veraFile)
	if out := ok(t, "access", "show-review", id); !strings.Contains(out, "User:      vera") || !strings.Contains(out, "Sessions:  none") {
		t.Errorf("access show-review = %q", out)
	}
	ok(t, "access", "show-review", id, "--json")
	fail(t, "access", "show-review", "nothing")
	fail(t, "access", "complete-review", "nothing", "--outcome", "justified", "--yes")
	fail(t, "access", "complete-review", id, "--outcome", "justified", "--yes")
	ok(t, "access", "revoke", id, "--token-file", veraFile)
	for _, more := range [][]string{{"--yes"}, {"--outcome", "fine", "--yes"}, {"--outcome", "not_justified"}, {"--outcome", "justified"}} {
		fail(t, append([]string{"access", "complete-review", id}, more...)...)
	}
	if out := ok(t, "access", "complete-review", id, "--outcome", "not_justified", "--notes", "use the runbook", "--yes"); !strings.Contains(out, "what vera did was not justified") {
		t.Errorf("completing = %q", out)
	}
	if out := ok(t, "access", "reviews", "--completed"); !strings.Contains(out, id) || !strings.Contains(out, "not justified") {
		t.Errorf("access reviews --completed = %q", out)
	}
	var use gen.BreakGlassUse
	r = runCLI(t, "breakglass", "--label", "env=staging", "--login", "root", "--duration", "1h", "--reason", "x", "--yes", "--json", "--token-file", veraFile)
	if err := json.Unmarshal([]byte(r.stdout), &use); err != nil || len(use.Hosts) != 1 || !strings.Contains(r.stderr, "Hosts:  nas") {
		t.Fatalf("breakglass --json = %+v, %v", r, err)
	}
	ok(t, "access", "revoke", use.Id)
	var review gen.BreakGlassReview
	r = runCLI(t, "access", "complete-review", use.Id, "--outcome", "justified", "--yes", "--json")
	if err := json.Unmarshal([]byte(r.stdout), &review); err != nil || review.Outcome == nil || !strings.Contains(r.stderr, "User:      vera") {
		t.Errorf("access complete-review --json = %+v, %v", r, err)
	}
	ok(t, "hosts", "edit", "nas", "--profile", "web-servers")
	ok(t, "permission-sets", "delete", "breakers")
}

// TestBreakglassAsks checks that nothing is given or completed before the
// user confirms what they were shown.
func TestBreakglassAsks(t *testing.T) {
	t.Parallel()
	breaks := func(more ...string) []string {
		return append([]string{"breakglass", "--label", "env=prod", "--duration", "1h", "--reason", "x"}, more...)
	}
	for name, tc := range map[string]struct {
		input string
		args  []string
		code  int
		says  string
		// sent is what was posted, "" for nothing.
		sent string
	}{
		"yes":             {"y\n", breaks("--login", "root"), 0, "Hosts:  web-1, web-4 (you have it there already)\n", `{"duration_seconds":3600,"host_ids":["h1","h4"],"labels":{"env":"prod"},"login":"root","reason":"x","sudo":false}`},
		"a host by name":  {"y\n", []string{"breakglass", "web-1", "--login", "root", "--duration", "1h", "--reason", "x"}, 0, "Hosts:  web-1\n", `{"duration_seconds":3600,"host":"h1","host_ids":["h1"],"login":"root","reason":"x","sudo":false}`},
		"no":              {"n\n", breaks("--login", "root"), 1, "the glass wasn't broken", ""},
		"sudo":            {"n\n", breaks("--sudo"), 1, "Login:  @self with sudo\n", ""},
		"review":          {"y\n", []string{"access complete-review", "g1", "--outcome", "justified"}, 0, "Completed the review", `{"notes":"","outcome":"justified"}`},
		"no review":       {"n\n", []string{"access complete-review", "g1", "--outcome", "justified"}, 1, "the review is still open", ""},
		"a list cut":      {"", []string{"access reviews"}, 0, "3 more aren't listed", ""},
		"refused":         {"y\n", breaks("--login", "root", "--sudo"), 1, "", ""},
		"only the review": {"", []string{"access show-review", "g1"}, 0, "User:      ivy", ""},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			sent := ""
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost && r.URL.Path != "/api/breakglass/check" {
					b, _ := io.ReadAll(r.Body)
					sent = string(b)
				}
				var out any
				switch {
				case name == "refused":
					w.WriteHeader(http.StatusInternalServerError)
				case r.URL.Path == "/api/breakglass/check":
					out = gen.BreakGlassCheck{Hosts: []gen.BreakGlassCheckHost{{Id: "h1", Name: "web-1"}, {Id: "h4", Name: "web-4", HaveAlready: true}}}
					if name == "a host by name" {
						out = gen.BreakGlassCheck{Hosts: []gen.BreakGlassCheckHost{{Id: "h1", Name: "web-1"}}}
					}
				case r.URL.Path == "/api/breakglass":
					out = gen.BreakGlassUse{Id: "g1", Login: "root"}
				case r.URL.Path == "/api/admin/breakglass-reviews":
					out = gen.BreakGlassReviewList{Items: []gen.BreakGlassReview{}, Total: 3}
				default:
					out = gen.BreakGlassReview{Id: "g1", Username: "ivy"}
				}
				_ = json.NewEncoder(w).Encode(out)
			}))
			defer srv.Close()
			ui := cli.NewMockUi()
			ui.InputReader = strings.NewReader(tc.input)
			meta := command.NewMeta(t.Context(), "tidepool", "dev")
			meta.Ui = ui
			api := apiCommand{Meta: *meta, token: "x"}
			var c cli.Command
			switch tc.args[0] {
			case "breakglass":
				c = &BreakglassCommand{apiCommand: api}
			case "access complete-review":
				c = &AccessCompleteReviewCommand{apiCommand: api}
			case "access show-review":
				c = &AccessShowReviewCommand{apiCommand: api}
			default:
				c = &AccessReviewsCommand{apiCommand: api}
			}
			code := c.Run(append(tc.args[1:], "--server", srv.URL))
			if out := ui.OutputWriter.String() + ui.ErrorWriter.String(); code != tc.code || strings.TrimSpace(sent) != tc.sent || !strings.Contains(out, tc.says) {
				t.Errorf("exit %d, sent %q, printed %s", code, sent, out)
			}
		})
	}
}

func TestReviewText(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	ended, done := at.Add(30*time.Minute), at.Add(80*time.Hour)
	outcome, notes, token, ada, own, rec, cmd := gen.BreakGlassOutcomeJustified, "fine\nState: open", "lap\ntop", "ada", true, "r1", "rm -rf /tmp/x\nHosts: none"
	sessions, running, rsync := 3007, 2, "rsync"
	whole, in, back, vars := int64(5000), int64(7), int64(8), 3
	labels := gen.Labels{"env": "prod"}
	r := gen.BreakGlassReview{Id: "g1", Username: "ivy", Login: "@self", Sudo: true, Labels: &labels, Reason: "x\nState: justified", StartsAt: at, ExpiresAt: at.Add(time.Hour),
		EndedAt: &ended, TokenName: &token, Hosts: []gen.BreakGlassHost{{Id: "h1", Name: "db-1"}, {Id: "h2", Name: "db-2"}}, SessionCount: &sessions, OpenSessions: &running,
		SessionsNotShown: &gen.BreakGlassSessionCounts{Sessions: 2, FileTransfers: 1, Forwards: 3000},
		AdminsLost:       &[]gen.BreakGlassAdminLost{{At: at, How: gen.Demoted, Username: "bea", ByName: "ivy"}},
		Sessions: &[]gen.BreakGlassSession{{Id: "s1", HostId: "h2", Login: "ivy", Kind: "exec", StartedAt: at, EndedAt: &ended, RecordingId: &rec, Command: &cmd},
			{Id: "s2", HostId: "h1", Login: "ivy", Kind: "ssh", StartedAt: at},
			{Id: "s3", HostId: "h1", Login: "ivy", Kind: "exec", StartedAt: at, EndedAt: &ended, Transfer: &rsync, EnvVars: &vars, BytesIn: &in, BytesOut: &back, Command: &rsync, CommandBytes: &whole},
			{Id: "s4", HostId: "h1", Login: "ivy", Kind: "exec", StartedAt: at, EndedAt: &ended, RecordingId: &rec, Command: &rsync, CommandBytes: &whole}}}
	has := func(out string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(out, want) {
				t.Errorf("reviewText lacks %q:\n%s", want, out)
			}
		}
	}
	has(reviewText(r, at.Add(3*time.Hour), false), "@self with sudo", "Hosts:     db-1, db-2\n", "Until:     2026-12-25T13:00:00Z, ended early at 2026-12-25T12:30:00Z",
		`API token: "lap\ntop"`, `Reason:    "x\nState: justified"`, "State:     open for 2h", "labels env=prod then",
		`s1 on db-2 as ivy (exec), 2026-12-25T12:00:00Z to 2026-12-25T12:30:00Z: "rm -rf /tmp/x\nHosts: none"`, "s2 on db-1 as ivy (ssh), 2026-12-25T12:00:00Z still open, not recorded",
		"Not shown: 2 shells and commands, 1 file transfer, 3000 forwards; access show-review --all shows them\n",
		`Z, file transfer (rsync), not recorded, 7 bytes to the host and 8 from it, with 3 environment variables: "rsync" (cut, 5000 bytes in all)`+"\n",
		`Z: "rsync" (cut, 5000 bytes in all; see the recording)`,
		"Warning:   2 of the sessions still run", "Warning:   the admin bea was demoted by ivy at 2026-12-25T12:00:00Z")
	const again = "may be missing; run it again"
	has(reviewText(r, at, false), "\nNote:      sessions that started or changed while this was read "+again)
	has(reviewText(r, at, true), "3000 forwards; run it again\n")
	next, none, over := "x", 0, r
	over.OpenSessions, over.SessionsNextCursor, over.SessionsNotShown = &none, &next, &gen.BreakGlassSessionCounts{}
	has(reviewText(over, at, false), "\nNot shown: some forwards; access show-review --all shows them")
	if out := reviewText(over, at, false); strings.Contains(out, again) {
		t.Errorf("a finished use may lack sessions:\n%s", out)
	}
	over.EndedAt = nil
	has(reviewText(over, at, false), again)
	old := r
	old.SessionsNotShown = nil
	has(reviewText(old, at, false), "\nSessions:  3003 more\n")
	r.Outcome, r.Notes, r.ReviewerName, r.CompletedAt, r.OwnReview = &outcome, &notes, &ada, &done, &own
	has(reviewText(r, done, false), "State:     justified, said ada at 2026-12-28T20:00:00Z, who broke the glass themselves, as the only admin", `Notes:     "fine\nState: open"`)
	for want, waits := range map[string]time.Duration{"open": time.Second, "open for 5m": 5*time.Minute + time.Second, "open for 3d": 80 * time.Hour} {
		if got := reviewState(gen.BreakGlassReview{EndedAt: &at}, at.Add(waits)); got != want {
			t.Errorf("after %v: %q, want %q", waits, got, want)
		}
	}
}

// TestReviewPages: the commands show every session of a review but the
// forwards after the first page, and --all those too.
func TestReviewPages(t *testing.T) {
	t.Parallel()
	of := func(kind string, n int) (out []gen.BreakGlassSession) {
		for i := range n {
			out = append(out, gen.BreakGlassSession{Id: fmt.Sprintf("%s-%d", kind, i), Kind: kind})
		}
		return out
	}
	scp := "scp"
	list := of("ssh", 150)
	for _, x := range of("exec", 200) {
		x.Transfer = &scp
		list = append(list, x)
	}
	list = append(append(list, of("forward", 500)...), of("agent", 1)...)
	reads := 0
	var c *AccessShowReviewCommand
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads++
		from, size := 0, 100
		if strings.HasSuffix(r.URL.Path, "/sessions") {
			from, _ = strconv.Atoi(r.URL.Query().Get("cursor"))
			size, _ = strconv.Atoi(r.URL.Query().Get("limit"))
		}
		if from == 700 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		items, count := list[from:min(from+size, len(list))], len(list)
		var next *string
		if to := from + len(items); to < count {
			s := strconv.Itoa(to)
			next = &s
		}
		if from > 0 {
			_ = json.NewEncoder(w).Encode(gen.BreakGlassSessionPage{Items: items, NextCursor: next})
			return
		}
		_ = json.NewEncoder(w).Encode(gen.BreakGlassReview{Id: "g1", Sessions: &items, SessionCount: &count, SessionsNextCursor: next,
			SessionsNotShown: &gen.BreakGlassSessionCounts{Sessions: 50, FileTransfers: 200, Forwards: 501}})
	}))
	defer srv.Close()
	run := func(args ...string) (int, string) {
		ui := cli.NewMockUi()
		meta := command.NewMeta(t.Context(), "tidepool", "dev")
		meta.Ui = ui
		c = &AccessShowReviewCommand{apiCommand: apiCommand{Meta: *meta, token: "x"}}
		reads = 0
		code := c.Run(append([]string{"g1", "--server", srv.URL}, args...))
		return code, ui.OutputWriter.String()
	}
	if code, out := run(); code != 0 || reads != 3 || strings.Count(out, "Session: ") != 500 || !strings.Contains(out, "ssh-149 ") || !strings.Contains(out, "exec-199 ") ||
		!strings.Contains(out, "\nNot shown: 351 forwards; access show-review --all shows them") {
		t.Errorf("exit %d after %d reads:\n%s", code, reads, out)
	}
	// What --json prints.
	if r, err := c.review("/api/admin/breakglass-reviews/g1", false); err != nil || len(*r.Sessions) != 500 ||
		*r.SessionsNotShown != (gen.BreakGlassSessionCounts{Forwards: 351}) || *r.SessionsNextCursor != "500" {
		t.Errorf("review = %+v, %v", r, err)
	}
	if code, _ := run("--all"); code == 0 {
		t.Error("a page that failed passes for the last")
	}
	list = list[:700]
	if code, out := run("--all"); code != 0 || strings.Count(out, "Session: ") != 700 || strings.Contains(out, "Not shown") {
		t.Errorf("exit %d:\n%s", code, out)
	}
}

// TestReviewWhileSessionsRun: a file transfer that gets a recording while the
// pages are read is listed all the same.
func TestReviewWhileSessionsRun(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		// moves is the read after which the last transfer, and later the
		// one before it, gets its recording.
		moves []int
		reads int
		want  gen.BreakGlassSessionCounts
	}{
		"in the first read": {[]int{1}, 4, gen.BreakGlassSessionCounts{}},
		"in the second":     {[]int{3}, 4, gen.BreakGlassSessionCounts{}},
		"in both":           {[]int{1, 3}, 4, gen.BreakGlassSessionCounts{}},
		"none":              {nil, 4, gen.BreakGlassSessionCounts{}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scp, rec := "scp", "rec"
			var recorded, transfers []gen.BreakGlassSession
			for i := range 151 {
				transfers = append(transfers, gen.BreakGlassSession{Id: strconv.Itoa(i), Kind: "exec", Transfer: &scp})
			}
			reads := 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				reads++
				count, open := 151, 2
				if strings.HasSuffix(r.URL.Path, "/sessions") {
					// The cursor is the last transfer that was read.
					after, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
					var rest []gen.BreakGlassSession
					for _, x := range transfers {
						if id, _ := strconv.Atoi(x.Id); id > after {
							rest = append(rest, x)
						}
					}
					_ = json.NewEncoder(w).Encode(gen.BreakGlassSessionPage{Items: rest})
				} else {
					items := slices.Concat(recorded, transfers)[:100]
					next := items[99].Id
					_ = json.NewEncoder(w).Encode(gen.BreakGlassReview{Id: "g1", Sessions: &items, SessionCount: &count, OpenSessions: &open, SessionsNextCursor: &next,
						SessionsNotShown: &gen.BreakGlassSessionCounts{FileTransfers: 51}})
				}
				if slices.Contains(tc.moves, reads) {
					last := transfers[len(transfers)-1]
					last.RecordingId = &rec
					recorded, transfers = append(recorded, last), transfers[:len(transfers)-1]
				}
			}))
			defer srv.Close()
			c := apiCommand{Meta: *command.NewMeta(t.Context(), "tidepool", "dev"), token: "x", server: srv.URL}
			r, err := c.review("/api/admin/breakglass-reviews/g1", false)
			if err != nil || reads != tc.reads || *r.SessionsNotShown != tc.want {
				t.Fatalf("after %d reads: %+v not shown, %v", reads, r.SessionsNotShown, err)
			}
			ids := map[string]bool{}
			for _, x := range *r.Sessions {
				ids[x.Id] = true
			}
			if !slices.IsSortedFunc(*r.Sessions, func(a, b gen.BreakGlassSession) int { return sessionKind(a) - sessionKind(b) }) {
				t.Error("a session with a recording comes after one without")
			}
			if len(ids) != 151 || len(*r.Sessions) != 151 {
				t.Errorf("lists %d sessions, %d of them different", len(*r.Sessions), len(ids))
			}
		})
	}
}

// TestCountShown: a session that is listed with a recording isn't said to be
// missing as the transfer it was counted as, and one that is missing is.
func TestCountShown(t *testing.T) {
	t.Parallel()
	rec, count := "rec", 2
	list := []gen.BreakGlassSession{{Id: "a", Kind: "exec", RecordingId: &rec}, {Id: "b", Kind: "forward"}}
	r := gen.BreakGlassReview{Sessions: &list, SessionCount: &count, SessionsNotShown: &gen.BreakGlassSessionCounts{FileTransfers: 1, Forwards: 1}}
	countShown(&r, list)
	if *r.SessionsNotShown != (gen.BreakGlassSessionCounts{}) {
		t.Errorf("all are listed, but %+v", r.SessionsNotShown)
	}
	count, r.SessionsNotShown = 3, &gen.BreakGlassSessionCounts{Sessions: 1, FileTransfers: 1, Forwards: 1}
	countShown(&r, list)
	if *r.SessionsNotShown != (gen.BreakGlassSessionCounts{FileTransfers: 1}) {
		t.Errorf("one is missing, but %+v", r.SessionsNotShown)
	}
}

// TestCompleteReviewAnswer: what the server leaves out of its answer isn't
// taken from the review read before.
func TestCompleteReviewAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := "rec-of-a"
		list := []gen.BreakGlassSession{{Id: "a", RecordingId: &rec}}
		if r.Method == http.MethodPost {
			list = []gen.BreakGlassSession{{Id: "b"}}
		}
		_ = json.NewEncoder(w).Encode(gen.BreakGlassReview{Id: "g1", Sessions: &list})
	}))
	defer srv.Close()
	meta := command.NewMeta(t.Context(), "tidepool", "dev")
	meta.Ui = cli.NewMockUi()
	c := &AccessCompleteReviewCommand{apiCommand: apiCommand{Meta: *meta, token: "x"}}
	var code int
	out := stdoutOf(t, func() {
		code = c.Run([]string{"g1", "--outcome", "justified", "--yes", "--json", "--server", srv.URL})
	})
	if code != 0 || !strings.Contains(out, `"id": "b"`) || strings.Contains(out, "rec-of-a") {
		t.Errorf("exit %d: %s", code, out)
	}
}

// TestReviewTextOfRemoteForwards: a request for a remote forward says what
// became of it, and not that it was over when the host answered.
func TestReviewTextOfRemoteForwards(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	command, socket, port := "tcpip-forward localhost:0", "streamlocal-forward@openssh.com", 40123
	of := func(id string, ended *time.Time, command *string, answer gen.RemoteForwardAnswer, port *int) gen.BreakGlassSession {
		return gen.BreakGlassSession{Id: id, HostId: "h1", Login: "ivy", Kind: "forward", StartedAt: at, EndedAt: ended, Command: command,
			RemoteForward: &gen.RemoteForward{Answer: answer, Port: port}}
	}
	out := reviewText(gen.BreakGlassReview{Hosts: []gen.BreakGlassHost{{Id: "h1", Name: "db-1"}}, EndedAt: &at, Sessions: &[]gen.BreakGlassSession{
		of("f1", &at, &command, gen.RemoteForwardGranted, &port), of("f2", &at, &socket, gen.RemoteForwardRefused, nil), of("f3", nil, &command, gen.RemoteForwardUnrecorded, nil),
	}}, at, true)
	for _, want := range []string{
		`f1 on db-1 as ivy (forward), 2026-12-25T12:00:00Z - granted by the host on port 40123, until canceled or the connection ends, not recorded: "tcpip-forward localhost:0"`,
		`f2 on db-1 as ivy (forward), 2026-12-25T12:00:00Z - refused by the host, not recorded: "streamlocal-forward@openssh.com"`,
		`f3 on db-1 as ivy (forward), 2026-12-25T12:00:00Z still open, no answer was recorded, not recorded: "tcpip-forward localhost:0"`,
	} {
		if !strings.Contains(out+"\n", want+"\n") {
			t.Errorf("reviewText lacks %q:\n%s", want, out)
		}
	}
}
