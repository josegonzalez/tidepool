//go:build uitest

package commands

import (
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"golang.org/x/crypto/ssh"

	"github.com/josegonzalez/tidepool/internal/activity"
	"github.com/josegonzalez/tidepool/internal/auth"
	"github.com/josegonzalez/tidepool/internal/clock"
	"github.com/josegonzalez/tidepool/internal/gateway"
	"github.com/josegonzalez/tidepool/internal/homesync"
	"github.com/josegonzalez/tidepool/internal/hostkeys"
	"github.com/josegonzalez/tidepool/internal/pki"
	"github.com/josegonzalez/tidepool/internal/recording"
	"github.com/josegonzalez/tidepool/internal/tunnel"
	"github.com/josegonzalez/tidepool/internal/vms"
)

// The browser tests (test/ui) build the binary with the uitest tag, which
// adds these hooks; release builds never have them.
func init() {
	uiTest = &uiTestHooks{routes: uiTestRoutes, viewer: uiTestViewer, dial: uiTestDial, guest: uiTestGuest, rules: map[string]auth.Rule{
		// Any signed-in browser test may publish entries.
		"POST /test/activity":          {},
		"POST /test/activity/seed":     {},
		"POST /test/vms/{id}/agent":    {},
		"POST /test/vms/{id}/step":     {},
		"POST /test/vms/{id}/session":  {},
		"POST /test/vms/{id}/host-key": {},
		"POST /test/timers":            {},
		"POST /test/vms/{id}/sync":     {},
	}}
}

// uiTestViewerCookie names the user a browser test reads the feed as.
const uiTestViewerCookie = "tidepool_test_viewer"

// uiTestViewer reads the feed as the signed-in user the
// tidepool_test_viewer cookie names, and as next does otherwise, so a test
// can see one user's "Mine" among other tests' entries.
func uiTestViewer(next activity.ViewerFunc) activity.ViewerFunc {
	return func(r *http.Request) (activity.Viewer, error) {
		if c, err := r.Cookie(uiTestViewerCookie); err == nil && c.Value != "" {
			return activity.Viewer{ID: c.Value}, nil
		}
		return next(r)
	}
}

// uiTestRoutes adds the routes the browser tests drive the server with:
//
//   - POST /test/activity records and publishes one activity entry from
//     the form values target, summary, kind (lifecycle when empty) and
//     owner.
//   - POST /test/activity/seed records the entries of the PRD's activity
//     sketch, owned by u-jose, once per process, for screenshots.
//   - POST /test/vms/{id}/agent tells the server that the server's agent
//     connected, as its tunnel opening would, so a bootstrapping server
//     becomes running without an instance.
//   - POST /test/vms/{id}/step reports a bootstrap step of the server's
//     run, from the form values step, status and detail, as its agent
//     would: a progress line that changes no state.
//   - POST /test/vms/{id}/session records a shell session of the signed-in
//     user on the server through the gateway's recording hook, as an SSH
//     session through the gateway would, without an instance: a
//     terminal, a few lines of colored output and the keys typed, and an
//     exit status of 0. With the form value kind=sftp it is an sftp
//     transfer instead: a file uploaded, one read in part, and one
//     refused.
//   - POST /test/vms/{id}/host-key reports the form value report as the
//     server's host keys, as its agent would, when set, and has the
//     server present the form value present to the gateway, when set.
//   - POST /test/timers runs the idle and lifetime timers now, sending
//     the warnings that are due, rather than at their next wake-up.
//   - POST /test/vms/{id}/sync does what a sync home server's agent
//     would (§7.9.5), by the form value do: lease takes the write lease
//     as a restore begins, restore and push report a restore or a push
//     that succeeded, and fail reports a push that failed with the form
//     value error.
func uiTestRoutes(feed *activity.Feed, clk clock.Clock, svc *vms.Service, sessions *recording.Service, keys *hostkeys.Service) func(chi.Router) {
	var seed sync.Once
	return func(r chi.Router) {
		r.Post("/test/activity", func(w http.ResponseWriter, r *http.Request) {
			kind := r.FormValue("kind")
			if kind == "" {
				kind = activity.KindLifecycle
			}
			_, err := feed.Record(r.Context(), activity.Entry{
				Kind: kind, Action: "test.publish", TargetType: "vm", OwnerID: r.FormValue("owner"),
				TargetName: r.FormValue("target"), Summary: r.FormValue("summary"),
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/activity/seed", func(w http.ResponseWriter, r *http.Request) {
			var err error
			seed.Do(func() { err = seedActivity(r, feed, clk) })
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/vms/{id}/agent", func(w http.ResponseWriter, r *http.Request) {
			// The agent's bootstrap succeeds, as a real agent's would.
			id := chi.URLParam(r, "id")
			p, err := svc.Plan(r.Context(), id, "")
			if err == nil {
				err = svc.Bootstrapped(r.Context(), id, vms.Result{Run: p.Run, OK: true})
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/vms/{id}/sync", func(w http.ResponseWriter, r *http.Request) {
			id := chi.URLParam(r, "id")
			var err error
			switch r.FormValue("do") {
			case "lease":
				_, err = svc.SyncLeaseOf(r.Context(), id, "", true)
			case "restore":
				err = svc.ReportSync(r.Context(), id, vms.SyncReport{Kind: homesync.OpRestore, OK: true,
					Result: homesync.Result{Files: 42, Bytes: 3 << 20}})
			case "push":
				err = svc.ReportSync(r.Context(), id, vms.SyncReport{Kind: homesync.OpPush, OK: true, Result: homesync.Result{Files: 42}})
			case "fail":
				err = svc.ReportSync(r.Context(), id, vms.SyncReport{Kind: homesync.OpRestore, Error: r.FormValue("error")})
			default:
				err = errors.New("do must be lease, restore, push or fail")
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/timers", func(w http.ResponseWriter, r *http.Request) {
			// The timers run now, sending the warnings that are due,
			// rather than at the timers' next wake-up. They run with no
			// actor, as the timers' own loop does, so the feed's entries
			// read as they would.
			if _, _, err := svc.CheckTimers(context.Background()); err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/vms/{id}/session", func(w http.ResponseWriter, r *http.Request) {
			v, err := svc.Get(r.Context(), chi.URLParam(r, "id"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			if r.URL.Query().Get("kind") == gateway.ForwardPort {
				// A port forward the gateway ended at the template's
				// longest session, kept as metadata only (§7.11.4).
				tap := sessions.Open(r.Context(), gateway.TapInfo{User: auth.FromContext(r.Context()).User, ClientIP: "127.0.0.1",
					Target:  gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: v.ID}, Name: v.Name, Login: "dev"},
					Forward: gateway.ForwardPort, Command: "direct-tcpip localhost:5432"})
				err = errors.Join(tap.Input([]byte("query")), tap.Output([]byte("rows")))
				tap.Close(gateway.EndMaxDuration)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
				w.WriteHeader(http.StatusNoContent)
				return
			}
			// The session's timeline is played out on a clock of its
			// own, so the recording has one without waiting for it.
			timeline := clock.NewFake(clk.Now())
			tap := sessions.WithClock(timeline).Open(r.Context(), gateway.TapInfo{User: auth.FromContext(r.Context()).User, ClientIP: "127.0.0.1",
				Target: gateway.Target{Agent: pki.Identity{Kind: pki.KindVM, ID: v.ID}, Name: v.Name, Login: "dev"}})
			pty := ssh.Marshal(struct {
				Term                         string
				Columns, Rows, Width, Height uint32
				Modes                        string
			}{"xterm-256color", 80, 12, 0, 0, ""})
			prompt := "\x1b[32mdev@" + v.Name + "\x1b[0m:~$ "
			steps := []func() error{
				func() error { return tap.Request(true, "pty-req", pty) },
				func() error { return tap.Request(true, "shell", nil) },
				func() error { return tap.Output([]byte(prompt)) },
				func() error { return tap.Input([]byte("go test ./...\r")) },
				func() error {
					return tap.Output([]byte("go test ./...\r\n\x1b[32mok\x1b[0m  \texample.com/api\t1.2s\r\n" + prompt))
				},
				func() error { return tap.Input([]byte("exit\r")) },
				func() error { return tap.Output([]byte("exit\r\nlogout\r\n")) },
				func() error { return tap.Request(false, "exit-status", ssh.Marshal(struct{ Status uint32 }{0})) },
			}
			if r.FormValue("kind") == "sftp" {
				steps = sftpSteps(tap)
			}
			for _, step := range steps {
				if err = step(); err != nil {
					break
				}
				timeline.Advance(150 * time.Millisecond)
			}
			tap.Close(gateway.EndTarget)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/vms/{id}/host-key", func(w http.ResponseWriter, r *http.Request) {
			id := pki.Identity{Kind: pki.KindVM, ID: chi.URLParam(r, "id")}
			if report := r.FormValue("report"); report != "" {
				if err := keys.Report(r.Context(), id, []string{report}); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
			}
			if present := r.FormValue("present"); present != "" {
				key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(present))
				if err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				// The check refuses a key that isn't pinned; that is the point.
				_ = keys.Check(r.Context(), id, key)
			}
			w.WriteHeader(http.StatusNoContent)
		})
		r.Post("/test/vms/{id}/step", func(w http.ResponseWriter, r *http.Request) {
			id := chi.URLParam(r, "id")
			p, err := svc.Plan(r.Context(), id, "")
			if err == nil {
				err = svc.ReportStep(r.Context(), id, vms.StepReport{Run: p.Run, Step: r.FormValue("step"),
					Status: r.FormValue("status"), Detail: r.FormValue("detail"), Home: r.FormValue("home")})
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})
	}
}

// seedActivity records the entries of the PRD's activity sketch (§14.2),
// oldest first, ending a minute ago.
func seedActivity(r *http.Request, feed *activity.Feed, clk clock.Clock) error {
	now := clk.Now().UTC().Truncate(time.Minute)
	entries := []struct {
		ago                time.Duration
		kind, target, sum  string
		actorID, actorName string
	}{
		{100 * time.Minute, activity.KindJob, "job 4f1c", "make test  passed in 6m", "", ""},
		{45 * time.Minute, activity.KindLifecycle, "quick-lynx", "warning: stopping in 1m", "", ""},
		{27 * time.Minute, activity.KindLifecycle, "calm-heron", "paused until 18:00", "u-ana", "ana"},
		{11 * time.Minute, activity.KindSession, "calm-heron", "ssh session ended  1h2m", "", ""},
		{3 * time.Minute, activity.KindLifecycle, "brave-otter", "claimed from pool", "", ""},
		{2 * time.Minute, activity.KindLifecycle, "brave-otter", "setup: dotfiles done", "", ""},
		{1 * time.Minute, activity.KindLifecycle, "brave-otter", "running  go-dev v7", "", ""},
	}
	for _, e := range entries {
		if _, err := feed.Record(r.Context(), activity.Entry{
			At: now.Add(-e.ago), Kind: e.kind, Action: "test.seed", TargetType: "vm", TargetName: e.target,
			Summary: e.sum, ActorID: e.actorID, ActorName: e.actorName, OwnerID: "u-jose",
		}); err != nil {
			return err
		}
	}
	return nil
}

// sftpSteps are an sftp transfer as a session's tap sees it: a file
// uploaded whole, one read in part, and one the server refuses.
func sftpSteps(tap gateway.SessionTap) []func() error {
	u32 := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	str := func(v string) []byte { return append(u32(uint32(len(v))), v...) } // #nosec G115 -- short strings.
	pkt := func(typ byte, fields ...[]byte) []byte {
		body := []byte{typ}
		for _, f := range fields {
			body = append(body, f...)
		}
		return append(u32(uint32(len(body))), body...) // #nosec G115 -- short packets.
	}
	off := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	in := func(b []byte) func() error { return func() error { return tap.Input(b) } }
	out := func(b []byte) func() error { return func() error { return tap.Output(b) } }
	ok := func(id uint32) func() error { return out(pkt(101, u32(id), u32(0), str("Success"), str(""))) }
	return []func() error{
		func() error { return tap.Request(true, "subsystem", ssh.Marshal(struct{ Name string }{"sftp"})) },
		in(pkt(1, u32(3))), out(pkt(2, u32(3))),
		in(pkt(3, u32(1), str("/home/dev/notes.txt"), u32(2|8|16), u32(0))), out(pkt(102, u32(1), str("h1"))),
		in(pkt(6, u32(2), str("h1"), off(0), str("remember the milk\n"))), ok(2),
		in(pkt(4, u32(3), str("h1"))), ok(3),
		in(pkt(3, u32(4), str("/var/log/app.log"), u32(1), u32(0))), out(pkt(102, u32(4), str("h2"))),
		in(pkt(5, u32(5), str("h2"), off(0), u32(32768))), out(pkt(103, u32(5), str("started\nlistening on :8080\n"))),
		in(pkt(4, u32(6), str("h2"))), ok(6),
		in(pkt(3, u32(7), str("/etc/shadow"), u32(1), u32(0))), out(pkt(101, u32(7), u32(3), str("Permission denied"), str(""))),
		func() error { return tap.Request(false, "exit-status", ssh.Marshal(struct{ Status uint32 }{0})) },
	}
}

// uiTestGuest stands in for the agents that make the accounts of the
// users servers are shared with (§7.17.1): the browser tests' servers
// have no agent, and their shell takes any login.
func uiTestGuest(_ context.Context, _ string, req tunnel.GuestRequest) (tunnel.GuestResult, error) {
	return tunnel.GuestResult{OK: true, Made: true, Sudo: req.Sudo}, nil
}
