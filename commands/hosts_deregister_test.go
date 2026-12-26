package commands

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/cli-skeleton/command"
	"github.com/mitchellh/cli"

	"github.com/josegonzalez/tidepool/internal/api/gen"
	"github.com/josegonzalez/tidepool/internal/clock"
)

// deregisterCommand is a command whose server answers with cleanups, one
// after the other, first to the POST. forget has the server not show the host
// afterwards, and shared refuses until told of the other hosts.
func deregisterCommand(t *testing.T, shared, forget bool, cleanups ...*gen.HostCleanup) (*HostsDeregisterCommand, *cli.MockUi, *clock.Fake, *[]url.Values) {
	t.Helper()
	var posts []url.Values
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := gen.Host{Id: "h1", Name: "web1", Mode: gen.HostModeAgent}
		var out any = &h
		if r.Method == http.MethodPost {
			posts = append(posts, r.URL.Query())
			if shared && r.URL.Query().Get("other_hosts") == "" {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `{"error":{"code":"host_shared","message":"The machine is also registered as nas"}}`)
				return
			}
			h.Cleanup = cleanups[0]
			out = gen.HostDeregistered{Host: h}
		} else if gets++; forget {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":{"code":"not_found","message":"no"}}`)
			return
		} else {
			h.Cleanup = cleanups[min(gets, len(cleanups)-1)]
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	meta := command.NewMeta(t.Context(), "tidepool", "dev")
	ui := cli.NewMockUi()
	meta.Ui = ui
	clk := clock.NewFake(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC))
	return &HostsDeregisterCommand{apiCommand: apiCommand{Meta: *meta, server: srv.URL, token: "ada"}, clock: clk}, ui, clk, &posts
}

func TestDeregisterFlags(t *testing.T) {
	t.Parallel()
	h := gen.Host{Id: "h1", Name: "web1"}
	c, _, _, posts := deregisterCommand(t, false, false, nil)
	c.force, c.removeHomes = true, true
	if _, err := c.deregister(h); err != nil || len(*posts) != 1 || (*posts)[0].Get("force") != "true" || (*posts)[0].Get("remove_homes") != "true" {
		t.Errorf("deregister = %v, %v", err, *posts)
	}
	// Without a terminal, another host with the machine needs --force.
	c, _, _, posts = deregisterCommand(t, true, false, nil)
	c.canPrompt = func() bool { return false }
	_, err := c.deregister(h)
	if err == nil || !strings.Contains(err.Error(), "also registered as nas") || len(*posts) != 1 {
		t.Errorf("a shared machine = %v, %v", err, *posts)
	}
	// With one it asks.
	for answer, want := range map[string]string{"y\n": "", "n\n": "nothing was changed", "": "EOF"} {
		c, ui, _, posts := deregisterCommand(t, true, false, nil)
		c.canPrompt = func() bool { return true }
		ui.InputReader = strings.NewReader(answer)
		_, err := c.deregister(h)
		if (err == nil) != (want == "") || err != nil && !strings.Contains(err.Error(), want) || !strings.Contains(ui.ErrorWriter.String(), "also registered as nas") {
			t.Errorf("answered %q = %v, %q", answer, err, ui.ErrorWriter.String())
		}
		if told := (*posts)[len(*posts)-1].Get("other_hosts") == "true"; told != (want == "") {
			t.Errorf("answered %q: %v", answer, *posts)
		}
	}
}

func TestOtherHostsText(t *testing.T) {
	t.Parallel()
	more := true
	got := otherHostsText(gen.HostDeregistered{OtherHosts: &[]string{"nas"}, MoreOtherHosts: &more})
	if !strings.HasPrefix(got, "The machine is also registered as nas, a host you can't see, without an agent. Nobody can log in there either") {
		t.Errorf("other hosts = %q", got)
	}
}

func TestAwaitCleanup(t *testing.T) {
	t.Parallel()
	pending := &gen.HostCleanup{State: gen.HostCleanupStatePending}
	done := &gen.HostCleanup{State: gen.HostCleanupStateDone, Removed: []string{"removed the account ivy"}}
	await := func(c *HostsDeregisterCommand) (chan struct{}, *gen.Host) {
		h, ended := &gen.Host{Id: "h1", Cleanup: pending}, make(chan struct{})
		go func() { c.awaitCleanup(h); close(ended) }()
		return ended, h
	}
	c, _, clk, _ := deregisterCommand(t, false, false, pending, pending, done)
	ended, h := await(c)
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(cleanupPoll)
	<-ended
	if h.Cleanup.State != gen.HostCleanupStateDone {
		t.Errorf("after the report = %+v", h.Cleanup)
	}
	c, _, clk, _ = deregisterCommand(t, false, false, pending)
	ended, h = await(c)
	if err := clk.BlockUntil(t.Context(), 1); err != nil {
		t.Fatal(err)
	}
	clk.Advance(cleanupWait)
	<-ended
	if h.Cleanup.State != gen.HostCleanupStatePending {
		t.Errorf("without a report = %+v", h.Cleanup)
	}
	// Someone who can't see it any more doesn't wait.
	c, _, _, _ = deregisterCommand(t, false, true, pending)
	c.clock = nil
	ended, _ = await(c)
	<-ended
}

func TestCleanupText(t *testing.T) {
	t.Parallel()
	accounts := []string{"ivy", "bob"}
	for want, c := range map[string]gen.HostCleanup{
		"hasn't said yet that it removed what it set up on the host": {State: gen.HostCleanupStatePending},
		"\n  Accounts it made there: ivy, bob":                       {State: gen.HostCleanupStatePending, Accounts: &accounts},
		"removed nothing on the host":                                {State: gen.HostCleanupStatePartial, Left: []string{"x"}},
		"found nothing to remove":                                    {State: gen.HostCleanupStateDone},
		"on the host:\n    a\n    b":                                 {State: gen.HostCleanupStateDone, Removed: []string{"a", "b"}},
		"\n  It left, for you to look at:\n    c":                    {State: gen.HostCleanupStatePartial, Left: []string{"c"}},
	} {
		if got := hostText(gen.Host{Id: "h1", Cleanup: &c}); !strings.Contains(got, "\nClean-up:     ") || !strings.Contains(got, want) {
			t.Errorf("%q doesn't say %q", got, want)
		}
	}
}
