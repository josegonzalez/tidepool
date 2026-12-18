package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/josegonzalez/tidepool/internal/vms"
	"github.com/josegonzalez/tidepool/internal/vms/vmstest"
)

func TestSpan(t *testing.T) {
	t.Parallel()
	for d, want := range map[time.Duration]string{
		38 * time.Second: "38s", 125 * time.Second: "2m 5s", 62 * time.Minute: "1h 2m", 1400 * time.Millisecond: "1s",
	} {
		if got := span(d); got != want {
			t.Errorf("span(%s) = %q, want %q", d, got, want)
		}
	}
}

func TestAnnounced(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("é", maxAnnounced+10)
	for text, want := range map[string]string{
		"running":                         "running",
		"  bootstrapping \n":              "bootstrapping",
		"create: exit 1\nout of capacity": "create: exit 1…",
		long:                              strings.Repeat("é", maxAnnounced-1) + "…",
		long + "\nmore":                   strings.Repeat("é", maxAnnounced-1) + "…",
		// A first line of exactly maxAnnounced characters with more after
		// it is shortened too, so the ellipsis fits.
		strings.Repeat("a", maxAnnounced) + "\nmore": strings.Repeat("a", maxAnnounced-1) + "…",
		strings.Repeat("a", maxAnnounced):            strings.Repeat("a", maxAnnounced),
	} {
		if n := len([]rune(announced(text))); n > maxAnnounced {
			t.Errorf("announced(%q) has %d characters", text, n)
		}
		if got := announced(text); got != want {
			t.Errorf("announced(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestProgress(t *testing.T) {
	t.Parallel()
	at := func(s int) time.Time { return vmstest.Start.Add(time.Duration(s) * time.Second) }
	evs := []vms.Event{
		{At: at(0), Kind: "state", Detail: "pending"},
		{At: at(1), Kind: "state", Detail: "provisioning"},
		{At: at(39), Kind: "state", Detail: "bootstrapping"},
		{At: at(57), Kind: "state", Detail: "running"},
		{At: at(100), Kind: "state", Detail: "stopping"},
		{At: at(110), Kind: "state", Detail: "stopped"},
		{At: at(200), Kind: "state", Detail: "bootstrapping"},
		{At: at(212), Kind: "future", Detail: ""},
		{At: at(220), Kind: "state", Detail: "running"},
	}
	lines, ready := progress(evs, vms.StateRunning)
	// After a stop, the start's time counts; a line of a kind without a
	// detail shows its kind.
	if ready != "20s" || lines[1].After != "38s" || lines[7].Text != "future" || lines[8].After != "" || lines[8].Mark != "done" {
		t.Errorf("ready %q, lines %+v", ready, lines)
	}
	if _, ready := progress(evs[:4], vms.StateRunning); ready != "57s" {
		t.Errorf("first start ready in %q", ready)
	}
	lines, ready = progress(append(evs[:3:3], vms.Event{At: at(60), Kind: "state", Detail: "failed: no capacity"}), vms.StateFailed)
	if ready != "" || lines[3].Mark != "failed" || lines[2].Mark != "done" {
		t.Errorf("failed: ready %q, lines %+v", ready, lines)
	}
	if lines, _ := progress(evs[:3], vms.StateBootstrapping); lines[2].Mark != "active" {
		t.Errorf("bootstrapping: %+v", lines)
	}
	// A provider's failure is failed, also as the last line of a server
	// whose create is retried.
	failed := append(evs[:2:2], vms.Event{At: at(5), Kind: "error", Detail: "create: exit 1\nout of capacity"})
	if lines, _ := progress(failed, vms.StateProvisioning); lines[2].Mark != "failed" || lines[2].Text != "create: exit 1\nout of capacity" {
		t.Errorf("error: %+v", lines)
	}
	// A bootstrap step's line names its step and status; a failed or
	// retried attempt is marked failed.
	steps := append(evs[:3:3],
		vms.Event{At: at(40), Kind: vms.EventStep, Step: vms.StepSSHD, Status: vms.StatusStarted},
		vms.Event{At: at(41), Kind: vms.EventStep, Step: vms.StepSSHD, Status: vms.StatusSucceeded, Detail: "reloaded sshd"},
		vms.Event{At: at(42), Kind: vms.EventStep, Step: vms.StepAccount, Status: vms.StatusRetrying, Detail: "attempt 1 of 3 failed"},
		vms.Event{At: at(52), Kind: vms.EventStep, Step: vms.StepAccount, Status: vms.StatusFailed, Detail: "useradd failed"})
	lines, _ = progress(steps, vms.StateFailed)
	want := []progressLine{{Mark: "done", Text: "sshd started"}, {Mark: "done", Text: "sshd succeeded: reloaded sshd"},
		{Mark: "failed", Text: "account retrying: attempt 1 of 3 failed"}, {Mark: "failed", Text: "account failed: useradd failed"}}
	for i, w := range want {
		if l := lines[3+i]; l.Mark != w.Mark || l.Text != w.Text {
			t.Errorf("step line %d = %+v, want %+v", i, l, w)
		}
	}
}
